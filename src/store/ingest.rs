//! Keep slow large requests outside the serialized DB writer. Only the
//! current request holds the key and the expected plaintext length.
use super::*;
use aws_lc_rs::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    rand,
};
use std::{
    fs::File,
    io::{Read, Seek, Write},
    path::Path,
};
use zeroize::Zeroizing;

const TAG: usize = 16; // AES-256-GCM authentication tag
const CHUNK: usize = download::CHUNK;

pub(super) fn scratch_bytes(bytes: u64) -> u64 {
    if bytes <= LIMIT as u64 {
        return 0;
    }
    sealed_bytes(bytes)
}

fn sealed_bytes(bytes: u64) -> u64 {
    bytes.saturating_add(bytes.div_ceil(CHUNK as u64).saturating_mul(TAG as u64))
}

fn scratch_file(dir: &Path) -> S3Result<File> {
    let mut id = [0; 16];
    rand::fill(&mut id).map_err(internal)?;
    let path = dir.join(format!(".upload-{}", URL_SAFE_NO_PAD.encode(id)));
    let mut open = File::options();
    open.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        open.custom_flags(0x04000000).share_mode(0); // FILE_FLAG_DELETE_ON_CLOSE
    }
    let file = open.open(&path).map_err(storage_error)?;
    // On Unix, unlink before writing the first encrypted frame.
    #[cfg(not(windows))]
    std::fs::remove_file(path).map_err(storage_error)?;
    Ok(file)
}

fn storage_error(err: std::io::Error) -> S3Error {
    if err.kind() == std::io::ErrorKind::StorageFull {
        return s3_error!(ServiceUnavailable, "Temporary upload space exhausted");
    }
    internal(err)
}

struct Scratch {
    file: File,
    key: LessSafeKey,
    expected: usize,
    written: usize,
    pending: Vec<u8>,
}

impl Scratch {
    fn new(dir: &Path, expected: usize) -> S3Result<Self> {
        let mut secret = Zeroizing::new([0u8; 32]);
        rand::fill(secret.as_mut()).map_err(internal)?;
        let key = LessSafeKey::new(
            UnboundKey::new(&aead::AES_256_GCM, secret.as_ref()).map_err(internal)?,
        );
        Ok(Self {
            file: scratch_file(dir)?,
            key,
            expected,
            written: 0,
            pending: Vec::with_capacity(CHUNK + TAG),
        })
    }
    // Each request has a fresh key. Offsets advance monotonically and
    // failures discard the request rather than retrying a seal.
    fn nonce(offset: usize) -> Nonce {
        let mut n = [0; 12];
        n[4..].copy_from_slice(&(offset as u64).to_be_bytes());
        Nonce::assume_unique_for_key(n)
    }
    fn seal(&mut self, hashes: &mut Hashes) -> S3Result<()> {
        let n = self.pending.len();
        if n == 0 || n != CHUNK.min(self.expected.saturating_sub(self.written)) {
            return Err(s3_error!(InternalError));
        }
        hashes.update(&self.pending);
        self.key
            .seal_in_place_append_tag(
                Self::nonce(self.written),
                Aad::from((self.expected as u64).to_be_bytes()),
                &mut self.pending,
            )
            .map_err(internal)?;
        self.file.write_all(&self.pending).map_err(storage_error)?;
        self.written += n;
        self.pending.clear();
        #[cfg(test)]
        if self.written == CHUNK {
            crate::recovery::interrupt("ingest-sealed");
        }
        Ok(())
    }

    fn replay(mut self, mut write: impl FnMut(usize, &[u8]) -> S3Result<()>) -> S3Result<()> {
        if self.written != self.expected
            || self.file.metadata().map_err(internal)?.len() != sealed_bytes(self.expected as u64)
        {
            return Err(s3_error!(InternalError));
        }
        self.file.rewind().map_err(internal)?;
        for offset in (0..self.expected).step_by(CHUNK) {
            let n = CHUNK.min(self.expected - offset);
            self.pending.resize(n + TAG, 0);
            self.file.read_exact(&mut self.pending).map_err(internal)?;
            #[cfg(test)]
            if offset == CHUNK
                && std::env::var("CUTIE_TEST_FAULT").as_deref() == Ok("ingest-corrupt")
            {
                self.pending[0] ^= 1;
            }
            let chunk = self
                .key
                .open_in_place(
                    Self::nonce(offset),
                    Aad::from((self.expected as u64).to_be_bytes()),
                    &mut self.pending,
                )
                .map_err(internal)?;
            write(offset, chunk)?;
        }
        Ok(())
    }
}

pub(super) struct Hashes {
    pub md5: Md5,
    pub sha: sha2::Sha256,
    pub crc: Option<crc::Stream>,
}
impl Hashes {
    pub(super) fn update(&mut self, data: &[u8]) {
        self.md5.update(data);
        self.sha.update(data);
        if let Some(crc) = self.crc.as_mut() {
            crc.update(data);
        }
    }
}

pub(super) struct Body {
    memory: Vec<u8>,
    scratch: Option<Box<Scratch>>,
    // Already on its way to the shard volumes.
    intake: Option<Box<stripe::Intake>>,
}

impl Body {
    pub(super) fn memory(memory: Vec<u8>) -> Self {
        Self {
            memory,
            scratch: None,
            intake: None,
        }
    }
    pub(super) fn take_intake(&mut self) -> Option<Box<stripe::Intake>> {
        self.intake.take()
    }
    pub fn len(&self) -> usize {
        if let Some(intake) = &self.intake {
            return intake.len();
        }
        self.scratch
            .as_ref()
            .map_or(self.memory.len(), |s| s.written + s.pending.len())
    }
    pub fn into_memory(self) -> S3Result<Vec<u8>> {
        if self.scratch.is_some() || self.intake.is_some() {
            return Err(s3_error!(InternalError));
        }
        Ok(self.memory)
    }
    pub fn fill(self, tx: &Connection, table: &str) -> S3Result<()> {
        let mut output = tx
            .blob_open("main", table, "data", tx.last_insert_rowid(), false)
            .map_err(write_error)?;
        if output.len() != self.len() {
            return Err(s3_error!(InternalError));
        }
        let write = |offset: usize, chunk: &[u8]| {
            output.write_at(chunk, offset).map_err(write_error)?;
            #[cfg(test)]
            if offset == 0 {
                crate::recovery::interrupt(if table == "objects" {
                    "large-put"
                } else {
                    "large-part"
                });
            }
            Ok(())
        };
        self.replay(write)?;
        output.close().map_err(write_error)
    }
    pub(super) fn replay(
        self,
        mut write: impl FnMut(usize, &[u8]) -> S3Result<()>,
    ) -> S3Result<()> {
        if self.intake.is_some() {
            return Err(s3_error!(InternalError));
        }
        if let Some(scratch) = self.scratch {
            scratch.replay(write)?;
        } else {
            for (index, chunk) in self.memory.chunks(CHUNK).enumerate() {
                write(index * CHUNK, chunk)?;
            }
        }
        Ok(())
    }
}

pub(super) async fn receive(
    store: &impl IngestTarget,
    i: &mut PutObjectInput,
    limit: usize,
    algorithm: Option<&str>,
) -> S3Result<(Body, Hashes)> {
    let size = i.content_length.and_then(|n| usize::try_from(n).ok());
    let intake = match size.filter(|n| *n <= limit) {
        Some(size) => store.intake(size).await?.map(Box::new),
        None => None,
    };
    let scratch = if intake.is_none() && limit > LIMIT {
        let dir = store.scratch_dir()?;
        Some(Box::new(tokio::task::block_in_place(|| {
            Scratch::new(dir, limit)
        })?))
    } else {
        None
    };
    let mut body = Body {
        memory: Vec::new(),
        scratch,
        intake,
    };
    let mut hashes = Hashes {
        md5: Md5::new(),
        sha: sha2::Sha256::new(),
        crc: crc::Stream::new(algorithm.unwrap_or("CRC64NVME")),
    };
    if let Some(mut stream) = i.body.take() {
        while let Some(part) = stream
            .try_next()
            .await
            .map_err(|_| s3_error!(IncompleteBody))?
        {
            if part.len() > limit - body.len() {
                return Err(s3_error!(EntityTooLarge));
            }
            if let Some(intake) = body.intake.as_mut() {
                intake.push(&part, &mut hashes).await?;
            } else if let Some(scratch) = body.scratch.as_mut() {
                let mut rest = &part[..];
                while !rest.is_empty() {
                    let take = rest.len().min(CHUNK - scratch.pending.len());
                    scratch.pending.extend_from_slice(&rest[..take]);
                    rest = &rest[take..];
                    if scratch.pending.len() == CHUNK {
                        tokio::task::block_in_place(|| scratch.seal(&mut hashes))?;
                    }
                }
            } else {
                let data = &mut body.memory;
                if data.len() < CHUNK
                    && data.len() + part.len() >= CHUNK
                    && let Some(len) = i.content_length.and_then(|n| usize::try_from(n).ok())
                    && len > CHUNK
                    && len <= limit
                    && len >= data.len() + part.len()
                {
                    data.try_reserve_exact(len - data.len())
                        .map_err(|_| s3_error!(SlowDown))?;
                }
                data.extend_from_slice(&part);
            }
        }
    }
    if i.content_length.is_some_and(|n| n != body.len() as i64) {
        return Err(s3_error!(IncompleteBody));
    }
    if let Some(intake) = body.intake.as_mut() {
        intake.finish(&mut hashes).await?;
    } else if let Some(scratch) = body.scratch.as_mut() {
        if !scratch.pending.is_empty() {
            tokio::task::block_in_place(|| scratch.seal(&mut hashes))?;
        }
    } else {
        hashes.update(&body.memory);
    }
    Ok((body, hashes))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Scratch {
        let mut temp = Scratch::new(&std::env::temp_dir(), 2 * CHUNK + 7).unwrap();
        let mut hashes = Hashes {
            md5: Md5::new(),
            sha: sha2::Sha256::new(),
            crc: None,
        };
        for n in [CHUNK, CHUNK, 7] {
            temp.pending.resize(n, 0x41);
            temp.seal(&mut hashes).unwrap();
        }
        temp.file.rewind().unwrap();
        temp
    }
    #[test]
    fn anonymous_frames_authenticate_length_order_and_key() {
        assert_eq!(TAG, aead::AES_256_GCM.tag_len());
        let mut first = sample();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(first.file.metadata().unwrap().nlink(), 0);
        }
        let mut raw = vec![];
        first.file.read_to_end(&mut raw).unwrap();
        assert_eq!(raw.len(), 2 * CHUNK + 7 + 3 * TAG);
        assert!(!raw.windows(32).any(|b| b == [0x41; 32]));
        let mut actual = vec![];
        first
            .replay(|off, bytes| {
                assert_eq!(actual.len(), off);
                actual.extend_from_slice(bytes);
                Ok(())
            })
            .unwrap();
        assert_eq!(actual, vec![0x41; 2 * CHUNK + 7]);
        let mut wrong = sample();
        wrong.file.write_all(&raw).unwrap();
        assert!(wrong.replay(|_, _| panic!("foreign frame")).is_err());
        let mut swapped = sample();
        let mut block = vec![0; CHUNK + TAG];
        swapped.file.read_exact(&mut block).unwrap();
        swapped.file.write_all(&block).unwrap();
        let mut called = 0;
        assert!(
            swapped
                .replay(|_, _| {
                    called += 1;
                    Ok(())
                })
                .is_err()
        );
        assert_eq!(called, 1);
        for len in [raw.len() - 1, raw.len() + 1] {
            let truncated = sample();
            truncated.file.set_len(len as u64).unwrap();
            assert!(
                truncated
                    .replay(|_, _| panic!("unexpected length"))
                    .is_err()
            );
        }
    }
    #[test]
    fn capacity_includes_partial_frame() {
        assert_eq!(scratch_bytes(LIMIT as u64), 0);
        assert_eq!(
            scratch_bytes(LIMIT as u64 + 1),
            (LIMIT + 1 + (LIMIT / CHUNK + 1) * TAG) as u64
        );
        assert_eq!(scratch_bytes(u64::MAX), u64::MAX);
    }
}
