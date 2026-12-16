//! Keep the historical CRC32 column and projection queries intact. Legacy
//! CRC32 values (with optional part-count suffix) use SQLite TEXT. BLOBs
//! hold CRC64/NVME in network byte order or a tagged CRC32C string. Older
//! String readers fail closed instead of returning the wrong digest type.
use super::*;
use rusqlite::types::{Assign, FromSql, FromSqlError, FromSqlResult, ToSql, ValueRef};
use s3s::crypto::{Checksum as _, Crc32c, Crc64Nvme};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Crc {
    Crc32(String),
    Castagnoli(String),
    Nvme([u8; 8]),
}

impl FromSql for Crc {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value {
            ValueRef::Blob(bytes) if bytes.len() == 8 => Ok(Self::Nvme(
                bytes.try_into().map_err(|_| FromSqlError::InvalidType)?,
            )),
            ValueRef::Blob(bytes) => {
                let tagged = std::str::from_utf8(bytes).map_err(|_| FromSqlError::InvalidType)?;
                let value = tagged
                    .strip_prefix("CRC32C:")
                    .ok_or(FromSqlError::InvalidType)?;
                Ok(Self::Castagnoli(value.to_owned()))
            }
            ValueRef::Text(_) => String::column_result(value).map(Self::Crc32),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

impl ToSql for Crc {
    fn to_sql(&self, a: Assign<'_>) -> rusqlite::Result<()> {
        match self {
            Self::Crc32(value) => value.to_sql(a),
            Self::Castagnoli(value) => format!("CRC32C:{value}").as_bytes().to_sql(a),
            Self::Nvme(bytes) => bytes.as_slice().to_sql(a),
        }
    }
}

impl Crc {
    pub fn algorithm(&self) -> &'static str {
        match self {
            Self::Crc32(_) => "CRC32",
            Self::Castagnoli(_) => "CRC32C",
            Self::Nvme(_) => "CRC64NVME",
        }
    }

    pub fn composite(&self) -> bool {
        match self {
            Self::Crc32(value) | Self::Castagnoli(value) => value.contains('-'),
            Self::Nvme(_) => false,
        }
    }

    pub fn matches(&self, crc32: &str, crc32c: &str, nvme: [u8; 8]) -> bool {
        match self {
            Self::Crc32(expected) => expected == crc32,
            Self::Castagnoli(expected) => expected == crc32c,
            Self::Nvme(expected) => *expected == nvme,
        }
    }

    pub fn from_wire(
        crc32: Option<&str>,
        castagnoli: Option<&str>,
        nvme: Option<&str>,
    ) -> S3Result<Option<Self>> {
        match (crc32, castagnoli, nvme) {
            (Some(s), None, None) => Ok(Some(Self::Crc32(s.to_owned()))),
            (None, Some(s), None) => Ok(Some(Self::Castagnoli(s.to_owned()))),
            (None, None, Some(s)) => {
                let bytes = STANDARD.decode(s).map_err(|_| s3_error!(BadDigest))?;
                Ok(Some(Self::Nvme(
                    bytes.try_into().map_err(|_| s3_error!(BadDigest))?,
                )))
            }
            (None, None, None) => Ok(None),
            _ => Err(s3_error!(InvalidRequest)),
        }
    }

    pub fn fields(value: Option<Self>) -> (Option<String>, Option<String>, Option<String>) {
        match value {
            Some(Self::Crc32(s)) => (Some(s), None, None),
            Some(Self::Castagnoli(s)) => (None, Some(s), None),
            Some(Self::Nvme(bytes)) => (None, None, Some(STANDARD.encode(bytes))),
            None => (None, None, None),
        }
    }
}

pub(super) fn nvme(data: &[u8]) -> String {
    STANDARD.encode(Crc64Nvme::checksum(data))
}

pub(super) fn castagnoli(data: &[u8]) -> String {
    STANDARD.encode(Crc32c::checksum(data))
}

// The persisted session also needs the checksum type: the part algorithms
// alone cannot distinguish whole-object CRCs from CRCs over part digests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    Crc32,
    Crc32Full,
    Castagnoli,
    CastagnoliFull,
    Nvme,
    Sha256,
}

impl Mode {
    pub fn select(
        algorithm: Option<&ChecksumAlgorithm>,
        kind: Option<&ChecksumType>,
    ) -> S3Result<Option<Self>> {
        let result = match (algorithm.map(|a| a.as_str()), kind.map(|k| k.as_str())) {
            (None, None | Some("COMPOSITE")) => return Ok(None),
            (Some("CRC32"), None | Some("COMPOSITE")) => Self::Crc32,
            (Some("CRC32"), Some("FULL_OBJECT")) => Self::Crc32Full,
            (Some("CRC32C"), None | Some("COMPOSITE")) => Self::Castagnoli,
            (Some("CRC32C"), Some("FULL_OBJECT")) => Self::CastagnoliFull,
            (Some("CRC64NVME"), None | Some("FULL_OBJECT")) => Self::Nvme,
            (Some("SHA256"), None | Some("COMPOSITE")) => Self::Sha256,
            _ => return Err(s3_error!(NotImplemented)),
        };
        Ok(Some(result))
    }
    pub fn algorithm(self) -> &'static str {
        match self {
            Self::Crc32 | Self::Crc32Full => "CRC32",
            Self::Castagnoli | Self::CastagnoliFull => "CRC32C",
            Self::Nvme => "CRC64NVME",
            Self::Sha256 => "SHA256",
        }
    }
    pub fn full(self) -> bool {
        matches!(self, Self::Crc32Full | Self::CastagnoliFull | Self::Nvme)
    }
    pub fn kind(self) -> ChecksumType {
        ChecksumType::from_static(if self.full() {
            "FULL_OBJECT"
        } else {
            "COMPOSITE"
        })
    }
}

impl ToSql for Mode {
    fn to_sql(&self, a: Assign<'_>) -> rusqlite::Result<()> {
        match self {
            Self::Crc32Full => "CRC32/FULL_OBJECT",
            Self::CastagnoliFull => "CRC32C/FULL_OBJECT",
            _ => self.algorithm(),
        }
        .to_sql(a)
    }
}
impl FromSql for Mode {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value.as_str()? {
            "CRC32" => Ok(Self::Crc32),
            "CRC32/FULL_OBJECT" => Ok(Self::Crc32Full),
            "CRC32C" => Ok(Self::Castagnoli),
            "CRC32C/FULL_OBJECT" => Ok(Self::CastagnoliFull),
            "CRC64NVME" => Ok(Self::Nvme),
            "SHA256" => Ok(Self::Sha256),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

pub(super) enum Stream {
    Crc32(crc32fast::Hasher),
    Castagnoli(Crc32c),
    Nvme(Crc64Nvme),
}
impl Stream {
    pub fn new(name: &str) -> Option<Self> {
        match name {
            "CRC32" => Some(Self::Crc32(crc32fast::Hasher::new())),
            "CRC32C" => Some(Self::Castagnoli(Crc32c::default())),
            "CRC64NVME" => Some(Self::Nvme(Crc64Nvme::default())),
            _ => None,
        }
    }
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Crc32(hash) => hash.update(data),
            Self::Castagnoli(hash) => hash.update(data),
            Self::Nvme(hash) => hash.update(data),
        }
    }
    pub fn finish(self) -> Crc {
        match self {
            Self::Crc32(hash) => Crc::Crc32(STANDARD.encode(hash.finalize().to_be_bytes())),
            Self::Castagnoli(hash) => Crc::Castagnoli(STANDARD.encode(hash.finalize())),
            Self::Nvme(hash) => Crc::Nvme(hash.finalize()),
        }
    }
}
