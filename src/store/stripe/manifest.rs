//! The list of the pages of a part.
//!
//! It is the largest share of the metadata of big objects, so it is packed: 116
//! bytes per 4 MiB page instead of about 270 as JSON, which older versions wrote
//! and which stays readable. A list never changes, so gateways that read a part
//! again find its list in their cache and spare etcd the request.
use super::*;

// JSON starts with a bracket.
const MAGIC: &[u8] = b"CPL1";
const ROW: usize = 16 + 3 * 32 + 4;

fn bytes<const N: usize>(hex: &str) -> io::Result<[u8; N]> {
    let mut out = [0; N];
    // Only the exact text that `text` gives back may be packed.
    if hex.len() != 2 * N || !hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(invalid());
    }
    for (byte, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| invalid())?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
    }
    Ok(out)
}
fn text(raw: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    raw.iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|n| DIGITS[usize::from(n)] as char)
        .collect()
}
fn pack(pages: &[Page]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(MAGIC.len() + pages.len() * ROW + 28);
    out.extend_from_slice(MAGIC);
    for page in pages {
        out.extend_from_slice(&bytes::<16>(&page.id)?);
        for hash in &page.hashes {
            out.extend_from_slice(&bytes::<32>(hash)?);
        }
        let len = u32::try_from(page.len).map_err(|_| invalid())?;
        out.extend_from_slice(&len.to_be_bytes());
    }
    Ok(out)
}
fn unpack(data: &[u8]) -> io::Result<Vec<Page>> {
    let Some(rows) = data.strip_prefix(MAGIC) else {
        return Ok(serde_json::from_slice(data)?);
    };
    let (rows, rest) = rows.as_chunks::<ROW>();
    if !rest.is_empty() {
        return Err(invalid());
    }
    rows.iter()
        .map(|row| {
            let len = row[ROW - 4..].try_into().map_err(|_| invalid())?;
            Ok(Page {
                id: text(&row[..16]),
                hashes: [text(&row[16..48]), text(&row[48..80]), text(&row[80..112])],
                len: u32::from_be_bytes(len) as usize,
                thin: false,
            })
        })
        .collect()
}

impl Layout {
    /// The record that lists the pages of a new part. Without etcd it is
    /// stored right away.
    pub(super) fn list_pages(
        &self,
        part: &str,
        pages: &[Page],
    ) -> io::Result<Option<(String, Vec<u8>)>> {
        self.check_volumes()?;
        let name = format!("part-{part}");
        let data = seal(&self.key, &format!("{}/{name}", self.id), pack(pages)?)?;
        if self.raft.is_some() {
            return Ok(Some((name, data)));
        }
        atomic(&self.root.join(name), &data)?;
        Ok(None)
    }
    pub(super) fn save_pages(&self, part: &str, pages: &[Page]) -> io::Result<()> {
        let record = self.list_pages(part, pages)?;
        if let (Some(raft), Some((name, data))) = (&self.raft, record) {
            raft.commit(&[(&name, 0)], &[(&name, Some(&data))])?;
        }
        Ok(())
    }
    /// The pages of a part, read from the catalog.
    pub(super) fn pages(&self, part: &PartRef) -> io::Result<Vec<Page>> {
        let name = format!("part-{}", part.id);
        let data = match &self.raft {
            Some(raft) => raft.read(&name)?.1,
            None => read(&self.root.join(&name), MAX_RECORD + 28)?,
        };
        let pages = unpack(&unseal(&self.key, &format!("{}/{name}", self.id), data)?)?;
        if pages.iter().map(|p| p.len as u64).sum::<u64>() != part.size {
            return Err(invalid());
        }
        Ok(pages)
    }
    /// The same for a client's read, which often returns to the same part.
    pub(super) fn known_pages(&self, part: &PartRef) -> io::Result<Arc<Vec<Page>>> {
        let Some(leaves) = &self.leaves else {
            return self.pages(part).map(Arc::new);
        };
        if let Some(pages) = leaves.recall::<Vec<Page>>(&part.id) {
            return Ok(pages);
        }
        let pages = Arc::new(self.pages(part)?);
        leaves.remember(&part.id, pages.len() * ROW, pages.clone());
        Ok(pages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(n: usize) -> Page {
        let hash = || text(&random::<32>().unwrap());
        Page {
            id: id().unwrap(),
            hashes: [hash(), hash(), hash()],
            len: n,
            thin: false,
        }
    }

    #[test]
    fn packs_every_field_and_still_reads_json() {
        let pages = vec![page(PAGE), page(PAGE), page(1)];
        let same = |found: Vec<Page>| {
            serde_json::to_vec(&found).unwrap() == serde_json::to_vec(&pages).unwrap()
        };
        let packed = pack(&pages).unwrap();
        assert_eq!(packed.len(), 4 + 3 * 116);
        assert!(same(unpack(&packed).unwrap()));
        assert!(same(unpack(&serde_json::to_vec(&pages).unwrap()).unwrap()));
        assert!(unpack(&pack(&[]).unwrap()).unwrap().is_empty());
        for cut in [0, 3, 5, packed.len() - 1] {
            assert!(unpack(&packed[..cut]).is_err());
        }
        // Text that would not come back the same is refused.
        for bad in [
            "ABCDEF0123456789abcdef0123456789",
            "short",
            "+1cdef0123456789abcdef0123456789",
        ] {
            let mut other = page(1);
            other.id = bad.into();
            assert!(pack(&[other]).is_err());
        }
    }
}
