//! Parts of an unfinished upload live beside the bucket catalog, one small
//! etcd key each. Uploading a part therefore neither rewrites the catalog nor
//! competes with other gateways. A marker key is created and removed in the
//! same transaction as the catalog entry, and every part proves it exists.
use super::*;
use base64::Engine as _;
use serde_json::{Value, json};

const PAGE_LIMIT: &str = "512";
// etcd allows 128 operations in one transaction by default.
const REMOVALS: usize = 64;

pub(super) type Parts = BTreeMap<i32, PartRef>;

fn text(name: &str) -> String {
    STANDARD.encode(name)
}

impl consensus::Cluster {
    fn staged_key(&self, upload: &str) -> String {
        format!("{}staged/{upload}/", self.prefix())
    }
    fn removal(&self, upload: &str) -> Value {
        let start = self.staged_key(upload);
        // '0' follows '/', so the range covers the marker and every part.
        let end = format!("{}0", start.trim_end_matches('/'));
        json!({"request_delete_range":{"key":text(&start),"range_end":text(&end)}})
    }
}

impl Catalog {
    pub(super) fn staged(&self) -> BTreeSet<String> {
        self.uploads
            .iter()
            .filter(|(_, u)| u.external)
            .map(|(id, _)| id.clone())
            .collect()
    }
}

impl Layout {
    fn staged_name(&self, upload: &str, number: i32) -> String {
        format!("{}/staged/{upload}/{number}", self.id)
    }
    /// Operations that keep markers equal to the uploads of this catalog. The
    /// second list did not fit and runs once the catalog is published.
    pub(super) fn markers(
        &self,
        raft: &consensus::Cluster,
        before: &BTreeSet<String>,
        after: &BTreeSet<String>,
    ) -> (Vec<Value>, Vec<Value>) {
        let mut removed: Vec<_> = before.difference(after).map(|u| raft.removal(u)).collect();
        let rest = removed.split_off(removed.len().min(REMOVALS));
        removed.extend(
            after
                .difference(before)
                .map(|u| json!({"request_put":{"key":text(&raft.staged_key(u)),"value":"MQ=="}})),
        );
        (removed, rest)
    }
    /// Every part of an upload, wherever it was recorded.
    pub(super) fn parts(&self, id: &str, upload: &Upload) -> io::Result<Parts> {
        let mut parts = upload.parts.clone();
        let Some(raft) = self.raft.as_ref().filter(|_| upload.external) else {
            return Ok(parts);
        };
        let prefix = raft.staged_key(id);
        let end = format!("{}0", prefix.trim_end_matches('/'));
        // The key right after the marker starts the first page.
        let mut start = format!("{prefix}\0");
        loop {
            let page = raft.request(
                "range",
                json!({"key":text(&start),"range_end":text(&end),"limit":PAGE_LIMIT,
                    "sort_order":"ASCEND","sort_target":"KEY"}),
            )?;
            if !page["header"]["revision"].is_string() {
                return Err(invalid());
            }
            for row in page["kvs"].as_array().into_iter().flatten() {
                let key = decode(&row["key"])?;
                let key = String::from_utf8(key).map_err(|_| invalid())?;
                let number = key
                    .strip_prefix(&prefix)
                    .and_then(|n| n.parse().ok())
                    .ok_or_else(invalid)?;
                let name = self.staged_name(id, number);
                let part = unseal(&self.key, &name, decode(&row["value"])?)?;
                parts.insert(number, serde_json::from_slice(&part)?);
                start = format!("{key}\0");
            }
            if page["more"] != true {
                return Ok(parts);
            }
        }
    }
    /// Whether the live catalog takes a part for this upload.
    pub(super) fn admits_part(
        &self,
        c: &Catalog,
        key: &str,
        id: &str,
        owner: &Option<String>,
        sent: Option<&customer::Key>,
    ) -> S3Result<()> {
        api::governance::check(c, key, "s3:PutObject")?;
        let upload = c
            .uploads
            .get(id)
            .filter(|u| u.key == key && u.visible(owner))
            .ok_or_else(|| s3_error!(NoSuchUpload))?;
        self.check_upload(id, upload, sent)
    }
    /// Record a stored part. `check` judges the upload in the live catalog.
    pub(super) fn put_part(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        number: i32,
        staged: &disk::Staged,
        check: impl Fn(&Catalog) -> S3Result<()>,
    ) -> S3Result<()> {
        if staged.thin {
            self.note_thin(&staged.part.id, bucket, key, Some(id));
        }
        self.try_put_part(bucket, id, number, staged, check)?;
        staged.run.settle();
        Ok(())
    }
    fn try_put_part(
        &self,
        bucket: &str,
        id: &str,
        number: i32,
        staged: &disk::Staged,
        check: impl Fn(&Catalog) -> S3Result<()>,
    ) -> S3Result<()> {
        let external = self.bucket(bucket, false, |c| {
            check(c)?;
            Ok(c.uploads.get(id).is_some_and(|u| u.external))
        })?;
        let Some(raft) = self.raft.as_ref().filter(|_| external) else {
            // Local volumes, and uploads started by an earlier version.
            return self.update(bucket, |c| {
                check(c)?;
                c.uploads
                    .get_mut(id)
                    .ok_or_else(|| s3_error!(NoSuchUpload))?
                    .parts
                    .insert(number, staged.part.clone());
                c.records.extend(staged.record.clone());
                Ok(())
            });
        };
        let name = self.staged_name(id, number);
        let marker = text(&raft.staged_key(id));
        let key = text(&format!("{}{number:05}", raft.staged_key(id)));
        let data = serde_json::to_vec(&staged.part).map_err(internal)?;
        let value = STANDARD.encode(seal(&self.key, &name, data).map_err(internal)?);
        let mut certain = true;
        for _ in 0..10 {
            let state = raft
                .request(
                    "txn",
                    json!({"compare":[],"success":[
                        {"request_range":{"key":marker,"keys_only":true}},
                        {"request_range":{"key":key}}]}),
                )
                .map_err(internal)?;
            let row = |i: usize| &state["responses"][i]["response_range"]["kvs"][0];
            if !row(1)["value"].is_null() && row(1)["value"] == value {
                return Ok(());
            }
            if row(0)["key"].is_null() {
                return Err(s3_error!(NoSuchUpload));
            }
            // A lost reply may still be applied later. It must not replace a
            // newer upload of the same part number.
            if !certain {
                break;
            }
            let revision = row(1)["mod_revision"].as_str().unwrap_or("0");
            let compare = vec![
                json!({"key":marker,"target":"CREATE","result":"GREATER","create_revision":"0"}),
                json!({"key":key,"target":"MOD","result":"EQUAL","mod_revision":revision}),
            ];
            let put = json!({"request_put":{"key":key,"value":value}});
            let record = staged.record.iter();
            let writes: Vec<_> = record.map(|(n, d)| (&n[..], Some(&d[..]))).collect();
            let puts = raft.operations(&writes, vec![put]).map_err(internal)?;
            match raft.transact(compare, puts) {
                Err(e) if e.kind() == io::ErrorKind::ResourceBusy => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => certain = false,
                result => return result.map_err(consensus::conflict),
            }
        }
        Err(s3_error!(OperationAborted))
    }
}
fn decode(v: &Value) -> io::Result<Vec<u8>> {
    STANDARD
        .decode(v.as_str().ok_or_else(invalid)?)
        .map_err(|_| invalid())
}
