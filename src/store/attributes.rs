use super::*;

pub(super) fn read(
    db: &Connection,
    i: GetObjectAttributesInput,
) -> S3Result<GetObjectAttributesOutput> {
    let key = sealed_parts::customer::parse(
        i.sse_customer_algorithm.as_deref(),
        i.sse_customer_key.as_deref(),
        i.sse_customer_key_md5.as_deref(),
    )?;
    if (key.is_some() && !minio_compat()) || i.request_payer.is_some() {
        return Err(s3_error!(NotImplemented));
    }
    let names: Vec<_> = i
        .object_attributes
        .iter()
        .flat_map(|v| v.as_str().split(','))
        .map(str::trim)
        .collect();
    if names.is_empty()
        || names.iter().any(|&v| {
            !matches!(
                v,
                "ETag" | "StorageClass" | "Checksum" | "ObjectSize" | "ObjectParts"
            )
        })
    {
        return Err(s3_error!(InvalidArgument));
    }
    let max = i.max_parts.unwrap_or(1000);
    let marker = i.part_number_marker.unwrap_or(0);
    if !(1..=1000).contains(&max) || !(0..=10000).contains(&marker) {
        return Err(s3_error!(InvalidArgument));
    }
    let wants = |name: &str| names.contains(&name);
    let b = &i.bucket;
    let k = &i.key;
    bucket(db, b)?;
    policy::read(db, b, k, i.version_id.as_deref())?;
    let v = versions::resolve(db, b, k, i.version_id.as_deref())?;
    let seq = v.as_ref().map(|v| v.seq);
    sealed_parts::customer::check(db, b, k, seq.is_some(), key.as_ref().map(|p| &p.0))?;
    let sql = if seq.is_some() {
        "SELECT updated,etag,length(data),crc32,sha256 FROM history WHERE bucket=? AND key=? AND seq=?"
    } else {
        "SELECT updated,etag,length(data),crc32,sha256 FROM objects LEFT JOIN object_checksums USING(bucket,key)
         WHERE bucket=? AND key=? AND ? IS NULL"
    };
    let (updated, etag, size, crc, sha) = db
        .query_row(sql, params![b, k, seq], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<Crc>>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })
        .optional()
        .map_err(internal)?
        .ok_or_else(|| s3_error!(NoSuchKey))?;
    let mut out = GetObjectAttributesOutput {
        last_modified: Some(time(updated)),
        version_id: v.map(|v| v.id).or(i.version_id),
        object_size: wants("ObjectSize").then_some(size),
        storage_class: if wants("StorageClass") {
            Some(StorageClass::from_static(if let Some(seq) = seq {
                tiering::historical(db, seq)?.map_or("STANDARD", |v| v.0)
            } else {
                tiering::class(db, b, k)?
            }))
        } else {
            None
        },
        ..Default::default()
    };
    if wants("Checksum") && (crc.is_some() || sha.is_some()) {
        let kind = stored_checksum_type(crc.as_ref(), sha.as_deref());
        let (crc, checksum_crc32c, checksum_crc64nvme) = Crc::fields(crc);
        out.checksum = Some(Checksum {
            checksum_crc32: crc,
            checksum_sha256: sha,
            checksum_type: Some(kind),
            checksum_crc32c,
            checksum_crc64nvme,
            ..Default::default()
        });
    }
    if wants("ObjectParts")
        && let Some((_, n)) = etag.split_once('-')
    {
        let count = download::copy_parts(db, b, k, seq, size as usize, n)?.len() as i32;
        sealed_parts::customer::check(db, b, k, seq.is_some(), key.as_ref().map(|p| &p.0))?;
        let sql = if seq.is_some() {
            "SELECT number,size,crc32,sha256 FROM history_parts WHERE seq=?3 AND number>?4 ORDER BY number LIMIT ?5"
        } else {
            "SELECT number,size,crc32,sha256 FROM object_parts WHERE bucket=?1 AND key=?2 AND number>?4 ORDER BY number LIMIT ?5"
        };
        let mut stmt = db.prepare(sql).map_err(internal)?;
        let mut parts = stmt
            .query_map(params![b, k, seq, marker, max + 1], |row| {
                let (checksum_crc32, checksum_crc32c, checksum_crc64nvme) =
                    Crc::fields(row.get(2)?);
                Ok(ObjectPart {
                    part_number: Some(row.get(0)?),
                    size: Some(row.get(1)?),
                    checksum_crc32,
                    checksum_crc32c,
                    checksum_crc64nvme,
                    checksum_sha256: row.get(3)?,
                    ..Default::default()
                })
            })
            .map_err(internal)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(internal)?;
        let more = parts.len() > max as usize;
        parts.truncate(max as usize);
        out.object_parts = Some(GetObjectAttributesParts {
            is_truncated: Some(more),
            max_parts: Some(max),
            part_number_marker: Some(marker),
            next_part_number_marker: parts.last().and_then(|p| p.part_number).filter(|_| more),
            total_parts_count: Some(count),
            parts: Some(parts),
        });
    }
    if wants("ETag") {
        out.e_tag = Some(ETag::Strong(etag));
    }
    Ok(out)
}
