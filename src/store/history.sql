CREATE TABLE IF NOT EXISTS history(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, bucket TEXT NOT NULL REFERENCES versioning(bucket),
 key TEXT NOT NULL, id TEXT NOT NULL, updated INTEGER NOT NULL,
 etag TEXT, mime TEXT, metadata TEXT, crc32 TEXT, sha256 TEXT,
 hold INTEGER NOT NULL DEFAULT 0, mode TEXT, until_ms INTEGER, data BLOB,
 UNIQUE(bucket,key,id), CHECK((etag IS NULL)=(data IS NULL)));
CREATE INDEX IF NOT EXISTS history_order ON history(bucket,key,seq DESC);
