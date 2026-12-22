//! An upload challenge authenticates the wrapping key before accepting parts.
//! The server-generated suffix prevents missing metadata from downgrading a session.
use super::*;

pub(in crate::store) struct Protection {
    pub customer: Option<(customer::Key, String)>,
    pub arn: Option<String>,
    pub admin: bool,
}

impl Protection {
    pub fn parse<T>(store: &Store, r: &S3Request<T>) -> S3Result<Self> {
        let h = &r.headers;
        let field = |name: &str| {
            h.get(name)
                .map(|v| v.to_str().map_err(|_| s3_error!(InvalidArgument)))
                .transpose()
        };
        let customer = customer::parse(
            field("x-amz-server-side-encryption-customer-algorithm")?,
            field("x-amz-server-side-encryption-customer-key")?,
            field("x-amz-server-side-encryption-customer-key-md5")?,
        )?;
        let arn = field("x-amz-server-side-encryption-aws-kms-key-id")?.map(str::to_owned);
        if customer.is_some() && !store.sealed_bodies {
            return Err(s3_error!(InvalidRequest));
        }
        let admin = store.sealed_bodies
            && minio_compat()
            && h.contains_key("authorization")
            && matches!(
                r.extensions.get::<crate::security::Principal>(),
                Some(crate::security::Principal::Admin)
            );
        if (customer.is_some() || arn.is_some()) && !admin {
            return Err(s3_error!(AccessDenied));
        }
        if let Some(id) = &arn {
            if customer.is_some() || field("x-amz-server-side-encryption")? != Some("aws:kms") {
                return Err(s3_error!(InvalidArgument));
            }
            kms::kek(id).map_err(|_| s3_error!(AccessDenied))?;
        }
        Ok(Self {
            customer,
            arn,
            admin,
        })
    }

    pub fn key(&self) -> Option<&customer::Key> {
        self.customer.as_ref().map(|v| &v.0)
    }
    pub fn algorithm(
        &self,
        fallback: Option<ServerSideEncryption>,
    ) -> Option<ServerSideEncryption> {
        if self.arn.is_some() {
            Some(ServerSideEncryption::from_static("aws:kms"))
        } else {
            fallback.filter(|_| self.customer.is_none())
        }
    }
    pub fn active(&self) -> bool {
        self.customer.is_some() || self.arn.is_some()
    }
    fn wrap(&self, aad: &[u8], raw: &mut [u8]) -> S3Result<String> {
        match (&self.arn, self.key()) {
            (Some(id), None) => kms::wrap(id, aad, raw),
            (None, Some(key)) => customer::wrap(key, aad, raw),
            _ => return Err(s3_error!(InvalidArgument)),
        }
        .map_err(internal)
    }
    pub fn prepare(&mut self, db: &Connection, b: &str, aes: bool) -> S3Result<()> {
        if let Some(default) = controls::default_kms(db, b)? {
            if !self.admin
                || aes
                || self.customer.is_some()
                || self.arn.as_ref().is_some_and(|a| *a != default)
            {
                return Err(s3_error!(AccessDenied));
            }
            self.arn = Some(default);
        }
        if self.active()
            && (versions::enabled(db, b)?
                || controls::get::<bool>(db, b, "directory")?.is_some()
                || tiering::lookup(db, b, None)?.is_some()
                || (self.customer.is_some() && !controls::customer_keys(db, b)?))
        {
            return Err(s3_error!(InvalidBucketState));
        }
        Ok(())
    }
    pub fn create(&self, db: &Connection, id: &str) -> S3Result<()> {
        if !self.active() {
            return Ok(());
        }
        let mut challenge = Zeroizing::new([0; 32]);
        rand::fill(challenge.as_mut()).map_err(|_| s3_error!(InternalError))?;
        let wrapped = self.wrap(id.as_bytes(), challenge.as_mut())?;
        db.execute(
            "INSERT INTO upload_protection VALUES(?,?)",
            params![id, wrapped],
        )
        .map_err(write_error)?;
        Ok(())
    }
    // Only called after session() has checked bucket, key, upload ID and owner.
    pub fn check(&mut self, db: &Connection, id: &str) -> S3Result<()> {
        if !id.ends_with("-enc1") {
            return if self.active() {
                Err(s3_error!(InvalidRequest))
            } else {
                Ok(())
            };
        }
        if !self.admin {
            return Err(s3_error!(AccessDenied));
        }
        let material: String = db
            .query_row(
                "SELECT envelope FROM upload_protection WHERE upload=?",
                [id],
                |r| r.get(0),
            )
            .map_err(internal)?;
        if customer::is(&material) {
            if self.key().is_none() || self.arn.is_some() {
                return Err(s3_error!(InvalidArgument));
            }
        } else {
            let (arn, _) = kms::fields(&material).map_err(internal)?;
            if self.key().is_some() || self.arn.as_ref().is_some_and(|a| a != arn) {
                return Err(s3_error!(InvalidArgument));
            }
            self.arn = Some(arn.to_string());
        }
        customer::scope(self.key(), || {
            kms::decode(&material, id.as_bytes(), "upload_parts")
        })
        .map_err(|_| {
            if self.key().is_some() {
                s3_error!(InvalidArgument)
            } else {
                s3_error!(AccessDenied)
            }
        })?;
        Ok(())
    }
    pub fn seal(&self, db: &Connection, row: i64) -> S3Result<()> {
        seal(db, row).map_err(write_error)?;
        if !self.active() {
            return Ok(());
        }
        let material=db.query_row("SELECT material FROM sealed_parts_v1 JOIN upload_parts USING(upload,number) WHERE upload_parts.rowid=?",[row],|r|Ok(Zeroizing::new(r.get::<_,String>(0)?))).map_err(internal)?;
        let mut raw = Zeroizing::new(STANDARD.decode(material.as_str()).map_err(internal)?);
        let wrapped = self.wrap(
            &binding(db, "upload_parts", row).map_err(internal)?,
            &mut raw,
        )?;
        if db.execute("UPDATE sealed_parts_v1 SET material=? WHERE (upload,number)=(SELECT upload,number FROM upload_parts WHERE rowid=?)",params![wrapped,row]).map_err(write_error)?!=1{return Err(s3_error!(InternalError));}
        customer::scope(self.key(), || readback(db, "upload_parts", row))
    }
}
