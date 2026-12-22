//! Admin-only IAM Query. Keep STS and IAM signature scopes separate.
use super::*;

// IAM Query signs the body hash but does not normally send the S3 hash header.
// Supply the digest of the exact bounded bytes to the normal SigV4 verifier.
pub(crate) async fn call(
    service: &S3Service,
    mut req: s3s::HttpRequest,
) -> Result<s3s::HttpResponse, s3s::HttpError> {
    if !req.headers().contains_key("x-amz-content-sha256") {
        let Ok(bytes) = req.body_mut().store_all_limited(MAX_BODY).await else {
            let mut bad = hyper::Response::new(Body::empty());
            *bad.status_mut() = hyper::StatusCode::BAD_REQUEST;
            return Ok(bad);
        };
        req.headers_mut().insert(
            "x-amz-content-sha256",
            format!("{:x}", Sha256::digest(bytes))
                .parse()
                .expect("hex digest"),
        );
    }
    service.call(req).await
}

struct Root(String, Option<crate::store::Store>, String);
impl s3s::S3 for Root {}

pub(crate) fn build(
    keys: Keys,
    admin: String,
    store: Option<crate::store::Store>,
) -> Result<Option<Arc<S3Service>>, &'static str> {
    let production = crate::store::compat::users::vault::production();
    let Some(raw) = std::env::var_os(if production {
        "CUTIE_IAM_ACCOUNT_ID"
    } else {
        "CUTIE_DEV_ACCOUNT_ID"
    }) else {
        return Ok(None);
    };
    let account = raw
        .into_string()
        .map_err(|_| "invalid development account")?;
    if (!production && !crate::store::compat::public_enabled())
        || account.len() != 12
        || !account.bytes().all(|c| c.is_ascii_digit())
    {
        return Err("development account requires loopback compatibility mode and a 12 digit ID");
    }
    if store.is_none() && crate::store::compat::users::vault::cluster().is_none() {
        return Err("IAM requires storage");
    }
    let mut builder = S3ServiceBuilder::new(Root(account.clone(), store.clone(), admin.clone()));
    let mut cfg = s3s::config::S3Config::default();
    cfg.enable_sig_v2 = false;
    cfg.allow_presigned_url = false;
    cfg.allow_post_signature = false;
    cfg.unsigned_amz_header_allowlist.clear();
    cfg.sig_v4_allowed_services = vec!["iam".into()];
    cfg.custom_route_max_body_size = Some(MAX_BODY as u64);
    builder.set_config(Arc::new(s3s::config::StaticConfigProvider::new(Arc::new(
        cfg,
    ))));
    builder.set_auth(keys);
    builder.set_route(Root(account, store, admin));
    Ok(Some(Arc::new(builder.build())))
}

#[async_trait::async_trait]
impl S3Route for Root {
    fn is_match(&self, _: &Method, _: &Uri, _: &HeaderMap, _: &mut Extensions) -> bool {
        true
    }
    async fn check_access(&self, req: &mut S3Request<Body>) -> S3Result<()> {
        if req.method != Method::POST
            || req.uri.path() != "/"
            || req.uri.query().is_some()
            || req.service.as_deref() != Some("iam")
            || req
                .credentials
                .as_ref()
                .is_none_or(|c| c.access_key != self.2)
            || !req.headers.contains_key("authorization")
            || req.headers.contains_key("x-amz-security-token")
            || req
                .headers
                .get("content-type")
                .and_then(|s| s.to_str().ok())
                .is_none_or(|s| s.split(';').next() != Some("application/x-www-form-urlencoded"))
        {
            return Err(s3_error!(AccessDenied));
        }
        let body = req
            .input
            .store_all_limited(MAX_BODY)
            .await
            .map_err(|_| s3_error!(InvalidArgument))?;
        if let Some(hash) = req.headers.get("x-amz-content-sha256")
            && (req.headers.get_all("x-amz-content-sha256").iter().count() != 1
                || hash.as_bytes() != format!("{:x}", Sha256::digest(&body)).as_bytes())
        {
            return Err(s3_error!(AccessDenied));
        }
        Ok(())
    }

    async fn call(&self, mut req: S3Request<Body>) -> S3Result<S3Response<Body>> {
        let body = req
            .input
            .store_all_limited(MAX_BODY)
            .await
            .map_err(|_| s3_error!(InvalidArgument))?;
        let mut fields = HashMap::new();
        for pair in std::str::from_utf8(&body)
            .map_err(|_| s3_error!(InvalidArgument))?
            .split('&')
        {
            let (name, value) = pair
                .split_once('=')
                .ok_or_else(|| s3_error!(InvalidArgument))?;
            if fields.insert(name, value).is_some() {
                return Err(s3_error!(InvalidArgument));
            }
        }
        if fields.remove("Version") != Some("2010-05-08") {
            return Err(s3_error!(InvalidArgument));
        }
        let action = fields
            .remove("Action")
            .ok_or_else(|| s3_error!(InvalidArgument))?;
        let result = match action {
            "GetUser" if fields.is_empty() => format!(
                "<User><Path>/</Path><UserName>root</UserName><UserId>{0}</UserId><Arn>arn:aws:iam::{0}:root</Arn></User>",
                self.0
            ),
            "GetUser" | "CreateUser" | "DeleteUser" | "ListAccessKeys" | "CreateAccessKey"
            | "DeleteAccessKey" | "ListUsers"
                if crate::store::compat::users::enabled() =>
            {
                crate::store::compat::users::query(self.1.as_ref(), action, &fields).await?
            }
            "ListUsers" | "ListGroups" | "ListRoles"
                if fields.keys().all(|k| *k == "PathPrefix") =>
            {
                let list = &action[4..];
                format!("<{list}/><IsTruncated>false</IsTruncated>")
            }
            "ListOpenIDConnectProviders" if fields.is_empty() => {
                "<OpenIDConnectProviderList/>".into()
            }
            _ => return Err(s3_error!(NotImplemented)),
        };
        let mut out = S3Response::new(Body::from(format!(
            r#"<{action}Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><{action}Result>{result}</{action}Result></{action}Response>"#
        )));
        out.headers.insert(
            "content-type",
            hyper::header::HeaderValue::from_static("text/xml"),
        );
        Ok(out)
    }
}
