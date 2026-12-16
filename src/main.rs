mod audit;
mod console;
#[cfg(test)]
mod recovery;
mod security;
mod store;
trait Transport: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Transport for T {}
use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use s3s::{Body, auth::SimpleAuth, service::S3ServiceBuilder};
use std::{env, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Semaphore};

const CONNECTIONS: u32 = 8;

async fn shutdown() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = term.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

fn valid_credentials(key: &str, secret: &str) -> bool {
    key.len() >= 3
        && key
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || b"-_".contains(&x))
        && secret.len() >= 24
        && secret.bytes().all(|x| x.is_ascii_graphic())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    run(env::args_os().skip(1)).await
}

async fn run(
    mut args: impl ExactSizeIterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn std::error::Error>> {
    let key = env::var("CUTIE_ACCESS_KEY")?;
    let secret = env::var("CUTIE_SECRET_KEY")?;
    if !valid_credentials(&key, &secret) {
        return Err("invalid admin credentials".into());
    }
    let profile = env::var_os("CUTIE_SECURITY_FILE")
        .map(|p| security::Profile::load(p.into()))
        .transpose()?;
    let tls = profile.as_ref().map(security::Profile::tls).transpose()?;
    let db_key = match &profile {
        Some(p) => Some(p.key().await?),
        None => None,
    };
    let dir = env::var("CUTIE_DATA").unwrap_or_else(|_| "data".into());
    let path = std::path::Path::new(&dir).join("cutie.db");
    if let Some(arg) = args.next() {
        if arg == "--check-versioning" || arg == "--check-parts" {
            let name = args
                .next()
                .ok_or("expected a bucket name")?
                .into_string()
                .map_err(|_| "invalid bucket")?;
            if arg == "--check-parts" {
                let fixed_stride = match args.next() {
                    None => false,
                    Some(flag) if flag == "--require-fixed-stride" && args.len() == 0 => true,
                    _ => {
                        return Err("expected --check-parts BUCKET [--require-fixed-stride]".into());
                    }
                };
                return store::download::report(&path, db_key.as_ref(), &name, fixed_stride);
            }
            if args.len() != 0 {
                return Err("expected --check-versioning BUCKET".into());
            }
            return store::capacity::report(&path, db_key.as_ref(), &name);
        }
        if arg != "--encrypt-copy" || !(1..=2).contains(&args.len()) {
            return Err("expected --encrypt-copy SOURCE_DB [SOURCE_PROFILE]".into());
        }
        std::fs::create_dir_all(&dir)?;
        return security::encrypt_copy(
            &std::path::PathBuf::from(args.next().unwrap()),
            match args.next() {
                Some(p) => Some(security::Profile::load(p.into())?.key().await?),
                None => None,
            },
            &path,
            db_key.ok_or("security profile required")?,
        );
    }
    std::fs::create_dir_all(&dir)?;
    if path.with_extension("encrypting").try_exists()? {
        return Err("unfinished encrypted copy in data directory".into());
    }
    let audit = audit::Sink::new(
        profile.as_ref().and_then(|p| p.audit_socket.as_deref()),
        profile.as_ref().and_then(|p| p.audit_ack_timeout_ms),
    )
    .await?;
    let auth = Arc::new(format!(
        "Basic {}",
        STANDARD.encode(format!("{key}:{secret}"))
    ));
    let mut keys = SimpleAuth::from_single(key.clone(), secret);
    let policy = profile.map(|p| p.policy(key, &mut keys)).transpose()?;
    let db = store::Store::open(path, db_key)?;
    let mut builder = S3ServiceBuilder::new(db.clone());
    builder.set_auth(keys);
    if let Some(policy) = policy {
        builder.set_access(policy);
    } else {
        builder.set_access(security::DevelopmentAccess);
    }
    let s3 = builder.build();
    let listener =
        TcpListener::bind(env::var("CUTIE_BIND").unwrap_or_else(|_| "127.0.0.1:9000".into()))
            .await?;
    println!(
        "Cutie Storage • {} {} • console /_cutie/",
        if tls.is_some() { "HTTPS" } else { "HTTP" },
        listener.local_addr()?
    );
    let slots = Arc::new(Semaphore::new(CONNECTIONS as usize));
    let stop = shutdown();
    tokio::pin!(stop);
    loop {
        let (permit, socket) = tokio::select! {
            biased;
            result = &mut stop => {
                result?;
                break;
            }
            accepted = async {
                let permit = slots.clone().acquire_owned().await?;
                let (socket, _) = listener.accept().await?;
                Ok::<_, Box<dyn std::error::Error>>((permit, socket))
            } => accepted?,
        };
        let (s3, db, auth) = (s3.clone(), db.clone(), auth.clone());
        let tls = tls.clone();
        let audit = audit.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let peer = socket.peer_addr().ok();
            let secure = tls.is_some();
            let (socket, tls_group): (Box<dyn Transport>, _) = if let Some(acceptor) = tls {
                let Ok(Ok(stream)) =
                    tokio::time::timeout(Duration::from_secs(10), acceptor.accept(socket)).await
                else {
                    return;
                };
                let group = stream
                    .get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .and_then(|kx| kx.name().as_str());
                (Box::new(stream), group)
            } else {
                (Box::new(socket), None)
            };
            let svc = service_fn(move |req: Request<Incoming>| {
                let (s3, db, auth) = (s3.clone(), db.clone(), auth.clone());
                let audit = audit.clone();
                async move {
                    let console = req.method() == "GET" && req.uri().path() == "/_cutie/";
                    let health = req.method() == "GET" && req.uri().path() == "/_health";
                    let serve = async move {
                        if console {
                            return Ok(console::render(req, db, &auth).await);
                        }
                        if health {
                            return Ok(Response::new(Body::from("ok".to_string())));
                        }
                        let mut req = req.map(Body::from);
                        // The decoder consumes framing and the checksum trailer from
                        // this stream. checked_body still caps decoded objects and parts.
                        let overhead = if req.method() == "PUT"
                            && req.headers().contains_key("x-amz-trailer")
                            && req
                                .headers()
                                .get("content-encoding")
                                .is_some_and(|v| v == "aws-chunked")
                        {
                            64 * 1024
                        } else {
                            0
                        };
                        req.body_mut()
                            .set_limit(Some((store::LIMIT + overhead) as u64));
                        // Preserve exact XML bytes for validation after authentication.
                        // s3s consumes the body when decoding DeleteObjectsInput.
                        if req.method() == "POST"
                            && req.uri().query().is_some_and(|q| {
                                q.split('&')
                                    .any(|arg| arg.split('=').next() == Some("delete"))
                            })
                        {
                            let Ok(bytes) = req.body_mut().store_all_limited(8 * 1024 * 1024).await
                            else {
                                let mut response = Response::new(Body::empty());
                                *response.status_mut() = hyper::StatusCode::BAD_REQUEST;
                                return Ok(response);
                            };
                            req.extensions_mut().insert(store::batch::DeleteBody(bytes));
                        }
                        let mut response = s3.call(req).await?;
                        // Uploaded HTML must never execute in the console's origin.
                        response.headers_mut().insert(
                            "content-security-policy",
                            hyper::header::HeaderValue::from_static("sandbox; default-src 'none'"),
                        );
                        response.headers_mut().insert(
                            "x-content-type-options",
                            hyper::header::HeaderValue::from_static("nosniff"),
                        );
                        Ok::<_, s3s::HttpError>(response)
                    };
                    if !secure || health {
                        return serve.await;
                    }
                    audit::CURRENT
                        .scope(audit::Context::new(audit, peer, tls_group), async move {
                            let result = serve.await;
                            let status =
                                result.as_ref().map(|r| r.status().as_u16()).unwrap_or(500);
                            audit::CURRENT
                                .with(|event| event.response(console, status))
                                .await;
                            result
                        })
                        .await
                }
            });
            let mut http = http1::Builder::new();
            http.keep_alive(false);
            let _ = tokio::time::timeout(
                Duration::from_secs(120),
                http.serve_connection(TokioIo::new(socket), svc),
            )
            .await;
        });
    }
    drop(listener);
    // Each connection owns one permit until its response completes.
    let _drained = tokio::time::timeout(Duration::from_secs(8), slots.acquire_many(CONNECTIONS))
        .await
        .map_err(|_| "connections still active at shutdown deadline")??;
    Ok(())
}
