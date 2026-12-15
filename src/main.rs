mod console;
#[cfg(test)]
mod recovery;
mod store;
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = env::var("CUTIE_ACCESS_KEY")?;
    let secret = env::var("CUTIE_SECRET_KEY")?;
    if key.len() < 3
        || !key
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || b"-_".contains(&x))
        || secret.len() < 24
        || !secret.bytes().all(|x| x.is_ascii_graphic())
    {
        return Err(
            "Use an alphanumeric access key (3+) and a random printable ASCII secret (24+)".into(),
        );
    }
    let dir = env::var("CUTIE_DATA").unwrap_or_else(|_| "data".into());
    std::fs::create_dir_all(&dir)?;
    let db = store::Store::open(std::path::Path::new(&dir).join("cutie.db"))?;
    let auth = Arc::new(format!(
        "Basic {}",
        STANDARD.encode(format!("{key}:{secret}"))
    ));
    let mut builder = S3ServiceBuilder::new(db.clone());
    builder.set_auth(SimpleAuth::from_single(key, secret));
    let s3 = builder.build();
    let listener =
        TcpListener::bind(env::var("CUTIE_BIND").unwrap_or_else(|_| "127.0.0.1:9000".into()))
            .await?;
    println!(
        "Cutie Storage • HTTP {} • console /_cutie/",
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
        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(move |req: Request<Incoming>| {
                let (s3, db, auth) = (s3.clone(), db.clone(), auth.clone());
                async move {
                    if req.method() == "GET" && req.uri().path() == "/_cutie/" {
                        return Ok(console::render(req, db, &auth).await);
                    }
                    if req.method() == "GET" && req.uri().path() == "/_health" {
                        return Ok(Response::new(Body::from("ok".to_string())));
                    }
                    let mut req = req.map(Body::from);
                    req.body_mut().set_limit(Some(store::LIMIT as u64));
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
