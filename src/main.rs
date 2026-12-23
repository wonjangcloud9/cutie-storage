mod addressing;
mod admin;
mod audit;
mod audit_export;
mod console;
mod form_post;
#[cfg(test)]
mod fuzzing;
mod leftover;
#[cfg(test)]
mod recovery;
mod security;
mod signed_chunks;
mod store;
mod telemetry;
mod tls_diagnostics;
mod trace;
mod transport;
mod unknown_length;
mod webhooks;
trait Transport: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Transport for T {}
use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use s3s::{Body, auth::SimpleAuth, service::S3ServiceBuilder};
use std::{
    env,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::Semaphore};

// Optional liveness listener remains independent of S3 sockets, TLS handshakes
// and storage locks. It never dispatches credentials or object requests.
async fn health_listener() -> std::io::Result<Option<tokio::task::JoinHandle<()>>> {
    let Some(bind) = env::var_os("CUTIE_HEALTH_BIND") else {
        return Ok(None);
    };
    let addr: std::net::SocketAddr = bind
        .to_str()
        .and_then(|s| s.parse().ok())
        .filter(|a: &std::net::SocketAddr| a.ip().is_loopback())
        .ok_or_else(|| {
            std::io::Error::other("CUTIE_HEALTH_BIND requires a loopback IP and port")
        })?;
    let listener = TcpListener::bind(addr).await?;
    eprintln!("Health HTTP {}", listener.local_addr()?);
    Ok(Some(tokio::spawn(async move {
        let slots = Arc::new(Semaphore::new(8));
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                continue;
            };
            tokio::spawn(async move {
                let _permit = permit;
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let mut response = Response::new(Body::empty());
                    if req.method() == "GET" && req.uri().path() == "/_health" {
                        *response.body_mut() = Body::from("ok".to_string());
                    } else {
                        *response.status_mut() = hyper::StatusCode::NOT_FOUND;
                    }
                    Ok::<_, std::convert::Infallible>(response)
                });
                let mut http = http1::Builder::new();
                http.keep_alive(false);
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    http.serve_connection(TokioIo::new(socket), svc),
                )
                .await;
            });
        }
    })))
}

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

// Advisory exclusion is local to this data directory. It cannot fence a
// server using another copy of the same generation.
#[cfg(unix)]
fn lock_directory(
    dir: impl AsRef<std::path::Path>,
) -> Result<std::fs::File, Box<dyn std::error::Error>> {
    let guard = std::fs::File::open(dir)?;
    guard
        .try_lock()
        .map_err(|_| "cannot lock data directory for exclusive use")?;
    Ok(guard)
}

fn upload_bytes(name: &str, default: usize) -> Result<usize, String> {
    bounded_bytes(name, default, store::MAX_BODY)
}

fn bounded_bytes(name: &str, default: usize, max: usize) -> Result<usize, String> {
    let Some(raw) = env::var_os(name) else {
        return Ok(default);
    };
    let mib = 1024 * 1024;
    let max = max / mib;
    raw.to_str()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| (32..=max).contains(n))
        .map(|n| n * mib)
        .ok_or_else(|| format!("{name} must be an integer from 32 to {max}"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Return page buffers to the system when they are freed. glibc otherwise
    // raises this limit by itself and keeps them in the heap of each thread.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: mallopt only changes a setting of the allocator.
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 256 * 1024);
    }
    store::sealed_parts::kms::configure().await?;
    run(env::args_os().skip(1)).await
}

async fn recovery_key() -> Result<Option<security::DbKey>, Box<dyn std::error::Error>> {
    match env::var_os("CUTIE_SECURITY_FILE") {
        Some(p) => Ok(Some(security::offline_key(p.into()).await?)),
        None => Ok(None),
    }
}

async fn run(
    mut args: impl ExactSizeIterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = env::var("CUTIE_DATA").unwrap_or_else(|_| "data".into());
    let path = std::path::Path::new(&dir).join("cutie.db");
    let mut command = args.next();
    if command.as_deref() == Some(std::ffi::OsStr::new("--check-bucket-policy")) {
        use std::io::Read;
        if args.len() != 1 {
            return Err("expected --check-bucket-policy BUCKET < policy.json".into());
        }
        let bucket = args
            .next()
            .unwrap()
            .into_string()
            .map_err(|_| "invalid bucket")?;
        let mut policy = String::new();
        std::io::stdin().take(20481).read_to_string(&mut policy)?;
        if !store::validate_bucket_policy(&bucket, &policy) {
            return Err("unsupported or malformed SQLite bucket policy".into());
        }
        return Ok(());
    }
    if command.as_deref() == Some(std::ffi::OsStr::new("--stripe-router")) && args.len() == 0 {
        return store::stripe::router::serve().await;
    }
    if command.as_deref() == Some(std::ffi::OsStr::new("--stripe-node")) && args.len() == 0 {
        return store::stripe::network::serve().await;
    }
    let stripe = match env::var_os("CUTIE_ENGINE").as_deref().map(|s| s.to_str()) {
        None | Some(Some("sqlite")) => false,
        Some(Some("stripe-v1")) => true,
        _ => return Err("unknown CUTIE_ENGINE".into()),
    };
    if std::path::Path::new(&dir)
        .join("stripe-volume")
        .try_exists()?
    {
        return Err("a stripe volume cannot serve as a catalog or database".into());
    }
    if stripe {
        if path.try_exists()? || path.with_extension("snapshot").try_exists()? {
            return Err("stripe-v1 requires a separate directory and its own key profile".into());
        }
        if command.as_deref() == Some(std::ffi::OsStr::new("--import-stripe-bucket")) {
            if args.len() != 3 {
                return Err("expected SOURCE_DIRECTORY SOURCE_PROFILE BUCKET".into());
            }
            return store::stripe::Engine::import(
                &dir,
                args.next().unwrap().into(),
                args.next().unwrap().into(),
                args.next()
                    .unwrap()
                    .into_string()
                    .map_err(|_| "invalid bucket name")?,
            )
            .await;
        }
        if command.as_deref() == Some(std::ffi::OsStr::new("--stripe-report")) && args.len() == 1 {
            let key = recovery_key()
                .await?
                .ok_or("destination security profile required")?;
            return store::stripe::Engine::report(
                &dir,
                &key,
                &args
                    .next()
                    .unwrap()
                    .into_string()
                    .map_err(|_| "invalid bucket")?,
            );
        }
        if let Some(arg) = command.as_ref() {
            if args.len() != 0 {
                return Err("unexpected arguments".into());
            }
            let key = recovery_key().await?.ok_or("security profile required")?;
            return store::stripe::Engine::maintenance(&dir, &key, arg);
        }
    } else if std::path::Path::new(&dir).join("stripe-v1").try_exists()?
        || env::var_os("CUTIE_VOLUMES").is_some()
        || env::var_os("CUTIE_ETCD_ENDPOINTS").is_some()
        || env::var_os("CUTIE_STRIPE_NODES").is_some()
    {
        return Err("stripe-v1 directory or volumes require CUTIE_ENGINE=stripe-v1".into());
    }
    if command.as_deref() == Some(std::ffi::OsStr::new("--check-recovery")) {
        return security::recovery_space::report(&path, &args.collect::<Vec<_>>());
    }
    let archive = if command.as_deref() == Some(std::ffi::OsStr::new("--serve-snapshot")) {
        if env::var_os("CUTIE_SECURITY_FILE").is_none() || args.len() != 1 {
            return Err("expected security profile and --serve-snapshot SHA256".into());
        }
        command = None;
        let digest = args
            .next()
            .unwrap()
            .into_string()
            .map_err(|_| "invalid SHA256")?;
        if digest.len() != 64 || !digest.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("invalid snapshot SHA256".into());
        }
        Some(digest.to_ascii_lowercase())
    } else {
        None
    };
    let read_only = archive.is_some();
    // Recovery workers need the DB key, never admin credentials or the TLS private key.
    if let Some(arg) = command.as_deref() {
        if let Some(action) = security::sealed_version::Action::parse(arg) {
            return action.run(&path, args.collect()).await;
        }
        if arg == "--snapshot-gap" {
            if args.len() != 3 {
                return Err("expected --snapshot-gap BASE_DB BASE_SHA256 NEW_SHA256".into());
            }
            let base = std::path::PathBuf::from(args.next().unwrap());
            let old = args.next().unwrap();
            let new = args.next().unwrap();
            let key = recovery_key().await?.ok_or("security profile required")?;
            return security::snapshot_gap(
                &base,
                old.to_str().ok_or("invalid SHA256")?,
                &path,
                new.to_str().ok_or("invalid SHA256")?,
                &key,
            );
        }
        if arg == "--snapshot" || arg == "--restore-snapshot" {
            if args.len() != 2 && !(arg == "--snapshot" && args.len() == 4) {
                return Err("expected --snapshot SOURCE_DB SOURCE_PROFILE [BASE_DB SHA256] or --restore-snapshot SNAPSHOT_DB SHA256".into());
            }
            let source = std::path::PathBuf::from(args.next().unwrap());
            let extra = args.next().unwrap();
            if arg == "--snapshot" {
                let parent = args.next().map(std::path::PathBuf::from);
                let digest = args.next();
                let base = match (parent.as_deref(), digest.as_deref()) {
                    (Some(p), Some(h)) => Some((p, h.to_str().ok_or("invalid SHA256")?)),
                    _ => None,
                };
                security::recovery_space::check(
                    &path,
                    if base.is_some() {
                        "incremental"
                    } else {
                        "snapshot"
                    },
                    &source,
                    parent.as_deref(),
                )?;
                let key = recovery_key().await?.ok_or("security profile required")?;
                let previous = security::offline_key(extra.into()).await?;
                return security::snapshot::create(&source, &previous, &path, &key, base);
            }
            security::recovery_space::check(&path, "restore", &source, None)?;
            let key = recovery_key().await?.ok_or("security profile required")?;
            return security::snapshot::restore(
                &source,
                extra.to_str().ok_or("invalid SHA256")?,
                &path,
                &key,
            );
        }
        if arg == "--check-replay" {
            let name = args
                .next()
                .and_then(|n| n.into_string().ok())
                .filter(|_| args.len() == 0)
                .ok_or("expected --check-replay BUCKET < plan.json")?;
            let profile = security::Profile::load(
                env::var_os("CUTIE_SECURITY_FILE")
                    .ok_or("security profile required")?
                    .into(),
            )?;
            let key = profile.key().await?;
            return store::capacity::replay::check(
                &path,
                &key,
                &profile,
                &name,
                upload_bytes("CUTIE_PUT_MIB", store::LIMIT)?,
                upload_bytes(
                    "CUTIE_MULTIPART_MIB",
                    store::DEFAULT_MULTIPART_MIB as usize * 1024 * 1024,
                )?,
            );
        }
        if arg == "--check-write" || arg == "--check-evidence" {
            let usage = "expected --check-write or --check-evidence BUCKET BYTES";
            let name = args
                .next()
                .and_then(|n| n.into_string().ok())
                .ok_or(usage)?;
            let bytes = args
                .next()
                .and_then(|v| v.to_str()?.parse().ok())
                .filter(|_| args.len() == 0)
                .ok_or(usage)?;
            if arg == "--check-evidence" {
                if !(1..=8 * 1024 * 1024).contains(&bytes) {
                    return Err("expected evidence size from 1 to 8388608 bytes".into());
                }
                let profile = security::Profile::load(
                    env::var_os("CUTIE_SECURITY_FILE")
                        .ok_or("security profile required")?
                        .into(),
                )?;
                let key = profile.key().await?;
                return store::capacity::check_write(
                    &path,
                    Some(&key),
                    &name,
                    bytes,
                    Some(security::EvidencePublisher(profile.evidence_limits)),
                );
            }
            let db_key = recovery_key().await?;
            return store::capacity::check_write(&path, db_key.as_ref(), &name, bytes, None);
        }
        if arg == "--check-all" {
            if args.len() != 0 {
                return Err("expected --check-all without arguments".into());
            }
            let db_key = recovery_key().await?;
            return store::bodies::all(&path, db_key.as_ref());
        }
        if arg == "--check-versioning"
            || arg == "--check-parts"
            || arg == "--check-bodies"
            || arg == "--check-encryption"
        {
            let name = args
                .next()
                .ok_or("expected a bucket name")?
                .into_string()
                .map_err(|_| "invalid bucket")?;
            let db_key = recovery_key().await?;
            if arg == "--check-encryption" {
                let require = match args.next() {
                    None => false,
                    Some(flag) if flag == "--require-explicit-uploads" && args.len() == 0 => true,
                    _ => {
                        return Err(
                            "expected --check-encryption BUCKET [--require-explicit-uploads]"
                                .into(),
                        );
                    }
                };
                return store::bodies::encryption(&path, db_key.as_ref(), &name, require);
            }
            if arg == "--check-bodies" {
                if args.len() != 0 {
                    return Err("expected --check-bodies BUCKET".into());
                }
                return store::bodies::report(&path, db_key.as_ref(), &name);
            }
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
        let bodies = arg == "--verify-body-rotation" || arg == "--rotate-body-keys";
        let verify_rotation = arg == "--verify-part-rotation" || arg == "--verify-body-rotation";
        let rotate_material = bodies || arg == "--rotate-part-keys" || verify_rotation;
        if (rotate_material || arg == "--rotate-key") && args.len() != 2 {
            return Err(
                "expected --rotate-key, --rotate-part-keys, --verify-part-rotation, --rotate-body-keys or --verify-body-rotation SOURCE_DB SOURCE_PROFILE".into(),
            );
        }
        if (!rotate_material
            && arg != "--rotate-key"
            && arg != "--repack-copy"
            && arg != "--encrypt-copy"
            && arg != "--encrypt-legacy-copy"
            && arg != "--verify-copy")
            || !(1..=2).contains(&args.len())
        {
            return Err(
                "expected --encrypt-copy, --encrypt-legacy-copy, --repack-copy or --verify-copy SOURCE_DB [SOURCE_PROFILE], or --rotate-key SOURCE_DB SOURCE_PROFILE".into(),
            );
        }
        let source = std::path::PathBuf::from(args.next().unwrap());
        if !verify_rotation && arg != "--verify-copy" {
            let operation = if rotate_material || arg == "--repack-copy" {
                "repack"
            } else {
                "encrypt"
            };
            security::recovery_space::check(&path, operation, &source, None)?;
        }
        let db_key = recovery_key().await?;
        let previous = match args.next() {
            Some(p) => Some(security::offline_key(p.into()).await?),
            None => None,
        };
        if verify_rotation {
            return security::verify_key_rotation(bodies, &source, previous, &path, db_key);
        }
        if arg == "--verify-copy" {
            return security::verify_copy(&source, previous.as_ref(), &path, db_key.as_ref());
        }
        let target_key = db_key.ok_or("security profile required")?;
        std::fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        let _lock = lock_directory(&dir)?;
        let copy = if bodies {
            security::rotate_body_keys
        } else if rotate_material {
            security::rotate_part_keys
        } else if arg == "--rotate-key" {
            security::rotate_key
        } else if arg == "--encrypt-legacy-copy" {
            security::encrypt_legacy_copy
        } else if arg == "--repack-copy" {
            security::repack_copy
        } else {
            security::encrypt_copy
        };
        return copy(&source, previous, &path, target_key);
    }
    let mut profile = env::var_os("CUTIE_SECURITY_FILE")
        .map(|p| security::Profile::load(p.into()))
        .transpose()?;
    let reserve = if !read_only {
        store::capacity::Reserve::configured()?
    } else {
        store::capacity::Reserve::default()
    };
    let guard = match &mut profile {
        Some(p) if !read_only && !stripe => p.claim_writer(&path)?,
        _ => None,
    };
    if stripe
        && (guard.is_some()
            || !profile
                .as_ref()
                .is_some_and(security::Profile::stripe_compatible)
            || [
                "CUTIE_LARGE_WRITES",
                "CUTIE_RESERVE_MIB",
                "CUTIE_MULTIPART_MIB",
            ]
            .iter()
            .any(|v| env::var_os(v).is_some()))
    {
        return Err(
            "stripe-v1 requires a compatible profile without legacy policies or limits".into(),
        );
    }
    let key = env::var("CUTIE_ACCESS_KEY")?;
    let secret = env::var("CUTIE_SECRET_KEY")?;
    if !valid_credentials(&key, &secret) {
        return Err("invalid admin credentials".into());
    }
    let tls_reload = security::reload::period()?;
    let (tls, certificates) = match profile.as_ref().map(security::Profile::tls).transpose()? {
        Some((acceptor, certificates)) => (Some(acceptor), Some(certificates)),
        None => (None, None),
    };
    // Rotated certificate files take effect on the next check; open connections keep theirs.
    if let Some(certificates) = certificates.filter(|_| tls_reload > 0) {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(tls_reload));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let c = certificates.clone();
                let _ = tokio::task::spawn_blocking(move || c.refresh()).await;
            }
        });
    }
    let db_key = match &profile {
        Some(p) => Some(p.key().await?),
        None => None,
    };
    let domain = addressing::Domain::configured()?;
    if !read_only {
        std::fs::create_dir_all(&dir)?;
    }
    #[cfg(unix)]
    let _lock = lock_directory(&dir)?;
    if !read_only && path.with_extension("snapshot").try_exists()? {
        return Err("archive directory cannot serve traffic, use --restore-snapshot".into());
    }
    if path.with_extension("encrypting").try_exists()? {
        return Err("unfinished encrypted copy in data directory".into());
    }
    let audit = audit::Sink::new(
        profile.as_ref().and_then(|p| p.audit_socket.as_deref()),
        profile.as_ref().and_then(|p| p.audit_ack_timeout_ms),
    )
    .await?;
    let metrics_token = profile
        .as_ref()
        .map(security::Profile::metrics_token)
        .transpose()?
        .flatten();
    let auth = Arc::new(format!(
        "Basic {}",
        STANDARD.encode(format!("{key}:{secret}"))
    ));
    let browser_post = (profile.is_none() && env::var("CUTIE_LEGACY_POST").as_deref() == Ok("1"))
        .then(|| Arc::new(form_post::Browser::new(&key, &secret)));
    let admin_key = key.clone();
    let mut keys = SimpleAuth::from_single(key.clone(), secret);
    let policy = profile
        .map(|p| p.policy(key, &mut keys, archive.clone()))
        .transpose()?;
    let target = env::var_os("CUTIE_INVENTORY_BUCKET")
        .map(|v| v.into_string().map_err(|_| "invalid inventory bucket"))
        .transpose()?;
    if let Some(name) = &target
        && (!s3s::path::check_bucket_name(name) || policy.as_ref().is_some_and(|p| p.shared(name)))
    {
        return Err("expected an administrator-only inventory destination".into());
    }
    let accounts = policy.as_ref().map(|p| p.accounts());
    if let (Some(accounts), Some(name)) = (&accounts, &target) {
        accounts.forbid(name);
    }
    let largest = if stripe {
        store::MAX_STRIPE_BODY
    } else {
        store::MAX_BODY
    };
    let put_limit = bounded_bytes("CUTIE_PUT_MIB", store::LIMIT, largest)?;
    let part_limit = bounded_bytes("CUTIE_PART_MIB", store::LIMIT, largest)?;
    let copy_part_limit = bounded_bytes("CUTIE_COPY_PART_MIB", part_limit, largest)?;
    let multipart_limit = upload_bytes(
        "CUTIE_MULTIPART_MIB",
        store::DEFAULT_MULTIPART_MIB as usize * 1024 * 1024,
    )?;
    let (db, mut builder, cors, stripe_engine): (_, _, Arc<dyn store::cors::Rules>, _) = if stripe {
        let mut engine = store::stripe::Engine::open(
            &dir,
            db_key.as_ref().ok_or("missing key")?,
            put_limit,
            part_limit,
        )?;
        engine.inventory_target = target.clone().map(Into::into);
        engine.start_inventory(audit.clone())?;
        if !read_only {
            engine.start_lifecycle(audit.clone())?;
        }
        engine.start_gc()?;
        engine.start_repair()?;
        let mut builder = S3ServiceBuilder::new(engine.clone());
        builder.set_route(store::part::Route::stripe(engine.clone(), policy.as_ref()));
        (None, builder, Arc::new(engine.clone()), Some(engine))
    } else {
        let mut db = if let Some(expected) = archive {
            let db_key = db_key.ok_or("security profile required")?;
            // Resolve platform aliases such as macOS /var before SQLite NOFOLLOW.
            let path = std::path::Path::new(&dir).canonicalize()?.join("cutie.db");
            security::snapshot::validate_archive(&path, &db_key, &expected)?;
            eprintln!("Read-only snapshot {expected}");
            store::Store::archive(path, db_key)?
        } else {
            if let Some(guard) = guard {
                guard
                    .promote(&path, db_key.as_ref().ok_or("writer requires encryption")?)
                    .await?;
            }
            store::Store::open(path, db_key)?
        };
        db.reserve = reserve;
        db.part_limit = part_limit;
        db.copy_part_limit = copy_part_limit;
        db.put_limit = put_limit;
        db.multipart_limit = multipart_limit as i64;
        db.inventory_target = target.map(Into::into);
        let builder = S3ServiceBuilder::new(db.clone());
        (Some(db.clone()), builder, Arc::new(db), None)
    };
    if let (Some(store), Some(accounts)) = (&db, &accounts) {
        let records = store
            .runtime_users()
            .await
            .map_err(|e| format!("loading runtime users: {}", e.code().as_str()))?;
        accounts.load(records)?;
    }
    if let (Some(store), Some(policy)) = (&db, &policy) {
        let saved = store
            .sts_sessions()
            .await
            .map_err(|e| format!("loading STS sessions: {}", e.code().as_str()))?;
        let restored = policy.restore_sessions(saved, (!read_only).then(|| store.clone()))?;
        if restored > 0 {
            eprintln!("restored {restored} STS sessions");
        }
    }
    if let Some(value) = env::var_os("CUTIE_STRIPE_STS") {
        if value != "1" {
            return Err("CUTIE_STRIPE_STS must be 1 or unset".into());
        }
        let engine = stripe_engine
            .as_ref()
            .ok_or("CUTIE_STRIPE_STS requires stripe-v1")?;
        policy
            .as_ref()
            .ok_or("stripe STS requires a security profile")?
            .enable_stripe_sessions(engine.clone())
            .await?;
    }
    // Keep every x-amz-copy-source* header inside SigV4, including presigned URLs.
    let mut config = s3s::config::S3Config::default();
    config.enable_sig_v2 = false;
    config.sig_v4_allowed_services = vec!["s3".into()];
    config.unsigned_amz_header_allowlist.clear();
    builder.set_config(Arc::new(unknown_length::Config::new(config)));
    if let Some(d) = &domain {
        builder.set_host(d.clone());
    }
    let (keys, sts) = security::sts::build(keys, policy.as_ref());
    store::compat::users::vault::configure(
        db.as_ref(),
        stripe_engine.clone(),
        accounts.clone(),
        read_only,
    )
    .await?;
    let iam = if policy.is_none() || store::compat::users::vault::production() {
        security::sts::iam::build(keys.clone(), admin_key.clone(), db.clone())?
    } else {
        None
    };
    builder.set_auth(keys);
    if let Some(db) = &db {
        builder.set_route(store::part::Route::new(db.clone(), policy.as_ref()));
    }
    if let Some(policy) = policy {
        builder.set_access(policy);
    } else {
        builder.set_access(security::DevelopmentAccess);
    }
    let guest = if tls.is_none() {
        store::compat::Guest::build(db.as_ref(), &admin_key)?
    } else {
        None
    };
    let s3 = builder.build();
    let limits = transport::Limits::configured(stripe)?;
    store::validate_wal_limit()?;
    let sweep = store::sweep_period()?;
    let scrub = store::scrub_rate()?;
    let hooks = webhooks::configured().map_err(|e| e.to_string())?;
    if audit_export::configure().map_err(|e| e.to_string())? {
        if tls.is_none() {
            return Err("CUTIE_AUDIT_WEBHOOK needs CUTIE_SECURITY_FILE: only the TLS server audits requests".into());
        }
        eprintln!("delivering audit records to CUTIE_AUDIT_WEBHOOK");
    }
    if trace::configure().map_err(|e| e.to_string())? {
        eprintln!("exporting request spans over OTLP");
    }
    let listener =
        TcpListener::bind(env::var("CUTIE_BIND").unwrap_or_else(|_| "127.0.0.1:9000".into()))
            .await?;
    if (store::compat::public_enabled() || browser_post.is_some())
        && (tls.is_some() || !listener.local_addr()?.ip().is_loopback())
    {
        return Err(
            "Legacy POST and compatibility ACLs require a loopback development store".into(),
        );
    }
    // Plain HTTP carries the administrator secret to the console in Basic
    // credentials and stores an unencrypted database. Off loopback it is opt-in.
    if tls.is_none()
        && !listener.local_addr()?.ip().is_loopback()
        && env::var("CUTIE_INSECURE_HTTP").as_deref() != Ok("1")
    {
        return Err(
            "plain HTTP on a non-loopback address requires CUTIE_SECURITY_FILE for TLS, or CUTIE_INSECURE_HTTP=1 behind a trusted proxy or loopback port mapping"
                .into(),
        );
    }
    store::external_tier::start(db.as_ref(), listener.local_addr()?.port(), sweep, read_only)?;
    let health_task = health_listener().await?;
    println!(
        "Cutie Storage • {} {} • console /_cutie/",
        if tls.is_some() { "HTTPS" } else { "HTTP" },
        listener.local_addr()?
    );
    let tls_totals = (tls.is_some() && env::var("CUTIE_TLS_DIAGNOSTICS").as_deref() == Ok("1"))
        .then(|| Arc::new(tls_diagnostics::Totals::default()));
    let slots = Arc::new(Semaphore::new(limits.connections));
    let reads = Arc::new(Semaphore::new(limits.reads));
    let writes = Arc::new(Semaphore::new(limits.writes));
    let control = Arc::new(Semaphore::new(limits.control));
    telemetry::watch([
        ("read", limits.reads, reads.clone()),
        ("write", limits.writes, writes.clone()),
        ("control", limits.control, control.clone()),
    ]);
    let peers = transport::Peers::default();
    // Idle keep-alive sockets close at shutdown. A request in flight finishes first.
    let (closing, _) = tokio::sync::watch::channel(false);
    let (halt, mut stopping) = tokio::sync::oneshot::channel::<()>();
    if !hooks.is_empty() && (db.is_none() || read_only) {
        return Err("CUTIE_WEBHOOKS_FILE needs the default engine on a writable server".into());
    }
    let relays: Vec<_> = db
        .iter()
        .flat_map(|store| {
            hooks
                .iter()
                .map(|t| tokio::spawn(t.clone().relay(store.clone())))
        })
        .collect();
    // The scrub only reads, so it also runs on a read-only server.
    let scrubber = db.clone().filter(|_| scrub > 0).map(|store| {
        tokio::spawn(async move {
            let per_tick = (scrub as u128 * store::SCRUB_TICK.as_millis() / 60_000) as i64;
            let mut tick = tokio::time::interval(store::SCRUB_TICK);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                if let Err(e) = store.scrub_tick(per_tick).await {
                    eprintln!("scrub failed: {}", e.code().as_str());
                }
            }
        })
    });
    let worker_db = db.clone();
    let worker_audit = audit.clone();
    let worker = tokio::spawn(async move {
        let Some(worker_db) = worker_db else { return };
        if read_only {
            return;
        }
        let mut tick = tokio::time::interval(sweep);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut inventory = tokio::time::interval(Duration::from_secs(5));
        inventory.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _=&mut stopping=>break,
                _=inventory.tick()=>if let Err(e)=worker_db.inventory_tick(&worker_audit).await{
                    eprintln!("scheduled report failed: {}",e.code().as_str());
                },
                _=tick.tick()=>if let Err(e)=worker_db.sweep(&worker_audit).await{
                    eprintln!("lifecycle sweep failed: {e}");
                },
            }
        }
    });
    let (log_queue, log_worker) = db
        .as_ref()
        .map(store::Store::start_access_logs)
        .or_else(|| {
            stripe_engine
                .as_ref()
                .map(store::stripe::Engine::start_access_logs)
        })
        .unzip();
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
        // Refuse before the TLS handshake. The slot and socket return at once.
        let Some(ticket) = socket
            .peer_addr()
            .ok()
            .and_then(|peer| peers.enter(peer.ip(), limits.per_address))
        else {
            continue;
        };
        let mut closed = closing.subscribe();
        let (queue, idle, head) = (limits.queue, limits.idle, limits.head);
        let age = limits.age;
        let stripe_engine = stripe_engine.clone();
        let cors = cors.clone();
        let browser_post = browser_post.clone();
        let iam = iam.clone();
        let guest = guest.clone();
        let (s3, sts, db, auth) = (s3.clone(), sts.clone(), db.clone(), auth.clone());
        let accounts = accounts.clone();
        let (reads, writes, control) = (reads.clone(), writes.clone(), control.clone());
        let log_queue = log_queue.clone();
        let tls = tls.clone();
        let domain = domain.clone();
        let metrics_token = metrics_token.clone();
        let diagnostics = tls_totals.clone();
        let audit = audit.clone();
        tokio::spawn(async move {
            let (_permit, _ticket) = (permit, ticket);
            let peer = socket.peer_addr().ok();
            let secure = tls.is_some();
            let (socket, tls_group): (Box<dyn Transport>, _) = if let Some(acceptor) = tls {
                let stream =
                    match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(socket))
                        .await
                    {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(error)) => {
                            if let Some(totals) = diagnostics {
                                totals.reject(&error);
                            }
                            return;
                        }
                        Err(_) => {
                            if let Some(totals) = diagnostics {
                                totals.timeout();
                            }
                            return;
                        }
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
            let (opened, lifetime) = (Instant::now(), age.map(transport::lifetime));
            let unread = leftover::Unread::default();
            let ending = unread.clone();
            let pulse = transport::Pulse::default();
            let leaving = closed.clone();
            let svc = service_fn(move |req: Request<Incoming>| {
                let ending = ending.clone();
                let leaving = leaving.clone();
                let on_demand = req.headers().contains_key(hyper::header::EXPECT);
                let left = leftover::Leftover::new(req.body(), on_demand);
                let mut req = req.map(|body| transport::Timed::new(body, idle, left.clone()));
                let addressed = domain.as_ref().map_or(Ok(false), |d| d.classify(&mut req));
                let log_queue = log_queue.clone();
                let pool = match *req.method() {
                    // Downloads that fill their slots must not hide it from a scraper.
                    hyper::Method::GET if req.uri().path() == "/_cutie/metrics" => control.clone(),
                    hyper::Method::GET => reads.clone(),
                    hyper::Method::PUT | hyper::Method::POST => writes.clone(),
                    _ => control.clone(),
                };
                let stripe_engine = stripe_engine.clone();
                let cors = cors.clone();
                let browser_post = browser_post.clone();
                let iam = iam.clone();
                let guest = guest.clone();
                let (s3, sts, db, auth) = (s3.clone(), sts.clone(), db.clone(), auth.clone());
                let accounts = accounts.clone();
                let audit = audit.clone();
                let metrics_token = metrics_token.clone();
                let served = async move {
                    let Ok(virtual_bucket) = addressed else {
                        let mut response = Response::new(Body::from(
                            "<Error><Code>InvalidRequest</Code></Error>".to_owned(),
                        ));
                        *response.status_mut() = hyper::StatusCode::BAD_REQUEST;
                        return Ok(response);
                    };
                    let console = !virtual_bucket
                        && req.method() == "GET"
                        && matches!(
                            req.uri().path(),
                            "/_cutie/" | "/_cutie/files" | "/_cutie/metrics"
                        );
                    let ready =
                        !virtual_bucket && req.method() == "GET" && req.uri().path() == "/_ready";
                    let health = ready
                        || !virtual_bucket
                            && req.method() == "GET"
                            && req.uri().path() == "/_health";
                    let admin_api =
                        !virtual_bucket && req.uri().path().starts_with("/_cutie/admin/");
                    // Admin requests are audited as console events.
                    let console = console || admin_api;
                    let trace = trace::Context::from_headers(req.headers());
                    let method = req.method().to_string();
                    let serve = async move {
                        let permit = if health {
                            None
                        } else {
                            let Some(permit) = transport::admit(&pool, queue).await else {
                                telemetry::slowdown();
                                let mut result = Response::new(Body::from("<Error><Code>SlowDown</Code><Message>Retry later</Message></Error>".to_string()));
                                *result.status_mut() = hyper::StatusCode::SERVICE_UNAVAILABLE;
                                result.headers_mut().insert(
                                    "retry-after",
                                    hyper::header::HeaderValue::from_static("1"),
                                );
                                result.headers_mut().insert(
                                    "content-type",
                                    hyper::header::HeaderValue::from_static("application/xml"),
                                );
                                return Ok(result);
                            };
                            Some(permit)
                        };
                        let mut result = async move {
                            if admin_api {
                                return Ok(admin::handle(req, db, accounts, &auth, read_only).await);
                            }
                            if console {
                                return Ok(console::render(
                                    req,
                                    db,
                                    stripe_engine,
                                    &auth,
                                    metrics_token.as_deref(),
                                    read_only,
                                )
                                .await);
                            }
                            if ready
                                && let Some(engine) = &stripe_engine
                                && !engine.ready().await
                            {
                                let mut response =
                                    Response::new(Body::from("unavailable".to_string()));
                                *response.status_mut() = hyper::StatusCode::SERVICE_UNAVAILABLE;
                                return Ok(response);
                            }
                            if health {
                                return Ok(Response::new(Body::from("ok".to_string())));
                            }
                            let browser = store::cors::BrowserRequest::parse(&req);
                            if req.method() == "OPTIONS" {
                                return Ok(store::cors::preflight(cors.as_ref(), browser).await);
                            }
                            let mut req = if req
                                .headers()
                                .get("x-amz-content-sha256")
                                .is_some_and(|v| v == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
                            {
                                req.map(signed_chunks::wrap)
                            } else {
                                req.map(Body::http_body_unsync)
                            };
                            let overhead = if req.method() == "PUT" {
                                store::representation::fold_transport(req.headers_mut());
                                store::representation::framing(
                                    req.headers(),
                                    put_limit.max(part_limit),
                                )
                            } else {
                                0
                            };
                            // Each handler independently caps the decoded payload.
                            let wire_limit = if req.method() == "PUT" {
                                put_limit.max(part_limit)
                            } else {
                                store::LIMIT
                            };
                            req.body_mut()
                                .set_limit(Some((wire_limit + overhead) as u64));
                            if !virtual_bucket
                                && req.method() == "POST"
                                && let (Some(post), Some(db)) = (&browser_post, &db)
                                && let Some(boundary) = req
                                    .headers()
                                    .get("content-type")
                                    .and_then(|v| v.to_str().ok())
                                    .and_then(|s| s.strip_prefix("multipart/form-data; boundary="))
                                    .map(str::to_owned)
                            {
                                let original = req.body_mut().store_all_limited(store::LIMIT).await;
                                if let Ok(raw) = original
                                    && form_post::legacy(&raw)
                                {
                                    return Ok(post
                                        .handle(db, &mut req, &boundary)
                                        .await
                                        .unwrap_or_else(|status| {
                                            let code = match status.as_u16() {
                                                403 => "AccessDenied",
                                                404 => "NoSuchBucket",
                                                500.. => "InternalError",
                                                _ => "InvalidRequest",
                                            };
                                            Response::builder()
                                                .status(status)
                                                .header("content-type", "application/xml")
                                                .body(Body::from(format!(
                                                    "<Error><Code>{code}</Code></Error>"
                                                )))
                                                .unwrap()
                                        }));
                                }
                            }
                            // Preserve exact XML bytes before s3s consumes the body.
                            let has_query = |key: &str| {
                                req.uri().query().is_some_and(|q| {
                                    q.split('&').any(|arg| arg.split('=').next() == Some(key))
                                })
                            };
                            let xml_limit = if (req.headers().contains_key("x-amz-account-id")
                                && req.uri().path().starts_with("/v20180820/"))
                                || (req.method() == "POST"
                                    && (has_query("restore") || has_query("select")))
                            {
                                Some(64 * 1024)
                            } else if req.method() == "POST" && has_query("delete") {
                                Some(8 * 1024 * 1024)
                            } else if (req.method() == "POST"
                                && (has_query("metadataConfiguration")
                                    || has_query("metadataTable")))
                                || (req.method() == "PUT"
                                    && (has_query("tagging")
                                        || has_query("acl")
                                        || has_query("legal-hold")
                                        || has_query("retention")
                                        || has_query("encryption")
                                        || ([
                                            "metadataInventoryTable",
                                            "metadataAnnotationTable",
                                            "metadataJournalTable",
                                            "website",
                                            "abac",
                                            "cors",
                                            "accelerate",
                                            "requestPayment",
                                            "default-storage-class",
                                            "inventory",
                                            "intelligent-tiering",
                                            "analytics",
                                            "metrics",
                                            "replication",
                                            "object-lock",
                                            "versioning",
                                            "ownershipControls",
                                            "publicAccessBlock",
                                            "policy",
                                            "lifecycle",
                                            "logging",
                                            "notification",
                                        ]
                                        .iter()
                                        .any(|q| has_query(q))
                                            && if virtual_bucket {
                                                req.uri().path() == "/"
                                            } else {
                                                !req.uri().path().trim_matches('/').contains('/')
                                            })))
                            {
                                Some(64 * 1024)
                            } else {
                                None
                            };
                            if let Some(limit) = xml_limit {
                                let Ok(bytes) = req.body_mut().store_all_limited(limit).await
                                else {
                                    let mut response = Response::new(Body::empty());
                                    *response.status_mut() = hyper::StatusCode::BAD_REQUEST;
                                    return Ok(response);
                                };
                                req.extensions_mut().insert(store::XmlBody(bytes));
                            }
                            // SigV4 sorts repeated parameters by encoded value. The
                            // dispatcher only sorts by name. UntagResource is set-based.
                            if req.method() == "DELETE"
                                && req.headers().contains_key("x-amz-account-id")
                                && req.uri().path().starts_with("/v20180820/tags/")
                                && let Some(q) = req.uri().query()
                                && q.split('&').all(|s| s.starts_with("tagKeys="))
                            {
                                let mut keys: Vec<_> = q.split('&').collect();
                                keys.sort_unstable();
                                let mut parts = req.uri().clone().into_parts();
                                parts.path_and_query = Some(
                                    format!("{}?{}", req.uri().path(), keys.join("&"))
                                        .parse()
                                        .expect("reordered URI"),
                                );
                                *req.uri_mut() =
                                    hyper::Uri::from_parts(parts).expect("same URI parts");
                            }
                            if !virtual_bucket
                                && req.method() == "POST"
                                && req.uri().path() == "/"
                                && (!secure
                                    || req
                                        .headers()
                                        .get("authorization")
                                        .and_then(|v| v.to_str().ok())
                                        .is_some_and(|h| h.contains("/iam/aws4_request")))
                                && let Some(iam) = iam
                            {
                                req.body_mut()
                                    .set_limit(Some(security::sts::MAX_BODY as u64));
                                return security::sts::iam::call(&iam, req)
                                    .await
                                    .map(security::sts::query_response);
                            }
                            if !virtual_bucket
                                && req.method() == "POST"
                                && req.uri().path() == "/"
                                && let Some(sts) = sts
                            {
                                req.body_mut()
                                    .set_limit(Some(security::sts::MAX_BODY as u64));
                                return sts.call(req).await.map(security::sts::query_response);
                            }
                            if store::compat::public_enabled()
                                && let Some(addr) = peer
                            {
                                req.extensions_mut()
                                    .insert(store::compat::Peer(addr.ip(), None));
                            }
                            let probe = db.as_ref().and_then(store::Store::probe).or_else(|| {
                                stripe_engine.as_ref().map(store::stripe::Engine::probe)
                            });
                            if let Some(tracker) = &probe {
                                req.extensions_mut().insert(tracker.clone());
                            }
                            let service = guest
                                .as_ref()
                                .filter(|v| v.matches(req.headers()))
                                .map_or(&s3, |g| &g.service);
                            let mut response =
                                unknown_length::dispatch(service, req, secure, virtual_bucket)
                                    .await?;
                            if response
                                .headers_mut()
                                .remove(store::CREATE_CONFLICT)
                                .is_some()
                                && response.status() == hyper::StatusCode::PRECONDITION_FAILED
                            {
                                // s3fs uses Condition to distinguish FileExistsError from invalid input.
                                response.headers_mut().remove(hyper::header::CONTENT_LENGTH);
                                *response.body_mut() = Body::from(
                                    concat!(
                                        "<Error><Code>PreconditionFailed</Code>",
                                        "<Message>The destination already exists.</Message>",
                                        "<Condition>If-None-Match</Condition></Error>"
                                    )
                                    .to_owned(),
                                );
                            }
                            if let (Some(tracker), Some(log_queue)) = (probe, log_queue) {
                                if store::access_log::ceph::enabled()
                                    && let Some(db) = &db
                                {
                                    tracker.submit_batch(db, response.status().as_u16()).await;
                                } else {
                                    tracker.submit(&log_queue, response.status().as_u16());
                                }
                            }
                            store::cors::apply(cors.as_ref(), browser, response.headers_mut())
                                .await;
                            // Uploaded HTML must never execute in the console's origin.
                            response.headers_mut().insert(
                                "content-security-policy",
                                hyper::header::HeaderValue::from_static(
                                    "sandbox; default-src 'none'",
                                ),
                            );
                            response.headers_mut().insert(
                                "x-content-type-options",
                                hyper::header::HeaderValue::from_static("nosniff"),
                            );
                            Ok::<_, s3s::HttpError>(response)
                        }
                        .await;
                        // A streamed body keeps its slot until the last byte. An idle
                        // keep-alive socket holds none.
                        if let (Ok(response), Some(permit)) = (&mut result, permit) {
                            transport::hold(response, permit);
                        }
                        result
                    };
                    let stamp = move |response: &mut Response<Body>, id: &str| {
                        if let Ok(value) = hyper::header::HeaderValue::from_str(id) {
                            response.headers_mut().insert("x-amz-request-id", value);
                            if (response.status().is_client_error()
                                || response.status().is_server_error())
                                && let Some(bytes) = response.body().bytes()
                                && let Ok(xml) = std::str::from_utf8(&bytes)
                                && let Some(prefix) = xml.trim_end().strip_suffix("</Error>")
                                && prefix.contains("<Error>")
                                && !prefix.contains("<RequestId>")
                            {
                                *response.body_mut() = Body::from(format!(
                                    "{prefix}<RequestId>{id}</RequestId></Error>"
                                ));
                                response.headers_mut().remove(hyper::header::CONTENT_LENGTH);
                            }
                        }
                        if let Ok(value) =
                            hyper::header::HeaderValue::from_str(&trace.traceparent())
                        {
                            response.headers_mut().insert("traceparent", value);
                        }
                    };
                    // Console, admin and health requests are not S3 operations.
                    let serve = async move {
                        if health || console {
                            serve.await
                        } else {
                            telemetry::measure(serve, trace, method).await
                        }
                    };
                    if !secure || health {
                        let mut result = serve.await;
                        if let Ok(response) = &mut result {
                            stamp(response, &audit::request_id());
                        }
                        return result;
                    }
                    audit::CURRENT
                        .scope(
                            audit::Context::new(audit, peer, tls_group)
                                .traced(trace.trace_hex(), trace.span_hex()),
                            async move {
                                let mut result = serve.await;
                                if let Ok(response) = &mut result {
                                    audit::CURRENT.with(|event| stamp(response, event.id()));
                                    if read_only {
                                        response.headers_mut().insert(
                                            "x-cutie-mode",
                                            hyper::header::HeaderValue::from_static(
                                                "read-only-snapshot",
                                            ),
                                        );
                                    }
                                }
                                let status =
                                    result.as_ref().map(|r| r.status().as_u16()).unwrap_or(500);
                                audit::CURRENT
                                    .with(|event| event.response(console, status))
                                    .await;
                                result
                            },
                        )
                        .await
                };
                async move {
                    let mut result = served.await;
                    if let Ok(response) = &mut result {
                        left.settle(response, &ending).await;
                    }
                    // The client learns it with a response, so no request is lost.
                    if let Ok(response) = &mut result
                        && (*leaving.borrow()
                            || lifetime.is_some_and(|limit| opened.elapsed() >= limit))
                    {
                        response.headers_mut().insert(
                            hyper::header::CONNECTION,
                            hyper::header::HeaderValue::from_static("close"),
                        );
                    }
                    result
                }
            });
            // The head timer also closes a kept-alive socket that sends no next request.
            let mut http = http1::Builder::new();
            http.timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(head);
            let conn = http.serve_connection(
                TokioIo::new(transport::Idle::new(socket, idle, unread, pulse.clone())),
                svc,
            );
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                // A busy client learns with its next response that the connection
                // ends. Closing it at once could cut off a request on its way.
                _ = async {
                    let _ = closed.changed().await;
                    pulse.quiet().await;
                } => {
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        });
    }
    drop(listener);
    let _ = closing.send(true);
    if let Some(scrubber) = scrubber {
        scrubber.abort();
    }
    for relay in relays {
        relay.abort();
    }
    let _ = halt.send(());
    worker.await?;
    if let Some(task) = health_task {
        task.abort();
    }
    // Each connection owns one permit until its response completes.
    let _drained =
        tokio::time::timeout(limits.drain, slots.acquire_many(limits.connections as u32))
            .await
            .map_err(|_| "connections still active at shutdown deadline")??;
    if let Some(totals) = tls_totals {
        totals.report();
    }
    drop(log_queue);
    if let Some(log_worker) = log_worker {
        tokio::time::timeout(Duration::from_secs(8), log_worker)
            .await
            .map_err(|_| "access log queue still active at shutdown deadline")??;
    }
    Ok(())
}
