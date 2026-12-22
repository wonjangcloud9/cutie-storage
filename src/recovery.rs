//! Subprocess entry points for isolated recovery and publication tests.
//! This entire module and its call sites are omitted from production builds.
pub(crate) mod external;

use rusqlite::Connection;
use std::env;

#[test]
#[ignore = "launched with an isolated database by tests/recovery.py"]
fn server() {
    assert_eq!(env::var("CUTIE_BIND").as_deref(), Ok("127.0.0.1:0"));
    assert!(env::var_os("CUTIE_TEST_FAULT").is_some());
    assert!(env::var_os("CUTIE_DATA").is_some());
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(super::run(std::iter::empty()))
        .unwrap();
}

pub(super) fn interrupt(point: &str) {
    if env::var("CUTIE_TEST_FAULT").as_deref() == Ok(point) {
        stop(86);
    }
}

// End like a power cut: no destructors, no rollback and no exit handlers. OpenSSL
// frees its state in one, under other threads that still read the database.
pub(super) fn stop(code: i32) -> ! {
    #[cfg(unix)]
    // SAFETY: _exit only ends this process.
    unsafe {
        libc::_exit(code)
    }
    #[cfg(not(unix))]
    std::process::exit(code)
}

pub(super) fn limit_pages(db: &Connection) -> rusqlite::Result<()> {
    if env::var("CUTIE_TEST_FAULT").as_deref() == Ok("full") {
        let pages: i64 = db.pragma_query_value(None, "page_count", |row| row.get(0))?;
        let limit: i64 =
            db.pragma_update_and_check(None, "max_page_count", pages, |row| row.get(0))?;
        assert_eq!(limit, pages);
    }
    Ok(())
}

// Let the isolated-volume test consume free space after a successful estimate.
#[cfg(unix)]
pub(super) fn pause_after_capacity_check() {
    if env::var("CUTIE_TEST_FAULT").as_deref() == Ok("version-space") {
        let marker = std::path::PathBuf::from(env::var_os("CUTIE_DATA").unwrap()).join("checked");
        std::fs::File::create_new(&marker).unwrap();
        for _ in 0..1000 {
            if !marker.try_exists().unwrap() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("test did not release capacity check");
    }
}

#[test]
#[ignore = "interrupted offline conversion launched by tests/check_bodies.py"]
fn convert() {
    let path = env::var_os("CUTIE_TEST_SOURCE").unwrap();
    let mode = if env::var("CUTIE_TEST_FAULT").as_deref() == Ok("repack-history") {
        "--repack-copy"
    } else {
        "--encrypt-copy"
    };
    let args = [std::ffi::OsString::from(mode), path];
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(super::run(args.into_iter()))
        .unwrap();
}

pub(super) fn pause_checkpoint() {
    if env::var("CUTIE_TEST_FAULT").as_deref() == Ok("pause-checkpoint") {
        let marker = std::path::PathBuf::from(env::var_os("CUTIE_DATA").unwrap())
            .join("awaiting-checkpoint");
        std::fs::File::create_new(&marker).unwrap();
        for _ in 0..2000 {
            if !marker.try_exists().unwrap() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("test did not release checkpoint");
    }
}

#[test]
#[ignore = "invoked only by the private sealed-version interruption fixture"]
fn version_interruption() {
    let point = env::var("CUTIE_TEST_FAULT").unwrap();
    assert!(matches!(
        point.as_str(),
        "version-staged"
            | "set-staged"
            | "part-keys"
            | "body-keys"
            | "set-published"
            | "body-staged"
            | "range-prefix"
            | "range-staged"
    ));
    let args: Vec<String> =
        serde_json::from_str(&env::var("CUTIE_TEST_VERSION_ARGS").unwrap()).unwrap();
    assert!(matches!(
        args[0].as_str(),
        "--rekey-version-set"
            | "--extract-version"
            | "--rotate-part-keys"
            | "--rotate-body-keys"
            | "--recover-version"
            | "--split-version"
            | "--join-version"
    ));
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(super::run(args.into_iter().map(Into::into)))
        .unwrap();
    panic!("expected interruption");
}
