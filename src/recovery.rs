//! Subprocess entry point used only by tests/recovery.py.
//! This entire module and its call sites are omitted from production builds.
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
        // No Rust destructors or explicit rollback. The parent checks this code.
        std::process::exit(86);
    }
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
