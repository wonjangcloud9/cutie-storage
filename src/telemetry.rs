//! Per-operation request metrics for the S3 port.
//!
//! The access check names the S3 operation; the server measures the time to
//! the response head and counts requests in flight and refused for lack of a
//! slot. Labels are bounded: about 120 operation names and 4 status classes.
use std::{
    cell::Cell,
    collections::HashMap,
    sync::{
        Arc, LazyLock, Mutex, OnceLock,
        atomic::{AtomicI64, AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use tokio::sync::Semaphore;

tokio::task_local! {
    static OPERATION: Cell<&'static str>;
}

const BOUNDS: [f64; 13] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];

#[derive(Default)]
struct Histogram {
    buckets: [u64; BOUNDS.len()],
    count: u64,
    sum: f64,
}

static REQUESTS: LazyLock<Mutex<HashMap<(&'static str, &'static str), Histogram>>> =
    LazyLock::new(Mutex::default);
/// Name, size and free slots of each request pool.
static POOLS: OnceLock<[(&'static str, usize, Arc<Semaphore>); 3]> = OnceLock::new();
static INFLIGHT: AtomicI64 = AtomicI64::new(0);
static SLOWDOWN: AtomicU64 = AtomicU64::new(0);
static DEGRADED: AtomicU64 = AtomicU64::new(0);
static MENDED: AtomicU64 = AtomicU64::new(0);
/// Negative in a process that does not repair.
static THIN: AtomicI64 = AtomicI64::new(-1);

/// Called from the access check once s3s has parsed the operation.
pub fn operation(name: &str) {
    // S3 operation names are a fixed set of about 120; each is stored once.
    static NAMES: LazyLock<Mutex<std::collections::HashSet<&'static str>>> =
        LazyLock::new(Mutex::default);
    let Ok(mut names) = NAMES.lock() else { return };
    let interned = match names.get(name) {
        Some(n) => *n,
        None if names.len() < 512 => {
            let n: &'static str = Box::leak(name.to_owned().into_boxed_str());
            names.insert(n);
            n
        }
        None => "Other",
    };
    let _ = OPERATION.try_with(|op| op.set(interned));
}

/// Watch the slots that limit how many requests run at once. Unlike a request
/// in flight, a slot stays taken until the last byte of the response is sent.
pub fn watch(pools: [(&'static str, usize, Arc<Semaphore>); 3]) {
    let _ = POOLS.set(pools);
}

/// A request refused with 503 SlowDown because no slot freed in time.
pub fn slowdown() {
    SLOWDOWN.fetch_add(1, Relaxed);
}

/// A page stored on two shard nodes because the third was away.
pub fn degraded() {
    DEGRADED.fetch_add(1, Relaxed);
}
/// Parts of such pages that have all their shards again.
pub fn mended(parts: u64) {
    MENDED.fetch_add(parts, Relaxed);
}
/// Parts that still wait for their third shard.
pub fn thin(parts: i64) {
    THIN.store(parts, Relaxed);
}

fn class(status: u16) -> &'static str {
    match status {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        _ => "5xx",
    }
}

fn observe(operation: &'static str, status: u16, elapsed: Duration) {
    let seconds = elapsed.as_secs_f64();
    let Ok(mut map) = REQUESTS.lock() else { return };
    let h = map.entry((operation, class(status))).or_default();
    for (i, bound) in BOUNDS.iter().enumerate() {
        if seconds <= *bound {
            h.buckets[i] += 1;
        }
    }
    h.count += 1;
    h.sum += seconds;
}

struct Inflight;
impl Inflight {
    fn new() -> Self {
        INFLIGHT.fetch_add(1, Relaxed);
        Self
    }
}
impl Drop for Inflight {
    fn drop(&mut self) {
        INFLIGHT.fetch_sub(1, Relaxed);
    }
}

/// Runs one S3 request and records it. Requests refused before the access
/// check, such as a bad signature, are labelled `Other`.
pub async fn measure<T, E>(
    serve: impl Future<Output = Result<hyper::Response<T>, E>>,
    trace: crate::trace::Context,
    method: String,
) -> Result<hyper::Response<T>, E> {
    let started = std::time::Instant::now();
    let wall = std::time::SystemTime::now();
    let _inflight = Inflight::new();
    OPERATION
        .scope(Cell::new("Other"), async move {
            let result = serve.await;
            let status = result.as_ref().map_or(500, |r| r.status().as_u16());
            let operation = OPERATION.with(Cell::get);
            observe(operation, status, started.elapsed());
            crate::trace::record(&trace, operation, &method, status, wall);
            result
        })
        .await
}

/// Prometheus text for the metrics endpoint.
pub fn render(out: &mut String) {
    out.push_str("# HELP cutie_s3_request_duration_seconds Time from request to response head, by S3 operation and status class.\n# TYPE cutie_s3_request_duration_seconds histogram\n");
    if let Ok(map) = REQUESTS.lock() {
        let mut keys: Vec<_> = map.keys().copied().collect();
        keys.sort();
        for key in keys {
            let h = &map[&key];
            let (op, status) = key;
            for (i, bound) in BOUNDS.iter().enumerate() {
                out.push_str(&format!(
                    "cutie_s3_request_duration_seconds_bucket{{operation=\"{op}\",status=\"{status}\",le=\"{bound}\"}} {}\n",
                    h.buckets[i]
                ));
            }
            out.push_str(&format!(
                "cutie_s3_request_duration_seconds_bucket{{operation=\"{op}\",status=\"{status}\",le=\"+Inf\"}} {c}\ncutie_s3_request_duration_seconds_sum{{operation=\"{op}\",status=\"{status}\"}} {s}\ncutie_s3_request_duration_seconds_count{{operation=\"{op}\",status=\"{status}\"}} {c}\n",
                c = h.count,
                s = h.sum
            ));
        }
    }
    if let Some(pools) = POOLS.get() {
        out.push_str("# HELP cutie_s3_slots_in_use Request slots taken, until the last byte is sent.\n# TYPE cutie_s3_slots_in_use gauge\n");
        let used = |(_, size, free): &(_, usize, Arc<Semaphore>)| size - free.available_permits();
        for pool in pools {
            let line = format!(
                "cutie_s3_slots_in_use{{pool=\"{}\"}} {}\n",
                pool.0,
                used(pool)
            );
            out.push_str(&line);
        }
        out.push_str(
            "# HELP cutie_s3_slots Request slots of this process.\n# TYPE cutie_s3_slots gauge\n",
        );
        for (name, size, _) in pools {
            out.push_str(&format!("cutie_s3_slots{{pool=\"{name}\"}} {size}\n"));
        }
        let fullest = pools
            .iter()
            .map(|pool| used(pool) as f64 / pool.1 as f64)
            .fold(0.0, f64::max);
        out.push_str(&format!(
            "# HELP cutie_s3_slot_utilization Share of the slots in use in the fullest pool, 0 to 1.\n# TYPE cutie_s3_slot_utilization gauge\ncutie_s3_slot_utilization {fullest}\n"
        ));
    }
    out.push_str(&format!(
        "# HELP cutie_s3_requests_in_flight S3 requests without a response head yet.\n# TYPE cutie_s3_requests_in_flight gauge\ncutie_s3_requests_in_flight {}\n# HELP cutie_s3_slowdown_total Requests refused with 503 SlowDown after waiting for a slot.\n# TYPE cutie_s3_slowdown_total counter\ncutie_s3_slowdown_total {}\n\
         # HELP cutie_stripe_degraded_pages_total Pages stored on two shard nodes because the third was away.\n# TYPE cutie_stripe_degraded_pages_total counter\ncutie_stripe_degraded_pages_total {}\n\
         # HELP cutie_stripe_mended_parts_total Parts of such pages that have all shards again.\n# TYPE cutie_stripe_mended_parts_total counter\ncutie_stripe_mended_parts_total {}\n",
        INFLIGHT.load(Relaxed),
        SLOWDOWN.load(Relaxed),
        DEGRADED.load(Relaxed),
        MENDED.load(Relaxed)
    ));
    let thin = THIN.load(Relaxed);
    if thin >= 0 {
        out.push_str(&format!(
            "# HELP cutie_stripe_thin_parts Parts that wait for their third shard.\n# TYPE cutie_stripe_thin_parts gauge\ncutie_stripe_thin_parts {thin}\n"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_request_is_counted_under_its_operation() {
        let response: Result<hyper::Response<()>, ()> = measure(
            async {
                operation("TestOperationName");
                Ok(hyper::Response::builder().status(404).body(()).unwrap())
            },
            crate::trace::Context::from_headers(&hyper::HeaderMap::new()),
            "GET".into(),
        )
        .await;
        assert!(response.is_ok());
        let mut out = String::new();
        render(&mut out);
        assert!(out.contains(
            "cutie_s3_request_duration_seconds_count{operation=\"TestOperationName\",status=\"4xx\"} 1"
        ));
        assert!(out.contains("cutie_s3_requests_in_flight 0"));
    }
}
