//! When to check all stored parts: once in a period, and at once when a shard
//! node comes back with another disk.
//!
//! The time of the last complete round and the identity of every disk are kept
//! in etcd. So a maintenance process that restarts often still finishes its
//! rounds, and it notices a disk that was replaced while it was down.
//!
//! The scanner only touches authenticated, immutable page IDs. A concurrent
//! catalog update may leave an orphan but can never be overwritten by a repair.
use super::*;
use base64::Engine as _;
use serde_json::json;

const LOOK: u64 = 10;

#[derive(Clone, Default, Serialize, Deserialize)]
struct Round {
    /// The end of the last complete round.
    at: u64,
    /// The disk that each shard node had when that round began.
    disks: BTreeMap<String, String>,
}
impl Round {
    /// Whether a node has a disk that no complete round has seen. A node that
    /// does not answer is judged when it is back.
    fn misses(&self, disks: &BTreeMap<String, String>) -> bool {
        disks
            .iter()
            .any(|(node, disk)| self.disks.get(node) != Some(disk))
    }
    fn finish(&mut self, disks: BTreeMap<String, String>) {
        self.at = now();
        self.disks.extend(disks);
    }
}

impl Layout {
    fn round_name(&self) -> String {
        format!("{}/round", self.id)
    }
    fn load_round(&self) -> io::Result<Option<Round>> {
        let Some(raft) = &self.raft else {
            return Ok(None);
        };
        let row = raft.request("range", json!({"key":raft.gc_key("round")}))?;
        let Some(value) = row["kvs"][0]["value"].as_str() else {
            return Ok(None);
        };
        let data = STANDARD.decode(value).map_err(|_| invalid())?;
        let data = unseal(&self.key, &self.round_name(), data)?;
        Ok(Some(serde_json::from_slice(&data)?))
    }
    fn save_round(&self, round: &Round) -> io::Result<()> {
        if let Some(raft) = &self.raft {
            let data = seal(&self.key, &self.round_name(), serde_json::to_vec(round)?)?;
            let value = STANDARD.encode(data);
            raft.request("put", json!({"key":raft.gc_key("round"),"value":value}))?;
        }
        Ok(())
    }
    /// Scan if it is time to. `known` is what the last call left there.
    fn round(
        &self,
        known: &mut Option<Round>,
        seconds: u64,
        running: impl Fn() -> bool,
    ) -> io::Result<()> {
        let Some(nodes) = &self.nodes else {
            return Ok(());
        };
        let disks = nodes.disks(&self.id);
        let round = match known {
            Some(round) => round,
            None => match self.load_round()? {
                Some(round) => known.insert(round),
                None => {
                    // The first period starts now.
                    let mut round = Round::default();
                    round.finish(disks);
                    self.save_round(&round)?;
                    *known = Some(round);
                    return Ok(());
                }
            },
        };
        let replaced = round.misses(&disks);
        if !replaced && now().abs_diff(round.at) < seconds {
            return Ok(());
        }
        if replaced {
            println!("stripe scan starts early, a shard node has another disk");
        }
        self.scan(false, running)?;
        round.finish(disks);
        self.save_round(round)
    }
}

impl Engine {
    pub(crate) fn start_repair(&self) -> Result<(), Failure> {
        let Some(value) = std::env::var_os("CUTIE_STRIPE_REPAIR_SECONDS") else {
            return Ok(());
        };
        let seconds = value
            .to_str()
            .ok_or("expected scan interval")?
            .parse::<u64>()?;
        if !(1..=604800).contains(&seconds) || self.layout.nodes.is_none() {
            return Err("CUTIE_STRIPE_REPAIR_SECONDS requires remote nodes and 1..604800".into());
        }
        self.start_mending();
        let weak = Arc::downgrade(&self.layout);
        tokio::spawn(async move {
            let look = seconds.min(LOOK);
            let (mut wait, mut retry) = (0, 60);
            let mut known = None;
            loop {
                tokio::time::sleep(Duration::from_secs(wait)).await;
                let Some(layout) = weak.upgrade() else { break };
                // When the runtime cancels this task, the marker is dropped.
                // The blocking scan exits between pages, including on large objects.
                let marker = Arc::new(());
                let running = Arc::downgrade(&marker);
                let mut round = known.take();
                let result = tokio::task::spawn_blocking(move || {
                    let result = layout.round(&mut round, seconds, || running.strong_count() > 0);
                    (round, result)
                })
                .await;
                drop(marker);
                let failed = match result {
                    Ok((round, result)) => {
                        known = round;
                        result.err().map(|e| e.to_string())
                    }
                    Err(_) => Some("stopped".into()),
                };
                // A node may be back soon. Damage that stays is not worth a
                // full scan every minute.
                (wait, retry) = match failed {
                    None => (look, 60),
                    Some(reason) => {
                        let wait = seconds.min(retry);
                        eprintln!("network stripe scan incomplete, retry in {wait}s: {reason}");
                        (wait, retry.saturating_mul(2))
                    }
                };
            }
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn another_disk_or_node_needs_a_round_but_a_silent_one_does_not() {
        let disks = |list: &[(&str, &str)]| -> BTreeMap<String, String> {
            list.iter()
                .map(|(n, d)| (n.to_string(), d.to_string()))
                .collect()
        };
        let mut round = Round::default();
        round.finish(disks(&[("a", "1"), ("b", "2")]));
        assert!(!round.misses(&disks(&[("a", "1"), ("b", "2")])));
        assert!(!round.misses(&disks(&[("a", "1")])));
        assert!(round.misses(&disks(&[("a", "1"), ("b", "3")])));
        assert!(round.misses(&disks(&[("a", "1"), ("c", "2")])));
        // A round without node b keeps what is known about it.
        round.finish(disks(&[("a", "4")]));
        assert!(!round.misses(&disks(&[("a", "4"), ("b", "2")])));
        assert!(round.misses(&disks(&[("b", "5")])));
    }
}
