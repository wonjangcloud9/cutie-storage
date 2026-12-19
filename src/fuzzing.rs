//! Dependency-free fuzzing for parsers of untrusted input, run by `cargo test`.
//!
//! Each target starts from valid seeds and feeds mutated and random inputs to
//! the parser; a test fails on any panic, overflow or hang. The default is a
//! quick pass; `CUTIE_FUZZ_ITERATIONS=1000000 cargo test fuzz` runs longer,
//! and `CUTIE_FUZZ_SEED` replays one run.

pub struct Rng(u64);

impl Rng {
    pub fn new(salt: u64) -> Self {
        let seed = std::env::var("CUTIE_FUZZ_SEED")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        Self((seed ^ salt.wrapping_mul(0xD1B5_4A32_D192_ED03)) | 1)
    }

    pub fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

pub fn iterations(default: usize) -> usize {
    std::env::var("CUTIE_FUZZ_ITERATIONS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

/// One mutated input: seeds spliced with dictionary tokens and random bytes.
pub fn input(rng: &mut Rng, seeds: &[&[u8]], dictionary: &[&[u8]]) -> Vec<u8> {
    let mut data = seeds[rng.below(seeds.len())].to_vec();
    for _ in 0..1 + rng.below(8) {
        let at = rng.below(data.len() + 1);
        match rng.below(7) {
            0 if !data.is_empty() => {
                let end = (at + 1 + rng.below(8)).min(data.len());
                data.drain(at.min(end)..end);
            }
            1 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] ^= 1 << rng.below(8);
            }
            2 => {
                let token = dictionary[rng.below(dictionary.len())];
                data.splice(at..at, token.iter().copied());
            }
            3 => {
                for _ in 0..1 + rng.below(4) {
                    data.insert(at.min(data.len()), rng.next() as u8);
                }
            }
            4 if !data.is_empty() => {
                // Repeat a slice to build deep nesting and long runs.
                let start = rng.below(data.len());
                let end = (start + 1 + rng.below(16)).min(data.len());
                let piece = data[start..end].to_vec();
                for _ in 0..1 + rng.below(64) {
                    data.splice(at..at, piece.iter().copied());
                }
            }
            5 => {
                let other = seeds[rng.below(seeds.len())];
                let cut = rng.below(other.len() + 1);
                data.truncate(at);
                data.extend_from_slice(&other[cut..]);
            }
            _ => data.truncate(at),
        }
    }
    if rng.below(50) == 0 {
        data = (0..rng.below(256)).map(|_| rng.next() as u8).collect();
    }
    data
}

/// Runs `target` on mutated inputs; the input is printed if it panics.
pub fn run(
    name: &str,
    salt: u64,
    default: usize,
    seeds: &[&[u8]],
    dictionary: &[&[u8]],
    target: impl Fn(&[u8]),
) {
    let mut rng = Rng::new(salt);
    for i in 0..iterations(default) {
        let data = input(&mut rng, seeds, dictionary);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| target(&data)));
        if outcome.is_err() {
            panic!(
                "fuzz {name}: iteration {i} panicked on {:?}",
                String::from_utf8_lossy(&data)
            );
        }
    }
}
