//! Times the parity encode of a 36 MiB ciphertext at `(3, 5)` and at
//! `(10, 14)`, for this coder and for the oracle crate `reed-solomon-erasure`
//! (NFR-RS-07).
//!
//! Run it with `cargo bench -p envelope-erasure --bench encode`. The bench
//! profile is the release profile. `cargo test` does not build this target.
//!
//! Each coder encodes all `n - k` parity rows from the same data shards,
//! which are views of one padded buffer. This coder writes each row into
//! one row buffer, as the split pipeline does. The oracle writes into
//! `n - k` buffers that exist before the clock starts. The figure is the
//! best of the rounds, in MiB of ciphertext for each second.

use std::hint::black_box;
use std::time::{Duration, Instant};

use envelope_erasure::Coder;
use reed_solomon_erasure::galois_8::ReedSolomon;

/// The ciphertext length of the throughput record: 36 MiB.
const CIPHERTEXT_LEN: usize = 36 << 20;

/// The geometries of the record: the default and a wide set.
const GEOMETRIES: [(usize, usize); 2] = [(3, 5), (10, 14)];

/// The number of timed rounds for each coder and each geometry.
const ROUNDS: usize = 5;

fn main() {
    let ciphertext = pseudo_random(CIPHERTEXT_LEN);
    println!(
        "parity encode of {} MiB, best of {ROUNDS} rounds",
        CIPHERTEXT_LEN >> 20
    );
    for (k, n) in GEOMETRIES {
        let coder = Coder::new(k, n).expect("valid geometry");
        let stripe_len = CIPHERTEXT_LEN.div_ceil(k);
        let mut buffer = ciphertext.clone();
        buffer.resize(k * stripe_len, 0);
        let data: Vec<&[u8]> = buffer.chunks_exact(stripe_len).collect();

        let mut row = vec![0; stripe_len];
        let ours = best_of(|| {
            for j in k..n {
                coder
                    .encode_row(j, black_box(&data), &mut row)
                    .expect("the shards have one length");
                black_box(&row);
            }
        });

        let oracle = ReedSolomon::new(k, n - k).expect("the oracle takes the geometry");
        let mut parity = vec![vec![0; stripe_len]; n - k];
        let theirs = best_of(|| {
            oracle
                .encode_sep(black_box(&data), &mut parity)
                .expect("the oracle encodes");
            black_box(&parity);
        });

        // Both coders give the same parity, so the figures time the same
        // work.
        for (j, want) in (k..n).zip(&parity) {
            coder
                .encode_row(j, &data, &mut row)
                .expect("the shards have one length");
            assert!(row == *want, "({k}, {n}) row {j}: the coders differ");
        }

        report(k, n, "envelope-erasure", ours);
        report(k, n, "reed-solomon-erasure", theirs);
    }
}

/// Runs `encode` one time to warm the caches, then `ROUNDS` times, and
/// gives the shortest time.
fn best_of(mut encode: impl FnMut()) -> Duration {
    encode();
    (0..ROUNDS)
        .map(|_| {
            let start = Instant::now();
            encode();
            start.elapsed()
        })
        .min()
        .expect("at least one round")
}

fn report(k: usize, n: usize, coder: &str, time: Duration) {
    // The length is 36 MiB, so the cast to f64 keeps all bits.
    let mib = CIPHERTEXT_LEN as f64 / f64::from(1 << 20);
    let seconds = time.as_secs_f64();
    let geometry = format!("({k}, {n})");
    println!(
        "{geometry:<9} {coder:<21} {:>8.1} ms {:>8.0} MiB/s",
        seconds * 1000.0,
        mib / seconds
    );
}

/// Gives `len` bytes from a fixed xorshift sequence, so each run times the
/// same input.
fn pseudo_random(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut bytes = Vec::with_capacity(len);
    while bytes.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let word = state.to_le_bytes();
        let take = word.len().min(len - bytes.len());
        bytes.extend_from_slice(&word[..take]);
    }
    bytes
}
