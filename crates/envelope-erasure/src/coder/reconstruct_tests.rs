//! The tests of [`Coder`]: the ported Go tests, each erasure pattern of
//! the Go-written shard sets, and random input against the oracle.

use reed_solomon_erasure::galois_8::ReedSolomon;

use super::tests::{go_shard_sets, read_shards};
use super::*;

/// A small deterministic generator (SplitMix64). The tests need repeatable
/// input, not secret input.
pub(super) struct SplitMix64(pub(super) u64);

impl SplitMix64 {
    pub(super) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value in `low..=high`. The small bias of the remainder does not
    /// matter for a test.
    pub(super) fn in_range(&mut self, low: usize, high: usize) -> usize {
        let span = u64::try_from(high - low + 1).expect("the span fits in u64");
        low + usize::try_from(self.next_u64() % span).expect("the value fits in usize")
    }

    pub(super) fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64().to_le_bytes()[0]).collect()
    }

    /// `count` different indices of `0..n`, in a random order.
    pub(super) fn indices(&mut self, n: usize, count: usize) -> Vec<usize> {
        let mut all: Vec<usize> = (0..n).collect();
        for i in 0..count {
            let j = self.in_range(i, n - 1);
            all.swap(i, j);
        }
        all.truncate(count);
        all
    }
}

/// Gives `n` shards of `stripe_len` random bytes: `k` data shards and the
/// `n - k` parity shards that the oracle encodes from them.
fn encoded_shards(rng: &mut SplitMix64, k: usize, n: usize, stripe_len: usize) -> Vec<Vec<u8>> {
    let oracle = ReedSolomon::new(k, n - k).expect("the oracle takes the geometry");
    let mut shards: Vec<Vec<u8>> = (0..k).map(|_| rng.bytes(stripe_len)).collect();
    shards.resize(n, vec![0; stripe_len]);
    oracle.encode(&mut shards).expect("the oracle encodes");
    shards
}

/// Gives the `n` slots of `shards` with the slots of `erased` empty.
fn erase(shards: &[Vec<u8>], erased: &[usize]) -> Vec<Option<Vec<u8>>> {
    let mut slots: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
    for &i in erased {
        slots[i] = None;
    }
    slots
}

/// Empties the slots of `erased`, reconstructs, and checks each slot: each
/// data slot holds its shard, each erased parity slot stays empty, and each
/// other slot keeps its shard at its index. No shard byte goes into a
/// message.
pub(super) fn assert_reconstructs(
    coder: &Coder,
    shards: &[Vec<u8>],
    erased: &[usize],
    label: &str,
) {
    let mut slots = erase(shards, erased);
    assert_eq!(
        coder.reconstruct_data(&mut slots),
        Ok(()),
        "{label}: erased {erased:?}"
    );
    assert_eq!(slots.len(), shards.len(), "{label}: the slot count changed");
    for (i, (slot, shard)) in slots.iter().zip(shards).enumerate() {
        if i >= coder.k() && erased.contains(&i) {
            assert!(
                slot.is_none(),
                "{label}: erased {erased:?}: parity slot {i} is filled"
            );
        } else {
            assert!(
                slot.as_ref() == Some(shard),
                "{label}: erased {erased:?}: slot {i} differs"
            );
        }
    }
}

/// Checks that one more erasure gives the error with the two counts: the
/// slots of `erased` and one more slot are empty, so `k - 1` slots hold a
/// shard.
pub(super) fn assert_one_more_erasure_fails(
    coder: &Coder,
    shards: &[Vec<u8>],
    erased: &[usize],
    label: &str,
) {
    let (k, n) = (coder.k(), coder.n());
    assert_eq!(
        erased.len(),
        n - k,
        "{label}: the pattern is not the largest"
    );
    let extra = (0..n)
        .find(|i| !erased.contains(i))
        .expect("a slot holds a shard");
    let mut slots = erase(shards, erased);
    slots[extra] = None;
    assert_eq!(
        coder.reconstruct_data(&mut slots),
        Err(Error::TooFewShards {
            need: k,
            have: k - 1
        }),
        "{label}: erased {erased:?} and {extra}"
    );
}

#[test]
fn test_new_gives_k_and_n() {
    // The geometries of the Go test TestShardSizeMultipleIsOne.
    for (k, n) in [(3, 5), (1, 2), (3, 4), (128, 256), (255, 256)] {
        let coder = Coder::new(k, n).expect("valid geometry");
        assert_eq!((coder.k(), coder.n()), (k, n));
    }
}

#[test]
fn test_new_invalid_geometry_gives_the_validate_error() {
    for (k, n) in [(0, 5), (3, 2), (3, 3), (3, 257), (1, 65_537)] {
        assert_eq!(
            Coder::new(k, n).map(|_| ()),
            validate(k, n),
            "Coder::new({k}, {n})"
        );
    }
}

#[test]
fn test_stripe_len_is_the_ceiling_of_the_length_over_k() {
    // The cases of the Go splitCases, and the limits of the length.
    let cases: &[(usize, usize, u64, u64)] = &[
        (1, 2, 1, 1),
        (1, 2, 7, 7),
        (3, 4, 3, 1),
        (3, 5, 3, 1),
        (3, 5, 4, 2),
        (3, 5, 10, 4),
        (3, 5, 184, 62),
        (5, 8, 17, 4),
        (7, 10, 100, 15),
        (128, 256, 200, 2),
        (3, 5, 0, 0),
        (255, 256, 255, 1),
        (255, 256, 256, 2),
        (2, 3, u64::MAX, u64::MAX / 2 + 1),
        (1, 2, u64::MAX, u64::MAX),
    ];
    for &(k, n, len, want) in cases {
        let coder = Coder::new(k, n).expect("valid geometry");
        assert_eq!(coder.stripe_len(len), want, "({k}, {n}) length {len}");
    }
}

#[test]
fn test_reconstruct_data_wrong_slot_count_gives_the_go_error() {
    // The Go test TestReconstructWrongSliceLength: too short and too long.
    let coder = Coder::new(3, 5).expect("valid geometry");
    for count in [0, 4, 6] {
        let mut slots = vec![Some(vec![1; 8]); count];
        assert_eq!(
            coder.reconstruct_data(&mut slots),
            Err(Error::WrongSliceLength),
            "{count} slots"
        );
    }
}

#[test]
fn test_reconstruct_data_too_few_shards_gives_the_two_counts() {
    // The Go test TestTooFewShardsMessage, and each smaller count.
    let shards = encoded_shards(&mut SplitMix64(1), 3, 5, 64);
    let coder = Coder::new(3, 5).expect("valid geometry");
    for (erased, have) in [
        (&[0, 1, 2][..], 2),
        (&[0, 2, 4][..], 2),
        (&[0, 1, 2, 3][..], 1),
        (&[0, 1, 2, 3, 4][..], 0),
    ] {
        let mut slots = erase(&shards, erased);
        let before = slots.clone();
        let error = coder
            .reconstruct_data(&mut slots)
            .expect_err("too few shards");
        assert_eq!(error, Error::TooFewShards { need: 3, have }, "{erased:?}");
        assert_eq!(slots, before, "{erased:?}: the slots changed on an error");
    }
    let error = coder
        .reconstruct_data(&mut erase(&shards, &[0, 1, 2]))
        .expect_err("too few shards");
    assert_eq!(error.to_string(), "need at least 3 usable shards, have 2");
}

#[test]
fn test_reconstruct_data_survivors_at_their_indices_give_the_data() {
    // The Go test TestReconstructFromSurvivorsAtOriginalIndices: the slots
    // 0, 2 and 4 hold a shard. The slots are not compacted.
    let shards = encoded_shards(&mut SplitMix64(2), 3, 5, 64);
    let coder = Coder::new(3, 5).expect("valid geometry");
    assert_reconstructs(&coder, &shards, &[1, 3], "(3, 5)");
}

#[test]
fn test_reconstruct_data_each_lost_count_gives_the_data_or_the_error() {
    // The Go test TestJoinExactLength: the length 10 does not divide by k,
    // so the last data shard has padding.
    let shards = encoded_shards(&mut SplitMix64(3), 3, 5, 4);
    let coder = Coder::new(3, 5).expect("valid geometry");
    for lost in 0..=2 {
        let erased: Vec<usize> = (0..lost).collect();
        assert_reconstructs(&coder, &shards, &erased, "(3, 5)");
    }
    assert_eq!(
        coder.reconstruct_data(&mut erase(&shards, &[0, 1, 2])),
        Err(Error::TooFewShards { need: 3, have: 2 })
    );
}

#[test]
fn test_reconstruct_data_empty_shard_is_absent_and_is_filled() {
    // The Go tests TestEraseCorruptDonatesBuffer and
    // TestEraseSetsNotAccumulates: an empty shard is an absent shard, as
    // in Go. The old bytes of its buffer do not go into the result.
    let shards = encoded_shards(&mut SplitMix64(4), 3, 5, 64);
    let coder = Coder::new(3, 5).expect("valid geometry");
    let mut slots = erase(&shards, &[1]);
    let mut old = vec![0xaa; 64];
    old.clear();
    slots[0] = Some(old);
    assert_eq!(coder.reconstruct_data(&mut slots), Ok(()));
    assert!(slots[0].as_ref() == Some(&shards[0]), "slot 0 differs");
    assert!(slots[1].as_ref() == Some(&shards[1]), "slot 1 differs");

    // Three empty shards leave two shards: the count does not include them.
    let mut slots = erase(&shards, &[]);
    for slot in &mut slots[..3] {
        *slot = Some(Vec::new());
    }
    assert_eq!(
        coder.reconstruct_data(&mut slots),
        Err(Error::TooFewShards { need: 3, have: 2 })
    );
}

#[test]
fn test_reconstruct_data_small_donated_buffer_gets_exactly_one_shard() {
    // A donated buffer with less capacity than a shard is not grown, so
    // the reconstructed shard has the capacity of one shard (architecture
    // section 11). Go allocates exactly shardSize in this case.
    let shards = encoded_shards(&mut SplitMix64(9), 3, 5, 128);
    let coder = Coder::new(3, 5).expect("valid geometry");
    for donated in [Vec::with_capacity(96), Vec::with_capacity(1), Vec::new()] {
        let mut slots = erase(&shards, &[]);
        slots[0] = Some(donated);
        assert_eq!(coder.reconstruct_data(&mut slots), Ok(()));
        let shard = slots[0].as_ref().expect("slot 0 is filled");
        assert!(*shard == shards[0], "slot 0 differs");
        assert_eq!(shard.capacity(), 128, "capacity of the reconstructed shard");
    }
    let mut slots = erase(&shards, &[0]);
    assert_eq!(coder.reconstruct_data(&mut slots), Ok(()));
    let shard = slots[0].as_ref().expect("slot 0 is filled");
    assert_eq!(shard.capacity(), 128, "capacity of a new shard");
}

#[test]
fn test_reconstruct_data_large_donated_buffer_is_used() {
    // A donated buffer with enough capacity holds the shard, as in Go.
    let shards = encoded_shards(&mut SplitMix64(10), 3, 5, 128);
    let coder = Coder::new(3, 5).expect("valid geometry");
    let donated = Vec::with_capacity(200);
    let address = donated.as_ptr();
    let mut slots = erase(&shards, &[]);
    slots[1] = Some(donated);
    assert_eq!(coder.reconstruct_data(&mut slots), Ok(()));
    let shard = slots[1].as_ref().expect("slot 1 is filled");
    assert!(*shard == shards[1], "slot 1 differs");
    assert_eq!(shard.as_ptr(), address, "the donated buffer is not used");
}

#[test]
fn test_reconstruct_data_different_lengths_give_the_shard_size_error() {
    let shards = encoded_shards(&mut SplitMix64(5), 3, 5, 64);
    let coder = Coder::new(3, 5).expect("valid geometry");
    // A short parity shard when no data shard is lost, a short data shard
    // and a long parity shard. Go checks the lengths before it finds that
    // no data shard is lost.
    for (erased, changed, len) in [(&[][..], 3, 1), (&[0][..], 1, 63), (&[1][..], 4, 65)] {
        let mut slots = erase(&shards, erased);
        slots[changed]
            .as_mut()
            .expect("the slot holds a shard")
            .resize(len, 0);
        let before = slots.clone();
        assert_eq!(
            coder.reconstruct_data(&mut slots),
            Err(Error::ShardSize),
            "erased {erased:?}, slot {changed} has {len} bytes"
        );
        assert_eq!(slots, before, "the slots changed on an error");
    }
}

#[test]
fn test_reconstruct_data_too_few_shards_comes_before_the_shard_size() {
    // Go counts the shards before the library checks the lengths.
    let shards = encoded_shards(&mut SplitMix64(6), 3, 5, 64);
    let coder = Coder::new(3, 5).expect("valid geometry");
    let mut slots = erase(&shards, &[0, 1, 2]);
    slots[3].as_mut().expect("the slot holds a shard").push(0);
    assert_eq!(
        coder.reconstruct_data(&mut slots),
        Err(Error::TooFewShards { need: 3, have: 2 })
    );
}

#[test]
fn test_reconstruct_data_no_lost_data_shard_changes_nothing() {
    let shards = encoded_shards(&mut SplitMix64(7), 3, 5, 64);
    let coder = Coder::new(3, 5).expect("valid geometry");
    for erased in [&[][..], &[3], &[4], &[3, 4]] {
        let mut slots = erase(&shards, erased);
        let before = slots.clone();
        assert_eq!(coder.reconstruct_data(&mut slots), Ok(()));
        assert_eq!(slots, before, "erased {erased:?}");
    }
}

#[test]
fn test_reconstruct_data_uses_the_first_k_shards_in_index_order() {
    // With a parity shard that does not match the data, the result depends
    // on the shards that the coder uses. Go uses the first k shards in
    // index order: the shards 1, 2 and 3. Thus the bad shard 4 is not used,
    // and slot 0 gets its shard.
    let shards = encoded_shards(&mut SplitMix64(8), 3, 5, 64);
    let coder = Coder::new(3, 5).expect("valid geometry");
    let mut slots = erase(&shards, &[0]);
    slots[4].as_mut().expect("the slot holds a shard")[0] ^= 1;
    assert_eq!(coder.reconstruct_data(&mut slots), Ok(()));
    assert!(slots[0].as_ref() == Some(&shards[0]), "slot 0 differs");
}

#[test]
fn test_reconstruct_data_each_pattern_for_each_small_geometry() {
    // Each geometry with n <= 8 and each erasure pattern: a pattern of at
    // most n - k slots gives the data, and a larger pattern gives the
    // error with the two counts.
    let mut rng = SplitMix64(0x8);
    let mut patterns = 0;
    for n in 2..=8 {
        for k in 1..n {
            let coder = Coder::new(k, n).expect("valid geometry");
            let stripe_len = rng.in_range(1, 16);
            let shards = encoded_shards(&mut rng, k, n, stripe_len);
            for mask in 0_u32..1 << n {
                let erased: Vec<usize> = (0..n).filter(|&i| mask & 1 << i != 0).collect();
                let have = n - erased.len();
                if have >= k {
                    assert_reconstructs(&coder, &shards, &erased, &format!("({k}, {n})"));
                } else {
                    assert_eq!(
                        coder.reconstruct_data(&mut erase(&shards, &erased)),
                        Err(Error::TooFewShards { need: k, have }),
                        "({k}, {n}) erased {erased:?}"
                    );
                }
                patterns += 1;
            }
        }
    }
    // The sum of (n - 1) * 2^n for n in 2..=8.
    assert_eq!(patterns, 3076);
}

/// Gives a random geometry `1 <= k < n <= 256`. Half of the geometries have
/// `n <= 24`, so each small count occurs often.
pub(super) fn random_geometry(rng: &mut SplitMix64) -> (usize, usize) {
    let n = if rng.next_u64().is_multiple_of(2) {
        rng.in_range(2, 24)
    } else {
        rng.in_range(2, MAX_SHARDS)
    };
    (rng.in_range(1, n - 1), n)
}

#[test]
fn test_reconstruct_data_random_geometry_and_erasures_give_the_data() {
    let mut rng = SplitMix64(0x5eed);
    for case in 0..300 {
        let (k, n) = random_geometry(&mut rng);
        let coder = Coder::new(k, n).expect("valid geometry");
        let stripe_len = rng.in_range(1, 48);
        let shards = encoded_shards(&mut rng, k, n, stripe_len);
        let count = rng.in_range(0, n - k);
        let erased = rng.indices(n, count);
        let label = format!("case {case}: ({k}, {n}) stripe {stripe_len}");
        assert_reconstructs(&coder, &shards, &erased, &label);
        let erased = rng.indices(n, n - k);
        assert_one_more_erasure_fails(&coder, &shards, &erased, &label);
    }
}

#[test]
fn test_reconstruct_data_random_input_equals_the_oracle() {
    // The shards are random bytes and are not a code word. Thus the result
    // depends on the k shards that the coder selects, and on each step
    // after the selection. The oracle selects as the Go coder does.
    let mut rng = SplitMix64(0x0ac1e);
    for case in 0..300 {
        let (k, n) = random_geometry(&mut rng);
        let coder = Coder::new(k, n).expect("valid geometry");
        let oracle = ReedSolomon::new(k, n - k).expect("the oracle takes the geometry");
        let stripe_len = rng.in_range(1, 48);
        let shards: Vec<Vec<u8>> = (0..n).map(|_| rng.bytes(stripe_len)).collect();
        let count = rng.in_range(0, n - k);
        let erased = rng.indices(n, count);
        let mut got = erase(&shards, &erased);
        let mut want = got.clone();
        oracle
            .reconstruct_data(&mut want)
            .expect("the oracle reconstructs");
        assert_eq!(coder.reconstruct_data(&mut got), Ok(()));
        assert!(
            got == want,
            "case {case}: ({k}, {n}) stripe {stripe_len} erased {erased:?}"
        );
    }
}

/// Gives the erasure patterns to check for a Go-written set: each pattern
/// of at most `n - k` slots if the count is small, and a sample if not.
/// Each list includes the pattern of the issue, the first `min(k, n - k)`
/// data slots.
fn fixture_patterns(k: usize, n: usize) -> Vec<Vec<usize>> {
    let mut patterns = vec![(0..k.min(n - k)).collect::<Vec<usize>>()];
    if n <= 20 {
        for mask in 1_u32..1 << n {
            if mask.count_ones() as usize <= n - k {
                patterns.push((0..n).filter(|&i| mask & 1 << i != 0).collect());
            }
        }
    } else if n - k == 1 {
        patterns.extend((0..n).map(|i| vec![i]));
    } else {
        // The patterns that keep the k last slots and the k first slots,
        // the patterns that keep a window of k slots, and random patterns
        // of each size. For k = 1, each window is one slot, so each pattern
        // that keeps one slot is in the list.
        patterns.push((0..n - k).collect());
        patterns.push((k..n).collect());
        for start in (0..=n - k).step_by(k.min(n / 32)) {
            patterns.push((0..n).filter(|&i| i < start || i >= start + k).collect());
        }
        let mut rng = SplitMix64(u64::try_from(k * 1000 + n).expect("small"));
        for _ in 0..96 {
            let count = rng.in_range(1, n - k);
            patterns.push(rng.indices(n, count));
        }
    }
    patterns
}

#[test]
fn test_reconstruct_data_go_shard_sets_give_the_go_data_shards() {
    // The stop rule: each Go-written set gives its data shards back byte
    // for byte. Each pattern of the largest size also gives the error with
    // one more erasure.
    let mut checked = Vec::new();
    for (dir, k, n) in go_shard_sets() {
        let shards = read_shards(&dir, n);
        let coder = Coder::new(k, n).expect("valid geometry");
        let patterns = fixture_patterns(k, n);
        let label = dir.display().to_string();
        for erased in &patterns {
            assert_reconstructs(&coder, &shards, erased, &label);
            if erased.len() == n - k {
                assert_one_more_erasure_fails(&coder, &shards, erased, &label);
            }
        }
        checked.push((k, n, patterns.len()));
    }
    assert_eq!(
        checked,
        [
            (1, 2, 3),
            (1, 256, 355),
            (2, 3, 4),
            (3, 5, 16),
            (4, 5, 6),
            (10, 14, 1471),
            (17, 20, 1351),
            (100, 101, 102),
            (128, 256, 116),
            (255, 256, 257),
            (3, 5, 16),
        ]
    );
}
