//! Fuzzes `Coder::reconstruct_data` with arbitrary slots and lengths.
//!
//! The input gives the geometry, the slot count, the shard length, a mask
//! of present slots, the length of each slot and the shard bytes. No input
//! can cause a panic. The target checks each result:
//!
//! - An error leaves each slot as it was, and the error is the error that
//!   the slots give.
//! - A success keeps each present shard in its slot, fills each data slot
//!   with a shard of the common length, and leaves each missing parity slot
//!   empty.
//! - A success makes a code word: the data shards and the `k` shards that
//!   the coder used. Each other pattern of at least `k` of these shards
//!   gives the same data shards.
#![no_main]

use envelope_erasure::{Coder, Error};
use libfuzzer_sys::fuzz_target;

/// Gives the input bytes one at a time, and zeros after the end.
struct Input<'a>(std::slice::Iter<'a, u8>);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        self.0.next().copied().unwrap_or(0)
    }

    fn index(&mut self, count: usize) -> usize {
        usize::from(self.byte()) % count
    }
}

fn is_present(slot: &Option<Vec<u8>>) -> bool {
    slot.as_ref().is_some_and(|shard| !shard.is_empty())
}

/// The error that `reconstruct_data` must give for the slots, or `None`.
fn expected_error(coder: &Coder, slots: &[Option<Vec<u8>>]) -> Option<Error> {
    if slots.len() != coder.n() {
        return Some(Error::WrongSliceLength);
    }
    let present: Vec<&Vec<u8>> = slots.iter().flatten().filter(|s| !s.is_empty()).collect();
    if present.len() < coder.k() {
        return Some(Error::TooFewShards {
            need: coder.k(),
            have: present.len(),
        });
    }
    if present.iter().any(|s| s.len() != present[0].len()) {
        return Some(Error::ShardSize);
    }
    None
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data.iter());
    let n = 2 + input.index(255);
    let k = 1 + input.index(n - 1);
    let coder = Coder::new(k, n).expect("a valid geometry");
    let count = match input.byte() {
        0xff => n + 1,
        0xfe => n - 1,
        _ => n,
    };
    let stripe_len = 1 + input.index(32);
    let mut slots: Vec<Option<Vec<u8>>> = (0..count)
        .map(|_| {
            let mode = input.byte();
            match mode % 8 {
                0 | 1 => None,
                2 => Some(Vec::new()),
                // A length that differs from the common length.
                3 if mode >= 0xf0 => Some(vec![mode; stripe_len + 1]),
                _ => Some((0..stripe_len).map(|_| input.byte()).collect()),
            }
        })
        .collect();
    let before = slots.clone();
    let want = expected_error(&coder, &slots);
    let used: Vec<usize> = (0..count).filter(|&i| is_present(&before[i])).take(k).collect();

    match coder.reconstruct_data(&mut slots) {
        Err(error) => {
            assert_eq!(Some(error), want, "the wrong error");
            assert_eq!(slots, before, "a slot changed on an error");
            return;
        }
        Ok(()) => assert_eq!(want, None, "no error"),
    }
    assert_eq!(slots.len(), n, "the slot count changed");
    // Each present shard has this length. It is not always stripe_len.
    let common_len = before[used[0]].as_ref().map_or(0, Vec::len);
    for (i, (slot, old)) in slots.iter().zip(&before).enumerate() {
        if is_present(old) {
            assert_eq!(slot, old, "present slot {i} changed");
        } else if i < k {
            let shard = slot.as_ref().expect("each data slot is filled");
            assert_eq!(shard.len(), common_len, "data slot {i} length");
        } else {
            assert_eq!(slot, old, "missing parity slot {i} changed");
        }
    }

    // The code word: the data slots and the used parity slots. Erase other
    // slots of it, keep at least k, and reconstruct again.
    let mut word: Vec<Option<Vec<u8>>> = slots
        .iter()
        .enumerate()
        .map(|(i, slot)| (i < k || used.contains(&i)).then(|| slot.clone()).flatten())
        .collect();
    let mut present = word.iter().filter(|slot| slot.is_some()).count();
    for i in 0..n {
        if present > k && word[i].is_some() && input.byte() % 2 == 1 {
            word[i] = None;
            present -= 1;
        }
    }
    coder
        .reconstruct_data(&mut word)
        .expect("a code word with k shards reconstructs");
    assert_eq!(word[..k], slots[..k], "the code word gives other data");
});
