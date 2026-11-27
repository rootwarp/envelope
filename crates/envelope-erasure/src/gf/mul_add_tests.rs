//! The tests of [`mul_add`]. The tests of the module compare [`mul`] with
//! a bitwise reference for each pair, so these tests use [`mul`].

use super::*;

#[test]
fn test_mul_add_each_coefficient_adds_the_bitwise_product() {
    // Each byte value as input, on top of an output that is not zero.
    let input: Vec<u8> = (0..=u8::MAX).collect();
    let start: Vec<u8> = input.iter().map(|&x| x.wrapping_mul(7) ^ 0x5a).collect();
    for c in 0..=u8::MAX {
        let mut out = start.clone();
        mul_add(c, &input, &mut out);
        for ((&got, &x), &before) in out.iter().zip(&input).zip(&start) {
            assert_eq!(got, before ^ mul(c, x), "{c} * {x} + {before}");
        }
    }
}

#[test]
fn test_mul_add_empty_input_changes_nothing() {
    let mut out: [u8; 0] = [];
    mul_add(9, &[], &mut out);
    assert_eq!(out, []);
}

#[test]
#[should_panic(expected = "the input and the output have different lengths")]
fn test_mul_add_different_lengths_panics() {
    let mut out = [0; 2];
    mul_add(3, &[1, 2, 3], &mut out);
}
