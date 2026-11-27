use std::panic;

use super::*;

/// Multiplies two elements bit by bit, with no table: the shift-and-add
/// product, reduced by the polynomial after each shift.
fn bitwise_mul(a: u8, b: u8) -> u8 {
    let mut a = u16::from(a);
    let mut b = b;
    let mut product: u16 = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        b >>= 1;
        a <<= 1;
        if a & 0x100 != 0 {
            a ^= 0x11d;
        }
    }
    u8::try_from(product).expect("the product is reduced below 0x100")
}

/// Raises `a` to the power `n` with the bitwise multiply.
fn bitwise_pow(a: u8, n: usize) -> u8 {
    (0..n).fold(1, |acc, _| bitwise_mul(acc, a))
}

#[test]
fn test_polynomial_is_the_polynomial_of_the_go_coder() {
    // klauspost/reedsolomon generatingPolynomial = 29 (0x1d), with the x^8 bit.
    assert_eq!(POLYNOMIAL, 0x11d);
    assert_eq!(GENERATOR, 2);
}

#[test]
fn test_mul_each_pair_equals_the_bitwise_reference() {
    for a in 0..=u8::MAX {
        for b in 0..=u8::MAX {
            assert_eq!(mul(a, b), bitwise_mul(a, b), "{a} * {b}");
        }
    }
}

#[test]
fn test_exp_table_holds_the_powers_of_the_generator() {
    for (i, &value) in EXP.iter().enumerate() {
        assert_eq!(value, bitwise_pow(GENERATOR, i), "2^{i}");
        assert_eq!(usize::from(LOG[usize::from(value)]), i, "log 2^{i}");
    }
    // Generator 2 is primitive: its 255 powers are the 255 non-zero elements.
    let mut seen = [false; 256];
    for &value in &EXP {
        assert!(!seen[usize::from(value)], "2^i repeats {value}");
        seen[usize::from(value)] = true;
    }
    assert!(!seen[0], "0 is not a power of the generator");
}

#[test]
fn test_inv_each_non_zero_element_gives_one() {
    for a in 1..=u8::MAX {
        let inverse = inv(a);
        assert_eq!(mul(a, inverse), 1, "{a} * inv({a})");
        assert_eq!(bitwise_mul(a, inverse), 1, "{a} * inv({a}) bitwise");
    }
}

#[test]
#[should_panic(expected = "zero has no inverse")]
fn test_inv_zero_panics() {
    let _ = inv(0);
}

#[test]
fn test_div_each_pair_undoes_mul() {
    for b in 1..=u8::MAX {
        assert_eq!(div(0, b), 0, "0 / {b}");
        for a in 0..=u8::MAX {
            assert_eq!(div(mul(a, b), b), a, "({a} * {b}) / {b}");
            assert_eq!(bitwise_mul(div(a, b), b), a, "({a} / {b}) * {b}");
        }
    }
}

#[test]
#[should_panic(expected = "division by zero")]
fn test_div_by_zero_panics() {
    let _ = div(1, 0);
}

#[test]
fn test_exp_equals_repeated_mul() {
    // 600 exponents pass the period 255 two times.
    for a in 0..=u8::MAX {
        let mut power = 1;
        for n in 0..600 {
            assert_eq!(exp(a, n), power, "{a}^{n}");
            power = bitwise_mul(power, a);
        }
    }
}

#[test]
fn test_exp_zero_to_the_zero_is_one() {
    // The Go function galExp checks n == 0 first. Row 0 of the Vandermonde
    // matrix starts with this value.
    assert_eq!(exp(0, 0), 1);
    assert_eq!(exp(0, 1), 0);
    assert_eq!(exp(0, 255), 0);
}

#[test]
fn test_exp_large_exponent_does_not_overflow() {
    assert_eq!(exp(2, usize::MAX), bitwise_pow(2, usize::MAX % 255));
    assert_eq!(exp(3, 255 * 7 + 4), bitwise_pow(3, 4));
    // log 2 is 1, so only a base with a larger log can overflow log * n.
    // An overflow panics in a test build. catch_unwind changes that panic
    // into a failed assertion.
    for a in [4, 0x8e, u8::MAX] {
        for n in [usize::MAX, usize::MAX - 1, usize::MAX / 2 + 3] {
            let got = panic::catch_unwind(|| exp(a, n)).ok();
            assert_eq!(got, Some(bitwise_pow(a, n % 255)), "{a}^{n}");
        }
    }
}

#[test]
fn test_mul_is_commutative_for_each_pair() {
    for a in 0..=u8::MAX {
        for b in 0..=u8::MAX {
            assert_eq!(mul(a, b), mul(b, a), "{a}, {b}");
        }
    }
}

#[test]
fn test_mul_is_associative_and_distributive_for_each_triple() {
    // All 2^24 triples. This includes each random triple.
    for a in 0..=u8::MAX {
        for b in 0..=u8::MAX {
            let ab = mul(a, b);
            for c in 0..=u8::MAX {
                assert_eq!(mul(ab, c), mul(a, mul(b, c)), "({a} * {b}) * {c}");
                assert_eq!(mul(a, b ^ c), ab ^ mul(a, c), "{a} * ({b} + {c})");
            }
        }
    }
}

#[test]
fn test_one_is_the_identity_and_zero_absorbs() {
    for a in 0..=u8::MAX {
        assert_eq!(mul(a, 1), a);
        assert_eq!(mul(a, 0), 0);
        assert_eq!(mul(0, a), 0);
    }
}

#[test]
fn test_tables_build_at_run_time_gives_the_compile_time_tables() {
    // The statics come from the same const fn at compile time.
    let tables = Tables::build();
    assert_eq!(tables.exp, EXP);
    assert_eq!(tables.log, LOG);
}
