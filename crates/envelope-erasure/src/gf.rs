//! The field GF(2^8) of the Go coder `klauspost/reedsolomon`.
//!
//! The polynomial is `x^8 + x^4 + x^3 + x^2 + 1` (`0x11d`) and the generator
//! is 2. Addition and subtraction are both XOR, so the module has no function
//! for them. The log table and the exp table are built at compile time.

/// The reduction polynomial of the field, with the `x^8` bit.
pub(crate) const POLYNOMIAL: u16 = 0x11d;

/// The generator of the multiplicative group. Its 255 powers are the 255
/// non-zero elements.
#[cfg(test)]
pub(crate) const GENERATOR: u8 = 2;

/// The number of non-zero elements, and the period of each power.
const ORDER: usize = 255;

/// `EXP[i]` is `GENERATOR^i`, for `i` in `0..255`.
static EXP: [u8; ORDER] = TABLES.exp;

/// `LOG[a]` is the `i` with `GENERATOR^i == a`, for each non-zero `a`.
/// `LOG[0]` is 0 and no function reads it.
static LOG: [u8; 256] = TABLES.log;

const TABLES: Tables = Tables::build();

/// The log table and the exp table of the field.
struct Tables {
    log: [u8; 256],
    exp: [u8; ORDER],
}

impl Tables {
    /// Multiplies by the generator 255 times, and reduces by the polynomial
    /// after each step.
    const fn build() -> Tables {
        let mut log = [0; 256];
        let mut exp = [0; ORDER];
        let mut value: u16 = 1;
        let mut i = 0;
        while i < ORDER {
            // value < 0x100 here, and i < 255, so each cast keeps all bits.
            exp[i] = value as u8;
            log[value as usize] = i as u8;
            value <<= 1;
            if value & 0x100 != 0 {
                value ^= POLYNOMIAL;
            }
            i += 1;
        }
        Tables { log, exp }
    }
}

/// Gives `GENERATOR^(log_a + log_b)`. Each log is less than 255.
fn exp_of_sum(log_a: u8, log_b: u8) -> u8 {
    let sum = usize::from(log_a) + usize::from(log_b);
    EXP[if sum >= ORDER { sum - ORDER } else { sum }]
}

/// Multiplies two elements.
pub(crate) fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    exp_of_sum(LOG[usize::from(a)], LOG[usize::from(b)])
}

/// Gives the element `x` with `mul(a, x) == 1`.
///
/// # Panics
///
/// Panics if `a` is zero. A caller that gives zero has a bug.
pub(crate) fn inv(a: u8) -> u8 {
    assert!(a != 0, "zero has no inverse");
    // 255 - log a is in 1..=255. The value 255 is the exponent 0.
    let log = ORDER - usize::from(LOG[usize::from(a)]);
    EXP[if log == ORDER { 0 } else { log }]
}

/// Divides `a` by `b`.
///
/// # Panics
///
/// Panics if `b` is zero. A caller that gives zero has a bug.
pub(crate) fn div(a: u8, b: u8) -> u8 {
    assert!(b != 0, "division by zero");
    mul(a, inv(b))
}

/// Multiplies each byte of `input` by `c` and adds the product to the byte
/// at the same index of `out`. This is one term of a matrix row times the
/// shards, the inner loop of the coder.
///
/// The function makes the 256 products of `c` one time. Then each byte
/// costs one table read and one XOR.
///
/// # Panics
///
/// Panics if `input` and `out` have different lengths. A caller that gives
/// different lengths has a bug.
pub(crate) fn mul_add(c: u8, input: &[u8], out: &mut [u8]) {
    assert_eq!(
        input.len(),
        out.len(),
        "the input and the output have different lengths"
    );
    match c {
        0 => {}
        1 => {
            for (o, &x) in out.iter_mut().zip(input) {
                *o ^= x;
            }
        }
        _ => {
            let mut products = [0; 256];
            for (x, product) in (0..=u8::MAX).zip(products.iter_mut()) {
                *product = mul(c, x);
            }
            for (o, &x) in out.iter_mut().zip(input) {
                *o ^= products[usize::from(x)];
            }
        }
    }
}

/// Raises `a` to the power `n`. As in the Go function `galExp`, `exp(0, 0)`
/// is 1.
// Only the tests use the powers: the Vandermonde matrix of the Go
// construction.
#[cfg(test)]
pub(crate) fn exp(a: u8, n: usize) -> u8 {
    if n == 0 {
        return 1;
    }
    if a == 0 {
        return 0;
    }
    // The power has the period 255. The remainder keeps the product small.
    let log = usize::from(LOG[usize::from(a)]) * (n % ORDER) % ORDER;
    EXP[log]
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod mul_add_tests;
