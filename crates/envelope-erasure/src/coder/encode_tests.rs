//! The tests of [`Coder::encode_row`]: the Go-written shard sets, the
//! ported Go tests, the errors, and random input against the oracle.

use reed_solomon_erasure::galois_8::ReedSolomon;

use super::reconstruct_tests::{
    SplitMix64, assert_one_more_erasure_fails, assert_reconstructs, random_geometry,
};
use super::tests::{go_shard_sets, read_shards};
use super::*;

/// Gives the `n - k` parity shards of `data`, from one row buffer that
/// each call of [`Coder::encode_row`] reuses.
fn encode_parity(coder: &Coder, data: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut row = vec![0; data.first().map_or(0, |shard| shard.len())];
    (coder.k()..coder.n())
        .map(|j| {
            assert_eq!(coder.encode_row(j, data, &mut row), Ok(()), "row {j}");
            row.clone()
        })
        .collect()
}

#[test]
fn test_encode_row_go_shard_sets_give_each_go_parity_shard() {
    // The stop rule: each parity shard of each Go-written set, byte for
    // byte. One row buffer holds each parity row in turn.
    let mut checked = Vec::new();
    for (dir, k, n) in go_shard_sets() {
        let shards = read_shards(&dir, n);
        let coder = Coder::new(k, n).expect("valid geometry");
        let data: Vec<&[u8]> = shards[..k].iter().map(Vec::as_slice).collect();
        let parity = encode_parity(&coder, &data);
        for (r, (got, want)) in parity.iter().zip(&shards[k..]).enumerate() {
            // No shard byte goes into the message.
            assert!(
                got == want,
                "{}: parity shard {} differs",
                dir.display(),
                k + r
            );
        }
        checked.push((k, n, parity.len()));
    }
    assert_eq!(
        checked,
        [
            (1, 2, 1),
            (1, 256, 255),
            (2, 3, 1),
            (3, 5, 2),
            (4, 5, 1),
            (10, 14, 4),
            (17, 20, 3),
            (100, 101, 1),
            (128, 256, 128),
            (255, 256, 1),
            (3, 5, 2),
        ]
    );
}

/// Calls [`Coder::encode_row`] and checks that the call does not panic.
/// Caller input never causes a panic.
fn encode_row_no_panic(
    coder: &Coder,
    j: usize,
    data: &[&[u8]],
    out: &mut [u8],
) -> Result<(), Error> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        coder.encode_row(j, data, out)
    }))
    .unwrap_or_else(|_| panic!("encode_row({j}) panicked"))
}

#[test]
fn test_encode_row_index_outside_the_parity_rows_gives_the_row_error() {
    let data: [&[u8]; 3] = [&[1, 2], &[3, 4], &[5, 6]];
    let coder = Coder::new(3, 5).expect("valid geometry");
    for j in [0, 1, 2, 5, 6, usize::MAX] {
        let mut out = [0x5a; 2];
        assert_eq!(
            encode_row_no_panic(&coder, j, &data, &mut out),
            Err(Error::ParityRow { row: j, k: 3, n: 5 }),
            "row {j}"
        );
        assert_eq!(out, [0x5a; 2], "row {j}: the output changed on an error");
    }
    for j in [3, 4] {
        let mut out = [0; 2];
        assert_eq!(
            encode_row_no_panic(&coder, j, &data, &mut out),
            Ok(()),
            "row {j}"
        );
    }
}

#[test]
fn test_encode_row_first_and_last_row_of_the_limits_are_parity_rows() {
    // The limits of the geometry: one data shard, and one parity shard.
    for (k, n) in [(1, 2), (1, 256), (255, 256), (128, 256)] {
        let coder = Coder::new(k, n).expect("valid geometry");
        let shards: Vec<Vec<u8>> = (0..k)
            .map(|i| vec![u8::try_from(i % 251).expect("small"); 3])
            .collect();
        let data: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
        let mut out = [0; 3];
        for j in [k, n - 1] {
            assert_eq!(
                encode_row_no_panic(&coder, j, &data, &mut out),
                Ok(()),
                "({k}, {n}) row {j}"
            );
        }
        for j in [k - 1, n] {
            assert_eq!(
                encode_row_no_panic(&coder, j, &data, &mut out),
                Err(Error::ParityRow { row: j, k, n }),
                "({k}, {n}) row {j}"
            );
        }
    }
}

#[test]
fn test_encode_row_wrong_data_count_gives_the_count_error() {
    let shard: &[u8] = &[7; 4];
    let coder = Coder::new(3, 5).expect("valid geometry");
    for count in [0, 1, 2, 4, 5, 6] {
        let data = vec![shard; count];
        let mut out = [0x5a; 4];
        assert_eq!(
            encode_row_no_panic(&coder, 3, &data, &mut out),
            Err(Error::DataShardCount {
                need: 3,
                have: count
            }),
            "{count} data shards"
        );
        assert_eq!(out, [0x5a; 4], "{count} data shards: the output changed");
    }
}

#[test]
fn test_encode_row_different_lengths_give_the_shard_size_error() {
    let coder = Coder::new(3, 5).expect("valid geometry");
    let (short, long, good): (&[u8], &[u8], &[u8]) = (&[1; 3], &[1; 5], &[1; 4]);
    // A short data shard at each index, a long data shard, and an output
    // that is shorter or longer than the data shards.
    let cases: [(&[&[u8]], usize); 6] = [
        (&[short, good, good], 4),
        (&[good, short, good], 4),
        (&[good, good, short], 4),
        (&[good, long, good], 4),
        (&[good, good, good], 3),
        (&[good, good, good], 5),
    ];
    for (case, (data, out_len)) in cases.iter().enumerate() {
        let mut out = vec![0x5a; *out_len];
        assert_eq!(
            encode_row_no_panic(&coder, 4, data, &mut out),
            Err(Error::ShardSize),
            "case {case}"
        );
        assert!(
            out.iter().all(|&b| b == 0x5a),
            "case {case}: the output changed"
        );
    }
}

#[test]
fn test_encode_row_checks_the_row_then_the_count_then_the_lengths() {
    // The Go library checks the shard count before the shard lengths.
    let coder = Coder::new(3, 5).expect("valid geometry");
    let (short, good): (&[u8], &[u8]) = (&[1; 3], &[1; 4]);
    let mut out = [0; 4];
    assert_eq!(
        encode_row_no_panic(&coder, 7, &[short, good], &mut out),
        Err(Error::ParityRow { row: 7, k: 3, n: 5 })
    );
    assert_eq!(
        encode_row_no_panic(&coder, 3, &[short, good], &mut out),
        Err(Error::DataShardCount { need: 3, have: 2 })
    );
}

#[test]
fn test_encode_row_old_bytes_of_the_output_do_not_go_into_the_row() {
    let mut rng = SplitMix64(0x01d);
    let coder = Coder::new(4, 7).expect("valid geometry");
    let shards: Vec<Vec<u8>> = (0..4).map(|_| rng.bytes(32)).collect();
    let data: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
    for j in 4..7 {
        let mut want = vec![0; 32];
        assert_eq!(coder.encode_row(j, &data, &mut want), Ok(()));
        let mut got = rng.bytes(32);
        got[0] |= 1;
        assert_eq!(coder.encode_row(j, &data, &mut got), Ok(()));
        assert!(got == want, "row {j}: the old bytes went into the row");
    }
}

#[test]
fn test_encode_row_empty_shards_give_an_empty_row() {
    // A shard set always has shards of at least one byte, because the
    // split refuses a ciphertext shorter than k. The empty case still
    // gives a result and no panic.
    let coder = Coder::new(3, 5).expect("valid geometry");
    let mut out: [u8; 0] = [];
    for j in 3..5 {
        assert_eq!(
            encode_row_no_panic(&coder, j, &[&[], &[], &[]], &mut out),
            Ok(()),
            "row {j}"
        );
    }
}

/// The cases of the Go `splitCases`: `(k, n, ciphertext length)`. Five
/// lengths do not divide by `k`.
const SPLIT_CASES: [(usize, usize, usize); 10] = [
    (1, 2, 1),
    (1, 2, 7),
    (3, 4, 3),
    (3, 5, 3),
    (3, 5, 4),
    (3, 5, 10),
    (3, 5, 184),
    (5, 8, 17),
    (7, 10, 100),
    (128, 256, 200),
];

/// Gives the padded buffer of `ciphertext`: `k · stripe_len` bytes, with
/// zeros after the ciphertext.
fn padded(coder: &Coder, ciphertext: &[u8]) -> (Vec<u8>, usize) {
    let len = u64::try_from(ciphertext.len()).expect("the length fits in u64");
    let stripe_len = usize::try_from(coder.stripe_len(len)).expect("small");
    let mut buffer = ciphertext.to_vec();
    buffer.resize(coder.k() * stripe_len, 0);
    (buffer, stripe_len)
}

/// Gives the `n - k` parity shards that the oracle encodes from `data`.
fn oracle_parity(k: usize, n: usize, data: &[&[u8]]) -> Vec<Vec<u8>> {
    let oracle = ReedSolomon::new(k, n - k).expect("the oracle takes the geometry");
    let mut parity = vec![vec![0; data[0].len()]; n - k];
    oracle
        .encode_sep(data, &mut parity)
        .expect("the oracle encodes");
    parity
}

#[test]
fn test_encode_row_go_split_cases_equal_the_oracle_parity() {
    // The Go test TestSplitEncodesParity: the data shards are views of the
    // padded ciphertext, and each parity shard equals the parity of an
    // independent encoder. The first byte is not zero, because zero input
    // gives zero parity.
    let mut rng = SplitMix64(0x5711);
    for (k, n, len) in SPLIT_CASES {
        let coder = Coder::new(k, n).expect("valid geometry");
        let mut ciphertext = rng.bytes(len);
        ciphertext[0] |= 1;
        let (buffer, stripe_len) = padded(&coder, &ciphertext);
        let data: Vec<&[u8]> = buffer.chunks_exact(stripe_len).collect();
        assert_eq!(data.len(), k, "({k}, {n}) length {len}");
        let parity = encode_parity(&coder, &data);
        assert!(
            parity == oracle_parity(k, n, &data),
            "({k}, {n}) length {len}: the parity differs"
        );
    }
}

#[test]
fn test_encode_row_each_pattern_for_each_small_geometry() {
    // Layer 4 with the parity of encode_row: each geometry with n <= 8 and
    // each erasure pattern of at most n - k slots gives the data.
    let mut rng = SplitMix64(0x4);
    let mut patterns = 0;
    for n in 2..=8 {
        for k in 1..n {
            let coder = Coder::new(k, n).expect("valid geometry");
            let stripe_len = rng.in_range(1, 16);
            let shards = encode_set(&coder, (0..k).map(|_| rng.bytes(stripe_len)).collect());
            for mask in 0_u32..1 << n {
                if mask.count_ones() as usize <= n - k {
                    let erased: Vec<usize> = (0..n).filter(|&i| mask & 1 << i != 0).collect();
                    assert_reconstructs(&coder, &shards, &erased, &format!("({k}, {n})"));
                    patterns += 1;
                }
            }
        }
    }
    // The sum over n in 2..=8 and k in 1..n of the patterns of at most
    // n - k slots.
    assert_eq!(patterns, 1785);
}

/// Gives the `n` shards of a set: the data shards and the parity shards
/// that encode_row gives from them.
fn encode_set(coder: &Coder, mut shards: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let data: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
    let parity = encode_parity(coder, &data);
    shards.extend(parity);
    shards
}

/// Gives the seed of a property test. The variable `ENVELOPE_ERASURE_SEED`
/// gives the seed of a failed run again, in decimal or with the prefix
/// `0x`. If not, each run gets a new seed from the system.
fn property_seed() -> u64 {
    match std::env::var("ENVELOPE_ERASURE_SEED") {
        Ok(text) => {
            let parsed = match text.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16),
                None => text.parse(),
            };
            parsed.unwrap_or_else(|e| panic!("ENVELOPE_ERASURE_SEED {text:?}: {e}"))
        }
        Err(_) => getrandom::u64().expect("the system gives a seed"),
    }
}

#[test]
fn test_encode_row_then_reconstruct_data_random_erasures_give_the_data() {
    // Layer 5: a random geometry, a random ciphertext length (also lengths
    // that k does not divide), random data and random erasures. One more
    // erasure than n - k gives the error with the two counts. Each message
    // names the seed.
    let seed = property_seed();
    let mut rng = SplitMix64(seed);
    for case in 0..300 {
        let (k, n) = random_geometry(&mut rng);
        let coder = Coder::new(k, n).expect("valid geometry");
        let len = rng.in_range(k, 48 * k);
        let (buffer, stripe_len) = padded(&coder, &rng.bytes(len));
        let shards = encode_set(
            &coder,
            buffer
                .chunks_exact(stripe_len)
                .map(<[u8]>::to_vec)
                .collect(),
        );
        let label = format!("seed {seed:#x} case {case}: ({k}, {n}) length {len}");
        let count = rng.in_range(0, n - k);
        let erased = rng.indices(n, count);
        assert_reconstructs(&coder, &shards, &erased, &label);
        let erased = rng.indices(n, n - k);
        assert_reconstructs(&coder, &shards, &erased, &label);
        assert_one_more_erasure_fails(&coder, &shards, &erased, &label);
    }
}

#[test]
fn test_encode_row_random_input_equals_the_oracle() {
    // Layer 6: the same random data shards give the same parity in this
    // coder and in the oracle. Each message names the seed.
    let seed = property_seed();
    let mut rng = SplitMix64(seed);
    for case in 0..300 {
        let (k, n) = random_geometry(&mut rng);
        let coder = Coder::new(k, n).expect("valid geometry");
        let stripe_len = rng.in_range(1, 64);
        let shards: Vec<Vec<u8>> = (0..k).map(|_| rng.bytes(stripe_len)).collect();
        let data: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
        let want = oracle_parity(k, n, &data);
        let mut row = rng.bytes(stripe_len);
        for (j, want) in (k..n).zip(&want) {
            assert_eq!(coder.encode_row(j, &data, &mut row), Ok(()));
            assert!(
                row == *want,
                "seed {seed:#x} case {case}: ({k}, {n}) stripe {stripe_len} row {j} differs"
            );
        }
    }
}

/// Gives the body of the function `name` in the source file `file` of the
/// crate, from its first `{` to the matching `}`, with no comments.
fn function_body(file: &str, name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
    let source =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let code: String = source
        .lines()
        .map(|line| line.split_once("//").map_or(line, |(code, _)| code))
        .collect::<Vec<_>>()
        .join("\n");
    let start = code
        .find(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("{file} has no fn {name}"));
    let open = start + code[start..].find('{').expect("the function has a body");
    let mut depth = 0;
    for (offset, c) in code[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return code[open..=open + offset].to_owned();
                }
            }
            _ => {}
        }
    }
    panic!("{file}: the body of fn {name} has no end");
}

/// Gives each call token of `body`, in order: `.name` for a method call,
/// and the full path (`gf::mul_add`, `Ok`, `assert_eq!`) for each other
/// call. A call token is a name that comes immediately before `(`. The
/// text of string literals is not code, so the function skips it.
fn call_tokens(body: &str) -> Vec<String> {
    let mut code = String::with_capacity(body.len());
    let mut in_string = false;
    let mut escaped = false;
    for c in body.chars() {
        if in_string {
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_string = false,
                _ => {}
            }
            continue;
        }
        if c == '"' {
            in_string = true;
        }
        code.push(c);
    }
    let bytes = code.as_bytes();
    let is_name = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut tokens = Vec::new();
    for (open, _) in code.match_indices('(') {
        let mut start = open;
        if start > 0 && bytes[start - 1] == b'!' {
            start -= 1;
        }
        let name_end = start;
        while start > 0 && is_name(bytes[start - 1]) {
            start -= 1;
        }
        if start == name_end {
            continue;
        }
        if start > 0 && bytes[start - 1] == b'.' {
            tokens.push(format!(".{}", &code[start..open]));
            continue;
        }
        // The path segments before the name: `a::b::name`.
        while start >= 2 && &code[start - 2..start] == "::" {
            let mut segment = start - 2;
            while segment > 0 && is_name(bytes[segment - 1]) {
                segment -= 1;
            }
            start = segment;
        }
        tokens.push(code[start..open].to_owned());
    }
    tokens
}

#[test]
fn test_call_tokens_give_each_method_path_and_macro_call() {
    let body = r#"{ let x = gf::mul_add(a, b.len(), c); self.clear(out); Ok(x)
        assert_eq!(f(1), usize::from(2), "g(h)"); (r + 1) * 2 }"#;
    assert_eq!(
        call_tokens(body),
        [
            "gf::mul_add",
            ".len",
            ".clear",
            "Ok",
            "assert_eq!",
            "f",
            "usize::from",
        ]
    );
}

#[test]
fn test_encode_row_and_each_function_that_it_calls_allocate_nothing() {
    // The split pipeline calls encode_row one time for each parity shard
    // of a large file. Thus no call can allocate. The gate reads the full
    // body of encode_row and of each crate function that it calls. Each
    // call token must be in an exact allowlist. A call that is not in the
    // list fails the test with its name, so a new helper needs a review
    // and a row in the list.
    let allocating = [
        "Vec",
        "vec!",
        "Box",
        "String",
        "format!",
        "to_vec",
        "to_owned",
        "collect",
        "clone",
        "with_capacity",
        "push",
        "extend",
        "resize",
        "insert",
        "Rc",
        "Arc",
    ];
    // Calls of the standard library and of the language that do not
    // allocate.
    let leaf_calls = [
        "Ok",
        "Err",
        ".len",
        ".iter",
        ".iter_mut",
        ".any",
        ".fill",
        ".zip",
        "usize::from",
        "assert_eq!",
    ];
    // The crate functions that the gate walks into: the call token, the
    // file and the name of the function.
    let crate_calls = [
        ("gf::mul_add", "src/gf.rs", "mul_add"),
        ("mul", "src/gf.rs", "mul"),
        ("exp_of_sum", "src/gf.rs", "exp_of_sum"),
        (".row", "src/matrix.rs", "row"),
    ];
    let mut pending = vec![("src/coder.rs", "encode_row")];
    let mut visited = Vec::new();
    while let Some((file, name)) = pending.pop() {
        if visited.contains(&(file, name)) {
            continue;
        }
        visited.push((file, name));
        let body = function_body(file, name);
        for token in allocating {
            assert!(!body.contains(token), "fn {name} of {file} names {token}");
        }
        for call in call_tokens(&body) {
            if leaf_calls.contains(&call.as_str()) {
                continue;
            }
            let callee = crate_calls
                .iter()
                .find(|(token, _, _)| *token == call)
                .unwrap_or_else(|| {
                    panic!("fn {name} of {file} calls {call}, which is not in the allowlist")
                });
            pending.push((callee.1, callee.2));
        }
    }
    visited.sort_unstable();
    assert_eq!(
        visited,
        [
            ("src/coder.rs", "encode_row"),
            ("src/gf.rs", "exp_of_sum"),
            ("src/gf.rs", "mul"),
            ("src/gf.rs", "mul_add"),
            ("src/matrix.rs", "row"),
        ],
        "the functions that encode_row reaches"
    );
}
