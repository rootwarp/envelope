use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use super::*;

/// The MAC key of the committed vectors of the Go tests.
const GOLDEN_MAC_KEY: [u8; MAC_LEN] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
];

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// The `(3, 5)` manifest of the Go golden vectors: digest `i` holds the
/// bytes `32 * i` to `32 * i + 31`, and the MAC is 32 zero bytes.
fn golden35() -> Manifest {
    let digests = (0..5u8)
        .map(|i| (0..32u8).map(|j| i * 32 + j).collect())
        .collect();
    Manifest {
        fields: Fields {
            version: VERSION,
            mac_source: MAC_SOURCE_SCALAR,
            mac_key_id: Vec::new(),
            k: 3,
            n: 5,
            ciphertext_len: 1_048_576,
            stripe_len: 349_526,
            digests,
        },
        mac: vec![0; MAC_LEN],
    }
}

/// A v1 manifest of `(k, n)` with zero digests and a zero MAC.
fn shaped(k: i64, n: i64) -> Manifest {
    let mut m = golden35();
    m.fields.k = k;
    m.fields.n = n;
    m.fields.ciphertext_len = 0;
    m.fields.stripe_len = 0;
    m.fields.digests = (0..n).map(|_| vec![0; DIGEST_LEN]).collect();
    m
}

fn reference_hmac(key: &[u8], input: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC key");
    mac.update(input);
    mac.finalize().into_bytes().to_vec()
}

#[test]
fn test_mac_input_golden_vector() {
    // The committed macInput vector of the Go tests: the frozen wire format.
    let want = hex(concat!(
        "00000001000000030000000500000000001000000000000000055556",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    ));
    assert_eq!(want.len(), 188);
    let want_mac = hex("b8122203093f5e00c4f8bc529214a387b3206db4b5960f62b68a74ceb831cc84");

    let got = golden35().mac_input().expect("mac input");
    assert_eq!(got, want);
    let key = MacKey::new(&GOLDEN_MAC_KEY);
    assert_eq!(hmac_sha256(&key, &got).to_vec(), want_mac);
    assert_eq!(reference_hmac(&GOLDEN_MAC_KEY, &got), want_mac);
}

#[test]
fn test_mac_input_length_is_28_and_32_for_each_digest() {
    for n in [2, 4, 5, 16, 256] {
        let input = shaped(1, n).mac_input().expect("mac input");
        assert_eq!(input.len() as i64, 28 + 32 * n, "n={n}");
    }
}

#[test]
fn test_mac_input_field_offsets_are_big_endian() {
    let mut m = golden35();
    m.fields.version = 0x0102_0304;
    m.fields.ciphertext_len = 0x1112_1314_1516_1718;
    m.fields.stripe_len = 0x2122_2324_2526_2728;
    m.fields.digests = (0..5u8).map(|i| vec![0xa0 + i; DIGEST_LEN]).collect();

    let input = m.mac_input().expect("mac input");
    assert_eq!(input.len(), 28 + 32 * 5);
    assert_eq!(input[0..4], [0x01, 0x02, 0x03, 0x04]);
    assert_eq!(input[4..8], 3u32.to_be_bytes());
    assert_eq!(input[8..12], 5u32.to_be_bytes());
    assert_eq!(input[12..20], 0x1112_1314_1516_1718u64.to_be_bytes());
    assert_eq!(input[20..28], 0x2122_2324_2526_2728u64.to_be_bytes());
    for (i, digest) in m.fields.digests.iter().enumerate() {
        let offset = 28 + 32 * i;
        assert_eq!(
            &input[offset..offset + DIGEST_LEN],
            &digest[..],
            "digest {i}"
        );
    }
}

#[test]
fn test_mac_input_excludes_the_mac() {
    let mut m = golden35();
    let before = m.mac_input().expect("mac input");
    m.mac = vec![0xff; MAC_LEN];
    assert_eq!(m.mac_input().expect("mac input"), before);
}

/// A change of one field of a manifest.
type Change = fn(&mut Manifest);

#[test]
fn test_validate_shape_each_bad_field_is_malformed() {
    let cases: &[(&str, Change)] = &[
        ("len(digests) != n", |m| {
            m.fields.digests.pop();
        }),
        ("31-byte digest", |m| m.fields.digests[0].truncate(31)),
        ("33-byte digest", |m| m.fields.digests[0].push(0)),
        ("len(mac) != 32", |m| m.mac.truncate(31)),
        ("33-byte mac", |m| m.mac.push(0)),
        ("k < 1", |m| m.fields.k = 0),
        ("k negative", |m| m.fields.k = -1),
        ("n <= k", |m| {
            m.fields.n = m.fields.k;
            m.fields.digests.truncate(3);
        }),
        ("n > 256", |m| {
            m.fields.k = 1;
            m.fields.n = 257;
            m.fields.digests = vec![vec![0; DIGEST_LEN]; 257];
        }),
        ("negative ciphertext_len", |m| m.fields.ciphertext_len = -1),
        ("negative stripe_len", |m| m.fields.stripe_len = -1),
        ("mac_source != 0", |m| m.fields.mac_source = MAC_SOURCE_PIN),
        ("non-empty mac_key_id", |m| m.fields.mac_key_id = vec![0x01]),
    ];
    for (name, change) in cases {
        let mut m = golden35();
        change(&mut m);
        assert!(
            matches!(m.validate_shape(), Err(Error::Malformed)),
            "validate_shape: {name}"
        );
        assert!(
            matches!(m.mac_input(), Err(Error::Malformed)),
            "mac_input: {name}"
        );
    }
}

#[test]
fn test_validate_shape_edges_of_the_geometry_pass() {
    for (k, n) in [(1, 2), (1, 256), (255, 256), (3, 5)] {
        assert!(shaped(k, n).validate_shape().is_ok(), "k={k} n={n}");
    }
    let mut m = golden35();
    m.fields.ciphertext_len = 0;
    m.fields.stripe_len = 0;
    assert!(m.validate_shape().is_ok());
    m.fields.ciphertext_len = i64::MAX;
    m.fields.stripe_len = i64::MAX;
    assert!(m.validate_shape().is_ok());
}

#[test]
fn test_validate_fields_ignores_the_mac() {
    let mut m = golden35();
    m.mac.clear();
    assert!(m.fields.validate().is_ok());
    assert!(matches!(m.validate_shape(), Err(Error::Malformed)));
}

#[test]
fn test_hmac_sha256_equals_the_reference_hmac() {
    let key = MacKey::new(&[0x5a; MAC_LEN]);
    for input in [&b""[..], b"abc", &[0u8; 200]] {
        assert_eq!(
            hmac_sha256(&key, input).to_vec(),
            reference_hmac(&[0x5a; MAC_LEN], input)
        );
    }
}

#[test]
fn test_mac_key_debug_shows_no_byte() {
    let key = MacKey::new(&[0xab; MAC_LEN]);
    assert_eq!(format!("{key:?}"), "MacKey { .. }");
    assert_eq!(format!("{key:#?}"), "MacKey { .. }");
}

#[test]
fn test_mac_key_as_bytes_gives_the_key() {
    let key = MacKey::new(&GOLDEN_MAC_KEY);
    assert_eq!(key.as_bytes(), &GOLDEN_MAC_KEY);
}

#[test]
fn test_manifest_debug_shows_the_fields_and_the_mac() {
    let mut m = shaped(1, 2);
    m.mac = vec![7];
    assert_eq!(
        format!("{m:?}"),
        concat!(
            "Manifest { fields: Fields { version: 1, mac_source: 0, mac_key_id: [], ",
            "k: 1, n: 2, ciphertext_len: 0, stripe_len: 0, digests: [",
            "[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], ",
            "[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]",
            "] }, mac: [7] }"
        )
    );
}

/// The key id of the v2 golden vector: the bytes `0xa0` to `0xaf`.
fn golden_v2_key_id() -> Vec<u8> {
    (0xa0..0xb0).collect()
}

/// The `(3, 5)` golden manifest as version 2 with the pin source and
/// `key_id`.
fn golden_v2(key_id: Vec<u8>) -> Manifest {
    let mut m = golden35();
    m.fields.version = VERSION_PIN;
    m.fields.mac_source = MAC_SOURCE_PIN;
    m.fields.mac_key_id = key_id;
    m
}

#[test]
fn test_v2_mac_input_golden_vector() {
    // The committed v2 macInput vector of the Go tests: the frozen wire
    // format of version 2.
    let want = hex(concat!(
        "0000000200000001a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        "000000030000000500000000001000000000000000055556",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    ));
    assert_eq!(want.len(), 208);
    let want_mac = hex("03e77824f1552e14c793750dab3d3694d49e572e023fca81375e5ad4c4040c48");

    let got = golden_v2(golden_v2_key_id())
        .mac_input()
        .expect("mac input");
    assert_eq!(got.len(), 208);
    assert_eq!(got, want);
    let key = MacKey::new(&GOLDEN_MAC_KEY);
    assert_eq!(hmac_sha256(&key, &got).to_vec(), want_mac);
    assert_eq!(reference_hmac(&GOLDEN_MAC_KEY, &got), want_mac);
}

#[test]
fn test_v2_mac_input_field_offsets() {
    let key_id: Vec<u8> = (0xb0..0xc0).collect();
    let mut m = golden_v2(key_id.clone());
    m.fields.ciphertext_len = 0x1112_1314_1516_1718;
    m.fields.stripe_len = 0x2122_2324_2526_2728;
    m.fields.digests = (0..5u8).map(|i| vec![0xa0 + i; DIGEST_LEN]).collect();

    let input = m.mac_input().expect("mac input");
    assert_eq!(input.len(), 48 + 32 * 5);
    assert_eq!(input[0..4], VERSION_PIN.to_be_bytes());
    assert_eq!(input[4..8], MAC_SOURCE_PIN.to_be_bytes());
    assert_eq!(input[8..8 + MAC_KEY_ID_LEN], key_id[..]);
    assert_eq!(input[24..28], 3u32.to_be_bytes());
    assert_eq!(input[28..32], 5u32.to_be_bytes());
    assert_eq!(input[32..40], 0x1112_1314_1516_1718u64.to_be_bytes());
    assert_eq!(input[40..48], 0x2122_2324_2526_2728u64.to_be_bytes());
    for (i, digest) in m.fields.digests.iter().enumerate() {
        let offset = 48 + 32 * i;
        assert_eq!(
            &input[offset..offset + DIGEST_LEN],
            &digest[..],
            "digest {i}"
        );
    }
}

#[test]
fn test_v2_mac_input_holds_the_mac_source() {
    // The source is in the v2 input, so a changed source changes the MAC.
    let mut m = golden_v2(golden_v2_key_id());
    let pin = m.mac_input().expect("mac input");
    m.fields.mac_source = MAC_SOURCE_SCALAR;
    let scalar = m.mac_input().expect("mac input");
    assert_ne!(pin, scalar);
    assert_eq!(scalar[4..8], MAC_SOURCE_SCALAR.to_be_bytes());
}

#[test]
fn test_validate_shape_v2_mac_key_id_length() {
    for len in [0, 1, 15, 17, 32] {
        let mut m = golden_v2(vec![0; len]);
        if len == 17 {
            m.fields.mac_key_id[16] = 0x01;
        }
        assert!(
            matches!(m.validate_shape(), Err(Error::Malformed)),
            "validate_shape: {len}-byte key id"
        );
        assert!(
            matches!(m.mac_input(), Err(Error::Malformed)),
            "mac_input: {len}-byte key id"
        );
    }
}

#[test]
fn test_validate_shape_v2_accepts_a_16_byte_key_id_of_each_source() {
    // The check of the known source is a step of open, after the shape
    // check. The shape check looks at the key id only.
    for source in [MAC_SOURCE_SCALAR, MAC_SOURCE_PIN, 99] {
        let mut m = golden_v2(golden_v2_key_id());
        m.fields.mac_source = source;
        assert!(m.validate_shape().is_ok(), "source {source}");
    }
}

#[test]
fn test_v1_mac_does_not_validate_the_v2_input() {
    let key = MacKey::new(&[0x5a; MAC_LEN]);
    let v1 = golden35().mac_input().expect("v1 input");
    let v2 = golden_v2(golden_v2_key_id()).mac_input().expect("v2 input");
    assert_ne!(hmac_sha256(&key, &v1), hmac_sha256(&key, &v2));
}
