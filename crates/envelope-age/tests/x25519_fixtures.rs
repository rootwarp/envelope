//! The X25519 key strings against the Go-written fixtures.
//!
//! Each fixture holds an identity in split form: the bech32 data part, and the
//! scalar in hex. The tests assemble the identity line at run time, so no
//! tracked file holds a native identity line (`fixtures/README.md`).

use std::fs;
use std::path::{Path, PathBuf};

use envelope_age::x25519::{Identity, Recipient};

/// The human-readable part of an identity string. The line adds the
/// separator `1` and the data part.
const IDENTITY_HRP: &str = "AGE-SECRET-KEY-";

/// The recipient of `fixtures/v1-shardset`. The fixture README records no
/// recipient. This value is the output of `envelope recipient` of the Go
/// binary of `develop` @ `66c1e39` for that identity.
const V1_SHARDSET_RECIPIENT: &str =
    "age1ryawkwtyhajxra5j5fc9vptfmaaa24ew9fd84s29xzwmuer2y9usxlgw5s";

/// The ten geometry directories of `fixtures/geometry`.
const GEOMETRIES: [&str; 10] = [
    "1-2", "1-256", "10-14", "100-101", "128-256", "17-20", "2-3", "255-256", "3-5", "4-5",
];

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Assembles the identity line from the data part in `path`.
fn identity_line(path: &Path) -> String {
    format!("{IDENTITY_HRP}1{}", read(path).trim_end())
}

/// Decodes lowercase hex.
fn hex(s: &str) -> Vec<u8> {
    let s = s.trim_end();
    assert_eq!(s.len() % 2, 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// A Go-written X25519 identity in split form.
struct SplitIdentity {
    name: String,
    line: String,
    scalar: Vec<u8>,
}

impl SplitIdentity {
    /// Reads `<prefix>identity.bech32data` and `<prefix>scalar.hex` in `dir`.
    fn read(dir: &Path, prefix: &str) -> SplitIdentity {
        SplitIdentity {
            name: format!("{}/{prefix}", dir.display()),
            line: identity_line(&dir.join(format!("{prefix}identity.bech32data"))),
            scalar: hex(&read(&dir.join(format!("{prefix}scalar.hex")))),
        }
    }

    /// Parses the line, and checks the scalar and the round trip of the
    /// string, byte for byte.
    fn parse(&self) -> Identity {
        let identity: Identity = self
            .line
            .parse()
            .unwrap_or_else(|e| panic!("{}: {e}", self.name));
        // The messages print no key, so that no test log holds a secret.
        assert!(
            identity.scalar().as_slice() == self.scalar,
            "{}: the scalar differs from scalar.hex",
            self.name
        );
        assert!(
            identity.to_identity_string().expose().as_str() == self.line,
            "{}: the identity string differs from the Go line",
            self.name
        );
        identity
    }
}

/// Parses a recipient string and checks the round trip.
fn recipient(s: &str) -> Recipient {
    let recipient: Recipient = s.parse().unwrap_or_else(|e| panic!("{s}: {e}"));
    assert_eq!(recipient.to_string(), s, "the recipient string differs");
    recipient
}

#[test]
fn test_v1_shardset_identity_scalar_matches() {
    SplitIdentity::read(&fixtures().join("v1-shardset"), "").parse();
}

#[test]
fn test_v1_shardset_recipient_matches_go() {
    let identity = SplitIdentity::read(&fixtures().join("v1-shardset"), "").parse();
    assert_eq!(
        identity.to_recipient().to_string(),
        recipient(V1_SHARDSET_RECIPIENT).to_string(),
        "the recipient of v1-shardset"
    );
}

#[test]
fn test_age_keys_recipients_match_go_record() {
    let dir = fixtures().join("age/keys");
    let record = read(&dir.join("recipients.txt"));
    let mut seen = 0;
    for line in record.lines() {
        let (name, want) = line.split_once(' ').expect("<name> <recipient>");
        if name == "pq" {
            // A hybrid key. The hybrid module comes later.
            continue;
        }
        let identity = SplitIdentity::read(&dir, &format!("{name}.")).parse();
        assert_eq!(
            identity.to_recipient().to_string(),
            recipient(want).to_string(),
            "{name}"
        );
        seen += 1;
    }
    assert_eq!(seen, 3, "the X25519 keys a, b and c");
}

#[test]
fn test_v2_native_recipients_match_bundle_record() {
    let dir = fixtures().join("v2-native");
    let recorded: Vec<String> = read(&dir.join("bundle.head"))
        .lines()
        .filter_map(|l| l.strip_prefix("# envelope-recipient: "))
        .map(str::to_owned)
        .collect();
    let got: Vec<String> = ["a.", "b."]
        .iter()
        .map(|p| {
            SplitIdentity::read(&dir, p)
                .parse()
                .to_recipient()
                .to_string()
        })
        .collect();
    assert_eq!(got, recorded);
}

#[test]
fn test_v1_shardset_identity_with_kelvin_sign_gives_the_scalar() {
    // Go lowercases the string before it decodes the data part, and
    // strings.ToLower changes the Kelvin sign U+212A to the letter k. Thus
    // filippo.io/age v1.3.1 accepts this line and gives the same scalar.
    let split = SplitIdentity::read(&fixtures().join("v1-shardset"), "");
    let data = &split.line[IDENTITY_HRP.len() + 1..];
    assert!(data.contains('K'), "the data part has the letter K");
    let line = format!("{IDENTITY_HRP}1{}", data.replace('K', "\u{212A}"));
    let identity: Identity = line.parse().unwrap_or_else(|e| panic!("{e}"));
    assert!(
        identity.scalar().as_slice() == split.scalar,
        "the scalar differs from scalar.hex"
    );
    assert!(
        identity.to_identity_string().expose().as_str() == split.line,
        "the identity string is not the ASCII line"
    );
}

#[test]
fn test_geometry_identities_round_trip() {
    for geometry in GEOMETRIES {
        SplitIdentity::read(&fixtures().join("geometry").join(geometry), "").parse();
    }
}

/// Gives the values of the `identity-bech32data` keys of each age vector.
fn vector_identities() -> Vec<(String, String)> {
    let dir = fixtures().join("vectors/age");
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir).expect("read vectors/age") {
        let path = entry.expect("dir entry").path();
        let bytes = fs::read(&path).expect("read vector");
        let Some(end) = bytes.windows(2).position(|w| w == b"\n\n") else {
            continue;
        };
        let header = String::from_utf8_lossy(&bytes[..end]).into_owned();
        let name = path
            .file_name()
            .expect("name")
            .to_string_lossy()
            .into_owned();
        for value in header
            .lines()
            .filter_map(|l| l.strip_prefix("identity-bech32data: "))
        {
            out.push((name.clone(), value.to_owned()));
        }
    }
    out
}

#[test]
fn test_age_vector_identities_parse_and_round_trip() {
    let identities = vector_identities();
    assert_eq!(identities.len(), 98, "the identities of the age vectors");
    for (name, data) in identities {
        let line = format!("{IDENTITY_HRP}1{data}");
        let identity: Identity = line.parse().unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(
            identity.to_identity_string().expose().as_str() == line,
            "{name}: the identity string differs"
        );
        recipient(&identity.to_recipient().to_string());
    }
}
