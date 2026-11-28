//! Test doubles and helpers of the manifest tests.
//!
//! The crate depends on no workspace crate (I-4), so the tests do not
//! encrypt. The opener and the sealer pass the bytes through, and the key
//! source gives fixed values and records each call.
#![allow(
    dead_code,
    reason = "each test binary uses a different part of the helpers"
)]

use std::cell::{Cell, RefCell};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use envelope_manifest::{
    DIGEST_LEN, Error, Fields, MAC_KEY_ID_LEN, MAC_LEN, MAC_SOURCE_PIN, MAC_SOURCE_SCALAR, MacKey,
    MacKeySource, Manifest, Opener, Sealer, VERSION, VERSION_PIN, open, seal,
};
use serde_json::Value;

/// The MAC key of the committed vectors of the Go tests.
pub const GOLDEN_MAC_KEY: [u8; MAC_LEN] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
];

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

pub fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

pub fn hex(text: &str) -> Vec<u8> {
    let text = text.trim_end();
    assert_eq!(text.len() % 2, 0, "hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

pub fn key32(bytes: &[u8]) -> [u8; MAC_LEN] {
    bytes.try_into().expect("32-byte key")
}

/// The `(3, 5)` fields of the Go golden vectors: digest `i` holds the bytes
/// `32 * i` to `32 * i + 31`.
pub fn golden35() -> Fields {
    Fields {
        version: VERSION,
        mac_source: MAC_SOURCE_SCALAR,
        mac_key_id: Vec::new(),
        k: 3,
        n: 5,
        ciphertext_len: 1_048_576,
        stripe_len: 349_526,
        digests: (0..5u8)
            .map(|i| (0..32u8).map(|j| i * 32 + j).collect())
            .collect(),
    }
}

/// The key id of the v2 golden vector: the bytes `0xa0` to `0xaf`.
pub fn golden_v2_key_id() -> Vec<u8> {
    (0xa0..0xb0).collect()
}

/// The `(3, 5)` golden fields as version 2 with the pin source and `key_id`.
pub fn golden_v2(key_id: &[u8]) -> Fields {
    Fields {
        version: VERSION_PIN,
        mac_source: MAC_SOURCE_PIN,
        mac_key_id: key_id.to_vec(),
        ..golden35()
    }
}

/// The key id of a v2 test that needs no golden: 16 bytes of `0x22`.
pub const V2_KEY_ID: [u8; MAC_KEY_ID_LEN] = [0x22; MAC_KEY_ID_LEN];

/// The MAC key of a v2 test that needs no golden: 32 bytes of `0x11`.
pub const V2_MAC_KEY: [u8; MAC_LEN] = [0x11; MAC_LEN];

/// v1 fields of `(k, n)` with zero digests.
pub fn shaped(k: i64, n: i64) -> Fields {
    Fields {
        k,
        n,
        ciphertext_len: 0,
        stripe_len: 0,
        digests: (0..n).map(|_| vec![0; DIGEST_LEN]).collect(),
        ..golden35()
    }
}

/// An opener and a sealer that give the bytes back unchanged.
pub struct PassThrough;

impl Opener for PassThrough {
    fn decrypt_bytes(&self, blob: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(blob.to_vec())
    }
}

impl Sealer for PassThrough {
    fn encrypt_bytes(&self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(plain.to_vec())
    }
}

/// An opener that counts its calls and passes the bytes through.
pub struct CountingOpener {
    pub calls: Cell<usize>,
}

impl CountingOpener {
    pub fn new() -> CountingOpener {
        CountingOpener {
            calls: Cell::new(0),
        }
    }
}

impl Opener for CountingOpener {
    fn decrypt_bytes(&self, blob: &[u8]) -> Result<Vec<u8>, Error> {
        self.calls.set(self.calls.get() + 1);
        Ok(blob.to_vec())
    }
}

/// A sealer that keeps the body it gets and gives one byte.
pub struct RecordingSealer {
    pub body: RefCell<Option<Vec<u8>>>,
}

impl RecordingSealer {
    pub fn new() -> RecordingSealer {
        RecordingSealer {
            body: RefCell::new(None),
        }
    }
}

impl Sealer for RecordingSealer {
    fn encrypt_bytes(&self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        *self.body.borrow_mut() = Some(plain.to_vec());
        Ok(vec![0x01])
    }
}

/// The error of a test double. Its text is the text of the Go
/// `crypt.ErrWrongIdentity`.
pub struct WrongIdentity;

impl fmt::Debug for WrongIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WrongIdentity")
    }
}

impl fmt::Display for WrongIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no identity matched any of the recipients")
    }
}

impl std::error::Error for WrongIdentity {}

/// An opener and a sealer that always fail with [`WrongIdentity`].
pub struct Failing;

impl Opener for Failing {
    fn decrypt_bytes(&self, _blob: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::other(WrongIdentity))
    }
}

impl Sealer for Failing {
    fn encrypt_bytes(&self, _plain: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::other(WrongIdentity))
    }
}

/// A key source with a fixed key id and a fixed key. It records each call
/// with its arguments.
pub struct RecordingSource {
    pub key_id: Vec<u8>,
    pub key: [u8; MAC_LEN],
    pub fail_key_id_for: bool,
    pub fail_key_for: bool,
    pub calls: RefCell<Vec<(&'static str, u32, u32)>>,
}

impl RecordingSource {
    pub fn new(key: [u8; MAC_LEN]) -> RecordingSource {
        RecordingSource {
            key_id: Vec::new(),
            key,
            fail_key_id_for: false,
            fail_key_for: false,
            calls: RefCell::new(Vec::new()),
        }
    }

    /// A source for a v2 manifest: the key id `key_id` and the key `key`.
    pub fn pin(key_id: &[u8], key: [u8; MAC_LEN]) -> RecordingSource {
        RecordingSource {
            key_id: key_id.to_vec(),
            ..RecordingSource::new(key)
        }
    }

    pub fn names(&self) -> Vec<&'static str> {
        self.calls.borrow().iter().map(|call| call.0).collect()
    }

    /// The number of calls of `key_for` for version 2: the calls that can
    /// need a device. Go `recSource.n`.
    pub fn interactions(&self) -> usize {
        self.calls
            .borrow()
            .iter()
            .filter(|call| call.0 == "key_for" && call.1 == VERSION_PIN)
            .count()
    }
}

impl MacKeySource for RecordingSource {
    fn key_id_for(&self, version: u32, source: u32) -> Result<Vec<u8>, Error> {
        self.calls
            .borrow_mut()
            .push(("key_id_for", version, source));
        if self.fail_key_id_for {
            return Err(Error::other(WrongIdentity));
        }
        Ok(self.key_id.clone())
    }

    fn key_for(&self, version: u32, source: u32) -> Result<MacKey, Error> {
        self.calls.borrow_mut().push(("key_for", version, source));
        if self.fail_key_for {
            return Err(Error::other(WrongIdentity));
        }
        Ok(MacKey::new(&self.key))
    }
}

/// Seals `fields` with `key` and gives the JSON body.
pub fn seal_body(fields: &Fields, key: &[u8; MAC_LEN]) -> Vec<u8> {
    seal(fields, &MacKey::new(key), &PassThrough).expect("seal")
}

/// Opens a pass-through blob with a key source for `key`.
pub fn open_body(body: &[u8], key: &[u8; MAC_LEN]) -> Result<Manifest, Error> {
    open(body, &RecordingSource::new(*key), &PassThrough)
}

/// Parses a body, changes the JSON object and writes it again. The key
/// order of the new body is the order of `serde_json`, which the reader
/// ignores.
pub fn rewrite(body: &[u8], change: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(body).expect("JSON body");
    change(value.as_object_mut().expect("JSON object"));
    serde_json::to_vec(&value).expect("write JSON")
}

/// Adds one member at the end of a JSON object body, as the Go helper
/// `appendJSONMember` does. A duplicate key stays in the text.
pub fn append_member(body: &[u8], member: &str) -> Vec<u8> {
    assert!(
        body.starts_with(b"{") && body.ends_with(b"}"),
        "JSON object"
    );
    let mut out = body[..body.len() - 1].to_vec();
    out.push(b',');
    out.extend_from_slice(member.as_bytes());
    out.push(b'}');
    out
}

/// Asserts that `result` is the error `want` and gives the Go text.
#[track_caller]
pub fn assert_error(result: Result<Manifest, Error>, want: &str) {
    match result {
        Ok(m) => panic!("open gave a manifest: {m:?}, want {want}"),
        Err(error) => assert_eq!(error.to_string(), want, "{error:?}"),
    }
}

pub const UNSUPPORTED_VERSION: &str = "unsupported manifest version";
pub const MALFORMED: &str = "manifest failed shape validation";
pub const UNKNOWN_MAC_SOURCE: &str = "unknown manifest MAC source";
pub const MAC_KEY_ID_MISMATCH: &str = "manifest MAC key id mismatch";
pub const MAC_MISMATCH: &str = "manifest MAC mismatch";
pub const INCONSISTENT: &str = "authentic manifest is internally inconsistent";
