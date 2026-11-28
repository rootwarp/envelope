//! HPKE base mode for one suite: MLKEM768-X25519, HKDF-SHA256 and
//! ChaCha20-Poly1305 (AD-5).
//!
//! The Go source is `filippo.io/hpke` v0.4.0: `pq.go` for the hybrid KEM, and
//! `hpke.go` and `kdf.go` for the key schedule. The hybrid KEM is X-Wing of
//! `draft-ietf-hpke-pq-03`, as the file `hpke-pq.md` of that module gives it.
//! The key schedule is RFC 9180 base mode with labelled HKDF-SHA256. The
//! module is not a general HPKE library. It has one context for each message,
//! with sequence number zero, and no exporter.
//!
//! The vectors of `fixtures/vectors/hpke` prove these byte layouts:
//!
//! | Item | Layout |
//! |---|---|
//! | Suite id | `HPKE` ‖ `647a` ‖ `0001` ‖ `0003` (10 bytes) |
//! | Secret key | a 32-byte seed |
//! | Seed expansion | SHAKE256(seed), 96 bytes: the ML-KEM seed `d ‖ z` (64), then the X25519 scalar (32) |
//! | Public key (1216 bytes) | ML-KEM-768 encapsulation key (1184) ‖ X25519 public key (32) |
//! | `enc` (1120 bytes) | ML-KEM-768 ciphertext (1088) ‖ ephemeral X25519 share (32) |
//! | Encapsulation randomness | ML-KEM message `m` (32) ‖ ephemeral X25519 scalar (32) |
//! | KEM shared secret | SHA3-256(`ss_pq` ‖ `ss_x` ‖ share ‖ X25519 public key ‖ `5c2e2f2f5e5c`) |
//! | `LabeledExtract` input key | `HPKE-v1` ‖ suite id ‖ label ‖ input key |
//! | `LabeledExpand` info | length (2 bytes, big-endian) ‖ `HPKE-v1` ‖ suite id ‖ label ‖ info |
//! | Key schedule context | `00` ‖ `psk_id_hash` (32) ‖ `info_hash` (32) |
//! | `secret` | `LabeledExtract` with the KEM shared secret as the salt, the label `secret` and no input key |
//! | AEAD key and base nonce | `LabeledExpand` of `secret`: `key` (32), `base_nonce` (12), with the context as the info |
//!
//! In the table, `ss_pq` is the ML-KEM secret and `ss_x` is the X25519
//! secret. The share is the X25519 part of `enc`. The public key in the
//! combiner is the X25519 key of the recipient. The first message uses the
//! base nonce. The age info is `age-encryption.org/mlkem768x25519`, and age
//! gives no associated data.
//!
//! The KEM refuses a public key or an `enc` of a wrong length, an ML-KEM key
//! with a coefficient that is not reduced, and an X25519 share that gives the
//! all-zero secret, as Go does. ML-KEM rejects implicitly. Thus a wrong secret
//! key gives a different shared secret and no KEM error, and [`open`] then
//! fails at the AEAD.
//!
//! The seed expansion, the private key, the shared secret, the encapsulation
//! randomness, the AEAD key, the base nonce and the plaintext of [`open`]
//! are secrets (I-5). Their types have no `Clone`, their `Debug` output
//! shows no content, and they are cleared on drop. The primitive crates
//! leave copies that this module cannot clear:
//!
//! - `StaticSecret::from`, `DecapsulationKey::from_seed` and the ML-KEM
//!   encapsulation take their input by value.
//! - The ML-KEM secrets and the extract output of `hkdf` come by value
//!   before the module wraps them.
//! - HKDF-SHA256 of `hkdf` 0.13 drops its expander and its expand block
//!   with no clear.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the hybrid recipient and identity use the module in a later change"
    )
)]

use core::fmt;

use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::{AeadInOut, Nonce, Tag};
use hkdf::{Hkdf, HkdfExtract};
use ml_kem::ml_kem_768::Ciphertext;
use ml_kem::{B32, Decapsulate, DecapsulationKey768, EncapsulationKey768, Key, KeyExport, Seed};
use sha2::Sha256;
use sha3::digest::Output;
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use x25519_dalek::StaticSecret;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::primitives::{self, KEY_SIZE, TAG_SIZE};

/// The HPKE id of the MLKEM768-X25519 KEM.
const KEM_ID: u16 = 0x647a;

/// The HPKE id of HKDF-SHA256.
const KDF_ID: u16 = 0x0001;

/// The HPKE id of ChaCha20-Poly1305.
const AEAD_ID: u16 = 0x0003;

/// The suite id of the key schedule.
const SUITE_ID: [u8; 10] = suite_id(KEM_ID);

/// The version prefix of each labelled HKDF input.
const HPKE_VERSION: &[u8] = b"HPKE-v1";

/// The mode byte of base mode.
const MODE_BASE: u8 = 0x00;

/// The label of the KEM combiner. It is the 6 bytes `\.//^\`.
const COMBINER_LABEL: &[u8] = b"\\.//^\\";

/// The HPKE info of an age stanza.
pub(crate) const AGE_INFO: &[u8] = b"age-encryption.org/mlkem768x25519";

/// The length of the seed, which is the secret key.
pub(crate) const SEED_SIZE: usize = 32;

/// The length of an X25519 scalar, public key and shared secret.
const X25519_SIZE: usize = 32;

/// The length of an ML-KEM-768 encapsulation key.
const MLKEM_PUBLIC_KEY_SIZE: usize = 1184;

/// The length of an ML-KEM-768 ciphertext.
const MLKEM_CIPHERTEXT_SIZE: usize = 1088;

/// The length of the ML-KEM seed `d ‖ z`.
const MLKEM_SEED_SIZE: usize = 64;

/// The length of the ML-KEM encapsulation message `m`.
const MLKEM_MESSAGE_SIZE: usize = 32;

/// The length of a hybrid public key.
pub(crate) const PUBLIC_KEY_SIZE: usize = MLKEM_PUBLIC_KEY_SIZE + X25519_SIZE;

/// The length of `enc`.
pub(crate) const ENC_SIZE: usize = MLKEM_CIPHERTEXT_SIZE + X25519_SIZE;

/// The length of the randomness of one encapsulation.
const RANDOMNESS_SIZE: usize = MLKEM_MESSAGE_SIZE + X25519_SIZE;

/// The length of the KEM shared secret and of an HKDF-SHA256 output block.
const SECRET_SIZE: usize = 32;

/// The length of a ChaCha20-Poly1305 nonce.
const NONCE_SIZE: usize = 12;

// The private key clears its keys on drop only if the types of its fields do
// (I-5). The `zeroize` features of `ml-kem` and `x25519-dalek` give that
// property. With a field type that does not clear on drop, this item does not
// compile.
const _: fn(&PrivateKey) = |key| {
    fn clears_on_drop<T: ZeroizeOnDrop>(_: &T) {}
    clears_on_drop(&key.pq);
    clears_on_drop(&key.t);
};

// The other secret types clear on drop through `Zeroizing`.
const _: fn(&SharedSecret, &Context, &Plaintext) = |shared, context, plaintext| {
    fn clears_on_drop<T: ZeroizeOnDrop>(_: &T) {}
    clears_on_drop(&shared.0);
    clears_on_drop(&context.key);
    clears_on_drop(&context.base_nonce);
    clears_on_drop(&plaintext.0);
};

/// Fails to compile if the type implements `Clone` (I-5). If the type is
/// `Clone`, two implementations of the local trait apply, and the compiler
/// cannot select one (E0283). A `compile_fail` doctest cannot do this check,
/// because a doctest cannot name a type that is private to the crate.
macro_rules! assert_not_clone {
    ($($secret:ty),+) => {$(
        const _: fn() = || {
            trait AmbiguousIfClone<A> {
                fn check() {}
            }
            impl<T: ?Sized> AmbiguousIfClone<()> for T {}
            struct IsClone;
            impl<T: ?Sized + Clone> AmbiguousIfClone<IsClone> for T {}
            <$secret as AmbiguousIfClone<_>>::check();
        };
    )+};
}

assert_not_clone!(PrivateKey, SharedSecret, Context, Plaintext);

/// An error of the HPKE suite. The text is the Go text of the layer of
/// `filippo.io/hpke` that refuses the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Error {
    /// The public key is not 1216 bytes.
    PublicKeySize,
    /// The ML-KEM encapsulation key has a coefficient that is not reduced.
    PublicKey,
    /// The `enc` is not 1120 bytes.
    EncSize,
    /// The X25519 key or share is a low-order point, so the X25519 secret is
    /// all zero.
    LowOrderPoint,
    /// The AEAD refused the ciphertext. A wrong secret key gives this error.
    Open,
    /// The random source of the system failed.
    Random(getrandom::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::PublicKeySize => f.write_str("invalid public key size"),
            Error::PublicKey => f.write_str("mlkem: invalid polynomial encoding"),
            Error::EncSize => f.write_str("invalid encapsulated key size"),
            Error::LowOrderPoint => {
                f.write_str("crypto/ecdh: bad X25519 remote ECDH input: low order point")
            }
            Error::Open => f.write_str("chacha20poly1305: message authentication failed"),
            Error::Random(error) => write!(f, "internal error: {error}"),
        }
    }
}

/// A hybrid public key: an ML-KEM-768 key and an X25519 key.
#[derive(Debug, Clone)]
pub(crate) struct PublicKey {
    pq: EncapsulationKey768,
    t: x25519_dalek::PublicKey,
}

impl PublicKey {
    /// Parses the 1216 bytes of a public key, as `NewPublicKey` of Go does.
    /// Each 32 bytes are an X25519 key, as in Go.
    ///
    /// # Errors
    ///
    /// Gives [`Error::PublicKeySize`] for a wrong length, and
    /// [`Error::PublicKey`] for an ML-KEM key that is not valid.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<PublicKey, Error> {
        if bytes.len() != PUBLIC_KEY_SIZE {
            return Err(Error::PublicKeySize);
        }
        let (pq, t) = bytes.split_at(MLKEM_PUBLIC_KEY_SIZE);
        let pq = Key::<EncapsulationKey768>::try_from(pq).expect("the length is checked");
        let pq = EncapsulationKey768::new(&pq).map_err(|_| Error::PublicKey)?;
        let t: [u8; X25519_SIZE] = t.try_into().expect("the length is checked");
        Ok(PublicKey {
            pq,
            t: x25519_dalek::PublicKey::from(t),
        })
    }

    /// Gives the 1216 bytes of the key.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_KEY_SIZE);
        out.extend_from_slice(self.pq.to_bytes().as_slice());
        out.extend_from_slice(self.t.as_bytes());
        out
    }
}

/// A hybrid private key: an ML-KEM-768 key and an X25519 scalar, both from
/// one seed.
///
/// The key is a secret (I-5). It has no `Clone`. Its `Debug` output shows
/// no byte. Its keys are cleared when it is dropped.
pub(crate) struct PrivateKey {
    pq: DecapsulationKey768,
    t: StaticSecret,
    t_public: x25519_dalek::PublicKey,
}

impl PrivateKey {
    /// Expands a 32-byte seed into the key, as `NewPrivateKey` of Go does.
    /// Each seed gives a key.
    pub(crate) fn from_seed(seed: &[u8; SEED_SIZE]) -> PrivateKey {
        let mut expanded = Zeroizing::new([0u8; MLKEM_SEED_SIZE + X25519_SIZE]);
        let mut shake = Shake256::default();
        shake.update(seed);
        shake.finalize_xof().read(expanded.as_mut_slice());
        let (pq, t) = expanded.split_at(MLKEM_SEED_SIZE);
        let pq = Zeroizing::new(Seed::try_from(pq).expect("the length is fixed"));
        let t = StaticSecret::from(<[u8; X25519_SIZE]>::try_from(t).expect("the length is fixed"));
        PrivateKey {
            pq: DecapsulationKey768::from_seed(*pq),
            t_public: x25519_dalek::PublicKey::from(&t),
            t,
        }
    }

    /// Gives the public key of the key.
    pub(crate) fn public_key(&self) -> PublicKey {
        PublicKey {
            pq: self.pq.encapsulation_key().clone(),
            t: self.t_public,
        }
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey").finish_non_exhaustive()
    }
}

/// The 32-byte shared secret of the KEM. It is a secret (I-5).
struct SharedSecret(Zeroizing<[u8; SECRET_SIZE]>);

impl SharedSecret {
    fn as_bytes(&self) -> &[u8; SECRET_SIZE] {
        &self.0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSecret").finish_non_exhaustive()
    }
}

/// The plaintext that [`open`] gives. For age it is the file key, so it is a
/// secret (I-5). It has no `Clone`. Its `Debug` output shows no byte. Its
/// bytes are cleared when it is dropped.
pub(crate) struct Plaintext(Zeroizing<Vec<u8>>);

impl Plaintext {
    /// Gives the bytes of the plaintext.
    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Plaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plaintext").finish_non_exhaustive()
    }
}

/// Encrypts `plaintext` to `public` with the info `info` and no associated
/// data. Gives `enc` and the ciphertext with its tag. The randomness comes
/// from the random source of the system (AD-15).
///
/// # Errors
///
/// Gives [`Error::LowOrderPoint`] for a low-order X25519 key, and
/// [`Error::Random`] if the random source fails.
pub(crate) fn seal(
    public: &PublicKey,
    info: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    seal_with(public, info, plaintext, getrandom::fill)
}

/// Does [`seal`] with the randomness from `fill`.
fn seal_with(
    public: &PublicKey,
    info: &[u8],
    plaintext: &[u8],
    fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let (shared, enc) = encap(public, fill)?;
    let ciphertext = key_schedule(&SUITE_ID, shared.as_bytes(), info).seal(&[], plaintext);
    Ok((enc, ciphertext))
}

/// Decrypts `ciphertext`, the ciphertext and its tag, with `private`, `enc`,
/// the info `info` and no associated data.
///
/// # Errors
///
/// Gives [`Error::EncSize`] for an `enc` of a wrong length,
/// [`Error::LowOrderPoint`] for a low-order share, and [`Error::Open`] if
/// the AEAD refuses the ciphertext. A wrong private key gives [`Error::Open`].
pub(crate) fn open(
    private: &PrivateKey,
    enc: &[u8],
    info: &[u8],
    ciphertext: &[u8],
) -> Result<Plaintext, Error> {
    let shared = decap(private, enc)?;
    key_schedule(&SUITE_ID, shared.as_bytes(), info).open(&[], ciphertext)
}

/// Encapsulates to `public` with 64 bytes of randomness from `fill`: the
/// ML-KEM message, then the ephemeral X25519 scalar. This is `encap` of Go.
fn encap(
    public: &PublicKey,
    fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<(SharedSecret, Vec<u8>), Error> {
    let mut randomness = Zeroizing::new([0u8; RANDOMNESS_SIZE]);
    fill(randomness.as_mut_slice()).map_err(Error::Random)?;
    let (m, scalar) = randomness.split_at(MLKEM_MESSAGE_SIZE);
    let ephemeral =
        StaticSecret::from(<[u8; X25519_SIZE]>::try_from(scalar).expect("the length is fixed"));
    let share = x25519_dalek::PublicKey::from(&ephemeral);
    let ss_t = ephemeral.diffie_hellman(&public.t);
    // A low-order point gives the all-zero secret. Go refuses it in
    // crypto/ecdh.
    if !ss_t.was_contributory() {
        return Err(Error::LowOrderPoint);
    }
    let m = Zeroizing::new(B32::try_from(m).expect("the length is fixed"));
    let (ct_pq, ss_pq) = public.pq.encapsulate_deterministic(&m);
    let ss_pq = Zeroizing::new(ss_pq);
    let shared = combine(
        &ss_pq,
        ss_t.as_bytes(),
        share.as_bytes(),
        public.t.as_bytes(),
    );
    let mut enc = Vec::with_capacity(ENC_SIZE);
    enc.extend_from_slice(ct_pq.as_slice());
    enc.extend_from_slice(share.as_bytes());
    Ok((shared, enc))
}

/// Does [`encap`] with the fixed randomness `ikm_e`, the `ikmE` field of the
/// vectors. Only tests use it.
#[cfg(test)]
fn encap_derandomized(
    public: &PublicKey,
    ikm_e: &[u8; RANDOMNESS_SIZE],
) -> Result<(SharedSecret, Vec<u8>), Error> {
    encap(public, |buf| {
        buf.copy_from_slice(ikm_e);
        Ok(())
    })
}

/// Decapsulates `enc` with `private`. This is `decap` of Go. ML-KEM rejects
/// implicitly, so a wrong key gives a different secret and no error.
fn decap(private: &PrivateKey, enc: &[u8]) -> Result<SharedSecret, Error> {
    if enc.len() != ENC_SIZE {
        return Err(Error::EncSize);
    }
    let (ct_pq, share) = enc.split_at(MLKEM_CIPHERTEXT_SIZE);
    let ct_pq = Ciphertext::try_from(ct_pq).expect("the length is checked");
    let ss_pq = Zeroizing::new(private.pq.decapsulate(&ct_pq));
    let share: [u8; X25519_SIZE] = share.try_into().expect("the length is checked");
    let ss_t = private
        .t
        .diffie_hellman(&x25519_dalek::PublicKey::from(share));
    if !ss_t.was_contributory() {
        return Err(Error::LowOrderPoint);
    }
    Ok(combine(
        &ss_pq,
        ss_t.as_bytes(),
        &share,
        private.t_public.as_bytes(),
    ))
}

/// Combines the two secrets into the KEM shared secret:
/// SHA3-256(`ss_pq` ‖ `ss_t` ‖ `share` ‖ `public_t` ‖ label). The hash
/// state is cleared on drop, and the hash writes its output directly into
/// the secret.
fn combine(
    ss_pq: &[u8],
    ss_t: &[u8; X25519_SIZE],
    share: &[u8; X25519_SIZE],
    public_t: &[u8; X25519_SIZE],
) -> SharedSecret {
    let mut hash = Sha3_256::new();
    Digest::update(&mut hash, ss_pq);
    Digest::update(&mut hash, ss_t);
    Digest::update(&mut hash, share);
    Digest::update(&mut hash, public_t);
    Digest::update(&mut hash, COMBINER_LABEL);
    let mut shared = Zeroizing::new([0u8; SECRET_SIZE]);
    let out: &mut Output<Sha3_256> = (&mut *shared).into();
    Digest::finalize_into(hash, out);
    SharedSecret(shared)
}

/// Gives the suite id of the key schedule for the KEM `kem_id`.
const fn suite_id(kem_id: u16) -> [u8; 10] {
    let [k0, k1] = kem_id.to_be_bytes();
    let [d0, d1] = KDF_ID.to_be_bytes();
    let [a0, a1] = AEAD_ID.to_be_bytes();
    [b'H', b'P', b'K', b'E', k0, k1, d0, d1, a0, a1]
}

/// `LabeledExtract` of RFC 9180 with HKDF-SHA256. The output and the
/// pseudorandom key of the extract are cleared on drop. The expander that
/// `hkdf` 0.13 also gives holds a copy that is dropped with no clear.
fn labeled_extract(
    suite_id: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> Zeroizing<[u8; SECRET_SIZE]> {
    let mut extract = HkdfExtract::<Sha256>::new(Some(salt));
    extract.input_ikm(HPKE_VERSION);
    extract.input_ikm(suite_id);
    extract.input_ikm(label);
    extract.input_ikm(ikm);
    let (prk, _) = extract.finalize();
    let prk = Zeroizing::new(prk);
    let mut out = Zeroizing::new([0u8; SECRET_SIZE]);
    out.copy_from_slice(prk.as_slice());
    out
}

/// `LabeledExpand` of RFC 9180 with HKDF-SHA256. It fills `out`.
fn labeled_expand(suite_id: &[u8], prk: &[u8], label: &[u8], info: &[u8], out: &mut [u8]) {
    let length = u16::try_from(out.len()).expect("each output of the suite is short");
    Hkdf::<Sha256>::from_prk(prk)
        .expect("the pseudorandom key is one HKDF-SHA256 block")
        .expand_multi_info(
            &[&length.to_be_bytes(), HPKE_VERSION, suite_id, label, info],
            out,
        )
        .expect("HKDF-SHA256 gives up to 8160 bytes, and each output is shorter");
}

/// The key schedule of RFC 9180 for base mode: no PSK. This is `newContext`
/// of Go for a two-stage KDF.
fn key_schedule(suite_id: &[u8], shared_secret: &[u8], info: &[u8]) -> Context {
    let psk_id_hash = labeled_extract(suite_id, &[], b"psk_id_hash", &[]);
    let info_hash = labeled_extract(suite_id, &[], b"info_hash", info);
    let mut context = [0u8; 1 + 2 * SECRET_SIZE];
    context[0] = MODE_BASE;
    context[1..=SECRET_SIZE].copy_from_slice(psk_id_hash.as_slice());
    context[1 + SECRET_SIZE..].copy_from_slice(info_hash.as_slice());

    let secret = labeled_extract(suite_id, shared_secret, b"secret", &[]);
    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    labeled_expand(
        suite_id,
        secret.as_slice(),
        b"key",
        &context,
        key.as_mut_slice(),
    );
    let mut base_nonce = Zeroizing::new([0u8; NONCE_SIZE]);
    labeled_expand(
        suite_id,
        secret.as_slice(),
        b"base_nonce",
        &context,
        base_nonce.as_mut_slice(),
    );
    Context { key, base_nonce }
}

/// The AEAD key and the base nonce of one context. They are secrets (I-5).
/// The context seals or opens one message, with sequence number zero.
struct Context {
    key: Zeroizing<[u8; KEY_SIZE]>,
    base_nonce: Zeroizing<[u8; NONCE_SIZE]>,
}

impl Context {
    /// Encrypts `plaintext` with the associated data `aad` and the base
    /// nonce. Gives the ciphertext and its tag.
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        self.seal_with_nonce(&self.base_nonce, aad, plaintext)
    }

    /// Encrypts `plaintext` with the associated data `aad` and `nonce`.
    fn seal_with_nonce(&self, nonce: &[u8; NONCE_SIZE], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plaintext.len() + TAG_SIZE);
        out.extend_from_slice(plaintext);
        let tag = primitives::aead(&self.key)
            .encrypt_inout_detached(&Nonce::from(*nonce), aad, out.as_mut_slice().into())
            .expect("ChaCha20-Poly1305 seals each buffer of less than 256 GiB");
        out.extend_from_slice(&tag);
        out
    }

    /// Decrypts `sealed`, the ciphertext and its tag, with the associated
    /// data `aad` and the base nonce.
    fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Plaintext, Error> {
        let split = sealed.len().checked_sub(TAG_SIZE).ok_or(Error::Open)?;
        let (ciphertext, tag) = sealed.split_at(split);
        let tag = <&Tag>::try_from(tag).map_err(|_| Error::Open)?;
        let mut out = Zeroizing::new(vec![0u8; split]);
        let buffer = InOutBuf::new(ciphertext, out.as_mut_slice()).map_err(|_| Error::Open)?;
        primitives::aead(&self.key)
            .decrypt_inout_detached(&Nonce::from(*self.base_nonce), aad, buffer, tag)
            .map_err(|_| Error::Open)?;
        Ok(Plaintext(out))
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
