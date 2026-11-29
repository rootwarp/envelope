//! Test helpers that write the parts of an age file. They do not use the
//! writer of the crate, so they are an independent judge of it. They write
//! exactly what the tests need, also forms that the reader must refuse.

use chacha20poly1305::AeadInOut;
use chacha20poly1305::Nonce;

use crate::format::{self, Header, Stanza};
use crate::primitives::{self, FileKey, KEY_SIZE, PAYLOAD_NONCE_SIZE};
use crate::stream::CHUNK_SIZE;

/// Decodes lowercase hex.
pub(crate) fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// Encrypts `plaintext` and gives the ciphertext and the tag.
pub(crate) fn seal(key: &[u8; KEY_SIZE], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let mut buffer = plaintext.to_vec();
    let tag = primitives::aead(key)
        .encrypt_inout_detached(&Nonce::from(*nonce), &[], buffer.as_mut_slice().into())
        .expect("encrypt");
    buffer.extend_from_slice(&tag);
    buffer
}

/// Encrypts each chunk with the counter nonce. The flag of a chunk tells if
/// its nonce has the last-chunk flag.
pub(crate) fn seal_chunks(key: &[u8; KEY_SIZE], chunks: &[(&[u8], bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (counter, (chunk, last)) in (0u64..).zip(chunks) {
        let mut nonce = [0u8; 12];
        nonce[3..11].copy_from_slice(&counter.to_be_bytes());
        nonce[11] = u8::from(*last);
        out.extend_from_slice(&seal(key, &nonce, chunk));
    }
    out
}

/// Encrypts `plaintext` as the Go writer does: full chunks, then a last
/// chunk that is full only if the plaintext fills it. An empty plaintext
/// gives one empty last chunk.
pub(crate) fn seal_payload(key: &[u8; KEY_SIZE], plaintext: &[u8]) -> Vec<u8> {
    let mut chunks: Vec<(&[u8], bool)> = plaintext.chunks(CHUNK_SIZE).map(|c| (c, false)).collect();
    if chunks.is_empty() {
        chunks.push((&[], false));
    }
    if let Some(last) = chunks.last_mut() {
        last.1 = true;
    }
    seal_chunks(key, &chunks)
}

/// Gives a plaintext of `len` bytes with a pattern that changes in each
/// chunk.
pub(crate) fn plaintext(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 7 + i / CHUNK_SIZE) % 251).expect("below 251"))
        .collect()
}

/// Writes a full file: the header with a correct MAC for `file_key`, the
/// payload nonce and the payload of `plaintext`.
pub(crate) fn seal_file(file_key: &[u8; 16], stanzas: Vec<Stanza>, plaintext: &[u8]) -> Vec<u8> {
    let mut header = Header {
        stanzas,
        mac: [0; format::MAC_SIZE],
    };
    header.mac = header_mac(file_key, &header);
    let mut out = header_bytes(&header);
    let nonce = [0x42; PAYLOAD_NONCE_SIZE];
    out.extend_from_slice(&nonce);
    let key = primitives::payload_key(&FileKey::new(file_key), &nonce);
    out.extend_from_slice(&seal_payload(key.expose(), plaintext));
    out
}

/// Gives the encoded header with its MAC line.
pub(crate) fn header_bytes(header: &Header) -> Vec<u8> {
    let mut out = Vec::new();
    header.marshal_without_mac(|b| out.extend_from_slice(b));
    out.push(b' ');
    out.extend_from_slice(format::encode(&header.mac).as_bytes());
    out.push(b'\n');
    out
}

/// Computes the header MAC with the crates, not with the code under test.
fn header_mac(file_key: &[u8; 16], header: &Header) -> [u8; 32] {
    use hmac::{KeyInit, Mac};
    let key = primitives::hkdf_sha256(None, file_key, b"header");
    let mut mac = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key.expose().as_slice())
        .expect("key of each length");
    header.marshal_without_mac(|b| mac.update(b));
    mac.finalize().into_bytes().into()
}

/// Wraps `file_key` for the X25519 recipient `public` with the ephemeral
/// scalar `ephemeral`, as `X25519Recipient.Wrap` of Go does.
pub(crate) fn wrap_x25519(file_key: &[u8; 16], public: &[u8; 32], ephemeral: [u8; 32]) -> Stanza {
    let share = x25519_dalek::x25519(ephemeral, x25519_dalek::X25519_BASEPOINT_BYTES);
    let shared = x25519_dalek::x25519(ephemeral, *public);
    let mut salt = share.to_vec();
    salt.extend_from_slice(public);
    let key = primitives::hkdf_sha256(Some(&salt), &shared, b"age-encryption.org/v1/X25519");
    Stanza {
        tag: "X25519".to_owned(),
        args: vec![format::encode(&share)],
        body: seal(key.expose(), &[0; 12], file_key),
    }
}

/// A stanza of an unknown type.
pub(crate) fn other_stanza() -> Stanza {
    Stanza {
        tag: "other".to_owned(),
        args: vec!["a".to_owned()],
        body: vec![1, 2, 3],
    }
}
