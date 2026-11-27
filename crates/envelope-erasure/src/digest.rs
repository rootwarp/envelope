//! The SHA-256 digest of a shard.
//!
//! The manifest holds the digest of each shard. A shard that fails its
//! digest is an absent shard, so the coder never uses its bytes.

use std::fmt;
use std::io;

use sha2::{Digest as _, Sha256};

/// The length of a digest in bytes. Go `DigestLen`.
pub const DIGEST_LEN: usize = 32;

/// Gives the SHA-256 digest of a shard in one call. Go `Digest`.
#[must_use]
pub fn digest(shard: &[u8]) -> [u8; DIGEST_LEN] {
    Sha256::digest(shard).into()
}

/// A SHA-256 hasher for one shard that gets its bytes in pieces. Go
/// `NewDigest`.
///
/// The hasher implements [`io::Write`]. Thus a caller can hash a shard
/// while it writes or reads the shard, with no second pass.
#[derive(Clone, Default)]
pub struct ShardHasher(Sha256);

impl ShardHasher {
    /// Makes a hasher that has no bytes.
    #[must_use]
    pub fn new() -> ShardHasher {
        ShardHasher::default()
    }

    /// Adds the bytes to the hash.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// Gives the digest of all the bytes. It equals [`digest`] of the
    /// bytes in one piece.
    #[must_use]
    pub fn finalize(self) -> [u8; DIGEST_LEN] {
        self.0.finalize().into()
    }
}

impl io::Write for ShardHasher {
    /// Adds all the bytes. The write never fails.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl fmt::Debug for ShardHasher {
    /// Shows no state. The state is a function of the shard bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardHasher").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    /// Gives the bytes of a hex string.
    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    #[test]
    fn test_digest_known_inputs_give_the_sha256_vectors() {
        // FIPS 180-2 examples.
        let cases = [
            (
                &b""[..],
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(digest(input).as_slice(), hex(want), "{input:?}");
        }
    }

    #[test]
    fn test_digest_has_the_go_length() {
        // The Go test TestDigestMatchesSHA256: each length gives DigestLen
        // bytes.
        assert_eq!(DIGEST_LEN, 32);
        for len in [0, 1, 31, 32, 33, 64, 1024] {
            assert_eq!(digest(&pattern(len)).len(), DIGEST_LEN, "length {len}");
        }
    }

    #[test]
    fn test_shard_hasher_pieces_give_the_one_shot_digest() {
        // The Go test TestNewDigestComposesWithMultiWriter: the streaming
        // hasher gives the digest of the bytes that it gets, in any pieces.
        for len in [0, 1, 63, 64, 65, 1024] {
            let shard = pattern(len);
            for piece in [1, 7, 64, len.max(1)] {
                let mut hasher = ShardHasher::new();
                for chunk in shard.chunks(piece) {
                    hasher.update(chunk);
                }
                assert_eq!(hasher.finalize(), digest(&shard), "length {len}");
            }
            let mut writer = ShardHasher::default();
            writer.write_all(&shard).expect("a hasher takes each write");
            writer.flush().expect("a hasher flushes");
            assert_eq!(writer.finalize(), digest(&shard), "length {len} by Write");
        }
    }

    #[test]
    fn test_shard_hasher_write_takes_each_byte() {
        let mut hasher = ShardHasher::new();
        assert_eq!(hasher.write(b"abc").expect("write"), 3);
        assert_eq!(hasher.finalize(), digest(b"abc"));
    }

    #[test]
    fn test_shard_hasher_debug_shows_no_state() {
        let mut hasher = ShardHasher::new();
        hasher.update(b"abc");
        assert_eq!(format!("{hasher:?}"), "ShardHasher { .. }");
    }
}
