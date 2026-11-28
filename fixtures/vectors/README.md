# Public test vectors

This directory holds public test vectors, each with its licence file. It closes the open question
OQ-4 of the PRD of the Rust port: which public age vectors apply to X25519 and to hybrid keys, and
under which licence the tree can hold them.

- `age/`: the C2SP CCTV age vectors, 0BSD. `age/README.md` gives the one change from upstream.
- `hpke/`: `hpke-pq.json` and `rfc9180.json` of `filippo.io/hpke` v0.4.0, BSD-3-Clause.

## How the lists were made

The tree holds 143 age vectors at `develop` @ `a93f801`. Envelope reads the binary age format with
X25519 and hybrid identities. It reads no ASCII armor and no passphrase, and it refuses each scrypt
stanza as a header failure (architecture section 4).

Each list names the identities that the reader uses. The reader uses only those identities:

1. X25519 list: each `identity-bech32data` identity of the header, and no hybrid identity.
2. Hybrid list: each hybrid identity (`AGE-SECRET-KEY-PQ-1`) of the header, and no X25519 identity.
3. Both-types list: each X25519 and each hybrid identity of the header.
4. A vector with no identity and no passphrase is in the X25519 list and in the hybrid list. The
   reader then has one new identity of that type.
5. A vector with `armored: yes`, or with only `passphrase` keys, is in no list.

With that reader, each listed vector must give the result in its `expect` key. A vector is in a list
only if `filippo.io/age` v1.3.1 with that reader gives `expect`, with the scrypt rule of Envelope on top.
`TestFixtureVectorsApplicability` in `test/vectors_test.go` computes the lists in this way and compares
them with this file.

```
cd legacy && go test -run 'TestFixtureVectors' ./test
```

Two vectors need a note:

- `hybrid_x25519_arg` has an X25519 identity and a hybrid identity. With the hybrid identity only, the
  result is `no match`, not `header failure`. With the X25519 identity only, or with both, the result
  is `header failure`. The vector is only in the both-types list.
- `scrypt_and_x25519` has an X25519 identity and a passphrase. `filippo.io/age` v1.3.1 checks that an
  scrypt stanza is alone only when the reader has a passphrase. With the X25519 identity only, the Go
  library gives `no match`. The Envelope reader refuses the scrypt stanza before it tries an identity,
  and gets `header failure`, the result in `expect`. Thus the vector is in the X25519 list.

## Age vectors that apply to X25519 keys (68)

Reader: the X25519 identities of the header.

- `empty`
- `header_crlf`
- `hmac_bad`
- `hmac_extra_space`
- `hmac_garbage`
- `hmac_missing`
- `hmac_no_space`
- `hmac_not_canonical`
- `hmac_trailing_space`
- `hmac_truncated`
- `scrypt_and_x25519`
- `stanza_bad_start`
- `stanza_base64_padding`
- `stanza_empty_argument`
- `stanza_empty_body`
- `stanza_empty_last_line`
- `stanza_invalid_character`
- `stanza_long_line`
- `stanza_missing_body`
- `stanza_missing_final_line`
- `stanza_multiple_short_lines`
- `stanza_no_arguments`
- `stanza_not_canonical`
- `stanza_spurious_cr`
- `stanza_valid_characters`
- `stream_257_chunks_full`
- `stream_257_chunks`
- `stream_258_chunks`
- `stream_bad_tag_second_chunk_full`
- `stream_bad_tag_second_chunk`
- `stream_bad_tag`
- `stream_empty_payload`
- `stream_last_chunk_empty`
- `stream_last_chunk_full_second`
- `stream_last_chunk_full`
- `stream_missing_tag`
- `stream_no_chunks`
- `stream_no_final_full`
- `stream_no_final_two_chunks_full`
- `stream_no_final_two_chunks`
- `stream_no_final`
- `stream_no_nonce`
- `stream_short_chunk`
- `stream_short_nonce`
- `stream_short_second_chunk`
- `stream_three_chunks`
- `stream_trailing_garbage_long`
- `stream_trailing_garbage_short`
- `stream_two_chunks`
- `stream_two_final_chunks_full`
- `stream_two_final_chunks_second`
- `stream_two_final_chunks_short`
- `stream_two_final_chunks`
- `version_unsupported`
- `x25519_bad_tag`
- `x25519_extra_argument`
- `x25519_grease`
- `x25519_identity`
- `x25519_long_file_key`
- `x25519_long_share`
- `x25519_low_order`
- `x25519_lowercase`
- `x25519_multiple_recipients`
- `x25519_no_match`
- `x25519_not_canonical_body`
- `x25519_not_canonical_share`
- `x25519_short_share`
- `x25519`

## Age vectors that apply to hybrid keys (18)

Reader: the hybrid identities of the header.

- `empty`
- `hybrid_and_x25519`
- `hybrid_bad_tag`
- `hybrid_currupted_enc_mlkem`
- `hybrid_currupted_enc_x25519`
- `hybrid_extra_argument`
- `hybrid_grease`
- `hybrid_identity`
- `hybrid_long_file_key`
- `hybrid_long_share`
- `hybrid_low_order`
- `hybrid_multiple_recipients`
- `hybrid_no_match`
- `hybrid_not_canonical_body`
- `hybrid_not_canonical_enc`
- `hybrid_short_share`
- `hybrid_uppercase`
- `hybrid`

## Age vectors that apply to both key types (1)

Reader: the X25519 and the hybrid identities of the header.

- `hybrid_x25519_arg`

## Age vectors that do not apply

The `armor_*` vectors and the `scrypt*` vectors that have only a passphrase.

## HPKE vectors that apply

X25519 recipients use no HPKE, so no HPKE vector applies to them. The hybrid recipient uses HPKE base mode
with KEM `0x647a` (MLKEM768-X25519), KDF `0x0001` (HKDF-SHA256) and AEAD `0x0003` (ChaCha20-Poly1305).

- `hpke/hpke-pq.json`: the entry with `mode` 0, `kem_id` 25722 (`0x647a`), `kdf_id` 1 and `aead_id` 3.
  It is the full suite of the age hybrid recipient. The other entries use other KEMs or KDFs.
- `hpke/rfc9180.json`: the entry with `mode` 0, `kem_id` 32 (DHKEM X25519), `kdf_id` 1 and `aead_id` 3.
  Its KEM is not the age KEM, but its key schedule, nonces and AEAD are the ones of the age suite.
