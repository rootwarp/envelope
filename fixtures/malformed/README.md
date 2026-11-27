# Malformed inputs that the Go binary refuses

Each directory is one input that the Go binary refuses: a manifest, an age header, a bundle or an identity file. The name starts with the kind.

To run a case, copy its directory to a temporary directory. If `identity.bech32data` is present, write `identity.txt` from it, as for the shard sets. Then run the Go binary from the copy with the arguments in `args`, no plugin on PATH and an empty stdin. The exit code must equal `exit-code` and stderr must equal `stderr`, byte for byte.

The base material is a v1 `(2, 3)` set of a file identity and a v2 `(2, 3)` set of a bundle with one hybrid recipient, each of a payload of 100 bytes. The commands below made it. The README of each case gives its change.

- `manifest-missing`: The shard directory has no manifest.age. Exit code 1.
- `manifest-not-age`: manifest.age is not an age file. Exit code 1.
- `manifest-other-recipient`: manifest.age is encrypted to a recipient of a different identity. Exit code 1.
- `manifest-json-garbage`: The manifest body is not JSON. Exit code 1.
- `manifest-mac-flipped`: One character of the manifest MAC is changed. Exit code 1.
- `manifest-digest-flipped`: One character of the first shard digest is changed. The MAC no longer matches. Exit code 1.
- `manifest-version-3`: The manifest version is 3. Exit code 1.
- `manifest-k-equals-n`: The manifest has k equal to n. Exit code 1.
- `age-version-v2`: The version line of the age header is age-encryption.org/v2. Exit code 1.
- `age-header-mac-flipped`: One character of the age header MAC is changed. Exit code 1.
- `age-unknown-stanza`: The only stanza has an unknown type. Exit code 1.
- `age-header-truncated`: manifest.age stops inside the age header. Exit code 1.
- `age-payload-truncated`: manifest.age stops inside the last payload chunk. Exit code 1.
- `age-armored`: manifest.age is in the ASCII armor of age. Exit code 1.
- `bundle-version-v2`: The bundle header names version v2. Exit code 1.
- `bundle-unknown-field`: The bundle has an unknown envelope field. Exit code 1.
- `bundle-no-recipient`: The bundle records no recipient. Exit code 1.
- `bundle-no-pin`: The bundle has no pin. Exit code 1.
- `bundle-pin-corrupt`: The pin is valid base64 but is not an age file. Exit code 1.
- `bundle-mac-key-id-mismatch`: The MAC key id is not the id of the seed in the pin. Exit code 1.
- `bundle-too-large`: The bundle is 65,537 bytes, one byte more than the limit. Exit code 1.
- `identity-missing`: The identity file does not exist. Exit code 1.
- `identity-empty`: The identity file is empty. Exit code 1.
- `identity-comment-only`: The identity file has only a comment. Exit code 1.
- `identity-garbage`: The identity file has a line that is not an identity. Exit code 1.
- `identity-hybrid-corrupt`: One character of a hybrid identity line is changed. The checksum fails. Exit code 1.
- `identity-hybrid-on-v1`: A valid hybrid identity cannot open a v1 set. Exit code 1.
- `identity-plugin-malformed`: A plugin identity line has a bad checksum. Exit code 1.
- `identity-other-x25519`: A valid X25519 identity that is not a recipient of the set. Exit code 1.

## How it was produced

The Go binary built from `develop` @ `a93f801` made this directory one time.
That binary reports `envelope v0.1.1-0.20261111144636-a93f80172b13`.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
envelope keygen -out identity.txt
envelope recipient -identity identity.txt
envelope keygen -out stranger.identity.txt
envelope recipient -identity stranger.identity.txt
# payload.bin: 100 bytes from crypto/rand
envelope split -identity identity.txt -in payload.bin -out v1set -k 2 -n 3
age-keygen -pq -o pq.identity.txt
envelope bind -identity pq.identity.txt -recipient $(cat pq.recipient.txt) -out pq-bundle.txt
envelope split -identity pq-bundle.txt -in payload.bin -out v2set -k 2 -n 3
```

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
