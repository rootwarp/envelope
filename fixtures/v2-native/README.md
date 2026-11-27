# v2 shard set of a bundle with two X25519 recipients

A `(3, 5)` shard set with manifest v2. The bundle records two X25519 recipients, `a` and `b`, and holds the identity lines of both.

The bundle holds native identity lines, so it is in split form. To make `bundle.txt`, write `bundle.head`, then one identity line for each file in `bundle.identities`, in that order. The result has the digest in `bundle.sha256`.

Restore: `envelope restore -identity bundle.txt -in . -out out.bin`.

Each identity alone also restores the set. Copy `bundle.txt`, run `envelope bind -bundle <copy> -replace-identity a.identity.txt` (or `b.identity.txt`), and restore with the copy. `TestFixtureV2NativeEachRecipient` does this.

## How it was produced

The Go binary built from `develop` @ `a93f801` made this directory one time.
That binary reports `envelope v0.1.1-0.20261111144636-a93f80172b13`.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
envelope keygen -out a.identity.txt
envelope recipient -identity a.identity.txt
envelope keygen -out b.identity.txt
envelope recipient -identity b.identity.txt
envelope bind -identity a.identity.txt -identity b.identity.txt -recipient age1h6hlyum45ul4ydnj5cdqtr8a96ws9pwkms79s95fd537uusdnc0st6utkz -recipient age1u9u7dcqgefh2vn8hjwnly22nhz9v3493wcrkn0dfphnnz4u8w4wqecvtaj -out bundle.txt
# payload.bin: 3000 bytes from crypto/rand
envelope split -identity bundle.txt -in payload.bin -out shards -k 3 -n 5
```

## Files

- `a.identity.bech32data, a.scalar.hex`: identity `a` in split form
- `b.identity.bech32data, b.scalar.hex`: identity `b` in split form
- `bundle.head`: the bundle before its identity lines: the header, the MAC key id, the two recipients and the pin
- `bundle.identities`: the split identities of the bundle, in bundle order
- `bundle.sha256`: `<sha256 hex>  <length>` of the bundle file that bind wrote
- `manifest.age`: the encrypted manifest
- `shard-NN`: the shards, one file for each index
- `payload.sha256`: `<sha256 hex>  <length>` of the payload. The payload is not committed

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
