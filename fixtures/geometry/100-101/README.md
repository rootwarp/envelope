# Shard set for (k, n) = (100, 101)

A v1 shard set with 100 data shards and 101 shards in total, made with a file identity.

## How it was produced

The Go binary built from `develop` @ `a93f801` made this directory one time.
That binary reports `envelope v0.1.1-0.20261111144636-a93f80172b13`.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
envelope keygen -out identity.txt
# payload.bin: 1237 bytes from crypto/rand
envelope split -identity identity.txt -in payload.bin -out shards -k 100 -n 101
```

## Files

- `identity.bech32data`: the bech32 data part of the identity line. Tests write `AGE-SECRET-KEY-` + `1` + this data to `identity.txt` in a temporary directory
- `scalar.hex`: the 32-byte X25519 scalar of the same identity, in lowercase hex
- `manifest.age`: the encrypted manifest
- `shard-NN`: the shards, one file for each index
- `payload.sha256`: `<sha256 hex>  <length>` of the payload. The payload is not committed

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
