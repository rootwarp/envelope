# Shard sets for ten geometries

Each directory is a v1 shard set for one `(k, n)`, with the name `<k>-<n>`. The geometries are the ten of the probe of 2026-11-27. They include the limits `(1, 2)`, `(1, 256)` and `(255, 256)`.

- `1-2`
- `2-3`
- `3-5`
- `4-5`
- `10-14`
- `17-20`
- `100-101`
- `1-256`
- `128-256`
- `255-256`

Each payload is 1237 bytes from crypto/rand. Each directory has a README with its commands.

## How it was produced

The Go binary built from `develop` @ `a93f801` made this directory one time.
That binary reports `envelope v0.1.1-0.20261111144636-a93f80172b13`.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
envelope keygen -out identity.txt
envelope split -identity identity.txt -in payload.bin -out shards -k <k> -n <n>
```

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
