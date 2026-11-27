# Public age test vectors (C2SP CCTV)

The test vectors of the age format from `c2sp.org/CCTV/age` v0.0.0-20251208015420-e9274a7bdbfd (https://github.com/C2SP/CCTV, commit e9274a7, directory `age/testdata`). `filippo.io/age` v1.3.1 tests against this version in `testkit_test.go`.

`LICENSE` is the licence section of the upstream README: 0BSD, CC0 1.0 or the Unlicense. The tree takes the vectors under 0BSD.

**One change from upstream.** A native identity line cannot be in a tracked file. Thus, in the header of each vector, the native identity line `identity: AGE-SECRET-KEY-` + `1<data>` is `identity-bech32data: <data>`. No other byte changes. To get the upstream file, change that line back. `SHA256SUMS` has the SHA-256 of each upstream file. Hybrid identity lines (`AGE-SECRET-KEY-PQ-1`) are not changed.

`README.md`, `LICENSE` and `SHA256SUMS` are not vectors. `fixtures/vectors/README.md` lists the vectors that apply to X25519 and to hybrid keys.

## How it was produced

The helper copied the files at `develop` @ `a93f801`.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
go mod download c2sp.org/CCTV/age@v0.0.0-20251208015420-e9274a7bdbfd
cp $(go env GOMODCACHE)/c2sp.org/!c!c!t!v/age@v0.0.0-20251208015420-e9274a7bdbfd/testdata/* fixtures/vectors/age/
# then the identity transform above, in committedVector of test/fixturegen_test.go
```

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
