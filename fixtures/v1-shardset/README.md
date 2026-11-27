# Copy of test/golden/v1-shardset

This directory is a byte copy of `test/golden/v1-shardset`, without its README. The v1 regression gate of the Go tree, a `(3, 5)` set with a file identity. The Go binary at `58ed8bd` made it. `test/golden/v1-shardset/README.md` gives the commands of that binary.

The copy lets the Rust tests read the Go goldens from `fixtures/` only.

## How it was produced

The helper copied the files at `develop` @ `a93f801`. The files are not changed.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
cp test/golden/v1-shardset/identity.bech32data fixtures/v1-shardset/identity.bech32data
cp test/golden/v1-shardset/mackey.hex fixtures/v1-shardset/mackey.hex
cp test/golden/v1-shardset/manifest.age fixtures/v1-shardset/manifest.age
cp test/golden/v1-shardset/payload.sha256 fixtures/v1-shardset/payload.sha256
cp test/golden/v1-shardset/scalar.hex fixtures/v1-shardset/scalar.hex
cp test/golden/v1-shardset/shard-00 fixtures/v1-shardset/shard-00
cp test/golden/v1-shardset/shard-01 fixtures/v1-shardset/shard-01
cp test/golden/v1-shardset/shard-02 fixtures/v1-shardset/shard-02
cp test/golden/v1-shardset/shard-03 fixtures/v1-shardset/shard-03
cp test/golden/v1-shardset/shard-04 fixtures/v1-shardset/shard-04
```

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
