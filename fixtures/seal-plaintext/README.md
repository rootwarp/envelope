# Copy of test/golden/seal-plaintext

This directory is a byte copy of `test/golden/seal-plaintext`, without its README. The JSON bodies that `manifest.Seal` encrypts, for v1 and v2, and the body and digests of one split. `internal/manifest/seal_plaintext_test.go` and `internal/pipeline/split_capture_test.go` read them.

The copy lets the Rust tests read the Go goldens from `fixtures/` only.

## How it was produced

The helper copied the files at `develop` @ `a93f801`. The files are not changed.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
cp test/golden/seal-plaintext/split-digests.hex fixtures/seal-plaintext/split-digests.hex
cp test/golden/seal-plaintext/split-manifest.json fixtures/seal-plaintext/split-manifest.json
cp test/golden/seal-plaintext/v1.json fixtures/seal-plaintext/v1.json
cp test/golden/seal-plaintext/v2.json fixtures/seal-plaintext/v2.json
```

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
