# Copy of test/golden/v1-multidir

This directory is a byte copy of `test/golden/v1-multidir`, without its README. The stdout and the stderr of `verify` at `58ed8bd` over the v1 shard set in three directories `a`, `b` and `c`, where `b/manifest.age` is a directory. `TestGoldenV1MultiDirCapture` in `internal/pipeline/golden_v1_test.go` gives the layout.

The copy lets the Rust tests read the Go goldens from `fixtures/` only.

## How it was produced

The helper copied the files at `develop` @ `a93f801`. The files are not changed.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
cp test/golden/v1-multidir/stderr fixtures/v1-multidir/stderr
cp test/golden/v1-multidir/stdout fixtures/v1-multidir/stdout
```

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
