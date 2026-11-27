# Malformed: manifest-digest-flipped

One character of the first shard digest is changed. The MAC no longer matches. The Go binary refuses it.

## How it was produced

The Go binary built from `develop` @ `a93f801` made this directory one time.
That binary reports `envelope v0.1.1-0.20261111144636-a93f80172b13`.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
# inputs:
#   manifest body: "digests":["B became "digests":["A, then age.Encrypt to the recipient of identity.txt
envelope restore -identity identity.txt -in . -out out.bin
```

## Files

- `args`: the arguments of the Go binary, one on each line. Run them from a copy of this directory
- `exit-code`: the exit code of the Go binary
- `stderr`: the stderr of the Go binary, byte for byte. Stdout was empty

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
