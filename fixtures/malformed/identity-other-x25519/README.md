# Malformed: identity-other-x25519

A valid X25519 identity that is not a recipient of the set. The Go binary refuses it.

## How it was produced

The Go binary built from `develop` @ `a93f801` made this directory one time.
That binary reports `envelope v0.1.1-0.20261111144636-a93f80172b13`.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
# inputs:
#   identity.bech32data: a different X25519 identity from envelope keygen
envelope restore -identity identity.txt -in . -out out.bin
```

## Files

- `args`: the arguments of the Go binary, one on each line. Run them from a copy of this directory
- `exit-code`: the exit code of the Go binary
- `stderr`: the stderr of the Go binary, byte for byte. Stdout was empty

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
