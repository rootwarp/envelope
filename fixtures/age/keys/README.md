# Keys of the age files

The identities to which the files of `fixtures/age` are encrypted. `a`, `b` and `c` are X25519 identities from `envelope keygen`, in split form. `pq` is a hybrid identity from `age-keygen -pq`.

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
envelope keygen -out c.identity.txt
envelope recipient -identity c.identity.txt
age-keygen -pq -o pq.identity.txt
```

## Files

- `<name>.identity.bech32data, <name>.scalar.hex`: the X25519 identity `<name>` in split form
- `pq.identity.txt`: the hybrid identity file that age-keygen wrote
- `recipients.txt`: `<name> <recipient>`, one line for each key

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
