# Go-written age files

Each directory holds one age file that `age.Encrypt` of `filippo.io/age` v1.3.1 wrote, the version that the Go binary uses. `keys/` holds the identities.

- `x25519-1`: One X25519 recipient.
- `x25519-3`: Three X25519 recipients. Each of the three identities opens the file.
- `hybrid-1`: One hybrid recipient, stanza type `mlkem768x25519`.
- `empty`: An empty payload: one empty final chunk.
- `65536`: A payload of 65,536 bytes: exactly one full final chunk.
- `65537`: A payload of 65,537 bytes: one full chunk and a final chunk of one byte.

## How it was produced

The helper made each file at `develop` @ `a93f801`. The Go binary made the X25519 keys.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
ENVELOPE_GO_BIN=<clean binary> ENVELOPE_FIXTURE_OUT=<new dir> go test -count=1 -run TestGenerateFixtures ./test
```

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
