# Age file: x25519-3

Three X25519 recipients. Each of the three identities opens the file. `filippo.io/age` v1.3.1 wrote the file. The plaintext is not committed.

## How it was produced

`age.Encrypt` of `filippo.io/age` v1.3.1 wrote the file in the helper, at `develop` @ `a93f801`. The Go binary uses the same library.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
plaintext: 1000 bytes from crypto/rand
w, _ := age.Encrypt(file.age, recipients of a, b, c from ../keys/recipients.txt)
w.Write(plaintext); w.Close()
```

## Files

- `file.age`: the age file, binary format
- `plaintext.sha256`: `<sha256 hex>  <length>` of the plaintext
- `keys.txt`: the names of the keys in `../keys` that open the file, one on each line

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
