# Age file: x25519-known

A known answer of `filippo.io/age` v1.3.1, the library of the Go binary at `develop` @ `a93f801`.
The file key, the ephemeral scalar of the X25519 wrap and the payload nonce are fixed.
Thus each byte of the stanza and of the file is known. The recipient is the key `a` of `../keys`.

## How it was produced

The helper `TestGenerateAgeKnownAnswer` in `test/fixturegen_known_test.go` replaced
`crypto/rand.Reader` with the fixed bytes, and checked that the library read each byte:

```
file key: the 16 bytes 0x10, 0x11, ..., 0x1f (file-key.hex)
ephemeral scalar: the 32 bytes 0x40, 0x41, ..., 0x5f (ephemeral.hex)
payload nonce: the 16 bytes 0xa0, 0xa1, ..., 0xaf (nonce.hex)
plaintext: 70000 bytes, byte i is i % 251
stanzas := recipient.Wrap(file key), with the ephemeral scalar as the random source
w, _ := age.Encrypt(file.age, recipient), with file key || ephemeral scalar || nonce as the random source
w.Write(plaintext); w.Close()
ENVELOPE_KNOWN_ANSWER_OUT=<new dir> go test -count=1 -run TestGenerateAgeKnownAnswer ./test
```

## Files

- `file.age`: the age file, binary format
- `stanza.txt`: the stanza of the wrap, as the header holds it
- `file-key.hex`, `ephemeral.hex`, `nonce.hex`: the fixed random bytes, in lowercase hex
- `plaintext.sha256`: `<sha256 hex>  <length>` of the plaintext
- `keys.txt`: the names of the keys in `../keys` that open the file, one on each line

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
