# HPKE test vectors

`hpke-pq.json` and `rfc9180.json` from the module `filippo.io/hpke` v0.4.0, directory `testdata`. `filippo.io/age` v1.3.1 uses that module for its hybrid recipient. `rfc9180.json` is a subset of the test vectors of RFC 9180. `hpke-pq.json` has the vectors of the hybrid KEMs of draft-ietf-hpke-pq.

`LICENSE` is the licence file of `filippo.io/hpke` v0.4.0 (BSD-3-Clause).

`fixtures/vectors/README.md` gives the vectors that apply to Envelope.

## How it was produced

The helper copied the files at `develop` @ `a93f801`.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
cp $(go env GOMODCACHE)/filippo.io/hpke@v0.4.0/testdata/hpke-pq.json fixtures/vectors/hpke/
cp $(go env GOMODCACHE)/filippo.io/hpke@v0.4.0/testdata/rfc9180.json fixtures/vectors/hpke/
cp $(go env GOMODCACHE)/filippo.io/hpke@v0.4.0/LICENSE fixtures/vectors/hpke/
```

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
