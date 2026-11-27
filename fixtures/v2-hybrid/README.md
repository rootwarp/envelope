# v2 shard set of a bundle with one hybrid recipient

A `(3, 5)` shard set with manifest v2. The bundle records one hybrid recipient (`age1pq1...`) and holds its hybrid identity line.

A hybrid identity line starts with `AGE-SECRET-KEY-PQ-1`. The identity-line gate of `scripts/check-discipline.sh` refuses only the native prefix, so `pq.identity.txt` and `bundle.txt` are committed as written.

The Go binary has no hybrid keygen and `envelope recipient` refuses a hybrid identity. `age-keygen` of `filippo.io/age` v1.3.1 made the identity and printed its recipient.

Restore: `envelope restore -identity bundle.txt -in . -out out.bin`.

## How it was produced

The Go binary built from `develop` @ `a93f801` made this directory one time.
That binary reports `envelope v0.1.1-0.20261111144636-a93f80172b13`.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
age-keygen -pq -o pq.identity.txt
# pq.recipient.txt: the output of age-keygen -y pq.identity.txt
envelope bind -identity pq.identity.txt -recipient $(cat pq.recipient.txt) -out bundle.txt
# payload.bin: 3000 bytes from crypto/rand
envelope split -identity bundle.txt -in payload.bin -out shards -k 3 -n 5
```

## Files

- `pq.identity.txt`: the hybrid identity file that age-keygen wrote
- `pq.recipient.txt`: the hybrid recipient of that identity
- `bundle.txt`: the bundle that bind wrote
- `manifest.age`: the encrypted manifest
- `shard-NN`: the shards, one file for each index
- `payload.sha256`: `<sha256 hex>  <length>` of the payload. The payload is not committed

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
