# Go-written fixtures

This directory holds the test data that the Rust port reads. The Go binary at the baseline
`develop` @ `a93f801` wrote it, before any Rust code existed. The data is a regression gate of the
same kind as `test/golden/v1-shardset`.

## The rule

- The Go binary wrote these fixtures one time. Nobody regenerates them.
- No test writes into `fixtures/`. A test copies a fixture to a temporary directory before a binary
  reads it. `TestMain` in `test/main_test.go` compares a digest of the full tree before and after
  the run.
- If a later binary cannot read a fixture, the binary is wrong. Do not change the fixture. Find the
  difference between the binary and the Go binary at `a93f801`, and correct the binary.

A new fixture is a new directory. Make it with the Go binary of its own baseline, and give it a
README with the commands and the Go commit.

**Warning:** Do not run `TestGenerateFixtures` to replace a fixture. A regenerated fixture pins the
output of the current tree, and the gate becomes a tautology.

## How the fixtures were produced

The helper `TestGenerateFixtures` in `test/fixturegen_test.go` made the full tree in one run. It
ran the Go binary for each `keygen`, `recipient`, `bind`, `split` and `restore`, and recorded each
command in the README of its directory. The binary came from a clean tree at `a93f801` and reports
`envelope v0.1.1-0.20261111144636-a93f80172b13`. The helper refuses a dirty binary, a directory that
exists, and a directory inside `fixtures/`. It resolves symbolic links and compares directories with
`os.SameFile`, so a link or a case alias of `fixtures/` is refused too.

```
# 1. In a clean tree at a93f801:
go build -o /tmp/envelope-a93f801 ./cmd/envelope
# 2. In the tree that has test/fixturegen_test.go:
ENVELOPE_GO_BIN=/tmp/envelope-a93f801 ENVELOPE_FIXTURE_OUT=/tmp/fixtures-out \
  go test -count=1 -run TestGenerateFixtures ./test
cp -R /tmp/fixtures-out/. fixtures/
```

`fixtures/README.md` and `fixtures/.gitignore` are the only files that the helper did not write.

## Identity files

`legacy/scripts/check-discipline.sh` refuses each tracked file of the repository that contains a
native identity line. Thus no fixture holds a native identity line. Each native identity is in
split form:

- `<p>identity.bech32data` is the bech32 data part of the line. A test writes
  `AGE-SECRET-KEY-` + `1` + that data to `<p>identity.txt` in a temporary directory. The data
  part cannot start with `1`, because the bech32 charset has no `1`.
- `<p>scalar.hex` is the 32-byte X25519 scalar of the same identity, in lowercase hex.
- A bundle that holds native identity lines is in split form too. `bundle.head` is the bundle
  before its identity lines. `bundle.identities` names the split identities in bundle order.
  `bundle.sha256` is the digest of the bundle that `bind` wrote.

A hybrid identity line starts with `AGE-SECRET-KEY-PQ-1`, and the gate permits it. Hybrid identity
files and bundles with hybrid lines are committed as written.

`materialise` in `test/helpers_test.go` is the reference for these rules.

## Directories

| Directory | Content |
|---|---|
| `v1-shardset/` | Byte copy of `test/golden/v1-shardset` |
| `v1-multidir/` | Byte copy of `test/golden/v1-multidir` |
| `seal-plaintext/` | Byte copy of `test/golden/seal-plaintext` |
| `geometry/<k>-<n>/` | One v1 shard set for each of ten geometries |
| `v2-native/` | v2 set of a bundle with two X25519 recipients |
| `v2-hybrid/` | v2 set of a bundle with one hybrid recipient |
| `v2-plugin-and-native/` | v2 set of a bundle with a fake-plugin recipient and an X25519 recipient |
| `age/` | Age files from `filippo.io/age` v1.3.1, and their keys |
| `age/x25519-known/` | A known answer of `filippo.io/age` v1.3.1 with a fixed file key, ephemeral scalar and nonce. `TestGenerateAgeKnownAnswer` in `test/fixturegen_known_test.go` made it after the baseline. Its README gives the commands |
| `malformed/` | Inputs that the Go binary refuses, with the exit code and the stderr |
| `plugin-encode/` | The plugin key strings of `filippo.io/age/plugin` v1.3.1: the name check, the encoders and the parsers. `TestGeneratePluginEncodeVectors` in `test/fixturegen_plugin_test.go` made it after the baseline. Its README gives the commands |
| `vectors/` | Public age and HPKE test vectors, with their licences (OQ-4) |

Each shard set has `payload.sha256`: `<sha256 hex>  <length>` of the payload. No payload is
committed.

## Tests

The tests in `legacy/test/` prove that the fixtures are valid before Rust reads them. They build
the Go binary from `legacy/` and do these checks:

- `fixtures_test.go` restores and verifies each of the 14 shard sets, runs each of the 29 malformed
  cases, decrypts each age file, and checks the split identity forms and the READMEs.
- `routes_test.go` restores `v2-native` with each identity alone, and restores
  `v2-plugin-and-native` through the fake plugin under script(1).
- `vectors_test.go` checks the vectors against their upstream digests and the OQ-4 lists.
- `fixturegen_plugin_test.go` makes the plugin encode vectors again with the library, and compares
  them with `plugin-encode/vectors.json`.

```
cd legacy
go test -count=1 ./test
scripts/check-discipline.sh
```

`make legacy-ci` at the root runs the same checks with the other Go checks.
