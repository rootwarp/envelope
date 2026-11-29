# Plugin encode vectors

The plugin key strings of `filippo.io/age/plugin` v1.3.1, the library of the Go binary at
`develop` @ `a93f801`. The Rust encoders and parsers of `envelope-age` must give the same
bytes and the same results.

## How it was produced

The helper `TestGeneratePluginEncodeVectors` in `test/fixturegen_plugin_test.go` called the
encoders and the parsers of the library through `test/fakeplugin`:

```
names: validPluginName(name), as EncodeRecipient(name, nil) != ""
encode: EncodeIdentity(name, data) and EncodeRecipient(name, data)
parse: ParseIdentity(input) and ParseRecipient(input)
ENVELOPE_PLUGIN_ENCODE_OUT=<new dir> go test -count=1 -run TestGeneratePluginEncodeVectors ./test
```

`TestPluginEncodeVectors` makes the same vectors on each run and compares them with
`vectors.json`.

## Files

- `vectors.json`: three lists.
  - `names`: each name, and `valid` for the result of `validPluginName`.
  - `encode`: `kind` (`identity` or `recipient`), `name`, `data` in lowercase hex, and the
    `encoding`. The encoding is empty for a name that is not valid.
  - `parse`: `kind`, `input`, and the result: `name` and `data`, or the `error` class. The
    classes are `encoding` (bech32), `not-plugin` (the human-readable part) and `name`.

The library has no length limit for the human-readable part. The Rust code refuses a part of
more than 83 characters. The vectors of the names of 72 and 80 characters show the difference.

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
