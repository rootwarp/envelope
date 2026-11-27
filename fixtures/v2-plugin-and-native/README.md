# v2 shard set of a bundle with a plugin recipient and an X25519 recipient

A `(3, 5)` shard set with manifest v2. The bundle holds one identity line, the stub of the fake plugin `envfixture`. It records two recipients: the plugin recipient and the X25519 recipient of the paper identity.

Split refuses a plugin identity when there is no terminal. Thus the helper split with a copy of the bundle in which `bind -replace-identity` put the paper identity. That command copies the MAC key id, the recipients and the pin verbatim. The shard set is therefore the shard set of `bundle.txt`.

Restore with no plugin on PATH: `envelope restore -identity bundle.txt -identity paper.identity.txt -in . -out out.bin`. The plugin identity fails and the paper identity opens the pin.

Restore through the plugin: put `age-plugin-envfixture` of `test/fakeplugin` on PATH and run `envelope restore -identity bundle.txt -in . -out out.bin` on a terminal. Envelope refuses a plugin identity without a terminal. `TestFixturePluginSetThroughPlugin` runs the command under script(1), which gives a pseudo-terminal.

The fake plugin wraps the file key with a fixed XOR. This fixture is test material only.

## How it was produced

The Go binary built from `develop` @ `a93f801` made this directory one time.
That binary reports `envelope v0.1.1-0.20261111144636-a93f80172b13`.
The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these
commands in a scratch directory:

```
# PATH holds only age-plugin-envfixture, the fake plugin of test/fakeplugin in mode ModeOK
# stub.txt: fakeplugin.Identity("envfixture", fakeplugin.ModeOK)
envelope keygen -out paper.identity.txt
envelope recipient -identity paper.identity.txt
envelope bind -identity stub.txt -recipient age1envfixture1qy94xp7l -recipient age1yet3lup5lmshnsq8nxgvslzwuctcmakdhupucdhwgevga40gvekqursj8w -out bundle.txt
# cp bundle.txt paper-bundle.txt
envelope bind -bundle paper-bundle.txt -replace-identity paper.identity.txt
# payload.bin: 3000 bytes from crypto/rand
envelope split -identity paper-bundle.txt -in payload.bin -out shards -k 3 -n 5
```

## Files

- `bundle.txt`: the bundle that bind wrote, with the plugin stub
- `paper.identity.bech32data, paper.scalar.hex`: the paper identity in split form
- `manifest.age`: the encrypted manifest
- `shard-NN`: the shards, one file for each index
- `payload.sha256`: `<sha256 hex>  <length>` of the payload. The payload is not committed

## Never regenerate

Do not regenerate this directory. If a later binary cannot read it, the
binary is wrong. `fixtures/README.md` gives the rule.
