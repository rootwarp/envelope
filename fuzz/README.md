# Fuzz targets

The fuzz targets of Envelope (architecture section 13). This package is not a member of the root
workspace. It needs `cargo-fuzz` and a nightly toolchain.

| Target | Code under test |
|---|---|
| `age_header` | The age header parser, the scrypt rule and the X25519 unwrap of `envelope-age`, through `decrypt` |

## Run a target

1. Make the seed corpus from the Go-written fixtures:

   ```
   fuzz/seed-corpus.sh
   ```

2. Run the target for 10 minutes:

   ```
   cd fuzz
   cargo +nightly fuzz run age_header corpus/age_header -- -max_total_time=600
   ```

A crash input goes to `fuzz/artifacts/age_header/`. The corpus and the artifacts are not tracked.
