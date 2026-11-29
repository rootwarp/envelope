# Pins match .github/workflows/ci.yml (FR-29). Do not float tool tags.
# The targets build and check the Rust workspace. The Go module is in
# legacy/, with its own Makefile: make legacy-ci runs its checks, and
# make -C legacy build writes legacy/bin/envelope-legacy.
.PHONY: build test lint deny interop measure ci legacy-ci sigstress fmt clean

CARGO_DENY_VERSION := 0.20.2

# rust-toolchain.toml pins the toolchain.
# CC and CXX are false, so a build script that compiles C fails the build.
# scripts/check-release-build.sh builds the release with the default
# features, and fails for an age-plugin-* binary in it (gate G1).
build:
	CC=false CXX=false cargo build --workspace --locked
	scripts/check-release-build.sh

# The signal tests need the binary of the feature signaltest. Never run the
# workspace tests with the feature: each in-process restore, verify and
# split would park. The feature fakeplugin builds the fake age plugin
# age-plugin-envtest and its tests.
test:
	cargo test --workspace --locked
	cargo test -p envelope --locked --features signaltest --test signal
	cargo test -p envelope --locked --features fakeplugin

lint:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --locked -- -D warnings
	cargo clippy -p envelope --all-targets --locked --features signaltest -- -D warnings
	cargo clippy -p envelope --all-targets --locked --features fakeplugin -- -D warnings
	scripts/check-rust-discipline.sh

deny:
	cargo deny --version | grep -qx 'cargo-deny $(CARGO_DENY_VERSION)' || \
		cargo install --locked cargo-deny@$(CARGO_DENY_VERSION)
	cargo deny check
	scripts/check-rust-deps.sh

# The interop stages of both binaries. scripts/interop.sh builds the Go
# binary from legacy/. The stage identity: both binaries make and read file
# identities, and refuse bad ones with the same exit code and the same
# stderr. The stage restore: the Go binary splits, the Rust binary
# restores, and both binaries give the same stderr for each restore case.
# The memory test of restore and verify measures the release binary. The
# stage verify: the Rust binary verifies, and both binaries give the same
# report for each v1 fixture set. The stage age: the example age-write of
# envelope-age writes age files, and filippo.io/age decrypts them. The
# stage multidir: the Rust binary restores and verifies a set in three
# directories, its verify equals fixtures/v1-multidir, and both binaries
# give the same output for each layout of many directories. The stage
# matrix runs each geometry and each key type in both directions, the
# bundle directions and the geometry sweep. The stage differential
# compares both binaries on fixtures/malformed and on wrong command lines,
# with the accepted differences of known-differences.md. The two stages
# build their own release binaries. The stage plugin: the Go client runs
# against the Rust fake age plugin, a debug build of the feature
# fakeplugin. The Go binary binds, splits and restores with it, and the Go
# tests of the plugin path run with it in place of the Go fake. Then the
# plugin path runs across both binaries, with the Go fake and with the Rust
# fake: each binary binds and splits, and the other binary restores and
# verifies, with the PIN on a pseudo-terminal. Each binary also adds a
# recipient to a bundle of the other binary. The stage builds the release
# Rust binary with the default features. make measure measures the memory
# of split.
interop:
	cargo build -p envelope --locked
	scripts/interop.sh identity target/debug/envelope
	cargo build -p envelope --locked --features fakeplugin --bin age-plugin-envtest
	scripts/interop.sh plugin target/debug/age-plugin-envtest
	cargo build -p envelope --release --locked
	scripts/interop.sh restore target/release/envelope
	scripts/interop.sh verify target/release/envelope
	cargo build -p envelope-age --example age-write --locked
	scripts/interop.sh age target/debug/examples/age-write
	scripts/interop.sh multidir target/release/envelope
	scripts/interop.sh matrix
	scripts/interop.sh differential

# The memory and time measurement of both binaries (architecture section
# 11): split, restore with no lost shard and with min(k, n - k) data shards
# deleted, and verify, of 36 MiB at (3, 5) and (2, 8). Each Rust maximum must
# be at or below its test factor and below the Go maximum. The script prints
# one table.
measure:
	cargo build -p envelope --release --locked
	scripts/measure.sh target/release/envelope

legacy-ci:
	$(MAKE) -C legacy ci

ci: legacy-ci
	$(MAKE) build test lint deny interop measure

# The Go signal tests 20 times, and then 20 runs of the Rust signal tests,
# each run with a limit of 300 seconds and its own temporary directory.
# scripts/sigstress.sh fails if a run leaves a file there.
sigstress:
	$(MAKE) -C legacy sigstress
	scripts/sigstress.sh 20

fmt:
	cargo fmt --all

clean:
	cargo clean
	$(MAKE) -C legacy clean
