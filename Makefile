# Pins match .github/workflows/ci.yml (FR-29). Do not float tool tags.
.PHONY: build test race lint vuln vet ci fmt clean run tidy sigstress \
	rust-build rust-test rust-lint rust-deny rust-interop rust-measure

APP_NAME := envelope
BUILD_DIR := bin

STATICCHECK := honnef.co/go/tools/cmd/staticcheck@v0.8.1
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.8.0
CARGO_DENY_VERSION := 0.20.2

# go install writes to GOBIN (or GOPATH/bin). Prepend it so the CI binary names resolve locally.
GOBIN := $(shell go env GOBIN)
ifeq ($(GOBIN),)
GOBIN := $(shell go env GOPATH)/bin
endif
export PATH := $(GOBIN):$(PATH)

build:
	go build -o $(BUILD_DIR)/$(APP_NAME) ./cmd/$(APP_NAME)

run:
	go run ./cmd/$(APP_NAME)

test:
	go test -count=1 ./...

race:
	go test -count=1 -race ./...

# Never run the suite with -tags envelope_signaltest: every in-process restore
# and every plugin PIN prompt would park until go test's own timeout.
# -run SIG covers the exec'd signal tests and excludes the WaitTimer sleep.
# scripts/sigstress.sh runs the Rust signal tests 20 times, each run with a
# limit of 300 seconds and its own temporary directory, and fails if a run
# leaves a file there.
sigstress:
	go test -count=20 -race -run 'SIG' ./cmd/envelope
	scripts/sigstress.sh 20

vet:
	go vet ./...

lint:
	go install $(STATICCHECK)
	staticcheck ./...

vuln:
	go install $(GOVULNCHECK)
	govulncheck ./...

ci: test race vet lint vuln
	scripts/check-discipline.sh
	$(MAKE) rust-build rust-test rust-lint rust-deny rust-interop rust-measure

# The Rust workspace. rust-toolchain.toml pins the toolchain.
# CC and CXX are false, so a build script that compiles C fails the build.
rust-build:
	CC=false CXX=false cargo build --workspace --locked

# The signal tests need the binary of the feature signaltest. Never run the
# workspace tests with the feature: each in-process restore, verify and
# split would park.
rust-test:
	cargo test --workspace --locked
	cargo test -p envelope --locked --features signaltest --test signal

rust-lint:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --locked -- -D warnings
	cargo clippy -p envelope --all-targets --locked --features signaltest -- -D warnings
	scripts/check-rust-discipline.sh

rust-deny:
	cargo deny --version | grep -qx 'cargo-deny $(CARGO_DENY_VERSION)' || \
		cargo install --locked cargo-deny@$(CARGO_DENY_VERSION)
	cargo deny check
	scripts/check-rust-deps.sh

# The demo of phase P1: both binaries make and read file identities, and
# refuse bad ones with the same exit code and the same stderr. The demo of
# phase P2: the Go binary splits, the Rust binary restores, and both
# binaries give the same stderr for each restore case. The memory test of
# restore and verify measures the release binary. The demo of phase P3: the
# Rust binary verifies, and both binaries give the same report for each v1
# fixture set. The stage age: the example age-write of envelope-age writes
# age files, and filippo.io/age decrypts them. The demo of phase P4: the
# Rust binary splits and each binary restores. The demo of phase P5: the
# Rust binary restores and verifies a set in three directories, its verify
# equals fixtures/v1-multidir, and both binaries give the same output for
# each layout of many directories. The demo of phase P8: the stage matrix
# replaces the stages v1, v2 and hybrid of phases P4, P6 and P7. It runs
# each geometry and each key type in both directions, the bundle directions
# and the geometry sweep. The stage differential compares both binaries on
# fixtures/malformed and on wrong command lines, with the accepted
# differences of known-differences.md. The two stages build their own
# release binaries. make rust-measure measures the memory of split.
rust-interop:
	cargo build -p envelope --locked
	scripts/interop.sh identity target/debug/envelope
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
rust-measure:
	cargo build -p envelope --release --locked
	scripts/measure.sh target/release/envelope

fmt:
	gofmt -w .

tidy:
	go mod tidy

clean:
	rm -rf $(BUILD_DIR)
