#!/usr/bin/env bash
# Makes the seed corpus of the age_header target from the Go-written age files
# of fixtures/: the malformed age headers and the valid age files. The corpus
# directory is not tracked.
set -euo pipefail

cd "$(dirname "$0")"
corpus=corpus/age_header
mkdir -p "$corpus"
for f in ../fixtures/malformed/age-*/manifest.age; do
	cp "$f" "$corpus/malformed-$(basename "$(dirname "$f")")"
done
for f in ../fixtures/age/*/file.age; do
	cp "$f" "$corpus/age-$(basename "$(dirname "$f")")"
done
cp ../fixtures/v1-shardset/manifest.age "$corpus/v1-shardset-manifest"
