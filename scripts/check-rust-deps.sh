#!/usr/bin/env bash
# Dependency-tree gates for the Rust workspace.
# T1: the crates age and reed-solomon-erasure are not in the normal dependency
#     graph, for any target. Envelope has its own age format code and its own
#     Reed-Solomon coder. A test can use reed-solomon-erasure as an oracle,
#     because a dev-dependency is not in the normal graph. The check includes
#     each optional dependency.
# T2: no crate that compiles C code (cc, cmake, pkg-config, vcpkg, bindgen) is
#     in the normal or build graph of a release target. Thus, the build needs
#     no C compiler.
# A cargo error stops the script with a failure, so a broken tree cannot pass
# a gate.
set -euo pipefail

cd "$(dirname "$0")/.."

fail() {
	printf '%s\n' "$@" >&2
	exit 1
}

release_targets=(aarch64-apple-darwin x86_64-unknown-linux-gnu)

# package_names prints the name of each package in the tree, one time each.
# The arguments select the edges and the targets. --all-features also puts an
# optional dependency behind a feature that is not a default into the tree.
package_names() {
	local tree
	tree=$(cargo tree --workspace --all-features --locked --prefix none --format '{p}' "$@") ||
		fail "cargo tree failed: cargo tree $*"
	printf '%s\n' "$tree" | awk 'NF { print $1 }' | sort -u
}

# forbidden prints each name of the list $2.. that is in the names $1.
forbidden() {
	local names=$1
	shift
	local name
	for name in "$@"; do
		if printf '%s\n' "$names" | grep -qxF -- "$name"; then
			printf '%s\n' "$name"
		fi
	done
}

normal=$(package_names -e normal --target all)
found=$(forbidden "$normal" age reed-solomon-erasure)
if [ -n "$found" ]; then
	fail "T1: forbidden crate in the normal dependency graph (see cargo tree -e normal -i <crate>)" "$found"
fi

target_args=()
for t in "${release_targets[@]}"; do
	target_args+=(--target "$t")
done
shipped=$(package_names -e normal,build "${target_args[@]}")
found=$(forbidden "$shipped" cc cmake pkg-config vcpkg bindgen)
if [ -n "$found" ]; then
	fail "T2: crate that compiles C code in the build graph of a release target" "$found"
fi
