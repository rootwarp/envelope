# The stage plugin of scripts/interop.sh. interop.sh sources this file in its
# private work directory, with $rust (the Rust fake age plugin
# age-plugin-envtest), $rust_envelope (the Rust binary), $go_bin, $repo,
# $legacy and fail defined. Each program runs with stdin from /dev/null, so
# no run waits for input.
#
# Steps 1 to 3: the Go client runs against the Rust fake plugin.
#   1. The Rust fake goes into a private directory as age-plugin-envtest,
#      age-plugin-envgarbage and age-plugin-envfixture. The Go binary runs
#      with that directory as its full PATH, no AGEDEBUG and the protocol
#      log of the fake. It binds a bundle with the plugin recipient of the
#      committed fixture and a new X25519 recipient, puts the X25519
#      identity into a copy with -replace-identity, splits a file of 3000
#      bytes at (3, 5) and restores it with the copy. Each header
#      has a stanza of the type envfixture, and the protocol log has only
#      recipient-v1 add-recipient lines.
#   2. A negative control: with ENVELOPE_FAKEPLUGIN_BINARY set to a script
#      that exits with code 1, the Go test TestModes of legacy/test/fakeplugin fails. Thus
#      the Go tests use the binary of the variable.
#   3. The Go tests of the plugin path run with ENVELOPE_FAKEPLUGIN_BINARY
#      set to the Rust fake: the packages test/fakeplugin (each mode with the
#      plugin client of filippo.io/age), internal/key, internal/pipeline and
#      cmd/envelope, and TestFixturePluginSetThroughPlugin of test/, which
#      restores fixtures/v2-plugin-and-native through the Rust fake as
#      envfixture under script(1). The Go tests read the logs that the Rust
#      fake writes, for example the protocol log of a recipient-v1 run.
#   4. The Rust client runs against the Go fake: the test binary of
#      legacy/test/fakeplugin, installed as age-plugin-envtest and
#      age-plugin-envfixture. The Rust binary $rust_envelope binds a bundle
#      with the plugin recipient of the fixture and a new X25519 recipient,
#      and splits the same file with a copy that holds the X25519 identity.
#      The Go fake logs three recipient-v1 add-recipient lines and nothing
#      more. Then the Go binary restores the set with the bundle of the stub
#      and a native identity that is not a recipient, so the Go fake unwraps
#      the pin and the file key.
#   5. The plugin path across both binaries, with the Go fake and with the
#      Rust fake: scripts/interop-plugin-cross.sh. Each binary binds and
#      splits with a stub that asks for the PIN, the other binary restores
#      and verifies on a pseudo-terminal, and each binary adds a recipient
#      to a bundle of the other binary.
# The script prints recipients and counts, never an identity line.

# The plugin recipient and the plugin identity of the committed fixture: the
# name envfixture and the mode byte 1 (OK).
fixture_recipient=age1envfixture1qy94xp7l
fixture_identity=AGE-PLUGIN-ENVFIXTURE-1QY8AJDJ6

plugins=$work/plugins
mkdir -m 700 "$plugins"
for name in envtest envgarbage envfixture; do
	cp "$rust" "$plugins/age-plugin-$name"
	chmod 755 "$plugins/age-plugin-$name"
done
protocol_log=$plugins/protocol.log
: >"$protocol_log"
printf 'plugin: the Rust fake is in %s\n' "$plugins"

# go_with_plugins runs the Go binary with the plugin directory as its full
# PATH and the protocol log of the fake.
go_with_plugins() {
	env -u AGEDEBUG PATH="$plugins" ENVELOPE_FAKEPLUGIN_PROTOCOL="$protocol_log" \
		"$go_bin" "$@" </dev/null
}

go_with_plugins keygen -out paper.identity.txt || fail "go keygen failed"
paper=$(go_with_plugins recipient -identity paper.identity.txt) || fail "go recipient failed"
printf '%s\n' "$fixture_identity" >stub.txt
go_with_plugins bind -identity stub.txt -recipient "$fixture_recipient" \
	-recipient "$paper" -out bundle.txt >bind.out 2>bind.err ||
	fail "go bind with the Rust fake failed: $(cat bind.err)"
cp bundle.txt paper-bundle.txt
go_with_plugins bind -bundle paper-bundle.txt -replace-identity paper.identity.txt \
	>replace.out 2>replace.err || fail "go bind -replace-identity failed: $(cat replace.err)"
head -c 3000 /dev/urandom >payload.bin
go_with_plugins split -identity paper-bundle.txt -in payload.bin -out shards -k 3 -n 5 \
	>split.out 2>split.err || fail "go split with the Rust fake failed: $(cat split.err)"
for file in shards/manifest.age shards/shard-00; do
	head -c 200 "$file" | grep -aqx -e '-> envfixture' || fail "no envfixture stanza in $file"
done
go_with_plugins restore -identity paper-bundle.txt -in shards -out restored.bin \
	>restore.out 2>restore.err || fail "go restore failed: $(cat restore.err)"
cmp -s payload.bin restored.bin || fail "the restored file differs"
wraps=$(grep -c -x 'recipient-v1 add-recipient' "$protocol_log" || true)
others=$(grep -c -v -x 'recipient-v1 add-recipient' "$protocol_log" || true)
[ "$wraps" -ge 2 ] || fail "the protocol log has $wraps recipient-v1 add-recipient lines, want 2 or more"
[ "$others" -eq 0 ] || fail "the protocol log has $others lines that are not recipient-v1 add-recipient"
printf 'plugin: go bind, split and restore with the Rust fake: %s wraps, recipients %s %s\n' \
	"$wraps" "$fixture_recipient" "$paper"

# The negative control. The Go fake test must fail with a binary that is not
# a plugin.
printf '#!/bin/sh\nexit 1\n' >"$work/not-a-plugin"
chmod 755 "$work/not-a-plugin"
rc=0
(cd "$legacy" && ENVELOPE_FAKEPLUGIN_BINARY="$work/not-a-plugin" \
	go test -count=1 -run '^TestModes$' ./test/fakeplugin/ </dev/null >"$work/control.out" 2>&1) || rc=$?
[ "$rc" -ne 0 ] || fail "TestModes passed with a binary that is not a plugin: the Go tests do not use ENVELOPE_FAKEPLUGIN_BINARY"
printf 'plugin: TestModes fails with a binary that is not a plugin, as it must\n'

(cd "$legacy" && ENVELOPE_FAKEPLUGIN_BINARY="$rust" go test -count=1 \
	./test/fakeplugin/ ./internal/key/ ./internal/pipeline/ ./cmd/envelope/ </dev/null) ||
	fail "a Go test of the plugin path failed with the Rust fake"
(cd "$legacy" && ENVELOPE_FAKEPLUGIN_BINARY="$rust" go test -count=1 \
	-run '^TestFixturePluginSetThroughPlugin$' ./test/ </dev/null) ||
	fail "the Go client did not restore fixtures/v2-plugin-and-native through the Rust fake"

# 4. The Rust client against the Go fake. The Go fake is the test binary of
# legacy/test/fakeplugin: its TestMain runs the plugin for the file name
# age-plugin-<name>.
go_plugins=$work/go-plugins
mkdir -m 700 "$go_plugins"
go -C "$legacy" test -c -o "$go_plugins/fakeplugin.test" ./test/fakeplugin/ </dev/null ||
	fail "go test -c of the Go fake failed"
for name in envtest envfixture; do
	cp "$go_plugins/fakeplugin.test" "$go_plugins/age-plugin-$name"
	chmod 755 "$go_plugins/age-plugin-$name"
done
go_protocol_log=$go_plugins/protocol.log
: >"$go_protocol_log"
printf 'plugin: the Go fake is in %s\n' "$go_plugins"

# with_go_plugins runs a binary with the directory of the Go fake as its
# full PATH and the protocol log of the Go fake.
with_go_plugins() {
	env -u AGEDEBUG PATH="$go_plugins" ENVELOPE_FAKEPLUGIN_PROTOCOL="$go_protocol_log" \
		"$@" </dev/null
}

with_go_plugins "$rust_envelope" keygen -out rust-paper.identity.txt ||
	fail "rust keygen failed"
rust_paper=$(with_go_plugins "$rust_envelope" recipient -identity rust-paper.identity.txt) ||
	fail "rust recipient failed"
with_go_plugins "$rust_envelope" bind -identity stub.txt -recipient "$fixture_recipient" \
	-recipient "$rust_paper" -out rust-bundle.txt >rust-bind.out 2>rust-bind.err ||
	fail "rust bind with the Go fake failed: $(cat rust-bind.err)"
cp rust-bundle.txt rust-paper-bundle.txt
with_go_plugins "$rust_envelope" bind -bundle rust-paper-bundle.txt \
	-replace-identity rust-paper.identity.txt >rust-replace.out 2>rust-replace.err ||
	fail "rust bind -replace-identity failed: $(cat rust-replace.err)"
with_go_plugins "$rust_envelope" split -identity rust-paper-bundle.txt -in payload.bin \
	-out rust-shards -k 3 -n 5 >rust-split.out 2>rust-split.err ||
	fail "rust split with the Go fake failed: $(cat rust-split.err)"
for file in rust-shards/manifest.age rust-shards/shard-00; do
	head -c 200 "$file" | grep -aqx -e '-> envfixture' || fail "no envfixture stanza in $file"
done
rust_wraps=$(grep -c -x 'recipient-v1 add-recipient' "$go_protocol_log" || true)
rust_others=$(grep -c -v -x 'recipient-v1 add-recipient' "$go_protocol_log" || true)
[ "$rust_wraps" -eq 3 ] ||
	fail "the Go fake logged $rust_wraps recipient-v1 add-recipient lines, want 3: the pin, the payload and the manifest"
[ "$rust_others" -eq 0 ] ||
	fail "the Go fake logged $rust_others lines that are not recipient-v1 add-recipient"
printf 'plugin: rust bind and split with the Go fake: %s wraps\n' "$rust_wraps"

# The Go binary restores the Rust-made set through the Go fake, with the
# bundle of the stub alone. The Go binary needs a terminal for a plugin
# identity, so the restore runs under script(1), as the Go test
# TestFixturePluginSetThroughPlugin does. The stdin of script(1) is a pipe
# that stays open until the restore ends, so script(1) sees no end of file.
# The writer of the pipe writes its PID to a file, and the script stops it
# after the restore.
script_bin=$(command -v script) || fail "script(1) is not on PATH"
: >"$go_protocol_log"
holder_pid=$work/terminal-holder.pid
restore_args=("$go_bin" restore -identity rust-bundle.txt -in rust-shards -out rust-restored.bin)
rc=0
case "$(uname -s)" in
Linux)
	quoted=
	for arg in "${restore_args[@]}"; do
		quoted="$quoted '${arg//\'/\'\\\'\'}'"
	done
	env -u AGEDEBUG PATH="$go_plugins" ENVELOPE_FAKEPLUGIN_PROTOCOL="$go_protocol_log" \
		SHELL=/bin/sh TERM=dumb "$script_bin" -q -e -c "$quoted" /dev/null \
		< <(sh -c 'echo $$ >"$1"; exec sleep 300' sh "$holder_pid") >go-restore.out 2>&1 || rc=$?
	;;
*)
	env -u AGEDEBUG PATH="$go_plugins" ENVELOPE_FAKEPLUGIN_PROTOCOL="$go_protocol_log" \
		SHELL=/bin/sh TERM=dumb "$script_bin" -q /dev/null "${restore_args[@]}" \
		< <(sh -c 'echo $$ >"$1"; exec sleep 300' sh "$holder_pid") >go-restore.out 2>&1 || rc=$?
	;;
esac
if [ -s "$holder_pid" ]; then
	kill "$(cat "$holder_pid")" 2>/dev/null || true
fi
[ "$rc" -eq 0 ] || fail "go restore of the Rust-made set with the Go fake failed: $(cat go-restore.out)"
cmp -s payload.bin rust-restored.bin ||
	fail "the restored file of the Rust-made set differs: $(cat go-restore.out)"
unwraps=$(grep -c -x 'identity-v1 add-identity' "$go_protocol_log" || true)
[ "$unwraps" -ge 2 ] ||
	fail "the Go fake logged $unwraps identity-v1 add-identity lines, want 2 or more: the pin and the payload"
printf 'plugin: go restore of the Rust-made set through the Go fake: %s unwraps\n' "$unwraps"

# 5. The plugin path across both binaries, with each fake.
# shellcheck source=scripts/interop-plugin-cross.sh
. "$stage_plugin_cross"
printf 'interop: plugin stage passed\n'
