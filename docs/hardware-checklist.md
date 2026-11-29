# Hardware acceptance checklist

Items 1 to 19 are for `envelope-legacy`, the Go binary in `legacy/`. The Rust binary `envelope` has no hardware identity. Items 20 to 22 check the Rust binary on a hardware shard set.

Device-only items. Execute all items on each hardware gate run, with both binaries built from the commit under test (`make -C legacy build`, `cargo build --release --locked`). Record the results in the plan folder as `hardware-run-<YYYYMMDD>.md`, with the `-version` output of both binaries. A failure is a blocker.

1. `age-plugin-yubikey --version` on `PATH`; record the version. On Linux, `pcscd` is running.

2. Record, for each key used: model, firmware version (5.7+ preferred), serial, PIV slot (retired slot N), whether the key was generated on-card or imported, and its PIN and touch policies. For an imported key, note that the plugin cannot read either policy and will prompt for a PIN regardless, and will not announce a touch.

3. `age-plugin-yubikey --identity --slot N > stub.txt` for an imported key (bare `--identity` hides it); `--identity` alone for a generated one. Record the recipient string from `--list` / `--list-all`.

4. `envelope-legacy bind -identity stub.txt -recipient <yk-recipient> -recipient <paper-recipient> -out bundle.txt`; assert mode `0600`, valid UTF-8, no 32-byte cleartext secret, and `age -d -i bundle.txt` works against an Envelope-written `manifest.age`.

5. `envelope-legacy recipient -identity bundle.txt` prints the recorded set, never `<identity-based recipient>`.

6. Card-free split: with the key unplugged, `split` must still encrypt the payload and must stop at the pin unwrap with a card-required diagnosis; then plug in and count PIN prompts and touches.

7. `split` a ≥ 1 MiB file at `(3,5)`, delete two shards, `restore`, `cmp` identical — on a generated-on-card key **and** an imported key.

8. count plugin interactions for `restore` and `verify`, record the counts, and compare them with the budget line the run itself prints; repeat `verify` with two `-in` directories and record whether the prompt count grew

9. Backup proven: a `(3,5)` set split to `[YK1, YK2, paper]` restores from each of the three independently, with the other two absent.

10. `restore -identity yk1.txt -identity yk2.txt` with only YK2 present must succeed and must not prompt for YK1's PIN; then swap the order and repeat.

11. Replacement drill. Import the backed-up P-256 key into a second YubiKey, regenerate the stub, `envelope-legacy bind -replace-identity`, and restore an existing shard set with no re-encryption. Confirm the recipient string is byte-identical to the original.

12. `ykman piv reset` a spare key; `restore` and `verify` fail closed with a named diagnosis and write nothing.

13. a manifest and shard set minted by a party holding only the recipient set is rejected on the MAC before reconstruction

14. Run the full pipeline with stdin/stdout/stderr redirected and no controlling terminal via `setsid`/`nohup`: exits non-zero within seconds with `this identity needs a PIN and there is no terminal to ask on`, having written nothing.

15. On a real terminal with stdin **and** stdout redirected, the PIN prompt still appears and is answerable.

16. During a touch wait, Ctrl-C leaves no `.partial`, no `-out`, no partial shard set, and no `age-plugin-yubikey` process (`pgrep age-plugin`).

17. `AGEDEBUG=plugin` emits Envelope's warning before any plugin starts; confirm on a throwaway PIN that the PIN does appear on stderr.

18. Over a marker-bearing input with a real PIN, grep every shard, every stream and every log for the marker and for the PIN.

    CI checks this item with the fake plugin and the Rust binary on a pseudo-terminal: `test_pin_prompt_hides_the_pin_and_restores` in `crates/envelope/tests/plugin_pin.rs`. The fake does not replace the device run.

19. The committed pre-initiative shard set restores byte-identically, verifies `healthy`, and costs zero plugin interactions.

The Rust binary on the hardware set of item 9: the complete `(3,5)` v2 set, with all five shards, that `envelope-legacy` split to `[YK1, YK2, paper]`. `bundle.txt` is the bundle that split it. It holds one stub for each YubiKey identity that it records, and no native identity line. CI checks the same results against the fake plugin (`test_restore_the_plugin_and_native_set_with_the_paper_identity` and `test_bundle_with_only_a_plugin_stub` in `crates/envelope/tests/acceptance.rs`). These items check them on the device set.

20. With every card plugged in, `envelope restore -identity bundle.txt -identity paper.txt -in shards/ -out out20.bin` exits 0, and `cmp` with the payload prints nothing. `envelope verify` with the same identities prints `result: healthy`. No PIN is asked, and `pgrep age-plugin` finds no process during the run.

21. `out21.bin` does not exist. `envelope restore -identity bundle.txt -in shards/ -out out21.bin` (the stubs alone) exits 1. The Rust binary starts the plugin one time for each stub, and answers `fail` to the PIN request. stderr has one line that starts with `age plugin failed: age-plugin-yubikey (bundle.txt): yubikey plugin: ` for each stub in the bundle, and the last line ends with `: shards/manifest.age`. No line holds a part of a stub after the plugin name. No `out21.bin`, no `out21.bin.partial` and no `age-plugin-yubikey` process exist after the run.

22. `envelope split -identity bundle.txt -in secret.bin -out new/` exits 1. The plugin wraps the payload with no PIN and no touch. Then the unwrap of the pin starts the plugin for each stub, and stderr starts with `identity bundle pin: age plugin failed: age-plugin-yubikey (bundle.txt): yubikey plugin: `. `new/` is empty.

## Recurring: every six months

The recovery drill. Execute it as the one-time items, and record each execution in the plan folder as `hardware-run-<YYYYMMDD>.md`. A failure is a blocker. You need:

- the backup copy of the bundle, `backup/bundle.txt`;
- the paper identity;
- the backed-up P-256 key of the imported YubiKey, and a replacement YubiKey;
- a **complete v2 shard set**, with all `n` shards, that was split with this bundle, and its known payload. The set of item 9 is one. A v1 set does not use the pin of the bundle, so it does not test the backup bundle. A set with a missing shard restores, but `verify` reports `degraded`.

The drill changes no live file. Steps 4 and 5 use a copy of the backup bundle in a drill directory, and step 6 deletes the directory.

1. **The backup bundle is the correct bundle.** No card is needed. `grep '^# envelope-mac-key-id:' backup/bundle.txt` prints the `mac-key-id` that the setup record gives. `envelope-legacy recipient -identity backup/bundle.txt` prints the recorded recipient set.

2. **The backup identity restores the set.** Unplug every card. Run the Rust binary, which starts no plugin, so only the paper identity can open the set: `envelope restore -identity backup/bundle.txt -identity paper.txt -in shards/ -out drill.bin`. Expected: exit 0, and stderr `restored <N> bytes to drill.bin`. `cmp` with the known payload prints nothing. `envelope verify -identity backup/bundle.txt -identity paper.txt -in shards/` prints `result: healthy`.

3. **The imported key goes into a replacement YubiKey.** Import the backed-up P-256 key with `ykman piv keys import <slot> <key file>` and make its certificate. Then `age-plugin-yubikey --identity --slot N > new-stub.txt`. `age-plugin-yubikey --list-all` prints a recipient that is byte-identical to the recorded recipient. The stub is different, because it holds the serial of the device.

4. **A copy of the bundle takes the new stub.** `mkdir drill && cp backup/bundle.txt drill/bundle.txt`. Then `envelope-legacy bind -bundle drill/bundle.txt -replace-identity new-stub.txt` exits 0 with no plugin interaction. In `drill/bundle.txt`, the `mac-key-id` line and the recipient lines do not change. `backup/bundle.txt` does not change.

5. **The replacement key opens the set.** With the replacement YubiKey plugged in, `envelope-legacy verify -identity drill/bundle.txt -in shards/` prints `result: healthy`, and `envelope-legacy restore -identity drill/bundle.txt -in shards/ -out drill2.bin` gives a file that `cmp` finds identical to the payload. No shard set is encrypted again.

6. Delete `drill.bin`, `drill2.bin` and the directory `drill/`. Record the date, the `-version` output of both binaries, and the result of each step.
