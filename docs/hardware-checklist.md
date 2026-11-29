# Hardware acceptance checklist

Items 1 to 19 check `envelope`, the Rust binary, on the device. Item 20 checks that a shard set of one binary restores with the other binary on the device. `envelope-legacy`, the Go binary in `legacy/`, is necessary only for item 20.

Device-only items. Do all items on each hardware gate run, with both binaries built from the commit under test (`cargo build --release --locked`, `make -C legacy build`). Record the results in the plan folder as `hardware-run-<YYYYMMDD>.md`, with the `-version` output of both binaries. A failure is a blocker.

1. `envelope -version` and `age-plugin-yubikey --version`, with the plugin on `PATH`. Record the two versions. On Linux, `pcscd` is running.

2. Record, for each key that `envelope` uses: the model, the firmware version (5.7+ preferred), the serial, the PIV slot (retired slot N), if the card generated the key or if you imported it, and its PIN and touch policies. For an imported key, record that the plugin cannot read either policy. The plugin then always asks for a PIN and does not announce a touch.

3. `age-plugin-yubikey --identity --slot N > stub.txt` for an imported key (a bare `--identity` hides it), and `--identity` alone for a generated key. Record the recipient string from `--list` or `--list-all`, for `envelope bind`.

4. `envelope bind -identity stub.txt -recipient <yk-recipient> -recipient <paper-recipient> -out bundle.txt`. Make sure that the bundle has mode `0600`, is valid UTF-8 and holds no cleartext secret of 32 bytes, and that `age -d -i bundle.txt` decrypts a `manifest.age` that `envelope split` wrote.

5. `envelope recipient -identity bundle.txt` prints the recorded set, never `<identity-based recipient>`.

6. Card-free split: with the key unplugged, `envelope split -identity bundle.txt` must encrypt the payload, and it must stop at the pin unwrap with a diagnosis that the card is necessary. Then plug in the key, split again, and count the PIN prompts and the touches.

7. `envelope split` a ≥ 1 MiB file at `(3,5)`, delete two shards, `envelope restore`, and `cmp` finds the files identical. Do this item on a key that the card generated **and** on an imported key.

8. Count the plugin interactions of `envelope restore` and of `envelope verify`. Record the counts, and compare them with the budget line that the run prints. Do `envelope verify` again with two `-in` directories, and record if the number of prompts increased.

9. Backup proven: a `(3,5)` set that `envelope split` wrote to `[YK1, YK2, paper]` restores with each of the three alone, with the other two absent.

10. `envelope restore -identity yk1.txt -identity yk2.txt` with only YK2 present must succeed, and it must not ask for the PIN of YK1. Then change the order and do the item again.

11. Replacement drill. Import the backup of the P-256 key into a second YubiKey, and write the stub again. Then `envelope bind -bundle bundle.txt -replace-identity <new stub>`, and `envelope restore` an existing shard set with no new encryption. Make sure that the recipient string is byte-identical to the original.

12. `ykman piv reset` a spare key. `envelope restore` and `envelope verify` fail closed with a named diagnosis and write nothing.

13. `envelope restore` and `envelope verify` refuse a manifest and a shard set that a party with only the recipient set made. The refusal comes from the MAC, before the reconstruction.

14. Run `envelope restore` with stdin, stdout and stderr redirected and no controlling terminal, through `setsid` or `nohup`. It exits non-zero within seconds with `this identity needs a PIN and there is no terminal to ask on`, and it writes nothing.

15. Run `envelope restore` on a real terminal with stdin **and** stdout redirected. The PIN prompt still comes, and you can answer it.

16. Type Ctrl-C during a touch wait of `envelope restore`. The run leaves no `.partial`, no `-out`, no partial shard set, and no `age-plugin-yubikey` process (`pgrep age-plugin`).

> **Warning:** Use a test shard set and a throwaway PIN for item 17. Do not record or share the stderr of the run. With `AGEDEBUG=plugin`, the plugin protocol goes to stderr, and that text holds the file keys and the PIN.

17. `AGEDEBUG=plugin envelope restore` writes the warning of Envelope before a plugin starts. With a throwaway PIN, make sure that the PIN comes on stderr.

18. Run `envelope split` and `envelope restore` on an input with a marker and with a real PIN. Search each shard, each stream and each log for the marker and for the PIN.

    CI checks this item with the fake plugin and the Rust binary on a pseudo-terminal: `test_pin_prompt_hides_the_pin_and_restores` in `crates/envelope/tests/plugin_pin.rs`. The fake does not replace the device run.

19. `envelope restore` restores the committed pre-initiative shard set byte-identically, `envelope verify` prints `healthy`, and the runs use zero plugin interactions.

20. A shard set of one binary restores with the other binary on the device, in each direction. Use the key of item 7 and a ≥ 1 MiB file:
    1. `envelope-legacy bind` a bundle with the stub and the recipient of the key, and `envelope-legacy split` the file with it. With only the key plugged in, `envelope restore` with that bundle gives a file that `cmp` finds identical, and `envelope verify` prints `result: healthy`.
    2. `envelope bind` and `envelope split` a second set. `envelope-legacy restore` and `envelope-legacy verify` give the same results.
    3. `envelope bind -add-recipient` adds a new recipient to the bundle of `envelope-legacy`. The `mac-key-id` line does not change, and `envelope-legacy restore` restores the set of step 1 with the updated bundle.

    The stage plugin of `make ci` runs the same steps with the fake plugins (`scripts/interop-plugin-cross.sh`). The fake does not replace the device run.

## Recurring: every six months

The recovery drill. Do it as the one-time items, and record each drill in the plan folder as `hardware-run-<YYYYMMDD>.md`. A failure is a blocker. You need:

- the backup copy of the bundle, `backup/bundle.txt`;
- the paper identity;
- the backup of the P-256 key of the imported YubiKey, and a replacement YubiKey;
- a **complete v2 shard set**, with all `n` shards, that was split with this bundle, and its known payload. The set of item 9 is one. A v1 set does not use the pin of the bundle, so it does not test the backup bundle. A set with a missing shard restores, but `envelope verify` reports `degraded`.

The drill changes no live file. Steps 4 and 5 use a copy of the backup bundle in a drill directory, and step 6 deletes the directory.

1. **The backup bundle is the correct bundle.** No card is necessary. `grep '^# envelope-mac-key-id:' backup/bundle.txt` prints the `mac-key-id` that the setup record gives. `envelope recipient -identity backup/bundle.txt` prints the recorded recipient set.

2. **The backup identity restores the set.** Unplug each card. `envelope` tries the paper identity first, so it starts no plugin, and only the paper identity can open the set: `envelope restore -identity backup/bundle.txt -identity paper.txt -in shards/ -out drill.bin`. Expected: exit 0, and the last line of stderr is `restored <N> bytes to drill.bin`. `cmp` with the known payload prints nothing. `envelope verify -identity backup/bundle.txt -identity paper.txt -in shards/` prints `result: healthy`.

3. **The imported key goes into a replacement YubiKey.** Import the backup of the P-256 key with `ykman piv keys import <slot> <key file>`, and make its certificate. Then `age-plugin-yubikey --identity --slot N > new-stub.txt`. `age-plugin-yubikey --list-all` prints a recipient that is byte-identical to the recorded recipient. The stub is different, because it holds the serial of the device.

4. **A copy of the bundle takes the new stub.** `mkdir drill && cp backup/bundle.txt drill/bundle.txt`. Then `envelope bind -bundle drill/bundle.txt -replace-identity new-stub.txt` exits 0 with no plugin interaction. In `drill/bundle.txt`, the `mac-key-id` line and the recipient lines do not change. `backup/bundle.txt` does not change.

5. **The replacement key opens the set.** With the replacement YubiKey plugged in, `envelope verify -identity drill/bundle.txt -in shards/` prints `result: healthy`. `envelope restore -identity drill/bundle.txt -in shards/ -out drill2.bin` gives a file that `cmp` finds identical to the payload. No shard set is encrypted again.

6. Delete `drill.bin`, `drill2.bin` and the directory `drill/`. Record the date, the `-version` output of `envelope` and of the plugin, and the result of each step.
