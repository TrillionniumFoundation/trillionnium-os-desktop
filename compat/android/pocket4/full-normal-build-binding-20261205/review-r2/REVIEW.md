# Actual R32 binding preparation, revision 2

This is a new preparation packet. The earlier unreviewed `/tmp/final-volume-binding` drafts were lost when the execution workspace recovered; their unconfirmed hashes are not reused. The eighteen published owner files are read from the exact `f4a13cce1b0eb043fe19d3b1da7b57838a5a1fcb` checkpoint and verified against its original `FILES.json` SHA256 `299702de7e407ab30211ecad62b25323a85dddc9c9fbb819e1620ad002eabb28`.

No capture, binding with real R32 data, stage, unit, storage, producer, or package action has been executed by these new scripts. Only their syntax and their referenced published bytes have been checked. The original eleven lifecycle cases retain their own historical source pins; they are not promoted to validation of the final `ce32a2e7...` owner. The subsequent six narrow deadline cases were run against the final `ce32a2e7...` owner, `442c2d86...` child and applicable `c5b57299...` effect originals recorded in those reports. Neither set validates the new capture utilities or constitutes storage acceptance.

## Fixed source and new utilities

The exact frozen directory is:

`/workspace/scratch/cc15097a39fc/p4-published-f4a13cce/compat/android/pocket4/full-normal-build-owner-20261205/review-r1/`

`capture_inputs.py` is a read-only, 180-second capture template. Its `BUNDLE=None` intentionally refuses execution. The local renderer fills it only from actual completed receipt hashes, the real clean successor and the original frozen templates. It never starts the owner, connects SSH, opens a block device, mounts, exports or formats anything. The AI role invokes only read-only Git and `systemctl show`; the Pocket4 role reads the original raw file's existing 1024-byte superblock with an ordinary read-only descriptor. Private SSH identity content is never read.

`prepare_packet.py` provides three local commands: `render-capture`, `decode-capture` and `bind`. Each output is create-only. The decoder preserves the exact decompressed JSON bytes. The binder changes only the original `SOURCE_HEAD`, `SOURCE_TREE`, `PACKAGE_RELEASE` and `PRODUCER_SHA` assignment lines in the published owner. It reverses those substitutions and requires exact equality with all original owner bytes. It does not invoke or reconstruct the lifecycle assembler.

`stage_controls.py` is another non-executable template until a real bound packet renders its payload. Its only effects are creating a fresh root-private control directory, the four exact control files, and its intent/result records. It verifies original parent descriptor/name identities, every staged file's mode/owner/link count and exact bytes, and the final parent names. An existing destination always requires reconciliation; it has no overwrite, removal or retry action. It never starts a service.

## Actual expected-input JSON

Create this JSON only after the four completed original receipts and their phase termination evidence exist. Its exact keys are `schema`, `head`, `tree`, `release`, `producer_sha256`, and `receipt_sha256`.

The schema is `p4.full-normal-binding-expected.v2`; release is integer 32. Head and tree are the actual clean R32 Git identities. The program digest is shared by the actual retained producer-r9 and the root-owned canonical helper. `receipt_sha256` has exactly these keys:

| Key | Actual path relative to the existing W directory |
|---|---|
| `source_successor` | `r32-fixtures-webview-build-r1/FIX-RESULT.json` |
| `producer` | `PRODUCER-RESULT-r9.json` |
| `helper` | `APPS-PROTECTED-CURRENT-RESULT-r32.json` |
| `materialization` | `webview-provider-materialization-r1/RESULT.json` |

W is `/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1`.

The actual four receipt contracts were checked with the source writer. The materializer's real Rust renderer defines `SOURCE.json` with one `apk` row and nine `public_materials` rows, each containing `file`, `bytes`, and `sha256`. Its result defines `source_comparison` and ten `files` rows with original identity arrays. The tracked recipe must equal the real materializer's candidate bytes. There is no placeholder recipe or permissive fallback for missing fields.

App receipt identities use `[dev, ino, mode, uid, gid, nlink, size, mtime_ns, ctime_ns]`; the frozen owner uses `[dev, ino, mode, nlink, uid, gid, size, mtime_ns, ctime_ns]`. The capture performs this explicit permutation in Python. Raw receipt strings and capture JSON are never parsed and reserialized through JavaScript numbers.

## Concrete preparation and launch sequence

1. Keep the source writer and actual material phases quiescent after successful original termination. Root reviews the actual four receipt bytes and their SHA256 values and supplies the real expected JSON. No new source change is accepted as a dirty exception.
2. Run `prepare_packet.py render-capture --frozen FROZEN --expected REAL-EXPECTED.json --role ai395 --out NEW-AI-CAPTURE.py`; render the Pocket4 role likewise. Coordinate one host request at a time. Root owns the Pocket4 capture.
3. The captures emit exact gzip envelopes. Preserve each complete envelope, then run `prepare_packet.py decode-capture --envelope ORIGINAL-ENVELOPE.json --out ORIGINAL-CAPTURE.json` for each host. The output is the original verified byte string, including all full-precision nanosecond integers.
4. Run `prepare_packet.py bind --frozen FROZEN --ai-capture ORIGINAL-AI-CAPTURE.json --pocket4-capture ORIGINAL-POCKET4-CAPTURE.json --out NEW-BOUND-DIRECTORY`.
5. Root reviews that actual directory's `FILES.json`, four-literal patch and reverse-byte comparison, actual BUILD/INPUTS/AUTHORIZATION, RELEASE checkpoint and launch review. The frozen INPUTS body remains byte-for-byte unchanged; the actual captures must confirm its original tool, route, predecessor and raw identities.
6. After review, execute the generated `CREATE-ONLY-STAGE.py` once on AI as root. Read back its original result and all four actual control files. Existing or partially written controls are reconciled by their original intent; they are never adopted or overwritten by the stage script.
7. Use the exact `systemd_run_argv` or `h_executable` plus `h_args` in the actual `LAUNCH-REVIEW.json` once. The fixed entry is `/usr/bin/python3.14 CONTROLS/full_normal_volume_owner.py --owner CONTROLS/AUTHORIZATION.json AUTHORIZATION_SHA256`. All unit properties come directly from the unchanged published UNIT template. An uncertain transport outcome is reconciled against that original unit and owner; it does not trigger a second launch.

The control directory is exactly `/var/lib/droidloom-qualification/p4-full-normal-volume-controls-cc15097a-20261205-r1`. The four payload files are the owner at root mode 0500, BUILD and INPUTS at 0400, and AUTHORIZATION at 0600; all are single-link files. The generated stage carries their full original byte strings and independently verifies their hashes before its first effect.

## Admission and completion boundaries

The owner budget remains 90,000 seconds total, normal producer 86,400 seconds, retirement reserve 1,800 seconds, and original remote reserve 600 seconds. The unit's RuntimeMax 93,600 seconds and stop limit 1,800 seconds never renew the owner's deadline. The original CPU partition 24–31, controller 24, build CPUs 25–31, quota 800%, four jobs, MemoryMax 64 GiB, task limit 16,384 and descriptor limit 1,048,576 remain unchanged.

The capture's current resource observation is not a reservation. Actual admission and continuous checks still require the original memory and filesystem floors: MemAvailable 16 GiB, AI filesystem 32 GiB, build/native volume 128 GiB and Pocket4 80 GiB. There is no added whole-host exclusive CPU lease and no imported WebView transfer foreign-compiler rule.

Large producer, APK and native input body hashes are not repeated by the preparation capture. Their earlier real full SHA values are retained only with the exact same original F9 and names. The frozen owner still performs its original full-body hashing and held-descriptor admission before any use. The captured clean Git roster count is actual, not an estimate from a prior release.

The original full producer may publish its packages and select the next boot entry in the same owner lifetime. This preparation never reboots, starts Android or grants runtime qualification. Missing real communication/readonly business inputs remain open. The materializer, producer, helper and source original owners must be terminal before launch. A successful `systemd-run` response means only that the unit started; the real full producer and storage retirement result are still required.

The old public-copy cleanup remains separate and has no effect in this packet. Its lost draft executor is not reconstructed from memory. The clean-source guard emitted here is informational and is not a cleanup execution authorization.
