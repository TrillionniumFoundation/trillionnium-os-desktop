# Pocket4 host calibration repair — actual installation 2026-12-05

This is independent host support under `/opt/pocket4-telephony`. It is not a change to normal Android release R29 or a claim of duplex call qualification.

The previous two scripts pinned ModemManager index 0. The existing physical EG25-GC was exposed as Modem/2. The repair enumerates actual modem paths through the original unique D-Bus owner, selects the existing fixed USB device, and retains its PIDFD/birth and USB inode for one invocation. Busy Calls, owner/device changes, ambiguous matching modems, or non-idle physical PipeWire endpoints fail closed. Before each calibration command, the scripts revalidate empty Calls, bound owner/device and physical node identity/state. Separate D-Bus/PipeWire checks are observations; they do not claim an atomic exclusion lock against a new call appearing after the final check.

Both existing unit files and their enabled state remain unchanged. They run `/usr/bin/python3 -I`, are oneshot without RemainAfterExit, and keep TimeoutStartSec=25. Internal operation budgets remain 23 seconds including command retirement. The internal guard is loaded only from the same root-protected directory through captured single-link source bytes; all ancestor directories must be root-owned, not writable by group/others, and without aliases. The helper rejects an interpreter without isolated mode and has no alternate module fallback.

The exact original raw mixer targets are preserved: Master 87, Speaker 87, Capture 23/23, Internal Mic Boost 1/1, PCM 253/253; the three software volumes are 1.00. Observed raw ranges are checked before calibration. Capture, Boost, Speaker and PCM both channels are read back after applying. No default-device changes, audio playback, AT commands or calls are made.

## Actual evidence

The first qualification-directory stage could not be traversed by alex. Both checks exited 2 before Python opened the files. No candidate code or calibration ran. The qualification parent permissions were not changed. The same exact three sources were staged in a root-protected directory under `/opt/pocket4-telephony`, where actual alex checks passed in 0.1304 s and 0.1080 s.

The approved installation and sequential service runs completed in 2.7487 s, durable job `1a246ffb6bb-e37d-1092c`, confirmed succeeded/exit 0. The two original scripts were atomically replaced, after publishing the common guard with NOREPLACE. Original public source bytes were retained in root-private rollback files; no hard links were added. The operator kept the same original ModemManager and USB ownership guard throughout the transaction.

| Service | Actual new InvocationID | Result | ExecMainCode / Status | Final state |
| --- | --- | --- | --- | --- |
| pocket4-voice-boot-calibration.service | 2e79a8a7e21440fd915bcd721ec56801 | success | 1 / 0 | enabled, inactive/dead |
| pocket4-usb-uplink-volume.service | 54a64645247e47038ef2bb04d64b2b65 | success | 1 / 0 | enabled, inactive/dead |

Actual final raw/dB readback: Master 87 / 0.00 dB; Speaker 87/87 / 0.00 dB, both on; Capture 23/23 / 0.00 dB, both on; Internal Mic Boost 1/1 / 10.00 dB; PCM 253/253 / -0.40 dB. Speaker, microphone and USB playback PipeWire software volumes each read `Volume: 1.00`. Headphone and external Mic Boost values remained as before. The original MM owner `:1.18`, PID 2597/birth 635, Modem/2 and USB dev 25/inode 208791 remained unchanged. Physical node IDs/serials were also unchanged; the final checks required idle/suspended nodes and empty Calls. Boot ID and both unit file bytes/metadata remained unchanged.

`verification/REAL-INSTALL-APPLY-RESULT.json` contains the complete original root receipt, 34,795 bytes, SHA256 `f78d91b05e23bd0c4817f0617d9b6d9097edf32984a144ede6c82ca64c46f032`. `verification/REAL-STAGE-CHECK-RESULT.json` is the complete successful stage receipt, 5,482 bytes, SHA256 `89e6d810d5181713bebbf6a1707d33a76fcb1c30dfac86ab0a18cafed553af69`. Source pins in `MANIFEST.json` match the actual installed receipt. The three files in `source/` preserve the installed bytes exactly. Fifteen focused local regression cases passed, explicitly distinguished from these real device checks.

Normal production boot MAC policy and session startup must still be checked after the full Android producer is deployed. This repair does not by itself establish call duplex audio, app acceptance, or Android production readiness.

## Transient-stage retirement

After successful installation and actual unit calibration, durable cleanup job `1a2470345d9-e37d-10974` removed exactly the two stage source sets, their stage receipts, and the empty installation-input directory (12 known paths including directories). The full failed-stage receipt was preserved before removal. A fresh process/cwd/fd/maps scan found no active stage references. Active canonical sources, successful private receipt and unit file metadata were rechecked unchanged. The qualification parent and its `replacement-r1` audit/rollback directory remain deliberately protected for the current repair. `verification/REAL-TRANSIENT-STAGE-CLEANUP-RESULT.json` is the complete root receipt, 8,174 bytes, SHA256 `bc91a03ab8b8661880038c3af0e037fcb4004af1121c8ce52f8491bd60e7462e`.

## Repository layout and focused regression checks

`source/` contains the installed host-support scripts. `verification/` preserves complete raw original receipts, including the first failed staging attempt, so the successful repair does not hide that failure. The receipts are evidence of these recorded executions; they are not reusable authority for a new installation or proof of a future boot. `MANIFEST.json` binds the included bytes and explicitly distinguishes host calibration from the still-pending Android/runtime qualification.

Run the focused local regression checks on Linux as an unprivileged UID 1000 user, with Python isolated mode:

```sh
python3 -I compat/android/pocket4/host-audio-calibration/tests/test_guard.py
```

The runner uses synthetic D-Bus, USB and PipeWire fixtures, actual owned child-process PIDFDs, and recorded public mixer output. It does not contact the modem or change device settings. The repository runner differs from the original tested runner only in the relative source-directory lookup. It writes its local result and test output beside itself; those later files are not new device evidence. The packaged runner was also executed once and its result is preserved as `verification/PACKAGED-TEST-RESULT.json`.
