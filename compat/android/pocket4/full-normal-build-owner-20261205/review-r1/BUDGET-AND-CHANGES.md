# Finite scope and change boundaries

This is a controller-only change. The maintained normal producer, native helper,
runtime qualification and boot deadlines are not changed by these files.

## Clock and unit budget

| Boundary | Fixed value | Meaning |
|---|---:|---|
| Controller END | 90,000 s from original main start | Same total scope as the proposed full owner; never refreshed |
| Normal producer | 86,400 s | Original maintained full-build limit |
| Local retirement reserve | 1,800 s | Used consistently by ordinary `remain` and private-stage deadline |
| Normal exit grace | 120 s | Existing stage grace; not another producer admission |
| Minimum time before child birth | 88,320 s | 86,400 + 120 + 1,800 |
| Maximum charged preparation | 1,680 s | 90,000 − 88,320; late preparation rejects before producer birth |
| Remote wait-for-STOP reserve | 600 s | Original r11 behavior, unchanged |
| Final cleanup `remain` tail | 20 s | Original final bookkeeping boundary, unchanged |
| Unit RuntimeMaxSec | 93,600 s | External final bound; does not change controller or producer END |
| Unit TimeoutStopSec | 1,800 s | Allows the original owner to clean up after TERM; no restart |
| Unit Restart | no | Never manufacture another original invocation |
| Unit KillMode | mixed | TERM goes to main; it retires owned children in order, with final group KILL only after the external timeout |
| NBD request timeout | 30 s | Original fixed request timeout |
| NOFILE | 1,048,576 soft and hard | Inherited unchanged by actual producer and sudo helper |

The 900-second local reserve from the private r11 stages was too small for the
full failure path: the remote exporter would reach its END−600 wait boundary
roughly 270 seconds after local cancellation begins. Original cgroup cancellation,
both ordinary unmounts, mapper flush/disconnect and udev retirement can exceed
that interval when individually bounded operations consume their allowed time.
The 1,800-second local reserve places the stop threshold roughly 1,170 seconds
before the remote wait boundary, while keeping the same overall END and full
producer deadline. This change reserves time for cleanup; it does not authorize
an additional build attempt or accept a stale owner.

Finite `run` computes its absolute command end before calling the gated Child.
It passes that end and the explicit cleanup mode to the Child. A cleanup command
can use the original reserved tail without changing ordinary command admission.
The Child fixes its exec deadline before birth, bounded by both its 30-second
startup allowance and the caller's original command end. Parent-side checks
precede Popen and exec release, including a check after durable intent emission;
the child checks the same end immediately before its actual executable. The
once-effect runner similarly fixes its end before fork and checks it at G, X and
actual exec. None of these checks restarts the clock.
After the original executable handshake, communicate receives only the remaining
time until that same end. If no time remains, the exact original child/group must
retire before the failure is reported. No command receives the pre-birth budget
again after an expensive startup. Any temporary CLEANING mode used to retire a
failed Child is restored even if construction or retirement raises.

## Failure-path cleanup allowance

The following are ceilings for the explicit userspace waits, not guarantees that
Linux can retire a process blocked indefinitely in the kernel. A failure to prove
original retirement keeps the corresponding mount/mapper unresolved; it never
permits force/lazy unmount, an unrelated signal, or a second effect.

| Phase | Existing explicit waits | What must be proved before continuing |
|---|---|---|
| Producer/helper cancellation | cgroup stop up to 120 s; original parent wait up to 30 s | Original group empty, all observed original PIDFDs terminal, original parent reaped |
| Native work-base unmount | one 30 s command; if needed original-session TERM window 8 s, original wait up to 30 s and short group quiet check | The effect owner is terminal and the original bound mount ID is absent from the full private namespace |
| Outer volume unmount | same one-effect command and retirement bounds | Original native bind retired first; original outer mount ID absent |
| Device flush | one 30 s command plus its original retirement | Exact block inode and original mapper thread identity still match |
| Mapper disconnect | one 30 s command plus its original retirement | No namespace still mounts the device; no replacement mapper can be selected |
| Mapper process | original wait up to 30 s | Original PIDFD/group terminal and actual exit code preserved; nonzero prevents final success |
| Descriptor/udev/sysfs retirement | original udev settle command up to 35 s, then up to 30 s for unused sysfs | Block descriptor closed; zero size/pid and no holders/slaves |
| Remote close | exporter original wait up to 30 s; existing read-only fsck up to 600 s; parent FINAL wait up to 660 s | Exporter fully retired, original raw fsynced, UUID/geometry/clean state checked |
| SSH and introduced module | original SSH wait up to 30 s; one bounded removal only if every NBD device is unused | Original SSH retired and only this invocation's unused module removed |

Only the successful branch continues from one phase to the next. If a command
fails but its single effect is observed complete after its original owner retires,
the recorded reconciliation may continue. If its effect still exists or its owner
is unresolved, subsequent storage effects stop. The final unit deadline is a last
external bound, not a substitute for any successful retirement proof.

On a failed/killed full producer, saved projection and private-source recovery
journals remain original failure evidence. This wrapper does not reconstruct a
normal product from them, and does not claim that a killed Rust process executed
its normal source/secret restoration path. The caller must inspect that failure
before a fresh full invocation. Normal successful source restoration is checked
through the just-completed producer's actual route result.

## Resource proposal

`RESOURCE-BUDGET.review.json` proposes CPUs 24–31 for the whole original unit,
CPU 24 for the controller, CPUs 25–31 for build processes, four compile jobs,
64 GiB MemoryMax and 16,384 tasks. CPUs 0–23 remain available to other work, which
exceeds the unchanged requirement to reserve at least two host CPUs. This is a
proposal requiring a fresh workload review; it is not a memory reservation.

The last observed MemAvailable was 43,561,627,648 bytes out of 131,738,578,944 bytes.
The existing continuous 16 GiB MemAvailable guard remains. AI root must retain
32 GiB, Pocket4 backing disk 80 GiB, and both the mounted volume and its privately
bound native work base 128 GiB. Neither local pressure nor future concurrent writes
can lower those floors. Full work/out/TMPDIR and the native build copies use the
same admitted volume, so large AOSP/native outputs do not consume the AI root's
remaining 124,381,650,944 observed bytes.

The final unit must be a new root system service named exactly as the controller,
with matching AllowedCPUs, CPUQuota (800% for this proposal), MemoryMax, TasksMax,
Delegate=yes, LimitNOFILE=1048576 and the lifecycle values above. No existing unit
is reused. The owner itself checks its cgroup, CPU set and resource limits before
the full producer runs. No `PrivateMounts`, namespace, or privilege override is
added by the review unit; the controller creates and verifies its own private
mount namespace. The root helper must retain its actual sudo privilege route.

## Changes from the exact r11 source

The assembly generator preserves the r11 raw geometry/UUID, SSH bootstrap and
original fixed route, qemu transport, original request timeout, read-only fsck,
private namespace and backing-filesystem rules. It changes these finite scopes:

- Replaces the two old private helper/audio compile entries and their historical
  code/bundle constants with one current full CLI invocation and same-invocation
  publication. The obsolete private result parsers are removed.
- Pins the actual latest retired r11 raw epoch, and uses that completed parent
  only to prove prior storage retirement. The twelve older result transitions
  are not imported as current product authority.
- Requires an explicit reviewed release HEAD/tree/package/producer SHA and exact
  same-generation canonical root helper. The new release is generated before
  launch; no dirty-source exception or in-flight rewrite exists.
- Adds the private fixed native work-base binding, late original-use census,
  original ancestor custody and real same-credentials sudo visibility probe.
- Gates all actual storage child executables before their effects; adds separate
  once-only native and outer mount/unmount, flush and disconnect owners. The
  original mapper thread birth and all mount namespaces are checked before release.
- Keeps exact current output evidence in small AI copies, closes volume FDs before
  ordinary unmount, and preserves failures independently from successful storage
  retirement. Actual 27-package installation hooks remain the maintained
  installer's responsibility; legitimate PID 1 exec is not a qemu identity change.
- Changes only the local retirement reserve from 900 to 1,800 seconds and fixes
  finite `run` to charge executable handshake against the one absolute command
  deadline. The total/producer/remote deadlines are not renewed.

## Exact gate revisions and verification boundary

The first six storage-Child and five once-effect lifecycle tests passed against
these preceding source revisions:

| Source | Bytes | SHA-256 |
|---|---:|---|
| `storage_child_birth.py` | 6,211 | `c5090d7b6f41779aa2cff137f572186b33e63a6bb46414fe359187e621d7d147` |
| `native22_mount_effect.py` | 9,189 | `1c7ac83721e201222278eb4d139604e4011f34c13be714fb7e1fc3c6c5cab926` |

The subsequent narrow cleanup/deadline repair changes those two files:

| Source | Bytes | SHA-256 |
|---|---:|---|
| `storage_child_birth.py` | 7,014 | `442c2d869848a6220e7b6c420ef5666e4939eb3fbfaf6fe920466a5ddc1d6b07` |
| `native22_mount_effect.py` | 9,667 | `c5b57299222ee246c664ccb5b74fbe1311d8671e389a51500a00743ab300cc93` |

Root completed the six focused real-process checks against these new exact
hashes and assembled owner
`ce32a2e7703b27ebaed9e0f2a3a4e44109443027c5cbd1c000d2e566fe2f9023`:

- The ordinary early `/usr/bin/true` command succeeds; an ordinary command in
  the cleanup tail is rejected before birth; the same real command with explicit
  cleanup mode succeeds in the original tail and restores CLEANING.
- Actual `mount --version` succeeds; a real pause after intent emission crosses
  the original storage-Child command end and prevents X; the equivalent pause
  in the once-effect runner also prevents X. Both rejected original children,
  their PIDFDs and original groups actually retire.

All six checks have equal before/after FD counts and zero mount, unmount, block,
network or remote effects. The exact result files, independently read and
size/SHA-verified for this bundle, are:

| Result | Bytes | SHA-256 |
|---|---:|---|
| `/tmp/p4-storage-cleanup-deadline-r1-after-RESULT.json` | 3,537 | `3a75a43d9e061eaf59eb18e7bacb52d92583e8010ed0ccd0f40d472e5367b575` |
| `/tmp/p4-storage-before-exec-deadline-r1-RESULT.json` | 7,723 | `ad756a86ef9349aebac3bec393cf715ee6c34d9eea80874bacfb5c65dee40e3c` |

The earlier eleven lifecycle cases were not repeated or relabelled as tests of
these new exact hashes. The changes to finite `run` are explicit in
`assemble_owner.py`; total/producer/remote deadlines and the 1,800-second reserve
remain unchanged. These local process checks are not storage, full-build or
runtime acceptance.
