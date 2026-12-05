# Current full normal build on the retained Pocket4 volume

This directory contains a reviewable, assembled owner for one real full normal
producer and its same-invocation Pocket4 publication. It has not opened or
exported the raw file, loaded NBD, mounted anything, installed a package, selected
a boot entry, or started the full producer. The JSON files ending in `.review.json`
are deliberately non-launchable; they contain real already-read pins plus an
explicit list of missing inputs.

## Current release boundary

The reviewed source checkpoint is R31, commit
`34f4dbe04326a196d903928c509b092adba80acd`, tree
`ec46e7ce11d55437d3775f7435e6cfca18ec1b4b`. Its producer and root native helper have
the same SHA-256:
`9ef63d28e5da91158d14b6952ba7c265a53088d93195c8105813dd723bb625bd`.
The producer is 430,757,456 bytes. This existing producer is a build tool; the
normal runtime's own build and product authority remain the maintained Rust
pipeline's responsibility.

R31 has no real tracked WebView recipe. The real materializer publishes ten
original files outside the source tree at:

`/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1/webview-provider-inputs-r1`

Its candidate recipe is written to `webview-provider-materialization-r1/SOURCE.json`.
The full producer actually reads the tracked
`source/android/production-android17-r2/webview-provider/SOURCE.json` and derives
the ten-file root from the repository's parent. The source writer must therefore
add the real completed recipe to a clean successor, commit the new package
release, and rebuild both producer and canonical helper before final admission.
The planned independent runtime fixture input is another source change owned by
that same writer. No dirty-source exception is allowed while the full owner runs.

`assemble_owner.py --release-pin ACTUAL_REVIEWED_RELEASE.json` pins the successor's
HEAD, tree, package release and producer SHA into the controller. The supplied
`RELEASE-CHECKPOINT.json` records R31 as a review checkpoint, not a launchable final
release. Final `BUILD.json` must match that assembled source and actual producer
receipt exactly.

## Reused storage and observed capacity

The only permitted raw file is the already existing inode:

`/var/lib/droidloom-build-volumes/p4-cp4a-build-f39d-20261203-r1/cp4a-build-560g.raw`

Its logical size is 601,295,421,440 bytes (560 GiB), its ext4 UUID is
`45ca2a2d-2451-4821-b415-0ead6f9c4f71`, and its currently observed clean superblock
SHA-256 is `012a4ba48996654d3bfd5b386e4d1e111e161d52b89dc0cd84e05798d7d33215`.
The full original F9 is fixed in the controller and review inputs. No second raw
file is created and no format command exists in this owner.

The fresh offline superblock read reported 556,012,974,080 available bytes after
root reservation, clean state 1, and the exact r11 post-close F9. That is offline
evidence, not mounted-space admission. The owner checks fresh mounted statvfs and
continuously preserves the unchanged 128 GiB build/native-work floor. It also
preserves the existing 32 GiB AI root and 80 GiB Pocket4 backing-disk floors.
The latest AI root observation was only 124,381,650,944 available bytes, so the
original local root cannot satisfy the native work-base 128 GiB floor.

The preceding r11 owner actually retired every original child, its mapper and
exporter, unmounted its private volume, removed its introduced unused NBD module,
and left a clean raw filesystem. Those results prove the last storage epoch.
They do not construct current full-product authority. The retained original r11
worker is included verbatim as `upstream_r11_owner.py` for reproducible assembly,
and is pinned by SHA-256
`88b2c4ea7c6a8d66e1edf425d79e1ba8cae4a85be7067dde62b7622dfe4081fe`.
The new owner keeps that transport and filesystem lifecycle and replaces its two
private compile stages with the real full producer.

## Fixed native work base

The maintained subsystem is named `native22`; its current package manifest
actually contains **27 packages in five families**. Its fixed work base is:

`/var/lib/droidloom-qualification/p4-normal-native22-builds`

That path was freshly observed as an empty root-owned 0700 directory, device
66306/inode 11309043. Every ancestor from `/` through the qualification directory
was freshly checked as root-owned and not writable by group or others. The owner
holds those original parent FDs and the original empty leaf before any bind.

The 52 real original lock inputs are separate from that empty leaf: 43 archive or
rollback inputs, one dependency-root dpkg status, and eight patches in the current
maintained source. All 52 prior full-body hashes were verified; the 44 external
objects still matched their exact F9 and the eight current patches were freshly
hashed. The wrapper re-holds and re-hashes all 52. Both each requested and resolved
path must remain outside the covered work base.

Only a new root-owned 0700 directory on the admitted ext4 volume is bound over the
fixed path, inside the original controller's private mount namespace. This happens
before the full producer or root helper is born. The global PID 1 view retains the
original empty inode. An all-process/FD/maps/argv/mount-namespace census runs again
after the 52 input hashes and immediately before the bind.

The full producer's own `--work` and `--out` paths are separate fresh nonexistent
children of one new user-owned volume workspace. The producer creates those two
directories itself. A separate `tmp` child supplies TMPDIR. The source, engine and
permanent signing identities stay at their existing AI locations. No existing
source or private key is migrated onto the volume.

The real Rust source uses read/write copies for the native dependency projection;
its hardlinks join only members within the new destination tree. AOSP source
projection works on the already admitted existing checkout and restores its
original bytes. Its OUT_DIR/work/output products live on the new volume. The
wrapper does not substitute a saved result for any live typed owner.

## One actual producer invocation

The fixed argv is recorded as an array in `BUILD.review.json`. The command is the
current original `droidloom-update --source ... -j ... complete-android17-r2-build`
with actual `--aosp`, `--engine`, `--work`, `--out`, `--linux-board`,
`--rust-toolchain`, `--ubuntu-apparmor-archive`, and `--publish-pocket4` inputs.
The same invocation retains the typed product/signing/native/kernel/publication
owners through target commit and next-boot selection. The wrapper never invokes
reboot or runtime qualification.

Both working-fixture flags remain honest Options. R31 captures a supplied real
fixture before `with_normal_product`, and therefore before WebView admission and
AOSP. None is legal and does not fabricate a successful business case. In R31,
supplied data becomes part of normal boot-source/member hashes and the return
core/production/GRUB chain, so a later arbitrary JSON edit cannot add it to the
same committed product. The source writer is preparing a separately held runtime
data path; this candidate does not claim that uncommitted design already exists.
When the flags are omitted, the wrapper records the unbound business categories
and keeps production runtime qualification false.

The actual full producer child clears supplementary groups, changes to UID/GID
1000, keeps the original private namespace and finite NOFILE budget, and receives
only the reviewed environment. Before its birth, the wrapper repeats those real
credential/cwd/affinity steps and checks the root helper's sudo path sees the
original private bound inode. A separate real AI read-only probe confirmed that
UID/GID 1000 with `groups=[]` can use that sudo route and preserve both the mount
namespace and NOFILE 1,048,576. The earlier nested `sudo -u qq` probe was replaced
because it would restore supplementary groups.

## Birth, failure and retirement semantics

Every storage command has one original PIDFD and process group before the actual
executable can run. `storage_child_birth.py` starts only a held isolated Python
gate first; SSH, the local mapper and the remote exporter cannot execute until the
parent records their original PIDFD/start/session/namespace. Registration failure
closes the gate and waits for the original unadmitted child. Exceptions after
release retire the recorded original group even if the caller has not yet assigned
its `ssh`, `localq` or `q` variable.

The native bind, its unmount, the outer volume mount and unmount, device flush and
mapper disconnect have separate once-only effect objects. Reconciliation cannot
use mountinfo until the exact command PIDFD/group has really retired. A captured
mount ID never changes to accept a remount. A move to another path in the same
namespace is rejected; retirement requires the original mount ID to disappear
from the complete namespace view. Unknown outcomes are inspected against their
original effect objects instead of issuing another mutation.

The required successful order is:

1. The actual full producer finishes its same-invocation publication/selection.
2. Its original process and every observed helper in its original cgroup retire.
   The wrapper copies the exact small full-route/publication reports to its AI
   audit directory and closes those volume-output FDs.
3. The fixed native work-base bind is ordinarily unmounted and its original mount
   ID disappears. A legitimate change in the covered global host directory fails
   the build comparison but does not prevent removal of this private original
   bind; the other owner's files and metadata are preserved.
4. Work/tmp directory FDs close even if a comparison or bind retirement raised
   an exception.
5. The original outer volume is synced and ordinarily unmounted once. No force or
   lazy unmount is available.
6. A fresh all-mount-namespace check finds no user of the exact NBD device. The
   original held block inode, mapper PIDFD, and original kernel-thread
   PID/start/TGID are rechecked before the one flush/disconnect. A changed or still
   live unknown owner is retained. The original mapper must exit and be reaped.
7. The block descriptor closes, udev settles and sysfs reports unused. Only then
   is the original remote exporter told STOP. It retires, fsyncs the original raw
   and performs the existing read-only filesystem check. Only the originally
   introduced and still unused NBD module can be removed.

A nonzero mapper exit can be truly retired so cleanup proceeds, but it records a
storage failure and prevents final success. Global comparison failures are also
retained as failures even when the storage lifecycle has safely closed. The wrapper
does not claim accepted runtime operation from package publication.

The outer deadline remains finite at 90,000 seconds (25 hours), and the maintained
producer keeps its unchanged 86,400-second (24-hour) original deadline. The local
retirement reserve is 1,800 seconds. Before birth the owner must still have at
least 86,400 + 120 + 1,800 = 88,320 seconds, leaving at most 1,680 seconds for
preparation. The remote exporter still stops waiting for STOP at its original
600-second retirement boundary. The ordinary finite command's absolute deadline
is fixed before child birth; the exec handshake does not add a second command
budget. Explicit cleanup mode reaches the Child without granting that mode to
later ordinary commands. Both gated child implementations check their original
end before birth, before releasing exec after intent emission, and in the child
immediately before actual exec. `BUDGET-AND-CHANGES.md` gives the complete cleanup
sequence and final unit limits. No producer or typed-owner END is extended or
refreshed.

## Normal package installation while export remains live

Current Pocket4 package lists and aliases for all 27 packages were actually read.
They have no intersection with the six remote pinned tool executables: Python,
sudo, dpkg-query, e2fsck, debugfs and qemu-nbd. Those six current tool F9/SHA pins
exactly match r11. This is a current-host preflight, not proof of future newly
built package contents; the actual maintained installer verifies its real package
manifest.

The normal installer holds exact `policy-rc.d` exit101 and sets SYSTEMD_OFFLINE=1.
Some real hooks still act directly: systemd's no-unit daemon-reexec path signals
PID 1, and AppArmor's hook reloads profiles. Therefore this owner does not claim
all install hooks are inert. It keeps observing its original exporter/SSH/mapper
processes, namespace, raw inode and route; a legitimate PID 1 exec is not treated
as a replacement qemu or SSH process. Loss of the original transport follows the
same original cancellation/retirement rules and never causes a second full
publication or blind reconnect/write replay.

## Verification already performed

All source files parse and the assembly generator deterministically pins the
exact r11 input and current modules. Root independently ran real local commands
without any mount or network effects:

- Five cases for the preceding once-effect runner: normal `mount --version`, actual
  nonzero option failure, failure before the second exec gate, PIDFD allocation
  failure with unadmitted fork exit126, and expired budget rejected before fork.
- Six cases for the preceding gated storage Child: a 216 KiB binary stdin/stdout PIPE
  roundtrip including NUL/non-UTF8, actual exit1, registered pre-release failure,
  PIDFD allocation failure, actual OS exec denial126, and pre-birth deadline.

All cases had matching FD counts before and after and proved their original
children/groups terminal. Exact original results are
`/tmp/p4-native22-mount-effect-lifecycle-r3-RESULT.json` (9,635 bytes,
SHA-256 `919fc09dabb027f9b3779910d0c5b28a5c3603ae8db28bc7e7b964bb67ac3977`)
and `/tmp/p4-storage-child-lifecycle-r1-RESULT.json` (6,132 bytes,
SHA-256 `93356b8aa930d31016707203b8a6460d369d6359a13a5c41df6b9b06c5045b65`).
The subsequent cleanup/deadline narrow repair changes the two gate source
hashes; their exact old and new pins are separated in `BUDGET-AND-CHANGES.md`.
Root completed six additional focused checks against the new exact revisions:
ordinary early true succeeds, ordinary cleanup-tail admission is refused,
explicit cleanup-tail true succeeds with CLEANING restored, actual mount version
succeeds, and real pauses past each original storage/effect deadline prevent X.
Both original late children and their groups retire; all FD counts are equal.
The two exact new results are
`/tmp/p4-storage-cleanup-deadline-r1-after-RESULT.json` (3,537 bytes,
SHA-256 `3a75a43d9e061eaf59eb18e7bacb52d92583e8010ed0ccd0f40d472e5367b575`)
and `/tmp/p4-storage-before-exec-deadline-r1-RESULT.json` (7,723 bytes,
SHA-256 `ad756a86ef9349aebac3bec393cf715ee6c34d9eea80874bacfb5c65dee40e3c`).
Their raw bytes and hashes were independently checked before adding this account.
The earlier eleven tests were not rerun or relabelled as the new checks. None of
these local tests performs a mount, unmount, block-device, network or remote
action; they do not prove a new storage run, full build or normal boot.

## Final admission work

The following work remains before any volume operation:

- Finish real native WebView signing/materialization and the source writer's clean
  successor containing its real tracked recipe. Pin the actual same-generation
  producer, root helper, source HEAD/tree and all ten original materials.
- Reassemble against that reviewed release and regenerate real BUILD/INPUTS from
  current exact F9/body pins, not from a changed old object. Review the proposed
  CPU/RAM allowance against current live workload. The actual typed owners and
  continuous disk/RAM guards remain active.
- Freeze the final controller, BUILD and INPUTS as root-protected create-only
  control files and produce one concrete authorization containing their exact
  hashes. The provided review authorization deliberately fails the runtime gate.
- Start one named root system unit with the exact matching AllowedCPUs, memory,
  tasks, NOFILE, delegation and finite lifecycle policy. Never restart/retry an
  existing effect scope; reconcile its original record instead.

The ordinary normal boot and real application business acceptance remain later
tasks. No production-ready claim is made here. The original user data, current
source, permanent signing identities, original native inputs, Desktop WebView
owner and prior raw-volume children remain protected.
