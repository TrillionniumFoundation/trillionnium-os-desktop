# Current normal source: package release 29

The selected source is commit
58b6e329180f67b8a52f31bcc772fbb4b41a8a34, tree
2c97819a9d27b49bedf9d950baef3650a7eaf9c8.
Reconstruct the immutable release 26 checkpoint using README.md, then apply
SDK37-PARSER-FIX.patch, NORMAL-HOST-UNITS.patch and
NATIVE22-SINGLE-HELPER.patch in that order. CURRENT-SOURCE.json records this
chain. RELEASE-27.json and RELEASE-28.json preserve the preceding metadata.

## SDK 37 signer reports

The release 27 parser repair accepts the legitimate bare `V3.0 Signer:`
label emitted by the actual SDK 37 verifier for 55 of the 67 selected APKs.
Explicit SDK bounds, publisher identity, signer counts, duplicate detection,
lineage and source-stamp separation remain enforced. The focused regression
uses identity lines from the selected Hyatt APK's actual verifier report.

## Normal boot service installation

Release 28 repairs a real publication mismatch: normal Host packaging kept
five required service templates only under usr/share/droidloom/production,
while the receiver and PID 1 require originals under usr/lib/systemd/system.
The normal package now stages independent regular copies of production,
instance-launcher, instance-factory, manager-label and early-observer units.
The declared Host layout includes the same files and modes.

The instance-factory unit adopts the original boot-born early factory through
`--adopt-early-factory`. Publication does not create a new factory or enable
services. Unit lookup and live quiescence now protect the same eight-service
dependency closure, including its sixteen applicable drop-in directories.
The portable templates and original-factory semantics are preserved.

Two exact tests passed. The new test exercises actual normal Host staging,
the actual receiver roster and actual quiescence roster, independent inodes,
single-link regular files, modes, same-source bytes, dependency presence and
absence of enable links and legacy OCI units. The existing quiescence test
also passed with the expanded roster.

## One current protected helper

Release 29 fixes the native22 builder's remaining hardcoded reference to the
obsolete apps41/97f6 helper. It now refers to the existing
`BUILD_APPLICATION_HELPER` constant through the actual native-profile module
chain. The private custody module stays private; only the same constant is
re-exported at the existing crate boundary. No second digest literal or old
helper directory is introduced.

The native22 helper and the selected application-input helper therefore use
one same-generation root-protected executable. Original parent-body, named
inode, current executable-body and root authentication checks remain intact.
The native22 builder's continuing 128 GiB free-space floor is unchanged.

## Exact ordered replay

Verify each patch's bytes and SHA-256 against CURRENT-SOURCE.json first.
After reconstructing the checkpoint into a new directory:

    git -C reconstructed-source init
    git -C reconstructed-source -c core.filemode=true add --all --force
    test "$(git -C reconstructed-source write-tree)" = 373fea1dc459f003d2d6c808a44079a5efba86dd
    git -C reconstructed-source apply --index /absolute/path/to/SDK37-PARSER-FIX.patch
    test "$(git -C reconstructed-source write-tree)" = c27d01319e6e481737da72b3324a3404086e7f73
    git -C reconstructed-source apply --index /absolute/path/to/NORMAL-HOST-UNITS.patch
    test "$(git -C reconstructed-source write-tree)" = e87023f17c58b80c384ba72b277ee6a0c0400860
    git -C reconstructed-source apply --index /absolute/path/to/NATIVE22-SINGLE-HELPER.patch
    test "$(git -C reconstructed-source write-tree)" = 2c97819a9d27b49bedf9d950baef3650a7eaf9c8

All three successors were actually replayed with temporary Git indexes on their
original parent trees; each resulting tree matched its clean source commit.

## Validation scope

The package release 29 updater was rebuilt and its protected fixed helper
atomically updated to identical bytes. All three producer CLI help checks and
both root-helper CLI help checks passed. The 72 protected APK/document nodes
were unchanged across the update, and the obsolete helper path was not created.
The build record reports the updater's actual Cargo development profile
(opt-level 0, debug information and assertions enabled). “Package release 29”
is a package revision, not a claim that this updater used Cargo --release.
The final Android/native runtime is a separate full-producer output.

All 67 selected APKs for 41 packages passed full SHA-256 and actual SDK 37
signature verification, with no publisher mismatches. These are source-input
and producer checks. Actual WebView compilation/signing, adequate full-build
space, complete bound Android production, normal boot, enabled service
readiness, real account and communication inputs, duplex telephone audio,
camera/audio hardware readiness and all application runtime and business
acceptance remain open. Production readiness is false.
