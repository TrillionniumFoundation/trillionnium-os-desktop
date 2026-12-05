# Current normal source: package release 30

The selected source is commit
984c31bee28894c990e65cb9485a0c6fc711b661, tree
5bfa31a4e71842a1538060ba3dc88f57be10e8d0.
Reconstruct the immutable release 26 checkpoint using README.md, then apply
SDK37-PARSER-FIX.patch, NORMAL-HOST-UNITS.patch,
NATIVE22-SINGLE-HELPER.patch and PINDUODUO-SAVED-PRODUCTS.patch in that order. CURRENT-SOURCE.json records this
chain. RELEASE-27.json, RELEASE-28.json and RELEASE-29.json preserve the preceding metadata.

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

## Pinduoduo saved products

Release 30 gives Pinduoduo a distinct `SavedProducts` / `saved_products`
contract alongside Orders. The selected official APK is version 8.34.0
(version code 83400). Its public resource and DEX string tables contain
`商品收藏`, `您还没有收藏的商品`, `您还没有收藏过商品` and
`当前暂无订单`. These static inputs support correcting the declared route;
they do not establish that an actual running screen has been observed.

Only Pinduoduo uses the new surface. Its destination must match `商品收藏`,
and only its two complete empty-collection labels are accepted as empty.
Filtered empty-search text is rejected. Legacy Cart fixtures, wrong surface
order, a missing Orders surface and other packages using SavedProducts are
rejected. The classifier also rejects ambiguous empty states, wrong headings,
login/loading/network-error overlays and write/checkout action labels.

The existing `retail.account` gate, two original UI sessions, independent
permission/data joins, surface count and original deadlines remain unchanged.
The two focused tests passed once each in the real supervisor and applications
crates. Existing runtime acceptance still requires the real account fixtures
and the actual same-owner UI/data execution.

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
    git -C reconstructed-source apply --index /absolute/path/to/PINDUODUO-SAVED-PRODUCTS.patch
    test "$(git -C reconstructed-source write-tree)" = 5bfa31a4e71842a1538060ba3dc88f57be10e8d0

All four successors were actually replayed with temporary Git indexes on their
original parent trees; each resulting tree matched its clean source commit.

## Validation scope

The package release 30 updater was rebuilt and its protected fixed helper
atomically updated to identical bytes. All three producer CLI help checks and
both root-helper CLI help checks passed. The 72 protected APK/document nodes
were unchanged across the update, and the obsolete helper path was not created.
The build record reports the updater's actual Cargo development profile
(opt-level 0, debug information and assertions enabled). “Package release 30”
is a package revision, not a claim that this updater used Cargo --release.
The final Android/native runtime is a separate full-producer output.

The original root helper update completed and recorded both successful help
checks. Its outer remote job lost its terminal control-plane receipt. The
original job therefore remains recorded as unknown; it was not replayed.
Independent readonly reconciliation matched the actual canonical helper's
full SHA-256 and exact original inode, all 72 protected inputs and the clean
R30 source. Complete original receipts and reconciliation are preserved in
`release-30-verification/`; earlier pending flags in the source/build receipts
record those earlier stages and are not rewritten after completion.

All 67 selected APKs for 41 packages passed full SHA-256 and actual SDK 37
signature verification, with no publisher mismatches. These are source-input
and producer checks. Actual WebView compilation/signing, adequate full-build
space, complete bound Android production, normal boot, enabled service
readiness, real account and communication inputs, duplex telephone audio,
camera hardware readiness, normal-session audio integration and all application
runtime and business acceptance remain open. The separately published host
audio calibration repair has passed on the current recovery boot. Production readiness is false.
