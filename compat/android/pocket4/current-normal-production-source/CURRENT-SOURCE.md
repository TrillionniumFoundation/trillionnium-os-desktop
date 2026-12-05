# Current normal source: release 27

The source selected by CURRENT-SOURCE.json is commit
99d84c03b5ca26315f6673eb2ececb797ca402fb (tree
c27d01319e6e481737da72b3324a3404086e7f73), package release 27.
Reconstruct the release 26 checkpoint using README.md, then apply the exact
SDK37-PARSER-FIX.patch successor. The archive remains an immutable checkpoint;
its original metadata must not be relabeled as release 27.

## Repair

The SDK 37 signature verifier emits a bare `V3.0 Signer:` label for 55 of the
67 selected APKs. The normal producer previously rejected that legitimate
form. It now accepts the bare label while retaining the actual verifier's
fixed SDK 37 bounds and all explicit range, signer-count, duplicate-signer,
publisher-digest, lineage and source-stamp checks. The regression uses the
identity lines of the selected Hyatt 26.11.2 publisher APK's real report.

Only the signing-report parser/test and the package release number change.
The focused regression passed, and the release 27 producer was compiled and
its protected fixed helper updated to the verified identical ELF. Those
checks do not qualify a normal Android image or any application's runtime.

## Exact successor replay

Verify the patch SHA-256 against CURRENT-SOURCE.json before applying it.
After reconstructing the checkpoint into a fresh directory, create an index
of its exact files and verify the base tree before applying the patch. Use a
new directory so pre-existing files cannot enter the source tree:

    git -C reconstructed-source init
    git -C reconstructed-source -c core.filemode=true add --all --force
    test "$(git -C reconstructed-source write-tree)" = 373fea1dc459f003d2d6c808a44079a5efba86dd
    git -C reconstructed-source apply --index /absolute/path/to/SDK37-PARSER-FIX.patch
    test "$(git -C reconstructed-source write-tree)" = c27d01319e6e481737da72b3324a3404086e7f73

The source owner already performed an actual temporary-index replay from the
base commit and verified this exact resulting tree and both changed files.
CURRENT-SOURCE.json records the before/after identities and validation scope.

The full normal build still requires the original WebView producer's actual
signed artifact and complete recipe. Successful shared-kernel boot, Android
readiness, enabled services and all 41 applications' runtime and behavior
checks remain separate acceptance gates.
