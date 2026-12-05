# Pocket4 old-output retirement — 2026-12-05

These are original completed-operation receipts. Overall production readiness
remains false: the full Android producer has not started, a new Android has not
booted, and zero of the 41 application runtime/business acceptances are complete.

## Completed retirements

| Scope | Actual result | Original receipt |
| --- | --- | --- |
| Old Cargo output batch 1 | 10 directories removed | p4-exact-ten-cargo-cleanup-RESULT-r1.json |
| Batch 2 | 63 of 64 selected directories removed | p4-remaining64-cargo-cleanup-RESULT-r2.json |
| Batch 3 | 12 of 17 selected directories removed | p4-secondary17-cargo-cleanup-RESULT-r3.json |
| Batch 4 | 4 of 6 selected directories removed | p4-six-old-owner-cargo-cleanup-RESULT-r4.json |
| Batch 5 | 2 previously retained directories removed after their actual references were resolved | p4-two-retained-cargo-cleanup-RESULT-r5.json |
| Batch 6 | 8 directories removed after the original terminal retired | p4-eight-retired-terminal-cargo-cleanup-RESULT-r6.json |
| AI395 failed transient unit caches | 6 + 16 exact terminal units retired using reset-failed; no stops or signals in these two operations | p4-six-old-transient-retirement-RESULT-r1.json; p4-sixteen-old-transient-retirement-RESULT-r2.json |
| Obsolete AI395 WebView source offload copy | 1,313,469 original manifest members removed; receiver manifests and small evidence preserved | p4-offload-copy-retirement-RESULT-r1.json |
| Superseded producer executables | 5 old ELF files and their now-empty directories removed; 2,154,634,168 file bytes | p4-five-old-producers-RESULT-r1.json |
| Stale original interactive Git terminal | One original H terminal close; all five held original PIDFDs terminal; no live descendants | p4-old-terminal-RESULT-r1.json |

The Cargo total is **99 actually deleted directories**. Earlier retained entries
are preserved in their original receipts; later successful reconsideration does
not rewrite an earlier outcome. Each deletion checked its original inventory and
current source, process, descriptor, mapping, mount, lock and configuration
references before retiring the exact original inode.

The final eight-directory operation also scanned all 4,444 tracked files of the
current R31 source without skips and 1,489 installed configuration files. Its
original and quarantine paths are absent; the current source and old worktree's
HEAD/index/operation metadata are unchanged.

The old terminal was blocked in a Git editor after another actor had already
advanced the worktree. The supported original terminal-close operation terminated
the old child with exit -15. No editor input, commit, continue or abort was sent.
At the exact retirement observation, its original owner was a zombie, the
cgroup directory still existed with no PIDs and populated 0, and the unit manager
reported not-found/inactive/dead. This is terminal retirement, not a successful
historical cherry-pick. Its complete original terminal archive is preserved.

The five superseded producers total 2,154,663,936 allocated bytes. Current
producer-r8 and the fixed protected helper retain the identical current R31
430,757,456-byte executable with SHA-256
`9ef63d28e5da91158d14b6952ba7c265a53088d93195c8105813dd723bb625bd`.
All 72 protected input identities and current clean source remained unchanged.

The retired WebView source copy had 52,915,490,816 allocated bytes and an exact
canonical source-manifest match to the retained Desktop continuation. Its
1,313,469-member original-inode manifest and current dependency/alias closure
were checked before deletion. The protected Desktop source is retained.

## Capacity and final cleanup remain open

The sixth Cargo receipt observed available space changing from 148,455,604,224
to 155,625,783,296 bytes. Concurrent unrelated writers remain active, so available
space and per-operation changes are not an additive estimate of present capacity.

The native22 continuous 128 GiB floor remains enforced. Existing Pocket4 remote
build-volume records are being reviewed for a future private-namespace full
producer owner. This does not authorize an old build result as current input,
claim a new volume admission, or indicate that a full build was started.

Current source, current APKs and signing inputs, original application data,
required build dependencies, and the small repair/rollback evidence remain
protected. Final removal of old runtime images, installed app generations and
rollback paths requires successful replacement boot and actual application
acceptance. These receipts do not claim that final cleanup is complete.

MANIFEST.json pins every original receipt included here. Raw receipt text,
including exact 64-bit identity values and original failure meanings, is retained.
