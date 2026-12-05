# Pocket4 host maintenance completed on 2026-12-05

These exact sources and original receipts record two completed operations in the
retained recovery boot `35b00187-d384-4dc5-adbf-e74fa843b88c`.

## Daily log rotation

The installed `cloud-init` package still recorded
`/etc/logrotate.d/cloud-init` as an obsolete conffile, while
`cloud-init-base` owned the current `cloud-init-base` definition. Both
definitions contained the same 144 bytes. Their duplicate stanza caused the
ordinary daily `logrotate.service` to fail.

The executor held both package-manager locks and verified the original files,
package records and failed service identity. It renamed only the obsolete
definition into the create-only private audit directory, preserving the original
inode. `logrotate --debug /etc/logrotate.conf` then passed. One ordinary service
start completed with `Result=success`, `ExecMainCode=1` and
`ExecMainStatus=0`; the new invocation was
`80dd91b201da4cf5a77b941cdada5541`.
The existing enabled timer, current definition and service files were unchanged.
The executor did not force log rotation.

Actual job: `1a2471abc0d-e37d-10b1f`, succeeded/exit 0 with a complete durable
terminal receipt. The operation ran from 16:47:45.003669 to 16:47:45.289193 UTC.
The obsolete original remains at
`/var/lib/p4-logrotate-repair-cc15097a-20261205-r1` until replacement acceptance.

## Retired failed transient units

Thirteen old Pocket4 experimental units had terminal failed state and retained
transient fragments. The executor verified each exact original unit, empty
process/cgroup ownership, absent live/future references, and the original boot.
It saved the original unit properties and fragment bytes, then issued one
`reset-failed` for each selected name.

All thirteen reset clients returned 0. The final unit names are
not-found/inactive/dead and their transient fragments are absent. No old
controller was stopped, killed, restarted or rerun. Historical task results
remain failures; clearing their inactive unit cache does not change those
results.

Actual job: `1a247270dc4-e37d-10be6`, succeeded/exit 0 with a complete durable
terminal receipt. The operation ran from 17:01:12.427997 to 17:01:13.507569 UTC.
The original fragments and per-action records remain at
`/var/lib/p4-failed-transient-retirement-cc15097a-20261205-r1`.

## Scope and verification

`MANIFEST.json` pins the exact source and original receipt bytes. The completed
executors are retained for review and provenance. Their fixed create-only audit
directories prevent replay after an uncertain or lost response.

These maintenance results do not establish the future shared-kernel Android
boot, camera availability, duplex calls, or the runtime/business acceptance of
the selected 41 applications. Those production gates remain open.
