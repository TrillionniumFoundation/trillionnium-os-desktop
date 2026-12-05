# Native package installation and the existing-volume exporter

This is a read-only source and host comparison. It does not admit a new build, mount, package installation, service action, or boot.

## Current package scope

The current R31 `normal_native22_manifest.rs` declares **27 packages** across five source families. `native22` is a historical module name, not the present package count. The exact source is 21,006 bytes, SHA256 `bc84c6cf6dcd4a4091c02eb3bcbf3b7de14d9e8eea894f628d1d3a8dba5b9cb3`; the current AI395 source read reports clean HEAD `34f4dbe04326a196d903928c509b092adba80acd`.

The family counts are AppArmor 2, GDM 3, libselinux 2, ModemManager 5, and systemd 15. The 52 original native build inputs remain a separate, unchanged input count.

## Original exporter tools do not intersect the current installed payload lists

Pocket4 read-only job `1a2479707de-e37d-11409` completed with authoritative state `succeeded`, exit 0, complete durable output, no truncation and no stderr. Its exact stdout is `/tmp/p4-native27-exporter-current-tools-readonly-r1.json`, 52,125 bytes, SHA256 `7e6ca927e306f4d939c547b15d862a59933f5a04c872b56032c583cb243ff46b`.

All 27 current installed package file lists were read. None of their exact paths or resolved aliases identifies any of the six original remote executable files. Every executable's complete F9 and SHA256 still equals the corresponding original r11 pin.

| Original executable | Resolved path, where different | Actual installed package owner |
| --- | --- | --- |
| `/usr/bin/python3` | `/usr/bin/python3.14` | `python3.14-minimal` |
| `/usr/bin/sudo` | `/usr/lib/cargo/bin/sudo` | `sudo-rs` |
| `/usr/bin/dpkg-query` | same | `dpkg` |
| `/usr/sbin/e2fsck` | same | `e2fsprogs` |
| `/usr/sbin/debugfs` | same | `e2fsprogs` |
| `/usr/bin/qemu-nbd` | same | `qemu-utils` |

This comparison concerns the actual pinned executable files. It does not claim that all loaded shared libraries remain identical during a normal system package upgrade. Future built package payloads still require the real native manifest and target transaction checks; installed file lists are not a substitute for those future artifacts.

## Actual installation controls

The current maintained Rust transaction captures the original `dpkg` executable, uses the exact declared package roster, and keeps the same maintenance/runtime authority. Before package operations it creates or adopts only the exact temporary `policy-rc.d` body `#!/bin/sh\nexit 101\n`, holds its original descriptor and named identity, and sets `SYSTEMD_OFFLINE=1` for its actual package commands. An unrelated existing policy is rejected instead of overwritten. The owned policy is removed only after the original package actors retire and the completed transaction passes its package, configuration and private-metadata comparisons.

The package scripts remain the original scripts. The manifest rejects changed installation/configuration/trigger bodies, except for the two explicitly identified AppArmor version-comment substitutions. Current `invoke-rc.d` and `deb-systemd-invoke` sources confirm that the exit-101 policy suppresses the ordinary named-service actions.

The policy and environment must **not** be described as suppressing every possible live hook. The actual `deb-systemd-invoke` iterates policy checks over named units. Its `--no-dbus daemon-reexec` path has no unit argument and sends `SIGRTMIN+25` directly to PID 1. The current systemd post-installation script contains that call. The AppArmor post-installation script also directly calls `parse_profiles reload` when enabled. No such hook was executed by this review.

Consequently, the volume owner must retain its actual qemu and SSH process descriptors, original births, mount namespace, route and storage identities through the formal publication. An ordinary PID 1 executable replacement does not by itself replace either of those owned processes. Actual loss of an original owner or route remains a build failure and must use the same finite, non-replayed cleanup. This review neither changes package scripts nor grants a new restart action.

## Exact inspected source bodies

| File | Bytes | SHA256 |
| --- | ---: | --- |
| `normal_native22_install.rs` | 61,982 | `b10033540f96728c411d9017e483161c410da9e171e6961c1edf34d550dcd733` |
| `normal_native22_install_commands.rs` | 15,425 | `2aa1a9aa2463ec5bb443f32fd5fcb4868d7a4a84dd492704807b0dae22502eb7` |
| `normal_native22_install_fs.rs` | 22,924 | `127cd0a13407ae1d1cad15fa19ba77c79764c4aab313020fd6e46f75885a6582` |
| Pocket4 `deb-systemd-invoke` | 7,135 | `92eadae89f4df4cd6088f6316f5390b685faf8d0e312a4e5af3a507caaf81bdb` |
| Pocket4 `invoke-rc.d` | 16,517 | `1d389fa6f6297e77b2ba1d2df4a6ec60f4d4d37815b727889f38ba602e713f77` |
| Pocket4 `apparmor.postinst` | 15,484 | `1bbe14ccc74795bfc971c49007513c89504a70a31a1bb5a5cf450df40055f8c8` |

The three actual Rust source bodies and the three public host script bodies were fetched completely and independently checked against the returned byte lengths and SHA256 values. No private key or personal account body was read.
