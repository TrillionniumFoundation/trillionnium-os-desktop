# Pocket4 Sunplus camera observations — 2026-12-05

**The camera blocker remains open.** All three finite maintenance operations
retired successfully, but none observed the original Sunplus camera re-enumerate.
This is not a camera, Android, or application runtime acceptance.

Original target: USB physical port 4 below PCI `0000:c7:00.0`, VID/PID
`1e08:5520`, serial `JX20250923V2`.
Recovery boot: `35b00187-d384-4dc5-adbf-e74fa843b88c`,
kernel `7.0.14-p4cred1`.

## Actual operations

1. The original empty camera port was disabled once and restored once to its
   original enabled state. Both control readbacks completed. All four USB
   neighbors retained their original identities. Thirty-two samples over
   24 seconds observed no camera. The root hub did not expose individual Vbus
   switching, so this is not described as a physical power cycle.
2. The existing fprintd service was started once through its ordinary service
   interface after readonly history showed a possible correlation with earlier
   camera appearances. The original invocation completed successfully with zero
   restarts and its ordinary idle exit. Thirty-two camera samples remained absent;
   USB neighbors and all four original service/configuration files were unchanged.
   This operation did not verify or enroll a fingerprint.
3. The one original xHCI PCI function was ordinarily unbound from, then rebound
   to, its existing driver. Both writes completed once, on 2026-12-05 at about
   18:30:27 UTC. The complete operation lasted 72.618 seconds; 36 samples plus a
   fresh final observation found no camera. Keyboard, hub, fingerprint and Bluetooth
   returned on their original physical USB ports with their original VID/PID and
   interface/driver roles, including the final continuous restoration interval.
   New USB inodes and device numbers are expected after re-enumeration. Other PCI
   functions and physical network interface identities remained unchanged.

The third operation performed no PCI reset, reset-method write, power-control
write, parent-bus operation, service start/stop, capture or configuration change.
The normal xHCI driver remove path itself halts and resets the controller;
see the [Linux v7.0 implementation](https://github.com/torvalds/linux/blob/v7.0/drivers/usb/host/xhci.c).
No attempt was made to reset the shared upstream bus, which also hosts the active
Thunderbolt function.

## Bounds and evidence

The third operation's actual readonly preflight established the original four
USB devices, no raw USB userspace owner across 16,059 descriptors, no active
Bluetooth device, inactive fprintd, and a local seat idle for over six hours.
Its original readonly executor SHA was
`0b79109b66deebcc5db3c26e2176958a0dbd5fff97fe2e0c30a22977c18ed25c`.

The final executed source, included here, is 18,327 bytes with SHA-256
`7cee3016e149e3ba0cfb37943598d5c13189859b883af247a3ba8dce728fd9e7`.
Review corrected the transient-enumeration observation handling, made same-original
driver restoration independent of unrelated network/sibling changes, and added a
fresh final device observation. The admission and overall final identity checks
remain strict. Each effect retained its original control FD and was attempted at
most once behind a create-only durable intent; an uncertain action is not replayed.

The actual apply job `1a24778c260-e37d-111e7` has an authoritative, complete,
durable succeeded/exit-0 receipt. Its 22,897-byte original RESULT has SHA-256
`5864e87e6ef9f218c009a109bc24fed416fa6bf9d11a7210149d68afd0ca1de9`,
independently matched to the protected on-host file using exact identity bookends.
A failed readonly pin reader included atime in a stat comparison, and a later
readonly launch had no recoverable runtime job directory; neither changed or
replayed the completed operation. A fresh readonly no-atime reader supplied the
independent original-file pin included here.

No camera image, biometric sample or telephone communication was captured.
Physical camera/privacy state and the eventual normal production boot still
require actual observation. MANIFEST.json pins the sources and original records.
