#!/usr/bin/python3 -I
"""One bounded recovery of Pocket4's empty original USB camera port."""
import errno, json, os, signal, stat, sys, time
from pathlib import Path

BOOT = "35b00187-d384-4dc5-adbf-e74fa843b88c"
KERNEL = "7.0.14-p4cred1"
PCI = "/sys/devices/pci0000:00/0000:00:08.3/0000:c7:00.0"
ROOT = PCI + "/usb3"
INTERFACE = ROOT + "/3-0:1.0"
PORT = INTERFACE + "/usb3-port4"
AUDIT = "/var/lib/p4-camera-port-recovery-cc15097a-20261205-r1"
START = time.monotonic()
END = START + 38.0
fds = {}
identities = {}
neighbors = {}
writer = None
audit = None
attempted_disable = False
attempted_restore = False
result = {"schema": "p4.camera-original-port-recovery.cc15097a.r1",
          "started_unix": time.time(), "port": PORT,
          "physical_vbus_power_cycle_claimed": False,
          "controller_reset_or_unbind": False, "camera_capture": False,
          "automatic_retry": False, "effects": [], "observations": []}

def f5(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid]

def need(ok, message):
    if not ok:
        raise RuntimeError(message)

def original_boot():
    need(Path("/proc/sys/kernel/random/boot_id").read_text().strip() == BOOT,
         "original boot changed")
    need(os.uname().release == KERNEL, "original running kernel changed")

def hold(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    s = os.fstat(fd)
    need(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
         "untrusted sysfs directory: " + path)
    fds[path] = fd
    identities[path] = f5(s)
    return fd

def text_at(fd, name):
    x = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        b = os.read(x, 4097)
        need(len(b) <= 4096, "oversized sysfs attribute")
        return b.decode("ascii").strip()
    finally:
        os.close(x)

def unchanged(path):
    need(f5(os.fstat(fds[path])) == identities[path] ==
         f5(os.stat(path, follow_symlinks=False)), "original sysfs identity changed: " + path)

def chain_guard():
    original_boot()
    for p in (PCI, ROOT, INTERFACE, PORT):
        unchanged(p)
    need(text_at(fds[PCI], "vendor") == "0x1022" and
         text_at(fds[PCI], "device") == "0x151f", "original xHCI device changed")
    need(os.readlink(PCI + "/driver") == "../../../../bus/pci/drivers/xhci_hcd"
         or os.path.realpath(PCI + "/driver") == "/sys/bus/pci/drivers/xhci_hcd",
         "original xHCI driver changed")

def port_observation():
    p = fds[PORT]
    row = {"monotonic": time.monotonic(),
           "disable": text_at(p, "disable"), "state": text_at(p, "state"),
           "over_current_count": text_at(p, "over_current_count"),
           "camera_path_exists": os.path.lexists(ROOT + "/3-4")}
    if row["camera_path_exists"]:
        q = ROOT + "/3-4"
        child = None
        try:
            child = os.open(q, os.O_RDONLY | os.O_DIRECTORY |
                            os.O_NOFOLLOW | os.O_CLOEXEC)
            identity = f5(os.fstat(child))
            row["camera"] = {n: text_at(child, n) for n in
                             ("idVendor", "idProduct", "serial", "devnum", "authorized")}
            row["video_nodes"] = sorted(str(x) for x in Path("/sys/class/video4linux").glob("*")
                                        if os.path.realpath(str(x)).startswith(q + "/"))
            if f5(os.fstat(child)) != identity or f5(os.stat(q, follow_symlinks=False)) != identity:
                row.pop("camera", None)
                row.pop("video_nodes", None)
                row["child_changed_during_observation"] = True
        except OSError as exc:
            if exc.errno not in (errno.ENOENT, errno.ENODEV):
                raise
            row.pop("camera", None)
            row.pop("video_nodes", None)
            row["child_changed_during_observation"] = True
            row["child_observation_errno"] = exc.errno
        finally:
            if child is not None:
                os.close(child)
    return row

def neighbor_guard():
    for p, expected in neighbors.items():
        unchanged(p)
        actual = {n: text_at(fds[p], n) for n in expected}
        need(actual == expected, "neighbor identity changed: " + p)

def record(name, value):
    need(audit is not None, "audit absent")
    b = (json.dumps(value, sort_keys=True) + "\n").encode()
    x = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=audit)
    try:
        off = 0
        while off < len(b):
            n = os.write(x, b[off:])
            need(n > 0, "short audit write")
            off += n
        os.fsync(x)
    finally:
        os.close(x)
    os.fsync(audit)

def control_guard():
    chain_guard()
    need(f5(os.fstat(writer)) == result["disable_attribute_f5"] ==
         f5(os.stat("disable", dir_fd=fds[PORT], follow_symlinks=False)),
         "original disable attribute changed")

def restore_once():
    global attempted_restore
    if not attempted_disable or attempted_restore:
        return
    # The restoration is authorized in the durable original intent even if
    # later audit writes fail. Never reopen or select a replacement port.
    attempted_restore = True
    e = {"value": "0", "role": "restore_original_enabled_state",
         "attempted_unix": time.time(), "completed": False}
    result["effects"].append(e)
    try:
        control_guard()
        os.lseek(writer, 0, os.SEEK_SET)
        e["bytes_written"] = os.write(writer, b"0")
        need(e["bytes_written"] == 1, "short original restore write")
        e["readback"] = text_at(fds[PORT], "disable")
        control_guard()
        e["completed"] = e["readback"] == "0"
        need(e["completed"], "original port restore readback is not enabled")
    except BaseException as exc:
        e["error"] = repr(exc)

def main():
    global writer, audit, attempted_disable
    need(os.geteuid() == 0, "root required")
    need(sys.argv[1:] in (["--preflight"], ["--apply"]), "explicit mode required")
    os.umask(0o077)
    original_boot()
    for p in (PCI, ROOT, INTERFACE, PORT):
        hold(p)
    need(identities[PCI] == [25, 13131, 16877, 0, 0],
         "previously observed controller inode changed")
    chain_guard()
    need(text_at(fds[ROOT], "idVendor") == "1d6b" and
         text_at(fds[ROOT], "idProduct") == "0002" and
         text_at(fds[ROOT], "busnum") == "3" and
         text_at(fds[ROOT], "devnum") == "1" and
         text_at(fds[ROOT], "authorized") == "1", "root hub changed")
    need(text_at(fds[PORT], "connect_type") == "hardwired" and
         text_at(fds[PORT], "early_stop") in ("no", "0") and
         not os.path.lexists(PORT + "/peer"), "camera port topology changed")
    for suffix, vp in (("/3-1", ("258a", "000c")),
                       ("/3-3", ("05e3", "0608")),
                       ("/3-3/3-3.3", ("2808", "0752")),
                       ("/3-5", ("8087", "0032"))):
        p = ROOT + suffix
        fd = hold(p)
        observed = {n: text_at(fd, n) for n in
                    ("idVendor", "idProduct", "devnum", "authorized")}
        need((observed["idVendor"], observed["idProduct"]) == vp and
             observed["authorized"] == "1", "neighbor topology differs: " + p)
        neighbors[p] = observed
    before = port_observation()
    need(before["disable"] == "0" and before["state"] == "not attached" and
         before["over_current_count"] == "0" and not before["camera_path_exists"],
         "camera port is no longer the original empty enabled port")
    neighbor_guard()
    result["before"] = before
    result["held_directory_identities"] = identities
    result["neighbors_before"] = neighbors
    result["boot_id"] = BOOT
    result["kernel"] = KERNEL
    if sys.argv[1] == "--preflight":
        result["read_only"] = True
        print(json.dumps(result, sort_keys=True), flush=True)
        return
    # Create-only audit prevents replay after a lost or uncertain H receipt.
    parent = os.open("/var/lib", os.O_RDONLY | os.O_DIRECTORY |
                     os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.mkdir(Path(AUDIT).name, 0o700, dir_fd=parent)
        os.fsync(parent)
        audit = os.open(Path(AUDIT).name, os.O_RDONLY | os.O_DIRECTORY |
                        os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    finally:
        os.close(parent)
    writer = os.open("disable", os.O_WRONLY | os.O_NOFOLLOW |
                     os.O_CLOEXEC, dir_fd=fds[PORT])
    result["disable_attribute_f5"] = f5(os.fstat(writer))
    result["authorized_effect_sequence"] = ["1 once", "0 restore once"]
    record("INTENT.json", result)
    control_guard()
    neighbor_guard()
    fresh = port_observation()
    need(fresh["disable"] == "0" and fresh["state"] == "not attached" and
         not fresh["camera_path_exists"] and fresh["over_current_count"] == "0",
         "camera appeared or port changed before effect")
    need(time.monotonic() + 30 < END, "insufficient original operation budget")
    def interrupted(signum, frame):
        raise SystemExit("original recovery interrupted by signal " + str(signum))
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, interrupted)
    # Defer cancellation through this single short disable/restore pair.
    # The outer original H deadline is unchanged; SIGKILL remains unrecoverable.
    previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK,
                                          {signal.SIGTERM, signal.SIGINT})
    attempted_disable = True
    e = {"value": "1", "role": "disable_only_original_empty_camera_port",
         "attempted_unix": time.time(), "completed": False}
    result["effects"].append(e)
    try:
        os.lseek(writer, 0, os.SEEK_SET)
        e["bytes_written"] = os.write(writer, b"1")
        need(e["bytes_written"] == 1, "short original disable write")
        e["readback"] = text_at(fds[PORT], "disable")
        e["completed"] = True
        # This can be emulated by a non-switchable hub; no Vbus claim.
        time.sleep(0.25)
    except BaseException as exc:
        e["error"] = repr(exc)
    finally:
        try:
            restore_once()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
    record("EFFECTS.json", result["effects"])
    observation_end = min(time.monotonic() + 24.0, END - 2.0)
    while time.monotonic() < observation_end:
        chain_guard()
        result["observations"].append(port_observation())
        time.sleep(min(0.75, max(0, observation_end - time.monotonic())))
    neighbor_guard()
    result["neighbors_after_unchanged"] = True
    result["after"] = port_observation()
    control_guard()
    result["original_port_enabled_after"] = result["after"]["disable"] == "0"
    camera = result["after"].get("camera", {})
    result["camera_enumerated_after"] = (
        camera.get("idVendor") == "1e08" and camera.get("idProduct") == "5520"
        and camera.get("serial") == "JX20250923V2")
    result["camera_production_ready"] = False
    result["finished_unix"] = time.time()
    result["operation_complete"] = (attempted_restore and
        all(x["completed"] for x in result["effects"]) and
        result["original_port_enabled_after"] and
        result["neighbors_after_unchanged"])
    record("RESULT.json", result)
    print(json.dumps(result, sort_keys=True), flush=True)
    need(result["operation_complete"], "bounded port recovery needs reconciliation")

try:
    main()
except BaseException as exc:
    result["error"] = repr(exc)
    restore_once()
    result["finished_unix"] = time.time()
    if audit is not None:
        try:
            record("FAILURE.json", result)
        except BaseException as secondary:
            result["failure_record_error"] = repr(secondary)
    print(json.dumps(result, sort_keys=True), flush=True)
    raise
finally:
    for fd in [writer, audit, *fds.values()]:
        if fd is not None:
            os.close(fd)
