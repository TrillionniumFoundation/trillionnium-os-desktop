#!/usr/bin/python3 -I
"""One ordinary remove/probe of the original Pocket4 camera xHCI function.

Derived from the original bounded camera-port maintenance executor. No PCI
reset, power control, parent-bus operation, image capture or automatic retry.
"""
import errno, json, os, signal, stat, subprocess, sys, time
from pathlib import Path

BOOT = '35b00187-d384-4dc5-adbf-e74fa843b88c'
KERNEL = '7.0.14-p4cred1'
PCI = '/sys/devices/pci0000:00/0000:00:08.3/0000:c7:00.0'
BDF = '0000:c7:00.0'
DRIVER = '/sys/bus/pci/drivers/xhci_hcd'
AUDIT = '/var/lib/p4-camera-xhci-reprobe-cc15097a-20261205-r1'
EXPECTED = {'1': ('258a', '000c'), '3': ('05e3', '0608'),
            '3.3': ('2808', '0752'), '5': ('8087', '0032')}
START = time.monotonic()
END = START + 125
held, nodes, controls = {}, {}, {}
audit = None
unbind_attempted = False
bind_attempted = False
before_roster = None
result = {'schema': 'p4.camera-original-xhci-reprobe.cc15097a.r1',
          'started_unix': time.time(), 'controller': PCI, 'boot_id': BOOT,
          'kernel': KERNEL, 'automatic_retry': False, 'effects': [],
          'observations': [], 'physical_vbus_power_cycle_claimed': False,
          'pci_reset_or_reset_method_write': False, 'parent_bus_operation': False,
          'camera_capture': False, 'biometric_capture': False,
          'service_start_or_stop': False, 'persistent_config_write': False}

def need(ok, message):
    if not ok:
        raise RuntimeError(message)

def f5(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid]

def text(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        b = os.read(fd, 4097)
        need(len(b) <= 4096, 'oversized attribute: ' + str(path))
        return b.decode().strip()
    finally:
        os.close(fd)

def hold(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    s = os.fstat(fd)
    need(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
         'untrusted original directory: ' + path)
    held[path] = fd
    nodes[path] = f5(s)
    return fd

def guard_directories(paths=None):
    need(text('/proc/sys/kernel/random/boot_id') == BOOT and os.uname().release == KERNEL,
         'original boot/kernel changed')
    for path in held if paths is None else paths:
        fd = held[path]
        need(f5(os.fstat(fd)) == nodes[path] == f5(os.stat(path, follow_symlinks=False)),
             'original PCI/driver/network identity changed: ' + path)
    need(text(PCI + '/vendor') == '0x1022' and text(PCI + '/device') == '0x151f'
         and text(PCI + '/class') == '0x0c0330', 'original PCI function changed')

def guard_control(name, recovery=False):
    # Unrelated network or sibling hotplug cannot veto restoring this same
    # original function. Full admission and final acceptance remain strict.
    guard_directories((PCI, str(Path(PCI).parent), DRIVER) if recovery else None)
    fd, node = controls[name]
    need(f5(os.fstat(fd)) == node == f5(os.stat(DRIVER + '/' + name, follow_symlinks=False)),
         'original driver control changed: ' + name)

def driver_bound():
    p = PCI + '/driver'
    if not os.path.lexists(p):
        return False
    need(os.path.realpath(p) == DRIVER, 'a different driver owns original function')
    return True

def command(argv, timeout=5):
    need(time.monotonic() + timeout < END, 'original operation budget exhausted')
    r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=timeout, check=False)
    need(r.returncode == 0, 'read-only command failed: ' + repr(argv) + ': ' + r.stderr.decode()[:400])
    need(len(r.stdout) <= 262144, 'oversized read-only output')
    return r.stdout.decode()

def idle_guard():
    b = json.loads(command(['/usr/bin/busctl', '--system', '--json=short', 'call',
                            'org.bluez', '/', 'org.freedesktop.DBus.ObjectManager', 'GetManagedObjects']))
    need(b.get('type') == 'a{oa{sa{sv}}}' and len(b.get('data', [])) == 1,
         'unexpected actual BlueZ object contract')
    connected = []
    for ifaces in b['data'][0].values():
        if 'org.bluez.Device1' not in ifaces:
            continue
        value = ifaces['org.bluez.Device1'].get('Connected')
        need(isinstance(value, dict) and value.get('type') == 'b' and isinstance(value.get('data'), bool),
             'unknown Bluetooth connected state')
        connected.append(value['data'])
    need(not any(connected), 'Bluetooth has an active device')
    s = command(['/usr/bin/systemctl', 'show', 'fprintd.service', '-p', 'ActiveState',
                 '-p', 'MainPID', '-p', 'ControlPID', '-p', 'InvocationID'])
    props = dict(line.split('=', 1) for line in s.splitlines())
    need(props.get('ActiveState') == 'inactive' and props.get('MainPID') == '0'
         and props.get('ControlPID') == '0' and not props.get('InvocationID'),
         'fingerprint service is active')
    # Ask logind about the actual active local seat, never read keyboard events.
    sid = command(['/usr/bin/loginctl', 'show-seat', 'seat0', '-p', 'ActiveSession', '--value']).strip()
    need(sid and sid.isdecimal(), 'original active local session unknown')
    s = command(['/usr/bin/loginctl', 'show-session', sid, '-p', 'Active', '-p', 'IdleHint',
                 '-p', 'IdleSinceHintMonotonic', '-p', 'Remote'])
    props = dict(line.split('=', 1) for line in s.splitlines())
    need(props.get('Active') == 'yes' and props.get('Remote') == 'no'
         and props.get('IdleHint') == 'yes', 'local seat is not idle')
    idle_at = int(props.get('IdleSinceHintMonotonic', '0')) / 1000000
    need(idle_at > 0 and time.monotonic() - idle_at > 60, 'local seat became idle too recently')
    return {'bluetooth_connected_devices': 0, 'fingerprint_inactive': True,
            'local_session': sid, 'local_idle_seconds': time.monotonic() - idle_at}

def no_critical_classes():
    for cls in ('block', 'net', 'tty', 'sound'):
        p = Path('/sys/class') / cls
        for item in p.iterdir() if p.exists() else []:
            need(not str(item.resolve()).startswith(PCI + '/'),
                 'critical device under original controller: ' + str(item))

def usb_roster():
    rows = {}
    for p in Path('/sys/bus/usb/devices').iterdir():
        q = p.resolve()
        if not str(q).startswith(PCI + '/') or not (q / 'idVendor').exists():
            continue
        devpath = text(q / 'devpath')
        if devpath == '0':
            continue
        row = {'physical_port': devpath, 'vendor': text(q / 'idVendor'),
               'product': text(q / 'idProduct'), 'authorized': text(q / 'authorized'),
               'busnum': text(q / 'busnum'), 'devnum': text(q / 'devnum'),
               'path': str(q), 'f5': f5(q.stat()), 'interfaces': []}
        if (q / 'serial').exists():
            row['serial'] = text(q / 'serial')
        for item in sorted(q.iterdir()):
            if (item / 'bInterfaceClass').exists():
                row['interfaces'].append({'class': text(item / 'bInterfaceClass'),
                                           'subclass': text(item / 'bInterfaceSubClass'),
                                           'protocol': text(item / 'bInterfaceProtocol'),
                                           'driver': os.path.basename(os.path.realpath(item / 'driver'))
                                                     if (item / 'driver').exists() else None})
        need(devpath not in rows, 'ambiguous physical USB port')
        rows[devpath] = row
    return rows

def roster_identity(row):
    return {k: row.get(k) for k in ('physical_port', 'vendor', 'product', 'serial', 'authorized', 'interfaces')}

def ready_roster():
    r = usb_roster()
    need(set(r) == set(EXPECTED), 'original four-device USB roster changed')
    for port, vp in EXPECTED.items():
        need((r[port]['vendor'], r[port]['product']) == vp and r[port]['authorized'] == '1',
             'original USB neighbor differs')
    port = PCI + '/usb3/3-0:1.0/usb3-port4'
    need(text(port + '/disable') == '0' and text(port + '/state') == 'not attached'
         and text(port + '/over_current_count') == '0', 'camera empty enabled port changed')
    return r

def usb_raw_owner_guard(roster):
    devices = set()
    for r in roster.values():
        p = '/dev/bus/usb/%03d/%03d' % (int(r['busnum']), int(r['devnum']))
        s = os.stat(p, follow_symlinks=False)
        need(stat.S_ISCHR(s.st_mode), 'USB node type changed')
        devices.add(s.st_rdev)
    count = 0
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            for entry in (proc / 'fd').iterdir():
                try:
                    s = entry.stat()
                    count += 1
                    need(not (stat.S_ISCHR(s.st_mode) and s.st_rdev in devices),
                         'raw USB device has a userspace owner: pid ' + proc.name)
                except (FileNotFoundError, ProcessLookupError):
                    pass
        except (FileNotFoundError, ProcessLookupError):
            pass
    return count

def record(name, value):
    body = (json.dumps(value, sort_keys=True) + '\n').encode()
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=audit)
    try:
        offset = 0
        while offset < len(body):
            n = os.write(fd, body[offset:]); need(n > 0, 'short audit write'); offset += n
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(audit)

def bind_original_once():
    global bind_attempted
    if not unbind_attempted or bind_attempted:
        return
    guard_control('bind', recovery=True)
    if driver_bound():
        result['original_driver_already_bound_after_unbind_attempt'] = True
        return
    bind_attempted = True
    e = {'role': 'restore_original_driver_once', 'attempted_unix': time.time(), 'completed': False}
    result['effects'].append(e)
    try:
        need(os.write(controls['bind'][0], BDF.encode()) == len(BDF), 'short original bind write')
        guard_directories((PCI, str(Path(PCI).parent), DRIVER))
        need(driver_bound(), 'original driver did not bind')
        e['completed'] = True
        e['finished_unix'] = time.time()
    except BaseException as exc:
        e['error'] = repr(exc)

def observe():
    r = usb_roster()
    camera = r.get('4')
    matches = camera is not None and (camera['vendor'], camera['product'], camera.get('serial')) == (
        '1e08', '5520', 'JX20250923V2')
    restored = all(port in r and roster_identity(r[port]) == roster_identity(before_roster[port])
                   for port in EXPECTED)
    unexpected = set(r) - set(EXPECTED) - {'4'}
    need(not unexpected and (camera is None or matches), 'unexpected USB device appeared')
    videos = sorted(str(p) for p in Path('/sys/class/video4linux').glob('*')
                    if camera and str(p.resolve()).startswith(camera['path'] + '/'))
    alias = '/dev/v4l/by-id/usb-SunplusIT_Inc_Integrated_Camera_JX20250923V2-video-index0'
    return {'monotonic': time.monotonic(), 'camera_present': bool(matches),
            'camera_f5': camera['f5'] if camera else None, 'camera_video_nodes': videos,
            'camera_alias_exists': os.path.exists(alias), 'neighbors_restored': restored,
            'usb_devices': {p: {'vendor': v['vendor'], 'product': v['product'],
                                'busnum': v['busnum'], 'devnum': v['devnum']} for p, v in r.items()}}

def observe_sample():
    try:
        return observe()
    except OSError as exc:
        if exc.errno not in (errno.ENOENT, errno.ENODEV, errno.ESRCH):
            raise
        # Re-enumeration retires old sysfs entries while new entries appear.
        # A raced sample contributes no restoration or camera evidence.
        return {'monotonic': time.monotonic(), 'enumeration_in_progress': True,
                'observation_errno': exc.errno, 'camera_present': False,
                'camera_video_nodes': [], 'camera_alias_exists': False,
                'neighbors_restored': False}

def main():
    global audit, unbind_attempted, before_roster
    need(os.geteuid() == 0 and sys.argv[1:] in (['--preflight'], ['--apply']), 'root and explicit mode required')
    os.umask(0o077)
    need(text('/proc/sys/kernel/random/boot_id') == BOOT and os.uname().release == KERNEL,
         'original boot changed')
    for p in (PCI, str(Path(PCI).parent), DRIVER):
        hold(p)
    need(nodes[PCI] == [25, 13131, 16877, 0, 0], 'original controller inode changed')
    for p in Path(PCI).parent.iterdir():
        if p.name.startswith('0000:c7:') and str(p) != PCI:
            hold(str(p))
    for p in Path('/sys/class/net').iterdir():
        q = str(p.resolve())
        if not q.startswith('/sys/devices/virtual/'):
            hold(q)
    guard_directories(); need(driver_bound(), 'original xHCI driver is not bound')
    before_roster = ready_roster()
    no_critical_classes()
    result['idle'] = idle_guard()
    result['raw_usb_fds_scanned'] = usb_raw_owner_guard(before_roster)
    result['before_usb'] = before_roster
    result['held_original_identities'] = nodes
    result['original_reset_method'] = text(PCI + '/reset_method')
    result['original_power_control'] = text(PCI + '/power/control')
    if sys.argv[1] == '--preflight':
        result['read_only'] = True
        print(json.dumps(result, sort_keys=True), flush=True)
        return
    parent = os.open('/var/lib', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.mkdir(Path(AUDIT).name, 0o700, dir_fd=parent); os.fsync(parent)
        audit = os.open(Path(AUDIT).name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    finally:
        os.close(parent)
    for name in ('unbind', 'bind'):
        fd = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held[DRIVER])
        s = os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022, 'untrusted driver control')
        controls[name] = (fd, f5(s))
    result['control_f5'] = {k: v[1] for k, v in controls.items()}
    result['authorized_effect_sequence'] = ['unbind original c7:00.0 once', 'bind original c7:00.0 once, including recovery']
    record('INTENT.json', result)
    need(ready_roster() == before_roster, 'USB roster changed before action')
    result['idle_at_effect'] = idle_guard()
    usb_raw_owner_guard(before_roster); no_critical_classes()
    guard_control('unbind'); guard_control('bind'); need(driver_bound(), 'driver changed before action')
    need(time.monotonic() + 95 < END, 'insufficient original restore/observation reserve')
    def interrupted(signum, frame):
        raise SystemExit('original recovery interrupted by signal ' + str(signum))
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, interrupted)
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT})
    unbind_attempted = True
    e = {'role': 'ordinary_remove_original_xhci_once', 'attempted_unix': time.time(), 'completed': False}
    result['effects'].append(e)
    try:
        need(os.write(controls['unbind'][0], BDF.encode()) == len(BDF), 'short original unbind write')
        guard_directories()
        need(not driver_bound(), 'original function did not unbind')
        e['completed'] = True; e['finished_unix'] = time.time()
    finally:
        try:
            bind_original_once()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    need(bind_attempted and result['effects'][-1].get('completed') is True and driver_bound(),
         'original driver recovery not confirmed')
    result['original_driver_rebound'] = True
    for _ in range(36):
        need(time.monotonic() + 3 < END, 'original observation deadline')
        guard_directories()
        result['observations'].append(observe_sample())
        time.sleep(2)
    guard_directories(); need(driver_bound(), 'original driver no longer bound')
    result['after_usb'] = usb_roster()
    final = observe()
    result['final_observation'] = final
    result['reset_method_unchanged'] = text(PCI + '/reset_method') == result['original_reset_method']
    result['power_control_unchanged'] = text(PCI + '/power/control') == result['original_power_control']
    result['neighbors_restored'] = final['neighbors_restored']
    result['neighbors_last8s_restored'] = all(r['neighbors_restored'] for r in result['observations'][-5:])
    result['camera_reenumerated'] = final['camera_present'] or any(r['camera_present'] for r in result['observations'])
    result['camera_present_at_end'] = final['camera_present']
    result['camera_last30s_present'] = all(r['camera_present'] and r['camera_alias_exists'] and r['camera_video_nodes']
                                        for r in result['observations'][-16:] + [final])
    guard_control('bind')
    need(driver_bound(), 'original final driver bookend changed')
    result['other_pci_and_network_identities_unchanged'] = True
    result['operation_completed'] = result['neighbors_restored'] and result['neighbors_last8s_restored'] and result['reset_method_unchanged'] and result['power_control_unchanged']
    need(result['operation_completed'], 'original neighbor or controller state not fully restored')

try:
    main()
except BaseException as exc:
    result['error'] = repr(exc)
finally:
    if unbind_attempted and not bind_attempted:
        try:
            bind_original_once()
        except BaseException as exc:
            result['recovery_error'] = repr(exc)
    result['finished_unix'] = time.time()
    result['elapsed_seconds'] = time.monotonic() - START
    if audit is not None:
        try:
            record('RESULT.json', result)
        except BaseException as exc:
            result['result_write_error'] = repr(exc)
    if '--apply' in sys.argv or 'error' in result:
        print(json.dumps(result, sort_keys=True), flush=True)
    for fd, _ in controls.values():
        os.close(fd)
    for fd in held.values():
        os.close(fd)
    if audit is not None:
        os.close(audit)
if 'error' in result or 'recovery_error' in result or 'result_write_error' in result:
    sys.exit(1)
