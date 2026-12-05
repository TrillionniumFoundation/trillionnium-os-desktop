"""Read actual completed R4 public originals; never start or qualify a build.

Run only after the existing native controller and namespace parent are done.
The actual transfer sender independently reopens and verifies all originals.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import time

ROOT = Path('/data/p4-webview159-native-952b-20261201-r1')
SCOPE = ROOT / 'native-15958-gn-continuation-cc15097a-20261205-r4'
UNIT = 'p4-webview15958-gn-continuation-cc15097a-desktop-20261205-r4.service'
BOOT = '8c55b477-233a-4771-995a-6f666f6299b3'
ORIGIN = {'scope': str(SCOPE), 'unit': UNIT,
          'invocation_id': '11c83627c23c44e6a74adea5528c5faf',
          'parent_pid': 1325266, 'parent_start_ticks': 182759175,
          'worker_pid': 1330247, 'worker_start_ticks': 182765573}
BUILD = ROOT / 'source/checkout/src/out/Pocket4WebView159-20261201-r6'
LICENSE = BUILD / 'release-licenses-15958-f39d-corrected-root-r1'
GN = ROOT / 'native-15958-gn-continuation-f39d-20261204-r8'
PUBLIC = {
    'apk': (BUILD / 'apks/SystemWebView6432.apk', 512*1024**2),
    'native_result': (SCOPE / 'RESULT.json', 16*1024**2),
    'parent_result': (SCOPE / 'NAMESPACE-PARENT-RESULT.json', 2*1024**2),
    'parent_ready': (SCOPE / 'NAMESPACE-PARENT-READY.json', 2*1024**2),
    'prepared': (SCOPE / 'PREPARED.json', 2*1024**2),
    'launch': (SCOPE / 'LAUNCH-ACTUAL.json', 16*1024**2),
    'configuration': (GN / 'NORMAL-GN-RECONFIGURATION.json', 64*1024**2),
    'coverage': (LICENSE / 'COVERAGE.json', 64*1024**2),
    'capture': (LICENSE / 'GN-CAPTURE.json', 64*1024**2),
    'graph': (GN / 'output/normal-target-license-ninja-inputs-15958.stdout', 64*1024**2),
    'NOTICE': (LICENSE / 'NOTICE', 64*1024**2),
    'LICENSE.csv': (LICENSE / 'LICENSE.csv', 64*1024**2),
    'LICENSE.spdx': (LICENSE / 'LICENSE.spdx', 64*1024**2),
}


def need(value, message):
    if not value:
        raise RuntimeError(message)


def f9(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns]


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'duplicate public field')
        result[key] = value
    return result


held = []


def capture(path, maximum, system=False):
    path = Path(path)
    need(path.resolve(strict=True) == path, 'public input path is aliased')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = f9(os.fstat(fd))
        need(stat.S_ISREG(before[2]) and before[5] == 1 and not before[2] & 0o022
             and before[3:5] == ([0, 0] if system else [1000, 1000])
             and 0 < before[6] <= maximum, 'public original metadata differs')
        h = hashlib.sha256()
        offset = 0
        while offset < before[6]:
            chunk = os.pread(fd, min(1024**2, before[6]-offset), offset)
            need(chunk, 'public original shortened')
            h.update(chunk)
            offset += len(chunk)
        need(not os.pread(fd, 1, offset)
             and before == f9(os.fstat(fd)) == f9(path.lstat()), 'public original full bookends differ')
        row = {'path': str(path), 'bytes': offset, 'sha256': h.hexdigest(), 'f9': before}
        held.append((fd, path, row))
        return row, fd
    except BaseException:
        os.close(fd)
        raise


def document(fd, pin):
    return json.loads(os.pread(fd, pin['bytes']+1, 0), object_pairs_hook=unique)


def retired_originals():
    need(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == BOOT,
         'original desktop boot changed')
    for prefix in ('parent', 'worker'):
        pid, birth = ORIGIN[prefix+'_pid'], ORIGIN[prefix+'_start_ticks']
        try:
            raw = Path('/proc', str(pid), 'stat').read_text(encoding='utf-8', errors='surrogateescape')
        except FileNotFoundError:
            continue
        fields = raw[raw.rfind(')')+2:].split()
        need(int(fields[19]) != birth, 'the actual original native actor still exists')
    need(not os.path.lexists('/sys/fs/cgroup/system.slice/'+UNIT),
         'the original private native cgroup still exists')


def same_body(saved, current):
    need(all(saved.get(k) == current[k] for k in ('path', 'bytes', 'sha256')),
         'actual native source pin differs')
    if 'f9' in saved:
        need(saved['f9'] == current['f9'], 'actual original source F9 differs')


def main():
    need(os.getresuid() == os.getresgid() == (1000, 1000, 1000)
         and socket.gethostname() == 'qian-qi', 'actual desktop identity differs')
    retired_originals()
    sources = {}
    docs = {}
    # Native completion and the original creating parent's final result are
    # required before the large APK is read. This observation grants no owner.
    for role in ('native_result', 'parent_result', 'parent_ready', 'prepared', 'launch'):
        pin, fd = capture(*PUBLIC[role])
        sources[role] = pin
        docs[role] = document(fd, pin)
    native, parent = docs['native_result'], docs['parent_result']
    need(native.get('schema') == 'p4.webview15958-normal-overlay-native-build-result.v1'
         and native.get('source_commit') == 'dddaafb376caed960222ec039fe068737c3bb2db'
         and native.get('source_tree') == '49d5c543bc9c7392f7beec4a80ff158e53b2d7a2',
         'actual native result source differs')
    for key in ('success', 'native_apk_compiled', 'normal_gclient_sync_completed',
                'normal_gclient_runhooks_completed', 'normal_gn_generation_completed',
                'strict_normal_target_license_audit_and_generation_completed',
                'source_full_sha256_and_f9_bookends_equal'):
        need(native.get(key) is True, 'actual native completion gate missing: '+key)
    need(parent.get('schema') == 'p4.webview15958-live-namespace-parent-result.v1'
         and parent.get('exit_code') == 0 and parent.get('signals') == []
         and parent.get('original_child_pid') == ORIGIN['worker_pid']
         and parent.get('original_child_start_ticks') == ORIGIN['worker_start_ticks'],
         'actual original creating parent did not retire with zero')
    for key in ('actual_original_child_pidfd_terminal_and_reaped',
                'private_cgroup_other_members_absent', 'parent_namespace_fd_bookends_equal',
                'child_namespace_fd_bookends_equal',
                'parent_namespace_fd_held_through_original_child_exit',
                'retained_source_originals_held_through_actual_subtree_retirement'):
        need(parent.get(key) is True, 'actual native retirement gate missing: '+key)
    for role in PUBLIC:
        if role not in sources:
            sources[role], _ = capture(*PUBLIC[role])
    for role, key in (('apk', 'apk'), ('prepared', 'prepared'), ('launch', 'launch')):
        pin = native[key]
        if role in ('prepared', 'launch'):
            # The actual native schema stores hold(BASE/fixed_name) without path.
            # Bind only these two exact roles to the fixed PUBLIC path; retain
            # the original full bytes/SHA/F9 comparison and reject another shape.
            need(type(pin) is dict
                 and set(pin) == {'bytes', 'sha256', 'f9', 'symlink'}
                 and pin['symlink'] is False, 'actual native fixed-role pin shape differs')
            pin = {'path': str(PUBLIC[role][0]), **pin}
        same_body(pin, sources[role])
    completed = docs['prepared']['completed_gn_and_license_inputs']
    for role in ('configuration', 'coverage', 'capture', 'graph'):
        same_body(completed[role], sources[role])
    need(docs['prepared']['normal_license_output'] == str(LICENSE), 'original license tree differs')
    interpreter, _ = capture('/usr/bin/python3.12', 16*1024**2, system=True)
    need(interpreter['bytes'] == 8025024
         and interpreter['sha256'] == '6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410',
         'actual sender interpreter differs')
    launcher_path = Path('/usr/bin/python3')
    launcher_stamp = f9(launcher_path.lstat())
    need(stat.S_ISLNK(launcher_stamp[2]) and launcher_stamp[3:6] == [0, 0, 1]
         and os.readlink(launcher_path) == 'python3.12', 'actual sender launcher differs')
    allowed = sorted(os.sched_getaffinity(0))
    need(allowed and all(0 <= cpu < 48 for cpu in allowed), 'actual desktop CPU roster differs')
    sender = {'boot_id': BOOT, 'hostname': socket.gethostname(), 'uid': 1000, 'gid': 1000,
              'python': interpreter,
              'launcher': {'path': str(launcher_path), 'target': 'python3.12', 'f9': launcher_stamp},
              'cpu': allowed[0]}
    for fd, path, pin in held:
        need(f9(os.fstat(fd)) == f9(path.lstat()) == pin['f9'], 'public original final name/FD changed')
        h = hashlib.sha256()
        at = 0
        while at < pin['bytes']:
            block = os.pread(fd, min(1024**2, pin['bytes']-at), at)
            need(block, 'public final body shortened')
            h.update(block)
            at += len(block)
        need(not os.pread(fd, 1, at) and h.hexdigest() == pin['sha256']
             and f9(os.fstat(fd)) == f9(path.lstat()) == pin['f9'], 'public original final whole bytes differ')
    need(f9(launcher_path.lstat()) == launcher_stamp and os.readlink(launcher_path) == 'python3.12',
         'actual sender launcher changed during observation')
    retired_originals()
    return {'schema': 'p4.webview15958.completed-public-input-observation.cc15097a.r2',
            'success': True, 'native_origin': ORIGIN, 'sender': sender, 'sources': sources,
            'observed_utc': time.time(), 'actual_original_native_actors_and_cgroup_absent': True,
            'all_observed_whole_file_f9_bookends_equal': True,
            'live_native_owner_reconstructed': False, 'signature_qualification_granted': False,
            'transfer_executed': False, 'runtime_qualified': False, 'production_ready': False}


if __name__ == '__main__':
    try:
        print(json.dumps(main(), sort_keys=True), flush=True)
    finally:
        for fd, _, _ in held:
            os.close(fd)
