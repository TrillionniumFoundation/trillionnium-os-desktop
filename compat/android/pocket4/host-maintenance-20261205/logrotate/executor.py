import ctypes
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import time

ROOT = Path('/var/lib/p4-logrotate-repair-cc15097a-20261205-r1')
OLD = Path('/etc/logrotate.d/cloud-init')
KEEP = Path('/etc/logrotate.d/cloud-init-base')
PIN = '3c7a69b73e00ac06bba19a793ddc4de167df1efe4f621171642a49932ac795c7'
MD5 = '1136c49642289d614837572cac18d9f6'
UNIT_PIN = 'cc5c35e740bce405c1177903f675e8beb471c2fba394732eaf8100e4e9a5e0fb'
TIMER_PIN = 'ba28702033efe64e93052900d3e0f4a30650395050224a6496e65511ce8d5b7b'
GLOBAL_PIN = 'fc0877189d2feacbfca441dfa4ddeffaebbd074635c48fbf1c70672e62954fe9'
BOOT = '35b00187-d384-4dc5-adbf-e74fa843b88c'
END = time.monotonic() + 65
FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C'}
PROPS = ('Id', 'LoadState', 'ActiveState', 'SubState', 'Result', 'MainPID', 'ControlPID', 'ExecMainPID', 'ExecMainCode', 'ExecMainStatus', 'ExecMainStartTimestampMonotonic', 'ExecMainExitTimestampMonotonic', 'InvocationID', 'FragmentPath', 'DropInPaths', 'Job', 'ControlGroup', 'ConditionResult')
FDS = []
CREATED = False
RECORD = {'schema': 'pocket4-obsolete-logrotate-conffile-retirement-v1', 'started_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'success': False, 'actions': []}

def require(value, message):
    if not value:
        raise RuntimeError(message)

def remaining():
    value = END - time.monotonic()
    require(value > 0, 'original_operation_deadline_expired')
    return value

def f9(fd):
    s = os.fstat(fd)
    return {k: getattr(s, k) for k in FIELDS}

def protected_parents(path):
    for p in reversed(path.parents):
        s = p.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and s.st_gid == 0 and not (s.st_mode & 0o022), 'unprotected_parent:' + str(p))

def capture(path, sha):
    protected_parents(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    FDS.append(fd)
    a = f9(fd)
    require(stat.S_ISREG(a['st_mode']) and a['st_uid'] == a['st_gid'] == 0 and a['st_nlink'] == 1 and not (a['st_mode'] & 0o022), 'unprotected_file:' + str(path))
    require(a['st_size'] < 65536, 'unexpected_file_size')
    b = os.pread(fd, a['st_size'] + 1, 0)
    require(f9(fd) == a and len(b) == a['st_size'] and hashlib.sha256(b).hexdigest() == sha, 'changed_source:' + str(path))
    require({k: getattr(path.lstat(), k) for k in FIELDS} == a, 'named_file_changed:' + str(path))
    return {'path': str(path), 'fd': fd, 'f9': a, 'sha256': sha, 'content': b.decode()}

def unchanged(item):
    require(f9(item['fd']) == item['f9'], 'retained_file_changed:' + item['path'])
    s = Path(item['path']).lstat()
    require({k: getattr(s, k) for k in FIELDS} == item['f9'], 'named_file_changed:' + item['path'])
    require(hashlib.sha256(os.pread(item['fd'], item['f9']['st_size'] + 1, 0)).hexdigest() == item['sha256'], 'body_changed:' + item['path'])

def run(args, limit=8):
    require(remaining() > 2, 'insufficient_command_retirement_and_receipt_reserve')
    p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=ENV)
    try:
        out, err = p.communicate(timeout=min(limit, remaining() - 2))
    except BaseException:
        # Close inherited pipe readers first; a descendant retaining a write end
        # must not make timeout retirement block inside communicate().
        p.stdout.close()
        p.stderr.close()
        if p.poll() is None:
            p.kill()
        try:
            p.wait(timeout=min(1.25, max(0.01, END - time.monotonic())))
            reaped = True
        except subprocess.TimeoutExpired:
            reaped = False
        RECORD['interrupted_command'] = {'argv': args, 'owned_child_pid': p.pid, 'original_child_reaped': reaped, 'effect_outcome_may_be_unknown': True}
        raise
    return {'argv': args, 'exit_code': p.returncode, 'stdout': out, 'stderr': err}

def state():
    r = run(['/usr/bin/systemctl', 'show', '--no-pager', '--property=' + ','.join(PROPS), 'logrotate.service'])
    require(r['exit_code'] == 0 and not r['stderr'], 'service_state_unavailable')
    return dict(x.split('=', 1) for x in r['stdout'].splitlines() if '=' in x)

def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def save(name, value):
    data = (json.dumps(value, indent=2, ensure_ascii=False) + '\n').encode()
    target = ROOT / name
    temp = ROOT / (name + '.incoming')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as out:
            out.write(data)
            out.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temp, target)
    sync_dir(ROOT)

def main():
    global CREATED
    require(os.getuid() == 0 and sys_isolated(), 'root_isolated_python_required')
    require(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == BOOT, 'boot_changed')
    old = capture(OLD, PIN)
    keep = capture(KEEP, PIN)
    global_config = capture(Path('/etc/logrotate.conf'), GLOBAL_PIN)
    unit = capture(Path('/usr/lib/systemd/system/logrotate.service'), UNIT_PIN)
    timer = capture(Path('/usr/lib/systemd/system/logrotate.timer'), TIMER_PIN)
    require(old['content'] == keep['content'] and hashlib.md5(old['content'].encode()).hexdigest() == MD5, 'obsolete_is_not_stock_duplicate')
    locks = []
    for name in ['/var/lib/dpkg/lock-frontend', '/var/lib/dpkg/lock']:
        protected_parents(Path(name))
        fd = os.open(name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        FDS.append(fd)
        s = f9(fd)
        require(stat.S_ISREG(s['st_mode']) and s['st_uid'] == s['st_gid'] == 0 and s['st_nlink'] == 1, 'invalid_package_lock')
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        locks.append(fd)
    old_pkg = run(['/usr/bin/dpkg-query', '-W', '-f=${db:Status-Abbrev}\n${Version}\n${Conffiles}\n', 'cloud-init'])
    keep_pkg = run(['/usr/bin/dpkg-query', '-W', '-f=${db:Status-Abbrev}\n${Version}\n${Conffiles}\n', 'cloud-init-base'])
    require(old_pkg['exit_code'] == keep_pkg['exit_code'] == 0 and not old_pkg['stderr'] and not keep_pkg['stderr'], 'package_status_failed')
    require(old_pkg['stdout'].splitlines()[0] == keep_pkg['stdout'].splitlines()[0] == 'ii ', 'package_not_installed')
    require(old_pkg['stdout'].splitlines()[1] == keep_pkg['stdout'].splitlines()[1] == '26.2-0ubuntu1~26.04.2', 'package_generation_changed')
    require(' /etc/logrotate.d/cloud-init ' + MD5 + ' obsolete' in old_pkg['stdout'].splitlines(), 'old_conffile_not_obsolete')
    require(' /etc/logrotate.d/cloud-init-base ' + MD5 in keep_pkg['stdout'].splitlines(), 'current_conffile_not_owned')
    before = state()
    require(before['Id'] == 'logrotate.service' and before['LoadState'] == 'loaded' and before['ActiveState'] == before['SubState'] == 'failed', 'unexpected_original_service_state')
    require(before['MainPID'] == before['ControlPID'] == '0' and before['Job'] == before['ControlGroup'] == before['DropInPaths'] == '', 'service_busy_or_changed')
    require(before['InvocationID'] == '9d2df8ac2ccc40ff9bdf4b5904233503', 'service_generation_changed')
    protected_parents(ROOT)
    require(ROOT.parent.stat().st_dev == old['f9']['st_dev'], 'audit_not_same_filesystem')
    ROOT.mkdir(mode=0o700)
    CREATED = True
    sync_dir(ROOT.parent)
    RECORD.update(boot=BOOT, inputs={x['path']: {k: v for k, v in x.items() if k != 'fd'} for x in [old, keep, global_config, unit, timer]}, package_evidence={'obsolete': old_pkg, 'current': keep_pkg}, service_before=before)
    save('INTENT.json', RECORD)
    for x in [old, keep, global_config, unit, timer]:
        unchanged(x)
    require(state() == before, 'service_changed_before_retirement')
    action = {'effect': 'rename_obsolete_conffile_noreplace', 'source': str(OLD), 'destination': str(ROOT / 'cloud-init.obsolete'), 'attempted': True, 'completed': False}
    RECORD['actions'].append(action)
    save('PROGRESS.json', RECORD)
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    require(rename(-100, os.fsencode(OLD), -100, os.fsencode(ROOT / 'cloud-init.obsolete'), 1) == 0, 'rename_noreplace_failed_errno:' + str(ctypes.get_errno()))
    sync_dir(OLD.parent)
    sync_dir(ROOT)
    moved = (ROOT / 'cloud-init.obsolete').lstat()
    require(moved.st_dev == old['f9']['st_dev'] and moved.st_ino == old['f9']['st_ino'] and moved.st_nlink == 1 and not os.path.lexists(OLD), 'retired_original_identity_mismatch')
    require(hashlib.sha256((ROOT / 'cloud-init.obsolete').read_bytes()).hexdigest() == PIN, 'retired_body_changed')
    action['completed'] = True
    action['retired_f9'] = {k: getattr(moved, k) for k in FIELDS}
    action['original_inode_preserved'] = True
    action['rename_may_change_ctime'] = True
    save('PROGRESS.json', RECORD)
    RECORD['debug_after'] = run(['/usr/sbin/logrotate', '--debug', '/etc/logrotate.conf'], 12)
    require(RECORD['debug_after']['exit_code'] == 0, 'remaining_logrotate_configuration_error')
    for x in [keep, global_config, unit, timer]:
        unchanged(x)
    for fd in locks:
        fcntl.lockf(fd, fcntl.LOCK_UN)
    require(state() == before, 'service_changed_before_single_start')
    start_us = time.monotonic_ns() // 1000
    action = {'effect': 'start_existing_logrotate_service_once', 'attempted': True, 'completed': False, 'start_monotonic_us': start_us}
    RECORD['actions'].append(action)
    save('PROGRESS.json', RECORD)
    RECORD['start_command'] = run(['/usr/bin/systemctl', 'start', '--no-block', 'logrotate.service'])
    require(RECORD['start_command']['exit_code'] == 0 and not RECORD['start_command']['stderr'], 'single_start_result_uncertain')
    observed = None
    while remaining() > 4:
        observed = state()
        new_interval = int(observed['ExecMainStartTimestampMonotonic']) >= start_us and int(observed['ExecMainExitTimestampMonotonic']) >= int(observed['ExecMainStartTimestampMonotonic'])
        if new_interval and observed['MainPID'] == observed['ControlPID'] == '0' and not observed['Job'] and observed['ActiveState'] in ('inactive', 'failed'):
            break
        time.sleep(min(0.2, remaining()))
    RECORD['service_after'] = observed
    require(observed and (not observed['InvocationID'] or observed['InvocationID'] != before['InvocationID']), 'old_execution_still_selected')
    require(int(observed['ExecMainStartTimestampMonotonic']) >= start_us and int(observed['ExecMainExitTimestampMonotonic']) >= int(observed['ExecMainStartTimestampMonotonic']), 'new_execution_interval_not_observed')
    require(observed['Result'] == 'success' and observed['ExecMainCode'] == '1' and observed['ExecMainStatus'] == '0' and observed['ActiveState'] == 'inactive' and observed['SubState'] == 'dead' and observed['ConditionResult'] == 'yes', 'service_execution_not_successful')
    action['completed'] = True
    for x in [keep, global_config, unit, timer]:
        unchanged(x)
    require(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == BOOT, 'boot_changed_after')
    RECORD['timer_after'] = run(['/usr/bin/systemctl', 'show', '--no-pager', '--property=Id,ActiveState,SubState,UnitFileState', 'logrotate.timer'])
    require(RECORD['timer_after']['exit_code'] == 0 and 'ActiveState=active\n' in RECORD['timer_after']['stdout'] and 'UnitFileState=enabled\n' in RECORD['timer_after']['stdout'], 'original_timer_not_enabled_active')
    if not observed['InvocationID'] and END - time.monotonic() > 6:
        journal = run(['/usr/bin/journalctl', '--no-pager', '-u', 'logrotate.service', '-n', '25', '-o', 'json'], 4)
        RECORD['journal_read_exit_code'] = journal['exit_code']
        RECORD['journal_read_stderr'] = journal['stderr']
        if journal['exit_code'] == 0:
            RECORD['new_execution_journal'] = [j for line in journal['stdout'].splitlines() if line and (j := json.loads(line)) and int(j.get('__MONOTONIC_TIMESTAMP', '0')) >= start_us]
    RECORD.update(success=True, current_config_and_units_unchanged=True, force_rotation=False, timer_enablement_changed=False, obsolete_original_retained_in_private_audit=True)

def sys_isolated():
    import sys
    return bool(sys.flags.isolated and sys.flags.ignore_environment and sys.flags.no_user_site)

try:
    main()
except BaseException as error:
    RECORD['failure'] = type(error).__name__ + ': ' + str(error)
    raise
finally:
    RECORD['finished_utc'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    if CREATED:
        save('RESULT.json', RECORD)
    for fd in reversed(FDS):
        os.close(fd)
    print(json.dumps({'success': RECORD['success'], 'root': str(ROOT), 'actions': RECORD['actions'], 'failure': RECORD.get('failure'), 'service_after': RECORD.get('service_after')}, ensure_ascii=False), flush=True)
