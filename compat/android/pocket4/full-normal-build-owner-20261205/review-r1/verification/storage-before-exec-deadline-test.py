#!/usr/bin/python3
"""Real original-child checks after actual time elapses before the exec gate.

Only /usr/bin/true and /usr/bin/mount --version are eligible test commands.
No filesystem mount, unmount, block-device, network or remote operation occurs.
"""
import ast
import hashlib
import json
import os
import pathlib
import select
import signal
import subprocess
import sys
import time
import traceback

root = pathlib.Path('/tmp/cc15097a39fc-boot-audit/full-volume-candidate')
pins = {
    'full_normal_volume_owner.py': 'ce32a2e7703b27ebaed9e0f2a3a4e44109443027c5cbd1c000d2e566fe2f9023',
    'storage_child_birth.py': '442c2d869848a6220e7b6c420ef5666e4939eb3fbfaf6fe920466a5ddc1d6b07',
    'native22_mount_effect.py': 'c5b57299222ee246c664ccb5b74fbe1311d8671e389a51500a00743ab300cc93',
}
raw = {name: (root / name).read_bytes() for name in pins}
for name, body in raw.items():
    assert hashlib.sha256(body).hexdigest() == pins[name], name
tree = ast.parse(raw['full_normal_volume_owner.py'])
names = {'f9', 'sha', 'exact_write', 'remain', 'start_ticks', 'pid_ready', 'need', 'run'}
nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in names]
assert {n.name for n in nodes} == names
for name in ('Child', 'ForkProcess'):
    nodes.append(next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name))
scope = dict(globals())
exec(compile(ast.Module(body=nodes, type_ignores=[]), str(root / 'full_normal_volume_owner.py'), 'exec'), scope)
for name in ('storage_child_birth.py', 'native22_mount_effect.py'):
    exec(compile(raw[name], str(root / name), 'exec'), scope)
python = os.path.realpath(sys.executable)
held = []
for path in (python, '/usr/bin/true', '/usr/bin/mount'):
    resolved = os.path.realpath(path)
    fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    held.append(({'path': path, 'resolved': resolved,
                  'f9': scope['f9'](os.fstat(fd))}, fd))
rows = []


def one(name, role, expire):
    events = []
    pauses = []
    scope.update(R={'commands': []}, CHILDREN=[], HELD=held, PYTHON_PATH=python,
                 RETIREMENT_RESERVE=1800, END=time.monotonic() + (1803 if role == 'effect' and expire else 2000),
                 CLEANING=False,
                 space=lambda: os.statvfs('/tmp').f_frsize * os.statvfs('/tmp').f_bavail)
    effect = scope['Native22MountEffect'](name) if role == 'effect' else None

    def emit(kind, **fields):
        events.append({'kind': kind, 'actual_monotonic': time.monotonic(), **fields})
        if expire and kind in ('STORAGE_CHILD_EXEC_INTENT', 'NATIVE22_EFFECT_EXEC_INTENT'):
            deadline = (scope['CHILDREN'][-1].rec['exec_deadline']
                        if role == 'storage' else effect.record['command_deadline'])
            before = time.monotonic()
            time.sleep(max(0, deadline - before) + 0.05)
            after = time.monotonic()
            assert after > deadline
            pauses.append({'deadline': deadline, 'before': before, 'after': after,
                           'actual_seconds': after - before})

    scope['emit'] = emit
    before_fds = len(os.listdir('/proc/self/fd'))
    failure = None
    try:
        if role == 'storage':
            scope['run'](['/usr/bin/true'], timeout=0.25)
        else:
            effect.run(['/usr/bin/mount', '--version'])
    except BaseException as error:
        failure = {'type': type(error).__name__, 'message': str(error)}
    finally:
        for child in scope['CHILDREN']:
            if not child.closed:
                if child.p.poll() is None or not child.retired():
                    child.terminate_owned_group()
                child.wait(10)
            for key in ('stdin', 'stdout', 'stderr'):
                stream = getattr(child.p, key, None)
                if stream is not None:
                    stream.close()
    after_fds = len(os.listdir('/proc/self/fd'))
    assert before_fds == after_fds, (name, before_fds, after_fds)
    assert scope['CLEANING'] is False
    assert len(scope['CHILDREN']) == 1
    child = scope['CHILDREN'][0]
    assert child.closed and child.rec['pidfd_retired'] and child.rec['process_group_retired']
    released = child.rec['storage_exec_gate_released'] if role == 'storage' else effect.exec_released
    if expire:
        assert failure and 'before exec release' in failure['message'], (name, failure)
        assert pauses and released is False
        assert child.rec['exit_code'] != 0
    else:
        assert failure is None and released is True and child.rec['exit_code'] == 0
        assert child.rec['stdout_bytes'] > 0
    rows.append({'name': name, 'passed': True, 'role': role,
                 'expected_expiry': expire, 'actual_exec_released': released,
                 'failure': failure, 'actual_real_time_pauses': pauses,
                 'original_child': child.rec, 'effect': effect.record if effect else None,
                 'fd_count_before': before_fds, 'fd_count_after': after_fds,
                 'global_cleaning_restored': True, 'events': events})


try:
    one('ordinary_effect_version_positive', 'effect', False)
    one('storage_absolute_command_end_before_x', 'storage', True)
    one('native_effect_original_end_before_x', 'effect', True)
finally:
    for _, fd in held:
        os.close(fd)

result = {'schema': 'p4.original-before-exec-real-deadline-regression.v1',
          'sources': pins, 'cases': rows, 'passed': len(rows),
          'storage_actions': 0, 'network_actions': 0, 'remote_actions': 0,
          'actual_test_commands': ['/usr/bin/true', '/usr/bin/mount --version'],
          'production_or_full_wrapper_acceptance': False}
target = pathlib.Path('/tmp/p4-storage-before-exec-deadline-r1-RESULT.json')
encoded = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
with target.open('xb') as output:
    output.write(encoded)
    output.flush()
    os.fsync(output.fileno())
print(json.dumps({'path': str(target), 'bytes': len(encoded),
                  'sha256': hashlib.sha256(encoded).hexdigest(), 'passed': len(rows),
                  'storage_actions': 0, 'network_actions': 0, 'remote_actions': 0}))
