#!/usr/bin/python3
"""Local real-process regression for the cleanup-only finite tail.

Loads only named helpers, the original Child methods, and the gated Child.
The sole executable under test is /usr/bin/true. No storage or network effects.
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

owner_path, owner_sha, child_path, child_sha, output_path, expected_mode = sys.argv[1:]
owner_raw = pathlib.Path(owner_path).read_bytes()
child_raw = pathlib.Path(child_path).read_bytes()
assert hashlib.sha256(owner_raw).hexdigest() == owner_sha
assert hashlib.sha256(child_raw).hexdigest() == child_sha
assert expected_mode in ('before_fix', 'after_fix')
tree = ast.parse(owner_raw, filename=owner_path)
names = {'f9', 'sha', 'exact_write', 'remain', 'start_ticks', 'pid_ready', 'need', 'run'}
nodes = [node for node in tree.body
         if isinstance(node, ast.FunctionDef) and node.name in names]
assert {node.name for node in nodes} == names
nodes.append(next(node for node in tree.body
                  if isinstance(node, ast.ClassDef) and node.name == 'Child'))
scope = dict(globals())
exec(compile(ast.Module(body=nodes, type_ignores=[]), owner_path, 'exec'), scope)
exec(compile(child_raw, child_path, 'exec'), scope)
python = os.path.realpath(sys.executable)
held = []
for path in (python, '/usr/bin/true'):
    resolved = os.path.realpath(path)
    fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    held.append(({'path': path, 'resolved': resolved,
                  'f9': scope['f9'](os.fstat(fd))}, fd))
rows = []


def case(name, remaining, cleanup, expected_success):
    events = []
    scope.update(R={'commands': []}, CHILDREN=[], HELD=held, PYTHON_PATH=python,
                 RETIREMENT_RESERVE=1800, END=time.monotonic() + remaining,
                 CLEANING=False, emit=lambda kind, **fields: events.append(
                     {'kind': kind, **fields}),
                 space=lambda: os.statvfs('/tmp').f_frsize * os.statvfs('/tmp').f_bavail)
    before = len(os.listdir('/proc/self/fd'))
    failure = None
    result = None
    try:
        result = scope['run'](['/usr/bin/true'], timeout=3, cleanup=cleanup)
    except BaseException as error:
        failure = {'type': type(error).__name__, 'message': str(error)}
    finally:
        for child in scope['CHILDREN']:
            if not child.closed:
                if child.p.poll() is None or not child.retired():
                    child.terminate_owned_group()
                child.wait(10)
            for stream in (child.p.stdin, child.p.stdout, child.p.stderr):
                if stream is not None:
                    stream.close()
    after = len(os.listdir('/proc/self/fd'))
    assert before == after, (name, before, after)
    assert (failure is None) == expected_success, (name, failure)
    if expected_success:
        assert len(scope['CHILDREN']) == 1 and result[2]['exit_code'] == 0
        original = scope['CHILDREN'][0]
        assert original.closed and original.rec['pidfd_retired']
        assert original.rec['process_group_retired']
    else:
        assert scope['CHILDREN'] == [] and events == []
    assert scope['CLEANING'] is False, 'run leaked its cleanup mode to later work'
    rows.append({'name': name, 'passed': True, 'cleanup_argument': cleanup,
                 'original_remaining_seconds': remaining,
                 'expected_success': expected_success, 'failure': failure,
                 'fd_count_before': before, 'fd_count_after': after,
                 'original_children': [c.rec for c in scope['CHILDREN']],
                 'events': events, 'global_cleaning_restored': True})


try:
    case('ordinary_before_reserve', 2000, False, True)
    case('ordinary_refused_in_cleanup_tail', 100, False, False)
    case('cleanup_allowed_in_original_tail', 100, True, expected_mode == 'after_fix')
finally:
    for _, fd in held:
        os.close(fd)

result = {'schema': 'p4.storage-cleanup-tail-real-process-regression.v1',
          'owner_sha256': owner_sha, 'storage_child_sha256': child_sha,
          'comparison': expected_mode, 'cases': rows, 'passed': len(rows),
          'storage_actions': 0, 'network_actions': 0, 'remote_actions': 0,
          'production_or_full_wrapper_acceptance': False}
encoded = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
with pathlib.Path(output_path).open('xb') as output:
    output.write(encoded)
    output.flush()
    os.fsync(output.fileno())
print(json.dumps({'path': output_path, 'bytes': len(encoded),
                  'sha256': hashlib.sha256(encoded).hexdigest(),
                  'passed': len(rows), 'comparison': expected_mode,
                  'storage_actions': 0, 'network_actions': 0, 'remote_actions': 0}))
