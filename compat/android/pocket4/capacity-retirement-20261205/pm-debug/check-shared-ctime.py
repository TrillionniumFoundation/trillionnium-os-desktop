"""Two real local hardlink cases for the new unlink ledger, never a device test."""
from pathlib import Path
import ast
import collections
import hashlib
import json
import os
import stat
import tempfile
import time

BASE = Path(__file__).resolve().parent
ORIGINAL = BASE.parent / 'p4-exact-ten-cargo-cleanup-r1.py'
MODIFIED = BASE / 'bounded-unlink-shared-ctime.py'
raw = ORIGINAL.read_bytes()
assert hashlib.sha256(raw).hexdigest() == 'd76f1b22891bd1c0f1be9070f71ab7cee0cc06ee65fc1b3d66052cfcb88b64d6'
text = raw.decode()
definitions = {node.name: ast.get_source_segment(text, node)
               for node in ast.parse(text).body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
namespace = {'os': os, 'stat': stat, 'time': time, 'collections': collections,
             'END': time.monotonic() + 20, 'MAX_NODES': 100,
             'FLAGS': os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC}
for name in ['Refuse', 'need', 'before', 'snapshot', 'relative_dir', 'inventory']:
    exec(compile(definitions[name], '<original-r1-' + name + '>', 'exec'), namespace)
modified = MODIFIED.read_bytes()
exec(compile(modified, str(MODIFIED), 'exec'), namespace)
results = []


def fds():
    return len(os.listdir('/proc/self/fd'))


def fixture(directory):
    first = directory / 'a'
    first.write_bytes(b'actual shared inode\n')
    os.link(first, directory / 'b')
    fd = os.open(directory, namespace['FLAGS'])
    nodes = namespace['inventory'](fd)
    assert nodes['a']['i'] == nodes['b']['i'] and nodes['a']['n'] == nodes['b']['n'] == 2
    return fd, nodes


before_fds = fds()
with tempfile.TemporaryDirectory(prefix='p4-pm-hardlink-positive-', dir=BASE) as tmp:
    directory = Path(tmp)
    root, nodes = fixture(directory)
    try:
        removed = namespace['bounded_unlink'](root, nodes, lambda _: None)
        assert removed == 2 and os.listdir(root) == []
        results.append({'name': 'two_internal_links_use_observed_owned_ctime', 'passed': True,
                        'original_inode': nodes['a']['i'], 'original_nlink': 2,
                        'removed_links': removed, 'remaining_names': []})
    finally:
        os.close(root)
assert fds() == before_fds

before_fds = fds()
with tempfile.TemporaryDirectory(prefix='p4-pm-hardlink-negative-', dir=BASE) as tmp:
    directory = Path(tmp)
    root, nodes = fixture(directory)
    original_relative_dir = namespace['relative_dir']
    calls = [0]
    intervention = {}

    def before_second_link(rootfd, relative):
        calls[0] += 1
        if calls[0] == 2:
            old = os.stat('a', dir_fd=rootfd, follow_symlinks=False)
            assert old.st_nlink == 1 and not (directory / 'b').exists()
            time.sleep(.002)
            # Actual metadata mutation after the first unlink was accounted:
            # preserve bytes/mtime/nlink while changing the real inode ctime.
            os.utime('a', ns=(old.st_atime_ns, old.st_mtime_ns), dir_fd=rootfd, follow_symlinks=False)
            new = os.stat('a', dir_fd=rootfd, follow_symlinks=False)
            assert new.st_ctime_ns != old.st_ctime_ns
            assert (new.st_dev, new.st_ino, new.st_nlink, new.st_size, new.st_mtime_ns) == \
                   (old.st_dev, old.st_ino, old.st_nlink, old.st_size, old.st_mtime_ns)
            intervention.update({'before_ctime_ns': old.st_ctime_ns, 'after_ctime_ns': new.st_ctime_ns})
        return original_relative_dir(rootfd, relative)

    namespace['relative_dir'] = before_second_link
    error = None
    try:
        namespace['bounded_unlink'](root, nodes, lambda _: None)
    except namespace['Refuse'] as exc:
        error = str(exc)
    finally:
        namespace['relative_dir'] = original_relative_dir
        os.close(root)
    assert error == 'member ctime differs from owned unlink ledger: a'
    assert (directory / 'a').read_bytes() == b'actual shared inode\n'
    assert not (directory / 'b').exists() and (directory / 'a').stat().st_nlink == 1
    results.append({'name': 'outside_ctime_change_before_second_link_is_refused', 'passed': True,
                    'original_inode': nodes['a']['i'], 'error': error,
                    'first_link_removed': True, 'second_link_preserved': True,
                    'actual_intervention': intervention})
assert fds() == before_fds

result = {'schema': 'p4.pm-debug-shared-ctime-local-check.v1',
          'original_source_sha256': hashlib.sha256(raw).hexdigest(),
          'new_function_bytes': len(modified), 'new_function_sha256': hashlib.sha256(modified).hexdigest(),
          'cases': results, 'passed': True, 'fd_leaks': False,
          'remote_effects': 0, 'production_admission_or_qualification_claimed': False,
          'completed_wall_ns': time.time_ns()}
body = (json.dumps(result, indent=2) + '\n').encode()
with (BASE / 'SHARED-CTIME-TEST-RESULT.json').open('xb') as stream:
    stream.write(body)
print(json.dumps({'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest(), 'result': result}, indent=2))
