"""Render both helper layers from the actual r9 receipt; execute neither layer.

Run only after original r9 termination/receipt review. All output is create-only
in this local recovery directory. The actual helper mutation remains a separate
single durable H invocation of the resulting driver, after review.
"""
from pathlib import Path
import ast
import hashlib
import json
import os
import re
import stat
import sys

R = Path(__file__).resolve().parent
T = R / 'candidate'
EXPECTED_ROOT = '3fe2bf2b0ff1133825ffc225aa0b53622889a7005d8c5685a9ceb39d3f9b62c4'
EXPECTED_DRIVER = '46738996519199d0adedd2b8969f2a14acb069dfef2942af7f32f0ed5ce2fb23'
W = '/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1'


def replace_assignment(body, name, value, require_none=False):
    matches = [n for n in ast.parse(body).body if isinstance(n, ast.Assign)
               and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
               and n.targets[0].id == name]
    assert len(matches) == 1
    node = matches[0]
    if require_none:
        assert ast.literal_eval(node.value) is None
    lines = body.splitlines(keepends=True)
    output = ''.join(lines[:node.lineno - 1]) + name + '=' + repr(value) + '\n' + ''.join(lines[node.end_lineno:])
    ast.parse(output)
    return output


def main():
    assert len(sys.argv) == 2, 'one actual original producer receipt path required'
    receipt_path = Path(sys.argv[1])
    receipt_raw = receipt_path.read_bytes()
    receipt = json.loads(receipt_raw)  # Python retains all original 64-bit integers.
    assert receipt['schema'] == 'p4.normal-producer-only-build-result.v1'
    assert receipt['package_release'] == 32 and receipt['exit_code'] == 0
    assert receipt['source_clean_after'] is True and receipt['source_head_unchanged'] is True
    assert receipt['build_success'] is True and receipt['source'] == W + '/source'
    assert set(receipt['help']) == {'complete-android17-r2-build', 'native-application-input-helper', 'native22-build-helper'}
    assert all(x['exit'] == 0 and x['required_flags'] is True for x in receipt['help'].values())
    producer = receipt['producer']
    assert producer['path'] == W + '/producer-r9/droidloom-update'
    binding = {k: receipt[k] for k in ('head', 'tree')}
    binding.update({k: producer[k] for k in ('bytes', 'sha256', 'node')})
    assert all(type(binding[k]) is str and re.fullmatch('[0-9a-f]{' + str(n) + '}', binding[k])
               for k, n in [('head', 40), ('tree', 40), ('sha256', 64)])
    assert type(binding['bytes']) is int and 0 < binding['bytes'] < 512 * 1024 * 1024
    assert isinstance(binding['node'], list) and len(binding['node']) == 9
    assert all(type(x) is int for x in binding['node'])
    assert binding['node'][2:7] == [stat.S_IFREG | 0o500, 1000, 1000, 1, binding['bytes']]
    root_raw, driver_raw = (T / 'helper-root-r32.py').read_bytes(), (T / 'helper-driver-r32.py').read_bytes()
    assert hashlib.sha256(root_raw).hexdigest() == EXPECTED_ROOT
    assert hashlib.sha256(driver_raw).hexdigest() == EXPECTED_DRIVER
    root = replace_assignment(root_raw.decode(), 'BINDING', binding, require_none=True)
    driver = replace_assignment(driver_raw.decode(), 'BINDING', binding, require_none=True)
    driver = replace_assignment(driver, 'ROOT_SCRIPT', root)
    embedded = next(ast.literal_eval(n.value) for n in ast.parse(driver).body if isinstance(n, ast.Assign)
                    and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == 'ROOT_SCRIPT')
    assert embedded.encode() == root.encode()
    destination = R / ('bound-helper-r32-' + binding['head'][:12])
    destination.mkdir(mode=0o700)  # Existing destination is never overwritten.
    rows = []
    for name, body in [('helper-root-r32.py', root), ('helper-driver-r32.py', driver)]:
        raw = body.encode()
        with (destination / name).open('xb') as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        rows.append({'path': str(destination / name), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()})
    result = {'schema': 'p4.actual-r32-helper-binding-render.v1', 'binding': binding,
              'actual_producer_receipt_path': str(receipt_path), 'actual_producer_receipt_sha256': hashlib.sha256(receipt_raw).hexdigest(),
              'embedded_root_exact_match': True, 'sources': rows, 'remote_operation_executed': False}
    with (destination / 'BINDING.json').open('x') as output:
        json.dump(result, output, indent=2)
        output.write('\n')
        output.flush()
        os.fsync(output.fileno())
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
