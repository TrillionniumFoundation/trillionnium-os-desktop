#!/usr/bin/env python3
"""Prepare non-launchable review templates from already read original evidence.

No remote access, executable invocation, private-key body access or storage
effect occurs. Only explicit real pins are copied; missing material is listed.
"""
import hashlib
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
CACHE = HERE.parent / 'build-volume-existing'
OLD = pathlib.Path('/tmp/p4-existing-build-volume-latest')
W = '/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1'
RUN_ID = 'p4-full-normal-volume-cc15097a-20261205-r1'
MOUNT = '/run/' + RUN_ID + '/mnt'
DIGEST = '64186adabe82af35ea05fd0aaa652673a6174545aa14ca3fbb6206b93abd2e42'


def read(path):
    return json.loads(path.read_bytes())


def save(name, value):
    body = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    (HERE / name).write_bytes(body)
    return {'path': str(HERE / name), 'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest()}


def ordinary_pin(row):
    return {key: row[key] for key in ('path', 'resolved', 'f9', 'sha256')}


def native_order_to_owner(value):
    # Native preflight: dev,ino,mode,uid,gid,nlink,size,mtime,ctime.
    # This r11-derived owner: dev,ino,mode,nlink,uid,gid,size,mtime,ctime.
    return value[:3] + [value[5], value[3], value[4]] + value[6:]


def main():
    prior_inputs = read(OLD / 'r11-INPUTS.json')
    prior_result = read(OLD / 'r11-RESULT.json')
    original = read(HERE.parent / 'p4-full-volume-candidate-readonly-inputs-r1.json')
    small = read(CACHE / 'CURRENT-SMALL-INPUTS-r1.json')
    current = read(CACHE / 'CURRENT-AI-TOOL-PINS-r1.json')
    lock = read(CACHE / 'NATIVE22-ORIGINAL-INPUTS-PREFLIGHT-r1.json')
    release = read(HERE / 'RELEASE-CHECKPOINT.json')
    assert release['head'] == small['source_head'] and small['source_status'] == ''
    assert all(row['equal_r11_pin'] for row in current['ai395_tools'] + current['route_metadata'])
    assert all(row['root_no_nonroot_write'] for row in small['ancestors'])
    assert small['ancestors'][-1]['names'] == []
    native = []
    old_by_path = {row['path']: row for row in lock['files']}
    for row in original['native22_named_inputs']:
        old = old_by_path[row['path']]
        assert row['f9'] == old['f9'] and not row['under_proposed_bind']
        native.append({'path': row['path'], 'resolved': row['path'],
                       'f9': native_order_to_owner(row['f9']), 'sha256': old['sha256']})
    for row in small['patches']:
        assert row['same_body_as_original_lock']
        native.append(ordinary_pin(row))
    assert len(native) == len({row['path'] for row in native}) == 52
    helper_path = '/usr/libexec/droidloom-build-inputs/apps41/' + DIGEST + '/droidloom-update'
    programs = {row['path']: row for row in small['program_metadata']}
    producer = dict(programs[release['producer']['path']], sha256=release['producer']['sha256'])
    helper = dict(programs[helper_path], sha256=release['producer']['sha256'])
    producer = ordinary_pin(producer)
    helper = ordinary_pin(helper)
    pins = {row['path']: ordinary_pin(row) for row in current['programs']}
    workspace = MOUNT + '/full-normal-product-r1'
    budget = {'unit_cpus': list(range(24, 32)), 'build_cpus': list(range(25, 32)),
              'controller_cpu': 24, 'jobs': 4, 'memory_max_bytes': 64 * 1024**3,
              'tasks_max': 16384, 'reviewed_for_launch': False,
              'observed_memory': current['memory'],
              'observed_ai_free_bytes': current['ai_free_bytes'],
              'note': 'Proposed finite budget, not a RAM reservation or a throughput claim. Reconcile current host load and 16GiB MemAvailable guard before authorizing full build.'}
    build = {
        'schema': 'p4.current-full-normal-existing-volume-build.v1',
        'inputs_ready': False,
        'pending_inputs': [
            'real signed native WebView exact ten original files and materializer terminal result',
            'app-owned clean successor containing real tracked WebView SOURCE.json',
            'same-successor actual producer and canonical root helper pins',
            'reviewed fresh CPU/RAM budget and current original pin bookends'],
        'source_head': release['head'], 'source_tree': release['tree'],
        'package_release': release['package_release'],
        'repository': release['repository'],
        'aosp': '/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-aosp-isolation-r1/source',
        'engine': '/home/qq/work/p4-vendor-source-fix-20261118-162b-r1/teto-engine-source-r1',
        'linux_board': release['repository'] + '/android/framework/droidloom-readiness/board-policy/pocket4-linux-board.cil',
        'rust_toolchain': '/home/qq/.rustup/toolchains/1.93.0-x86_64-unknown-linux-gnu',
        'ubuntu_apparmor_archive': W + '/inputs/ubuntu-apparmor.profiles',
        'working_communication_fixtures': None, 'working_readonly_fixtures': None,
        'unbound_business_qualification': ['communication endpoints/explicit actions', 'real readonly account selections'],
        'publish_pocket4': True, 'normal_seconds': 86400,
        'nofile': 1048576, 'free_floor_bytes': 128 * 1024**3,
        'workspace_name': 'full-normal-product-r1', 'workspace_path': workspace,
        'work': workspace + '/work', 'out': workspace + '/out', 'tmp': workspace + '/tmp',
        'native22_fresh_name': 'full-normal-native22-r1',
        'native22_original_base_f9': small['ancestors'][-1]['f9'],
        'native22_original_parent_chain': small['ancestors'][:-1],
        'native22_original_inputs': native,
        'producer': producer, 'native22_helper': helper,
        'webview_originals': [],
        'closed_public_inputs': [
            {'role': 'ubuntu_apparmor', 'pin': pins[W + '/inputs/ubuntu-apparmor.profiles']},
            {'role': 'linux_board', 'pin': pins[release['repository'] + '/android/framework/droidloom-readiness/board-policy/pocket4-linux-board.cil']},
            {'role': 'current_producer_receipt', 'pin': pins[release['producer_receipt_path']]}],
        'environment': {
            'PATH': '/home/qq/.rustup/toolchains/1.93.0-x86_64-unknown-linux-gnu/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
            'RUSTC': '/home/qq/.rustup/toolchains/1.93.0-x86_64-unknown-linux-gnu/bin/rustc',
            'RUSTDOC': '/home/qq/.rustup/toolchains/1.93.0-x86_64-unknown-linux-gnu/bin/rustdoc',
            'RUSTFLAGS': '-C target-feature=-crt-static', 'HOME': '/home/qq',
            'USER': 'qq', 'LOGNAME': 'qq', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8',
            'TMPDIR': workspace + '/tmp'},
        **{key: budget[key] for key in ('unit_cpus', 'build_cpus', 'controller_cpu', 'jobs',
                                      'memory_max_bytes', 'tasks_max')},
    }
    argv = [producer['path'], '--source', build['repository'], '-j', str(build['jobs']),
            'complete-android17-r2-build']
    for flag, field in (('--aosp', 'aosp'), ('--engine', 'engine'), ('--work', 'work'),
                        ('--out', 'out'), ('--linux-board', 'linux_board'),
                        ('--rust-toolchain', 'rust_toolchain'),
                        ('--ubuntu-apparmor-archive', 'ubuntu_apparmor_archive')):
        argv += [flag, build[field]]
    build['argv'] = argv + ['--publish-pocket4']
    predecessor = original['prior_parent_original']
    predecessor_pin = {'path': predecessor['path'], 'resolved': predecessor['path'],
                       'f9': native_order_to_owner(predecessor['f9']),
                       'sha256': predecessor['sha256']}
    inputs = {key: prior_inputs[key] for key in (
        'pocket4_boot_id', 'pocket4_kernel', 'pocket4_machine_id_sha256', 'pocket4_tools',
        'qemu_nbd_pin', 'original_fixed_route', 'nbd_timeout_header_lines')}
    inputs.update(schema='p4-current-full-normal-volume-inputs.v1',
                  completed_predecessor=predecessor_pin,
                  ai395_tools=[ordinary_pin(row) for row in current['ai395_tools']],
                  ai395_boot_id=current['ai395_boot_id'], ai395_kernel=current['ai395_kernel'],
                  ai395_machine_id_sha256=current['ai395_machine_id_sha256'])
    raw = dict(prior_inputs['original_raw'])
    raw['f9'] = prior_result['remote_final']['result']['raw_final']
    raw['superblock_sha256'] = prior_result['remote_final']['result']['superblock_after_close']['superblock_sha256']
    inputs['original_raw'] = raw
    auth = {
        'schema': 'p4-current-full-normal-existing-volume-authorization.v1',
        'review_only': True, 'task': 'p4-cp4a-build-f39d-20261203-r1', 'run_id': RUN_ID,
        'system_unit': RUN_ID + '.service',
        'raw_path': '/var/lib/droidloom-build-volumes/p4-cp4a-build-f39d-20261203-r1/cp4a-build-560g.raw',
        'original_raw_f9': raw['f9'], 'raw_uuid': raw['uuid'], 'raw_bytes': raw['f9'][6],
        'mountpoint': MOUNT, 'device': '/dev/nbd15', 'max_seconds': 90000,
        'full_producer_seconds': 86400, 'free_floor_bytes': 128 * 1024**3,
        'private_mount_namespace': True, 'existing_raw_only': True,
        'allow_format': False, 'allow_package_install': False,
        'allow_owned_build_helpers': False, 'allow_same_owner_publication': False,
        'allow_next_boot_selection': False, 'allow_runtime_activation': False,
        'allow_reboot': False, 'nbd_timeout_seconds': 30,
        'controller_sha256': None, 'inputs_sha256': None, 'build_sha256': None,
        'reason_not_authorized': 'Review template only. Current real WebView recipe/source successor and final budget/pins are pending. No storage or full-build operation has been admitted.'}
    reports = [save('BUILD.review.json', build), save('INPUTS.review.json', inputs),
               save('AUTHORIZATION.review.json', auth), save('RESOURCE-BUDGET.review.json', budget)]
    print(json.dumps({'files': reports, 'native22_original_pins': len(native),
                      'native_packages_currently_declared': 27,
                      'ready_for_launch': False, 'effects_performed': []}))


if __name__ == '__main__':
    main()
