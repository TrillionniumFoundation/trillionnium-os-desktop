#!/usr/bin/env python3
"""Reproducibly assemble the reviewed r11 storage owner and current full stage.

This program only writes local candidate source. It never imports the candidate,
opens a raw volume, mounts a filesystem, starts a service or runs a producer.
"""
import ast
import hashlib
import json
import pathlib
import argparse

HERE = pathlib.Path(__file__).resolve().parent
ORIGINAL = HERE / 'upstream_r11_owner.py'
EXPECTED_ORIGINAL = '88b2c4ea7c6a8d66e1edf425d79e1ba8cae4a85be7067dde62b7622dfe4081fe'
W = '/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1'
RUN_ID = 'p4-full-normal-volume-cc15097a-20261205-r1'
HEAD = '34f4dbe04326a196d903928c509b092adba80acd'
RAW_F9 = [66306, 111153987, 33152, 1, 0, 0, 601295421440,
          1796486104129309970, 1796486104129309970]
SUPER_SHA = '012a4ba48996654d3bfd5b386e4d1e111e161d52b89dc0cd84e05798d7d33215'


def replace_once(body, old, new):
    assert body.count(old) == 1, (old, body.count(old))
    return body.replace(old, new)


def main():
    global HEAD
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release-pin', type=pathlib.Path,
                        default=HERE / 'RELEASE-CHECKPOINT.json')
    options = parser.parse_args()
    release_bytes = options.release_pin.read_bytes()
    release = json.loads(release_bytes)
    assert release['schema'] == 'p4.full-normal-volume-reviewed-release-checkpoint.v1'
    assert release['repository'] == W + '/source'
    assert all(len(release[key]) == 40 and set(release[key]) <= set('0123456789abcdef')
               for key in ('head', 'tree'))
    assert type(release['package_release']) is int and release['package_release'] >= 31
    assert len(release['producer']['sha256']) == 64
    HEAD = release['head']
    original = ORIGINAL.read_bytes()
    assert hashlib.sha256(original).hexdigest() == EXPECTED_ORIGINAL
    tree = ast.parse(original)
    lines = original.decode().splitlines(keepends=True)
    segments = []
    changed = []
    removed = []
    drop_constants = {'WORKSPACE_NAME', 'BUILD_ROOT', 'PROOF_PARENT', 'PROOF_WORK',
                      'COMPILE_SCOPE', 'COMPILE_SCRIPT', 'COMPILE_SHA', 'BUNDLE_PATH', 'BUNDLE_SHA'}
    replacements = {'RUN_ID': repr(RUN_ID), 'UNIT': repr(RUN_ID + '.service'),
                    'P': 'pathlib.Path(' + repr(W) + ')', 'RAW_F9': repr(RAW_F9),
                    'RAW_SUPERBLOCK_SHA': repr(SUPER_SHA), 'SOURCE_HEAD': repr(HEAD),
                    'MAX_SECONDS': '90000',
                    'OUTPUT_PATH': repr(W + '/full-normal-volume-r1-audit')}
    for node in tree.body:
        body = ''.join(lines[node.lineno - 1:node.end_lineno])
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            segments.append('"""One current full normal producer using the original retained Pocket4 volume.\n'
                            'Private mount namespace; original native22 work base bound before child birth;\n'
                            'same-invocation package publication and boot selection; never reboot here.\n'
                            'A completed build/publication is not runtime production qualification.\n"""\n')
            continue
        if isinstance(node, ast.Assign):
            name = node.targets[0].id if isinstance(node.targets[0], ast.Name) else ''
            if name in drop_constants or name.startswith(('HELPER_', 'AUDIO_')):
                removed.append(name)
                continue
            if name in replacements:
                body = name + ' = ' + replacements[name] + '\n'
                if name == 'SOURCE_HEAD':
                    body += 'SOURCE_TREE = ' + repr(release['tree']) + '\n'
                    body += 'PACKAGE_RELEASE = ' + str(release['package_release']) + '\n'
                    body += 'PRODUCER_SHA = ' + repr(release['producer']['sha256']) + '\n'
                if name == 'MAX_SECONDS':
                    body += 'RETIREMENT_RESERVE = 1800\n'
                changed.append(name)
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            name = node.name
            if name in ('admit_build', 'collect_private_reports', 'normal_build'):
                removed.append(name)
                continue
            if name == 'run':
                body = replace_once(body, '    c=Child(a,pass_fds=pass_fds)\n',
                    '    command_end=time.monotonic()+remain(timeout,cleanup)  # before child birth\n'
                    '    c=Child(a,pass_fds=pass_fds,cleanup=cleanup,command_end=command_end)\n')
                body = replace_once(body, 'out,err=c.p.communicate(timeout=remain(timeout,cleanup))',
                    'remaining=command_end-time.monotonic()\n'
                    '        if remaining<=0:raise subprocess.TimeoutExpired(a,timeout)\n'
                    '        out,err=c.p.communicate(timeout=remaining)')
                body = replace_once(body, '    rc=c.wait(1)\n',
                    '    except BaseException:\n'
                    '        c.terminate_owned_group()\n'
                    '        out,err=c.p.communicate(timeout=5)\n'
                    '        c.wait(30)\n'
                    '        R["commands"].append(c.rec)\n'
                    '        raise\n'
                    '    rc=c.wait(1)\n')
            elif name == 'remain':
                body = replace_once(body, '(20 if cleanup else 900)',
                                     '(20 if cleanup else RETIREMENT_RESERVE)')
            elif name == 'OwnedNormalGroup':
                body = replace_once(body, 'or 26 not in actual_cpus',
                                     'or spec["controller_cpu"] not in actual_cpus')
            elif name == 'NormalChild':
                body = replace_once(body,
                    'need(uid == 1000 and cwd in (HELPER_WORKSPACE, AUDIO_WORKSPACE), "fixed private helper/workspace child role/path")',
                    'need(uid == 1000 and cwd == spec["workspace_path"], "fixed current full producer role/path")')
                body = replace_once(body,
                    'env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C.UTF-8","HOME":"/home/qq","USER":"qq","LOGNAME":"qq"}',
                    'env=dict(spec["environment"])')
            elif name == 'long_resources':
                body = replace_once(body, '    volume_guard()\n',
                    '    volume_guard()\n'
                    '    if FULL_BINDING is not None and not FULL_BINDING.closed:\n'
                    '        FULL_BINDING.guard()\n')
            elif name == 'private_stage':
                body = replace_once(body,
                    'need(stage in ("COMPILE", "AUDIO") and uid == 1000, "fixed private helper/workspace stage role")',
                    'need(stage == "FULL_NORMAL" and uid == 1000, "one current full producer stage")')
                body = replace_once(body, '        if child is None:\n            pending = getattr(group, "original_child", None)\n',
                    '        original = getattr(group, "original_child", None)\n'
                    '        if original is not None:\n'
                    '            result["original_child"] = original.rec\n'
                    '        if child is None:\n            pending = original\n')
                body = replace_once(body, 'seconds + 120 + 900',
                                     'seconds + 120 + RETIREMENT_RESERVE')
                body = replace_once(body, 'END - 900)', 'END - RETIREMENT_RESERVE)')
            elif name == 'main':
                body = transform_main(body)
                for module in ('storage_child_birth.py', 'native22_mount_effect.py', 'native22_private_bind.py',
                               'outer_volume_lifecycle.py', 'full_producer_stage.py'):
                    data = (HERE / module).read_text()
                    ast.parse(data)
                    segments.append('\n# BEGIN ' + module + '\n' + data + '\n# END ' + module + '\n')
            if body != ''.join(lines[node.lineno - 1:node.end_lineno]):
                changed.append(name)
        if isinstance(node, ast.If):
            body = body.replace('Only the fixed private owner or its original exporter is executable.',
                                'Only the fixed current full owner or its original exporter is executable.')
        segments.append(body)
    candidate = ('#!/usr/bin/python3\n' + '\n'.join(segments)).encode()
    ast.parse(candidate)
    path = HERE / 'full_normal_volume_owner.py'
    path.write_bytes(candidate)
    report = {'schema': 'p4.full-normal-volume-source-assembly.v1',
              'original': {'path': str(ORIGINAL), 'bytes': len(original),
                           'sha256': EXPECTED_ORIGINAL},
              'candidate': {'path': str(path), 'bytes': len(candidate),
                            'sha256': hashlib.sha256(candidate).hexdigest()},
              'source_head': HEAD, 'source_tree': release['tree'],
              'package_release': release['package_release'],
              'release_pin': {'path': str(options.release_pin), 'bytes': len(release_bytes),
                              'sha256': hashlib.sha256(release_bytes).hexdigest()},
              'source_changes': changed, 'private_trial_only_removed': removed,
              'assembled_modules': {name: {'bytes': (HERE / name).stat().st_size,
                                          'sha256': hashlib.sha256((HERE / name).read_bytes()).hexdigest()}
                                    for name in ('storage_child_birth.py', 'native22_mount_effect.py', 'native22_private_bind.py',
                                                 'outer_volume_lifecycle.py', 'full_producer_stage.py')},
              'effects_performed': [], 'not_a_build_or_runtime_admission': True}
    (HERE / 'ASSEMBLY.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(report['candidate']))


def transform_main(body):
    body = replace_once(body,
        'global R,LOCAL,END,EVENTS,CLEANING,VOLUME_FD,VOLUME_NODE,VOLUME_MOUNT_ID,ROUTE',
        'global R,LOCAL,END,EVENTS,CLEANING,VOLUME_FD,VOLUME_NODE,VOLUME_MOUNT_ID,ROUTE,OUTER_VOLUME,ORIGINAL_DISCONNECT')
    body = replace_once(body, '    os.sched_setaffinity(0,{26});os.nice(15);io_idle()\n',
                        '    os.nice(15);io_idle()\n')
    body = replace_once(body, 'A["schema"]=="p4-private-mm-existing-volume-owner-authorization.v1"',
                        'A["schema"]=="p4-current-full-normal-existing-volume-authorization.v1" and A["review_only"] is False')
    body = replace_once(body,
        'and A["max_seconds"]==MAX_SECONDS and A["private_compile_seconds"]==1800 and A["private_audio_seconds"]==3600',
        'and A["max_seconds"]==MAX_SECONDS and A["full_producer_seconds"]==86400')
    body = replace_once(body,
        'and A["allow_format"] is False and A["allow_install"] is False\n'
        '         and A["allow_service_start"] is False and A["allow_publication"] is False',
        'and A["allow_format"] is False and A["allow_package_install"] is True\n'
        '         and A["allow_owned_build_helpers"] is True and A["allow_same_owner_publication"] is True\n'
        '         and A["allow_next_boot_selection"] is True and A["allow_runtime_activation"] is False')
    body = body.replace('private existing-volume authorization scope differs',
                        'current full normal existing-volume authorization scope differs')
    body = replace_once(body, 'assert I["schema"]=="p4-existing-build-volume-owner-inputs.v1"',
                        'assert I["schema"]=="p4-current-full-normal-volume-inputs.v1"')
    body = replace_once(body, '    programfd=admit_build(BUILD)\n',
        '    programfd=admit_build(BUILD)\n'
        '    os.sched_setaffinity(0,{BUILD["controller_cpu"]})\n'
        '    OUTER_VOLUME=OriginalBuildMount()\n')
    body = replace_once(body, '"schema":"p4-private-mm-original-existing-volume-owner.v1"',
                        '"schema":"p4-current-full-normal-original-volume-owner.v1"')
    body = replace_once(body,
        '"normal_product_created":False,"private_debs_imported_into_normal_producer":False,"publication":False,"reboot":False,"service_starts":0',
        '"normal_product_created":False,"same_owner_publication_requested":True,"publication":False,\n'
        '                "reboot":False,"runtime_qualified":False,"runtime_activation":False,\n'
        '                "native_package_count":27,"native_package_families":5')
    start = body.index('        priorfd,priorpin=hold(I["prior_trial"]')
    end = body.index('        if proc_group(os.getpid())', start)
    body = body[:start] + ('        admit_predecessor(I)\n'
        '        R["source_before"]=current_source_guard(BUILD)\n') + body[end:]
    body = replace_once(body, 'attached=True;R["attached_nbd"]=st;break',
        'attached=True;R["attached_nbd"]=st\n'
        '                R["mapper_kernel_thread"]={"pid":tid,"tgid":tgid,"start_ticks":start_ticks(tid)}\n'
        '                ORIGINAL_DISCONNECT=OriginalMapperDisconnect(localq,blockfd)\n'
        '                break')
    body = replace_once(body,
        'run(["/usr/bin/mount","--no-canonicalize","-t","ext4","-o","rw,nosuid,nodev,noatime","/proc/self/fd/%d"%blockfd,"/proc/self/fd/%d"%mounttarget],30,pass_fds=(blockfd,mounttarget))',
        'OUTER_VOLUME.mount(blockfd,mounttarget,mount_original)')
    body = replace_once(body,
        'R["private_build"]=normal_build(BUILD,programfd,mountfd,ssh,channel,O)\n'
        '        if not NORMAL_RETIRED or not R["private_build"]["success"]:raise RuntimeError("private workspace check did not close successfully")',
        'R["normal_build"]=normal_build(BUILD,programfd,mountfd,ssh,channel,O)\n'
        '        if not NORMAL_RETIRED or not NATIVE22_BIND_RETIRED or not R["normal_build"]["success"]:\n'
        '            raise RuntimeError("original full producer and fixed-work bind did not close")\n'
        '        R["scope"]["normal_product_created"]=True;R["scope"]["publication"]=True')
    body = replace_once(body,
        '        run(["/usr/bin/umount",MOUNT],30);mounted=False\n'
        '        if mounted_here():raise RuntimeError("original build mount remains")\n'
        '        run(["/usr/sbin/blockdev","--flushbufs",DEVICE],30)\n'
        '        run(["/usr/bin/qemu-nbd","--disconnect",DEVICE],30);attached=False\n'
        '        if localq.wait(remain(30,True))!=0:raise RuntimeError("original local mapper exit was not zero")\n'
        '        R["commands"].append(localq.rec);retired_mapper=localq;localq=None\n',
        '        R["outer_volume_retirement"]=OUTER_VOLUME.retire();mounted=False\n'
        '        R["mapper_retirement"]=ORIGINAL_DISCONNECT.retire();attached=False\n'
        '        retired_mapper=localq;localq=None\n')
    old = ('            if not NORMAL_RETIRED:raise RuntimeError("normal original cgroup retirement incomplete; retain mount and no disconnect/remote stop")\n'
           '            if mountfd is not None:os.close(mountfd);mountfd=None\n'
           '            if mounted:\n'
           '                run(["/usr/bin/umount",MOUNT],30,cleanup=True);mounted=False\n'
           '            if mounted_here():raise RuntimeError("busy private mount retained; no disconnect")\n'
           '            if attached:\n'
           '                run(["/usr/sbin/blockdev","--flushbufs",DEVICE],30,cleanup=True)\n'
           '                run(["/usr/bin/qemu-nbd","--disconnect",DEVICE],30,cleanup=True);attached=False\n'
           '            if localq is not None:\n'
           '                if localq.p.poll() is None:localq.signal(signal.SIGTERM)\n'
           '                localq.wait(remain(30,True));R["commands"].append(localq.rec);localq=None\n')
    new = ('            if not NORMAL_RETIRED:raise RuntimeError("original producer/helper cgroup remains; retain storage")\n'
           '            if FULL_BINDING is not None and not FULL_BINDING.closed:\n'
           '                try:FULL_BINDING.retire()\n'
           '                except BaseException:\n'
           '                    R["native22_reconcile_error"]=traceback.format_exc()\n'
           '            if not NATIVE22_BIND_RETIRED:raise RuntimeError("original native22 mount/effect remains; retain storage")\n'
           '            if mountfd is not None:os.close(mountfd);mountfd=None\n'
           '            R["outer_volume_retirement"]=OUTER_VOLUME.retire();mounted=False\n'
           '            if ORIGINAL_DISCONNECT is not None:\n'
           '                R["mapper_retirement"]=ORIGINAL_DISCONNECT.retire();attached=False;localq=None\n'
           '            elif localq is not None:\n'
           '                # An attach command which never reached its original TID\n'
           '                # observation cannot be treated as an unrelated unused device.\n'
           '                if nbd_state(NBD_NAME)["size"] or nbd_state(NBD_NAME)["pid"]:\n'
           '                    raise RuntimeError("original attach outcome unknown; retain mapper, no disconnect replay")\n'
           '                if localq.p.poll() is None:localq.signal(signal.SIGTERM)\n'
           '                localq.wait(remain(30,True));R["commands"].append(localq.rec);localq=None\n')
    body = replace_once(body, old, new)
    body = replace_once(body, '        R["final_mount_rows"]=mounted_here()\n',
        '        R["final_mount_rows"]=mounted_here()\n'
        '        R["native22_bind_retired"]=NATIVE22_BIND_RETIRED\n'
        '        R["final_native22_mount_rows"]=[row for row in native22_mount_rows()\n'
        '            if row["path"]==NATIVE22_WORK_BASE]\n'
        '        if not NATIVE22_BIND_RETIRED or R["final_native22_mount_rows"]:R["success"]=False\n')
    body = replace_once(body, '        R["known_remaining_children"]=[report_child(c) for c in CHILDREN if not c.closed]\n        if R["known_remaining_children"]:R["success"]=False\n        if remote_final is not None:',
        '        R["known_remaining_children"]=[report_child(c) for c in CHILDREN if not c.closed]\n'
        '        if R["known_remaining_children"] or R.get("storage_failures"):R["success"]=False\n'
        '        if remote_final is not None:')
    return body


if __name__ == '__main__':
    main()
