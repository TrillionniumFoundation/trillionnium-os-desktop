"""Reviewed R32 successor orchestration, recovered from the actual R31 controller.

Original build: job 1a2473abc1d-e37d-10d5a, controller SHA256
fc0afb6afe84130ac0f881cfb059ab392e0c9b5092d7f54b56285e80f77985f7.
Only the original dev-profile producer is built here. This does not start the
full Android owner, install a runtime, execute a business case, or grant readiness.
HANDOFF is filled only from the actual retired WebView publication chain.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

W = Path('/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1')
S = W / 'source'
A = W / 'r32-fixtures-webview-build-r1'
TMP = W / 'tmp-r32-fixtures-webview-r1'
BASE = '34f4dbe04326a196d903928c509b092adba80acd'
BASE_TREE = 'ec46e7ce11d55437d3775f7435e6cfca18ec1b4b'
VERSION = 'packaging/arch/version.json'
VERSION_SHA = 'c515261dfe19a1d9c00517f8f05db7219c8afacc7a12153b43ab419361dd7f7f'
RECIPE = 'android/production-android17-r2/webview-provider/SOURCE.json'
MATERIALS = W / 'webview-provider-inputs-r1'
PUBLICATION = W / 'webview-provider-materialization-r1'
PHASE_SCOPE = Path('/home/qq/work/p4-webview15958-post-native-cc15097a-20261205-r3')
PRODUCER = W / 'producer-r9/droidloom-update'
CERT = '1a9499797bda4e1ba21d7c8067e5fce6a8f90e1efcba73e2ca67205897103271'
MEMBERS = ['Android.bp', 'AndroidManifest.xml', 'DroidloomWebView.apk',
           'LICENSE.csv', 'LICENSE.spdx', 'NOTICE', 'product.mk',
           'release-cert.der', 'res/xml/config_webview_packages.xml',
           'res/xml/overlays.xml']
FROZEN_FILES = {'android/framework/droidloom-readiness/board-policy/apparmor/droidloom-working-application': {'bytes': 22110, 'sha256': '1c5f354df72eb5b8040c3dcc0126507de78e1b8da8af6de2c275066a4d571942'}, 'android/framework/droidloom-readiness/board-policy/apparmor/droidloom-working-privateprep': {'bytes': 33772, 'sha256': '35e0299d72937c9b01b5c07f2cfaae88a49b6322b4889eeb4f16734b9ff21320'}, 'android/framework/droidloom-readiness/board-policy/apparmor/droidloom-working-qualification': {'bytes': 8510, 'sha256': '5036f7f811be09163c7ca5cea3a09f8084fba650ea329d264e7e2f19b95279f9'}, 'android/framework/droidloom-readiness/board-policy/ubuntu-real-root-file_contexts': {'bytes': 49081, 'sha256': '5ff4cb6fc0c8353f97a95744a09d0f9f3b52e23ce4ffa0f08f73a5e34d60e4d8'}, 'android/framework/droidloom-readiness/board-policy/verify_working_qualification.py': {'bytes': 304535, 'sha256': '2e1d4dccb7697f08890e17a607514a5b33bbc4580de7aacb08fb4273d6c8c67c'}, 'runtime/droidloom-supervisor/src/working_qualification.rs': {'bytes': 26989, 'sha256': '2b6aeb16cbaf4e8f775af2391e4ec6c78dbddeb307810313214bcc91dc98f541'}, 'runtime/droidloom-supervisor/src/working_qualification_inputs.rs': {'bytes': 23548, 'sha256': 'b61c6ceabaee69f081ccb0d5969ea17c36aaa54f5896ad23128e4e92349cf381'}, 'runtime/droidloom-supervisor/src/working_qualification_source.rs': {'bytes': 19489, 'sha256': 'ea1d54e0120663665567e903ea3ee012de1088e106a2d9d7e00baebe6ac4ca11'}, 'runtime/droidloom-supervisor/src/working_qualification_witness.rs': {'bytes': 10828, 'sha256': '355706491104f1cdc612b7c6a689ade47d6562667cc73ef1d5b217108da2c1f6'}}  # Exact nine pins from the actual test/label receipts.
CORE = {'runtime/droidloom-supervisor/src/working_qualification_boot.rs': 'fd12a3b3073266af78df2c7955949b838507047021d6c6318ed1a2b0f0235537', 'runtime/droidloom-supervisor/src/native_working_contract.rs': '507f2f31f2798e3ade851662735eda3236ac9d0d322c1fad8ef7d6a6181311a7', 'runtime/droidloom-supervisor/src/normal_boot_contract.rs': '2e7da754d3ed48f0ea399f76c2f9eeecfaecc2c85be0f1d96b818a090f982c2a', 'runtime/droidloom-supervisor/src/production_commit_source.rs': '6d14505e8f48c887513aeb018c3c2039db71c6831c84eba689eed4c8e5f32a42', 'runtime/droidloom-supervisor/src/physical_qualification_socket.rs': 'a43053dbdd5a076728cef5066fc166b38d8e777bb04752d35bdd41a4fd0ba59d', 'runtime/droidloom-applications/src/working_dispatch.rs': '240938db82626e69e81d4d151f12619ad03a4fe9cf8638cde790cf9f311395c8'}  # Six original Boot/Main/core hashes, unchanged by R32.
HANDOFF = None  # source/publication/phase_receipts: actual raw-file pins only.
HELD = []
DIRS = {}
AUDIT_CREATED = False


def stamp():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def f9(z):
    return [z.st_dev, z.st_ino, z.st_mode, z.st_uid, z.st_gid,
            z.st_nlink, z.st_size, z.st_mtime_ns, z.st_ctime_ns]


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create(path, body, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    with os.fdopen(fd, 'wb') as out:
        out.write(body)
        out.flush()
        os.fchmod(out.fileno(), mode)
        os.fsync(out.fileno())
    sync_dir(path.parent)


def save(name, value):
    create(A / name, (json.dumps(value, ensure_ascii=True, indent=2) + '\n').encode())


def git(*args, input=None, environment=None, raw=False):
    result = subprocess.run(['/usr/bin/git', '-C', str(S), *args],
                            input=input, capture_output=True, text=not raw,
                            timeout=60, env=environment)
    need(result.returncode == 0, 'git failed: ' + str(result.stderr)[-3000:])
    return result.stdout if raw else result.stdout.strip()


def hold_chain(directory):
    need(directory.is_absolute() and str(directory) == str(directory.resolve()),
         'directory alias: ' + str(directory))
    for path in list(reversed(directory.parents)) + [directory]:
        if str(path) in DIRS:
            continue
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        HELD.append(fd)
        node = f9(os.fstat(fd))
        need(stat.S_ISDIR(node[2]) and not node[2] & 0o022 and node[3] in (0, 1000)
             and node[4] in (0, 1000) and f9(os.lstat(path))[:5] == node[:5],
             'unprotected original parent: ' + str(path))
        DIRS[str(path)] = (fd, node[:5])


def guard_dirs():
    for path, (fd, identity) in DIRS.items():
        need(f9(os.fstat(fd))[:5] == identity and f9(os.lstat(path))[:5] == identity,
             'original directory identity changed: ' + path)


def hold(path, expected=None, limit=16 * 1024 * 1024, exact_mode=None,
         exact_uid=None, read_body=True, single_link=True):
    hold_chain(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    HELD.append(fd)
    node = f9(os.fstat(fd))
    need(stat.S_ISREG(node[2]) and (not single_link or node[5] == 1) and 0 <= node[6] <= limit
         and not node[2] & 0o022 and node[3] in (0, 1000) and node[4] in (0, 1000),
         'original file metadata differs: ' + str(path))
    if exact_mode is not None:
        need(stat.S_IMODE(node[2]) == exact_mode, 'original mode differs: ' + str(path))
    if exact_uid is not None:
        need(node[3] == exact_uid and node[4] == exact_uid, 'original owner differs: ' + str(path))
    chunks = []
    digest = hashlib.sha256()
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            break
        digest.update(chunk)
        if read_body:
            chunks.append(chunk)
    need(f9(os.fstat(fd)) == node and f9(os.lstat(path)) == node,
         'original file changed during whole-file comparison: ' + str(path))
    pin = {'path': str(path), 'bytes': node[6], 'sha256': digest.hexdigest(), 'identity': node}
    if expected is not None:
        need(set(expected) == {'path', 'bytes', 'sha256', 'identity'} and pin == expected,
             'actual handoff pin differs: ' + str(path))
    os.lseek(fd, 0, os.SEEK_SET)
    return {'fd': fd, 'pin': pin, 'body': b''.join(chunks) if read_body else None}


def guard_file(original):
    pin = original['pin']
    need(f9(os.fstat(original['fd'])) == pin['identity']
         and f9(os.lstat(pin['path'])) == pin['identity'],
         'held original changed: ' + pin['path'])


def current_nine():
    need(git('rev-parse', 'HEAD') == BASE and git('rev-parse', 'HEAD^{tree}') == BASE_TREE,
         'R31 base changed')
    need(not git('diff', '--cached', '--name-only'), 'unexpected staged changes')
    tracked = sorted(git('diff', '--name-only').splitlines())
    new = sorted(git('ls-files', '--others', '--exclude-standard').splitlines())
    untracked = 'runtime/droidloom-supervisor/src/working_qualification_inputs.rs'
    need(new == [untracked] and tracked == sorted(set(FROZEN_FILES) - {untracked}),
         'source is not the exact nine reviewed changes')
    actual = {}
    for relative, pin in FROZEN_FILES.items():
        row = hold(S / relative, limit=2 * 1024 * 1024, exact_uid=1000)
        need(row['pin']['bytes'] == pin['bytes'] and row['pin']['sha256'] == pin['sha256'],
             'reviewed source bytes changed: ' + relative)
        actual[relative] = row
    need({p: sha((S / p).read_bytes()) for p in CORE} == CORE, 'original six core files changed')
    need(sha((S / VERSION).read_bytes()) == VERSION_SHA
         and json.loads((S / VERSION).read_bytes())['release'] == 31, 'original release31 differs')
    need(not os.path.lexists(S / RECIPE), 'tracked WebView recipe already exists')
    return actual


def capture_materials():
    need(isinstance(HANDOFF, dict) and set(HANDOFF) == {'source', 'publication', 'phase_receipts'},
         'actual retired WebView handoff is not bound')
    need(HANDOFF['source']['path'] == str(PUBLICATION / 'SOURCE.json')
         and HANDOFF['publication']['path'] == str(PUBLICATION / 'RESULT.json'),
         'foreign publication path')
    source = hold(PUBLICATION / 'SOURCE.json', HANDOFF['source'], 1024 * 1024, 0o400, 1000)
    publication = hold(PUBLICATION / 'RESULT.json', HANDOFF['publication'], 1024 * 1024, 0o400, 1000)
    recipe = json.loads(source['body'])
    report = json.loads(publication['body'])
    need(recipe['schema'] == 'droidloom.normal-webview-source-input.v1'
         and recipe['package_name'] == 'org.droidloom.webview'
         and recipe['version_name'] == '159.0.8154.58'
         and recipe['signer_certificate_sha256'] == CERT
         and recipe['abis'] == ['x86', 'x86_64']
         and recipe['chromium_commit'] == 'dddaafb376caed960222ec039fe068737c3bb2db'
         and recipe['chromium_tree'] == '49d5c543bc9c7392f7beec4a80ff158e53b2d7a2',
         'actual provider recipe identity differs')
    for key in ('version_code', 'min_sdk', 'target_sdk'):
        need(type(recipe[key]) is int and recipe[key] > 0, 'invalid actual provider ' + key)
    for key in ('runtime_qualified', 'production_ready'):
        need(recipe['provenance'][key] is False, 'recipe grants foreign readiness')
    need(recipe['provenance']['normal_aosp_verification_still_required'] is True,
         'recipe does not preserve original normal verification')
    need(report['schema'] == 'p4.original-webview-public-material-publication.v1'
         and report['success'] is True and report['source_comparison'] == HANDOFF['source'],
         'actual materializer result does not bind its original SOURCE')
    for key in ('all_original_input_and_output_full_sha256_f9_name_roster_bookends_equal',
                'apk_notice_csv_spdx_and_public_certificate_bytes_unchanged',
                'actual_publication_renamed_noreplace'):
        need(report[key] is True, 'original publication comparison incomplete: ' + key)
    for key in ('git_repository_contents_changed', 'normal_source_owner_constructed',
                'normal_signature_verification_granted', 'native_build_success_granted',
                'runtime_qualified', 'production_ready'):
        need(report[key] is False, 'foreign publication authority: ' + key)
    selected = [recipe['apk']] + recipe['public_materials']
    need(len(selected) == 10 and len(report['files']) == 10, 'ten original materials required')
    recipe_rows = {x['file']: x for x in selected}
    report_rows = {x['relative']: x for x in report['files']}
    need(sorted(recipe_rows) == MEMBERS and sorted(report_rows) == MEMBERS,
         'original material names are duplicated, missing or foreign')
    paths, directories = [], {}
    for parent, names, leaves in os.walk(MATERIALS, followlinks=False):
        directory = Path(parent)
        relative = str(directory.relative_to(MATERIALS))
        node = f9(os.lstat(directory))
        need(stat.S_ISDIR(node[2]) and stat.S_IMODE(node[2]) == 0o700
             and node[3:5] == [1000, 1000], 'material directory identity differs')
        hold_chain(directory)
        directories[relative] = node
        for name in names:
            need(not (directory / name).is_symlink(), 'material directory alias')
        paths += [str((directory / name).relative_to(MATERIALS)) for name in leaves]
    need(sorted(paths) == MEMBERS and sorted(directories) == ['.', 'res', 'res/xml'],
         'actual original ten-file material tree differs')
    originals = [source, publication]
    material_pins = []
    for relative in MEMBERS:
        row = report_rows[relative]
        need(set(row) == {'relative', 'bytes', 'sha256', 'identity'}, 'foreign publication file schema')
        recipe_row = recipe_rows[relative]
        need(set(recipe_row) == {'file', 'bytes', 'sha256'}
             and recipe_row['bytes'] == row['bytes'] and recipe_row['sha256'] == row['sha256'],
             'recipe and actual original material disagree: ' + relative)
        pin = {'path': str(MATERIALS / relative), 'bytes': row['bytes'],
               'sha256': row['sha256'], 'identity': row['identity']}
        limit = 512 * 1024 * 1024 if relative.endswith('.apk') else 64 * 1024 * 1024
        original = hold(MATERIALS / relative, pin, limit, 0o400, 1000, read_body=False)
        originals.append(original)
        material_pins.append({'relative': relative, **pin})
    phases = HANDOFF['phase_receipts']
    need(isinstance(phases, list) and len(phases) >= 6, 'actual original phase receipts absent')
    names = [x['path'] for x in phases]
    required = {str(PHASE_SCOPE / (phase + '-' + role + '-r1') / 'RESULT.json')
                for phase in ('transferring', 'signing', 'materializing') for role in ('owner', 'launch')}
    need(len(set(names)) == len(names) and required <= set(names), 'six actual unique phase receipts required')
    for pin in phases:
        path = Path(pin['path'])
        need(path.is_relative_to(PHASE_SCOPE) and path.name == 'RESULT.json', 'foreign phase receipt scope')
        originals.append(hold(path, pin, 16 * 1024 * 1024))
    # Original phase H/unit/PIDFD termination is reviewed separately by the
    # original owner. Saved JSON comparisons never manufacture that authority.
    return source, originals, directories, material_pins


def original_environment():
    body = (W / 'PRODUCER-START.json').read_bytes()
    need(len(body) == 1631 and sha(body) == 'c1f1589dd7907e4258a5f91d57fb9c25f260e6ee3e999bdf68ba006ca6241c83',
         'original verified producer command changed')
    previous = json.loads(body)
    env = os.environ.copy()
    clear = ['RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_RUSTFLAGS',
             'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS',
             'CARGO_PROFILE_RELEASE_LTO', 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS', 'LIBRARY_PATH']
    clear += [k for k in env if k.startswith('DROIDLOOM_GUARDIAN_')]
    for key in set(clear):
        env.pop(key, None)
    env.update(previous['guardian_binding'])
    env['RUSTFLAGS'] = ''
    env['CARGO_INCREMENTAL'] = '0'
    env['RUSTC'], env['RUSTDOC'] = previous['rustc'], previous['rustdoc']
    env['DROIDLOOM_CUSTODIAN_LD'] = '/usr/bin/x86_64-linux-gnu-ld.bfd'
    need(str(Path(env['DROIDLOOM_CUSTODIAN_LD']).resolve()) == env['DROIDLOOM_CUSTODIAN_LD'],
         'normal original linker alias differs')
    env['PATH'] = str(Path(previous['rustc']).parent) + os.pathsep + env.get('PATH', '/usr/bin:/bin')
    env['CARGO_TARGET_DIR'] = previous['target_cache']
    env['TMPDIR'] = env['TMP'] = env['TEMP'] = str(TMP)
    need('-j1' in previous['argv'], 'the verified producer must keep its one-job command')
    guardian = Path(env['DROIDLOOM_GUARDIAN_IMAGE_PATH']).read_bytes()
    need(len(guardian) == int(env['DROIDLOOM_GUARDIAN_IMAGE_BYTES'])
         and sha(guardian) == env['DROIDLOOM_GUARDIAN_IMAGE_SHA256'], 'original verified Guardian differs')
    owners = []
    for p in Path('/proc').iterdir():
        if not p.name.isdigit() or int(p.name) == os.getpid():
            continue
        try:
            args = [x.decode(errors='replace') for x in (p / 'cmdline').read_bytes().split(b'\0') if x]
            if not args or Path(args[0]).name not in ('cargo', 'rustc'):
                continue
            try:
                cwd = os.readlink(p / 'cwd')
            except OSError:
                cwd = ''
            if '/p4-native-guardian-repair-20261205-handoff/' in cwd or any(previous['target_cache'] in x for x in args):
                owners.append({'pid': int(p.name), 'program': Path(args[0]).name, 'cwd': cwd})
        except OSError:
            continue
    need(not owners, 'existing original target owner: ' + json.dumps(owners))
    cgroup = [x.split(':', 2)[2] for x in Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::')][0]
    cgroot = Path('/sys/fs/cgroup') / cgroup.lstrip('/')
    limits = {n: (cgroot / n).read_text().strip() for n in ('cpu.max', 'memory.max')}
    quota, period = limits['cpu.max'].split()
    need(quota != 'max' and int(quota) <= 2 * int(period) and limits['memory.max'] == '25769803776',
         'original normal producer resource limits differ')
    return previous, env, clear, limits


def main():
    global AUDIT_CREATED
    need(os.getuid() == 1000 and os.geteuid() == 1000 and os.getgid() == 1000,
         'source writer must be the original qq owner')
    need(isinstance(HANDOFF, dict), 'unbound template: no source or build effects permitted')
    need(isinstance(FROZEN_FILES, dict) and len(FROZEN_FILES) == 9 and len(CORE) == 6,
         'reviewed source pins are absent')
    hold_chain(S)
    nine = current_nine()
    source, materials, material_dirs, material_pins = capture_materials()
    previous, env, clear, limits = original_environment()
    need(sha((S / 'AGENTS.md').read_bytes()) == 'eac22deaa59d6906afe7eef3dfc9696fbacf20e71a90590608d744b096a8ff46',
         'applicable source instructions changed')
    need(not os.path.lexists(A) and not os.path.lexists(TMP)
         and not os.path.lexists(PRODUCER.parent), 'create-only R32 output already exists')
    for original in list(nine.values()) + materials:
        guard_file(original)
    guard_dirs()
    A.mkdir(mode=0o700)
    AUDIT_CREATED = True
    sync_dir(W)
    lock = os.open(A / 'owner.lock', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    HELD.append(lock)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    TMP.mkdir(mode=0o700)
    sync_dir(W)
    save('INTENT.json', {'schema': 'p4.r32.fixtures-webview-build-intent.v1', 'utc': stamp(),
         'base_head': BASE, 'base_tree': BASE_TREE, 'handoff': HANDOFF,
         'materials': material_pins, 'material_directories': material_dirs,
         'original_six_core': CORE, 'source': str(S), 'full_producer_started': False,
         'tests_reexecuted': False, 'prior_tests': str(W / 'r32-independent-inputs-r3/RESULT.json'),
         'prior_labels': str(W / 'r32-working-fixture-labels-r1/RESULT.json')})
    save('EXACT-NINE-DIRTY.json', {'base_head': BASE, 'files': FROZEN_FILES,
         'actual_originals': {p: r['pin'] for p, r in nine.items()}, 'git_status': git('status', '--porcelain=v1', '--untracked-files=all')})
    before = {p: git('show', BASE + ':' + p, raw=True) for p in FROZEN_FILES
              if p != 'runtime/droidloom-supervisor/src/working_qualification_inputs.rs'}
    before_sha = {p: sha(b) for p, b in before.items()}
    before_sha['runtime/droidloom-supervisor/src/working_qualification_inputs.rs'] = None
    before_sha[VERSION] = VERSION_SHA
    before_sha[RECIPE] = None
    recipe_parent = (S / RECIPE).parent
    hold_chain(recipe_parent.parent)
    if not os.path.lexists(recipe_parent):
        recipe_parent.mkdir(mode=0o755)
        sync_dir(recipe_parent.parent)
    hold_chain(recipe_parent)
    need(not os.path.lexists(S / RECIPE), 'tracked recipe appeared before publication')
    create(S / RECIPE, source['body'], 0o644)
    version = (S / VERSION).read_text()
    need(sha(version.encode()) == VERSION_SHA, 'release31 changed before bump')
    version, count = re.subn(r'("release"\s*:\s*)31\b', r'\g<1>32', version)
    need(count == 1, 'release31-to32 bump is ambiguous')
    with (S / VERSION).open('w') as output:
        output.write(version)
        output.flush()
        os.fsync(output.fileno())
    sync_dir((S / VERSION).parent)
    changed = sorted([*FROZEN_FILES, VERSION, RECIPE])
    git('diff', '--check')
    need(sorted(set(git('diff', '--name-only').splitlines()) |
                set(git('ls-files', '--others', '--exclude-standard').splitlines())) == changed,
         'final source change roster is not exactly eleven files')
    for original in list(nine.values()) + materials:
        guard_file(original)
    need({p: sha((S / p).read_bytes()) for p in CORE} == CORE, 'original core changed before commit')
    after = {p: sha((S / p).read_bytes()) for p in changed}
    need(after[RECIPE] == HANDOFF['source']['sha256'], 'tracked recipe is not the actual original bytes')
    save('COMMIT-INTENT.json', {'base_head': BASE, 'changed': changed, 'files_after_sha256': after, 'commit_attempts': 1})
    git('add', '--', *changed)
    need(git('diff', '--cached', '--name-only').splitlines() == changed, 'staged exact-eleven roster differs')
    diff = git('diff', '--cached', '--binary', '--full-index', BASE, '--', *changed, raw=True)
    create(A / 'R32-FIXTURES-WEBVIEW.patch', diff)
    author, email = git('log', '-1', '--format=%an'), git('log', '-1', '--format=%ae')
    git('-c', 'user.name=' + author, '-c', 'user.email=' + email, 'commit', '-m',
        'fix(working): bind original optional inputs and current WebView source')
    head, tree = git('rev-parse', 'HEAD'), git('rev-parse', 'HEAD^{tree}')
    need(head != BASE and git('rev-parse', 'HEAD^') == BASE
         and not git('status', '--porcelain=v1', '--untracked-files=all'), 'R32 commit is not a clean direct successor')
    index = TMP / 'replay.index'
    replay_env = dict(env, GIT_INDEX_FILE=str(index))
    git('read-tree', BASE, environment=replay_env)
    git('apply', '--cached', '--check', '-', input=diff, environment=replay_env, raw=True)
    git('apply', '--cached', '-', input=diff, environment=replay_env, raw=True)
    replayed = git('write-tree', environment=replay_env)
    need(replayed == tree, 'whole R32 tree replay differs')
    index.unlink()
    git_members_count = len([x for x in git('ls-tree', '-r', '--name-only', '-z', 'HEAD', raw=True).split(b'\0') if x])
    save('REPLAY.json', {'base_head': BASE, 'head': head, 'expected_tree': tree,
         'replayed_tree': replayed, 'exact_tree_match': True, 'patch_sha256': sha(diff),
         'git_members_count': git_members_count, 'source_clean_after': True})
    fix = {'schema': 'p4.r32.fixtures-webview-source-successor.v1', 'base_head': BASE,
           'parent': BASE, 'head': head, 'tree': tree, 'package_release': 32,
           'source_clean': True, 'exact_tree_replay': True, 'files_before_sha256': before_sha,
           'files_after_sha256': after, 'patch_path': str(A / 'R32-FIXTURES-WEBVIEW.patch'),
           'patch_bytes': len(diff), 'patch_sha256': sha(diff), 'git_members_count': git_members_count,
           'original_six_core_unchanged': True, 'actual_webview_source': HANDOFF['source'],
           'prior_focused_tests_reexecuted': False, 'business_acceptance': False,
           'full_producer_started': False, 'producer_build_pending': True}
    save('FIX-RESULT.json', fix)
    print('R32_SOURCE_COMMITTED', head, tree, stamp(), flush=True)
    started = stamp()
    save('PRODUCER-START.json', {'schema': 'p4.normal-current-helper-producer-build.v1',
         'started_utc': started, 'head': head, 'tree': tree, 'package_release': 32,
         'build_argv': previous['argv'], 'target_cache': previous['target_cache'],
         'guardian_binding': previous['guardian_binding'], 'rustc': previous['rustc'],
         'rustdoc': previous['rustdoc'], 'tmpdir': str(TMP), 'custodian_ld': env['DROIDLOOM_CUSTODIAN_LD'],
         'cleared_environment_keys': sorted(set(clear)), 'limits': limits,
         'tests_reexecuted': False, 'full_producer_started': False})
    with (A / 'PRODUCER.stdout').open('xb') as out, (A / 'PRODUCER.stderr').open('xb') as err:
        child = subprocess.Popen(previous['argv'], cwd=S, env=env, stdout=out, stderr=err)
        print('R32_PRODUCER_CARGO_PID', child.pid, flush=True)
        code = child.wait()  # One original durable H owner supplies the overall timeout.
    artifact, count, success, errors = None, 0, None, []
    for line in (A / 'PRODUCER.stdout').open():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if row.get('reason') == 'compiler-artifact':
            count += 1
            if row.get('target', {}).get('name') == 'droidloom-update' and row.get('target', {}).get('kind') == ['bin'] and row.get('executable') and not row.get('profile', {}).get('test'):
                artifact = row
        elif row.get('reason') == 'build-finished':
            success = row.get('success')
        elif row.get('reason') == 'compiler-message' and row.get('message', {}).get('level') == 'error':
            errors.append(row['message'].get('rendered', ''))
    result = {'schema': 'p4.normal-producer-only-build-result.v1', 'started_utc': started,
              'finished_utc': stamp(), 'exit_code': code, 'head': head, 'tree': tree,
              'package_release': 32, 'source': str(S), 'source_clean_after': not git('status', '--porcelain=v1', '--untracked-files=all'),
              'source_head_unchanged': git('rev-parse', 'HEAD') == head,
              'compiler_artifact_count': count, 'build_success': success, 'artifact': artifact,
              'errors': errors, 'tmpdir': str(TMP), 'full_producer_started': False,
              'runtime_deployed': False, 'protected_helper_update_pending': True}
    if code == 0 and success is True and artifact is not None:
        cached = Path(artifact['executable'])
        need(cached == Path(previous['target_cache']) / 'x86_64-unknown-linux-gnu/debug/droidloom-update',
             'producer artifact is outside the original actual dev-profile target')
        # Cargo may hard-link its cache artifact to deps/, as in the original
        # R31 controller. The retained published ELF is a fresh single-link file.
        cached_original = hold(cached, limit=512 * 1024 * 1024, read_body=False, single_link=False)
        need(cached_original['pin']['bytes'] < 512 * 1024 * 1024, 'normal updater exceeds original-code bound')
        PRODUCER.parent.mkdir(mode=0o700)
        sync_dir(W)
        fd = os.open(PRODUCER, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o500)
        digest = hashlib.sha256()
        with os.fdopen(fd, 'wb') as out:
            while True:
                chunk = os.read(cached_original['fd'], 1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                digest.update(chunk)
            out.flush()
            os.fchmod(out.fileno(), 0o500)
            os.fsync(out.fileno())
        sync_dir(PRODUCER.parent)
        guard_file(cached_original)
        need(digest.hexdigest() == cached_original['pin']['sha256'], 'retained current ELF differs')
        producer_node = f9(os.lstat(PRODUCER))
        result['producer'] = {'path': str(PRODUCER), 'cache_path': str(cached),
             'bytes': producer_node[6], 'sha256': digest.hexdigest(), 'node': producer_node,
             'profile': artifact.get('profile')}
        result['help'] = {}
        for command, required in [
            ('complete-android17-r2-build', ['--aosp', '--engine', '--linux-board', '--rust-toolchain', '--ubuntu-apparmor-archive']),
            ('native-application-input-helper', ['--socket', '--parent-pid', '--parent-uid', '--deadline-monotonic-ns']),
            ('native22-build-helper', ['--socket', '--parent-pid', '--parent-uid', '--deadline-monotonic-ns'])]:
            check = subprocess.run([str(PRODUCER), command, '--help'], capture_output=True, text=True, timeout=30, env=env)
            create(A / ('HELP-' + command + '.stdout'), check.stdout.encode())
            create(A / ('HELP-' + command + '.stderr'), check.stderr.encode())
            result['help'][command] = {'exit': check.returncode, 'required_flags': all(x in check.stdout for x in required)}
        need(f9(os.lstat(PRODUCER)) == producer_node, 'retained producer changed during help checks')
    for original in list(nine.values()) + materials:
        guard_file(original)
    guard_dirs()
    need({p: f9(os.lstat(MATERIALS / p)) for p in material_dirs} == material_dirs,
         'material directory roster/bookend changed during source build')
    need({p: sha((S / p).read_bytes()) for p in CORE} == CORE
         and {p: sha((S / p).read_bytes()) for p in changed} == after,
         'source bytes changed during current producer build')
    save('PRODUCER-RESULT.json', result)
    create(W / 'PRODUCER-RESULT-r9.json', (json.dumps(result, indent=2) + '\n').encode())
    print('R32_PRODUCER_RESULT', json.dumps({k: v for k, v in result.items() if k != 'artifact'}), flush=True)
    need(code == 0 and success is True and artifact is not None and result['source_clean_after']
         and result['source_head_unchanged'] and len(result.get('help', {})) == 3
         and all(x['exit'] == 0 and x['required_flags'] for x in result['help'].values()),
         'original R32 producer or original source verification failed')


if __name__ == '__main__':
    try:
        main()
    except BaseException as error:
        if AUDIT_CREATED:
            try:
                save('FAILURE.json', {'schema': 'p4.r32.build-failure.v1', 'utc': stamp(),
                     'type': type(error).__name__, 'message': str(error),
                     'replay_mutation': False, 'requires_original_state_reconciliation': True})
            except BaseException:
                pass
        raise
    finally:
        for descriptor in reversed(HELD):
            try:
                os.close(descriptor)
            except OSError:
                pass
