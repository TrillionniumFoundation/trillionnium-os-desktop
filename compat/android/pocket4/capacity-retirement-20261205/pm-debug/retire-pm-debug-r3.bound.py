import os,sys,stat,json,time,gzip,hashlib,pathlib,subprocess,re,ctypes,collections

class Refuse(Exception):
    pass

def need(condition, why):
    if not condition:
        raise Refuse(why)

def before():
    need(time.monotonic() < END, "whole cleanup deadline")

def below(path, root):
    return path == root or path.startswith(root.rstrip("/") + "/")

def decpath(value):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)

def snapshot(st):
    return {"d": st.st_dev, "i": st.st_ino, "m": st.st_mode,
            "u": st.st_uid, "g": st.st_gid, "n": st.st_nlink,
            "z": st.st_size, "mt": st.st_mtime_ns, "ct": st.st_ctime_ns,
            "b": st.st_blocks}

def root_pin(st):
    return {"dev": st.st_dev, "ino": st.st_ino, "mode": st.st_mode,
            "uid": st.st_uid, "gid": st.st_gid, "bytes": st.st_size,
            "nlink": st.st_nlink, "mtime_ns": st.st_mtime_ns,
            "ctime_ns": st.st_ctime_ns}

def open_dir(path):
    need(path.startswith("/"), "absolute directory required")
    parts = path.strip("/").split("/")
    need(all(p not in ("", ".", "..") for p in parts), "unsafe component")
    fd = os.open("/", FLAGS)
    try:
        for part in parts:
            child = os.open(part, FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise

def open_parent(path):
    parent, name = path.rsplit("/", 1)
    need(name not in ("", ".", ".."), "unsafe leaf")
    return open_dir(parent), name

def relative_dir(rootfd, relative):
    fd = os.dup(rootfd)
    try:
        if relative:
            for component in relative.split("/"):
                need(component not in ("", ".", ".."), "unsafe relative directory")
                child = os.open(component, FLAGS, dir_fd=fd)
                os.close(fd)
                fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise

def inventory(rootfd):
    origin = os.fstat(rootfd)
    nodes = {"": {"r": "", **snapshot(origin)}}
    states = {}

    def walk(fd, rel, depth):
        before()
        need(depth <= 64, "recursive depth bound")
        first = snapshot(os.fstat(fd))
        entries = sorted(os.scandir(fd), key=lambda e: e.name)
        for entry in entries:
            before()
            need(entry.name not in ("", ".", "..") and "/" not in entry.name, "unsafe member")
            name = entry.name if not rel else rel + "/" + entry.name
            info = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
            row = {"r": name, **snapshot(info)}
            if stat.S_ISLNK(info.st_mode):
                row["l"] = os.readlink(entry.name, dir_fd=fd)
            nodes[name] = row
            need(len(nodes) <= MAX_NODES, "recursive node bound")
            if stat.S_ISDIR(info.st_mode):
                need(info.st_dev == origin.st_dev, "filesystem boundary in candidate")
                child = os.open(entry.name, FLAGS, dir_fd=fd)
                try:
                    need(snapshot(os.fstat(child)) == snapshot(info), "directory raced before open")
                    walk(child, name, depth + 1)
                finally:
                    os.close(child)
        need(snapshot(os.fstat(fd)) == first, "directory changed during recursive inventory")
        states[rel] = first

    walk(rootfd, "", 0)
    for rel, initial in states.items():
        fd = relative_dir(rootfd, rel)
        try:
            need(snapshot(os.fstat(fd)) == initial, "directory changed across inventory")
        finally:
            os.close(fd)
    return nodes

def classify(nodes, row):
    unknown = []
    allowed_top = set(row["cargo_output_evidence"]["top_level_members"])
    profiles = {p["relative"]: set(p["member_names"])
                for p in row["cargo_output_evidence"]["profiles"]}
    credential_suffix = {".p12", ".pfx", ".jks", ".keystore", ".pem", ".key"}
    asset_suffix = {".apk", ".aab", ".apex", ".capex", ".img", ".raw", ".qcow2",
                    ".vdi", ".vmdk", ".zip", ".xz", ".zst", ".gz", ".tar", ".7z"}
    for rel, node in nodes.items():
        if not rel:
            continue
        parts = rel.split("/")
        lower = [p.lower() for p in parts]
        typ = stat.S_IFMT(node["m"])
        reason = None
        if typ not in (stat.S_IFREG, stat.S_IFDIR, stat.S_IFLNK):
            reason = "special object"
        elif node["d"] != nodes[""]["d"]:
            reason = "different filesystem"
        elif parts[0] not in allowed_top:
            reason = "new/unclassified top-level member"
        elif any(p in {".git", ".hg", ".svn", "id_rsa", "id_ed25519", "store.pass",
                       "release.p12", "private-key", "private_key"} for p in lower):
            reason = "source custody or potential unique credential"
        elif pathlib.PurePosixPath(lower[-1]).suffix in credential_suffix:
            reason = "potential credential; body not read"
        elif pathlib.PurePosixPath(lower[-1]).suffix in asset_suffix:
            reason = "potential production input/archive; not assumed disposable"
        elif parts[0] in {".rustc_info.json", "CACHEDIR.TAG"}:
            if len(parts) != 1 or typ != stat.S_IFREG:
                reason = "Cargo marker type/layout differs"
        elif parts[0] == "tmp":
            if typ != stat.S_IFDIR:
                reason = "nonempty Cargo tmp payload lacks independent provenance"
        else:
            profile = next((p for p in profiles if rel == p or rel.startswith(p + "/")), None)
            if profile is None:
                reason = "unclassified profile"
            elif rel != profile:
                suffix = rel[len(profile) + 1:].split("/")
                if suffix[0] not in profiles[profile]:
                    reason = "new/unclassified profile member"
                elif suffix[0] in {".fingerprint", "build", "deps", "examples", "incremental"}:
                    if suffix[0] == "deps" and len(suffix) > 1 and typ == stat.S_IFDIR:
                        reason = "unexpected directory below Cargo deps"
                elif len(suffix) > 1:
                    reason = "unclassified tree below profile executable/lock"
                elif typ != stat.S_IFREG:
                    reason = "profile executable/lock is not a regular output"
        if reason:
            unknown.append({"relative": rel, "reason": reason, "mode": node["m"],
                            "bytes": node["z"]})
    return unknown

def mentions(text, prefixes):
    return [p for p in prefixes
            if re.search(re.escape(p) + r"(?=$|[/\s:\x00,'\"=])", text)]

def mounts(pid):
    data = pathlib.Path("/proc", str(pid), "mountinfo").read_text()
    need(len(data) < 4 * 1024 * 1024, "mountinfo bound")
    rows = []
    for line in data.splitlines():
        pre, post = line.split(" - ", 1)
        a, b = pre.split(), post.split()
        major, minor = (int(x) for x in a[2].split(":"))
        rows.append({"dev": os.makedev(major, minor), "root": decpath(a[3]),
                     "point": decpath(a[4]), "fstype": b[0],
                     "source": decpath(b[1]), "super": b[2], "id": a[0]})
    return rows

def process_birth(pid):
    text = pathlib.Path("/proc", str(pid), "stat").read_text()
    return int(text.rsplit(")", 1)[1].split()[19])

def fresh_references(paths, top, nodes):
    before()
    dev = nodes[""]["d"]
    identities = {(n["d"], n["i"]) for n in nodes.values()}
    own_mounts = mounts(os.getpid())
    fs_paths = []
    for path in paths:
        cover = [m for m in own_mounts if below(path, m["point"])]
        need(cover, "host filesystem mount mapping absent")
        parent = max(cover, key=lambda m: len(m["point"]))
        need(parent["dev"] == dev, "candidate filesystem changed")
        rel = os.path.relpath(path, parent["point"])
        fs_paths.append(os.path.normpath(os.path.join(parent["root"], rel)))
    namespaces = {}
    refs = []
    errors = []
    counters = collections.Counter()
    aliases_record = []
    for label in os.listdir("/proc"):
        if not label.isdigit() or int(label) == os.getpid():
            continue
        before()
        pid = int(label)
        proc = pathlib.Path("/proc", label)
        try:
            birth = process_birth(pid)
            namespace = os.readlink(proc / "ns/mnt")
            if namespace not in namespaces:
                table = mounts(pid)
                prefixes = set(paths)
                blocks = []
                for m in table:
                    if m["dev"] != dev:
                        continue
                    for original, fs_path in zip(paths, fs_paths):
                        if below(fs_path, m["root"]):
                            alias = os.path.normpath(os.path.join(m["point"], os.path.relpath(fs_path, m["root"])))
                            prefixes.add(alias)
                        if below(m["root"], fs_path):
                            blocks.append({"kind": "candidate-used-as-mount-source", "mount": m,
                                           "candidate": original})
                for m in table:
                    for alias in prefixes:
                        if below(m["point"], alias):
                            blocks.append({"kind": "mountpoint-at-or-below-candidate", "mount": m,
                                           "alias": alias})
                    if m["fstype"] == "overlay":
                        for option in m["super"].split(","):
                            key, sep, value = option.partition("=")
                            if not sep or key not in {"lowerdir", "upperdir", "workdir"}:
                                continue
                            for component in value.split(":"):
                                component = decpath(component)
                                if component.startswith("/") and any(
                                        below(component, alias) or
                                        (component != "/" and below(alias, component))
                                        for alias in prefixes):
                                    blocks.append({"kind": "overlay-input-overlap", "option": key,
                                                   "component": component, "mount": m})
                namespaces[namespace] = {"prefixes": sorted(prefixes), "blocks": blocks,
                                         "representative_pid": pid}
                aliases_record.append({"namespace": namespace, "representative_pid": pid,
                                       "candidate_aliases": sorted(prefixes), "blocks": blocks})
            prefixes = namespaces[namespace]["prefixes"]
            if namespaces[namespace]["blocks"]:
                refs.append({"kind": "structural-mount-use", "pid": pid,
                             "start_ticks": birth, "namespace": namespace})
            for role in ["cwd", "exe", "root"]:
                try:
                    target = os.readlink(proc / role)
                    inode = os.stat(proc / role)
                    if mentions(target, prefixes + ([top] if role == "cwd" else [])) or (
                            inode.st_dev, inode.st_ino) in identities:
                        refs.append({"kind": role, "pid": pid, "start_ticks": birth, "path": target})
                except FileNotFoundError:
                    pass
            argv = (proc / "cmdline").read_bytes()
            need(len(argv) <= 1048576, "process argv bound")
            for index, arg in enumerate(argv.split(b"\0")):
                if mentions(arg.decode(errors="replace"), prefixes + [top]):
                    refs.append({"kind": "argv", "pid": pid, "start_ticks": birth, "index": index})
            env = (proc / "environ").read_bytes()
            need(len(env) <= 2097152, "process environment bound")
            for field in env.split(b"\0"):
                key, sep, value = field.partition(b"=")
                if sep and key in ENV_KEYS and mentions(value.decode(errors="replace"), prefixes + [top]):
                    refs.append({"kind": "build-environment", "pid": pid,
                                 "start_ticks": birth, "key": key.decode()})
            for fd in (proc / "fd").iterdir():
                counters["fd"] += 1
                need(counters["fd"] <= 600000, "whole FD bound")
                try:
                    target = os.readlink(fd)
                    inode = os.stat(fd)
                    if mentions(target, prefixes) or (inode.st_dev, inode.st_ino) in identities:
                        refs.append({"kind": "fd-or-hardlink-inode", "pid": pid,
                                     "start_ticks": birth, "fd": fd.name, "path": target})
                except FileNotFoundError:
                    pass
            mapping = (proc / "maps").read_text()
            need(len(mapping) <= 16 * 1024 * 1024, "process maps bound")
            counters["maps"] += 1
            for line in mapping.splitlines():
                fields = line.split(None, 5)
                if len(fields) < 5:
                    continue
                major, minor = (int(x, 16) for x in fields[3].split(":"))
                inode = (os.makedev(major, minor), int(fields[4]))
                path = decpath(fields[5]) if len(fields) == 6 else ""
                if inode in identities or mentions(path, prefixes):
                    refs.append({"kind": "map-or-hardlink-inode", "pid": pid,
                                 "start_ticks": birth, "path": path})
            need(process_birth(pid) == birth, "process birth changed during reference guard")
            counters["processes"] += 1
        except (FileNotFoundError, ProcessLookupError):
            pass
        except (PermissionError, OSError) as exc:
            errors.append({"pid": pid, "type": type(exc).__name__, "errno": getattr(exc, "errno", None)})
    locks = []
    for line in pathlib.Path("/proc/locks").read_text().splitlines():
        for word in line.split():
            if re.fullmatch(r"[0-9a-f]+:[0-9a-f]+:[0-9]+", word):
                a, b, c = word.split(":")
                if (os.makedev(int(a, 16), int(b, 16)), int(c)) in identities:
                    locks.append(line)
    need(not errors, "incomplete process guard: " + json.dumps(errors[:10]))
    need(not refs and not locks, "active owner/mount/lock reference: " +
         json.dumps({"refs": refs[:12], "locks": locks[:12],
                     "mounts": [x for x in aliases_record if x["blocks"]][:5]}))
    return {"counters": dict(counters), "mount_namespaces": len(namespaces),
            "namespace_alias_mapping": aliases_record, "references": [], "locks": [], "errors": []}

def same_inventory(original, current, renamed=False):
    need(set(original) == set(current), "recursive member roster changed")
    for rel in original:
        a, b = original[rel], current[rel]
        ignored = {"ct"} if renamed and rel == "" else set()
        need(all(a.get(k) == b.get(k) for k in set(a) | set(b) if k not in ignored),
             "recursive metadata changed: " + rel)


def allocated(nodes):
    seen = set()
    total = 0
    for row in nodes.values():
        key = (row["d"], row["i"])
        if key not in seen:
            seen.add(key)
            total += row["b"] * 512
    return total

def command(argv, cwd=None, timeout=15):
    before()
    result = subprocess.run(argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=min(timeout, max(0.001, END-time.monotonic())),
                            env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"})
    need(result.returncode == 0, argv[0] + " read failed " + str(result.returncode))
    return result.stdout

def source_guard():
    before()
    s = SPEC['source_guard']
    prefix = ['/usr/bin/sudo', '-n', '-H', '-u', 'qq', '--', '/usr/bin/git',
              '--no-optional-locks', '-C', SPEC['repository']]
    ids = command(prefix + ['rev-parse', 'HEAD', 'HEAD^{tree}']).decode().splitlines()
    status = command(prefix + ['status', '--porcelain=v1', '--untracked-files=all']).decode()
    staged = command(prefix + ['diff', '--cached', '--name-only', '-z'])
    need(ids == [s['base_head'], s['base_tree']] and
         status.strip() == s['expected_git_status_stripped'] and staged == b'',
         'current exact nine-file source candidate changed')
    names = command(prefix + ['ls-files', '--cached', '--others', '--exclude-standard', '-z']).split(b'\0')
    need(names[-1] == b'' and len(names[:-1]) == len(set(names[:-1])), 'Git roster differs')
    rows = {}; total = 0
    for encoded_name in names[:-1]:
        before(); relative = os.fsdecode(encoded_name)
        need(not relative.startswith('/') and '..' not in pathlib.PurePosixPath(relative).parts,
             'nonordinary Git member')
        path = os.path.join(SPEC['repository'], relative)
        first = f9(os.lstat(path))
        if stat.S_ISLNK(first[2]):
            body = os.fsencode(os.readlink(path))
        else:
            need(stat.S_ISREG(first[2]) and first[6] <= 16 * 1024**2, 'unscanned source type/size')
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                need(f9(os.fstat(fd)) == first, 'source descriptor changed')
                chunks = []
                while True:
                    part = os.read(fd, 1024**2)
                    if not part: break
                    chunks.append(part)
                body = b''.join(chunks)
                need(f9(os.fstat(fd)) == first, 'source changed during complete read')
            finally: os.close(fd)
        need(f9(os.lstat(path)) == first and len(body) == first[6], 'source member name/body changed')
        need(not mentions(body.decode(errors='replace'), [SPEC['candidate_root'], 'pm-target']),
             'current maintained source consumes the pm debug cache: ' + relative)
        rows[relative] = {'f9': first, 'sha256': sha(body), 'bytes': len(body)}
        total += len(body)
    for relative, old in s['files'].items():
        need(rows[relative]['sha256'] == old['sha256'] and rows[relative]['bytes'] == old['bytes'],
             'authorized dirty source bytes changed: ' + relative)
    for relative, expected in s['six_core_unchanged'].items():
        need(rows[relative]['sha256'] == expected, 'original boot core changed')
    need(command(prefix + ['rev-parse', 'HEAD', 'HEAD^{tree}']).decode().splitlines() == ids and
         command(prefix + ['status', '--porcelain=v1', '--untracked-files=all']).decode() == status,
         'source identity changed across full closure read')
    return {'head': ids[0], 'tree': ids[1], 'clean': False, 'status': status,
            'members': rows, 'bytes': total, 'references': []}

def future_units_guard(prefixes):
    paths = set(command(['/usr/bin/systemctl','show','--property=UnitPath','--value']).decode().split())
    managers = json.loads(command(['/usr/bin/systemctl','list-units','user@*.service','--all','--output=json','--no-pager']))
    users = []
    for row in managers:
        match = re.fullmatch(r'user@([0-9]+)\.service', row['unit'])
        if not match or row.get('active') != 'active': continue
        uid = int(match.group(1)); name = pwd.getpwuid(uid).pw_name
        cmd = ['/usr/bin/sudo','-n','-H','-u',name,'--','/usr/bin/env',
               'XDG_RUNTIME_DIR=/run/user/'+str(uid),
               'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/'+str(uid)+'/bus',
               '/usr/bin/systemctl','--user','show','--property=UnitPath','--value']
        observed = command(cmd).decode().split(); paths.update(observed)
        users.append({'uid':uid,'unit_paths':observed})
    need(paths and all(p.startswith('/') for p in paths), 'actual manager UnitPath unavailable')
    roots = sorted({os.path.realpath(p) for p in paths if os.path.isdir(p)})
    seen = set(); rows = []; count = 0
    for root in roots + ['/etc/droidloom']:
        if not os.path.isdir(root): continue
        for parent, dirs, names in os.walk(root, followlinks=False):
            before()
            for name in dirs[:]:
                p = os.path.join(parent,name)
                if os.path.islink(p):
                    need(not mentions(os.path.realpath(p), prefixes), 'future unit directory aliases candidate')
                    dirs.remove(name)
            for name in names:
                p = os.path.join(parent,name); first = os.lstat(p)
                if stat.S_ISLNK(first.st_mode):
                    original_link = os.readlink(p)
                    need(not mentions(os.path.realpath(p), prefixes), 'future unit aliases candidate')
                    if os.path.realpath(p) == '/dev/null': continue
                resolved = os.path.realpath(p)
                if resolved in seen: continue
                seen.add(resolved); count += 1; need(count <= 12000, 'actual unit/config roster bound')
                try:
                    st = os.stat(p)
                    need(stat.S_ISREG(st.st_mode) and st.st_size <= 4*1024**2, 'unscanned actual unit/config')
                    body = pathlib.Path(p).read_bytes()
                    need(f9(os.stat(p)) == f9(st), 'actual unit/config changed while read')
                except FileNotFoundError:
                    if stat.S_ISLNK(first.st_mode):
                        target = os.readlink(p)
                        need(target == original_link and f9(os.lstat(p)) == f9(first) and
                             os.path.realpath(p) == resolved,
                             'actual dangling unit/config alias changed')
                        need(not mentions(target, prefixes + ['pm-target']) and
                             not mentions(resolved, prefixes), 'dangling unit aliases pm debug cache')
                        try:
                            os.stat(p)
                        except FileNotFoundError:
                            pass
                        else:
                            raise Refuse('actual dangling alias target became available')
                        need(f9(os.lstat(p)) == f9(first) and os.readlink(p) == original_link and
                             os.path.realpath(p) == resolved, 'actual dangling alias changed after absence check')
                        rows.append({'path':p,'resolved':resolved,'kind':'dangling-symlink',
                                     'f9':f9(first),'link_target':target,'target_absent':True})
                    else:
                        raise Refuse('actual unit/config disappeared during read: ' + p)
                    continue
                need(not mentions(body.decode(errors='replace'), prefixes + ['pm-target']),
                     'actual unit/config consumes pm debug cache: ' + p)
                rows.append({'path':p,'resolved':resolved,'f9':f9(st),'sha256':sha(body)})
    return {'actual_unit_paths':sorted(paths),'active_user_managers':users,'files':rows,'references':[]}

import pwd

SPEC = {'schema': 'p4.exact-pm-debug-readonly-spec.v1', 'repository': '/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1/source', 'candidate_root': '/home/qq/work/p4-continued-production-20261127-2ab09bea-r1/continuation-74dffb61/pm-target', 'candidate': '/home/qq/work/p4-continued-production-20261127-2ab09bea-r1/continuation-74dffb61/pm-target/debug', 'parent_node': [66306, 72382183, 16832, 1000, 1000, 4, 4096, 1796402353048110085, 1796402353048110085], 'debug_node': [66306, 72382185, 16832, 1000, 1000, 7, 4096, 1796447378791449920, 1796447378791449920], 'marker_node': [66306, 72382988, 33152, 1000, 1000, 1, 248, 1796402353048631377, 1796402353048631377], 'debug_members': ['.cargo-lock', '.fingerprint', 'build', 'deps', 'droidloom-runtime-inputs', 'droidloom-source', 'droidloom-source.d', 'droidloom-update', 'examples', 'incremental', 'normal-complete-original-producer-build', 'normal-complete-original-producer-build.d', 'sms-original-guardian-check', 'sms-original-guardian-check.d'], 'source_guard': {'schema': 'p4.r32.exact-nine-frozen-source-comparison.v1', 'base_head': '34f4dbe04326a196d903928c509b092adba80acd', 'base_tree': 'ec46e7ce11d55437d3775f7435e6cfca18ec1b4b', 'expected_git_status_stripped': 'M android/framework/droidloom-readiness/board-policy/apparmor/droidloom-working-application\n M android/framework/droidloom-readiness/board-policy/apparmor/droidloom-working-privateprep\n M android/framework/droidloom-readiness/board-policy/apparmor/droidloom-working-qualification\n M android/framework/droidloom-readiness/board-policy/ubuntu-real-root-file_contexts\n M android/framework/droidloom-readiness/board-policy/verify_working_qualification.py\n M runtime/droidloom-supervisor/src/working_qualification.rs\n M runtime/droidloom-supervisor/src/working_qualification_source.rs\n M runtime/droidloom-supervisor/src/working_qualification_witness.rs\n?? runtime/droidloom-supervisor/src/working_qualification_inputs.rs', 'expected_staged_paths': [], 'files': {'android/framework/droidloom-readiness/board-policy/apparmor/droidloom-working-application': {'bytes': 22110, 'sha256': '1c5f354df72eb5b8040c3dcc0126507de78e1b8da8af6de2c275066a4d571942'}, 'android/framework/droidloom-readiness/board-policy/apparmor/droidloom-working-privateprep': {'bytes': 33772, 'sha256': '35e0299d72937c9b01b5c07f2cfaae88a49b6322b4889eeb4f16734b9ff21320'}, 'android/framework/droidloom-readiness/board-policy/apparmor/droidloom-working-qualification': {'bytes': 8510, 'sha256': '5036f7f811be09163c7ca5cea3a09f8084fba650ea329d264e7e2f19b95279f9'}, 'android/framework/droidloom-readiness/board-policy/ubuntu-real-root-file_contexts': {'bytes': 49081, 'sha256': '5ff4cb6fc0c8353f97a95744a09d0f9f3b52e23ce4ffa0f08f73a5e34d60e4d8'}, 'android/framework/droidloom-readiness/board-policy/verify_working_qualification.py': {'bytes': 304535, 'sha256': '2e1d4dccb7697f08890e17a607514a5b33bbc4580de7aacb08fb4273d6c8c67c'}, 'runtime/droidloom-supervisor/src/working_qualification.rs': {'bytes': 26989, 'sha256': '2b6aeb16cbaf4e8f775af2391e4ec6c78dbddeb307810313214bcc91dc98f541'}, 'runtime/droidloom-supervisor/src/working_qualification_inputs.rs': {'bytes': 23548, 'sha256': 'b61c6ceabaee69f081ccb0d5969ea17c36aaa54f5896ad23128e4e92349cf381'}, 'runtime/droidloom-supervisor/src/working_qualification_source.rs': {'bytes': 19489, 'sha256': 'ea1d54e0120663665567e903ea3ee012de1088e106a2d9d7e00baebe6ac4ca11'}, 'runtime/droidloom-supervisor/src/working_qualification_witness.rs': {'bytes': 10828, 'sha256': '355706491104f1cdc612b7c6a689ade47d6562667cc73ef1d5b217108da2c1f6'}}, 'six_core_unchanged': {'runtime/droidloom-supervisor/src/working_qualification_boot.rs': 'fd12a3b3073266af78df2c7955949b838507047021d6c6318ed1a2b0f0235537', 'runtime/droidloom-supervisor/src/native_working_contract.rs': '507f2f31f2798e3ade851662735eda3236ac9d0d322c1fad8ef7d6a6181311a7', 'runtime/droidloom-supervisor/src/normal_boot_contract.rs': '2e7da754d3ed48f0ea399f76c2f9eeecfaecc2c85be0f1d96b818a090f982c2a', 'runtime/droidloom-supervisor/src/production_commit_source.rs': '6d14505e8f48c887513aeb018c3c2039db71c6831c84eba689eed4c8e5f32a42', 'runtime/droidloom-supervisor/src/physical_qualification_socket.rs': 'a43053dbdd5a076728cef5066fc166b38d8e777bb04752d35bdd41a4fd0ba59d', 'runtime/droidloom-applications/src/working_dispatch.rs': '240938db82626e69e81d4d151f12619ad03a4fe9cf8638cde790cf9f311395c8'}, 'actual_fixture_receipt_sha256': '2ff6a8982ebd846d2e6c5cfc57250f48cd95e51529ced3d11287c5810c8d298a', 'actual_label_receipt_sha256': '6df0c3fd959ba1b45bb90021585f6746996322e609cebe37bb97f690cd4de30a', 'source_writer_frozen': True, 'actual_future_snapshot_required': True, 'source_is_clean': False}, 'control_roots': ['/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1', '/home/qq/work/p4-native-guardian-repair-20261205-handoff', '/home/qq/work/p4-webview15958-post-native-077a-20261205-r1/controls'], 'prior_layout': {'path': '/workspace/scratch/cc15097a39fc/p4-capacity-results/p4-secondary-layouts-offload-qualification-r1.json', 'sha256': '585c6ac2bb956be27d21407f2cbbd1ecd14eb18b751f3c35afcda1ace695863e'}, 'authorized_effects': 'only original pm-target/debug rename to protected quarantine and manifest unlink after separate reviewed actual binding'}
AUDIT = '/var/lib/droidloom-qualification/p4-pm-debug-readonly-cc15097a-20261205-r1'
END = time.monotonic() + 180
MAX_NODES = 400000
FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
ENV_KEYS = {b'CARGO_TARGET_DIR', b'CARGO_BUILD_TARGET_DIR', b'CARGO_BUILD_BUILD_DIR',
            b'OUT_DIR', b'OUT_DIR_COMMON_BASE', b'ANDROID_PRODUCT_OUT',
            b'ANDROID_HOST_OUT', b'RUSTC_WRAPPER', b'RUSTC_WORKSPACE_WRAPPER'}


def f9(st):
    return [st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns]


def sha(body):
    return hashlib.sha256(body).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def save(name, value, raw=False):
    body = value if raw else encode(value)
    afd = open_dir(AUDIT)
    fd = None
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=afd)
        at = 0
        while at < len(body):
            count = os.write(fd, body[at:])
            need(count > 0, 'audit short write')
            at += count
        os.fsync(fd)
        os.fsync(afd)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(afd)
    return {'path': AUDIT + '/' + name, 'bytes': len(body), 'sha256': sha(body)}


def fixed_small(path, limit):
    pfd, name = open_parent(path)
    fd = None
    try:
        old = f9(os.stat(name, dir_fd=pfd, follow_symlinks=False))
        need(stat.S_ISREG(old[2]) and old[5] == 1 and 0 <= old[6] <= limit,
             'small original marker shape')
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                     os.O_CLOEXEC, dir_fd=pfd)
        need(f9(os.fstat(fd)) == old, 'small marker open raced')
        pieces = []
        remaining = limit + 1
        while remaining:
            before()
            part = os.read(fd, min(65536, remaining))
            if not part:
                break
            remaining -= len(part)
            pieces.append(part)
        body = b''.join(pieces)
        need(len(body) == old[6] and f9(os.fstat(fd)) == old and
             f9(os.stat(name, dir_fd=pfd, follow_symlinks=False)) == old,
             'small marker complete read raced')
        return {'path': path, 'node': old, 'bytes': len(body),
                'sha256': sha(body), 'text': body.decode('utf-8')}
    finally:
        if fd is not None:
            os.close(fd)
        os.close(pfd)


def profile_classification(nodes):
    # The reused Cargo classifier sees the actual parent-relative debug names.
    # Only this view is prefixed; the held original manifest is never rewritten.
    relative = {'': dict(nodes['']), 'debug': {**nodes[''], 'r': 'debug'}}
    for name, row in nodes.items():
        if name:
            relative['debug/' + name] = {**row, 'r': 'debug/' + name}
    description = {'cargo_output_evidence': {
        'top_level_members': ['debug'],
        'profiles': [{'relative': 'debug', 'member_names': SPEC['debug_members']}]}}
    unknown = classify(relative, description)
    links = collections.defaultdict(list)
    for name, row in nodes.items():
        need((row['u'], row['g']) == (1000, 1000) and not row['m'] & 0o022,
             'Cargo cache ownership or writable custody changed: ' + name)
        if not stat.S_ISDIR(row['m']):
            links[(row['d'], row['i'])].append(name)
    escaped = []
    for identity, names in links.items():
        values = {nodes[name]['n'] for name in names}
        if values != {len(names)}:
            escaped.append({'dev': identity[0], 'ino': identity[1],
                            'inside_links': len(names), 'observed_nlink': sorted(values),
                            'relative_names': names})
    need(not unknown, 'unknown or potentially unique input objects: ' + json.dumps(unknown[:20]))
    need(not escaped, 'hardlink leaves the sole candidate debug tree: ' + json.dumps(escaped[:20]))
    return {'unknown': [], 'external_hardlinks': [], 'unique_nondirectory_inodes': len(links)}


def original_parent():
    root = SPEC['candidate_root']
    fd = open_dir(root)
    try:
        node = f9(os.fstat(fd))
        need(node == SPEC['parent_node'], 'original pm-target directory changed')
        names = sorted(os.listdir(fd))
        need(names == ['.pm-copy-complete.json', '.rustc_info.json', 'debug', 'tmp'],
             'original pm-target top-level roster changed')
        markers = [fixed_small(root + '/' + name, 16384)
                   for name in ['.pm-copy-complete.json', '.rustc_info.json']]
        need(markers[0]['bytes'] == 248 and markers[0]['node'] == SPEC['marker_node'],
             'original 248-byte copy marker changed')
        tmp = os.stat('tmp', dir_fd=fd, follow_symlinks=False)
        need(stat.S_ISDIR(tmp.st_mode), 'retained Cargo tmp is not original directory')
        need(f9(os.fstat(fd)) == node and sorted(os.listdir(fd)) == names,
             'retained parent roster changed while read')
        return {'path': root, 'node': node, 'members': names,
                'retained_markers': markers, 'retained_tmp_node': f9(tmp)}
    finally:
        os.close(fd)


def current_controls():
    prefixes = [SPEC['candidate'], SPEC['candidate_root'], 'pm-target']
    roots = list(SPEC['control_roots'])
    work = '/home/qq/work'
    for name in sorted(os.listdir(work)):
        if name.startswith('p4-webview15958-post-native-cc15097a-20261205-'):
            root = os.path.join(work, name)
            if os.path.isdir(root) and not os.path.islink(root):
                roots.append(root)
    rows = []
    hits = []
    seen = set()
    for root in sorted(set(roots)):
        if not os.path.isdir(root):
            continue
        for parent, dirs, names in os.walk(root, followlinks=False):
            depth = len(pathlib.Path(parent).relative_to(root).parts)
            dirs[:] = [d for d in dirs if depth < 2 and d in {'controls', 'scripts', 'plans'}
                       and not os.path.islink(os.path.join(parent, d))]
            for name in names:
                before()
                path = os.path.join(parent, name)
                if path in seen:
                    continue
                seen.add(path)
                first = os.lstat(path)
                if stat.S_ISLNK(first.st_mode):
                    if mentions(os.path.realpath(path), prefixes):
                        hits.append({'path': path, 'kind': 'control-alias'})
                    continue
                if pathlib.Path(name).suffix not in {'.py', '.sh', '.json', '.toml', '.service', '.conf'}:
                    continue
                if not stat.S_ISREG(first.st_mode):
                    continue
                need(first.st_size <= 4 * 1024**2, 'unscanned current control: ' + path)
                body = pathlib.Path(path).read_bytes()
                need(f9(os.lstat(path)) == f9(first) and len(body) == first.st_size,
                     'current control changed during read')
                rows.append({'path': path, 'node': f9(first), 'bytes': len(body), 'sha256': sha(body)})
                if mentions(body.decode(errors='replace'), prefixes):
                    hits.append({'path': path, 'kind': 'control-content-reference',
                                 'bytes': len(body), 'sha256': sha(body)})
    return {'roots': sorted(set(roots)), 'files': rows, 'references': hits}


def cached_managers():
    # Actual cached inactive/transient manager state can survive file removal.
    properties = ['Id', 'Names', 'FragmentPath', 'SourcePath', 'WorkingDirectory',
                  'RootDirectory', 'RootImage', 'ExecStart', 'ExecStartPre', 'ExecStartPost',
                  'ExecStop', 'ExecStopPost', 'Environment', 'EnvironmentFiles',
                  'BindPaths', 'BindReadOnlyPaths', 'ReadWritePaths', 'ReadOnlyPaths',
                  'RequiresMountsFor', 'WantsMountsFor']
    prefix = ['/usr/bin/systemctl']
    bases = [prefix]
    managers = json.loads(command(prefix + ['list-units', 'user@*.service', '--all',
                                          '--output=json', '--no-pager']))
    for row in managers:
        match = re.fullmatch(r'user@([0-9]+)\.service', row['unit'])
        if match and row.get('active') == 'active':
            uid = int(match.group(1))
            user = pwd.getpwuid(uid).pw_name
            bases.append(['/usr/bin/sudo', '-n', '-H', '-u', user, '--', '/usr/bin/env',
                          'XDG_RUNTIME_DIR=/run/user/' + str(uid),
                          'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/' + str(uid) + '/bus',
                          '/usr/bin/systemctl', '--user'])
    facts = []
    refs = []
    for base in bases:
        before()
        units = json.loads(command(base + ['list-units', '--all', '--output=json', '--no-pager']))
        names = [row['unit'] for row in units]
        need(names and len(names) == len(set(names)) and len(names) <= 6000,
             'actual cached unit roster bound')
        body = command(base + ['show', '--all', '--no-pager',
                               '--property=' + ','.join(properties), '--'] + names, timeout=10)
        need(len(body) <= 8 * 1024**2, 'cached manager properties bound')
        blocks = body.decode().split('\n\n')
        count = 0
        for block in blocks:
            if not block.strip():
                continue
            values = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
            unit = values.get('Id')
            if unit:
                count += 1
            for key, value in values.items():
                if mentions(value, [SPEC['candidate'], SPEC['candidate_root'], 'pm-target']):
                    refs.append({'manager': base[-1], 'unit': unit, 'property': key})
        facts.append({'manager_argv': base, 'property_count': len(properties),
                      'units_requested': len(names), 'units_observed': count,
                      'bytes': len(body), 'sha256': sha(body)})
    need(all(f['units_observed'] >= f['units_requested'] for f in facts),
         'cached unit observation omitted requested members')
    return {'managers': facts, 'references': refs}






def bounded_unlink(rootfd, nodes, progress):
    removed_links = collections.Counter()
    expected_ctime = {}
    removed = 0
    files = [r for r in nodes if r and not stat.S_ISDIR(nodes[r]["m"])]
    dirs = [r for r in nodes if r and stat.S_ISDIR(nodes[r]["m"])]
    for rel in sorted(files, key=lambda r: (r.count("/"), r), reverse=True):
        before()
        parent, sep, leaf = rel.rpartition("/")
        fd = relative_dir(rootfd, parent)
        held = None
        try:
            expected = nodes[rel]
            held = os.open(leaf, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            now = snapshot(os.fstat(held))
            need(snapshot(os.stat(leaf, dir_fd=fd, follow_symlinks=False)) == now,
                 "original member name changed at O_PATH open: " + rel)
            identity = (expected["d"], expected["i"])
            count = removed_links[identity]
            for key in ["d", "i", "m", "u", "g", "z", "mt", "b"]:
                need(now[key] == expected[key], "original member changed before unlink: " + rel)
            need(now["n"] == expected["n"] - count, "link count changed outside owned unlink: " + rel)
            need(now["ct"] == expected_ctime.get(identity, expected["ct"]),
                 "member ctime differs from owned unlink ledger: " + rel)
            if "l" in expected:
                need(os.readlink(leaf, dir_fd=fd) == expected["l"], "symlink target changed")
            os.unlink(leaf, dir_fd=fd)
            after = snapshot(os.fstat(held))
            need(all(after[key] == now[key] for key in ["d", "i", "m", "u", "g", "z", "mt", "b"])
                 and after["n"] == now["n"] - 1,
                 "held original inode changed outside the one unlink: " + rel)
            expected_ctime[identity] = after["ct"]
            removed_links[identity] += 1
            removed += 1
            if removed % 2000 == 0:
                progress(removed)
        finally:
            if held is not None:
                os.close(held)
            os.close(fd)
    for rel in sorted(dirs, key=lambda r: (r.count("/"), r), reverse=True):
        before()
        parent, sep, leaf = rel.rpartition("/")
        fd = relative_dir(rootfd, parent)
        child = None
        try:
            expected = nodes[rel]
            now = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
            need((now.st_dev, now.st_ino, now.st_mode, now.st_uid, now.st_gid) ==
                 (expected["d"], expected["i"], expected["m"], expected["u"], expected["g"]),
                 "original directory changed before rmdir")
            child = os.open(leaf, FLAGS, dir_fd=fd)
            need(not os.listdir(child), "unlisted/new member retained: " + rel)
            os.rmdir(leaf, dir_fd=fd)
            removed += 1
        finally:
            if child is not None:
                os.close(child)
            os.close(fd)
    need(not os.listdir(rootfd), "unlisted/new root member retained")
    os.fsync(rootfd)
    return removed


"""One reviewed pm-target/debug retirement; no other path can be selected."""
EXPECTED = {'reviewed_original_inventory': True, 'failed_readonly_result': {'path': '/var/lib/droidloom-qualification/p4-pm-debug-readonly-cc15097a-20261205-r1/RESULT.json', 'bytes': 6169, 'sha256': 'e832db305d582b373a61cf9941d76ced381a94a62e04bb898a203f4146964304'}, 'manifest': {'bytes': 134001, 'path': '/var/lib/droidloom-qualification/p4-pm-debug-readonly-cc15097a-20261205-r1/ORIGINAL-NODES.json.gz', 'sha256': '7abc07602ad1ae2d2024ae3ff643391f741bea63984baa8d951150722f50aa07', 'uncompressed_bytes': 1572343, 'uncompressed_sha256': '6d23d77272e647a176f2b4173e0f0db2b403b802f9b92ea87f413573d9f5542c'}, 'helper_node': [66306, 82466529, 33261, 0, 0, 1, 430757456, 1796491794693944626, 1796491795523915135], 'helper_original_reference': {'path': '/workspace/scratch/cc15097a39fc/p4-apps-incoming-retirement-r1/SPEC.json', 'bytes': 120243, 'sha256': '53af4f662bc03371c6336b132401c6415134f3d9c92c28de229f2da9ab748a5a', 'same_current_helper_proved_by_result': 'abcd95db22e74da80c3f7de4fd46ff30c15ca0faa61f0441c7f0bb399187f7fe'}, 'reviewed_report_references': [{'bytes': 678527, 'kind': 'control-content-reference', 'path': '/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1/CAPACITY-SECONDARY-LAYOUTS-OFFLOAD-QUALIFICATION-cc15097a-r1.json', 'sha256': '585c6ac2bb956be27d21407f2cbbd1ecd14eb18b751f3c35afcda1ace695863e'}, {'bytes': 2002942, 'kind': 'control-content-reference', 'path': '/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1/P4-OLD-OUTPUT-CAPACITY-CANDIDATES-r2.json', 'sha256': '2dda8a516c01681b778a4ba725adccab26e31f508d95e85e2c9b23ee4607a937'}, {'bytes': 97418, 'kind': 'control-content-reference', 'path': '/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1/P4-OLD-OUTPUT-CAPACITY-SUMMARY-r2.json', 'sha256': '805566a6fff472156b91b8efb7be5ae63238e3f05241f1f9bf258d541b4c0125'}, {'bytes': 616602, 'kind': 'control-content-reference', 'path': '/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1/CAPACITY-REMAINING-CROSS-HARDLINK-AND-TOPROOTS-cc15097a-r1.json', 'sha256': 'c2db6d8970f12230f6fa6e3bfa8844c9f9bf4a5239fd4812b0aa3433f2486d45'}, {'bytes': 262304, 'kind': 'control-content-reference', 'path': '/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1/P4-OLD-OUTPUT-CAPACITY-REVIEW-r2.json', 'sha256': '14996e50dc880600b7a3d120408ddea1d6f78ec5be9fce71d1f319f8a378beb0'}], 'reviewed_report_sha256': ['585c6ac2bb956be27d21407f2cbbd1ecd14eb18b751f3c35afcda1ace695863e', '2dda8a516c01681b778a4ba725adccab26e31f508d95e85e2c9b23ee4607a937', '805566a6fff472156b91b8efb7be5ae63238e3f05241f1f9bf258d541b4c0125', 'c2db6d8970f12230f6fa6e3bfa8844c9f9bf4a5239fd4812b0aa3433f2486d45', '14996e50dc880600b7a3d120408ddea1d6f78ec5be9fce71d1f319f8a378beb0']}
AUDIT = '/var/lib/droidloom-qualification/p4-pm-debug-retirement-cc15097a-20261205-r1'
END = time.monotonic() + 300


def verify_failed_readonly():
    pin = EXPECTED['failed_readonly_result']
    required = '/var/lib/droidloom-qualification/p4-pm-debug-readonly-cc15097a-20261205-r1/RESULT.json'
    need(pin['path'] == required, 'only the original failed read-only receipt is bound')
    observed = fixed_small(required, 32768)
    need(observed['bytes'] == pin['bytes'] and observed['sha256'] == pin['sha256'] and
         observed['node'][3:6] == [0, 0, 1] and not observed['node'][2] & 0o077,
         'original failed read-only receipt custody or bytes changed')
    result = json.loads(observed['text'])
    need(result['candidate'] == SPEC['candidate'] and result['manifest'] == EXPECTED['manifest'] and
         result['read_only_for_candidate'] is True and result['deletion_admission'] is False and
         result['eligible_for_separate_review'] is False and result['error_type'] == 'Refuse' and
         result['error'] == 'broken actual unit/config alias',
         'original read-only failure must remain explicit; no successful admission is inferred')
    return {'path': required, 'node': observed['node'], 'bytes': observed['bytes'],
            'sha256': observed['sha256'], 'original_failed_readonly_preserved': True}


def load_original_manifest():
    pin = EXPECTED['manifest']
    required = '/var/lib/droidloom-qualification/p4-pm-debug-readonly-cc15097a-20261205-r1/ORIGINAL-NODES.json.gz'
    need(pin['path'] == required and 0 < pin['bytes'] <= 32 * 1024**2,
         'only the reviewed original read-only manifest may be consumed')
    need(0 < pin['uncompressed_bytes'] <= 128 * 1024**2,
         'original uncompressed inventory exceeds fixed bound')
    pfd, name = open_parent(required)
    fd = None
    try:
        old = f9(os.stat(name, dir_fd=pfd, follow_symlinks=False))
        need(stat.S_ISREG(old[2]) and old[3:6] == [0, 0, 1] and
             not old[2] & 0o077 and old[6] == pin['bytes'], 'original private manifest custody')
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=pfd)
        need(f9(os.fstat(fd)) == old, 'original manifest open raced')
        chunks = []
        size = 0
        while size <= pin['bytes']:
            part = os.read(fd, min(1024**2, pin['bytes'] + 1 - size))
            if not part:
                break
            size += len(part)
            chunks.append(part)
        compressed = b''.join(chunks)
        need(len(compressed) == pin['bytes'] and sha(compressed) == pin['sha256'] and
             f9(os.fstat(fd)) == old and f9(os.stat(name, dir_fd=pfd, follow_symlinks=False)) == old,
             'original manifest bytes or name changed')
        import io
        with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode='rb') as stream:
            raw = stream.read(pin['uncompressed_bytes'] + 1)
        need(len(raw) == pin['uncompressed_bytes'] <= 128 * 1024**2 and
             sha(raw) == pin['uncompressed_sha256'], 'original inventory decompression bound or hash')
        result = json.loads(raw)
        need(result['path'] == SPEC['candidate'] and isinstance(result['nodes'], dict),
             'original inventory belongs to another path')
        return result['nodes']
    finally:
        if fd is not None:
            os.close(fd)
        os.close(pfd)


def retained_parent_after(original, debug_present):
    root = SPEC['candidate_root']
    fd = open_dir(root)
    try:
        current = f9(os.fstat(fd))
        need(current[:5] == original['node'][:5], 'retained parent inode/custody changed')
        names = ['.pm-copy-complete.json', '.rustc_info.json', 'tmp']
        if debug_present:
            names.append('debug')
        need(sorted(os.listdir(fd)) == sorted(names), 'retained parent gained or lost another member')
        for marker in original['retained_markers']:
            need(fixed_small(marker['path'], 16384) == marker, 'retained original marker changed')
        need(f9(os.stat('tmp', dir_fd=fd, follow_symlinks=False)) == original['retained_tmp_node'],
             'retained original tmp changed')
        return {'node': current, 'members': sorted(names), 'markers_unchanged': True,
                'parent_mtime_ctime_change_from_debug_rename_is_expected': not debug_present}
    finally:
        os.close(fd)


def protected_inputs():
    root = '/var/lib/droidloom-build-inputs/apps41/64186adabe82af35ea05fd0aaa652673a6174545aa14ca3fbb6206b93abd2e42'
    helper = '/usr/libexec/droidloom-build-inputs/apps41/64186adabe82af35ea05fd0aaa652673a6174545aa14ca3fbb6206b93abd2e42/droidloom-update'
    for path in [root, helper, SPEC['repository']]:
        need(not below(path, SPEC['candidate']) and not below(SPEC['candidate'], path),
             'sole candidate overlaps protected current inputs')
    fd = open_dir(root)
    try:
        nodes = inventory(fd)
    finally:
        os.close(fd)
    need(len(nodes) == 75 and sum(stat.S_ISREG(n['m']) for n in nodes.values()) == 72,
         'canonical 72 input metadata roster changed')
    pfd, name = open_parent(helper)
    try:
        node = f9(os.stat(name, dir_fd=pfd, follow_symlinks=False))
        need(node == EXPECTED['helper_node'], 'current R31 protected helper metadata changed')
    finally:
        os.close(pfd)
    return {'canonical_root': root, 'nodes': nodes, 'helper_path': helper, 'helper_node': node}


def rename_once(parent, source_name, dest, target_name):
    libc = ctypes.CDLL(None, use_errno=True)
    fn = libc.renameat2
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    if fn(parent, os.fsencode(source_name), dest, os.fsencode(target_name), 1):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    os.fsync(parent)
    os.fsync(dest)


def controls_admission(observed):
    # Only individually reviewed, unchanged historical readonly report references
    # may be ignored. No executable/controller reference has a generic exemption.
    expected = EXPECTED['reviewed_report_references']
    need(sorted(observed['references'], key=lambda row: row['path']) ==
         sorted(expected, key=lambda row: row['path']), 'current control reference set changed')
    for row in expected:
        need(row['kind'] == 'control-content-reference' and row['path'].endswith('.json') and
             row['sha256'] in EXPECTED['reviewed_report_sha256'], 'unapproved controller reference')


def main():
    need(os.getresuid() == os.getresgid() == (0, 0, 0), 'root original retirement custody')
    need(EXPECTED is not None and EXPECTED['reviewed_original_inventory'] is True,
         'reviewed original inventory must be bound; current admission is still required below')
    need(SPEC['candidate'] == '/home/qq/work/p4-continued-production-20261127-2ab09bea-r1/continuation-74dffb61/pm-target/debug',
         'only the exact original pm debug tree is in scope')
    failed_readonly = verify_failed_readonly()
    original = load_original_manifest()
    pfd, name = open_parent(AUDIT)
    try:
        st = os.fstat(pfd)
        need(st.st_uid == st.st_gid == 0 and not st.st_mode & 0o022, 'audit parent not protected')
        os.mkdir(name, 0o700, dir_fd=pfd)
        os.fsync(pfd)
    finally:
        os.close(pfd)
    save('APPROVED-BINDING.json', {'spec': SPEC, 'expected': EXPECTED})
    auditfd = open_dir(AUDIT)
    parentfd = rootfd = None
    quarantine_attempted = False
    renamed = False
    unlink_started = False
    phase = 'precheck'
    result = {'schema': 'p4.exact-pm-debug-retirement.v1', 'candidate': SPEC['candidate'],
              'audit_root': AUDIT, 'deleted': False, 'source_clean_claimed': False,
              'no_source_or_marker_removed': True, 'no_process_stop_or_signal': True,
              'original_failed_readonly': failed_readonly}
    try:
        before()
        parent_before = original_parent()
        result['retained_parent_before'] = parent_before
        parentfd, leaf = open_parent(SPEC['candidate'])
        rootfd = os.open(leaf, FLAGS, dir_fd=parentfd)
        nodes = inventory(rootfd)
        same_inventory(original, nodes)
        profile_classification(nodes)
        result['nodes'] = len(nodes)
        result['allocated_bytes'] = allocated(nodes)
        protected_before = protected_inputs()
        save('PROTECTED-BEFORE.json', protected_before)
        source_before = source_guard()
        save('SOURCE-BEFORE.json.gz', gzip.compress(encode(source_before), mtime=0), raw=True)
        controls_admission(current_controls())
        future_units_guard([SPEC['candidate'], SPEC['candidate_root']])
        need(not cached_managers()['references'], 'cached manager still references original pm target')
        refs = fresh_references([SPEC['candidate']], SPEC['candidate_root'], nodes)
        save('LIVE-REFERENCES-BEFORE.json', refs)
        same_inventory(nodes, inventory(rootfd))
        need(source_guard() == source_before, 'original full source closure changed before rename')
        need(original_parent() == parent_before and protected_inputs() == protected_before,
             'original retained marker/current input changed before rename')
        need(snapshot(os.stat(leaf, dir_fd=parentfd, follow_symlinks=False)) == snapshot(os.fstat(rootfd)),
             'original held debug path changed before rename')
        space = os.statvfs('/home/qq/work')
        result['available_bytes_before'] = space.f_bavail * space.f_frsize
        save('INTENT-QUARANTINE.json', {'original': SPEC['candidate'],
             'node': f9(os.fstat(rootfd)), 'destination': AUDIT + '/debug',
             'manifest': EXPECTED['manifest'], 'effect_once': True})
        phase = 'quarantine_attempted'
        quarantine_attempted = True
        rename_once(parentfd, leaf, auditfd, 'debug')
        renamed = True
        phase = 'quarantined'
        save('QUARANTINED.json', {'original_path_absent': not os.path.lexists(SPEC['candidate']),
             'node_after': f9(os.fstat(rootfd)), 'expected_root_ctime_changed': True})
        need(not os.path.lexists(SPEC['candidate']), 'original debug name reappeared')
        need(f9(os.stat('debug', dir_fd=auditfd, follow_symlinks=False)) == f9(os.fstat(rootfd)),
             'quarantine original inode lost')
        same_inventory(nodes, inventory(rootfd), renamed=True)
        profile_classification(nodes)
        refs = fresh_references([SPEC['candidate'], AUDIT + '/debug'], SPEC['candidate_root'], nodes)
        save('LIVE-REFERENCES-AFTER-RENAME.json', refs)
        need(source_guard() == source_before and protected_inputs() == protected_before,
             'source or canonical inputs changed after rename')
        retained_parent_after(parent_before, False)
        save('INTENT-UNLINK.json', {'manifest': EXPECTED['manifest'], 'nodes': len(nodes),
             'only_original_inodes': True, 'all_nondirectory_links_internal': True})
        unlink_started = True
        phase = 'unlink_started'
        removed = bounded_unlink(rootfd, nodes, lambda count: print(json.dumps({'unlink_progress': count}), flush=True))
        need(not os.listdir(rootfd), 'unlisted member kept in quarantine')
        now = os.stat('debug', dir_fd=auditfd, follow_symlinks=False)
        need((now.st_dev, now.st_ino) == (nodes['']['d'], nodes['']['i']), 'final root inode changed')
        os.rmdir('debug', dir_fd=auditfd)
        os.fsync(auditfd)
        phase = 'deleted'
        need(not os.path.lexists(SPEC['candidate']) and not os.path.lexists(AUDIT + '/debug'),
             'original or quarantine path reappeared')
        result['retained_parent_after'] = retained_parent_after(parent_before, False)
        need(protected_inputs() == protected_before and source_guard() == source_before,
             'current protected inputs or source changed after deletion')
        result.update({'deleted': True, 'removed_manifest_nodes': removed + 1,
                       'canonical_72_and_helper_unchanged': True,
                       'exact_nine_dirty_full_source_unchanged': True})
    except BaseException as error:
        result.update({'error_type': type(error).__name__, 'error': str(error)[:4096],
                       'phase': phase, 'quarantine_attempted': quarantine_attempted,
                       'quarantined': renamed, 'unlink_started': unlink_started,
                       'unknown_result_requires_original_identity_reconcile': quarantine_attempted})
        # No uncertain rename/unlink is repeated. Retain any original quarantine;
        # no automatic replay or restoration after an attempted mutation.
    finally:
        for fd in [rootfd, parentfd, auditfd]:
            if fd is not None:
                os.close(fd)
        space = os.statvfs('/home/qq/work')
        result['available_bytes_after'] = space.f_bavail * space.f_frsize
        result['free_delta_includes_other_writers'] = True
        result['completed_wall_ns'] = time.time_ns()
        pin = save('RESULT.json', result)
        print(json.dumps({'result': pin, 'observation': result}, separators=(',', ':')), flush=True)
    if not result['deleted']:
        raise SystemExit(2)


if __name__ == '__main__':
    main()
