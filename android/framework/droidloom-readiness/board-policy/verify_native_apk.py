"""Close the fixed helper creator, installed-APK reader and immutable copies.

The ACL and role tables are independent source expectations, never regenerated
from a candidate policy. Source/FC/AA admission is followed by full raw inbound
and outbound AV, ioctl, transition, context and constrained-vector readback.
Passing this verifier grants no Android installation or application readiness.
"""
import ctypes
import hashlib
import json
import re
from collections import defaultdict
from pathlib import PurePosixPath

from derive_shared_payload_cgroup_policy import Decision, Policy
from verify_working_qualification import (
    _Index as CommonIndex, _forms, _atoms, _canonical, _hash, _xvalues,
    _fixed_aliases, FLOW_TAGS, TRANSITION_TAGS, CONTEXT_TAGS,
)

CREATOR = "droidloom_working_apk_payload_creator"
READER = "droidloom_native_leaf_apk_reader"
COPY = "droidloom_native_leaf_apk_copy"
SOURCE = "droidloom_native_helper_source"
BROKER = "droidloom_broker"
SUBJECTS = frozenset((CREATOR, READER))
OWNED = SUBJECTS | {COPY, SOURCE}
GROUPS = {"p4_native_apk_children": SUBJECTS}
ANCESTOR_PAIR = (BROKER, "p4_linux_native_leaf_source_t")
MAX_MATRIX_ROWS = 250000
CONTRACT_SHA256 = "c6bfd21612e3a10af41c2d14d84f2d4dd64edb8e54d944a9665d8477a8a66018"
PROFILE = "droidloom-native-leaf-apk-reader"

# Reviewed operations of the two fixed children. This literal is deliberately
# separate from linux-native-apk.cil and the compiled candidate's projection.
FIXED_ACL = r"""
(allow droidloom_broker p4_native_apk_children (process (transition getattr sigkill)))
(allow droidloom_broker p4_native_apk_children (process2 (nnp_transition nosuid_transition)))
(allow p4_native_apk_children droidloom_container_entry_exec_t (file (getattr open read map execute entrypoint)))
(allow p4_native_apk_children p4_linux_elf_interpreter_t (file (getattr open read map execute)))
(allow p4_native_apk_children p4_linux_runtime_lib_t (file (getattr open read map execute)))
(allow p4_native_apk_children p4_linux_console_ld_cache_native_config_t (file (getattr open read map)))
(allow p4_native_apk_children p4_linux_rootdir_t (dir (getattr search)))
(allow p4_native_apk_children p4_linux_etc_dir_t (dir (getattr search)))
(allow p4_native_apk_children p4_linux_usrmerge_link_t (lnk_file (getattr read)))
(allow p4_native_apk_children self (process (getcap)))
(allow p4_native_apk_children droidloom_broker (process (getattr sigchld)))
(allow p4_native_apk_children droidloom_broker (fd (use)))
(allow droidloom_broker p4_native_apk_children (fd (use)))
(allow p4_native_apk_children droidloom_broker (fifo_file (getattr read)))
(allow p4_native_apk_children droidloom_broker (unix_stream_socket (getattr getopt read write)))
(allow p4_native_apk_children proc (dir (getattr search)))
(allow p4_native_apk_children proc (lnk_file (getattr read)))
(allow p4_native_apk_children proc (filesystem (getattr)))
(allow p4_native_apk_children self (dir (getattr search)))
(allow p4_native_apk_children self (file (getattr open read)))
(allow p4_native_apk_children self (lnk_file (getattr read)))
(allow p4_native_apk_children p4_kernel_pid_handle_t (file (getattr)))
(allow p4_native_apk_children tmpfs (filesystem (getattr)))
(allow droidloom_native_helper_source labeledfs (filesystem (associate)))
(allow droidloom_broker droidloom_native_helper_source (dir (getattr search open read)))
(allow droidloom_broker droidloom_native_helper_source (file (getattr open read)))
(allow droidloom_broker p4_linux_native_leaf_source_t (dir (getattr search)))
(allow droidloom_working_apk_payload_creator droidloom_native_helper_source (file (getattr read)))
(allow p4_linux_working_privateprep_t droidloom_native_helper_source (dir (getattr search open read)))
(allow p4_linux_working_privateprep_t droidloom_native_helper_source (file (getattr open read)))
(allow p4_linux_working_application_t droidloom_native_helper_source (dir (getattr search open read)))
(allow p4_linux_working_application_t droidloom_native_helper_source (file (getattr open read)))
(typetransition droidloom_working_apk_payload_creator tmpfs file droidloom_apk_payload)
(typetransition droidloom_working_apk_payload_creator tmpfs memfd_file droidloom_apk_payload)
(allow droidloom_working_apk_payload_creator droidloom_apk_payload (file (getattr open read write)))
(allow droidloom_working_apk_payload_creator droidloom_apk_payload (memfd_file (getattr open read write)))
(allow droidloom_native_leaf_apk_reader kernel (fd (use)))
(allow droidloom_native_leaf_apk_reader droidloom_metadata_observer (fd (use)))
(allow droidloom_native_leaf_apk_reader rootfs (dir (getattr read search)))
(allow droidloom_native_leaf_apk_reader system_file (dir (getattr search)))
(allow droidloom_native_leaf_apk_reader system_data_root_file (dir (getattr search)))
(allow droidloom_native_leaf_apk_reader system_data_file (dir (getattr search)))
(allow droidloom_native_leaf_apk_reader apk_data_file (dir (getattr search)))
(allow droidloom_native_leaf_apk_reader apex_mnt_dir (dir (getattr search)))
(allow droidloom_native_leaf_apk_reader rootfs (lnk_file (getattr read)))
(allow droidloom_native_leaf_apk_reader system_file (lnk_file (getattr read)))
(allow droidloom_native_leaf_apk_reader apex_mnt_dir (lnk_file (getattr read)))
(allow droidloom_native_leaf_apk_reader system_file (file (getattr open read)))
(allow droidloom_native_leaf_apk_reader apk_data_file (file (getattr open read)))
(allow droidloom_native_leaf_apk_copy tmpfs (filesystem (associate)))
(typetransition droidloom_native_leaf_apk_reader tmpfs file droidloom_native_leaf_apk_copy)
(typetransition droidloom_native_leaf_apk_reader tmpfs memfd_file droidloom_native_leaf_apk_copy)
(allow droidloom_native_leaf_apk_reader droidloom_native_leaf_apk_copy (file (getattr open read write setattr)))
(allow droidloom_native_leaf_apk_reader droidloom_native_leaf_apk_copy (memfd_file (getattr open read write setattr)))
(allow droidloom_broker droidloom_native_leaf_apk_copy (file (getattr read)))
(allow droidloom_broker droidloom_native_leaf_apk_copy (memfd_file (getattr read)))
(allow p4_linux_working_privateprep_t droidloom_native_leaf_apk_reader (fd (use)))
(allow p4_linux_working_application_t droidloom_native_leaf_apk_reader (fd (use)))
(allow p4_linux_working_privateprep_t droidloom_native_leaf_apk_copy (file (getattr read)))
(allow p4_linux_working_privateprep_t droidloom_native_leaf_apk_copy (memfd_file (getattr read)))
(allow p4_linux_working_application_t droidloom_native_leaf_apk_copy (file (getattr read)))
(allow p4_linux_working_application_t droidloom_native_leaf_apk_copy (memfd_file (getattr read)))
"""


class _Index(CommonIndex):
    def expected(self, expression):
        if isinstance(expression, str) and expression in GROUPS:
            return GROUPS[expression]
        if isinstance(expression, str) and expression in self.types:
            return frozenset((expression,))
        raise ValueError("Unreviewed native APK expectation: " + str(expression))


def _relevant(source, target):
    return source in OWNED or target in OWNED or (source, target) == ANCESTOR_PAIR


def _contains_owned(value):
    return any(token in OWNED for token in _atoms(value))


def _project(forms, index, *, expected=False, owned=OWNED,
             extra_pairs=frozenset((ANCESTOR_PAIR,)), extra_edges=frozenset(),
             constraint_prefix="p4_native_apk_"):
    def contains(value):
        return any(token in owned for token in _atoms(value))
    def relevant(source, target, kind):
        return source in owned or target in owned or (source, target) in extra_pairs or (source, target, kind) in extra_edges
    resolve = index.expected if expected else index.members
    matrix = defaultdict(set)
    transitions, contexts = set(), set()
    for f in forms:
        tag = f[0]
        if tag in FLOW_TAGS:
            if len(f) != 4 or not isinstance(f[3], list):
                raise ValueError("Unmodeled native APK raw rule")
            sources = resolve(f[1])
            targets = None if f[2] == "self" else resolve(f[2])
            touched = bool(sources & owned or (targets is not None and targets & owned))
            touched |= targets is not None and any(s in sources and t in targets for s, t in extra_pairs)
            touched |= targets is not None and any(s in sources and t in targets for s, t, _ in extra_edges)
            if not touched:
                continue
            if tag.endswith("x"):
                if len(f[3]) != 3 or f[3][0] != "ioctl" or f[3][1] not in index.classes:
                    raise ValueError("Unmodeled native APK ioctl")
                kind, values = f[3][1], _xvalues(f[3][2])
            else:
                if len(f[3]) != 2 or f[3][0] not in index.classes:
                    raise ValueError("Unknown native APK class")
                kind, names = f[3]
                if not isinstance(names, list) or not set(names) <= index.classes[kind]:
                    raise ValueError("Unknown native APK permission")
                values = set(names)
            for source in sources:
                for target in ({source} if targets is None else targets):
                    if relevant(source, target, kind):
                        matrix[(tag, source, target, kind)].update(values)
                        if len(matrix) > MAX_MATRIX_ROWS:
                            raise ValueError("Native APK matrix exceeds its finite bound")
        elif tag in TRANSITION_TAGS:
            if len(f) not in (5, 6):
                raise ValueError("Unmodeled native APK transition")
            sources, targets = resolve(f[1]), resolve(f[2])
            output = f[-1]
            if sources & owned or targets & owned or contains(output):
                if tag != "typetransition" or output not in index.types:
                    raise ValueError("Unreviewed native APK transition kind")
                for source in sources:
                    for target in targets:
                        if source in owned or target in owned or output in owned:
                            transitions.add((tag, source, target, f[3], f[4] if len(f) == 6 else "", output))
        elif tag in ("typepermissive", "typebounds") and contains(f):
            raise ValueError("Native APK authority is permissive or bounded")
        elif tag in CONTEXT_TAGS and contains(f):
            contexts.add(_canonical(f))
        elif tag in ("constrain", "mlsconstrain", "validatetrans", "mlsvalidatetrans"):
            if contains(f) or any(constraint_prefix in t for t in _atoms(f)):
                raise ValueError("Native APK introduced a constraint exception")
        elif tag not in ("type", "typeattribute", "typeattributeset", "roletype",
                         "class", "common", "classcommon", "expandtypeattribute"):
            if any(t in owned or (t in index.definitions and index.members(t) & owned)
                   for t in _atoms(f)):
                raise ValueError("Unmodeled nested native APK authority")
    return {k: frozenset(v) for k, v in matrix.items() if v}, transitions, contexts


def _validate_membership(index):
    if not OWNED <= index.types or index.members("p4_native_apk_children") != SUBJECTS:
        raise ValueError("Native APK concrete type/child roster differs")
    if not OWNED <= index.members("p4_all_board_owned"):
        raise ValueError("Native APK escaped original Android board separation")
    for group in ("domain", "coredomain", "mlstrustedsubject", "mlstrustedobject", "netdomain",
                  "p4_linux_procs", "p4_linux_data", "p4_linux_native_processes", "p4_linux_mac_roles"):
        if index.members(group) & OWNED:
            raise ValueError("Native APK gained an inherited role: " + group)
    for name in OWNED:
        if index.roles[name] != ({"object_r", "r"} if name in SUBJECTS else {"object_r"}):
            raise ValueError("Native APK role binding differs: " + name)


def _expectation(index, aliases):
    matrix, transitions, contexts = _project(_forms(FIXED_ACL), index, expected=True)
    expanded = defaultdict(set, {k: set(v) for k, v in matrix.items()})
    for row in aliases:
        for subject in SUBJECTS:
            values = matrix.get(("allow", subject, row["source"], row["class"]), ())
            expanded[("allow", subject, row["target"], row["class"])].update(values)
    return {k: frozenset(v) for k, v in expanded.items() if v}, transitions, contexts


def _compare(actual, wanted):
    for label, observed, expected in zip(("raw AV/ioctl", "transitions", "contexts"), actual, wanted):
        if observed != expected:
            changed = ([list(k) for k in sorted(set(observed) | set(expected))
                        if observed.get(k, frozenset()) != expected.get(k, frozenset())]
                       if isinstance(observed, dict) else sorted(observed ^ expected))
            raise ValueError("Native APK " + label + " differs: " + repr(changed[:16]))


def _contract(here):
    raw = (here / "native-apk-source.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != CONTRACT_SHA256:
        raise ValueError("Native APK independent source contract differs")
    value = json.loads(raw)
    files = value["helper_source_files"]
    directories = value["helper_source_directories"]
    paths = [row["path"] for row in files]
    if (value["schema"] != "droidloom.native-apk-policy-source.v1" or value["runtime_qualified"] is not False
            or len(files) != 48 or len(set(paths)) != 48 or len(directories) != 34
            or len(set(directories)) != 34):
        raise ValueError("Native APK source roster differs")
    for row in files:
        path = PurePosixPath(row["path"])
        if (not path.is_absolute() or ".." in path.parts or str(path) != row["path"]
                or row["bytes"] <= 0 or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])):
            raise ValueError("Invalid fixed native helper source")
    if value.get("helper_source_ancestors") != ['/usr/libexec/droidloom/native-application-leaves/prebuilt-state-fixtures', '/usr/libexec/droidloom/native-application-leaves/prebuilt-state-fixtures/20261128-r1', '/usr/libexec/droidloom/native-application-leaves/prebuilt-state-fixtures/20261129-r1']:
        raise ValueError("Fixed metadata-only helper ancestor roster differs")
    return value


def source_inputs(here):
    value = json.loads((here / "native-apk-source.json").read_text())
    return [here / "native-apk-source.json", *(here / "../../../.." / n for n in value["source_pins"]),
            *(here / "apparmor" / name for name in (PROFILE, "droidloom-production-broker", "droidloom-working-privateprep", "droidloom-working-application"))]


def _file_contexts(here, value):
    rows = []
    for name in ("ubuntu-native-file_contexts", "ubuntu-real-root-file_contexts", "linux-service-file_contexts"):
        for raw in (here / name).read_text().splitlines():
            line = raw.split("#", 1)[0].strip()
            if any(":" + label + ":" in line for label in OWNED):
                rows.append(line)
    expected = [re.escape(p) + " -d u:object_r:" + SOURCE + ":s0"
                for p in value["helper_source_directories"]]
    expected += [re.escape(row["path"]) + " -- u:object_r:" + SOURCE + ":s0"
                 for row in value["helper_source_files"]]
    if sorted(rows) != sorted(expected):
        raise ValueError("Native helper source exact path/type closure differs")
    real_root = (here / "ubuntu-real-root-file_contexts").read_text().splitlines()
    for path in value["helper_source_ancestors"]:
        expected = re.escape(path) + " -d u:object_r:p4_linux_native_leaf_source_t:s0"
        if real_root.count(expected) != 1:
            raise ValueError("Native helper metadata ancestor label differs")


def _helper_apparmor(profile, text, value):
    start = "# BEGIN fixed native helper sources (closed by verify_native_apk.py)"
    end = "# END fixed native helper sources"
    if text.count(start) != 1 or text.count(end) != 1:
        raise ValueError("Native helper AppArmor block is absent or repeated")
    actual = [line.strip() for line in text.split(start, 1)[1].split(end, 1)[0].splitlines() if line.strip()]
    if profile not in ("droidloom-production-broker", "droidloom-working-privateprep", "droidloom-working-application"):
        raise ValueError("Unreviewed native helper source reader")
    paths = [row["path"] for row in value["helper_source_files"]]
    directories = set()
    for path in paths:
        for parent in PurePosixPath(path).parents:
            if str(parent).startswith("/usr/libexec"):
                directories.add(str(parent) + "/")
    expected = sorted(p + " r," for p in [*directories, *paths])
    if sorted(actual) != expected:
        raise ValueError("Native helper AppArmor exact source closure differs: " + profile)


def verify_sources(here):
    value = _contract(here)
    checked = {}
    for name, expected in value["source_pins"].items():
        raw = (here / "../../../.." / name).read_bytes()
        actual = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        if actual != expected:
            raise ValueError("Changed native APK causal source: " + name)
        checked[name] = actual
    _file_contexts(here, value)
    for name in ("droidloom-production-broker", "droidloom-working-privateprep", "droidloom-working-application"):
        _helper_apparmor(name, (here / "apparmor" / name).read_text(), value)
    # The Reader's complete independent profile is pinned, not an inferred
    # subset of whichever permissions happen to appear in a current candidate.
    reader = (here / "apparmor" / PROFILE).read_bytes()
    if {"bytes": len(reader), "sha256": hashlib.sha256(reader).hexdigest()} != value["reader_apparmor"]:
        raise ValueError("Native APK reader AppArmor closure changed")
    return checked


def verify(library, binary, exported, here):
    sources = verify_sources(here)
    forms = _forms(exported.read_text())
    index = _Index(forms)
    _validate_membership(index)
    aliases = _fixed_aliases(here)
    expected = _expectation(index, aliases)
    actual = _project(forms, index)
    _compare(actual, expected)
    policy = Policy(library, binary)
    sids, classes, checks = {}, {}, []

    def context(name, level="s0"):
        roles = index.roles[name]
        role = "r" if "r" in roles else "system_r" if "system_r" in roles else "object_r"
        return f"u:{role}:{name}:{level}"

    def sid(value):
        if value not in sids:
            number = ctypes.c_uint32()
            raw = value.encode()
            if policy.lib.sepol_context_to_sid(raw, len(raw) + 1, ctypes.byref(number)):
                raise ValueError("Invalid native APK linked context: " + value)
            sids[value] = number.value
        return sids[value]

    def exact(subject, target, kind, wanted):
        if kind not in classes:
            classes[kind] = policy.permissions(kind, sorted(index.classes[kind]))
        number, bits = classes[kind]
        result = Decision()
        if policy.lib.sepol_compute_av(sid(subject), sid(target), number,
                                      sum(bits.values()), ctypes.byref(result)):
            raise ValueError("Cannot query native APK constrained authority")
        allowed = frozenset(n for n, bit in bits.items() if result.allowed & bit)
        if allowed != frozenset(wanted):
            raise ValueError(f"Native APK constrained AV differs: {subject} -> {target} {kind}: {sorted(allowed)} != {sorted(wanted)}")
        checks.append([subject, target, kind, sorted(allowed)])

    for (tag, subject, target, kind), bits in sorted(expected[0].items()):
        if tag == "allow":
            exact(context(subject), context(target), kind, bits)
    for subject in SUBJECTS:
        for kind in ("capability", "capability2", "cap_userns", "cap2_userns"):
            exact(context(subject), context(subject), kind, ())
        for kind in ("binder", "security", "dbus"):
            exact(context(subject), context("kernel"), kind, ())
        for level in ("s0", "s0:c0", "s0:c1,c2", "s0:c512,c768", "s0:c0.c1023"):
            for kind in ("file", "dir"):
                exact(context(subject), context("app_data_file", level), kind, ())
    rows = [[*key, sorted(value)] for key, value in sorted(actual[0].items())]
    return {"schema": "droidloom.native-apk-policy-readback.v1",
            "concrete_types": 4, "fixed_children": 2, "helper_source_files": 40,
            "helper_source_directories": 30, "normal_aliases": len(aliases),
            "raw_authority_rows": len(rows), "raw_authority_sha256": _hash(rows),
            "transitions": len(actual[1]), "context_bindings": len(actual[2]),
            "constrained_vectors": len(checks), "constrained_sha256": _hash(checks),
            "source_contract_sha256": CONTRACT_SHA256, "source_files": sources,
            "runtime_qualified": False}


# Fixed original-Main audio output: separate endpoint set, no APK-child grants.
# The literal is independent of linux-native-audio.cil and all candidate output.
AUDIO = "droidloom_audio_output"
AUDIO_EXEC = "droidloom_audio_output_exec"
AUDIO_CONFIG = "droidloom_audio_output_config"
AUDIO_CONTROL = "droidloom_frontend_audio_control_socket"
AUDIO_ANDROID = "droidloom_frontend_audio_android_socket"
AUDIO_OWNED = frozenset((AUDIO, AUDIO_EXEC, AUDIO_CONFIG, AUDIO_CONTROL, AUDIO_ANDROID))
AUDIO_PROFILE = "droidloom-audio-output"
AUDIO_CONTRACT_SHA256 = "7f44b189d7b00128bc85d8c96deb6d49df8aae149033b276b9186ce714142b71"
AUDIO_OLD_EDGES = frozenset((
    (BROKER, "hal_audio_default", "dir"),
    (BROKER, "hal_audio_default", "file"),
    (BROKER, "hal_audio_default", "lnk_file"),
    (BROKER, "hal_audio_default", "memfd_file"),
    (BROKER, "vendor_apex_file", "dir"),
    (BROKER, "vendor_apex_file", "file"),
    (BROKER, "vendor_configs_file", "dir"),
    (BROKER, "vendor_configs_file", "file"),
    (BROKER, "hal_audio_default_exec", "file"),
    (BROKER, "apex_mnt_dir", "dir"),
    (BROKER, "apex_mnt_dir", "lnk_file"),
    ("hal_audio_default", "droidloom_frontend_android_dir", "dir"),
    ("hal_audio_default", BROKER, "unix_stream_socket"),
))
AUDIO_FIXED_ACL = r"""
(typetransition p4_linux_user_executor_t droidloom_audio_output_exec process droidloom_audio_output)
(allow p4_linux_user_executor_t droidloom_audio_output_exec (file (getattr open read execute map)))
(allow p4_linux_user_executor_t droidloom_audio_output (process (transition siginh rlimitinh)))
(allow p4_linux_user_executor_t droidloom_audio_output (process2 (nnp_transition)))
(allow droidloom_audio_output droidloom_audio_output_exec (file (getattr open read execute map entrypoint)))
(allow droidloom_audio_output p4_linux_user_executor_t (fd (use)))
(allow droidloom_audio_output p4_linux_user_manager_t (fd (use)))
(allow droidloom_audio_output p4_linux_user_manager_t (process (sigchld)))
(allow p4_linux_user_manager_t droidloom_audio_output (process (getattr signull signal sigkill sigstop)))
(allow droidloom_audio_output_exec labeledfs (filesystem (associate)))
(allow droidloom_audio_output_config labeledfs (filesystem (associate)))
(allow droidloom_frontend_audio_control_socket tmpfs (filesystem (associate)))
(allow droidloom_frontend_audio_android_socket tmpfs (filesystem (associate)))
(allow droidloom_audio_output self (process (fork getattr getcap)))
(allow droidloom_audio_output self (fd (use)))
(allow droidloom_audio_output self (dir (getattr search open read)))
(allow droidloom_audio_output self (file (getattr open read)))
(allow droidloom_audio_output self (lnk_file (getattr read)))
(allow droidloom_audio_output self (unix_stream_socket (create getattr read write connect getopt setopt shutdown)))
(allow droidloom_audio_output p4_linux_user_executor_t (unix_stream_socket (getattr read write)))
(allow droidloom_audio_output p4_linux_user_manager_t (unix_stream_socket (getattr read write)))
(allow p4_linux_journald_t droidloom_audio_output (dir (getattr search)))
(allow p4_linux_journald_t droidloom_audio_output (file (getattr open read)))
(allow p4_linux_journald_t droidloom_audio_output (lnk_file (getattr read)))
(allow droidloom_audio_output p4_linux_rootdir_t (dir (getattr search)))
(allow droidloom_audio_output p4_linux_etc_dir_t (dir (getattr search)))
(allow droidloom_audio_output p4_linux_run_t (dir (getattr search)))
(allow droidloom_audio_output p4_linux_user_run_t (dir (getattr search)))
(allow droidloom_audio_output p4_linux_usrmerge_link_t (lnk_file (getattr read)))
(allow droidloom_audio_output p4_linux_runtime_lib_t (file (getattr open read execute map)))
(allow droidloom_audio_output p4_linux_elf_interpreter_t (file (getattr open read execute map)))
(allow droidloom_audio_output p4_linux_console_ld_cache_native_config_t (file (getattr open read map)))
(allow droidloom_audio_output droidloom_audio_output_config (dir (getattr search open read)))
(allow droidloom_audio_output droidloom_audio_output_config (file (getattr open read)))
(allow droidloom_audio_output proc (dir (getattr search)))
(allow droidloom_audio_output proc (lnk_file (getattr read)))
(allow droidloom_audio_output proc (filesystem (getattr)))
(allow droidloom_audio_output tmpfs (filesystem (getattr)))
(allow droidloom_audio_output null_device (chr_file (getattr read write)))
(allow droidloom_audio_output p4_linux_pipewire_socket_t (sock_file (getattr write)))
(allow droidloom_audio_output p4_linux_audio_t (unix_stream_socket (connectto)))
(allow droidloom_audio_output p4_linux_user_manager_t (unix_stream_socket (connectto)))
(allow droidloom_audio_output p4_linux_audio_t (fd (use)))
(allow p4_linux_audio_t droidloom_audio_output (fd (use)))
(typetransition droidloom_audio_output tmpfs file p4_linux_native_ipc_memfd_t)
(typetransition droidloom_audio_output tmpfs memfd_file p4_linux_native_ipc_memfd_t)
(allow droidloom_audio_output p4_linux_native_ipc_memfd_t (file (create getattr open read write map lock)))
(allow droidloom_audio_output p4_linux_native_ipc_memfd_t (memfd_file (create getattr open read write map lock)))
(typetransition droidloom_broker droidloom_frontend_dir sock_file "audio.sock" droidloom_frontend_audio_control_socket)
(typetransition droidloom_broker droidloom_frontend_android_dir sock_file "audio" droidloom_frontend_audio_android_socket)
(allow droidloom_broker droidloom_frontend_audio_control_socket (sock_file (create getattr setattr unlink)))
(allow droidloom_broker droidloom_frontend_audio_android_socket (sock_file (create getattr setattr unlink)))
(allow droidloom_audio_output droidloom_frontend_dir (dir (getattr search)))
(allow droidloom_audio_output droidloom_frontend_audio_control_socket (sock_file (getattr write)))
(allow droidloom_audio_output droidloom_broker (unix_stream_socket (connectto getattr read write getopt shutdown)))
(allow droidloom_audio_output droidloom_broker (fd (use)))
(allow droidloom_broker droidloom_audio_output (fd (use)))
(allow droidloom_broker droidloom_audio_output (dir (getattr search)))
(allow droidloom_broker droidloom_audio_output (file (getattr open read)))
(allow droidloom_broker droidloom_audio_output (lnk_file (getattr read)))
(allow droidloom_broker droidloom_audio_output_exec (file (getattr open read)))
(allow hal_audio_default droidloom_frontend_android_dir (dir (search)))
(allow hal_audio_default droidloom_frontend_audio_android_socket (sock_file (write)))
(allow hal_audio_default droidloom_broker (unix_stream_socket (connectto)))
(allow droidloom_audio_output hal_audio_default (fd (use)))
(allow droidloom_audio_output hal_audio_default (memfd_file (getattr read)))
(allow droidloom_broker hal_audio_default (dir (getattr search)))
(allow droidloom_broker hal_audio_default (file (getattr open read)))
(allow droidloom_broker hal_audio_default (lnk_file (getattr read)))
(allow droidloom_broker vendor_apex_file (dir (getattr search)))
(allow droidloom_broker vendor_apex_file (file (getattr open read)))
(allow droidloom_broker vendor_configs_file (dir (getattr search)))
(allow droidloom_broker vendor_configs_file (file (getattr open read)))
(allow droidloom_broker hal_audio_default_exec (file (getattr open read)))
(allow droidloom_broker apex_mnt_dir (dir (getattr search)))
(allow droidloom_broker apex_mnt_dir (lnk_file (getattr read)))
"""
AUDIO_FILE_CONTEXTS = (
    r"/usr/bin/droidloom\-audio\-output -- u:object_r:droidloom_audio_output_exec:s0",
    r"/usr/share/droidloom/audio -d u:object_r:droidloom_audio_output_config:s0",
    r"/usr/share/droidloom/audio/droidloom\-audio\-client\.conf -- u:object_r:droidloom_audio_output_config:s0",
    r"/run/droidloom\-frontend/audio\.sock -s u:object_r:droidloom_frontend_audio_control_socket:s0",
    r"/run/droidloom\-frontend/android/audio -s u:object_r:droidloom_frontend_audio_android_socket:s0",
)
AUDIO_GUARDS = (
    ("p4_android_files_without_query_originals", "p4_audio_android_files_without_selected",
     ("vendor_apex_file", "vendor_configs_file", "hal_audio_default_exec"), "file", ("open", "read")),
    ("p4_android_dirs_without_query_traversal", "p4_audio_android_dirs_without_selected",
     ("vendor_apex_file", "vendor_configs_file", "apex_mnt_dir"), "dir", ("search",)),
    ("p4_nonboard_except_broker_query_read", "p4_audio_nonboard_without_selected_read",
     ("hal_audio_default", "vendor_apex_file", "vendor_configs_file", "hal_audio_default_exec"), "file", ("open", "read")),
    ("p4_nonboard_except_broker_query_directories", "p4_audio_nonboard_without_selected_dirs",
     ("hal_audio_default", "vendor_apex_file", "vendor_configs_file", "apex_mnt_dir"), "dir", ("search",)),
)
AUDIO_SOURCE_PATHS = (
    "android/framework/droidloom-readiness/board-policy/verify_native_original_projection.py",
    "android/framework/droidloom-readiness/board-policy/verify_native_tcgets2_audit.py",
    "Cargo.toml", "Cargo.lock",
    "runtime/droidloom-audio-output/Cargo.toml",
    "runtime/droidloom-audio-output/src/lib.rs",
    "runtime/droidloom-audio-output/src/linux.rs",
    "runtime/droidloom-audio-output/src/main.rs",
    "runtime/droidloom-audio-output/src/production.rs",
    "runtime/droidloom-audio-output/src/pipewire_backend.rs",
    "runtime/droidloom-audio-output/src/pipewire_backend/client.conf",
    "runtime/droidloom-contracts/src/system_ext.rs",
    "runtime/droidloom-supervisor/src/main_custody.rs",
    "runtime/droidloom-supervisor/src/normal_host_release.rs",
    "runtime/droidloom-supervisor/src/production_early_frontend.rs",
    "runtime/droidloom-supervisor/src/production_early_generation.rs",
    "runtime/droidloom-supervisor/src/production_frontend_audio.rs",
    "runtime/droidloom-supervisor/src/production_frontend_observation.rs",
    "runtime/droidloom-supervisor/src/production_frontend_protocol.rs",
    "runtime/droidloom-supervisor/src/production_launcher.rs",
    "runtime/droidloom-early-boot/firststage.c",
    "runtime/droidloom-early-boot/board_policy.c",
    "runtime/droidloom-early-boot/apparmor_epoch.c",
    "tools/droidloom-update/src/android.rs",
    "tools/droidloom-update/src/main.rs",
    "tools/droidloom-update/src/assemble.rs",
    "tools/droidloom-update/src/package.rs",
    "tools/droidloom-update/src/audio_build_inputs.rs",
    "tools/droidloom-update/src/coherent_audio.rs",
    "tools/droidloom-update/src/coherent_readiness.rs",
    "tools/droidloom-update/src/container_entry_build.rs",
    "tools/droidloom-update/src/early_boot_package.rs",
    "tools/droidloom-ubuntu-fixture/src/boot.rs",
    "tools/droidloom-ubuntu-fixture/src/boot_host.rs",
    "tools/droidloom-ubuntu-fixture/src/cold_original_once_cell.rs",
    "tools/droidloom-ubuntu-fixture/src/cold_original_once_dispatch.rs",
    "tools/droidloom-ubuntu-fixture/src/cold_original_once_files.rs",
    "packaging/systemd/user/droidloom-production-audio.service",
    "android/device/droidloom_arm64/audio-apex/droidloom.audio.service.rc",
    "android/aosp-patches/0015-droidloom-pcm-output.patch",
    "android/aosp-patches/0016-droidloom-pcm-cancellation-lifecycle.patch",
    "android/aosp-patches/0017-droidloom-real-pcm-input.patch",
    "android/aosp-patches/0018-droidloom-output-readonly-memory.patch",
    "android/framework/droidloom-readiness/board-policy/linux-native-audio.cil",
    "android/framework/droidloom-readiness/board-policy/pocket4-linux-board.cil",
    "android/framework/droidloom-readiness/board-policy/ubuntu-native-session-ipc.cil",
    "android/framework/droidloom-readiness/board-policy/ubuntu-native-services.cil",
    "android/framework/droidloom-readiness/board-policy/ubuntu-native-file_contexts",
    "android/framework/droidloom-readiness/board-policy/compile_shared_kernel_policy.py",
    "android/framework/droidloom-readiness/board-policy/derive_native_console_policy.py",
    "android/framework/droidloom-readiness/board-policy/pack_pocket4_ubuntu_apparmor.py",
    "android/framework/droidloom-readiness/board-policy/apparmor/droidloom-instance-factory",
    "android/framework/droidloom-readiness/board-policy/apparmor/droidloom-production-broker",
    "android/framework/droidloom-readiness/board-policy/apparmor/droidloom-audio-output",
    "android/framework/droidloom-readiness/board-policy/apparmor/droidloom-ubuntu-journald",
)
AUDIO_BOARD_ROLES = ('droidloom-ubuntu-journald', 'droidloom-policy-loader', 'droidloom-production-android', 'droidloom-production-broker', 'droidloom-instance-launcher', 'droidloom-instance-factory', 'droidloom-native-hardware-label', 'droidloom-camera-capture', 'droidloom-native-uevent-label', 'droidloom-original-once-return', 'droidloom-working-qualification', 'droidloom-working-privateprep', 'droidloom-working-application', 'droidloom-working-qualification-return', 'droidloom-native-leaf-apk-reader', 'droidloom-production-commit', 'droidloom-production-verify', 'droidloom-audio-output')
AUDIO_LEVELS = ("s0", "s0:c0", "s0:c1,c2", "s0:c0.c1023")


class _AudioIndex(CommonIndex):
    def expected(self, value):
        if isinstance(value, str) and value in self.types:
            return frozenset((value,))
        raise ValueError("Unreviewed audio expectation: " + str(value))


def _audio_project(forms, index, *, expected=False):
    return _project(forms, index, expected=expected, owned=AUDIO_OWNED,
                    extra_pairs=frozenset(), extra_edges=AUDIO_OLD_EDGES,
                    constraint_prefix="p4_audio_")


def _audio_membership(index):
    if not AUDIO_OWNED <= index.types or not AUDIO_OWNED <= index.members("p4_all_board_owned"):
        raise ValueError("Audio concrete roster or board boundary differs")
    for group in ("domain", "coredomain", "netdomain", "mlstrustedsubject", "mlstrustedobject",
                  "p4_linux_procs", "p4_linux_data", "p4_linux_native_processes", "p4_linux_mac_roles"):
        if index.members(group) & AUDIO_OWNED:
            raise ValueError("Audio gained broad inherited authority: " + group)
    for name in AUDIO_OWNED:
        wanted = {"object_r", "system_r"} if name == AUDIO else {"object_r"}
        if index.roles[name] != wanted:
            raise ValueError("Audio role binding differs: " + name)
    for group in ("p4_native_pipewire_clients", "p4_native_ipc_memory_creators", "p4_native_ipc_memory_readers"):
        if index.members(group) & AUDIO_OWNED != {AUDIO}:
            raise ValueError("Audio shared native IPC membership differs: " + group)
    for old, new, removed, _kind, _bits in AUDIO_GUARDS:
        if old not in index.definitions:
            raise ValueError("An original audio guard disappeared: " + old)
        # A compiler may erase the new assertion-only alias; if retained its
        # complete membership must still be the independently fixed complement.
        if new in index.definitions and index.members(new) != index.members(old) - set(removed):
            raise ValueError("Audio assertion complement changed: " + new)


def _audio_expectation(index, aliases):
    matrix, transitions, contexts = _audio_project(_forms(AUDIO_FIXED_ACL), index, expected=True)
    expanded = defaultdict(set, {k: set(v) for k, v in matrix.items()})
    # Same fixed normal path partition as other native ELF clients. This never
    # learns the permissions or target types from a candidate policy.
    for row in aliases:
        bits = matrix.get(("allow", AUDIO, row["source"], row["class"]), ())
        expanded[("allow", AUDIO, row["target"], row["class"])].update(bits)
    return {k: frozenset(v) for k, v in expanded.items() if v}, transitions, contexts


def audio_source_inputs(here):
    return [here / "native-audio-source.json",
            *(here / "../../../.." / n for n in AUDIO_SOURCE_PATHS)]


def _audio_guards_source(here):
    forms = _forms((here / "linux-native-audio.cil").read_text())
    board = _forms((here / "pocket4-linux-board.cil").read_text())
    expected_retain = ["expandtypeattribute", [r[0] for r in AUDIO_GUARDS], "false"]
    if forms.count(expected_retain) != 1:
        raise ValueError("Original guard retention is not the fixed four-name declaration")
    for old, new, removed, kind, bits in AUDIO_GUARDS:
        declaration = ["typeattributeset", new, ["and", [old], ["not", list(removed)]]]
        if forms.count(declaration) != 1:
            raise ValueError("Audio source guard is not the fixed original complement")
        wanted = ["neverallow", BROKER, new, [kind, list(bits)]]
        if board.count(wanted) != 1 or any(
                f[0] == "neverallow" and len(f) > 2 and f[1:3] == [BROKER, old] for f in board):
            raise ValueError("Audio board assertion hook differs")


def verify_audio_sources(here):
    raw = (here / "native-audio-source.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != AUDIO_CONTRACT_SHA256:
        raise ValueError("Independent audio source contract changed")
    value = json.loads(raw)
    if (value.get("schema") != "droidloom.native-audio-policy-source.v1"
            or value.get("runtime_qualified") is not False
            or set(value.get("source_pins", {})) != set(AUDIO_SOURCE_PATHS)
            or value.get("concrete_types") != sorted(AUDIO_OWNED)
            or value.get("normal_board_profiles") != 18
            or value.get("normal_ubuntu_profiles") != 165
            or value.get("host_profile") != AUDIO_PROFILE
            or value.get("hal_apparmor") != "unconfined"
            or value.get("caller_selected_paths_allowed") is not False):
        raise ValueError("Fixed audio source/schema/role contract differs")
    checked = {}
    for name in AUDIO_SOURCE_PATHS:
        body = (here / "../../../.." / name).read_bytes()
        pin = {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        if pin != value["source_pins"][name]:
            raise ValueError("Changed audio causal source: " + name)
        checked[name] = pin
    rows = []
    for p in here.glob("*file_contexts"):
        for raw in p.read_text().splitlines():
            line = raw.split("#", 1)[0].strip()
            if any(":" + n + ":" in line for n in AUDIO_OWNED):
                rows.append(line)
    if sorted(rows) != sorted(AUDIO_FILE_CONTEXTS):
        raise ValueError("Audio endpoint/ELF/configuration exact label paths differ")
    _audio_guards_source(here)
    unit = (here / "../../../../packaging/systemd/user/droidloom-production-audio.service").read_text()
    fixed = ("ConditionUser=1000", "ExecStart=/usr/bin/droidloom-audio-output --production",
             "AppArmorProfile=droidloom-audio-output", "NoNewPrivileges=yes",
             "CapabilityBoundingSet=", "AmbientCapabilities=", "Restart=no",
             "LimitNOFILE=256", "MemoryMax=128M", "TasksMax=16")
    if any(unit.splitlines().count(line) != 1 for line in fixed):
        raise ValueError("Normal audio unit identity or finite limits differ")
    return checked


def _audio_archive(here):
    value = json.loads((here / "pocket4-board-inputs.lock.json").read_text())
    aa = value["files"]["ubuntu-apparmor.profiles"]
    order = aa["board_profile_order"]
    if (aa["active_sources"] != 165 or tuple(order) != AUDIO_BOARD_ROLES
            or set(aa["board_profiles"]) != set(order)):
        raise ValueError("Current audio requires the normal complete 183-profile archive")
    body = (here / "apparmor" / AUDIO_PROFILE).read_bytes()
    if aa["board_profiles"][AUDIO_PROFILE]["source_sha256"] != hashlib.sha256(body).hexdigest():
        raise ValueError("Current audio AppArmor archive binds different source")
    # The normal packer and early consumer check every actual compiled blob;
    # do not invent a new compiled hash before normal materialization.
    return {"profiles": 183, "archive_bytes": aa["size"], "archive_sha256": aa["sha256"]}


def verify_audio(library, binary, exported, here):
    from verify_native_tcgets2_audit import verify_reviewed_original_authority
    sources = verify_audio_sources(here)
    archive = _audio_archive(here)
    text = exported.read_text()
    original = verify_reviewed_original_authority(text)
    forms = _forms(text)
    index = _AudioIndex(forms)
    _audio_membership(index)
    aliases = _fixed_aliases(here)
    expected = _audio_expectation(index, aliases)
    actual = _audio_project(forms, index)
    _compare(actual, expected)
    policy = Policy(library, binary)
    sids, classes, checks = {}, {}, []

    def context(name, level):
        roles = index.roles[name]
        role = "r" if "r" in roles else "system_r" if "system_r" in roles else "object_r"
        return f"u:{role}:{name}:{level}"

    def sid(value):
        if value not in sids:
            number = ctypes.c_uint32()
            raw = value.encode()
            if policy.lib.sepol_context_to_sid(raw, len(raw) + 1, ctypes.byref(number)):
                raise ValueError("Invalid linked audio context: " + value)
            sids[value] = number.value
        return sids[value]

    def vector(source, target, kind, wanted, exact):
        if kind not in classes:
            classes[kind] = policy.permissions(kind, sorted(index.classes[kind]))
        number, bits = classes[kind]
        decision = Decision()
        mask = sum(bits.values())
        if policy.lib.sepol_compute_av(sid(source), sid(target), number, mask, ctypes.byref(decision)):
            raise ValueError("Cannot compute constrained audio vector")
        allowed = frozenset(n for n, bit in bits.items() if decision.allowed & bit)
        if decision.allowed & ~mask or (allowed != frozenset(wanted) if exact else not allowed <= set(wanted)):
            raise ValueError(f"Audio constrained vector differs: {source} -> {target} {kind}: {sorted(allowed)}")
        checks.append([source, target, kind, sorted(allowed), exact])

    for (tag, source, target, kind), wanted in sorted(expected[0].items()):
        if tag != "allow":
            continue
        for sl in AUDIO_LEVELS:
            for tl in AUDIO_LEVELS:
                vector(context(source, sl), context(target, tl), kind, wanted, sl == tl == "s0")
    # All absent self classes, capability families and private Android data
    # retain zero. Full raw incoming/outgoing audit/xperm matrices above already
    # reject every unlisted endpoint, class and ioctl before constrained queries.
    for kind in sorted(index.classes):
        key = ("allow", AUDIO, AUDIO, kind)
        if key not in expected[0]:
            vector(context(AUDIO, "s0"), context(AUDIO, "s0"), kind, (), True)
    for target in ("app_data_file", "privapp_data_file", "system_app_data_file", "shell_data_file"):
        for level in AUDIO_LEVELS:
            for kind in ("file", "dir", "lnk_file"):
                vector(context(AUDIO, "s0"), context(target, level), kind, (), True)
    for kind in ("file", "memfd_file"):
        wanted = ("getattr", "read") if kind == "memfd_file" else ()
        vector(context(AUDIO, "s0"), context("hal_audio_default", "s0"), kind, wanted, True)
        vector(context(BROKER, "s0"), context("hal_audio_default", "s0"), "memfd_file", (), True)
    rows = [[*key, sorted(bits)] for key, bits in sorted(actual[0].items())]
    result = {"schema": "droidloom.native-audio-policy-readback.v1", "concrete_types": sorted(AUDIO_OWNED),
              "original_authority_projection": original, "normal_apparmor": archive,
              "raw_rows": len(rows), "raw_sha256": _hash(rows), "transitions": sorted(actual[1]),
              "contexts": len(actual[2]), "constrained_vectors": len(checks),
              "constrained_sha256": _hash(checks), "normal_aliases": len(aliases),
              "source_contract_sha256": AUDIO_CONTRACT_SHA256, "source_files": sources,
              "runtime_qualified": False, "hardware_audio_accepted": False}
    if len(json.dumps(result, separators=(",", ":")).encode()) > 1024 * 1024:
        raise ValueError("Audio proof summary exceeds its fixed serialization bound")
    return result
