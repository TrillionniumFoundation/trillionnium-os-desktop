"""Close one input-method control role from original inputs and an independent finite table.

The existing FixtureState provider domain is not expanded. This role only
lends the selected original cmd/dumpsys executables to the same real factory.
Saved source comparisons do not authorize a runtime command or restoration.
"""
import hashlib
import json
import re

from derive_native_uevent_policy import ContextPolicy, Membership, LEVELS
from derive_preserved_alias_policy import _context
from derive_shared_payload_cgroup_policy import parse_expression
from verify_native_original_projection import ConcreteSets, forms, canonical
from verify_native_tcgets2_audit import verify_reviewed_original_authority
from verify_native_ui_gateway import _original_inputs, _add_fixed_device_views
from verify_native_engine_observer import aliases as fixed_normal_aliases
from verify_native_calendar_counts import (
    _permissions, _commands, _merge, _rule_forms, _table_rows, _compare,
    _classes_after_normal_inputs, _require_fixed_dbus_helpers, _require_fixed_native_classes,
)

QUERY = "droidloom_ime_control"
NEW = frozenset((QUERY,))
AV = frozenset(("allow", "allowx", "auditallow", "dontaudit", "auditallowx", "dontauditx"))
EXTENDED = frozenset(("allowx", "auditallowx", "dontauditx"))
TRANSITIONS = frozenset(("typetransition", "typechange", "typemember", "roletransition", "rangetransition"))
ORIGINAL_DIRS = ("rootfs", "system_file", "system_lib_file", "system_linker_exec",
    "apex_mnt_dir", "linkerconfig_file", "system_data_root_file", "system_data_file", "apk_data_file")
SOURCE_PATHS = (
    "runtime/droidloom-supervisor/src/production_native_ime_control.rs",
    "runtime/droidloom-supervisor/src/control.rs",
    "runtime/droidloom-supervisor/src/native_ime_contract.rs",
    "runtime/droidloom-supervisor/src/native_ime_binding.rs",
    "runtime/droidloom-supervisor/src/native_ime_receiver.rs",
    "runtime/droidloom-supervisor/src/native_application_ui_ime.rs",
    "runtime/droidloom-supervisor/src/production_native_ime_execution.rs",
    "runtime/droidloom-supervisor/src/production_application_task_ime.rs",
    "runtime/droidloom-supervisor/src/production_application_task_control.rs",
    "runtime/droidloom-applications/src/family_observation.rs",
    "runtime/droidloom-supervisor/src/production_application.rs",
    "runtime/droidloom-supervisor/src/production_application_operation.rs",
    "runtime/droidloom-supervisor/src/production_application_factory_query.rs",
    "runtime/droidloom-supervisor/src/production_application_worker.rs",
    "runtime/droidloom-supervisor/src/production_metadata_observer.rs",
    "runtime/droidloom-supervisor/src/production_application_protocol.rs",
    "runtime/droidloom-supervisor/src/production_application_query_io.rs",
    "runtime/droidloom-supervisor/src/production_application_exec_stop.rs",
    "runtime/droidloom-supervisor/src/production_query_input_profile.rs",
    "runtime/droidloom-supervisor/src/production_mac_self_attr.rs",
    "runtime/droidloom-supervisor/src/production_mac.rs",
    "runtime/droidloom-early-boot/instance_query.c",
    "runtime/droidloom-early-boot/instance_query.h",
)
POLICY_PATHS = ("derive_native_tmpfiles_policy.py", "native-tmpfiles-source.json",
    "linux-ime-control.cil", "linux-query-owner.cil", "linux-fixture-state.cil",
    "linux-fixed-metadata-observer.cil", "linux-application-roles.cil",
    "ubuntu-dbus.cil", "ubuntu-systemd-unit-status.cil",
    "apparmor/droidloom-instance-factory", "apparmor/droidloom-production-android")


def pin(path):
    body = path.read_bytes()
    return {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def source_inputs(here):
    return [*(here.parents[3] / p for p in SOURCE_PATHS), *(here / p for p in POLICY_PATHS)]


def _runtime_source_contract(root):
    def source(relative):
        return re.sub(r"\s+", "", (root / relative).read_text())
    prefix = "runtime/droidloom-supervisor/src/"
    command = source(prefix + "production_native_ime_control.rs")
    for marker in ('"input_method","ime","list"', '"input_method","ime",verb',
            '"--priority","CRITICAL","input_method"', "structSettingsWindow",
            "fnabort_restore(", "owner.request_deadline()==Some(end)",
            "factory_query::run(", "ApplicationError::RetirementUnproven"):
        if marker not in command:
            raise ValueError("IME normal control lost its finite real-service boundary: " + marker)
    execution = source(prefix + "production_native_ime_execution.rs")
    entry = "pub(crate)fnexecute("
    if execution.count(entry) != 1:
        raise ValueError("IME actual execution entry is missing or duplicated")
    execution = execution.split(entry, 1)[1]
    for marker in ("SettingsWindow::capture(owner,end)", "settings.select(owner,end)",
            "fence.full(end)", "super::task_control::ImeTask::begin(",
            "ime::await_binding(", "client.same_client(", "fixed::KeyStep::ORDER",
            "receiver::step_complete(", "receiver::connection_closed(",
            "settings.restore(owner,end)", "settings.abort_restore(owner,end)",
            "close_task(", "owner.request_deadline()==Some(end)"):
        if marker not in execution:
            raise ValueError("IME execution lost its actual owner/callback/cleanup boundary: " + marker)
    case = source(prefix + "native_application_ui_ime.rs")
    for marker in ("NativeUiPermissionWindow::begin(", "NativeUiSession::open(",
            "begin_native_ime_fixture_until(", "FixtureAction::ImeExercise",
            "FixtureAction::Retire", "fixture.require_ime_retired(",
            "session.finish(inspector)", "permission.finish(", "require_ime_records("):
        if marker not in case:
            raise ValueError("IME Family case lost its genuine normal UI/retirement boundary: " + marker)
    for body in (command, execution, case):
        if any(marker in body for marker in ("std::process::Command", "Command::new(", "setns(", "nsenter")):
            raise ValueError("IME runtime bypasses its original normal owner")


def source_contract(here):
    _require_fixed_dbus_helpers(here)
    _require_fixed_native_classes(here)
    _add_fixed_device_views({}, here, (QUERY,))
    paths = source_inputs(here)
    if any(not p.is_file() or p.is_symlink() for p in paths):
        raise ValueError("IME control normal source is missing or indirect")
    root = here.parents[3]
    c = (root / "runtime/droidloom-early-boot/instance_query.c").read_text()
    if not re.search(r'case\s+16\s*:\s*return\s+"u:r:droidloom_ime_control:s0"\s*;', c):
        raise ValueError("IME control C factory selector differs")
    operation = (root / "runtime/droidloom-supervisor/src/production_application_operation.rs").read_text()
    factory = (root / "runtime/droidloom-supervisor/src/production_application_factory_query.rs").read_text()
    worker = (root / "runtime/droidloom-supervisor/src/production_application_worker.rs").read_text()
    observer = (root / "runtime/droidloom-supervisor/src/production_metadata_observer.rs").read_text()
    command = (root / "runtime/droidloom-supervisor/src/production_native_ime_control.rs").read_text()
    if ('Self::ImeControl => "u:r:droidloom_ime_control:s0"' not in operation
            or 'Self::NativeIme { .. } => OperationDomain::ImeControl' not in operation
            or 'OperationDomain::ImeControl => 16' not in factory
            or 'OperationDomain::ImeControl' not in worker
            or 'super::OperationDomain::ImeControl => Self::ImeControl' not in observer
            or 'OperationDomain::ImeControl, 2000' not in observer):
        raise ValueError("IME control Rust/factory/metadata role is not the one fixed shell actor")
    for marker in (r'enum\s+Setting\s*\{\s*Enabled,\s*Default,\s*Subtype,\s*ShowWithHardware,?\s*\}',
            r'factory_query::run\s*\(\s*owner,\s*&ApplicationOperation::NativeIme',
            r'owner.request_deadline\(\)\s*==\s*Some\(end\)', r'value.validate\(\*setting\)',
            r'deny_unknown_fields', r'crate::native_ime_contract::IME_ID'):
        if not re.search(marker, command):
            raise ValueError("IME control source lost its closed owner/command boundary: " + marker)
    if any(word in command for word in ('std::process::Command', 'Command::new(', 'setns(', 'nsenter')):
        raise ValueError("IME control bypasses its original normal factory")
    _runtime_source_contract(root)
    return {
        "schema": "droidloom.ime-control-policy-source.v1",
        "files": {str(p.relative_to(root)): pin(p) for p in paths},
        "query_context": "u:r:" + QUERY + ":s0", "query_guest_uid": 2000,
        "apparmor": "droidloom-production-android (enforce)", "normal_apparmor_role_added": False,
        "factory_selector": 16, "stdio_creator": "droidloom_query_io",
        "metadata_observer": "droidloom_metadata_observer",
        "services": ["input_method", "settings"], "executables": ["cmd", "dumpsys"],
        "settings": ["enabled_input_methods", "default_input_method",
            "selected_input_method_subtype", "show_ime_with_hard_keyboard"],
        "receiver_provider_role": "u:r:droidloom_fixture_state:s0",
        "capabilities": [], "caller_selected_service_argv_path_uid_or_label": False,
        "normal_owner_and_restoration_actually_observed": False, "runtime_qualified": False,
    }


def _expected_membership(original, final):
    initial = Membership(original)
    sets = ConcreteSets(final)
    if not NEW <= final.types or not NEW <= sets.members("p4_all_board_owned"):
        raise ValueError("IME control concrete/board type roster differs")
    lines = [original]
    lines += ["(type " + t + ")" for t in sorted(final.types - initial.types)]
    for attribute in sorted(initial.attributes & final.attributes):
        other = sets.members(attribute) - initial.types - NEW
        if other:
            lines.append("(typeattributeset " + attribute + " (" + " ".join(sorted(other)) + "))")
    lines += ["(typeattributeset domain (" + QUERY + "))",
              "(typeattributeset coredomain (" + QUERY + "))"]
    expected = Membership("\n".join(lines))
    for attribute in sorted(initial.attributes & final.attributes):
        for selected in NEW:
            if expected.member(attribute, selected) != final.member(attribute, selected):
                raise ValueError("IME control original membership differs: " + repr((attribute, selected)))
    # Generated native aliases may group this role by its source-derived AV.
    # Their raw effect is checked below against the fixed alias providers;
    # no candidate grouping is used to invent an expected grant.
    for group in ("appdomain", "netdomain", "mlstrustedsubject", "mlstrustedobject",
                  "p4_linux_procs", "p4_linux_data", "p4_linux_native_processes",
                  "p4_linux_mac_roles", "p4_closed_runtime_queries", "p4_native_ui_queries",
                  "p4_fixed_metadata_tasks", "p4_working_actors", "p4_handle_owner",
                  "p4_closed_helpers_without_native_bus"):
        if group in final.attributes and any(final.member(group, t) for t in NEW):
            raise ValueError("IME control acquired an unrelated inherited role: " + group)
    return expected


def _raw(text, membership, classes):
    sets = ConcreteSets(membership)
    result = {}
    for form in _rule_forms(text, AV):
        if len(form) != 4:
            raise ValueError("Invalid IME control raw AV statement")
        op, source, target, value = form
        sources = sets.members(source)
        selected_sources = sources & NEW
        targets = None if target == "self" else sets.members(target)
        selected_targets = set() if targets is None else targets & NEW
        if not selected_sources and not selected_targets:
            continue
        if op in EXTENDED:
            if not isinstance(value, list) or len(value) != 3:
                raise ValueError("Invalid IME control extended AV statement")
            kind, cls, names = value
            if kind not in ("ioctl", "nlmsg") or cls not in classes:
                raise ValueError("Unknown IME control extended operation")
            rights = _commands(names)
        else:
            if not isinstance(value, list) or len(value) != 2:
                raise ValueError("Invalid IME control class permission statement")
            cls, names = value
            if cls not in classes:
                raise ValueError("Unknown IME control class")
            kind = ""
            rights = _permissions(names, classes[cls])
        for s in selected_sources:
            for t in ({s} if targets is None else targets):
                _merge(result, (op, s, t, cls, kind), rights)
        if targets is not None:
            for s in sources - NEW:
                for t in selected_targets:
                    _merge(result, (op, s, t, cls, kind), rights)
    return result


def _transition_rows(text, membership):
    sets = ConcreteSets(membership)
    out = set()
    for f in _rule_forms(text, TRANSITIONS):
        op = f[0]
        if op in ("typetransition", "typechange", "typemember"):
            if len(f) not in (5, 6):
                raise ValueError("Unmodeled IME control type transition")
            sources, targets = sets.members(f[1]), sets.members(f[2])
            output = f[-1]
            if not isinstance(output, str) or output not in membership.types:
                raise ValueError("Unmodeled IME control transition result")
            suffix = canonical(f[3:])
            if output in NEW:
                for s in sources:
                    for t in targets:
                        out.add((op, s, t, suffix))
            else:
                for s in sources & NEW:
                    for t in targets:
                        out.add((op, s, t, suffix))
                for s in sources - NEW:
                    for t in targets & NEW:
                        out.add((op, s, t, suffix))
        else:
            def names(x):
                if isinstance(x, str):
                    return {x}
                result = set()
                for y in x:
                    result.update(names(y))
                return result
            for name in names(f[1:]):
                if name in membership.types | membership.attributes and sets.members(name) & NEW:
                    raise ValueError("IME control role/range transition is not a factory entry")
    return out


def _explicit_board():
    out = {}
    def add(source, target, kind, rights):
        _merge(out, ("allow", source, target, kind, ""), set(rights.split()))
    add("droidloom_query_birth", QUERY, "process", "transition")
    add("droidloom_query_birth", QUERY, "process2", "nnp_transition nosuid_transition")
    add("kernel", QUERY, "process", "getattr ptrace sigkill sigstop")
    add(QUERY, "droidloom_query_exec", "file", "getattr open read map execute entrypoint")
    add(QUERY, "kernel", "fd", "use")
    add(QUERY, "kernel", "process", "sigchld")
    add(QUERY, "droidloom_query_io", "fd", "use")
    add(QUERY, "droidloom_query_io", "fifo_file", "getattr write")
    add(QUERY, "null_device", "chr_file", "getattr read")
    add(QUERY, QUERY, "process", "fork sigchld getcap")
    add(QUERY, QUERY, "dir", "getattr search")
    add(QUERY, QUERY, "file", "getattr open read")
    add(QUERY, QUERY, "lnk_file", "getattr read")
    add(QUERY, "proc", "dir", "getattr search")
    add(QUERY, "proc", "lnk_file", "getattr read")
    for target in ("device", "p4_linux_query_mount_t", "droidloom_query_tmpfs_t", *ORIGINAL_DIRS):
        add(QUERY, target, "dir", "getattr search")
    for target in ("droidloom_query_tmpfs_t", "labeledfs"):
        add(QUERY, target, "filesystem", "getattr")
    for target in ("rootfs", "system_file", "apex_mnt_dir"):
        add(QUERY, target, "lnk_file", "getattr read")
    for target in ("system_file", "system_lib_file", "system_linker_exec"):
        add(QUERY, target, "file", "getattr open read map execute")
    for target in ("linkerconfig_file", "properties_serial", "default_prop",
                   "exported_default_prop", "servicemanager_prop"):
        add(QUERY, target, "file", "getattr open read map")
    add(QUERY, "apex_info_file", "file", "getattr open read")
    add(QUERY, "properties_device", "dir", "getattr search")
    add(QUERY, "binder_device", "chr_file", "getattr open read write map ioctl")
    add(QUERY, "servicemanager", "binder", "call transfer")
    add("servicemanager", QUERY, "binder", "transfer")
    add(QUERY, "system_server", "binder", "call transfer")
    add("system_server", QUERY, "binder", "call transfer")
    for target in ("input_method_service", "settings_service"):
        add(QUERY, target, "service_manager", "find")
    add("droidloom_metadata_observer", QUERY, "process", "getattr")
    add("droidloom_metadata_observer", QUERY, "dir", "getattr search open read")
    add("droidloom_metadata_observer", QUERY, "file", "getattr open read")
    add("droidloom_metadata_observer", QUERY, "lnk_file", "getattr read")
    return out


def _add_aliases(table, here):
    before = dict(table)
    for alias in fixed_normal_aliases(here):
        source, target, cls = alias["source"], alias["target"], alias["class"]
        for key, rights in before.items():
            op, actor, obj, kind, extended = key
            if actor == QUERY and obj == source and kind == cls and (
                    op == "allow" or (op == "allowx" and extended == "ioctl")):
                _merge(table, (op, actor, target, cls, extended), rights)


def _shape(text, members):
    roles = set(re.findall(r"^\(roletype ([A-Za-z0-9_]+) ([A-Za-z0-9_]+)\)$", text, re.MULTILINE))
    for t in NEW:
        wanted = {("object_r", t)} | ({("r", t)} if t == QUERY else set())
        if {(r, x) for r, x in roles if x == t} != wanted:
            raise ValueError("IME control role assignment differs: " + t)
    context_tags = {"genfscon", "filecon", "portcon", "nodecon", "netifcon", "fsuse",
                    "pirqcon", "iomemcon", "ioportcon", "pcidevicecon", "devicetreecon", "sidcontext"}
    def atoms(value):
        if isinstance(value, str):
            return {value}
        return set().union(*(atoms(x) for x in value))
    for f in forms(text):
        if f[0] in ("booleanif", "tunableif"):
            raise ValueError("Conditional IME control authority is unmodeled")
        if f[0] in context_tags | {"typepermissive", "typebounds"} and atoms(f) & NEW:
            raise ValueError("IME control acquired a context, permissive or bounded role")
        if f[0] in ("constrain", "mlsconstrain", "validatetrans", "mlsvalidatetrans"):
            if atoms(f) & NEW or any(x.startswith("p4_ime_control_") for x in atoms(f)):
                raise ValueError("IME control introduced a constraint exception")
    return roles


def verify_ime_control(library, binary, exported, here, android_inputs):
    source = source_contract(here)
    text = exported.read_text()
    members = Membership(text)
    original_proof = verify_reviewed_original_authority(text)
    original, original_pins = _original_inputs(here, android_inputs)
    expected_members = _expected_membership(original, members)
    classes = _classes_after_normal_inputs(original, text)
    roles = _shape(text, members)
    expected = _raw(original, expected_members, classes)
    # Preserve the full independently derived original table before merging
    # the finite board additions. In particular the original core-domain
    # Binder statistics service grant must remain visible to reviewers.
    inherited_rows = _table_rows(expected)
    for key, rights in _explicit_board().items():
        _merge(expected, key, rights)
    _add_aliases(expected, here)
    _add_fixed_device_views(expected, here, (QUERY,))
    actual = _raw(text, members, classes)
    _compare(actual, expected, "IME control raw/audit/extended authority")
    transitions = _transition_rows(text, members)
    wanted_transitions = _transition_rows(original, expected_members)
    if transitions != wanted_transitions:
        raise ValueError("IME control complete transition closure differs")
    policy = ContextPolicy(library, binary)
    process_roles = {}
    for role, t in roles:
        if role != "object_r":
            process_roles[t] = "r" if ("r", t) in roles else role
    def ctx(t, level):
        return _context(process_roles.get(t, "object_r"), t, level)
    vectors = []
    def check(s, t, cls, sl, tl, rights, exact=True):
        vocabulary = classes[cls]
        _, bits = policy.permissions(cls, vocabulary)
        wanted = sum(bits[x] for x in rights)
        got = policy.context_av(ctx(s, sl), ctx(t, tl), cls, vocabulary)
        if got & ~wanted or (exact and got != wanted):
            raise ValueError("IME control effective MLS boundary differs: " + repr((s,t,cls,sl,tl,got,wanted)))
        vectors.append([s,t,cls,sl,tl,got])
        return got
    allow = {(s,t,c):v for (op,s,t,c,k),v in expected.items() if op == "allow"}
    levels = tuple(dict.fromkeys((*LEVELS, "s0:c512,c768", "s0:c513,c769")))
    for sl in levels:
        for tl in levels:
            for (s,t,cls),rights in sorted(allow.items()):
                check(s,t,cls,sl,tl,rights,sl == tl)
            for cls in ("capability", "capability2", "cap_userns", "cap2_userns"):
                check(QUERY,QUERY,cls,sl,tl,set())
            for target in ("app_data_file", "privapp_data_file", "system_app_data_file", "appdomain_tmpfs"):
                forbidden = [x for x in ("open","read","write","append","map","execute","execute_no_trans","entrypoint")
                             if x in classes["file"]]
                got = policy.context_av(ctx(QUERY,sl),ctx(target,tl),"file",forbidden)
                if got:
                    raise ValueError("IME control acquired private or CursorWindow body access")
                vectors.append([QUERY,target,"forbidden-file",sl,tl,got])
            check(QUERY,"untrusted_app_32","fd",sl,tl,set())
    # This control actor never communicates directly with an application provider.
    for level in levels:
        check(QUERY,"untrusted_app_32","binder","s0",level,set())
        check("untrusted_app_32",QUERY,"binder",level,"s0",set())
    return {
        "schema": "droidloom.ime-control-policy-proof.v1", "source": source,
        "original_android_inputs": original_pins, "original_authority_projection": original_proof,
        "new_types": sorted(NEW), "expected_authority": "nine original inputs plus independent literal board table",
        "candidate_new_role_rows_used_as_expected": False,
        "original_inherited_raw_and_extended_vectors": len(inherited_rows),
        "original_inherited_raw_and_extended_sha256": hashlib.sha256(
            json.dumps(inherited_rows,separators=(",",":")).encode()).hexdigest(),
        "raw_and_extended_sha256": hashlib.sha256(json.dumps(_table_rows(actual),separators=(",",":")).encode()).hexdigest(),
        "nonzero_raw_vectors": len(actual), "transitions": sorted(transitions),
        "category_pairs": len(levels)**2, "effective_vectors_checked": len(vectors),
        "effective_matrix_sha256": hashlib.sha256(json.dumps(vectors,separators=(",",":")).encode()).hexdigest(),
        "provider_private_body_read": False, "provider_descriptors_received": False,
        "normal_owner_and_restoration_actually_observed": False, "runtime_qualified": False, "production_ready": False,
    }
