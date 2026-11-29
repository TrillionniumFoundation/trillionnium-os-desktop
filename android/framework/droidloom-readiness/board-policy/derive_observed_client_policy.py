"""Preserve the two normal client ELF labels, with one exact new reader.

The preimage is the old object's complete linked authority, including audit
and extended audit vectors. The old type and all of its authority remain in
the final binary. Only the new object receives the broker's three read bits.
This does not derive an expected grant from the new object's candidate output.
"""
import hashlib
import json
from collections import defaultdict

from derive_native_uevent_policy import ContextPolicy
from derive_preserved_alias_policy import derive_preserved_aliases, verify_preserved_aliases
from derive_shared_payload_cgroup_policy import format_xperms
from verify_working_qualification import _Index, _forms, _atoms, _xvalues

SOURCE = "droidloom_public_control_client_exec"
TARGET = "p4_linux_observed_client_exec_t"
BROKER = "droidloom_broker"
ALIASES = [{"source": SOURCE, "target": TARGET, "class": kind} for kind in ("file", "dir")]
READ = frozenset(("getattr", "open", "read"))
FLOW = frozenset(("allow", "auditallow", "dontaudit", "allowx", "auditallowx", "dontauditx"))
TRANSITIONS = frozenset(("typetransition", "typechange", "typemember", "roletransition", "rangetransition"))
SOURCE_ENTRIES = frozenset(
    "(typetransition " + actor + " " + SOURCE + " process droidloom_public_control_client)"
    for actor in ("p4_linux_user_session_t", "p4_linux_user_executor_t"))
CONTEXTS = (
    "/usr/bin/droidloomctl -- u:object_r:" + TARGET + ":s0",
    "/usr/bin/droidloom-applications -- u:object_r:" + TARGET + ":s0",
)


def _canonical(form):
    if isinstance(form, str):
        return form
    return "(" + " ".join(_canonical(part) for part in form) + ")"


def _rows(matrix):
    return [[*key, sorted(values)] for key, values in sorted(matrix.items()) if values]


def _digest(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


def source_inputs(here):
    return [here / "derive_observed_client_policy.py", here / "linux-observed-client.cil",
            here / "linux-public-control.cil", here / "linux-service-file_contexts"]


def contract(here):
    observed = []
    for name in ("ubuntu-native-file_contexts", "ubuntu-real-root-file_contexts",
                 "linux-service-file_contexts", "linux-initial-calibration-file_contexts"):
        for line in (here / name).read_text().splitlines():
            if line.strip().startswith("#"):
                continue
            if ":" + TARGET + ":" in line:
                observed.append(line.strip())
            if ":" + SOURCE + ":" in line:
                raise ValueError("Observed normal clients still have a second old file-context rule")
    if sorted(observed) != sorted(CONTEXTS):
        raise ValueError("Observed-client label must select exactly the two fixed ELF paths")
    return {p.name: {"bytes": p.stat().st_size, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in source_inputs(here)}


def _matrix(forms, index, selected):
    """All six raw/audit operations, both directions, all classes and types."""
    matrix = defaultdict(set)
    for form in forms:
        tag = form[0]
        if tag in ("booleanif", "tunableif", "typebounds", "typepermissive"):
            raise ValueError("Observed-client proof requires unconditional, enforcing, unbounded types")
        if tag not in FLOW:
            known = {"type", "typeattribute", "typeattributeset", "roletype",
                     "class", "common", "classcommon", "expandtypeattribute",
                     "constrain", "mlsconstrain", "validatetrans", "mlsvalidatetrans"} | TRANSITIONS
            if tag not in known and any(
                    token == selected or (token in index.definitions and selected in index.members(token))
                    for token in _atoms(form)):
                raise ValueError("Unmodeled statement contains observed-client authority")
            continue
        if len(form) != 4 or not isinstance(form[3], list):
            raise ValueError("Unmodeled observed-client flow form")
        sources = index.members(form[1])
        targets = None if form[2] == "self" else index.members(form[2])
        if selected not in sources and (targets is None or selected not in targets):
            continue
        if tag.endswith("x"):
            if len(form[3]) != 3 or form[3][0] != "ioctl" or form[3][1] not in index.classes:
                raise ValueError("Unmodeled observed-client extended audit authority")
            kind, values = form[3][1], _xvalues(form[3][2])
        else:
            if len(form[3]) != 2 or form[3][0] not in index.classes:
                raise ValueError("Unmodeled observed-client authority class")
            kind, names = form[3]
            if not isinstance(names, list) or not set(names) <= index.classes[kind]:
                raise ValueError("Unknown observed-client permission")
            values = set(names)
        if targets is None:
            pairs = [(selected, selected)] if selected in sources else []
        else:
            pairs = ([(selected, target) for target in targets] if selected in sources else [])
            pairs += [(source, selected) for source in sources if source != selected] if selected in targets else []
        for source, target in pairs:
            matrix[(tag, source, target, kind)].update(values)
        if len(matrix) > 20000:
            raise ValueError("Observed-client authority exceeds its fixed proof bound")
    return {key: frozenset(values) for key, values in matrix.items() if values}


def _expected(preimage):
    if preimage.get(("allow", BROKER, SOURCE, "file"), frozenset()):
        raise ValueError("The old broker/client-executable boundary changed")
    result = defaultdict(set)
    for (tag, source, target, kind), values in preimage.items():
        result[(tag, TARGET if source == SOURCE else source,
                TARGET if target == SOURCE else target, kind)].update(values)
    result[("allow", BROKER, TARGET, "file")].update(READ)
    return {key: frozenset(values) for key, values in result.items() if values}


def _require_subset(actual, expected):
    for key, values in actual.items():
        if values - expected.get(key, frozenset()):
            raise ValueError("New observed-client preimage contains unreviewed authority: " + str(key))


def _emit(matrix):
    lines = []
    for (tag, source, target, kind), values in sorted(matrix.items()):
        if tag.endswith("x"):
            mask = sum(1 << number for number in values)
            permissions = "(ioctl " + kind + " " + format_xperms(mask) + ")"
        else:
            permissions = "(" + kind + " (" + " ".join(sorted(values)) + "))"
        lines.append("(" + tag + " " + source + " " + target + " " + permissions + ")")
    return lines


def _entries(forms, index, selected):
    result = set()
    for form in forms:
        if form[0] not in TRANSITIONS:
            continue
        # The concrete exporter must retain the two fixed process entries.
        # Any other participation, including output/range transitions, fails.
        tokens = set(_atoms(form))
        participates = selected in tokens or any(
            token in index.definitions and selected in index.members(token)
            for token in tokens)
        if participates:
            result.add(_canonical(form))
    return result


def _object_only(forms, index):
    if index.roles[SOURCE] != {"object_r"} or index.roles[TARGET] != {"object_r"}:
        raise ValueError("Observed-client alias is not an object-only label")
    for form in forms:
        if form[0] in ("genfscon", "filecon", "fsuse", "portcon", "nodecon", "netifcon",
                       "ibpkeycon", "ibendportcon", "typealias", "typealiasactual"):
            if TARGET in set(_atoms(form)):
                raise ValueError("Observed-client alias escaped its two external file-context paths")


def _constraints(forms, index):
    """Fixed regular-file predicates remain equal at every MLS level.

    Every global constraint is retained byte-for-byte. Only file predicates
    participate in this alias: its entire materialization roster is two `--`
    file-context entries, and a new genfs/fsuse or other label mapping is
    rejected separately. Hardware chr_file/dir identity gates are unchanged.
    """
    result = []
    def reduce(expr, variable, selected):
        if not isinstance(expr, list):
            return expr
        if len(expr) == 3 and expr[0] in ("eq", "neq") and variable in expr[1:]:
            other = expr[2] if expr[1] == variable else expr[1]
            if isinstance(other, str) and other in ("t1", "t2", "t3"):
                raise ValueError("Observed-client alias needs an unmodeled direct type identity proof")
            value = selected in index.members(other)
            return value if expr[0] == "eq" else not value
        return [reduce(child, variable, selected) for child in expr]
    for form in forms:
        if form[0] not in ("constrain", "mlsconstrain", "validatetrans", "mlsvalidatetrans"):
            continue
        kind = form[1][0] if isinstance(form[1], list) else form[1]
        if kind not in index.classes:
            raise ValueError("Unknown observed-client constraint class")
        result.append(_canonical(form))
        if kind != "file":
            continue
        # The three-context relabel constraints retain the same complete
        # expression too. Substituting this object for either old/new context
        # or the task context cannot alter any type predicate. User, role and
        # MLS variables are untouched; the object-only role is checked above.
        for variable in ("t1", "t2", "t3"):
            if reduce(form, variable, SOURCE) != reduce(form, variable, TARGET):
                raise ValueError("Observed-client alias changes a full source/target constraint predicate")
    return sorted(result)


PRESERVED_NATIVE_ACTORS = frozenset((
    "init_t", "p4_linux_service_executor_t",
    "p4_linux_network_manager_t", "p4_linux_setup_t",
))
GLOBAL_TRANSITION_TAGS = frozenset((
    "typetransition", "typechange", "typemember", "roletransition",
))


def _successor_contract(expected, classes):
    """Require the one independent, source-owned client alias derivation."""
    if (expected["aliases"] != ALIASES or expected["classes"] != classes or
            expected["isolated_roles"] != [] or expected["mcs_aliases"] != [] or
            expected["raw_te_samples"] != [] or expected["mcs_effective_samples"] != [] or
            expected["extra_permissions"] != [[BROKER, TARGET, "file", sorted(READ)]]):
        raise ValueError("Observed-client successor source/class/extra layout differs")
    entries = {row.replace(SOURCE, TARGET) for row in SOURCE_ENTRIES}
    if (len(expected["transitions"]) != len(entries) or
            set(expected["transitions"]) != entries):
        raise ValueError("Observed-client successor automatic entries differ")
    return entries


def compose_transition_successor(expected, classes, before):
    """Use the independently held pre-link table, never final-binary entries."""
    entries = _successor_contract(expected, classes)
    rows = expected["transition_forms"]
    if (len(rows) != len(set(rows)) or set(rows) != set(before) or
            any(not isinstance(row, str) or
                not row.startswith(tuple("(" + tag + " " for tag in GLOBAL_TRANSITION_TAGS))
                for row in rows)):
        raise ValueError("Observed-client successor complete transition preimage differs")
    return set(before) | entries


def compose_actor_successor(expected, classes, actor, rows, *, raw_rows=None):
    """Compose file/dir views of four fixed existing native consumers.

    The original complete matrix remains authoritative for every other object.
    The two new rows come only from this alias's independent pre-link samples.
    The broker's new read edge is never inherited by these native consumers.
    """
    from derive_native_uevent_policy import LEVELS

    _successor_contract(expected, classes)
    if actor not in PRESERVED_NATIVE_ACTORS:
        raise ValueError("Observed-client successor needs a fixed original native actor")
    matrix = {}
    for target, kind, level, mask in rows:
        key = (target, kind, level)
        if (key in matrix or not isinstance(target, str) or not target or
                kind not in ("file", "dir") or level not in LEVELS or
                type(mask) is not int or not 0 <= mask <= 0xffffffff):
            raise ValueError("Observed-client successor actor matrix is malformed")
        matrix[key] = mask
    objects = {key[0] for key in matrix}
    if (not {SOURCE, TARGET} <= objects or
            set(matrix) != {(target, kind, level) for target in objects
                            for kind in ("file", "dir") for level in LEVELS}):
        raise ValueError("Observed-client successor actor matrix is incomplete")
    result = dict(matrix)
    seen = set()
    for role, candidate, old, new, kind, values, mask in expected["samples"]:
        if candidate != actor:
            continue
        if (role != "system_r" or old != SOURCE or new != TARGET or
                kind not in ("file", "dir") or kind in seen or
                values != [matrix[(SOURCE, kind, level)] for level in LEVELS] or
                any(type(value) is not int for value in values) or len(set(values)) != 1 or type(mask) is not int or mask != values[0] or
                any(matrix[(TARGET, kind, level)] & ~mask for level in LEVELS)):
            raise ValueError("Observed-client successor native pre-link sample differs")
        seen.add(kind)
        for level in LEVELS:
            result[(TARGET, kind, level)] = mask
    if seen != {"file", "dir"}:
        raise ValueError("Observed-client successor native actor closure is incomplete")
    composed = [[target, kind, level, result[(target, kind, level)]]
                for target, kind, level, _ in rows]
    raw_composed = None
    if raw_rows is not None:
        raw = {}
        for target, kind, names in raw_rows:
            key = (target, kind)
            if (key in raw or target not in objects or kind not in ("file", "dir") or
                    not isinstance(names, list) or names != sorted(set(names)) or
                    not set(names) <= set(classes[kind])):
                raise ValueError("Observed-client successor raw actor matrix is malformed")
            raw[key] = set(names)
        if set(raw) != {(target, kind) for target in objects for kind in ("file", "dir")}:
            raise ValueError("Observed-client successor raw actor matrix is incomplete")

        def authority(values):
            result = {}
            for operation, source, target, kind, names in values:
                key = (operation, source, target, kind)
                if (key in result or operation not in FLOW or kind not in classes or
                        not isinstance(source, str) or not isinstance(target, str) or
                        not isinstance(names, list) or not names or
                        names != sorted(set(names))):
                    raise ValueError("Observed-client successor complete raw table is malformed")
                if operation.endswith("x"):
                    if any(type(value) is not int or not 0 <= value <= 65535 for value in names):
                        raise ValueError("Observed-client successor ioctl table is malformed")
                elif not set(names) <= set(classes[kind]):
                    raise ValueError("Observed-client successor raw table has unknown permissions")
                result[key] = frozenset(names)
            return result

        original = authority(expected["complete_preimage"])
        alias = authority(expected["complete_alias"])
        if alias != _expected(original):
            raise ValueError("Observed-client successor complete raw derivation differs")
        for kind in ("file", "dir"):
            old = set(original.get(("allow", actor, SOURCE, kind), ()))
            new = set(alias.get(("allow", actor, TARGET, kind), ()))
            if raw[(SOURCE, kind)] != old or new != old or not raw[(TARGET, kind)] <= new:
                raise ValueError("Observed-client successor native raw preimage differs")
            raw[(TARGET, kind)] = new
        raw_composed = [[target, kind, sorted(raw[(target, kind)])]
                        for target, kind, _ in raw_rows]
    return {"effective_vectors": composed, "raw_vectors": raw_composed,
            "proof": {"schema": "droidloom.observed-client-native-successor.v1",
                      "actor": actor, "derivation_sha256": _digest(expected),
                      "complete_effective_matrix_sha256": _digest(composed),
                      "complete_raw_matrix_sha256": _digest(raw_composed),
                      "changed_effective_vectors": [
                          [*key, matrix[key], result[key]] for key in sorted(matrix)
                          if matrix[key] != result[key]],
                      "additional_native_permissions": []}}


def derive(library, baseline, exported, here, output, export):
    sources = contract(here)
    expected = derive_preserved_aliases(library, baseline, exported, ALIASES, output, export,
        prefix="p4_observed_client_preserved", isolated_roles=set(),
        extra_permissions={(BROKER, TARGET, "file"): READ},
        preamble=("; Normal public-client ELF alias; original authority remains unchanged.",))
    forms = _forms(exported.read_text())
    index = _Index(forms)
    _object_only(forms, index)
    before = _matrix(forms, index, SOURCE)
    wanted = _expected(before)
    _require_subset(_matrix(forms, index, TARGET), wanted)
    if _entries(forms, index, SOURCE) != SOURCE_ENTRIES:
        raise ValueError("Original public-client automatic entries differ")
    if _entries(forms, index, TARGET):
        raise ValueError("Observed-client alias was populated before normal derivation")
    constraints = _constraints(forms, index)
    with output.open("a") as file:
        file.write("\n".join(_emit(wanted)) + "\n")
    expected.update({"source_contract": sources,
        "transition_forms": sorted(line for line in exported.read_text().splitlines()
                                   if line.startswith(tuple("(" + tag + " "
                                       for tag in GLOBAL_TRANSITION_TAGS))),
        "complete_preimage": _rows(before),
        "complete_alias": _rows(wanted), "all_constraints": constraints,
        "derived_sha256": hashlib.sha256(output.read_bytes()).hexdigest()})
    return expected


def verify(library, binary, exported, here, expected):
    if contract(here) != expected["source_contract"]:
        raise ValueError("Observed-client source inputs changed during the normal link")
    policy = ContextPolicy(library, binary)
    checks = verify_preserved_aliases(policy, exported, ALIASES, expected)
    forms = _forms(exported.read_text())
    index = _Index(forms)
    _object_only(forms, index)
    before = _rows(_matrix(forms, index, SOURCE))
    actual = _rows(_matrix(forms, index, TARGET))
    if before != expected["complete_preimage"]:
        raise ValueError("Observed-client alias changed original raw or audit authority")
    if actual != expected["complete_alias"]:
        raise ValueError("Observed-client complete alias raw or audit authority differs")
    if _constraints(forms, index) != expected["all_constraints"]:
        raise ValueError("Observed-client alias changed original full constraint expressions")
    entries = {row.replace(SOURCE, TARGET) for row in SOURCE_ENTRIES}
    if _entries(forms, index, SOURCE) != SOURCE_ENTRIES or _entries(forms, index, TARGET) != entries:
        raise ValueError("Observed-client exact original/aliased transitions differ")
    return {"schema": "droidloom.observed-client-alias-proof.v1",
        "fixed_paths": list(CONTEXTS), "old_raw_audit_rows": len(before),
        "new_raw_audit_rows": len(actual), "complete_old_rows": before,
        "complete_new_rows": actual, "old_authority_sha256": _digest(before),
        "new_authority_sha256": _digest(actual), "av_mcs_ioctl_checks": len(checks),
        "all_original_authority_preserved": True, "runtime_qualified": False}
