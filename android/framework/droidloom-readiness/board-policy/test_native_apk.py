"""Adversarial full-projection/path tests for the fixed native APK component."""
from collections import defaultdict
from pathlib import Path
import unittest
import verify_native_apk as v


def fixture(extra=""):
    types = set(v.OWNED) | {"other_t", "outsider_t", "app_data_file", "kernel"}
    classes = defaultdict(set)
    acl = v._forms(v.FIXED_ACL)
    for f in acl:
        for name in f[1:3]:
            if name != "self" and name not in v.GROUPS:
                types.add(name)
        if f[0] == "typetransition":
            types.add(f[-1])
        elif f[0] == "allow":
            classes[f[3][0]].update(f[3][1])
    classes["file"].update(("ioctl", "write", "append", "relabelfrom", "relabelfrom", "execute"))
    classes["dir"].update(("write", "add_name"))
    classes["process"].update(("fork", "dyntransition", "ptrace"))
    rows = ["(type " + n + ")" for n in sorted(types)]
    rows += ["(class " + c + " (" + " ".join(sorted(p)) + "))" for c, p in classes.items()]
    for name in sorted(types):
        rows.append(f"(roletype object_r {name})")
        if name in v.SUBJECTS:
            rows.append(f"(roletype r {name})")
    groups = {**v.GROUPS, "p4_all_board_owned": v.OWNED}
    groups.update({g: () for g in ("domain", "coredomain", "mlstrustedsubject", "mlstrustedobject",
                                   "netdomain", "p4_linux_procs", "p4_linux_data",
                                   "p4_linux_native_processes", "p4_linux_mac_roles")})
    rows += ["(typeattributeset " + n + " (" + " ".join(sorted(m)) + "))" for n, m in groups.items()]
    forms = v._forms("\n".join(rows) + "\n" + extra)
    return v._Index(forms), forms, acl


class NativeApkTests(unittest.TestCase):
    def test_fixed_complete_projection_and_four_birth_transitions(self):
        index, _, acl = fixture()
        v._validate_membership(index)
        expected = v._expectation(index, [])
        v._compare(v._project(acl, index), expected)
        self.assertEqual(len(expected[1]), 4)
        self.assertEqual(expected[2], set())

    def test_every_unrelated_inbound_and_outbound_raw_grant_is_rejected(self):
        index, _, acl = fixture("(typeattributeset outside (other_t outsider_t))")
        expected = v._expectation(index, [])
        for row in (
            f"(allow outside {v.SOURCE} (file (read)))",
            f"(allow {v.READER} other_t (file (read)))",
            f"(allow {v.BROKER} {v.COPY} (file (write)))",
            f"(allow {v.CREATOR} {v.SOURCE} (file (open)))",
            f"(allow {v.READER} app_data_file (file (getattr)))",
            f"(allow {v.READER} self (process (fork)))",
            f"(allow {v.ANCESTOR_PAIR[0]} {v.ANCESTOR_PAIR[1]} (file (read)))",
        ):
            with self.subTest(row=row), self.assertRaises(ValueError):
                v._compare(v._project(acl + v._forms(row), index), expected)

    def test_attribute_complements_cannot_hide_new_readers(self):
        index, _, acl = fixture("(typeattributeset unknown_readers (not (droidloom_broker)))")
        bad = v._forms(f"(allow unknown_readers {v.COPY} (file (read)))")
        with self.assertRaises(ValueError):
            v._compare(v._project(acl + bad, index), v._expectation(index, []))

    def test_audit_suppression_and_full_ioctl_space_are_closed(self):
        index, _, acl = fixture()
        for kind in ("auditallow", "dontaudit"):
            with self.assertRaises(ValueError):
                v._compare(v._project(acl + v._forms(f"({kind} other_t {v.COPY} (file (read)))"), index), v._expectation(index, []))
        for kind in ("allowx", "auditallowx", "dontauditx"):
            with self.assertRaises(ValueError):
                v._compare(v._project(acl + v._forms(f"({kind} {v.READER} {v.COPY} (ioctl file (range 0x0000 0xffff)))"), index), v._expectation(index, []))

    def test_transitions_contexts_and_nested_authority_cannot_escape(self):
        index, _, acl = fixture()
        for row in (
            f"(typetransition other_t tmpfs file {v.COPY})",
            f"(typetransition {v.READER} tmpfs file \"caller-name\" {v.COPY})",
            f"(genfscon tmpfs /unexpected (u object_r {v.COPY} ((s0) (s0))))",
            f"(typepermissive {v.CREATOR})",
            f"(typebounds other_t {v.READER})",
            f"(optional extra (allow other_t {v.SOURCE} (file (read))))",
            f"(booleanif conditional (true (allow p4_native_apk_children other_t (file (read)))))",
        ):
            with self.subTest(row=row), self.assertRaises(ValueError):
                v._compare(v._project(acl + v._forms(row), index), v._expectation(index, []))

    def test_old_role_or_broad_attribute_membership_cannot_be_added(self):
        _, forms, _ = fixture()
        for row in (
            f"(roletype system_r {v.READER})",
            f"(roletype r {v.COPY})",
            f"(typeattributeset domain ({v.CREATOR}))",
            f"(typeattributeset p4_linux_data ({v.SOURCE}))",
            f"(typeattributeset p4_native_apk_children (other_t))",
        ):
            with self.subTest(row=row), self.assertRaises(ValueError):
                v._validate_membership(v._Index(forms + v._forms(row)))

    def test_exact_source_apparmor_rejects_additional_file_wildcard_or_writer(self):
        here = Path(__file__).resolve().parent
        value = v._contract(here)
        for name in ("droidloom-production-broker", "droidloom-working-privateprep", "droidloom-working-application"):
            body = (here / "apparmor" / name).read_text()
            v._helper_apparmor(name, body, value)
            marker = "# END fixed native helper sources"
            for extra in ("/usr/libexec/droidloom/native-application-leaves/** r,\n",
                          "/usr/libexec/droidloom/other.apk r,\n",
                          value["helper_source_files"][0]["path"] + " rw,\n"):
                with self.subTest(name=name, extra=extra), self.assertRaises(ValueError):
                    v._helper_apparmor(name, body.replace(marker, extra + marker), value)



def audio_fixture(extra=""):
    types = set(v.AUDIO_OWNED) | {"other_t", "outsider_t", "app_data_file", "kernel"}
    acl = v._forms(v.AUDIO_FIXED_ACL)
    classes = defaultdict(set)
    for f in acl:
        for name in f[1:3]:
            if name != "self":
                types.add(name)
        if f[0] == "typetransition":
            types.add(f[-1])
        elif f[0] == "allow":
            classes[f[3][0]].update(f[3][1])
    classes["file"].update(("ioctl", "append", "relabelto", "execute_no_trans"))
    classes["memfd_file"].update(("ioctl", "write", "map"))
    classes["dir"].update(("write", "add_name"))
    classes["process"].update(("ptrace", "dyntransition"))
    rows = ["(type " + n + ")" for n in sorted(types)]
    rows += ["(class " + c + " (" + " ".join(sorted(p)) + "))" for c, p in classes.items()]
    for name in sorted(types):
        rows.append(f"(roletype object_r {name})")
        if name == v.AUDIO:
            rows.append(f"(roletype system_r {name})")
    groups = {"p4_all_board_owned": v.AUDIO_OWNED,
              "p4_native_pipewire_clients": {v.AUDIO},
              "p4_native_ipc_memory_creators": {v.AUDIO},
              "p4_native_ipc_memory_readers": {v.AUDIO}}
    groups.update({g: () for g in ("domain", "coredomain", "netdomain",
        "mlstrustedsubject", "mlstrustedobject", "p4_linux_procs", "p4_linux_data",
        "p4_linux_native_processes", "p4_linux_mac_roles")})
    groups.update({old: types for old, _, _, _, _ in v.AUDIO_GUARDS})
    rows += ["(typeattributeset " + n + " (" + " ".join(sorted(m)) + "))" for n, m in groups.items()]
    forms = v._forms("\n".join(rows) + "\n" + extra)
    return v._AudioIndex(forms), forms, acl


class NativeAudioTests(unittest.TestCase):
    def test_audio_complete_projection_has_only_five_birth_transitions(self):
        index, _, acl = audio_fixture()
        v._audio_membership(index)
        expected = v._audio_expectation(index, [])
        v._compare(v._audio_project(acl, index), expected)
        self.assertEqual(len(expected[1]), 5)
        self.assertEqual(expected[2], set())
        self.assertEqual(expected[0][("allow", v.AUDIO, "hal_audio_default", "memfd_file")],
                         {"getattr", "read"})
        self.assertNotIn(("allow", v.BROKER, "hal_audio_default", "memfd_file"), expected[0])

    def test_audio_rejects_pcm_writers_unknown_peers_and_private_body(self):
        index, _, acl = audio_fixture()
        for row in (
            f"(allow {v.AUDIO} hal_audio_default (memfd_file (write)))",
            f"(allow {v.AUDIO} hal_audio_default (memfd_file (map)))",
            f"(allow {v.BROKER} hal_audio_default (memfd_file (read)))",
            f"(allow {v.AUDIO} app_data_file (file (read)))",
            f"(allow other_t {v.AUDIO_CONTROL} (sock_file (write)))",
            f"(allow {v.AUDIO} other_t (unix_stream_socket (connectto)))",
            f"(allow {v.AUDIO} self (process (ptrace)))",
            f"(allow {v.AUDIO} {v.AUDIO_CONFIG} (file (write)))",
        ):
            with self.subTest(row=row), self.assertRaises(ValueError):
                v._compare(v._audio_project(acl + v._forms(row), index),
                           v._audio_expectation(index, []))

    def test_audio_closes_all_audit_and_ioctl_directions(self):
        index, _, acl = audio_fixture()
        for tag in ("auditallow", "dontaudit"):
            for a, b in ((v.AUDIO, "other_t"), ("other_t", v.AUDIO_CONFIG)):
                with self.subTest(tag=tag, a=a), self.assertRaises(ValueError):
                    v._compare(v._audio_project(acl + v._forms(f"({tag} {a} {b} (file (read)))"), index),
                               v._audio_expectation(index, []))
        for tag in ("allowx", "auditallowx", "dontauditx"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                v._compare(v._audio_project(acl + v._forms(
                    f"({tag} {v.AUDIO} hal_audio_default (ioctl memfd_file (range 0x0000 0xffff)))"), index),
                    v._audio_expectation(index, []))

    def test_audio_roles_attributes_and_aliases_are_not_inherited(self):
        _, forms, acl = audio_fixture()
        for row in (
            f"(roletype r {v.AUDIO})", f"(roletype system_r {v.AUDIO_CONTROL})",
            f"(typeattributeset domain ({v.AUDIO}))",
            f"(typeattributeset p4_linux_procs ({v.AUDIO}))",
            f"(typeattributeset mlstrustedsubject ({v.AUDIO}))",
            f"(typeattributeset p4_native_pipewire_clients ({v.AUDIO_CONTROL}))",
        ):
            with self.subTest(row=row), self.assertRaises(ValueError):
                v._audio_membership(v._AudioIndex(forms + v._forms(row)))
        index, _, acl = audio_fixture()
        with self.assertRaises(ValueError):
            v._audio_project(acl + v._forms(f"(typealias unexpected) (typealiasactual unexpected {v.AUDIO})"), index)

    def test_audio_transitions_contexts_nested_grants_and_constraints_close(self):
        index, _, acl = audio_fixture()
        for row in (
            f"(typetransition other_t {v.AUDIO_EXEC} process {v.AUDIO})",
            f"(typetransition {v.BROKER} droidloom_frontend_dir sock_file \"another\" {v.AUDIO_CONTROL})",
            f"(typepermissive {v.AUDIO})",
            f"(typebounds other_t {v.AUDIO})",
            f"(genfscon tmpfs /unexpected (u object_r {v.AUDIO_CONFIG} ((s0) (s0))))",
            f"(optional extra (allow {v.AUDIO} other_t (file (read))))",
            f"(mlsconstrain (file (read)) (eq t1 {v.AUDIO}))",
        ):
            with self.subTest(row=row), self.assertRaises(ValueError):
                v._compare(v._audio_project(acl + v._forms(row), index),
                           v._audio_expectation(index, []))

    def test_audio_fixed_normal_alias_is_class_and_actor_limited(self):
        index, _, _ = audio_fixture()
        base = v._audio_expectation(index, [])
        aliases = [{"source": "p4_linux_runtime_lib_t", "target": "other_t", "class": "file"}]
        actual = v._audio_expectation(index, aliases)
        self.assertEqual(actual[0][("allow", v.AUDIO, "other_t", "file")],
                         base[0][("allow", v.AUDIO, "p4_linux_runtime_lib_t", "file")])
        self.assertNotIn(("allow", v.BROKER, "other_t", "file"), actual[0])
        self.assertNotIn(("auditallow", v.AUDIO, "other_t", "file"), actual[0])
        self.assertEqual(actual[1:], base[1:])

    def test_audio_original_guards_and_source_contract_are_exact(self):
        here = Path(__file__).resolve().parent
        checked = v.verify_audio_sources(here)
        self.assertEqual(set(checked), set(v.AUDIO_SOURCE_PATHS))
        self.assertEqual(len(v.AUDIO_FILE_CONTEXTS), 5)
        self.assertEqual(v.AUDIO_BOARD_ROLES[-1], v.AUDIO_PROFILE)
        self.assertEqual(len(v.AUDIO_BOARD_ROLES), 18)
        self.assertEqual(v.AUDIO_LEVELS, ("s0", "s0:c0", "s0:c1,c2", "s0:c0.c1023"))

    def test_audio_original_guard_member_removal_and_broadening_are_rejected(self):
        index, forms, _ = audio_fixture()
        old, new, removed, _, _ = v.AUDIO_GUARDS[0]
        good = v._forms(f"(typeattributeset {new} (and ({old}) (not ({' '.join(removed)}))))")
        v._audio_membership(v._AudioIndex(forms + good))
        with self.assertRaises(ValueError):
            v._audio_membership(v._AudioIndex(forms + v._forms(f"(typeattributeset {new} ({old}))")))
        missing = [f for f in forms if not (f[0] == "typeattributeset" and f[1] == old)]
        with self.assertRaises(ValueError):
            v._audio_membership(v._AudioIndex(missing))

if __name__ == "__main__":
    unittest.main()
