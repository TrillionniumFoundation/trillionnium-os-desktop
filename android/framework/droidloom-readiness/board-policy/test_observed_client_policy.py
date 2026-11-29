"""Adversarial tests for complete original-client alias preservation."""
import tempfile
import unittest
from pathlib import Path

import derive_observed_client_policy as v
from verify_working_qualification import _Index, _forms


def fixture(extra=""):
    names = (v.SOURCE, v.TARGET, v.BROKER, "reader", "other", "labeledfs",
             "p4_linux_user_session_t", "p4_linux_user_executor_t", "droidloom_public_control_client")
    rows = ["(type " + name + ")" for name in names]
    rows += ["(class file (getattr open read execute map write ioctl))",
             "(class dir (getattr search))", "(class filesystem (associate))",
             "(typeattribute clients)", "(typeattributeset clients (reader other))",
             "(typeattribute files)", "(typeattributeset files (" + v.SOURCE + " " + v.TARGET + "))"]
    forms = _forms("\n".join(rows) + "\n" + extra)
    return forms, _Index(forms)


class ObservedClientTests(unittest.TestCase):
    def test_only_new_broker_read_delta_and_old_roles_preserved(self):
        forms, index = fixture("(allow clients " + v.SOURCE + " (file (getattr open read execute map)))")
        before = v._matrix(forms, index, v.SOURCE)
        expected = v._expected(before)
        self.assertEqual(expected[("allow", v.BROKER, v.TARGET, "file")], v.READ)
        self.assertEqual(expected[("allow", "reader", v.TARGET, "file")],
                         frozenset(("getattr", "open", "read", "execute", "map")))
        self.assertNotIn(("allow", v.BROKER, v.SOURCE, "file"), before)
        for forbidden in ("execute", "map", "write", "ioctl"):
            bad = dict(expected)
            bad[("allow", v.BROKER, v.TARGET, "file")] = v.READ | {forbidden}
            with self.assertRaises(ValueError):
                v._require_subset(bad, expected)

    def test_old_broker_read_cannot_be_hidden_by_new_alias(self):
        forms, index = fixture("(allow " + v.BROKER + " " + v.SOURCE + " (file (read)))")
        with self.assertRaises(ValueError):
            v._expected(v._matrix(forms, index, v.SOURCE))

    def test_all_raw_audit_operations_and_full_ioctl_space_are_preserved(self):
        for tag in v.FLOW:
            permission = "(ioctl file ((range 0x0000 0xffff)))" if tag.endswith("x") else "(file (read ioctl))"
            forms, index = fixture("(" + tag + " clients " + v.SOURCE + " " + permission + ")")
            old = v._matrix(forms, index, v.SOURCE)
            expected = v._expected(old)
            text = "\n".join(v._emit(expected))
            linked, new_index = fixture(text)
            self.assertEqual(v._matrix(linked, new_index, v.TARGET), expected)
            self.assertEqual(len(expected[(tag, "reader", v.TARGET, "file")]),
                             65536 if tag.endswith("x") else 2)
            changed = dict(expected)
            changed[(tag, "other", v.TARGET, "dir")] = frozenset(("search",))
            with self.assertRaises(ValueError):
                v._require_subset(changed, expected)

    def test_object_outgoing_and_non_file_incoming_are_not_omitted(self):
        forms, index = fixture(
            "(allow " + v.SOURCE + " labeledfs (filesystem (associate)))\n"
            "(allow reader files (dir (getattr search)))")
        expected = v._expected(v._matrix(forms, index, v.SOURCE))
        self.assertEqual(expected[("allow", v.TARGET, "labeledfs", "filesystem")], {"associate"})
        self.assertEqual(expected[("allow", "reader", v.TARGET, "dir")], {"getattr", "search"})

    def test_conditionals_permissive_and_bounds_fail_closed(self):
        for extra in ("(booleanif option (true (allow reader " + v.SOURCE + " (file (read)))))",
                      "(tunableif option (true (allow reader " + v.SOURCE + " (file (read)))))",
                      "(optional extra_authority (allow reader " + v.SOURCE + " (file (read))))",
                      "(typepermissive " + v.TARGET + ")", "(typebounds other " + v.TARGET + ")"):
            forms, index = fixture(extra)
            with self.assertRaises(ValueError):
                v._matrix(forms, index, v.SOURCE)

    def test_an_extra_process_role_or_genfs_label_cannot_escape_fixed_paths(self):
        roles = "\n(roletype object_r " + v.SOURCE + ")\n(roletype object_r " + v.TARGET + ")"
        forms, index = fixture(roles)
        v._object_only(forms, index)
        for extra in ("(roletype system_r " + v.TARGET + ")",
                      "(genfscon proc /anything (u object_r " + v.TARGET + " ((s0) (s0))))"):
            forms, index = fixture(roles + "\n" + extra)
            with self.assertRaises(ValueError):
                v._object_only(forms, index)

    def test_constraints_require_both_source_and_target_predicates_equal(self):
        good = "(mlsconstrain (file (read)) (or (eq t2 files) (dom l1 l2)))"
        forms, index = fixture(good)
        self.assertEqual(len(v._constraints(forms, index)), 1)
        for variable in ("t1", "t2", "t3"):
            forms, index = fixture("(constrain (file (read)) (eq " + variable + " " + v.SOURCE + "))")
            with self.assertRaises(ValueError):
                v._constraints(forms, index)
        forms, index = fixture("(constrain (file (read)) (eq t1 t2))")
        with self.assertRaises(ValueError):
            v._constraints(forms, index)
        for tag in ("validatetrans", "mlsvalidatetrans"):
            forms, index = fixture("(" + tag + " file (or (eq t3 files) (eq l1 l2)))")
            self.assertEqual(len(v._constraints(forms, index)), 1)
            forms, index = fixture("(" + tag + " file (eq t2 " + v.SOURCE + "))")
            with self.assertRaises(ValueError):
                v._constraints(forms, index)
        forms, index = fixture("(validatetrans dir (eq t1 t2))")
        self.assertEqual(v._constraints(forms, index), ["(validatetrans dir (eq t1 t2))"])

    def test_automatic_entry_roster_and_unexpected_role_transition_are_visible(self):
        forms, index = fixture("\n".join(v.SOURCE_ENTRIES))
        self.assertEqual(v._entries(forms, index, v.SOURCE), v.SOURCE_ENTRIES)
        forms, index = fixture("\n".join(v.SOURCE_ENTRIES) + "\n(roletransition system_r " + v.SOURCE + " process r)")
        self.assertNotEqual(v._entries(forms, index, v.SOURCE), v.SOURCE_ENTRIES)

    def test_only_two_exact_regular_file_contexts_are_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            here = Path(tmp)
            for name in ("ubuntu-native-file_contexts", "ubuntu-real-root-file_contexts",
                         "linux-initial-calibration-file_contexts", "linux-public-control.cil",
                         "linux-observed-client.cil", "derive_observed_client_policy.py"):
                (here / name).write_text("")
            path = here / "linux-service-file_contexts"
            path.write_text("\n".join(v.CONTEXTS) + "\n")
            v.contract(here)
            for bad in ("/usr/bin/.* -- u:object_r:" + v.TARGET + ":s0",
                        v.CONTEXTS[0] + "\n/usr/bin/third -- u:object_r:" + v.TARGET + ":s0",
                        "\n".join(v.CONTEXTS) + "\n/usr/bin/old -- u:object_r:" + v.SOURCE + ":s0"):
                path.write_text(bad + "\n")
                with self.assertRaises(ValueError):
                    v.contract(here)


class ObservedClientSuccessorTests(unittest.TestCase):
    @staticmethod
    def inputs(actor="p4_linux_service_executor_t"):
        classes = {"file": ["getattr", "open", "read", "execute", "map", "write"],
                   "dir": ["getattr", "search", "write"]}
        from derive_native_uevent_policy import LEVELS
        objects = (v.SOURCE, v.TARGET, "unrelated")
        rows = [[target, kind, level,
                 (7 if kind == "file" else 3) if target == v.SOURCE else
                 (1 if kind == "file" else 0) if target == "unrelated" else 0]
                for target in objects for kind in ("file", "dir") for level in LEVELS]
        raw = [[target, kind,
                (["getattr", "open", "read"] if kind == "file" else ["getattr", "search"])
                if target == v.SOURCE else
                ["getattr"] if (target, kind) == ("unrelated", "file") else []]
               for target in objects for kind in ("file", "dir")]
        old = {("allow", actor, v.SOURCE, "file"): frozenset(("getattr", "open", "read")),
               ("allow", actor, v.SOURCE, "dir"): frozenset(("getattr", "search"))}
        expected = {"aliases": [dict(row) for row in v.ALIASES], "classes": classes,
                    "isolated_roles": [], "mcs_aliases": [], "raw_te_samples": [],
                    "mcs_effective_samples": [],
                    "extra_permissions": [[v.BROKER, v.TARGET, "file", sorted(v.READ)]],
                    "transitions": sorted(row.replace(v.SOURCE, v.TARGET) for row in v.SOURCE_ENTRIES),
                    "transition_forms": sorted(v.SOURCE_ENTRIES),
                    "complete_preimage": v._rows(old), "complete_alias": v._rows(v._expected(old)),
                    "samples": [["system_r", actor, v.SOURCE, v.TARGET, kind,
                                 [mask for _ in LEVELS], mask]
                                for kind, mask in (("file", 7), ("dir", 3))]}
        return expected, classes, actor, rows, raw

    def test_fixed_native_actors_keep_complete_original_and_raw_matrices(self):
        import copy
        for actor in v.PRESERVED_NATIVE_ACTORS:
            with self.subTest(actor=actor):
                expected, classes, actor, rows, raw = self.inputs(actor)
                before = copy.deepcopy((expected, rows, raw))
                result = v.compose_actor_successor(expected, classes, actor, rows, raw_rows=raw)
                for target, kind, level, mask in result["effective_vectors"]:
                    self.assertEqual(mask, (7 if kind == "file" else 3) if target == v.TARGET else
                                     next(row[3] for row in rows if row[:3] == [target, kind, level]))
                self.assertEqual(result["proof"]["additional_native_permissions"], [])
                self.assertEqual(len(result["proof"]["changed_effective_vectors"]), 8)
                self.assertEqual((expected, rows, raw), before)

    def test_only_exact_two_parallel_transition_additions_are_composed(self):
        expected, classes, _, _, _ = self.inputs()
        self.assertEqual(v.compose_transition_successor(expected, classes, v.SOURCE_ENTRIES),
                         set(v.SOURCE_ENTRIES) | set(expected["transitions"]))
        for mutate in (
                lambda e: e["transitions"].append("(typetransition unrelated other process escaped)"),
                lambda e: e["transitions"].append(e["transitions"][0]),
                lambda e: e["transitions"].pop(),
                lambda e: e["transition_forms"].append("(typetransition unrelated other process escaped)"),
                lambda e: e["transition_forms"].append(e["transition_forms"][0]),
                lambda e: e["transition_forms"].pop()):
            import copy
            changed = copy.deepcopy(expected)
            mutate(changed)
            with self.assertRaises(ValueError):
                v.compose_transition_successor(changed, classes, v.SOURCE_ENTRIES)

    def test_missing_duplicate_or_changed_native_samples_are_rejected(self):
        import copy
        expected, classes, actor, rows, _ = self.inputs()
        for mutate in (lambda e: e["samples"].pop(),
                       lambda e: e["samples"].append(e["samples"][0]),
                       lambda e: e["samples"][0].__setitem__(0, "r"),
                       lambda e: e["samples"][0].__setitem__(2, "unrelated"),
                       lambda e: e["samples"][0].__setitem__(6, 15),
                       lambda e: e["samples"][0][5].__setitem__(1, 15)):
            changed = copy.deepcopy(expected)
            mutate(changed)
            with self.assertRaises(ValueError):
                v.compose_actor_successor(changed, classes, actor, rows)

    def test_incomplete_duplicate_extra_or_changed_category_matrix_is_rejected(self):
        import copy
        expected, classes, actor, rows, _ = self.inputs()
        for mutate in (lambda r: r.pop(),
                       lambda r: r.append(r[0]),
                       lambda r: r[0].__setitem__(2, "s0:c99"),
                       lambda r: r[0].__setitem__(3, 15),
                       lambda r: next(x for x in r if x[:2] == [v.TARGET, "file"]).__setitem__(3, 8)):
            changed = copy.deepcopy(rows)
            mutate(changed)
            with self.assertRaises(ValueError):
                v.compose_actor_successor(expected, classes, actor, changed)

    def test_broker_extras_and_other_aliases_cannot_be_inherited(self):
        import copy
        expected, classes, actor, rows, _ = self.inputs()
        for mutate in (
                lambda e: e["extra_permissions"].append([actor, v.TARGET, "file", ["write"]]),
                lambda e: e["aliases"][0].__setitem__("target", "unrelated"),
                lambda e: e["aliases"].append(dict(e["aliases"][0])),
                lambda e: e["isolated_roles"].append(actor),
                lambda e: e["mcs_aliases"].append(dict(e["aliases"][0]))):
            changed = copy.deepcopy(expected)
            mutate(changed)
            with self.assertRaises(ValueError):
                v.compose_actor_successor(changed, classes, actor, rows)
        with self.assertRaises(ValueError):
            v.compose_actor_successor(expected, classes, v.BROKER, rows)

    def test_raw_grants_cannot_be_filled_from_final_or_unrelated_authority(self):
        import copy
        expected, classes, actor, rows, raw = self.inputs()
        changed = copy.deepcopy(expected)
        next(x for x in changed["complete_alias"]
             if x[:4] == ["allow", actor, v.TARGET, "file"])[4].append("write")
        with self.assertRaises(ValueError):
            v.compose_actor_successor(changed, classes, actor, rows, raw_rows=raw)
        for mutate in (lambda r: r.pop(),
                       lambda r: r.append(r[0]),
                       lambda r: next(x for x in r if x[:2] == [v.SOURCE, "file"])[2].append("write"),
                       lambda r: next(x for x in r if x[:2] == [v.TARGET, "file"])[2].append("write")):
            changed_raw = copy.deepcopy(raw)
            mutate(changed_raw)
            with self.assertRaises(ValueError):
                v.compose_actor_successor(expected, classes, actor, rows, raw_rows=changed_raw)


if __name__ == "__main__":
    unittest.main()
