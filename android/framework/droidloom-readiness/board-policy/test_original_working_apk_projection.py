"""New APK objects must not change or conceal the original policy boundary."""
import ast
import unittest
from pathlib import Path

import compile_shared_kernel_policy as producer

from derive_native_uevent_policy import Membership
import verify_native_original_projection as original


def cil(value):
    return value if isinstance(value, str) else "(" + " ".join(map(cil, value)) + ")"


def fixture(extra=()):
    rows = [["type", name] for name in ("original_reader_t", "original_file_t")]
    for name in sorted(original.ORIGINAL_ATTRIBUTES):
        rows.extend([["typeattribute", name], ["typeattributeset", name, []]])
    rows.append(["allow", "original_reader_t", "original_file_t", ["file", ["read"]]])
    rows.extend(extra)
    return rows, Membership("\n".join(map(cil, rows)))


class OriginalWorkingApkProjectionTests(unittest.TestCase):
    def test_fixed_apk_objects_preserve_every_original_form(self):
        base, base_membership = fixture()
        expected, baseline = original.project(base, base_membership)
        additions = []
        for name, kind, perms in (
            ("p4_linux_working_apk_dir_t", "dir", ["getattr", "search", "open", "read"]),
            ("p4_linux_working_apk_input_t", "file", ["getattr", "open", "read"]),
        ):
            additions.extend([
                ["type", name], ["roletype", "object_r", name],
                ["allow", "original_reader_t", name, [kind, perms]],
                ["typeattributeset", "p4_all_board_owned", [name]],
            ])
        current, membership = fixture(additions)
        observed, proof = original.project(current, membership)
        self.assertEqual(observed, expected)
        self.assertEqual(proof["original_concrete_types"], baseline["original_concrete_types"])
        self.assertEqual(set(proof["new_types"]), {
            "p4_linux_working_apk_dir_t", "p4_linux_working_apk_input_t"})
        current.append(["allow", "original_reader_t", "original_file_t", ["file", ["write"]]])
        changed, _ = original.project(current, membership)
        self.assertNotEqual(original.summaries(changed), original.summaries(expected))

    def test_unreviewed_type_and_unmodeled_constraint_remain_rejected(self):
        base, membership = fixture()
        _, baseline = original.project(base, membership)
        extra, membership = fixture([["type", "unreviewed_apk_object_t"]])
        _, proof = original.project(extra, membership)
        self.assertNotEqual(proof["original_concrete_types"], baseline["original_concrete_types"])
        constrained, membership = fixture([
            ["type", "p4_linux_working_apk_input_t"],
            ["constrain", ["file", ["read"]], ["eq", "t1", "p4_linux_working_apk_input_t"]],
        ])
        with self.assertRaisesRegex(ValueError, "Unmodeled new-type authority"):
            original.project(constrained, membership)


class OriginalGuardRetentionTests(unittest.TestCase):
    def test_fixed_guard_retention_changes_no_rule_or_membership(self):
        here = Path(__file__).resolve().parent
        before = producer.add_namespace_to_board_guard(
            (here / "pocket4-linux-board.cil").read_text())
        after = producer.retain_original_guard_declarations(before)
        original_forms = list(original.forms(before))
        retained_forms = list(original.forms(after))
        expected = {
            "p4_linux_without_frontend_metadata",
            "p4_native_nonjournal_without_early_reads",
            "p4_native_nonmac_without_executor_directory_open",
            "p4_native_nonmac_without_module_dirs",
        }
        self.assertEqual(retained_forms[:-1], original_forms)
        self.assertEqual(retained_forms[-1][0], "expandtypeattribute")
        self.assertEqual(retained_forms[-1][2], "false")
        self.assertEqual(set(retained_forms[-1][1]), expected)
        self.assertEqual(len(retained_forms[-1][1]), len(expected))
        self.assertTrue(expected <= original.ORIGINAL_ATTRIBUTES)
        inputs = original_forms + list(original.forms(
            (here / "linux-frontend-observer.cil").read_text()))
        for name in expected:
            self.assertEqual(sum(f[:2] == ["typeattribute", name] for f in inputs), 1)
            self.assertEqual(sum(f[:2] == ["typeattributeset", name] for f in inputs), 1)
        with self.assertRaisesRegex(ValueError, "already added"):
            producer.retain_original_guard_declarations(after)

    def test_retention_is_absent_from_the_first_original_android_link(self):
        tree = ast.parse(Path(producer.__file__).read_text())
        main = next(f for f in tree.body
                    if isinstance(f, ast.FunctionDef) and f.name == "main")
        links = sorted((n for n in ast.walk(main) if isinstance(n, ast.Call)
                        and isinstance(n.func, ast.Name) and n.func.id == "compile_policy"),
                       key=lambda n: n.lineno)
        self.assertGreater(len(links), 1)
        original_inputs = links[0].args[1]
        self.assertIsInstance(original_inputs, ast.Attribute)
        self.assertEqual(original_inputs.attr, "android_cil")
        self.assertIsInstance(original_inputs.value, ast.Name)
        self.assertEqual(original_inputs.value.id, "args")
        writes = [n for n in ast.walk(main) if isinstance(n, ast.Call)
                  and isinstance(n.func, ast.Attribute) and n.func.attr == "write_text"
                  and isinstance(n.func.value, ast.Name) and n.func.value.id == "board"]
        self.assertEqual(len(writes), 1)
        retention = writes[0].args[0]
        self.assertIsInstance(retention, ast.Call)
        self.assertEqual(retention.func.id, "retain_original_guard_declarations")
        self.assertEqual(retention.args[0].func.id, "add_namespace_to_board_guard")
        self.assertLess(links[0].lineno, writes[0].lineno)
        self.assertLess(writes[0].lineno, links[1].lineno)
        for call in links[1:]:
            self.assertIsInstance(call.args[1], ast.List)
            self.assertEqual(sum(isinstance(n, ast.Name) and n.id == "board"
                                 for n in call.args[1].elts), 1)

    def test_original_projection_still_rejects_each_missing_guard(self):
        for name in (
            "p4_linux_without_frontend_metadata",
            "p4_native_nonjournal_without_early_reads",
            "p4_native_nonmac_without_executor_directory_open",
            "p4_native_nonmac_without_module_dirs",
        ):
            with self.subTest(name=name):
                rows, _ = fixture()
                rows = [f for f in rows if not
                        (f[0] in ("typeattribute", "typeattributeset") and f[1] == name)]
                membership = Membership("\n".join(map(cil, rows)))
                with self.assertRaisesRegex(ValueError, "original attribute declaration disappeared"):
                    original.project(rows, membership)


if __name__ == "__main__":
    unittest.main()
