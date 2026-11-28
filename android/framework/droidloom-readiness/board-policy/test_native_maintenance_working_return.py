"""The existing held-FD working return is one exact maintenance caller."""
import ast
from pathlib import Path
import unittest

import verify_native_maintenance as maintenance


HERE = Path(__file__).resolve().parent
SOURCE = ast.parse((HERE / "verify_native_maintenance.py").read_text())
VERIFY = next(n for n in SOURCE.body if isinstance(n, ast.FunctionDef)
              and n.name == "verify_native_maintenance")
CALLER_LOOP = next(n for n in VERIFY.body if isinstance(n, ast.For)
                   and isinstance(n.target, ast.Name) and n.target.id == "line")
TRANSITIONS = ast.literal_eval(next(n.value for n in VERIFY.body
    if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
    and n.targets[0].id == "transitions"))


def context(actor, role="system_r"):
    return "u:" + role + ":" + actor + ":s0"


class MaintenanceWorkingReturn(unittest.TestCase):
    def walk(self, mutation=None):
        # Independently declared existing source edges. The code under test is
        # the verifier's actual all-role loop, not a reproduction of its table.
        target = context("p4_linux_maintenance_t")
        journal = context("p4_linux_maintenance_journal_t")
        original = {
            (context("p4_linux_sudo_t"), target): {"transition"},
            (context("p4_linux_once_return_t"), target): {"transition"},
            (context("p4_linux_working_return_t"), target): {"transition"},
            (target, journal): {"transition"},
        }
        if mutation:
            original.update(mutation)
        rows = [("system_r", name) for name in (
            "p4_linux_sudo_t", "p4_linux_once_return_t", "p4_linux_working_return_t",
            "p4_linux_maintenance_t", "unreviewed_t")]
        rows += [("r", "p4_linux_working_return_t")]
        seen = []

        def exact(source, obj, kind, perms, wanted):
            self.assertEqual(kind, "process")
            self.assertEqual(set(perms), {"transition", "dyntransition"})
            self.assertEqual(original.get((source, obj), set()), set(wanted))
            seen.append((source, obj, tuple(wanted)))

        scope = {"lines": [f"(roletype {role} {name})" for role, name in rows],
                 "sources": [], "context": context, "sudo": context("p4_linux_sudo_t"),
                 "maint": target, "journal": journal, "exact": exact}
        code = compile(ast.fix_missing_locations(ast.Module(body=[CALLER_LOOP], type_ignores=[])),
                       str(HERE / "verify_native_maintenance.py"), "exec")
        exec(code, scope)
        return seen

    def test_exact_existing_working_return_role_is_admitted(self):
        seen = self.walk()
        self.assertIn((context("p4_linux_working_return_t"),
                       context("p4_linux_maintenance_t"), ("transition",)), seen)
        self.assertIn((context("p4_linux_working_return_t", "r"),
                       context("p4_linux_maintenance_t"), ()), seen)

    def test_missing_existing_edge_is_rejected(self):
        with self.assertRaises(AssertionError):
            self.walk({(context("p4_linux_working_return_t"),
                        context("p4_linux_maintenance_t")): set()})

    def test_foreign_caller_and_dynamic_transition_remain_denied(self):
        target = context("p4_linux_maintenance_t")
        for source, bits in ((context("unreviewed_t"), {"transition"}),
                             (context("p4_linux_working_return_t", "r"), {"transition"}),
                             (context("p4_linux_working_return_t"), {"transition", "dyntransition"})):
            with self.subTest(source=source, bits=bits), self.assertRaises(AssertionError):
                self.walk({(source, target): bits})

    def test_exact_fifth_transition_is_declared_by_the_maintained_source(self):
        row = "(typetransition p4_linux_working_return_t p4_linux_maintenance_exec_t process p4_linux_maintenance_t)"
        self.assertEqual(len(TRANSITIONS), 5)
        self.assertEqual(TRANSITIONS.count(row), 1)
        self.assertEqual((HERE / "ubuntu-working-qualification.cil").read_text().count(row), 1)


if __name__ == "__main__":
    unittest.main()
