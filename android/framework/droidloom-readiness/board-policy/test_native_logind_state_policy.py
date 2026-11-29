"""Focused source and real class-aware file-context boundary regressions."""
import hashlib
import json
import shutil
import tempfile
import unittest
from unittest import mock
from pathlib import Path

import compile_shared_kernel_policy as compiler
from derive_native_logind_state_policy import contract, verify_file_contexts

HERE = Path(__file__).resolve().parent


class LogindStateContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.here = Path(self.tmp.name)
        for name in ("native-logind-state-source.json", "native-update-done-source.json",
                     "ubuntu-native-file_contexts",
                     "ubuntu-real-root-file_contexts", "linux-service-file_contexts",
                     "linux-initial-calibration-file_contexts",
                     "linux-production-commit-file_contexts"):
            shutil.copyfile(HERE / name, self.here / name)

    def edit(self, fn):
        p = self.here / "native-logind-state-source.json"
        value = json.loads(p.read_text())
        fn(value)
        p.write_text(json.dumps(value))

    def test_normal_contract_and_exact_parent_matcher(self):
        self.assertFalse(contract(self.here)["runtime_qualified"])
        self.assertEqual(verify_file_contexts(self.here, self.here)["selected_and_negative_cases"], 20)

    def test_composed_var_cannot_revert_to_generic_parent(self):
        p = self.here / "ubuntu-real-root-file_contexts"
        original = "/var -d u:object_r:p4_linux_update_done_var_dir_t:s0"
        text = p.read_text()
        self.assertEqual(text.count(original), 1)
        p.write_text(text.replace(original, "/var -d u:object_r:p4_linux_rootdir_t:s0"))
        with self.assertRaisesRegex(ValueError, "Logind parent alias changed another directory: /var"):
            verify_file_contexts(self.here, self.here)

    def test_update_done_contract_cannot_follow_observed_label(self):
        p = self.here / "ubuntu-real-root-file_contexts"
        original = "/var -d u:object_r:p4_linux_update_done_var_dir_t:s0"
        text = p.read_text()
        self.assertEqual(text.count(original), 1)
        p.write_text(text.replace(original, "/var -d u:object_r:p4_linux_rootdir_t:s0"))
        contract_path = self.here / "native-update-done-source.json"
        body = contract_path.read_text()
        self.assertIn("p4_linux_update_done_var_dir_t", body)
        contract_path.write_text(body.replace("p4_linux_update_done_var_dir_t", "p4_linux_rootdir_t"))
        with self.assertRaisesRegex(ValueError, "fixed normal update-done source contract changed"):
            verify_file_contexts(self.here, self.here)

    def test_parent_alias_cannot_replace_any_unselected_directory(self):
        p = self.here / "ubuntu-real-root-file_contexts"
        before = p.read_text()
        for filename in ("/var", "/var/lib", "/var/lib/systemd-extra",
                         "/var/lib/systemdx", "/var/lib/other/systemd",
                         "/var/lib/systemd/unselected",
                         "/var/lib/systemd/linger-extra", "/var/lib/systemd/lingers"):
            with self.subTest(path=filename):
                selected = filename + " -d u:object_r:p4_linux_systemd_state_parent_t:s0"
                if filename in ("/var", "/var/lib"):
                    source = ("p4_linux_update_done_var_dir_t" if filename == "/var"
                              else "p4_linux_rootdir_t")
                    original = filename + " -d u:object_r:" + source + ":s0"
                    self.assertEqual(before.count(original), 1)
                    changed = before.replace(original, selected)
                else:
                    changed = before + selected + "\n"
                try:
                    p.write_text(changed)
                    with self.assertRaisesRegex(ValueError,
                            "changed another directory: " + filename + "$"):
                        verify_file_contexts(self.here, self.here)
                finally:
                    p.write_text(before)

    def test_parent_path_cannot_be_generalized(self):
        self.edit(lambda v: v["parent"].update(path="/var/lib"))
        with self.assertRaisesRegex(ValueError, "one existing directory"):
            contract(self.here)

    def test_normal_unit_and_source_bytes_are_pinned(self):
        self.edit(lambda v: v["source_documents"][0].update(sha256="0" * 64))
        with self.assertRaisesRegex(ValueError, "normal roundtrip"):
            contract(self.here)

    def test_precreated_or_relabelled_target_is_not_a_replacement_unit(self):
        self.edit(lambda v: v["state_directory"].update(operation="precreate", fallback_transition=True))
        with self.assertRaisesRegex(ValueError, "unmodified normal unit"):
            contract(self.here)

    def test_project_id_query_cannot_become_a_writer_or_skip_permission_errors(self):
        for key, value in (("operation", "FS_IOC_FSSETXATTR"),
                           ("write_ioctl_allowed", True),
                           ("permission_errno_fatal", [])):
            with self.subTest(field=key):
                original = (self.here / "native-logind-state-source.json").read_bytes()
                try:
                    self.edit(lambda v: v["project_id_query"].update({key: value}))
                    with self.assertRaisesRegex(ValueError, "stock read-only operation"):
                        contract(self.here)
                finally:
                    (self.here / "native-logind-state-source.json").write_bytes(original)

    def test_parent_alias_cannot_cover_subtree(self):
        p = self.here / "ubuntu-native-file_contexts"
        text = p.read_text().replace(
            "/var/lib/systemd -d u:object_r:p4_linux_systemd_state_parent_t:s0",
            "/var/lib/systemd(/.*)? -d u:object_r:p4_linux_systemd_state_parent_t:s0")
        p.write_text(text)
        with self.assertRaisesRegex(ValueError, "Logind parent alias"):
            verify_file_contexts(self.here, self.here)

    def test_parent_alias_cannot_cover_regular_files(self):
        p = self.here / "ubuntu-native-file_contexts"
        p.write_text(p.read_text().replace(
            "/var/lib/systemd -d u:object_r:p4_linux_systemd_state_parent_t:s0",
            "/var/lib/systemd u:object_r:p4_linux_systemd_state_parent_t:s0"))
        with self.assertRaisesRegex(ValueError, "exact inode class"):
            verify_file_contexts(self.here, self.here)


    def test_composed_sources_match_normal_package_bytes(self):
        result = compiler.verify_composed_file_contexts(self.here)
        body = b"".join((self.here / name).read_bytes()
                        for name in compiler.COMPOSED_FILE_CONTEXT_SOURCES)
        self.assertEqual(result["sha256"], hashlib.sha256(body).hexdigest())
        self.assertEqual(result["bytes"], len(body))
        self.assertEqual(result["conflicting_exact_specifications"], 0)
        self.assertEqual(result["identical_context_duplicates"], 0)
        self.assertTrue(result["normal_setfiles_required"])
        self.assertFalse(result["runtime_qualified"])

    def test_original_conflict_fails_before_compiler_inputs_are_opened(self):
        p = self.here / "ubuntu-real-root-file_contexts"
        p.write_bytes(p.read_bytes() +
                      b"/var/lib/systemd -d u:object_r:p4_linux_rootdir_t:s0\n")
        arguments = ["compile_shared_kernel_policy.py"]
        for option in ("--secilc", "--sepol-library", "--android-cil",
                       "--linux-board-cil", "--output"):
            arguments.extend((option, "/nonexistent-policy-preflight-input"))
        with mock.patch.object(compiler, "__file__", str(self.here / "compiler.py")), \
                mock.patch("sys.argv", arguments), \
                mock.patch.object(compiler, "compile_policy") as compile_policy:
            with self.assertRaisesRegex(ValueError, "Conflicting composed file-context.*systemd"):
                compiler.main()
            compile_policy.assert_not_called()

    def test_conflict_check_covers_every_composed_source(self):
        names = compiler.COMPOSED_FILE_CONTEXT_SOURCES
        for index in range(1, len(names)):
            with self.subTest(source=names[index]):
                p = self.here / names[index]
                before = p.read_bytes()
                try:
                    p.write_bytes(before +
                                  b"/var/lib/systemd -d u:object_r:p4_linux_rootdir_t:s0\n")
                    with self.assertRaisesRegex(ValueError, "Conflicting composed file-context"):
                        compiler.verify_composed_file_contexts(self.here)
                finally:
                    p.write_bytes(before)

    def test_same_expression_for_a_different_inode_kind_is_preserved(self):
        p = self.here / "ubuntu-real-root-file_contexts"
        p.write_bytes(p.read_bytes() +
                      b"/var/lib/systemd -- u:object_r:p4_linux_native_data_t:s0\n")
        result = compiler.verify_composed_file_contexts(self.here)
        self.assertEqual(result["conflicting_exact_specifications"], 0)
        self.assertEqual(verify_file_contexts(self.here, self.here)["selected_and_negative_cases"], 20)



class LogindSuccessorComposition(unittest.TestCase):
    @staticmethod
    def inputs():
        from derive_native_logind_state_policy import ROLE, LEVELS
        from derive_native_netplan_policy import ALIASES as NETPLAN
        from derive_native_sysusers_policy import ALIASES as SYSUSERS
        from test_observed_client_policy import ObservedClientSuccessorTests
        observed, classes, _, initial, _ = ObservedClientSuccessorTests.inputs(ROLE)
        objects = sorted({row[0] for row in initial} |
                         {row[key] for row in NETPLAN + SYSUSERS for key in ("source", "target")})
        old = {tuple(row[:3]): row[3] for row in initial}
        before = [[target, kind, level, old.get((target, kind, level), 0)]
                  for target in objects for kind in ("file", "dir") for level in LEVELS]
        matrix = {tuple(row[:3]): row[3] for row in before}
        following = dict(matrix)
        for row in NETPLAN + SYSUSERS:
            for level in LEVELS:
                following[(row["target"], row["class"], level)] = (
                    matrix[(row["source"], row["class"], level)] |
                    matrix[(row["target"], row["class"], level)])
        original = list(observed["transition_forms"])
        netplan_transition = "(typetransition netplan_actor netplan_source process netplan_result)"
        next_transitions = sorted(set(original) | {netplan_transition})
        expected = {"classes": classes, "executor_vectors": before,
                    "transition_forms": original, "transitions": []}
        netplan = {"classes": classes, "aliases": NETPLAN, "transitions": [netplan_transition],
                   "normal_native_consumers": {"init_t": {}, ROLE: {
                       "actor": ROLE, "effective_vectors": [[*key, value]
                                                            for key, value in following.items()]}}}
        sysusers = {"classes": classes, "aliases": SYSUSERS,
                    "transition_forms": next_transitions, "transitions": [],
                    "samples": [["system_r", ROLE, row["source"], row["target"], row["class"],
                                 [following[(row["source"], row["class"], level)] for level in LEVELS],
                                 following[(row["target"], row["class"], LEVELS[0])]]
                                for row in SYSUSERS]}
        observed["transition_forms"] = next_transitions
        return expected, netplan, sysusers, observed

    def test_parallel_final_aliases_preserve_the_complete_prior_chain(self):
        import copy
        from derive_native_logind_state_policy import compose_successors
        args = self.inputs()
        before = copy.deepcopy(args)
        result = compose_successors(*args)
        self.assertEqual(result["proof"]["shared_final_preimage"], ["sysusers", "observed-client"])
        self.assertEqual(result["transition_forms"],
                         set(args[2]["transition_forms"]) | set(args[3]["transitions"]))
        self.assertEqual(len(result["executor_vectors"]), len(args[0]["executor_vectors"]))
        self.assertEqual(args, before)

    def test_unrelated_prior_matrix_change_is_still_rejected(self):
        from derive_native_logind_state_policy import ROLE, compose_successors
        args = self.inputs()
        next(row for row in args[1]["normal_native_consumers"][ROLE]["effective_vectors"]
             if row[:2] == ["unrelated", "file"])[3] ^= 2
        with self.assertRaisesRegex(ValueError, "unexplained executor vector"):
            compose_successors(*args)

    def test_parallel_derivations_must_share_the_actual_transition_preimage(self):
        from derive_native_logind_state_policy import compose_successors
        for selected in (2, 3):
            args = self.inputs()
            args[selected]["transition_forms"].append("(typetransition foreign object process escaped)")
            with self.assertRaisesRegex(ValueError, "transition preimage"):
                compose_successors(*args)

    def test_both_sysusers_and_observed_actor_closures_remain_required(self):
        from derive_native_logind_state_policy import compose_successors
        for selected in (2, 3):
            args = self.inputs()
            args[selected]["samples"].pop()
            with self.assertRaisesRegex(ValueError, "closure is incomplete"):
                compose_successors(*args)


if __name__ == "__main__":
    unittest.main()
