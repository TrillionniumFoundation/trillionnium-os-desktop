"""Focused regressions for the R3 native boot policy boundaries."""
import json
import tempfile
import unittest
from pathlib import Path

import derive_native_remount_policy as remount
import derive_native_console_policy as console
import derive_native_timesync_policy as timesync
import verify_native_calibration as calibration
import verify_native_journal_storage as journal
import verify_native_stdio as stdio

HERE = Path(__file__).resolve().parent
VOCABULARY = """(common file_common (ioctl read write create getattr setattr lock relabelfrom relabelto append map unlink link rename execute quotaon mounton audit_access open execmod watch watch_mount watch_sb watch_with_perm watch_reads))
(class dir (add_name remove_name reparent search rmdir))
(classcommon dir file_common)
(class file (execute_no_trans entrypoint))
(classcommon file file_common)
(class lnk_file ())
(classcommon lnk_file file_common)
(type droidloom_policy_loader)
(type p4_linux_product_store_t)
(type unrelated)
"""
TRAVERSE = "(allow droidloom_policy_loader p4_linux_product_store_t (dir (getattr search)))\n"


class ObservedPolicy:
    """An independent observed-vector fixture; raw rules are checked separately."""
    def __init__(self, added=(), omit=()):
        self.added, self.omit = set(added), set(omit)

    def permissions(self, kind, names):
        return 1, {name: 1 << index for index, name in enumerate(names)}

    def context_av(self, actor, target, kind, names):
        wanted = {"getattr", "search"} if kind == "dir" else set()
        wanted |= {name for cls, name in self.added if cls == kind}
        wanted -= {name for cls, name in self.omit if cls == kind}
        return sum(bit for name, bit in self.permissions(kind, names)[1].items() if name in wanted)


class CalibrationParents(unittest.TestCase):
    def verify(self, text, policy=None):
        with tempfile.TemporaryDirectory() as directory:
            exported = Path(directory) / "policy.cil"
            exported.write_text(text)
            return calibration.verify_store_boundary(policy or ObservedPolicy(), text, exported)

    def test_exact_public_parent_metadata(self):
        proof = self.verify(VOCABULARY + TRAVERSE)
        self.assertEqual(proof["raw_permissions"], {"dir": ["getattr", "search"], "file": [], "lnk_file": []})
        self.assertFalse(proof["private_file_access_granted"])

    def test_attribute_grant_cannot_hide_directory_enumeration(self):
        extra = """(typeattribute readers)
(typeattributeset readers (droidloom_policy_loader unrelated))
(typeattribute stores)
(typeattributeset stores (p4_linux_product_store_t unrelated))
(allow readers stores (dir (open read)))
"""
        with self.assertRaisesRegex(ValueError, "store permission/complement"):
            self.verify(VOCABULARY + TRAVERSE + extra)

    def test_private_file_and_symlink_bodies_stay_denied(self):
        for kind in ("file", "lnk_file"):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "store permission/complement"):
                self.verify(VOCABULARY + TRAVERSE +
                    f"(allow droidloom_policy_loader p4_linux_product_store_t ({kind} (read)))\n")

    def test_missing_traversal_rejected(self):
        with self.assertRaisesRegex(ValueError, "store permission/complement"):
            self.verify(VOCABULARY + TRAVERSE.replace("getattr search", "getattr"))

    def test_effective_binary_vector_cannot_exceed_exported_contract(self):
        with self.assertRaisesRegex(ValueError, "escaped its complement"):
            self.verify(VOCABULARY + TRAVERSE, ObservedPolicy(added=[("dir", "write")]))
        with self.assertRaisesRegex(ValueError, "parent traversal is denied"):
            self.verify(VOCABULARY + TRAVERSE, ObservedPolicy(omit=[("dir", "search")]))

    def test_ioctl_filter_not_mistaken_for_metadata(self):
        with self.assertRaisesRegex(ValueError, "acquired an ioctl filter"):
            self.verify(VOCABULARY + TRAVERSE +
                "(allowx droidloom_policy_loader p4_linux_product_store_t (ioctl dir (0x542a)))\n")


class JournalStreamState(unittest.TestCase):
    def test_real_libselinux_matches_names_and_inode_kinds(self):
        with tempfile.TemporaryDirectory() as directory:
            proof = journal.verify_stream_file_contexts(HERE, Path(directory))
        self.assertEqual(len(proof["matched_paths_and_inode_kinds"]), 16)

    def test_profile_preserves_numeric_names_and_process_privacy(self):
        proof = journal.verify_stream_profile(HERE)
        self.assertEqual(proof["decimal_digits"], [1, 20])
        body = (HERE / "apparmor/droidloom-ubuntu-journald").read_text()
        for changed in (
            body + "\n/run/systemd/journal/streams/** rw,\n",
            body.replace("audit deny @{PROC}/[0-9]*/{environ,mem,maps,cmdline} r,", ""),
            body.replace("@{droidloom_journal_u64}=", "@{unreviewed_u64}="),
        ):
            with self.subTest(change=changed[-80:]), tempfile.TemporaryDirectory() as directory:
                here = Path(directory)
                (here / "apparmor").mkdir()
                (here / "apparmor/droidloom-ubuntu-journald").write_text(changed)
                with self.assertRaises(ValueError):
                    journal.verify_stream_profile(here)


class NativeStartupMetadata(unittest.TestCase):
    def test_fixed_kernel_log_context_uses_real_inode_kind_matcher(self):
        with tempfile.TemporaryDirectory() as directory:
            proof = console.verify_file_contexts(HERE, Path(directory))
        self.assertEqual(proof["original_kernel_log_positive_and_negative_cases"], 6)

    def test_timesync_fatal_path_cannot_rebind_to_different_source_bytes(self):
        contract = timesync.contract(HERE)
        self.assertFalse(contract["runtime_qualified"])
        with tempfile.TemporaryDirectory() as directory:
            here = Path(directory)
            for name in timesync.STARTUP_SOURCE_PINS:
                changed = json.loads(json.dumps(contract))
                row = next(row for row in changed["source_documents"]
                           if row["package"] == "systemd" and row["path"] == name)
                row["sha256"] = "0" * 64
                (here / "native-timesync-source.json").write_text(json.dumps(changed))
                with self.subTest(path=name), self.assertRaisesRegex(
                        ValueError, "Timesync startup source identity differs"):
                    timesync.contract(here)


class NativeMountEntry(unittest.TestCase):
    def test_new_mount_cannot_use_another_caller_or_root_label(self):
        transitions = remount.tmp_mount_transitions()
        changes = (
            {row.replace("p4_linux_service_executor_t", "p4_linux_user_executor_t") for row in transitions},
            {row.replace("p4_linux_tmp_t)", "device)") for row in transitions},
            transitions | {"(typetransition init_t p4_linux_remount_mount_exec_t process p4_linux_tmp_mount_t)"},
            transitions - {"(typetransition p4_linux_tmp_mount_t tmpfs dir p4_linux_tmp_t)"},
        )
        for lines in changes:
            with self.subTest(lines=lines), self.assertRaisesRegex(ValueError, "transition boundary"):
                remount.verify_tmp_mount(None, list(lines), [], {})

    def test_tmpfs_original_label_semantics_required(self):
        for fsuse in (
            "(fsuse xattr tmpfs (u object_r tmpfs ((s0) (s0))))",
            "(fsuse trans tmpfs (u object_r device ((s0) (s0))))",
        ):
            with self.subTest(fsuse=fsuse), self.assertRaisesRegex(ValueError, "original transition-labelled tmpfs"):
                remount.verify_tmp_mount(None, list(remount.tmp_mount_transitions()) + [fsuse], [], {})

    def test_original_mount_files_and_loader_sources(self):
        self.assertEqual(len(calibration.verify_sources(HERE)), 8)
        self.assertEqual(len(stdio.verify_sources(HERE)["executor_logger_sources"]), 2)
        source = remount.contract(HERE)
        unit = next(row for row in source["files"] if row["path"].endswith("/tmp.mount"))
        self.assertEqual((unit["bytes"], unit["mode"], unit["uid"], unit["gid"], unit["nlink"]), (804, 0o644, 0, 0, 1))
        self.assertEqual(unit["sha256"], "4f3830dc0bc712375190fd80e175eafcd2f1c4b381fdd7c1563b5aa475285319")


class NativeBootCommandlineReaders(unittest.TestCase):
    """Keep boot observation expectations aligned with existing role factories."""
    def source_roles(self):
        import re
        working = (HERE / "ubuntu-working-qualification.cil").read_text()
        production = (HERE / "ubuntu-production-commit.cil").read_text()
        match = re.findall(
            r"\(typeattributeset p4_production_commit_actors \(([^()]*)\)\)",
            production)
        self.assertEqual(len(match), 1)
        production_roles = set(match[0].split())
        working_roles = set(re.findall(
            r"\(call p4_working_base \(([^()\s]+)\)\)", working))
        self.assertEqual(len(working_roles), 4)
        self.assertEqual(len(production_roles), 2)
        self.assertIn("(allow p4_production_commit_actors proc_cmdline (file (getattr open read)))",
                      production)
        self.assertIn("(allow subject proc_cmdline (file (getattr open read)))", working)
        self.assertIn("(typeattributeset p4_native_boot_commandline_readers (p4_working_actors))",
                      working)
        return working_roles | production_roles

    def observations(self, actors):
        import compile_shared_kernel_policy as startup
        lines = {
            f'(genfscon cgroup2 "{path}" (u object_r {target} ((s0) (s0))))'
            for path, target in (
                ("/init.scope", "p4_linux_cgroup_init_scope_t"),
                ("/init.scope/", "p4_linux_cgroup_init_scope_t"),
                ("/init.scope/cgroup.procs", "p4_linux_cgroup_init_tasks_t"),
                ("/init.scope/cgroup.threads", "p4_linux_cgroup_init_tasks_t"),
            )
        }
        checks = []
        result = startup.verify_native_boot_observations(
            lines, lambda *row: checks.append(row),
            lambda name: f"u:object_r:{name}:s0",
            sorted(("system_r", actor) for actor in actors))
        return result, checks

    def test_existing_working_and_production_source_grants_have_exact_boot_read_expectations(self):
        actors = self.source_roles()
        result, checks = self.observations(actors)
        existing = {"init_t", "p4_linux_module_loader_t", "p4_linux_generator_t",
                    "p4_linux_setup_t", "p4_linux_udev_t", "p4_linux_remount_t",
                    "p4_linux_once_return_t"}
        self.assertEqual(set(result["commandline_readers"]), existing | actors)
        actual = {(s, tuple(permissions), expected)
                  for s, target, cls, permissions, expected in checks
                  if target == "u:object_r:proc_cmdline:s0" and cls == "file"}
        self.assertEqual(actual,
            {(f"u:system_r:{actor}:s0", (permission,), True)
             for actor in actors for permission in ("open", "read")})
        self.assertFalse(result["runtime_qualified"])

    def test_other_native_roles_stay_denied_and_added_readers_gain_no_cgroup_mutation(self):
        readers = self.source_roles()
        unrelated = {"p4_linux_service_executor_t", "p4_linux_user_session_t",
                     "droidloom_public_control_client"}
        _, checks = self.observations(readers | unrelated)
        for subject, target, cls, permissions, expected in checks:
            actor = subject.split(":")[2]
            if target == "u:object_r:proc_cmdline:s0":
                self.assertEqual(expected, actor in readers)
                self.assertIn(permissions, (["open"], ["read"]))
            if (actor in readers and target in {
                    "u:object_r:p4_linux_cgroup_init_scope_t:s0",
                    "u:object_r:p4_linux_cgroup_root_t:s0",
                    "u:object_r:p4_linux_cgroup_init_tasks_t:s0"}):
                self.assertFalse(expected)

class NativeTimezoneLinkReaders(unittest.TestCase):
    """The loader-link allowance does not grant fixed helpers timezone access."""
    def closed_source_roles(self):
        import verify_native_apk as apk
        import verify_production_commit as production
        import verify_working_qualification as working
        groups = (
            ("r", apk.SUBJECTS, "p4_native_apk_children",
             apk.FIXED_ACL, "linux-native-apk.cil"),
            ("system_r", production.SUBJECTS, "p4_production_commit_actors",
             production.FIXED_ACL, "ubuntu-production-commit.cil"),
            ("system_r", {working.BIRTH}, working.BIRTH,
             working.PAYLOAD_BIRTH_ACL, "ubuntu-working-qualification.cil"),
            ("system_r", {apk.AUDIO}, apk.AUDIO,
             apk.AUDIO_FIXED_ACL, "linux-native-audio.cil"),
        )
        roles = set()
        for role, actors, group, expected_acl, source in groups:
            grant = f"(allow {group} p4_linux_usrmerge_link_t (lnk_file (getattr read)))"
            self.assertIn(grant, expected_acl)
            self.assertIn(grant, (HERE / source).read_text())
            self.assertNotIn(f"(allow {group} p4_linux_timezone_link_t ", expected_acl)
            roles.update((role, actor) for actor in actors)
        self.assertEqual(len(roles), 6)
        return roles

    def test_fixed_loader_link_consumers_do_not_inherit_timezone_reads(self):
        import compile_shared_kernel_policy as startup
        for role, actor in self.closed_source_roles():
            for prior_read_bit in (False, True):
                with self.subTest(role=role, actor=actor, prior_read_bit=prior_read_bit):
                    self.assertFalse(startup.native_timezone_link_read_expected(
                        role, actor, prior_read_bit))

    def test_other_public_link_readers_keep_their_independent_read_bits(self):
        import compile_shared_kernel_policy as startup
        readers = {
            ("r", "kernel"), ("r", "droidloom_broker"),
            ("system_r", "init_t"), ("system_r", "p4_linux_user_session_t"),
            ("system_r", "p4_linux_working_qualification_t"),
            ("system_r", "p4_linux_working_return_t"),
        }
        self.assertFalse(readers & self.closed_source_roles())
        for role, actor in readers:
            for prior_read_bit in (False, True):
                with self.subTest(role=role, actor=actor, prior_read_bit=prior_read_bit):
                    self.assertEqual(startup.native_timezone_link_read_expected(
                        role, actor, prior_read_bit), prior_read_bit)


if __name__ == "__main__":
    unittest.main()
