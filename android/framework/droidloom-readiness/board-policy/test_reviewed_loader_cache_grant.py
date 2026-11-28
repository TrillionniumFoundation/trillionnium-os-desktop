"""Bounded source-set rewrites must preserve every other permission."""
import copy
import unittest
from unittest.mock import patch
import verify_native_tcgets2_audit as audit

SOURCE = "droidloom_policy_loader"
TARGET = "p4_linux_console_ld_cache_native_config_t"
ATTRIBUTE = "p4_console_preserved_12_2"
ZERO_ATTRIBUTE = "p4_console_preserved_12_0"
PERMISSIONS = ["getattr", "map", "open", "read"]

def cil(value):
    return value if isinstance(value, str) else "(" + " ".join(cil(v) for v in value) + ")"

def fixture(extra=()):
    types = [SOURCE, TARGET, "init_t", "other_file", "zero_member"]
    forms = [["type", name] for name in types]
    forms += [["typeattribute", ATTRIBUTE],
              ["typeattributeset", ATTRIBUTE, [SOURCE, "init_t"]],
              ["typeattribute", ZERO_ATTRIBUTE],
              ["typeattributeset", ZERO_ATTRIBUTE, ["zero_member"]],
              ["allow", ATTRIBUTE, TARGET, ["file", list(PERMISSIONS)]],
              ["allow", "init_t", "other_file", ["file", ["write"]]]]
    forms += list(extra)
    return forms, audit.Membership("\n".join(cil(f) for f in forms))

class LoaderCacheDerivedGrantTests(unittest.TestCase):
    def test_split_preserves_all_effective_vectors_and_actual_membership(self):
        forms, membership = fixture()
        original = copy.deepcopy(forms)
        virtual, resolver, proof = audit._split_reviewed_loader_cache_grant(forms, membership)
        self.assertEqual(forms, original)
        self.assertTrue(membership.member(ATTRIBUTE, SOURCE))
        self.assertFalse(resolver.member(ATTRIBUTE, SOURCE))
        self.assertFalse(membership.member(ZERO_ATTRIBUTE, SOURCE))
        self.assertTrue(resolver.member(ZERO_ATTRIBUTE, SOURCE))
        self.assertTrue(resolver.member(ZERO_ATTRIBUTE, "zero_member"))
        self.assertTrue(proof["present"])
        for source in membership.types:
            for target in membership.types:
                self.assertEqual(
                    audit._base_permissions(forms, membership, source, target, "file"),
                    audit._base_permissions(virtual, resolver, source, target, "file"))
        literal = ["allow", SOURCE, TARGET, ["file", PERMISSIONS]]
        restored = [f for f in virtual if f != literal]
        self.assertEqual(audit._base_permissions(restored, resolver, SOURCE, TARGET, "file"), set())
        self.assertEqual(audit._base_permissions(restored, resolver, "init_t", TARGET, "file"),
                         set(PERMISSIONS))
        self.assertEqual(audit._base_permissions(restored, resolver, "init_t", "other_file", "file"),
                         {"write"})

    def test_shared_attribute_used_by_another_target_is_rejected(self):
        forms, membership = fixture([["allow", ATTRIBUTE, "other_file", ["file", ["read"]]]])
        with self.assertRaises(ValueError):
            audit._split_reviewed_loader_cache_grant(forms, membership)

    def test_nested_attribute_reference_is_rejected(self):
        forms, membership = fixture([["typeattribute", "nested_clients"],
                                    ["typeattributeset", "nested_clients", [ATTRIBUTE]]])
        with self.assertRaises(ValueError):
            audit._split_reviewed_loader_cache_grant(forms, membership)

    def test_attribute_used_by_a_constraint_is_rejected(self):
        forms, membership = fixture([["constrain", ["file", ["read"]],
                                     ["eq", "t1", ATTRIBUTE]]])
        with self.assertRaises(ValueError):
            audit._split_reviewed_loader_cache_grant(forms, membership)

    def test_extra_permission_is_not_silently_subtracted(self):
        forms, membership = fixture()
        for form in forms:
            if form[0] == "allow" and form[1] == ATTRIBUTE:
                form[3][1].append("write")
        with self.assertRaises(ValueError):
            audit._split_reviewed_loader_cache_grant(forms, membership)

    def test_repeated_member_is_rejected(self):
        forms, membership = fixture()
        next(f for f in forms if f[0] == "typeattributeset")[2].append(SOURCE)
        with self.assertRaises(ValueError):
            audit._split_reviewed_loader_cache_grant(forms, membership)

    def test_member_bound_is_enforced(self):
        forms, _ = fixture()
        extra = ["member_" + str(i) for i in range(127)]
        forms += [["type", name] for name in extra]
        next(f for f in forms if f[0] == "typeattributeset")[2].extend(extra)
        membership = audit.Membership("\n".join(cil(f) for f in forms))
        with self.assertRaises(ValueError):
            audit._split_reviewed_loader_cache_grant(forms, membership)

    def test_unknown_or_boolean_members_are_rejected(self):
        for member in ("missing_type", ["not", SOURCE]):
            forms, membership = fixture()
            next(f for f in forms if f[0] == "typeattributeset")[2].append(member)
            with self.assertRaises(ValueError):
                audit._split_reviewed_loader_cache_grant(forms, membership)

    def test_existing_concrete_grant_does_not_hide_overlapping_group_authority(self):
        forms, membership = fixture([["allow", SOURCE, TARGET, ["file", list(PERMISSIONS)]]])
        virtual, resolver, proof = audit._split_reviewed_loader_cache_grant(forms, membership)
        self.assertFalse(proof["present"])
        self.assertIs(resolver, membership)
        with patch.object(audit, "REVIEWED_NATIVE_GRANTS",
                          ((SOURCE, TARGET, "file", tuple(PERMISSIONS)),)):
            with self.assertRaisesRegex(ValueError, "already granted"):
                audit._subtract_native_grants(virtual, resolver)


    def test_zero_group_with_any_authority_or_nested_reference_is_rejected(self):
        additions = (
            [["allow", ZERO_ATTRIBUTE, "other_file", ["file", ["read"]]]],
            [["constrain", ["file", ["read"]], ["eq", "t1", ZERO_ATTRIBUTE]]],
            [["typeattribute", "nested_zero"],
             ["typeattributeset", "nested_zero", [ZERO_ATTRIBUTE]]],
        )
        for extra in additions:
            with self.subTest(extra=extra):
                forms, membership = fixture(extra)
                with self.assertRaises(ValueError):
                    audit._split_reviewed_loader_cache_grant(forms, membership)

    def test_zero_group_missing_or_repeated_definition_is_rejected(self):
        for action in ("missing", "repeated"):
            forms, membership = fixture()
            definition = next(f for f in forms
                              if f[0] == "typeattributeset" and f[1] == ZERO_ATTRIBUTE)
            if action == "missing":
                forms.remove(definition)
            else:
                forms.append(copy.deepcopy(definition))
            with self.subTest(action=action), self.assertRaises(ValueError):
                audit._split_reviewed_loader_cache_grant(forms, membership)

    def test_zero_group_requires_unique_concrete_members_without_actor(self):
        for members in ([], ["zero_member", "zero_member"], ["missing_type"],
                        [["not", SOURCE]], ["zero_member", SOURCE]):
            forms, membership = fixture()
            definition = next(f for f in forms
                              if f[0] == "typeattributeset" and f[1] == ZERO_ATTRIBUTE)
            definition[2] = members
            with self.subTest(members=members), self.assertRaises(ValueError):
                audit._split_reviewed_loader_cache_grant(forms, membership)

    def test_zero_group_member_bound_is_enforced(self):
        forms, _ = fixture()
        extra = ["zero_" + str(i) for i in range(4096)]
        forms += [["type", name] for name in extra]
        definition = next(f for f in forms
                          if f[0] == "typeattributeset" and f[1] == ZERO_ATTRIBUTE)
        definition[2].extend(extra)
        membership = audit.Membership("\n".join(cil(f) for f in forms))
        with self.assertRaises(ValueError):
            audit._split_reviewed_loader_cache_grant(forms, membership)

class ExecutorMountDerivedGrantTests(unittest.TestCase):
    def remount(self):
        forms, _ = fixture()
        names = {SOURCE: "p4_linux_service_executor_t",
                 TARGET: "p4_linux_remount_mount_exec_t",
                 ATTRIBUTE: "p4_remount_preserved_1_2",
                 ZERO_ATTRIBUTE: "p4_remount_preserved_1_0"}
        def rename(value):
            if isinstance(value, str):
                return names.get(value, value)
            return [rename(part) for part in value]
        forms = [rename(form) for form in forms]
        permissions = ["execute", *PERMISSIONS]
        next(f for f in forms if f[0] == "allow" and f[1] == names[ATTRIBUTE])[3][1] = permissions
        literal = ["allow", names[SOURCE], names[TARGET], ["file", list(permissions)]]
        forms.append(literal)
        membership = audit.Membership("\n".join(cil(f) for f in forms))
        return forms, membership, literal

    def test_explicit_and_derived_rows_preserve_all_effective_vectors(self):
        forms, membership, literal = self.remount()
        original = copy.deepcopy(forms)
        virtual, resolver, proof = audit._split_reviewed_executor_mount_grant(forms, membership)
        self.assertEqual(forms, original)
        self.assertTrue(proof["existing_concrete_row_retained"])
        self.assertFalse(membership.member("p4_remount_preserved_1_0", literal[1]))
        self.assertTrue(resolver.member("p4_remount_preserved_1_0", literal[1]))
        self.assertEqual(sum(f == literal for f in virtual), 1)
        for source in membership.types:
            for target in membership.types:
                self.assertEqual(
                    audit._base_permissions(forms, membership, source, target, "file"),
                    audit._base_permissions(virtual, resolver, source, target, "file"))
        restored = [f for f in virtual if f != literal]
        self.assertEqual(audit._base_permissions(
            restored, resolver, literal[1], literal[2], "file"), set())
        self.assertEqual(audit._base_permissions(
            restored, resolver, "init_t", literal[2], "file"), set(literal[3][1]))

    def test_missing_explicit_remount_row_is_rejected(self):
        forms, membership, literal = self.remount()
        forms.remove(literal)
        with self.assertRaises(ValueError):
            audit._split_reviewed_executor_mount_grant(forms, membership)

    def test_wider_explicit_remount_row_is_rejected(self):
        forms, membership, literal = self.remount()
        literal[3][1].append("execute_no_trans")
        with self.assertRaises(ValueError):
            audit._split_reviewed_executor_mount_grant(forms, membership)

    def test_remount_attribute_cannot_be_reused(self):
        forms, membership, literal = self.remount()
        forms.append(["allow", "p4_remount_preserved_1_2", "other_file", ["file", ["read"]]])
        with self.assertRaises(ValueError):
            audit._split_reviewed_executor_mount_grant(forms, membership)


class WorkingExecutorReviewedGrantTests(unittest.TestCase):
    SOURCE = "p4_linux_service_executor_t"
    TARGET = "droidloom_public_control_client_exec"
    RIGHTS = frozenset(("getattr", "open", "read", "execute", "map"))

    def native_fixture(self):
        declared = [row for row in audit.REVIEWED_NATIVE_GRANTS
                    if row[:3] == (self.SOURCE, self.TARGET, "file")]
        self.assertEqual(len(declared), 1)
        self.assertEqual(set(declared[0][3]), self.RIGHTS)
        types = {value for source, target, _, _ in audit.REVIEWED_NATIVE_GRANTS
                 for value in (source, target)}
        types.update(("unrelated_actor", "unrelated_file"))
        values = [["type", name] for name in sorted(types)]
        values.extend(["allow", source, target, [kind, list(rights)]]
                      for source, target, kind, rights in audit.REVIEWED_NATIVE_GRANTS)
        values.append(["allowx", *audit.QUOTA_PAIR,
                       ["ioctl", "dir", [hex(audit.QUOTA_COMMAND)]]])
        values.append(["allow", "unrelated_actor", "unrelated_file", ["file", ["write"]]])
        return values

    def subtract(self, values):
        membership = audit.Membership("\n".join(cil(row) for row in values))
        restored, proof = audit._subtract_native_grants(values, membership)
        return restored, proof, membership

    def test_exact_five_bits_restore_zero_without_changing_an_unrelated_grant(self):
        values = self.native_fixture()
        before = copy.deepcopy(values)
        restored, proof, membership = self.subtract(values)
        self.assertEqual(values, before)
        self.assertEqual(audit._base_permissions(
            restored, membership, self.SOURCE, self.TARGET, "file"), set())
        self.assertEqual(audit._base_permissions(
            restored, membership, "unrelated_actor", "unrelated_file", "file"), {"write"})
        pair = [row for row in proof if (row["source"], row["target"], row["class"]) ==
                (self.SOURCE, self.TARGET, "file")]
        self.assertEqual({row["permission"] for row in pair}, self.RIGHTS)
        self.assertTrue(all(not row["baseline_raw_allowed"] and row["final_raw_allowed"]
                            for row in pair))

    def test_each_missing_source_declared_bit_is_rejected(self):
        for permission in self.RIGHTS:
            values = self.native_fixture()
            row = next(row for row in values
                       if row[:3] == ["allow", self.SOURCE, self.TARGET])
            row[3][1].remove(permission)
            with self.subTest(permission=permission), self.assertRaisesRegex(
                    ValueError, "Missing reviewed native permission bit"):
                self.subtract(values)

    def test_attribute_grant_cannot_replace_the_exact_literal(self):
        values = self.native_fixture()
        row = next(row for row in values
                   if row[:3] == ["allow", self.SOURCE, self.TARGET])
        row[1] = "other_executor_group"
        values.extend([["typeattribute", "other_executor_group"],
                       ["typeattributeset", "other_executor_group", [self.SOURCE]]])
        with self.assertRaisesRegex(ValueError, "Missing concrete reviewed native grant"):
            self.subtract(values)

    def test_hidden_attribute_or_conditional_regrant_is_rejected(self):
        extras = (
            [["typeattribute", "other_executor_group"],
             ["typeattributeset", "other_executor_group", [self.SOURCE]],
             ["allow", "other_executor_group", self.TARGET, ["file", ["read"]]]],
            [["booleanif", "conditional_execution",
              ["true", ["allow", self.SOURCE, self.TARGET, ["file", ["execute"]]]]]],
        )
        for extra in extras:
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "already granted"):
                self.subtract(self.native_fixture() + extra)

    def test_unreviewed_bits_audit_xperm_and_transition_remain_for_frozen_projection(self):
        values = self.native_fixture()
        next(row for row in values
             if row[:3] == ["allow", self.SOURCE, self.TARGET])[3][1].append("execute_no_trans")
        extra = [
            ["dontaudit", self.SOURCE, self.TARGET, ["file", ["write"]]],
            ["allowx", self.SOURCE, self.TARGET, ["ioctl", "file", ["0x1234"]]],
            ["typetransition", self.SOURCE, self.TARGET, "process", "unrelated_actor"],
        ]
        values.extend(copy.deepcopy(extra))
        restored, _, membership = self.subtract(values)
        self.assertEqual(audit._base_permissions(
            restored, membership, self.SOURCE, self.TARGET, "file"), {"execute_no_trans"})
        for rule in extra:
            self.assertIn(rule, restored)
        self.assertNotEqual(audit._summaries(restored), audit.BASELINE_COMMITMENTS)



class AudioOriginalGrantTests(unittest.TestCase):
    SOURCE = "droidloom_broker"
    TARGET = "hal_audio_default"
    RIGHTS = frozenset(("getattr", "open", "read"))
    native_fixture = WorkingExecutorReviewedGrantTests.native_fixture
    subtract = WorkingExecutorReviewedGrantTests.subtract
    ROWS = (
        ("droidloom_broker", "hal_audio_default", "dir", ("getattr", "search")),
        ("droidloom_broker", "hal_audio_default", "file", ("getattr", "open", "read")),
        ("droidloom_broker", "hal_audio_default", "lnk_file", ("getattr", "read")),
        ("droidloom_broker", "vendor_apex_file", "dir", ("getattr", "search")),
        ("droidloom_broker", "vendor_apex_file", "file", ("getattr", "open", "read")),
        ("droidloom_broker", "vendor_configs_file", "dir", ("getattr", "search")),
        ("droidloom_broker", "vendor_configs_file", "file", ("getattr", "open", "read")),
        ("droidloom_broker", "hal_audio_default_exec", "file", ("getattr", "open", "read")),
        ("droidloom_broker", "apex_mnt_dir", "dir", ("getattr", "search")),
        ("droidloom_broker", "apex_mnt_dir", "lnk_file", ("getattr", "read")),
        ("hal_audio_default", "droidloom_frontend_android_dir", "dir", ("search",)),
        ("hal_audio_default", "droidloom_broker", "unix_stream_socket", ("connectto",)),
    )

    def test_audio_source_delta_is_twelve_exact_rows_without_pcm_authority(self):
        keys = {r[:3] for r in self.ROWS}
        actual = tuple(r for r in audit.REVIEWED_NATIVE_GRANTS if r[:3] in keys)
        self.assertEqual(actual, self.ROWS)
        self.assertEqual(sum(len(r[3]) for r in actual), 26)
        self.assertNotIn(("droidloom_broker", "hal_audio_default", "memfd_file"),
                         {r[:3] for r in audit.REVIEWED_NATIVE_GRANTS})

    def test_audio_exact_bits_restore_zero_and_preserve_unrelated_authority(self):
        values = self.native_fixture()
        before = copy.deepcopy(values)
        restored, proof, membership = self.subtract(values)
        self.assertEqual(values, before)
        keys = {r[:3] for r in self.ROWS}
        actual = [r for r in proof if (r["source"], r["target"], r["class"]) in keys]
        self.assertEqual(len(actual), 26)
        for source, target, kind, _ in self.ROWS:
            self.assertEqual(audit._base_permissions(restored, membership, source, target, kind), set())
        self.assertEqual(audit._base_permissions(restored, membership,
                         "unrelated_actor", "unrelated_file", "file"), {"write"})

    def test_audio_each_missing_permission_is_rejected(self):
        for source, target, kind, bits in self.ROWS:
            for bit in bits:
                values = self.native_fixture()
                row = next(r for r in values if r[:3] == ["allow", source, target]
                           and r[3][0] == kind)
                row[3][1].remove(bit)
                with self.subTest(row=(source, target, kind, bit)), self.assertRaisesRegex(
                        ValueError, "Missing reviewed native permission bit"):
                    self.subtract(values)

    def test_audio_attribute_and_conditional_regrants_are_rejected(self):
        for source, target, kind, bits in self.ROWS:
            extras = (
                [["typeattribute", "hidden_audio_source"],
                 ["typeattributeset", "hidden_audio_source", [source]],
                 ["allow", "hidden_audio_source", target, [kind, [bits[0]]]]],
                [["booleanif", "hidden_audio_switch",
                  ["true", ["allow", source, target, [kind, [bits[0]]]]]]],
            )
            for extra in extras:
                with self.subTest(source=source, target=target, kind=kind, extra=extra), self.assertRaisesRegex(
                        ValueError, "already granted"):
                    self.subtract(self.native_fixture() + extra)

    def test_audio_unreviewed_pcm_write_audit_ioctl_and_transition_survive(self):
        values = self.native_fixture()
        row = next(r for r in values if r[:3] == ["allow", self.SOURCE, self.TARGET]
                   and r[3][0] == "file")
        row[3][1].append("write")
        extras = [
            ["allow", self.SOURCE, self.TARGET, ["memfd_file", ["read"]]],
            ["dontaudit", self.SOURCE, self.TARGET, ["file", ["write"]]],
            ["allowx", self.SOURCE, self.TARGET, ["ioctl", "file", ["0x1234"]]],
            ["typetransition", self.SOURCE, self.TARGET, "process", "unrelated_actor"],
        ]
        restored, _, membership = self.subtract(values + copy.deepcopy(extras))
        self.assertEqual(audit._base_permissions(restored, membership,
                         self.SOURCE, self.TARGET, "file"), {"write"})
        for row in extras:
            self.assertIn(row, restored)
        self.assertNotEqual(audit._summaries(restored), audit.BASELINE_COMMITMENTS)


if __name__ == "__main__":
    unittest.main()
