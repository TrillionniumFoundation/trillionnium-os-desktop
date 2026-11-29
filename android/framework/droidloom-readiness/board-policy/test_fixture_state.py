"""Negative controls for the independent fixed state authority model."""
from pathlib import Path
import unittest
from derive_native_uevent_policy import Membership
import verify_fixture_state as v


class FixedStateBoundaryTests(unittest.TestCase):
    def membership(self, extra="", *, missing=()):
        groups = ("domain", "coredomain", "appdomain", "netdomain", "mlstrustedsubject",
                  "mlstrustedobject", "file_type")
        original = "\n".join(["(type rootfs)", "(type tmpfs)",
                              *("(typeattribute " + x + ")" for x in groups)])
        final = original + "\n" + "\n".join([
            *("(type " + x + ")" for x in v.NEW),
            "(typeattribute p4_all_board_owned)",
            "(typeattributeset p4_all_board_owned (" + " ".join(v.NEW) + "))",
            *("(typeattributeset " + x + " (" + v.QUERY + "))"
              for x in ("domain", "coredomain") if x not in missing),
            "(typeattributeset file_type (" + v.TEMP + "))", extra,
        ])
        return original, Membership(final)

    def raw(self, rule):
        types = v.NEW | {"kernel", "tmpfs", "untrusted_app_32", "untrusted_app",
                         "outsider", "app_data_file", "appdomain_tmpfs", "system_server"}
        text = "\n".join([*("(type " + x + ")" for x in types), rule])
        classes = {"file": ["getattr", "open", "read", "write", "map", "execute", "ioctl"],
                   "binder": ["call", "transfer", "impersonate", "set_context_mgr"],
                   "fd": ["use"], "process": ["transition", "dyntransition"]}
        return v._raw(text, Membership(text), classes)

    def test_original_domain_and_core_membership_is_required_without_trust(self):
        old, actual = self.membership()
        v._expected_membership(old, actual)
        for name in ("domain", "coredomain"):
            old, actual = self.membership(missing=(name,))
            with self.assertRaises(ValueError):
                v._expected_membership(old, actual)
        for name in ("appdomain", "netdomain", "mlstrustedsubject", "mlstrustedobject"):
            for subject in v.NEW:
                old, actual = self.membership("(typeattributeset " + name + " (" + subject + "))")
                with self.assertRaises(ValueError):
                    v._expected_membership(old, actual)

    def test_tmpfs_cannot_become_an_android_process(self):
        for name in ("domain", "coredomain"):
            old, actual = self.membership("(typeattributeset " + name + " (" + v.TEMP + "))")
            with self.assertRaises(ValueError):
                v._expected_membership(old, actual)

    def test_unrelated_board_actor_membership_is_rejected(self):
        for name in ("p4_linux_procs", "p4_handle_owner", "p4_working_actors",
                     "p4_closed_runtime_queries", "p4_native_ui_queries", "p4_fixed_metadata_tasks"):
            old, actual = self.membership("(typeattribute " + name + ")\n"
                "(typeattributeset " + name + " (" + v.QUERY + "))")
            with self.assertRaises(ValueError):
                v._expected_membership(old, actual)

    def test_other_provider_domain_is_not_learned_from_candidate(self):
        expected = self.raw(f"(allow {v.QUERY} untrusted_app_32 (binder (call transfer)))")
        wrong = self.raw(f"(allow {v.QUERY} untrusted_app (binder (call transfer)))")
        with self.assertRaises(ValueError):
            v._compare(wrong, expected, "fixed peer")

    def test_descriptor_and_cursorwindow_authority_is_rejected(self):
        for rule in (f"(allow {v.QUERY} untrusted_app_32 (fd (use)))",
                     f"(allow {v.QUERY} appdomain_tmpfs (file (getattr read map)))",
                     f"(allow {v.QUERY} app_data_file (file (getattr open read)))"):
            with self.assertRaises(ValueError):
                v._compare(self.raw(rule), {}, "provider body")

    def test_incoming_grants_cannot_hide_behind_outgoing_closure(self):
        incoming = self.raw(f"(allow outsider {v.QUERY} (fd (use)))")
        outgoing = self.raw(f"(allow {v.QUERY} outsider (fd (use)))")
        self.assertNotEqual(incoming, outgoing)
        for table in (incoming, outgoing):
            with self.assertRaises(ValueError):
                v._compare(table, {}, "complete direction")

    def test_audit_and_extended_rules_are_measured(self):
        for tag in ("auditallow", "dontaudit"):
            with self.assertRaises(ValueError):
                v._compare(self.raw(f"({tag} {v.QUERY} app_data_file (file (read)))"), {}, "audit")
        base = self.raw(f"(allowx {v.QUERY} tmpfs (ioctl file (0x1234)))")
        extra = self.raw(f"(allowx {v.QUERY} tmpfs (ioctl file ((range 0x1234 0x1235))))")
        with self.assertRaises(ValueError):
            v._compare(extra, base, "extended")

    def test_only_owned_anonymous_transition_outputs_are_expected(self):
        text = "\n".join([*("(type " + x + ")" for x in v.NEW | {"kernel", "tmpfs"}),
            f"(typetransition kernel tmpfs process {v.QUERY})"])
        rows = v._transition_rows(text, Membership(text))
        expected = {("typetransition", v.QUERY, "tmpfs", v.canonical([kind, v.TEMP]))
                    for kind in ("file", "memfd_file")}
        self.assertTrue(rows - expected)

    def test_literal_board_table_and_source_agree_before_android_inheritance(self):
        expected = v._explicit_board()
        types = v.NEW | {x for key in expected for x in key[1:3]}
        groups = "(typeattribute p4_query_original_dirs)\n(typeattributeset p4_query_original_dirs (" + " ".join(v.ORIGINAL_DIRS) + "))"
        text = "\n".join([*("(type " + x + ")" for x in types), groups,
                          (Path(__file__).parent / "linux-fixture-state.cil").read_text()])
        classes = {}
        for (_, _, _, cls, _), rights in expected.items():
            classes.setdefault(cls, set()).update(rights)
        actual = v._raw(text, Membership(text), classes)
        v._compare(actual, expected, "independent board table")
        wrong = {k: set(rights) for k, rights in actual.items()}
        wrong[("allow", v.QUERY, "untrusted_app_32", "fd", "")] = {"use"}
        with self.assertRaises(ValueError):
            v._compare(wrong, expected, "forbidden descriptor")

    def test_existing_metadata_and_stdio_roles_remain_distinct(self):
        table = v._explicit_board()
        self.assertEqual(table[("allow", v.QUERY, "droidloom_query_io", "fifo_file", "")], {"getattr", "write"})
        self.assertNotIn(("allow", v.QUERY, "kernel", "fifo_file", ""), table)
        self.assertNotIn(("allow", "droidloom_broker", v.QUERY, "process", ""), table)
        self.assertEqual(table[("allow", "droidloom_metadata_observer", v.QUERY, "process", "")], {"getattr"})


class FixtureNormalDeviceViewTests(unittest.TestCase):
    def test_only_query_source_av_and_ioctl_are_copied(self):
        from copy import deepcopy
        table = {
            ("allow", v.QUERY, "device", "dir", ""): {"getattr", "search"},
            ("allowx", v.QUERY, "device", "dir", "ioctl"): (1 << 0x5450) | (1 << 0x5451),
            ("allow", v.TEMP, "device", "chr_file", ""): {"getattr"},
            ("allow", "other_query", "device", "dir", ""): {"read"},
            ("allow", v.QUERY, "device", "file", ""): {"read"},
        }
        for operation in ("auditallow", "dontaudit"):
            table[(operation, v.QUERY, "device", "dir", "")] = {"read"}
        for operation in ("auditallowx", "dontauditx"):
            table[(operation, v.QUERY, "device", "dir", "ioctl")] = 1 << 0x1234
        before = deepcopy(table)
        v._add_fixed_device_views(table, Path(__file__).parent, (v.QUERY,))
        expected = deepcopy(before)
        expected[("allow", v.QUERY, "p4_linux_tmpfiles_static_dir_t", "dir", "")] = {"getattr", "search"}
        expected[("allowx", v.QUERY, "p4_linux_tmpfiles_static_dir_t", "dir", "ioctl")] = (1 << 0x5450) | (1 << 0x5451)
        self.assertEqual(table, expected)
        # No source chr_file vector exists for QUERY, and TEMP is not an actor.
        self.assertFalse(any(key[2] == "p4_linux_tmpfiles_static_node_t" for key in table))

    def test_normal_provider_mapping_and_source_inputs_are_bound(self):
        from copy import deepcopy
        from unittest.mock import patch
        import derive_native_tmpfiles_policy as provider
        here = Path(__file__).parent
        paths = v.source_inputs(here)
        for name in ("derive_native_tmpfiles_policy.py", "native-tmpfiles-source.json"):
            self.assertIn(here / name, paths)
        for field, value in (("source", "rootfs"), ("target", "different_object"),
                             ("class", "file")):
            changed = deepcopy(provider.DEVICE_VIEWS)
            changed[0][field] = value
            with self.subTest(field=field), patch.object(provider, "DEVICE_VIEWS", changed):
                with self.assertRaises(ValueError):
                    v._add_fixed_device_views({}, here, (v.QUERY,))
                with self.assertRaises(ValueError):
                    v.source_contract(here)


class ImeNormalProviderSourceTests(unittest.TestCase):
    def material(self, root):
        from copy import deepcopy
        import json
        import shutil
        actual = Path(__file__).parent.parents[3]
        product = "tools/droidloom-update/resources/prebuilt-helpers/products/ime-r1/"
        paths = [p for p in v.SOURCE_PATHS if p.startswith(product)
                 or p.startswith("tools/droidloom-update/resources/ime-receiver/")]
        for name in paths:
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(actual / name, target)
        rows = json.loads((Path(__file__).parent / "native-apk-source.json").read_text())["helper_source_files"]
        return deepcopy(rows)

    def test_actual_normal_recipe_and_four_current_sources_are_one_material(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rows = self.material(root)
            pin = v._ime_provider_source(root, rows)
            self.assertEqual(pin, v.pin(root / "tools/droidloom-update/resources/prebuilt-helpers/products/ime-r1/MANIFEST.json"))

    def test_current_or_retained_bytes_and_external_payload_drift_are_rejected(self):
        from tempfile import TemporaryDirectory
        product = "tools/droidloom-update/resources/prebuilt-helpers/products/ime-r1/"
        for name in ("tools/droidloom-update/resources/ime-receiver/ReceiverStateProvider.java",
                     product + "source/ReceiverActivity.java",
                     product + "source/ime_receiver.rs",
                     product + "MANIFEST.json"):
            with self.subTest(name=name), TemporaryDirectory() as tmp:
                root = Path(tmp)
                rows = self.material(root)
                target = root / name
                target.write_bytes(target.read_bytes() + b"\n")
                with self.assertRaises(ValueError):
                    v._ime_provider_source(root, rows)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rows = self.material(root)
            row = next(row for row in rows if row.get("kind") == "Ime" and row["path"].endswith("/helper.apk"))
            row["sha256"] = "0" * 64
            with self.assertRaises(ValueError):
                v._ime_provider_source(root, rows)

    def test_missing_member_and_weakened_receiver_contract_are_rejected(self):
        from tempfile import TemporaryDirectory
        import json
        from copy import deepcopy
        product = "tools/droidloom-update/resources/prebuilt-helpers/products/ime-r1/"
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rows = self.material(root)
            with self.assertRaises(ValueError):
                v._ime_provider_source(root, [row for row in rows
                    if not (row.get("kind") == "Ime" and row["path"].endswith("/signer.der"))])
            path = root / (product + "MANIFEST.json")
            original = json.loads(path.read_text())
            for key, changed in (("target_sdk", 31), ("requested_permissions", ["android.permission.INTERNET"]),
                                 ("runtime_authority_created", True), ("providers", [])):
                value = deepcopy(original)
                value[key] = changed
                path.write_text(json.dumps(value))
                anchor = next(row for row in rows if row.get("source") == product + "MANIFEST.json")
                anchor.update(v.pin(path))
                with self.subTest(field=key), self.assertRaises(ValueError):
                    v._ime_provider_source(root, rows)


if __name__ == "__main__":
    unittest.main()
