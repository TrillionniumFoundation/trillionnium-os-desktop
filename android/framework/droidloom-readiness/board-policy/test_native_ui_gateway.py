"""Adversarial parsing checks for the complete native UI policy boundary."""
import unittest
from unittest.mock import patch

import verify_native_ui_gateway as v
from derive_native_uevent_policy import Membership

BASE = "\n".join("(type " + t + ")" for t in
                 sorted(v.NEW | {"peer", "ordinary", "alias", "tmpfs"}))
CLASSES = {"file": ["read", "write", "map", "getattr"],
           "process": ["fork", "transition", "dyntransition", "ptrace"],
           "chr_file": ["read", "write", "ioctl"],
           "capability": ["sys_admin"]}


def raw(rules, declarations=""):
    text = BASE + "\n" + declarations + "\n" + rules + "\n"
    return v._raw(text, Membership(text), CLASSES)


class CompleteUiBoundaryTests(unittest.TestCase):
    def test_inbound_outbound_and_self_cover_each_new_type(self):
        for selected in v.NEW:
            with self.subTest(selected=selected):
                rows = raw(
                    f"(allow {selected} ordinary (file (read)))\n"
                    f"(allow peer {selected} (file (write)))\n"
                    f"(allow {selected} self (file (getattr)))")
                self.assertEqual(rows, {
                    ("allow", selected, "ordinary", "file", ""): {"read"},
                    ("allow", "peer", selected, "file", ""): {"write"},
                    ("allow", selected, selected, "file", ""): {"getattr"},
                })

    def test_every_audit_and_extended_family_is_compared(self):
        for operation in sorted(v.AV):
            with self.subTest(operation=operation):
                value = ("(ioctl chr_file (0x0 0xffff))" if operation in v.EXTENDED
                         else "(file (write))")
                rows = raw(f"({operation} peer {v.TEMP[v.READ]} {value})")
                self.assertEqual(len(rows), 1)
                expected = (1 | (1 << 65535) if operation in v.EXTENDED else {"write"})
                self.assertEqual(next(iter(rows.values())), expected)
                with self.assertRaisesRegex(ValueError, "complete"):
                    v._compare(rows, {}, "negative-control")

    def test_boolean_attributes_cannot_hide_an_inbound_grant(self):
        declarations = (
            "(typeattribute selected)\n"
            f"(typeattributeset selected (and (all) (not (ordinary peer alias tmpfs {v.UI} {v.READ} {v.TEMP[v.UI]}))))")
        rows = raw("(allow peer selected (file (write)))", declarations)
        self.assertEqual(rows, {
            ("allow", "peer", v.TEMP[v.READ], "file", ""): {"write"}})
        with self.assertRaises(ValueError):
            v._compare(rows, {}, "hidden-inbound")

    def test_permission_complements_preserve_unexpected_rights(self):
        rows = raw(f"(allow {v.UI} ordinary (file (not (read))))")
        expected = {("allow", v.UI, "ordinary", "file", ""): {"getattr", "map"}}
        self.assertEqual(rows[("allow", v.UI, "ordinary", "file", "")],
                         {"write", "map", "getattr"})
        with self.assertRaises(ValueError):
            v._compare(rows, expected, "hidden-write")

    def test_last_extended_bit_is_not_truncated(self):
        wanted = raw(f"(allowx {v.READ} ordinary (ioctl chr_file (range 0x1 0xfffe)))")
        actual = raw(f"(allowx {v.READ} ordinary (ioctl chr_file (not (0x0))))")
        self.assertEqual(next(iter(actual.values())) ^ next(iter(wanted.values())),
                         1 << 65535)
        with self.assertRaises(ValueError):
            v._compare(actual, wanted, "last-ioctl-bit")

    def test_unknown_permissions_classes_and_nested_rules_fail_closed(self):
        rules = [
            f"(allow {v.UI} ordinary (file (invented)))",
            f"(allow {v.UI} ordinary (invented (read)))",
            f"(allowx {v.UI} ordinary (ioctl chr_file (0x10000)))",
            f"(allowx {v.UI} ordinary (invented chr_file (0x1)))",
            f"(booleanif flag (true (allow {v.UI} ordinary (file (write)))))",
        ]
        for rule in rules:
            with self.subTest(rule=rule), self.assertRaises((ValueError, OverflowError)):
                raw(rule)

    def test_transition_output_is_checked_even_when_both_inputs_are_old(self):
        rule = f"(typetransition peer tmpfs file {v.TEMP[v.UI]})"
        text = BASE + "\n" + rule
        rows = v._transition_rows(text, Membership(text))
        self.assertEqual(rows, {
            ("typetransition", "peer", "tmpfs",
             v.canonical(["file", v.TEMP[v.UI]]))})

    def test_role_and_range_transitions_through_attributes_fail_closed(self):
        declarations = "\n(typeattribute concealed)\n(typeattributeset concealed (" + v.UI + "))\n"
        for rule in ("(roletransition r concealed process system_r)",
                     "(rangetransition peer concealed process ((s0) (s0)))"):
            text = BASE + declarations + rule
            with self.subTest(rule=rule), self.assertRaisesRegex(ValueError, "role/range"):
                v._transition_rows(text, Membership(text))

    def test_original_membership_is_not_learned_from_final_ui_rows(self):
        original = "\n".join([
            "(type original)", "(type old_file)",
            "(typeattribute domain)", "(typeattribute coredomain)",
            "(typeattribute mlstrustedsubject)", "(typeattribute file_type)",
            "(typeattribute untrusted_domain)",
            "(typeattributeset domain (original))",
            "(typeattributeset coredomain (original))",
            "(typeattributeset file_type (old_file))",
            "(typeattributeset untrusted_domain (and (domain) (not (mlstrustedsubject))))",
        ])
        final = original + "\n" + "\n".join(
            ["(type " + t + ")" for t in sorted(v.NEW |
             {"droidloom_contacts_read", "droidloom_contacts_tmpfs"})] + [
            "(typeattributeset domain (droidloom_contacts_read " + v.UI + " " + v.READ + "))",
            "(typeattributeset coredomain (droidloom_contacts_read " + v.UI + " " + v.READ + "))",
            "(typeattributeset mlstrustedsubject (droidloom_contacts_read " + v.READ + "))",
            "(typeattributeset file_type (droidloom_contacts_tmpfs " +
                " ".join(v.TEMP.values()) + "))",
            "(typeattribute p4_native_ui_queries)",
            "(typeattributeset p4_native_ui_queries (" + v.UI + " " + v.READ + "))",
            "(typeattribute p4_closed_cmd_queries)",
            "(typeattributeset p4_closed_cmd_queries (" + v.UI + " " + v.READ + "))",
            ])
        expected, _ = v._expected_membership(original, Membership(final))
        self.assertTrue(expected.member("untrusted_domain", v.UI))
        self.assertFalse(expected.member("untrusted_domain", v.READ))
        corrupted = final + "\n(typeattributeset mlstrustedsubject (" + v.UI + "))"
        with self.assertRaisesRegex(ValueError, "original-attribute"):
            v._expected_membership(original, Membership(corrupted))
        extra = final + "\n(typeattribute unreviewed)\n(typeattributeset unreviewed (" + v.READ + "))"
        with self.assertRaisesRegex(ValueError, "board membership"):
            v._expected_membership(original, Membership(extra))

    def test_normal_alias_does_not_invent_audit_suppression(self):
        table = raw(
            f"(allow {v.UI} ordinary (file (read)))\n"
            f"(dontaudit {v.UI} ordinary (file (write)))")
        aliases = [{"source": "ordinary", "target": "alias", "class": "file"}]
        with patch.object(v, "fixed_normal_aliases", return_value=aliases):
            v._add_aliases(table, None)
        self.assertEqual(table[("allow", v.UI, "alias", "file", "")], {"read"})
        self.assertNotIn(("dontaudit", v.UI, "alias", "file", ""), table)


class ApplicationStateBoundaryTests(unittest.TestCase):
    def declarations(self, extra=""):
        return "\n".join("(type " + t + ")" for t in sorted(
            v.APPLICATION_QUERY_NEW | {"peer", "ordinary", "alias", "tmpfs"})) + "\n" + extra

    def raw(self, rules, extra=""):
        text = self.declarations(extra) + "\n" + rules
        return v._raw(text, Membership(text), CLASSES, v.APPLICATION_QUERY_NEW)

    def membership_fixture(self):
        original = "\n".join([
            "(type old)", "(type old_file)",
            "(typeattribute domain)", "(typeattribute coredomain)",
            "(typeattribute file_type)", "(typeattribute mlstrustedsubject)",
            "(typeattribute mlstrustedobject)", "(typeattribute appdomain)",
            "(typeattribute netdomain)", "(typeattribute untrusted_domain)",
            "(typeattributeset domain (old))",
            "(typeattributeset coredomain (old))",
            "(typeattributeset file_type (old_file))",
            "(typeattributeset untrusted_domain (and (domain) (not (mlstrustedsubject))))",
        ])
        declarations = ["(type " + t + ")" for t in sorted(
            v.APPLICATION_QUERY_NEW | {"droidloom_catalog_read", "droidloom_catalog_tmpfs"})]
        actors = " ".join((*v.APPLICATION_QUERY_ACTORS, "droidloom_catalog_read"))
        temps = " ".join((*v.APPLICATION_QUERY_TEMP.values(), "droidloom_catalog_tmpfs"))
        final = original + "\n" + "\n".join(declarations + [
            "(typeattributeset domain (" + actors + "))",
            "(typeattributeset coredomain (" + actors + "))",
            "(typeattributeset file_type (" + temps + "))",
            "(typeattribute p4_all_board_owned)",
            "(typeattributeset p4_all_board_owned (" + actors + " " + temps + "))",
            "(typeattribute p4_additional_application_queries)",
            "(typeattributeset p4_additional_application_queries (" + actors + "))",
        ])
        return original, final

    def test_all_four_types_have_inbound_outbound_self_and_no_ui_reclassification(self):
        for selected in v.APPLICATION_QUERY_NEW:
            with self.subTest(selected=selected):
                rules = (f"(allow {selected} ordinary (file (read)))\n"
                         f"(allow peer {selected} (file (write)))\n"
                         f"(allow {selected} self (file (getattr)))")
                actual = self.raw(rules)
                self.assertEqual(actual, {
                    ("allow", selected, "ordinary", "file", ""): {"read"},
                    ("allow", "peer", selected, "file", ""): {"write"},
                    ("allow", selected, selected, "file", ""): {"getattr"},
                })
                text = self.declarations() + "\n" + rules
                self.assertEqual(v._raw(text, Membership(text), CLASSES), {})

    def test_each_audit_and_full_extended_family_cannot_hide_a_state_grant(self):
        for selected in v.APPLICATION_QUERY_NEW:
            for operation in sorted(v.AV):
                with self.subTest(selected=selected, operation=operation):
                    body = ("(ioctl chr_file (0x0 0xffff))" if operation in v.EXTENDED
                            else "(file (write))")
                    actual = self.raw(f"({operation} peer {selected} {body})")
                    self.assertEqual(len(actual), 1)
                    rights = next(iter(actual.values()))
                    self.assertEqual(rights, 1 | (1 << 65535) if operation in v.EXTENDED else {"write"})
                    with self.assertRaisesRegex(ValueError, "complete"):
                        v._compare(actual, {}, "state-negative")

    def test_boolean_member_and_permission_complement_cannot_hide_write(self):
        declarations = ("(typeattribute selected)\n(typeattributeset selected (and (all) "
                        "(not (ordinary peer alias tmpfs " + " ".join(sorted(
                            v.APPLICATION_QUERY_NEW - {v.APPLICATION_QUERY_TEMP[v.ACCOUNT_QUERY]})) +
                        "))))")
        rows = self.raw("(allow peer selected (file (not (read))))", declarations)
        key = ("allow", "peer", v.APPLICATION_QUERY_TEMP[v.ACCOUNT_QUERY], "file", "")
        self.assertEqual(rows[key], {"getattr", "write", "map"})
        with self.assertRaises(ValueError):
            v._compare(rows, {key: {"getattr", "map"}}, "state-hidden-write")

    def test_original_membership_cannot_acquire_mls_or_network_trust(self):
        original, final = self.membership_fixture()
        expected, _ = v._application_query_membership(original, Membership(final))
        for actor in v.APPLICATION_QUERY_ACTORS:
            self.assertTrue(expected.member("untrusted_domain", actor))
            for attribute in ("mlstrustedsubject", "mlstrustedobject", "appdomain", "netdomain"):
                bad = final + f"\n(typeattributeset {attribute} ({actor}))"
                with self.subTest(actor=actor, attribute=attribute), \
                        self.assertRaisesRegex(ValueError, "original-attribute"):
                    v._application_query_membership(original, Membership(bad))
        bad = final + "\n(typeattribute unrelated)\n(typeattributeset unrelated (" + v.ACCOUNT_QUERY + "))"
        with self.assertRaisesRegex(ValueError, "board membership"):
            v._application_query_membership(original, Membership(bad))

    def test_roles_aliases_contexts_and_constraint_exceptions_fail_closed(self):
        original, final = self.membership_fixture()
        roles = "\n".join(
            [f"(roletype object_r {t})" for t in sorted(v.APPLICATION_QUERY_NEW)] +
            [f"(roletype r {t})" for t in v.APPLICATION_QUERY_ACTORS])
        text = final + "\n" + roles
        v._application_query_shape(text, Membership(text), Membership(original))
        bad_forms = [
            f"(roletype system_r {v.ACCOUNT_QUERY})",
            f"(typealias hidden)\n(typealiasactual hidden {v.APPOPS_QUERY})",
            f"(typepermissive {v.ACCOUNT_QUERY})",
            f"(typebounds old {v.APPLICATION_QUERY_TEMP[v.ACCOUNT_QUERY]})",
            f"(filecon /unreviewed any (u r {v.ACCOUNT_QUERY} ((s0)(s0))))",
            "(typeattribute hidden)\n(typeattributeset hidden (" + v.APPOPS_QUERY + "))\n"
            "(mlsconstrain (file (read)) (or (eq t1 hidden) (dom l1 l2)))",
        ]
        for bad in bad_forms:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                v._application_query_shape(text + "\n" + bad,
                                          Membership(text + "\n" + bad), Membership(original))

    def test_transition_output_and_attribute_role_range_cannot_escape(self):
        temp = v.APPLICATION_QUERY_TEMP[v.ACCOUNT_QUERY]
        text = self.declarations() + f"\n(typetransition peer tmpfs file {temp})"
        self.assertEqual(v._transition_rows(text, Membership(text), v.APPLICATION_QUERY_NEW),
                         {("typetransition", "peer", "tmpfs", v.canonical(["file", temp]))})
        for rule in ("(roletransition r hidden process system_r)",
                     "(rangetransition peer hidden process ((s0)(s0)))"):
            text = self.declarations(
                "(typeattribute hidden)\n(typeattributeset hidden (" + v.APPOPS_QUERY + "))") + "\n" + rule
            with self.subTest(rule=rule), self.assertRaisesRegex(ValueError, "role/range"):
                v._transition_rows(text, Membership(text), v.APPLICATION_QUERY_NEW)

    def test_fixed_services_and_secret_stdin_stay_separate(self):
        board = v._application_query_board()
        def rights(actor, target, cls):
            return board.get(("allow", actor, target, cls, ""), set())
        self.assertEqual(rights(v.ACCOUNT_QUERY, "droidloom_query_io", "fifo_file"),
                         {"getattr", "read", "write"})
        self.assertEqual(rights(v.APPOPS_QUERY, "droidloom_query_io", "fifo_file"),
                         {"getattr", "write"})
        for actor, service, forbidden in (
                (v.ACCOUNT_QUERY, "account_service", "appops_service"),
                (v.APPOPS_QUERY, "appops_service", "account_service")):
            self.assertEqual(rights(actor, service, "service_manager"), {"find"})
            self.assertEqual(rights(actor, "package_service", "service_manager"), {"find"})
            for target in (forbidden, "activity_service"):
                self.assertEqual(rights(actor, target, "service_manager"), set())
            for target, cls in (("droidloom_broker", "fd"),
                                ("app_data_file", "file"), ("appdomain_tmpfs", "file"),
                                ("droidloom_query_exec", "file"), ("droidloom_provider_jar", "file")):
                self.assertEqual(rights(actor, target, cls), set())
            self.assertNotIn("execute", rights(actor, v.APPLICATION_QUERY_TEMP[actor], "file"))

    def test_aliases_copy_only_fixed_query_allow_and_never_suppression(self):
        table = self.raw(
            f"(allow {v.ACCOUNT_QUERY} ordinary (file (read)))\n"
            f"(dontaudit {v.ACCOUNT_QUERY} ordinary (file (write)))")
        aliases = [{"source": "ordinary", "target": "alias", "class": "file"}]
        with patch.object(v, "fixed_normal_aliases", return_value=aliases):
            v._add_aliases(table, None, v.APPLICATION_QUERY_ACTORS)
        self.assertEqual(table[("allow", v.ACCOUNT_QUERY, "alias", "file", "")], {"read"})
        self.assertNotIn(("dontaudit", v.ACCOUNT_QUERY, "alias", "file", ""), table)

    def test_actual_source_contract_pins_fixed_uid_selector_jar_and_readers(self):
        from pathlib import Path
        here = Path(__file__).resolve().parent
        proof = v.application_state_source_contract(here)
        self.assertEqual(proof["fixed_roles"], {
            v.ACCOUNT_QUERY: {"uid": 1000, "factory_selector": 9},
            v.APPOPS_QUERY: {"uid": 2000, "factory_selector": 8},
        })
        self.assertEqual(proof["capabilities"], [])
        self.assertFalse(proof["account_names_types_exported"])
        self.assertFalse(proof["runtime_qualified"])
        self.assertIn("android/framework/droidloom-input-bridge/src/com/android/droidloom/catalog/AccountState.java",
                      proof["files"])

    def test_fixed_device_views_preserve_only_source_bits_and_reject_provider_drift(self):
        from pathlib import Path
        import derive_native_tmpfiles_policy as provider
        here = Path(__file__).resolve().parent
        key = ("allow", v.ACCOUNT_QUERY, "device", "dir", "")
        xkey = ("allowx", v.ACCOUNT_QUERY, "device", "dir", "ioctl")
        audit = ("dontaudit", v.ACCOUNT_QUERY, "device", "dir", "")
        table = {key: {"getattr", "search"}, xkey: (1 << 0x5450) | (1 << 0x5451),
                 audit: {"write"}}
        v._add_fixed_device_views(table, here, v.APPLICATION_QUERY_ACTORS)
        target = "p4_linux_tmpfiles_static_dir_t"
        self.assertEqual(table[("allow", v.ACCOUNT_QUERY, target, "dir", "")],
                         {"getattr", "search"})
        self.assertEqual(table[("allowx", v.ACCOUNT_QUERY, target, "dir", "ioctl")], table[xkey])
        self.assertNotIn(("dontaudit", v.ACCOUNT_QUERY, target, "dir", ""), table)
        self.assertFalse(any(k[2] == "p4_linux_tmpfiles_static_node_t" for k in table))
        bad = list(provider.DEVICE_VIEWS) + [
            {"source": "device", "target": "unreviewed", "class": "dir"}]
        with patch.object(provider, "DEVICE_VIEWS", bad), self.assertRaisesRegex(ValueError, "views"):
            v._add_fixed_device_views(table, here, v.APPLICATION_QUERY_ACTORS)



if __name__ == "__main__":
    unittest.main()
