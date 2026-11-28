"""Fixed cache-loader preimages: raw grants cannot be invented or broadened."""
import unittest

import derive_native_console_policy as console

CACHE = "p4_linux_console_ld_cache_native_config_t"
CONFIG = "p4_linux_native_config_t"
INTERPRETER = "p4_linux_elf_interpreter_t"
BIRTH = "p4_linux_working_payload_birth_t"
COMMIT = "p4_linux_production_commit_t"
VERIFY = "p4_linux_production_verify_t"
AUDIO = "droidloom_audio_output"
OUTSIDER = "p4_linux_unreviewed_fixture_t"
SELECTED = (BIRTH, COMMIT, VERIFY, AUDIO)
CACHE_BITS = ("getattr", "open", "read", "map")
ELF_BITS = (*CACHE_BITS, "execute")
CLASSES = {"file": ["getattr", "open", "read", "map", "execute",
                    "write", "append", "create", "setattr", "relabelto"],
           "dir": ["getattr", "search"]}


def allow(actor, target, permissions):
    return "(allow " + actor + " " + target + " (file (" + " ".join(permissions) + ")))"


def fixture():
    actors = (*SELECTED, OUTSIDER, console.ROLE, "p4_linux_ldconfig_t")
    lines = ["(type " + name + ")" for name in (*actors, CONFIG, CACHE, INTERPRETER)]
    lines += ["(roletype system_r " + name + ")" for name in actors]
    lines += ["(roletype object_r " + name + ")" for name in (CONFIG, CACHE, INTERPRETER)]
    lines += ["(typeattribute p4_production_commit_actors)",
              "(typeattributeset p4_production_commit_actors (" + COMMIT + " " + VERIFY + "))"]
    lines += [allow(BIRTH, CACHE, CACHE_BITS), allow(AUDIO, CACHE, CACHE_BITS),
              allow("p4_production_commit_actors", CACHE, CACHE_BITS)]
    lines += [allow(actor, INTERPRETER, ELF_BITS) for actor in SELECTED]
    return lines


class FixedEffectivePolicy:
    """Independent expected effective vectors; raw mutations cannot teach them."""
    def __init__(self, changed=None):
        self.changed = changed or {}

    def permissions(self, cls, names):
        return 1, {name: 1 << i for i, name in enumerate(CLASSES[cls])}

    def context_av(self, source, target, cls, names):
        actor = source.split(":", 3)[2]
        obj = target.split(":", 3)[2]
        level = source.split(":", 3)[3]
        wanted = set()
        if actor in SELECTED:
            wanted = {CONFIG: set(), CACHE: set(CACHE_BITS),
                      INTERPRETER: set(ELF_BITS)}[obj]
        wanted = self.changed.get((actor, obj, level), wanted)
        _, bits = self.permissions(cls, names)
        return sum(bits[p] for p in wanted)


class ConsoleCachePreimages(unittest.TestCase):
    def check(self, lines=None, changed=None):
        return console._cache_loader_preimages(
            FixedEffectivePolicy(changed), fixture() if lines is None else lines, CLASSES)

    def test_exact_four_existing_preimages_are_required_at_every_level(self):
        result = self.check()
        self.assertEqual(result["fixed_isolated_loaders"], sorted(SELECTED))
        self.assertEqual(result["raw_and_constrained_vectors"], 4 * 3 * len(console.LEVELS))
        self.assertEqual(result["all_concrete_cache_actor_preimages_checked"], 5)
        self.assertEqual(len(result["vector_sha256"]), 64)

    def test_every_missing_cache_bit_is_rejected_before_derivation(self):
        for actor in (BIRTH, "p4_production_commit_actors", AUDIO):
            for bit in CACHE_BITS:
                with self.subTest(actor=actor, bit=bit):
                    lines = fixture()
                    lines[lines.index(allow(actor, CACHE, CACHE_BITS))] = allow(
                        actor, CACHE, [p for p in CACHE_BITS if p != bit])
                    with self.assertRaises(ValueError):
                        self.check(lines)

    def test_each_isolated_actor_cannot_gain_raw_cache_write_or_execute(self):
        for actor in SELECTED:
            for bit in ("write", "append", "create", "execute", "setattr", "relabelto"):
                with self.subTest(actor=actor, bit=bit):
                    with self.assertRaises(ValueError):
                        self.check(fixture() + [allow(actor, CACHE, [bit])])

    def test_no_declared_cache_grant_cannot_be_manufactured_by_extra(self):
        for actor in (BIRTH, "p4_production_commit_actors", AUDIO):
            with self.subTest(actor=actor):
                lines = fixture()
                lines.remove(allow(actor, CACHE, CACHE_BITS))
                with self.assertRaises(ValueError):
                    self.check(lines)

    def test_foreign_actor_does_not_gain_the_loader_exception(self):
        for bit in (*CACHE_BITS, "write", "execute"):
            with self.subTest(bit=bit):
                with self.assertRaisesRegex(ValueError, "exact explicit preimage"):
                    self.check(fixture() + [allow(OUTSIDER, CACHE, [bit])])
        self.assertEqual(console._extra(OUTSIDER, CACHE), set())

    def test_production_attribute_is_exactly_the_two_reviewed_actors(self):
        lines = fixture()
        definition = "(typeattributeset p4_production_commit_actors (" + COMMIT + " " + VERIFY + "))"
        for members in ((COMMIT,), (VERIFY,), (COMMIT, VERIFY, BIRTH), (COMMIT, VERIFY, AUDIO)):
            with self.subTest(members=members):
                changed = list(lines)
                changed[changed.index(definition)] = (
                    "(typeattributeset p4_production_commit_actors (" + " ".join(members) + "))")
                with self.assertRaises(ValueError):
                    self.check(changed)

    def test_generic_native_configuration_authority_stays_zero(self):
        for actor in SELECTED:
            with self.subTest(actor=actor):
                with self.assertRaisesRegex(ValueError, "raw preimage"):
                    self.check(fixture() + [allow(actor, CONFIG, ["getattr"])])

    def test_interpreter_preimage_keeps_exact_five_bits(self):
        for actor in SELECTED:
            for bit in ELF_BITS:
                with self.subTest(actor=actor, missing=bit):
                    lines = fixture()
                    lines[lines.index(allow(actor, INTERPRETER, ELF_BITS))] = allow(
                        actor, INTERPRETER, [p for p in ELF_BITS if p != bit])
                    with self.assertRaisesRegex(ValueError, "raw preimage"):
                        self.check(lines)
            with self.assertRaisesRegex(ValueError, "raw preimage"):
                self.check(fixture() + [allow(actor, INTERPRETER, ["write"])])

    def test_exact_system_role_is_required(self):
        for actor in SELECTED:
            for wrong in ("r", None, "both"):
                with self.subTest(actor=actor, wrong=wrong):
                    lines = fixture()
                    role = "(roletype system_r " + actor + ")"
                    if wrong != "both":
                        lines.remove(role)
                    if wrong is not None:
                        lines.append("(roletype r " + actor + ")")
                    with self.assertRaisesRegex(ValueError, "role differs"):
                        self.check(lines)

    def test_effective_mcs_changes_do_not_hide_behind_correct_raw_grants(self):
        for actor in SELECTED:
            for level in console.LEVELS:
                with self.subTest(actor=actor, level=level):
                    for target, permissions in (
                        (CONFIG, {"getattr"}),
                        (CACHE, set(CACHE_BITS) - {"read"}),
                        (CACHE, set(CACHE_BITS) | {"write"}),
                        (INTERPRETER, set(ELF_BITS) - {"execute"})):
                        with self.assertRaisesRegex(ValueError, "constrained preimage"):
                            self.check(changed={(actor, target, level): permissions})

    def test_conditional_and_unconsumed_raw_authority_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unconditional"):
            self.check(fixture() + ["(booleanif enabled (true))"])
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.check(fixture() + ["  " + allow(OUTSIDER, CACHE, ["read"])])

    def test_other_alias_targets_do_not_gain_the_cache_exception(self):
        for actor in SELECTED:
            for target in (CONFIG, INTERPRETER, "p4_linux_console_cache_native_config_t"):
                with self.subTest(actor=actor, target=target):
                    self.assertEqual(console._extra(actor, target), set())


DERIVED_ROLES = {
    "p4_linux_working_qualification_t": "system_r",
    "p4_linux_working_privateprep_t": "system_r",
    "p4_linux_working_application_t": "system_r",
    "p4_linux_working_return_t": "system_r",
    "droidloom_working_apk_payload_creator": "r",
    "droidloom_native_leaf_apk_reader": "r",
}
PUBLIC_READERS = {
    "p4_linux_working_qualification_t", "p4_linux_working_privateprep_t",
    "p4_linux_working_application_t",
}


def derived_fixture(final=False):
    lines = fixture()
    for actor, role in DERIVED_ROLES.items():
        lines += ["(type " + actor + ")", "(roletype " + role + " " + actor + ")",
                  allow(actor, INTERPRETER, ELF_BITS)]
        original = ("getattr", "open", "read") if actor in PUBLIC_READERS else ()
        if original:
            lines.append(allow(actor, CONFIG, original))
        cache = CACHE_BITS if final else original
        if cache:
            lines.append(allow(actor, CACHE, cache))
    return lines


class DerivedEffectivePolicy(FixedEffectivePolicy):
    def __init__(self, final, changed=None):
        super().__init__(changed)
        self.final = final

    def context_av(self, source, target, cls, names):
        actor, obj = source.split(":", 3)[2], target.split(":", 3)[2]
        if actor not in DERIVED_ROLES:
            return super().context_av(source, target, cls, names)
        original = {"getattr", "open", "read"} if actor in PUBLIC_READERS else set()
        wanted = {CONFIG: original, CACHE: set(CACHE_BITS) if self.final else original,
                  INTERPRETER: set(ELF_BITS)}[obj]
        wanted = self.changed.get((actor, obj, source.split(":", 3)[3]), wanted)
        _, bits = self.permissions(cls, names)
        return sum(bits[p] for p in wanted)


class DerivedConsoleCacheLoaders(unittest.TestCase):
    def check(self, final=False, lines=None, changed=None):
        return console._derived_cache_loader_boundary(
            DerivedEffectivePolicy(final, changed),
            derived_fixture(final) if lines is None else lines, CLASSES, final=final)

    def test_exact_six_roles_and_two_real_phases(self):
        self.assertEqual(console.DERIVED_CACHE_LOADERS, DERIVED_ROLES)
        self.assertEqual(console.DERIVED_CONFIG_READERS, PUBLIC_READERS)
        before, after = self.check(), self.check(True)
        self.assertEqual(before["original_source_vectors"], after["original_source_vectors"])
        self.assertEqual(len(before["original_source_vectors"]), 6 * 2 * len(console.LEVELS))
        self.assertEqual(len(after["cache_vectors"]), 6 * len(console.LEVELS))
        self.assertNotEqual(before["cache_vector_sha256"], after["cache_vector_sha256"])
        for actor in DERIVED_ROLES:
            self.assertEqual(console._extra(actor, CACHE), set(CACHE_BITS))
            for target in (CONFIG, INTERPRETER, "p4_linux_console_cache_native_config_t"):
                self.assertEqual(console._extra(actor, target), set())

    def test_missing_loader_or_wrong_process_role_is_rejected(self):
        for actor, role in DERIVED_ROLES.items():
            entry = "(roletype " + role + " " + actor + ")"
            for replacement in (None, "r" if role == "system_r" else "system_r"):
                lines = derived_fixture()
                lines.remove(entry)
                if replacement:
                    lines.append("(roletype " + replacement + " " + actor + ")")
                with self.subTest(actor=actor, role=replacement), self.assertRaisesRegex(ValueError, "role differs"):
                    self.check(lines=lines)

    def test_interpreter_requires_exact_five_bits_for_every_new_loader(self):
        for actor in DERIVED_ROLES:
            for missing in ELF_BITS:
                lines = derived_fixture()
                lines[lines.index(allow(actor, INTERPRETER, ELF_BITS))] = allow(
                    actor, INTERPRETER, [p for p in ELF_BITS if p != missing])
                with self.subTest(actor=actor, missing=missing), self.assertRaisesRegex(ValueError, "raw boundary"):
                    self.check(lines=lines)
            with self.subTest(actor=actor), self.assertRaisesRegex(ValueError, "raw boundary"):
                self.check(lines=derived_fixture() + [allow(actor, INTERPRETER, ["write"])])

    def test_generic_config_authority_never_follows_the_cache_delta(self):
        for actor in DERIVED_ROLES:
            for bit in ("map", "write", "execute"):
                with self.subTest(actor=actor, bit=bit), self.assertRaisesRegex(ValueError, "raw boundary"):
                    self.check(lines=derived_fixture() + [allow(actor, CONFIG, [bit])])
            if actor not in PUBLIC_READERS:
                with self.assertRaisesRegex(ValueError, "raw boundary"):
                    self.check(lines=derived_fixture() + [allow(actor, CONFIG, ["read"])])

    def test_before_and_after_cache_permissions_are_not_interchangeable(self):
        for actor in DERIVED_ROLES:
            with self.subTest(actor=actor), self.assertRaisesRegex(ValueError, "raw boundary"):
                self.check(lines=derived_fixture() + [allow(actor, CACHE, ["map"])])
            for bit in CACHE_BITS:
                lines = derived_fixture(True)
                lines[lines.index(allow(actor, CACHE, CACHE_BITS))] = allow(
                    actor, CACHE, [p for p in CACHE_BITS if p != bit])
                with self.subTest(actor=actor, missing=bit), self.assertRaisesRegex(ValueError, "raw boundary"):
                    self.check(True, lines=lines)
            for bit in ("execute", "write", "append", "setattr", "create"):
                with self.subTest(actor=actor, extra=bit), self.assertRaisesRegex(ValueError, "raw boundary"):
                    self.check(True, lines=derived_fixture(True) + [allow(actor, CACHE, [bit])])

    def test_category_differences_cannot_hide_behind_raw_permissions(self):
        for final in (False, True):
            for actor in DERIVED_ROLES:
                for level in console.LEVELS:
                    with self.subTest(final=final, actor=actor, level=level), self.assertRaisesRegex(ValueError, "category boundary"):
                        self.check(final, changed={(actor, INTERPRETER, level): set(ELF_BITS) - {"execute"}})


if __name__ == "__main__":
    unittest.main()
