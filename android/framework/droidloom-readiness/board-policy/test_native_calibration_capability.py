"""Compile the real calibration boundary and reject capability/trace escapes."""
import ctypes
import ctypes.util
import tempfile
import unittest
from pathlib import Path

import verify_native_calibration as calibration
from derive_native_uevent_policy import ContextPolicy

HERE = Path(__file__).resolve().parent
LIBRARY = ctypes.util.find_library("sepol")
CAPABILITIES = "chown dac_override dac_read_search fowner fsetid kill setgid setuid setpcap linux_immutable net_bind_service net_broadcast net_admin net_raw ipc_lock ipc_owner sys_module sys_rawio sys_chroot sys_ptrace sys_pacct sys_admin sys_boot sys_nice sys_resource sys_time sys_tty_config mknod lease audit_write audit_control setfcap"
CAPABILITIES2 = "mac_override mac_admin syslog wake_alarm block_suspend audit_read perfmon bpf checkpoint_restore"


def fixture():
    classes = "\n".join(
        f"(class {name} ({permissions}))" for name, permissions in (
            ("capability", CAPABILITIES), ("capability2", CAPABILITIES2),
            ("cap_userns", CAPABILITIES), ("cap2_userns", CAPABILITIES2),
            ("dir", "getattr search open read write add_name remove_name"),
            ("file", "getattr open read write append execute"),
            ("lnk_file", "getattr read write"),
            ("process", "getattr sigchld ptrace transition dyntransition"),
        ))
    categories = " ".join(f"c{number}" for number in range(1024))
    return classes + "\n" + "\n".join([
        "(classorder (capability capability2 cap_userns cap2_userns dir file lnk_file process))",
        "(sid kernel)", "(sidorder (kernel))", "(user u)",
        "(role r)", "(role system_r)", "(role object_r)",
        "(type droidloom_policy_loader)", "(type init_t)", "(type unrelated)",
        "(roletype r droidloom_policy_loader)", "(roletype r unrelated)",
        "(roletype system_r init_t)", "(roletype object_r droidloom_policy_loader)",
        "(roletype object_r init_t)", "(roletype object_r unrelated)",
        "(userrole u r)", "(userrole u system_r)", "(userrole u object_r)",
        "(sensitivity s0)", "(sensitivityorder (s0))",
        *(f"(category c{number})" for number in range(1024)),
        f"(categoryorder ({categories}))", "(sensitivitycategory s0 (range c0 c1023))",
        "(level low (s0))", "(level high (s0 (range c0 c1023)))",
        "(userlevel u low)", "(userrange u (low high))",
        "(sidcontext kernel (u r droidloom_policy_loader (low low)))",
        "(allow droidloom_policy_loader init_t (process (getattr sigchld)))",
    ]) + "\n"


def compile_boundary(source, directory):
    """Use libsepol's actual CIL compiler; never disable neverallow checks."""
    library = ctypes.CDLL(LIBRARY)
    libc = ctypes.CDLL(None)
    pointer = ctypes.c_void_p
    library.cil_db_init.argtypes = [ctypes.POINTER(pointer)]
    library.cil_db_init.restype = None
    library.cil_db_destroy.argtypes = [ctypes.POINTER(pointer)]
    library.cil_db_destroy.restype = None
    for name in ("cil_set_mls", "cil_set_policy_version"):
        getattr(library, name).argtypes = [pointer, ctypes.c_int]
        getattr(library, name).restype = None
    library.cil_add_file.argtypes = [pointer, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
    library.cil_add_file.restype = ctypes.c_int
    library.cil_compile.argtypes = [pointer]
    library.cil_compile.restype = ctypes.c_int
    library.cil_build_policydb.argtypes = [pointer, ctypes.POINTER(pointer)]
    library.cil_build_policydb.restype = ctypes.c_int
    library.sepol_policydb_to_image.argtypes = [pointer, pointer, ctypes.POINTER(pointer), ctypes.POINTER(ctypes.c_size_t)]
    library.sepol_policydb_to_image.restype = ctypes.c_int
    library.sepol_policydb_free.argtypes = [pointer]
    library.sepol_policydb_free.restype = None
    library.sepol_kernel_policydb_to_cil.argtypes = [pointer, pointer]
    library.sepol_kernel_policydb_to_cil.restype = ctypes.c_int
    libc.fopen.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    libc.fopen.restype = pointer
    libc.fclose.argtypes = [pointer]
    libc.fclose.restype = ctypes.c_int
    libc.free.argtypes = [pointer]
    libc.free.restype = None
    database, policydb, image = pointer(), pointer(), pointer()
    size = ctypes.c_size_t()
    library.cil_db_init(ctypes.byref(database))
    binary, exported = directory / "boundary.policy", directory / "boundary.cil"
    try:
        library.cil_set_mls(database, 1)
        library.cil_set_policy_version(database, 30)
        raw = (fixture() + source).encode()
        if library.cil_add_file(database, b"calibration.cil", raw, len(raw)) != 0:
            raise ValueError("CIL source rejected")
        if library.cil_compile(database) != 0:
            raise ValueError("CIL compilation rejected")
        if library.cil_build_policydb(database, ctypes.byref(policydb)) != 0:
            raise ValueError("CIL binary/neverallow verification rejected")
        if library.sepol_policydb_to_image(None, policydb, ctypes.byref(image), ctypes.byref(size)) != 0:
            raise ValueError("CIL binary serialization rejected")
        binary.write_bytes(ctypes.string_at(image, size.value))
        stream = libc.fopen(str(exported).encode(), b"wb")
        if not stream:
            raise ValueError("Cannot open binary readback")
        try:
            if library.sepol_kernel_policydb_to_cil(stream, policydb) != 0:
                raise ValueError("CIL binary readback rejected")
        finally:
            libc.fclose(stream)
        return ContextPolicy(LIBRARY, binary), exported.read_text()
    finally:
        if image:
            libc.free(image)
        if policydb:
            library.sepol_policydb_free(policydb)
        library.cil_db_destroy(ctypes.byref(database))


@unittest.skipUnless(LIBRARY, "libsepol is required for real policy compilation")
class CalibrationCapabilities(unittest.TestCase):
    def boundary(self):
        body = (HERE / "linux-initial-calibration.cil").read_text()
        return body[body.index("; The fixed capture reads the original PID 1"):]

    def verify(self, source):
        with tempfile.TemporaryDirectory() as directory:
            policy, exported = compile_boundary(source, Path(directory))
            return calibration.verify_observation_capabilities(policy, exported)

    def test_real_binary_grants_only_fixed_read_capability(self):
        with tempfile.TemporaryDirectory() as directory:
            policy, exported = compile_boundary(self.boundary(), Path(directory))
            proof = calibration.verify_observation_capabilities(policy, exported)
            self.assertEqual(proof["raw_permissions"], {
                "capability": ["sys_ptrace"], "capability2": [],
                "cap_userns": [], "cap2_userns": [],
            })
            actor, target = "u:r:droidloom_policy_loader:s0", "u:system_r:init_t:s0"
            self.assertNotEqual(policy.context_av(actor, target, "file", ["read"]), 0)
            self.assertEqual(policy.context_av(actor, target, "process", ["ptrace"]), 0)
            self.assertFalse(proof["cap_perfmon_granted"])
            self.assertFalse(proof["process_ptrace_granted"])

    def test_previous_policy_missing_kernel_capability_is_rejected(self):
        old = self.boundary().replace("(allow droidloom_policy_loader self (capability (sys_ptrace)))", "")
        with self.assertRaisesRegex(ValueError, "capability permission/complement"):
            self.verify(old)

    def test_perfmon_sys_admin_and_user_namespace_capabilities_are_rejected(self):
        for kind, name in (("capability2", "perfmon"), ("capability", "sys_admin"),
                           ("cap_userns", "sys_ptrace"), ("cap2_userns", "perfmon")):
            with self.subTest(kind=kind, name=name), self.assertRaisesRegex(ValueError, "capability permission/complement"):
                self.verify(self.boundary() + f"\n(allow droidloom_policy_loader self ({kind} ({name})))\n")

    def test_attribute_grant_cannot_hide_extra_capability(self):
        hidden = """
(typeattribute readers)
(typeattributeset readers (droidloom_policy_loader unrelated))
(allow readers self (capability2 (perfmon)))
"""
        with self.assertRaisesRegex(ValueError, "capability permission/complement"):
            self.verify(self.boundary() + hidden)

    def test_actual_process_ptrace_remains_a_compile_time_neverallow(self):
        with self.assertRaisesRegex(ValueError, "neverallow verification"):
            self.verify(self.boundary() + "\n(allow droidloom_policy_loader init_t (process (ptrace)))\n")

    def test_tracing_another_target_is_also_rejected(self):
        with self.assertRaisesRegex(ValueError, "acquired process tracing"):
            self.verify(self.boundary() + "\n(allow droidloom_policy_loader unrelated (process (ptrace)))\n")

    def test_conditional_tracing_is_rejected_even_in_inactive_branches(self):
        for enabled in ("true", "false"):
            conditional = f"""
(boolean trace_switch {enabled})
(booleanif trace_switch (true (allow droidloom_policy_loader unrelated (process (ptrace)))))
"""
            with self.subTest(enabled=enabled), self.assertRaisesRegex(ValueError, "acquired process tracing"):
                self.verify(self.boundary() + conditional)

    def test_inactive_conditional_capability_is_not_hidden_by_binary_av(self):
        conditional = """
(boolean capability_switch false)
(booleanif capability_switch (true (allow droidloom_policy_loader self (capability2 (perfmon)))))
"""
        with self.assertRaisesRegex(ValueError, "capability permission/complement"):
            self.verify(self.boundary() + conditional)

    def test_readback_cannot_substitute_a_different_effective_binary(self):
        class WrongBinary:
            def permissions(self, kind, names):
                return 1, {name: 1 << index for index, name in enumerate(names)}

            def context_av(self, actor, target, kind, names):
                return 0

        with tempfile.TemporaryDirectory() as directory:
            _, exported = compile_boundary(self.boundary(), Path(directory))
            with self.assertRaisesRegex(ValueError, "effective capability vector"):
                calibration.verify_observation_capabilities(WrongBinary(), exported)


class CalibrationSourceCustody(unittest.TestCase):
    def test_original_pid1_consumer_sources_are_unchanged(self):
        self.assertEqual(len(calibration.verify_sources(HERE)), 8)

    def test_profile_is_pinned_with_read_only_peer_and_explicit_trace_denial(self):
        proof = calibration.verify_loader_profile(HERE)
        self.assertEqual(proof["capabilities"], ["sys_ptrace"])
        self.assertEqual(proof["read_peer"], "unconfined")
        self.assertTrue(proof["process_trace_denied"])
        body = (HERE / calibration.LOADER_PROFILE).read_bytes()
        for changed in (
            body.replace(b"audit deny ptrace (trace),", b"ptrace (trace),"),
            body.replace(b"capability sys_ptrace,", b"capability sys_ptrace perfmon,"),
            body.replace(b"ptrace (read) peer=unconfined,", b"ptrace (read),"),
        ):
            with tempfile.TemporaryDirectory() as directory:
                here = Path(directory)
                (here / "apparmor").mkdir()
                (here / calibration.LOADER_PROFILE).write_bytes(changed)
                with self.assertRaisesRegex(ValueError, "AppArmor profile differs"):
                    calibration.verify_loader_profile(here)


if __name__ == "__main__":
    unittest.main()
