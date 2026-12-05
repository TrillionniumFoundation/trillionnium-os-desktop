#!/usr/bin/env python3
"""Read-only final input capture. Render BUNDLE from real completed receipts.

This is a new preparation utility, not a recovered copy of the lost /tmp
draft. It never starts storage, services, the producer, or an SSH connection.
Large input bodies are not read again here: original receipt digests are
retained only when their exact original F9 and names still match. The frozen
owner performs its own original full-body custody checks before use.
"""
import base64
import datetime
import gzip
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import time
import zlib

BUNDLE = None
RUN_ID = "p4-full-normal-volume-cc15097a-20261205-r1"
WORK_BASE = "/var/lib/droidloom-qualification/p4-normal-native22-builds"
W = "/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1"
RECEIPTS = {
    "source_successor": W + "/r32-fixtures-webview-build-r1/FIX-RESULT.json",
    "producer": W + "/PRODUCER-RESULT-r9.json",
    "helper": W + "/APPS-PROTECTED-CURRENT-RESULT-r32.json",
    "materialization": W + "/webview-provider-materialization-r1/RESULT.json",
}
MEMBERS = {
    "DroidloomWebView.apk", "Android.bp", "AndroidManifest.xml", "product.mk",
    "release-cert.der", "res/xml/config_webview_packages.xml",
    "res/xml/overlays.xml", "NOTICE", "LICENSE.csv", "LICENSE.spdx",
}
HELD = []
END = None


def need(value, message):
    if not value:
        raise RuntimeError(message)


def tick():
    need(time.monotonic() < END, "read-only capture deadline expired")


def digest(body):
    return hashlib.sha256(body).hexdigest()


def f9(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns]


def f5(row):
    return row[:3] + row[4:6]


def app_f9(row):
    need(isinstance(row, list) and len(row) == 9 and
         all(type(v) is int for v in row), "receipt F9 has a non-integer field")
    return row[:3] + [row[5], row[3], row[4]] + row[6:]


def ordinary_path(path):
    need(isinstance(path, str) and path.startswith("/") and
         str(pathlib.PurePosixPath(path)) == path and
         ".." not in pathlib.PurePosixPath(path).parts,
         "nonordinary absolute path")


def hold_metadata(path, expected=None, resolved=None, identity_only=False):
    tick()
    ordinary_path(path)
    actual = os.path.realpath(path)
    if resolved is not None:
        need(actual == resolved, "original canonical name changed: " + path)
    fd = os.open(actual, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    row = f9(os.fstat(fd))
    try:
        need(row == f9(os.stat(path)) == f9(os.lstat(actual)),
             "original descriptor/name differs: " + path)
        if expected is not None:
            need(row == expected, "original F9 changed: " + path)
        HELD.append((path, actual, row, fd, identity_only))
        return {"path": path, "resolved": actual, "f9": row}
    except BaseException:
        os.close(fd)
        raise


def original_pin(pin):
    result = hold_metadata(pin["path"], pin["f9"], pin["resolved"])
    need(stat.S_ISREG(result["f9"][2]), "original pin is not regular")
    result["sha256"] = pin["sha256"]
    return result


def public_file(path, maximum=8 * 1024**2):
    tick()
    ordinary_path(path)
    need(os.path.realpath(path) == path, "public input has an alias: " + path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    before = f9(os.fstat(fd))
    try:
        need(stat.S_ISREG(before[2]) and before[3] == 1 and
             not before[2] & 0o022 and 0 < before[6] <= maximum,
             "public input protection/size differs: " + path)
        body = bytearray()
        while len(body) <= maximum:
            tick()
            chunk = os.read(fd, min(65536, maximum + 1 - len(body)))
            if not chunk:
                break
            body.extend(chunk)
        need(len(body) == before[6] and f9(os.fstat(fd)) == before ==
             f9(os.lstat(path)), "public input changed during original read")
        HELD.append((path, path, before, fd, False))
        raw = bytes(body)
        return {"path": path, "resolved": path, "f9": before,
                "sha256": digest(raw)}, raw
    except BaseException:
        os.close(fd)
        raise


def command(argv):
    tick()
    result = subprocess.run(argv, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=min(30, END - time.monotonic()),
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                 "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                                 "GIT_OPTIONAL_LOCKS": "0"})
    need(result.returncode == 0, "read-only command failed: " + argv[0])
    return result.stdout


def source_state(build, expected):
    prefix = ["/usr/bin/sudo", "-n", "-H", "-u", "qq", "--", "/usr/bin/git",
              "--no-optional-locks", "-C", build["repository"]]
    identity = command(prefix + ["rev-parse", "HEAD", "HEAD^{tree}"]).decode().splitlines()
    status_body = command(prefix + ["status", "--porcelain=v1", "--untracked-files=all"])
    need(identity == [expected["head"], expected["tree"]] and status_body == b"",
         "actual source is not the exact clean successor")
    roster = command(prefix + ["ls-files", "--cached", "--others", "--exclude-standard", "-z"])
    names = roster.split(b"\0")
    need(names[-1] == b"" and len(set(names[:-1])) == len(names) - 1,
         "source Git roster is not complete and unique")
    return {"head": identity[0], "tree": identity[1], "clean": True,
            "status": "", "git_members": len(names) - 1,
            "git_roster_sha256": digest(roster)}


def machine(inputs, role):
    actual = {
        "boot_id": pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "kernel": os.uname().release,
        "machine_id_sha256": digest(pathlib.Path("/etc/machine-id").read_bytes()),
    }
    need(all(actual[k] == inputs[role + "_" + k] for k in actual),
         "original host/boot identity differs")
    return actual


def base_directories(build):
    chain = []
    for old in build["native22_original_parent_chain"]:
        row = hold_metadata(old["path"], resolved=old["path"], identity_only=True)
        v = row["f9"]
        need(stat.S_ISDIR(v[2]) and v[4:6] == [0, 0] and not v[2] & 0o022
             and f5(v) == f5(old["f9"]), "WORK_BASE original parent differs")
        chain.append({"path": old["path"], "f9": v, "names": None,
                      "root_no_nonroot_write": True})
    base = hold_metadata(WORK_BASE, build["native22_original_base_f9"], WORK_BASE)
    need(base["f9"][2] == stat.S_IFDIR | 0o700 and
         base["f9"][4:6] == [0, 0] and os.listdir(WORK_BASE) == [],
         "global native WORK_BASE is no longer its original empty protected directory")
    return chain, base["f9"]


def ai_capture(build, inputs, expected):
    host = machine(inputs, "ai395")
    source = source_state(build, expected)
    receipts = {}
    values = {}
    for role, path in RECEIPTS.items():
        pin, raw = public_file(path)
        need(pin["sha256"] == expected["receipt_sha256"][role],
             "original completed receipt digest differs: " + role)
        values[role] = json.loads(raw)
        receipts[role] = {"pin": pin, "body_utf8": raw.decode("utf-8")}
    fix, producer, helper, material = (values[k] for k in
                                      ("source_successor", "producer", "helper", "materialization"))
    need(fix["schema"] == "p4.r32.fixtures-webview-source-successor.v1" and
         fix["head"] == producer["head"] == helper["head"] == expected["head"] and
         fix["tree"] == producer["tree"] == helper["tree"] == expected["tree"] and
         fix["package_release"] == producer["package_release"] == helper["release"] == 32 and
         fix["source_clean"] is True and fix["exact_tree_replay"] is True,
         "completed source-successor receipt differs")
    need(producer["schema"] == "p4.normal-producer-only-build-result.v1" and
         producer["source_clean_after"] is True and producer["source_head_unchanged"] is True and
         producer["build_success"] is True and producer["exit_code"] == 0,
         "same-source producer did not complete successfully")
    need(helper["schema"] == "p4.current-protected-helper-atomic-update.v1" and
         helper["source_clean_after"] is True and helper["same_source_head_after"] is True and
         helper["root_exit_code"] == 0 and
         helper["all_72_protected_nodes_unchanged_during_update"] is True,
         "canonical helper update was not completed with its original inputs")
    pro = producer["producer"]
    need(pro["path"] == W + "/producer-r9/droidloom-update" and
         pro["sha256"] == helper["producer"]["sha256"] ==
         helper["helper"]["sha256"] == expected["producer_sha256"] and
         pro["bytes"] == helper["producer"]["bytes"] == helper["helper"]["bytes"],
         "producer and canonical helper do not contain the same actual generation")
    program = hold_metadata(pro["path"], app_f9(pro["node"]), pro["path"])
    need(program["f9"][2:6] == [stat.S_IFREG | 0o500, 1, 1000, 1000] and
         program["f9"][6] == pro["bytes"] and
         helper["producer"]["path"] == pro["path"] and
         app_f9(helper["producer"]["node"]) == program["f9"],
         "actual producer custody differs")
    program["sha256"] = pro["sha256"]
    hp = helper["helper"]
    need(hp["path"] == build["native22_helper"]["path"], "canonical helper name differs")
    canonical = hold_metadata(hp["path"], app_f9(hp["node"]), hp["path"])
    need(canonical["f9"][2:6] == [stat.S_IFREG | 0o755, 1, 0, 0] and
         canonical["f9"][6] == hp["bytes"],
         "canonical helper custody differs")
    canonical["sha256"] = hp["sha256"]
    need(material["schema"] == "p4.original-webview-public-material-publication.v1" and
         all(material[k] is True for k in (
             "success", "all_original_input_and_output_full_sha256_f9_name_roster_bookends_equal",
             "apk_notice_csv_spdx_and_public_certificate_bytes_unchanged",
             "actual_publication_renamed_noreplace")) and
         all(material[k] is False for k in (
             "git_repository_contents_changed", "normal_source_owner_constructed",
             "normal_signature_verification_granted", "native_build_success_granted",
             "runtime_qualified", "production_ready")), "real materialization receipt differs")
    candidate = W + "/webview-provider-materialization-r1/SOURCE.json"
    candidate_pin, candidate_raw = public_file(candidate, 1024**2)
    comparison = material["source_comparison"]
    need(comparison["path"] == candidate and comparison["sha256"] == candidate_pin["sha256"] and
         comparison["bytes"] == len(candidate_raw) and
         app_f9(comparison["identity"]) == candidate_pin["f9"],
         "actual materializer recipe candidate differs")
    recipe_path = build["repository"] + "/android/production-android17-r2/webview-provider/SOURCE.json"
    recipe_pin, recipe_raw = public_file(recipe_path, 1024**2)
    need(recipe_raw == candidate_raw and
         fix["files_after_sha256"]["android/production-android17-r2/webview-provider/SOURCE.json"] == recipe_pin["sha256"],
         "tracked recipe is not the actual materializer candidate")
    recipe = json.loads(recipe_raw)
    need(recipe["schema"] == "droidloom.normal-webview-source-input.v1" and
         recipe["package_name"] == "org.droidloom.webview" and
         recipe["version_name"] == "159.0.8154.58" and recipe["abis"] == ["x86", "x86_64"],
         "actual recipe product differs")
    recipe_rows = [recipe["apk"]] + recipe["public_materials"]
    need(len(recipe_rows) == 10 and {v["file"] for v in recipe_rows} == MEMBERS and
         len(material["files"]) == 10 and {v["relative"] for v in material["files"]} == MEMBERS,
         "actual WebView original name roster differs")
    by_name = {v["file"]: v for v in recipe_rows}
    material_root = W + "/webview-provider-inputs-r1"
    dirs = []
    found = []
    for relative, names in (("", MEMBERS - {"res/xml/config_webview_packages.xml", "res/xml/overlays.xml"} | {"res"}),
                            ("res", {"xml"}), ("res/xml", {"config_webview_packages.xml", "overlays.xml"})):
        path = material_root + ("/" + relative if relative else "")
        node = hold_metadata(path, resolved=path)
        need(node["f9"][2] == stat.S_IFDIR | 0o700 and node["f9"][4:6] == [1000, 1000] and
             set(os.listdir(path)) == names, "actual WebView directory custody/roster differs")
        dirs.append(node)
    for row in sorted(material["files"], key=lambda x: x["relative"]):
        path = material_root + "/" + row["relative"]
        node = hold_metadata(path, app_f9(row["identity"]), path)
        need(node["f9"][2:6] == [stat.S_IFREG | 0o400, 1, 1000, 1000] and
             node["f9"][6] == row["bytes"] == by_name[row["relative"]]["bytes"] and
             row["sha256"] == by_name[row["relative"]]["sha256"],
             "actual WebView original receipt/recipe/custody differs")
        node["sha256"] = row["sha256"]
        found.append(node)
    for pin in inputs["ai395_tools"] + [inputs["completed_predecessor"]] + build["native22_original_inputs"]:
        original_pin(pin)
    public = []
    for row in build["closed_public_inputs"]:
        if row["role"] in ("ubuntu_apparmor", "linux_board"):
            original_pin(row["pin"])
            public.append(row)
    public += [{"role": "webview_recipe", "pin": recipe_pin},
               {"role": "current_producer_receipt", "pin": receipts["producer"]["pin"]}]
    route = inputs["original_fixed_route"]
    for pin in route["inputs"]:
        hold_metadata(pin["path"], pin["f9"], pin["canonical"])
    need(all(not os.path.lexists(x) for x in route["absent_adjuncts"]) and
         sorted(os.listdir("/etc/ssh/ssh_config.d")) == sorted(route["config_directory_names"]),
         "original route names changed")
    parents, base = base_directories(build)
    need(not os.path.lexists("/run/" + RUN_ID) and not os.path.exists("/sys/module/nbd"),
         "original full-run path or NBD module is already active")
    state = command(["/usr/bin/systemctl", "show", RUN_ID + ".service", "--property=LoadState", "--value"]).decode().strip()
    need(state == "not-found", "original full-run unit name is already in use")
    mem = {l.split(":", 1)[0]: int(l.split()[1]) * 1024
           for l in pathlib.Path("/proc/meminfo").read_text().splitlines()
           if l.startswith(("MemAvailable:", "MemTotal:"))}
    fs = os.statvfs(W)
    free = fs.f_bavail * fs.f_frsize
    allowed = set(os.sched_getaffinity(0))
    need(set(build["unit_cpus"]) <= allowed and len(allowed - set(build["unit_cpus"])) >= 2,
         "original own CPU allowance is not available")
    need(mem["MemAvailable"] >= 16 * 1024**3 and free >= 32 * 1024**3,
         "original local memory/filesystem floor is not available")
    need(source_state(build, expected) == source, "actual clean source changed during capture")
    return {"machine": host, "source": source, "receipts": receipts,
            "producer": program, "native22_helper": canonical,
            "webview_originals": found, "webview_directories": dirs,
            "closed_public_inputs": public, "recipe_sha256": recipe_pin["sha256"],
            "native22_original_parent_chain": parents, "native22_original_base_f9": base,
            "resource_observation": {"memory": mem, "ai_free_bytes": free,
                                     "allowed_cpus": sorted(allowed)},
            "private_identity_body_read": False,
            "large_bodies_rehashed": False, "frozen_owner_full_hashes_still_required": True}


def pocket_capture(inputs):
    host = machine(inputs, "pocket4")
    for pin in inputs["pocket4_tools"] + [inputs["qemu_nbd_pin"]]:
        original_pin(pin)
    raw = inputs["original_raw"]
    node = hold_metadata(raw["path"], raw["f9"], raw["path"])
    fd = os.open(raw["path"], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        need(f9(os.fstat(fd)) == raw["f9"], "original raw changed before readonly open")
        body = os.pread(fd, 1024, 1024)
        need(len(body) == 1024 and digest(body) == raw["superblock_sha256"] and
             f9(os.fstat(fd)) == raw["f9"], "original raw superblock/F9 changed")
    finally:
        os.close(fd)
    fs = os.statvfs(str(pathlib.Path(raw["path"]).parent))
    free = fs.f_bavail * fs.f_frsize
    need(free >= 80 * 1024**3 and not os.path.lexists("/run/" + RUN_ID),
         "original Pocket4 floor/run name differs")
    return {"machine": host, "original_raw": dict(raw), "raw_metadata": node,
            "superblock_sha256": digest(body), "pocket4_free_bytes": free,
            "storage_effects_performed": []}


def main():
    global END
    END = time.monotonic() + 180
    need(os.geteuid() == 0 and BUNDLE is not None, "rendered root read-only capture required")
    bundle = json.loads(zlib.decompress(base64.b64decode(BUNDLE)))
    role, build, inputs, expected = (bundle[k] for k in ("role", "build", "inputs", "expected"))
    need(role in ("ai395", "pocket4") and expected["schema"] == "p4.full-normal-binding-expected.v2" and
         expected["release"] == 32 and set(expected["receipt_sha256"]) == set(RECEIPTS),
         "real successor expected-input schema differs")
    need(all(re.fullmatch(r"[0-9a-f]{40}", expected[k]) for k in ("head", "tree")) and
         re.fullmatch(r"[0-9a-f]{64}", expected["producer_sha256"]) and
         all(re.fullmatch(r"[0-9a-f]{64}", s) for s in expected["receipt_sha256"].values()),
         "actual expected digests are absent")
    try:
        result = ai_capture(build, inputs, expected) if role == "ai395" else pocket_capture(inputs)
        for path, resolved, row, fd, identity_only in HELD:
            tick()
            actual, named = f9(os.fstat(fd)), f9(os.stat(path))
            equal = f5(actual) == f5(row) == f5(named) if identity_only else actual == row == named
            need(os.path.realpath(path) == resolved and equal,
                 "original name/identity changed at final capture bookend: " + path)
        result.update(schema="p4.full-normal-final-capture.v2", role=role,
                      captured_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                      expected=expected, frozen=bundle["frozen"], read_only=True,
                      process_spawned_only_for_readonly_git_and_systemctl=(role == "ai395"),
                      storage_or_producer_started=False)
        raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
        print(json.dumps({"schema": "p4.exact-json-gzip-envelope.v1", "role": role,
                          "bytes": len(raw), "sha256": digest(raw), "read_only": True,
                          "gzip_base64": base64.b64encode(gzip.compress(raw, mtime=0)).decode()}))
    finally:
        for _, _, _, fd, _ in reversed(HELD):
            os.close(fd)


if __name__ == "__main__":
    main()
