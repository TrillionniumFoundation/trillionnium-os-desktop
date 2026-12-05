#!/usr/bin/env python3
"""Local, create-only preparation of one real R32 full-volume launch packet.

No remote access or service/storage action. The only change to the published
owner is four existing release literals, checked by exact reverse restoration.
"""
import argparse
import ast
import base64
import copy
import difflib
import gzip
import hashlib
import json
import os
import pathlib
import re
import zlib

HERE = pathlib.Path(__file__).resolve().parent
FROZEN_MANIFEST_SHA = "299702de7e407ab30211ecad62b25323a85dddc9c9fbb819e1620ad002eabb28"
CONTROLS = "/var/lib/droidloom-qualification/p4-full-normal-volume-controls-cc15097a-20261205-r1"
RECEIPT_ROLES = {"source_successor", "producer", "helper", "materialization"}


def need(value, message):
    if not value:
        raise RuntimeError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def write_new(path, raw, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        offset = 0
        while offset < len(raw):
            count = os.write(fd, raw[offset:])
            need(count > 0, "short local packet write")
            offset += count
        os.fsync(fd)
    finally:
        os.close(fd)


def frozen(path):
    manifest = (path / "FILES.json").read_bytes()
    need(sha(manifest) == FROZEN_MANIFEST_SHA, "published frozen manifest changed")
    rows = json.loads(manifest)["files"]
    need(len(rows) == 18 and len({r["name"] for r in rows}) == 18,
         "original eighteen-file packet differs")
    result = {}
    for row in rows:
        raw = (path / row["name"]).read_bytes()
        need(len(raw) == row["bytes"] and sha(raw) == row["sha256"],
             "published frozen file differs: " + row["name"])
        result[row["name"]] = raw
    return result, {"commit": "f4a13cce1b0eb043fe19d3b1da7b57838a5a1fcb",
                    "manifest_sha256": FROZEN_MANIFEST_SHA,
                    "owner_sha256": sha(result["full_normal_volume_owner.py"]),
                    "build_sha256": sha(result["BUILD.review.json"]),
                    "inputs_sha256": sha(result["INPUTS.review.json"]),
                    "unit_sha256": sha(result["UNIT.review.json"])}


def expected(value):
    need(set(value) == {"schema", "head", "tree", "release", "producer_sha256", "receipt_sha256"} and
         value["schema"] == "p4.full-normal-binding-expected.v2" and value["release"] == 32 and
         set(value["receipt_sha256"]) == RECEIPT_ROLES, "actual expected schema differs")
    need(all(re.fullmatch(r"[0-9a-f]{40}", value[k]) for k in ("head", "tree")) and
         re.fullmatch(r"[0-9a-f]{64}", value["producer_sha256"]) and
         all(re.fullmatch(r"[0-9a-f]{64}", x) for x in value["receipt_sha256"].values()),
         "actual expected digests required")
    return value


def render(template, marker, bundle):
    source = template.read_text()
    needle = marker + " = None\n"
    need(source.count(needle) == 1, "render marker is not unique")
    payload = base64.b64encode(zlib.compress(encoded(bundle), level=9)).decode()
    result = source.replace(needle, marker + " = " + repr(payload) + "\n").encode()
    ast.parse(result, filename=str(template))
    return result


def render_capture(args):
    files, pins = frozen(args.frozen)
    exp = expected(json.loads(args.expected.read_bytes()))
    bundle = {"role": args.role, "expected": exp, "frozen": pins,
              "build": json.loads(files["BUILD.review.json"]),
              "inputs": json.loads(files["INPUTS.review.json"])}
    result = render(HERE / "capture_inputs.py", "BUNDLE", bundle)
    write_new(args.out, result)
    print(json.dumps({"path": str(args.out), "bytes": len(result), "sha256": sha(result),
                      "rendered_only": True, "remote_or_storage_effects": []}))


def decode_capture(args):
    envelope = json.loads(args.envelope.read_bytes())
    need(envelope["schema"] == "p4.exact-json-gzip-envelope.v1" and
         envelope["read_only"] is True, "capture envelope differs")
    raw = gzip.decompress(base64.b64decode(envelope["gzip_base64"], validate=True))
    need(len(raw) == envelope["bytes"] and sha(raw) == envelope["sha256"],
         "original capture bytes differ")
    report = json.loads(raw)
    need(report["role"] == envelope["role"] and report["read_only"] is True and
         report["storage_or_producer_started"] is False, "capture role/scope differs")
    write_new(args.out, raw)
    print(json.dumps({"path": str(args.out), "bytes": len(raw), "sha256": sha(raw),
                      "raw_bytes_preserved": True}))


def changed_literals(original, exp):
    source = original.decode("utf-8")
    substitutions = {"SOURCE_HEAD": exp["head"], "SOURCE_TREE": exp["tree"],
                     "PACKAGE_RELEASE": 32, "PRODUCER_SHA": exp["producer_sha256"]}
    edits = []
    for name, value in substitutions.items():
        matches = list(re.finditer(r"^" + re.escape(name) + r" = ([^\n]+)\n", source, re.M))
        need(len(matches) == 1, "original release literal is not unique: " + name)
        match = matches[0]
        old = match.group(0)
        ast.literal_eval(match.group(1))
        new = name + " = " + repr(value) + "\n"
        source = source[:match.start()] + new + source[match.end():]
        edits.append({"name": name, "old": old, "new": new})
    reverted = source
    for edit in edits:
        need(reverted.count(edit["new"]) == 1, "new release literal is not unique")
        reverted = reverted.replace(edit["new"], edit["old"], 1)
    need(reverted.encode() == original, "a non-release owner byte changed")
    result = source.encode()
    ast.parse(result)
    return result, edits


def bind(args):
    files, pins = frozen(args.frozen)
    ai_raw, pocket_raw = args.ai_capture.read_bytes(), args.pocket4_capture.read_bytes()
    ai, pocket = json.loads(ai_raw), json.loads(pocket_raw)
    for role, report in (("ai395", ai), ("pocket4", pocket)):
        need(report["schema"] == "p4.full-normal-final-capture.v2" and report["role"] == role and
             report["read_only"] is True and report["storage_or_producer_started"] is False and
             report["frozen"] == pins, "actual capture does not match the frozen packet")
    exp = expected(ai["expected"])
    need(pocket["expected"] == exp and ai["source"]["head"] == exp["head"] and
         ai["source"]["tree"] == exp["tree"] and ai["source"]["clean"] is True and
         ai["source"]["status"] == "", "captures do not describe one clean successor")
    receipts = {}
    for role in RECEIPT_ROLES:
        row = ai["receipts"][role]
        raw = row["body_utf8"].encode("utf-8")
        need(len(raw) == row["pin"]["f9"][6] and
             sha(raw) == row["pin"]["sha256"] == exp["receipt_sha256"][role],
             "original completed receipt bytes changed")
        receipts[role] = json.loads(raw)
    need(ai["producer"]["sha256"] == ai["native22_helper"]["sha256"] == exp["producer_sha256"],
         "actual program generation differs")
    inputs = json.loads(files["INPUTS.review.json"])
    need(pocket["original_raw"] == inputs["original_raw"] and
         pocket["superblock_sha256"] == inputs["original_raw"]["superblock_sha256"],
         "original existing raw changed")
    original_build = json.loads(files["BUILD.review.json"])
    build = copy.deepcopy(original_build)
    build.update(source_head=exp["head"], source_tree=exp["tree"], package_release=32,
                 inputs_ready=True, pending_inputs=[], producer=ai["producer"],
                 native22_helper=ai["native22_helper"], webview_originals=ai["webview_originals"],
                 closed_public_inputs=ai["closed_public_inputs"],
                 native22_original_parent_chain=ai["native22_original_parent_chain"],
                 native22_original_base_f9=ai["native22_original_base_f9"])
    build["argv"][0] = ai["producer"]["path"]
    allowed = {"source_head", "source_tree", "package_release", "inputs_ready", "pending_inputs",
               "producer", "native22_helper", "webview_originals", "closed_public_inputs",
               "native22_original_parent_chain", "native22_original_base_f9", "argv"}
    need(all(build[k] == v for k, v in original_build.items() if k not in allowed) and
         build["argv"][1:] == original_build["argv"][1:],
         "unreviewed build/environment/resource change")
    owner, edits = changed_literals(files["full_normal_volume_owner.py"], exp)
    build_raw = encoded(build)
    inputs_raw = files["INPUTS.review.json"]
    auth = json.loads(files["AUTHORIZATION.review.json"])
    auth.update(review_only=False, controller_sha256=sha(owner), inputs_sha256=sha(inputs_raw),
                build_sha256=sha(build_raw), allow_package_install=True,
                allow_owned_build_helpers=True, allow_same_owner_publication=True,
                allow_next_boot_selection=True)
    auth.pop("reason_not_authorized")
    need(auth["allow_format"] is auth["allow_reboot"] is auth["allow_runtime_activation"] is False,
         "unreviewed storage format/boot/runtime authority")
    auth_raw = encoded(auth)
    unit = json.loads(files["UNIT.review.json"])
    controls = {"full_normal_volume_owner.py": (owner, 0o500), "BUILD.json": (build_raw, 0o400),
                "INPUTS.json": (inputs_raw, 0o400), "AUTHORIZATION.json": (auth_raw, 0o600)}
    stage_rows = [{"name": name, "bytes": len(raw), "sha256": sha(raw), "mode": mode,
                   "base64": base64.b64encode(raw).decode()}
                  for name, (raw, mode) in controls.items()]
    stage = render(HERE / "stage_controls.py", "FILES_BUNDLE",
                   {"target": CONTROLS, "parents": ai["native22_original_parent_chain"],
                    "files": stage_rows})
    command = ["/usr/bin/systemd-run", "--unit=" + unit["unit"]]
    command += ["--property=" + key + "=" + str(value) for key, value in unit["properties"].items()]
    command += ["--", "/usr/bin/python3.14", CONTROLS + "/full_normal_volume_owner.py",
                "--owner", CONTROLS + "/AUTHORIZATION.json", sha(auth_raw)]
    launch = {"schema": "p4.actual-full-normal-launch-review.v2", "run_id": auth["run_id"],
              "unit": unit["unit"], "controls": CONTROLS,
              "systemd_run_argv": command,
              "h_executable": "/usr/bin/sudo", "h_args": ["-n", "--"] + command,
              "stage_script_sha256": sha(stage),
              "stage_files": [{k: v for k, v in row.items() if k != "base64"} for row in stage_rows],
              "unit_properties_exactly_frozen": True,
              "source_and_material_original_owners_must_be_terminal_before_launch": True,
              "actual_stage_and_exact_readback_required": True,
              "root_review_of_this_exact_bound_packet_required": True,
              "unknown_start_reconciles_original_unit_and_intent": True,
              "systemd_run_success_is_only_start_not_build_completion": True,
              "whole_host_cpu_exclusivity_added": False,
              "original_lifecycle_and_memory_space_guards_unchanged": True,
              "publication_can_install_and_select_next_boot": True,
              "reboot_or_runtime_qualification_authorized": False,
              "no_stage_or_launch_executed": True}
    release = json.loads(files["RELEASE-CHECKPOINT.json"])
    release.update(head=exp["head"], tree=exp["tree"], package_release=32,
                   producer=receipts["producer"]["producer"],
                   producer_receipt_path=ai["receipts"]["producer"]["pin"]["path"],
                   owner_launch_allowed=False, webview_recipe_admitted=False,
                   webview_recipe_captured=True,
                   note="Actual clean R32 and originals bound locally. Original full-owner admission, stage readback and Root launch review remain required.")
    delta = "".join(difflib.unified_diff(files["full_normal_volume_owner.py"].decode().splitlines(True),
                                        owner.decode().splitlines(True),
                                        fromfile="frozen/full_normal_volume_owner.py",
                                        tofile="bound/full_normal_volume_owner.py")).encode()
    args.out.mkdir(mode=0o700)
    write_new(args.out / "BIND-INTENT.json", encoded({"schema": "p4.full-normal-bind-intent.v2",
              "expected": exp, "frozen": pins, "ai_capture_sha256": sha(ai_raw),
              "pocket4_capture_sha256": sha(pocket_raw), "remote_effects": []}))
    outputs = {name: raw for name, (raw, _) in controls.items()}
    outputs.update({"CREATE-ONLY-STAGE.py": stage, "LAUNCH-REVIEW.json": encoded(launch),
                    "RELEASE-CHECKPOINT.json": encoded(release), "OWNER-RELEASE-ONLY.patch": delta,
                    "ACTUAL-AI-CAPTURE.json": ai_raw, "ACTUAL-POCKET4-CAPTURE.json": pocket_raw,
                    "UNIT-FROZEN.json": files["UNIT.review.json"],
                    "OWNER-BYTE-COMPARISON.json": encoded({"schema": "p4.owner-release-only-bytes.v2",
                        "frozen_owner_bytes": len(files["full_normal_volume_owner.py"]),
                        "frozen_owner_sha256": pins["owner_sha256"], "bound_owner_bytes": len(owner),
                        "bound_owner_sha256": sha(owner), "exact_reverse_restoration": True,
                        "only_changed_literals": edits, "lifecycle_code_changed": False}),
                    "ACTUAL-SOURCE-CLEAN-GUARD.json": encoded({"head": exp["head"], "tree": exp["tree"],
                        "package_release": 32, "clean": True, "expected_status": "",
                        "allowed_changes": [], "source_members": ai["source"]["git_members"],
                        "git_roster_sha256": ai["source"]["git_roster_sha256"],
                        "not_a_cleanup_execution_authorization": True})})
    for name, raw in outputs.items():
        write_new(args.out / name, raw)
    rows = []
    for path in sorted(args.out.iterdir()):
        raw = path.read_bytes()
        rows.append({"name": path.name, "bytes": len(raw), "sha256": sha(raw)})
    manifest = encoded({"schema": "p4.actual-full-normal-bound-packet.v2", "frozen": pins,
                        "expected": exp, "files": rows, "effects_performed": [],
                        "stage_launch_and_full_admission_not_performed": True})
    write_new(args.out / "FILES.json", manifest)
    print(json.dumps({"path": str(args.out), "files": len(rows), "manifest_bytes": len(manifest),
                      "manifest_sha256": sha(manifest), "owner_sha256": sha(owner),
                      "only_four_release_literals_changed": True, "remote_effects": []}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    capture = commands.add_parser("render-capture")
    capture.add_argument("--frozen", type=pathlib.Path, required=True)
    capture.add_argument("--expected", type=pathlib.Path, required=True)
    capture.add_argument("--role", choices=("ai395", "pocket4"), required=True)
    capture.add_argument("--out", type=pathlib.Path, required=True)
    decode = commands.add_parser("decode-capture")
    decode.add_argument("--envelope", type=pathlib.Path, required=True)
    decode.add_argument("--out", type=pathlib.Path, required=True)
    binding = commands.add_parser("bind")
    binding.add_argument("--frozen", type=pathlib.Path, required=True)
    binding.add_argument("--ai-capture", type=pathlib.Path, required=True)
    binding.add_argument("--pocket4-capture", type=pathlib.Path, required=True)
    binding.add_argument("--out", type=pathlib.Path, required=True)
    args = parser.parse_args()
    {"render-capture": render_capture, "decode-capture": decode_capture, "bind": bind}[args.command](args)


if __name__ == "__main__":
    main()
