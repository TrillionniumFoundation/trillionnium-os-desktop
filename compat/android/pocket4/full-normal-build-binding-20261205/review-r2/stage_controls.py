#!/usr/bin/env python3
"""Create only the four reviewed control files; no unit or storage action.

An existing destination is an unconditional reconciliation requirement. This
program has no overwrite, removal, rollback, or retry path.
"""
import base64
import hashlib
import json
import os
import pathlib
import stat
import zlib

FILES_BUNDLE = None


def need(value, message):
    if not value:
        raise RuntimeError(message)


def f9(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns]


def f5(v):
    return v[:3] + v[4:6]


def body(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def create(fd, name, raw, mode):
    out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                  os.O_CLOEXEC, mode, dir_fd=fd)
    try:
        os.fchmod(out, mode)
        position = 0
        while position < len(raw):
            count = os.write(out, raw[position:])
            need(count > 0, "short control file write")
            position += count
        os.fsync(out)
        v = f9(os.fstat(out))
        need(v[2:6] == [stat.S_IFREG | mode, 1, 0, 0] and v[6] == len(raw),
             "new control file custody differs")
        need(v == f9(os.stat(name, dir_fd=fd, follow_symlinks=False)),
             "new control file name changed")
    finally:
        os.close(out)
    check = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        read = bytearray()
        while True:
            part = os.read(check, 65536)
            if not part:
                break
            read.extend(part)
        need(bytes(read) == raw and f9(os.fstat(check)) == v ==
             f9(os.stat(name, dir_fd=fd, follow_symlinks=False)),
             "new control bytes or identity changed at readback")
    finally:
        os.close(check)
    os.fsync(fd)
    return {"name": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "f9": v}


def main():
    need(os.geteuid() == os.getuid() == os.getegid() == 0 and FILES_BUNDLE is not None,
         "rendered root controls stage required")
    os.umask(0o077)
    value = json.loads(zlib.decompress(base64.b64decode(FILES_BUNDLE)))
    target = pathlib.PurePosixPath(value["target"])
    need(str(target) == "/var/lib/droidloom-qualification/p4-full-normal-volume-controls-cc15097a-20261205-r1",
         "control directory is not the reviewed create-only name")
    expected = {"full_normal_volume_owner.py": 0o500, "BUILD.json": 0o400,
                "INPUTS.json": 0o400, "AUTHORIZATION.json": 0o600}
    need(len(value["files"]) == 4 and {r["name"] for r in value["files"]} == set(expected),
         "only four exact control files may be staged")
    decoded = []
    for row in value["files"]:
        raw = base64.b64decode(row["base64"], validate=True)
        need(row["mode"] == expected[row["name"]] and len(raw) == row["bytes"] and
             hashlib.sha256(raw).hexdigest() == row["sha256"], "control payload pin differs")
        decoded.append((row, raw))
    parents = {r["path"]: r["f9"] for r in value["parents"]}
    need(set(parents) == {"/", "/var", "/var/lib", "/var/lib/droidloom-qualification"},
         "exact controls parent chain required")
    held = []
    root = None
    try:
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        held.append(("/", fd))
        current = "/"
        for component in target.parent.parts[1:]:
            fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                         os.O_CLOEXEC, dir_fd=fd)
            current = str(pathlib.PurePosixPath(current) / component)
            held.append((current, fd))
        for path, original in held:
            v = f9(os.fstat(original))
            need(stat.S_ISDIR(v[2]) and v[4:6] == [0, 0] and not v[2] & 0o022 and
                 f5(v) == f5(parents[path]) == f5(f9(os.lstat(path))),
                 "controls parent identity/protection changed")
        # mkdir is the first effect. An existing name is never adopted.
        os.mkdir(target.name, 0o700, dir_fd=fd)
        os.fsync(fd)
        root = os.open(target.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                       os.O_CLOEXEC, dir_fd=fd)
        root_before = f9(os.fstat(root))
        need(root_before[2] == stat.S_IFDIR | 0o700 and root_before[4:6] == [0, 0] and
             os.listdir(root) == [], "new private controls root differs")
        intent = {"schema": "p4.full-normal-control-stage-intent.v2", "target": str(target),
                  "root_f9": root_before,
                  "files": [{k: r[k] for k in ("name", "mode", "bytes", "sha256")}
                            for r, _ in decoded],
                  "existing_target_never_reused": True,
                  "services_or_storage_started": False}
        create(root, "STAGE-INTENT.json", body(intent), 0o600)
        rows = [create(root, r["name"], raw, r["mode"]) for r, raw in decoded]
        need(set(os.listdir(root)) == set(expected) | {"STAGE-INTENT.json"},
             "unexpected member appeared in private controls root")
        root_after = f9(os.fstat(root))
        need(f5(root_after) == f5(root_before) ==
             f5(f9(os.stat(target.name, dir_fd=fd, follow_symlinks=False))),
             "original private controls root was replaced")
        result = {"schema": "p4.full-normal-control-stage-result.v2", "success": True,
                  "target": str(target), "root_f9": root_after, "files": rows,
                  "only_create_effects": True, "services_or_storage_started": False}
        result_pin = create(root, "STAGE-RESULT.json", body(result), 0o600)
        for path, original in held:
            need(f5(f9(os.fstat(original))) == f5(parents[path]) ==
                 f5(f9(os.lstat(path))),
                 "original controls parent changed at final stage bookend")
        print(json.dumps({"success": True, "target": str(target), "result": result_pin,
                          "final_parent_name_bookend": True,
                          "services_or_storage_started": False}))
    finally:
        if root is not None:
            os.close(root)
        for _, fd in reversed(held):
            os.close(fd)


if __name__ == "__main__":
    main()
