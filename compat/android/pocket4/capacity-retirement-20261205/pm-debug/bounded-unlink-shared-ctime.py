def bounded_unlink(rootfd, nodes, progress):
    removed_links = collections.Counter()
    expected_ctime = {}
    removed = 0
    files = [r for r in nodes if r and not stat.S_ISDIR(nodes[r]["m"])]
    dirs = [r for r in nodes if r and stat.S_ISDIR(nodes[r]["m"])]
    for rel in sorted(files, key=lambda r: (r.count("/"), r), reverse=True):
        before()
        parent, sep, leaf = rel.rpartition("/")
        fd = relative_dir(rootfd, parent)
        held = None
        try:
            expected = nodes[rel]
            held = os.open(leaf, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            now = snapshot(os.fstat(held))
            need(snapshot(os.stat(leaf, dir_fd=fd, follow_symlinks=False)) == now,
                 "original member name changed at O_PATH open: " + rel)
            identity = (expected["d"], expected["i"])
            count = removed_links[identity]
            for key in ["d", "i", "m", "u", "g", "z", "mt", "b"]:
                need(now[key] == expected[key], "original member changed before unlink: " + rel)
            need(now["n"] == expected["n"] - count, "link count changed outside owned unlink: " + rel)
            need(now["ct"] == expected_ctime.get(identity, expected["ct"]),
                 "member ctime differs from owned unlink ledger: " + rel)
            if "l" in expected:
                need(os.readlink(leaf, dir_fd=fd) == expected["l"], "symlink target changed")
            os.unlink(leaf, dir_fd=fd)
            after = snapshot(os.fstat(held))
            need(all(after[key] == now[key] for key in ["d", "i", "m", "u", "g", "z", "mt", "b"])
                 and after["n"] == now["n"] - 1,
                 "held original inode changed outside the one unlink: " + rel)
            expected_ctime[identity] = after["ct"]
            removed_links[identity] += 1
            removed += 1
            if removed % 2000 == 0:
                progress(removed)
        finally:
            if held is not None:
                os.close(held)
            os.close(fd)
    for rel in sorted(dirs, key=lambda r: (r.count("/"), r), reverse=True):
        before()
        parent, sep, leaf = rel.rpartition("/")
        fd = relative_dir(rootfd, parent)
        child = None
        try:
            expected = nodes[rel]
            now = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
            need((now.st_dev, now.st_ino, now.st_mode, now.st_uid, now.st_gid) ==
                 (expected["d"], expected["i"], expected["m"], expected["u"], expected["g"]),
                 "original directory changed before rmdir")
            child = os.open(leaf, FLAGS, dir_fd=fd)
            need(not os.listdir(child), "unlisted/new member retained: " + rel)
            os.rmdir(leaf, dir_fd=fd)
            removed += 1
        finally:
            if child is not None:
                os.close(child)
            os.close(fd)
    need(not os.listdir(rootfd), "unlisted/new root member retained")
    os.fsync(rootfd)
    return removed
