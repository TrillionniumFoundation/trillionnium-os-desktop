"""Private fixed native22 work-base binding for the existing-volume owner.

This source is assembled into the original owner namespace. Importing it does
not mount, start a process, or open a device. The admitted producer is born only
after install() and the same-route sudo visibility probe have both succeeded.
"""

NATIVE22_WORK_BASE = "/var/lib/droidloom-qualification/p4-normal-native22-builds"
NATIVE22_BIND_RETIRED = True


def native22_mount_rows(pid="self"):
    rows = []
    for line in pathlib.Path("/proc", str(pid), "mountinfo").read_text().splitlines():
        left, right = line.split(" - ", 1)
        a, b = left.split(), right.split()
        rows.append({"id": int(a[0]), "parent": int(a[1]), "dev": a[2],
                     "root": decode_mount(a[3]), "path": decode_mount(a[4]),
                     "options": a[5].split(","), "optional": a[6:],
                     "fstype": b[0], "source": decode_mount(b[1])})
    return rows


def native22_current_use(original_node):
    """No mutations and no reads of process environment or private file bodies."""
    references, namespaces = [], {}
    processes = descriptors = 0
    own = os.getpid()
    for entry in pathlib.Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) == own:
            continue
        pid = int(entry.name)
        try:
            born = start_ticks(pid)
            processes += 1
            for role in ("cwd", "root", "exe"):
                try:
                    path = os.readlink(entry / role).removesuffix(" (deleted)")
                    node = os.stat(entry / role)
                    if ((node.st_dev, node.st_ino) == tuple(original_node[:2])
                            or path == NATIVE22_WORK_BASE
                            or path.startswith(NATIVE22_WORK_BASE + "/")):
                        references.append({"pid": pid, "start_ticks": born, "role": role})
                except (FileNotFoundError, ProcessLookupError):
                    pass
            for item in (entry / "fd").iterdir():
                try:
                    node = item.stat()
                    path = os.readlink(item).removesuffix(" (deleted)")
                    descriptors += 1
                    if ((node.st_dev, node.st_ino) == tuple(original_node[:2])
                            or path == NATIVE22_WORK_BASE
                            or path.startswith(NATIVE22_WORK_BASE + "/")):
                        references.append({"pid": pid, "start_ticks": born,
                                           "role": "fd", "fd": item.name})
                except (FileNotFoundError, ProcessLookupError):
                    pass
            if NATIVE22_WORK_BASE in (entry / "maps").read_text():
                references.append({"pid": pid, "start_ticks": born, "role": "maps"})
            if any(NATIVE22_WORK_BASE.encode() in argument
                   for argument in (entry / "cmdline").read_bytes().split(b"\0")):
                references.append({"pid": pid, "start_ticks": born, "role": "argv"})
            namespace = os.readlink(entry / "ns/mnt")
            if namespace not in namespaces:
                rows = native22_mount_rows(pid)
                relevant = [row for row in rows if any(
                    value == NATIVE22_WORK_BASE or value.startswith(NATIVE22_WORK_BASE + "/")
                    for value in (row["root"], row["path"]))]
                namespaces[namespace] = {"representative_pid": pid,
                                         "mounts": len(rows), "related": relevant}
        except (FileNotFoundError, ProcessLookupError):
            continue
    need(not references and not any(x["related"] for x in namespaces.values()),
         "fixed native22 work base has a current original user or mount")
    return {"processes": processes, "descriptors": descriptors,
            "namespaces": namespaces, "references": references}


class Native22WorkBaseBinding:
    """One fresh backing directory, one private bind, ordinary unmount only."""

    def __init__(self, mountfd, spec):
        self.mountfd = mountfd
        self.spec = spec
        self.originalfd = self.backingfd = self.boundfd = None
        self.installed = False
        self.bind_attempted = False
        self.unmount_attempted = False
        self.bound_mount_id = None
        self.parents = []
        self.bind_effect = Native22MountEffect("bind")
        self.unmount_effect = Native22MountEffect("unmount")
        self.closed = False
        self.record = {"path": NATIVE22_WORK_BASE, "installed": False,
                       "global_base_unchanged": False, "ordinary_unmount": False}

    def capture_parents(self):
        for path in ("/", "/var", "/var/lib", "/var/lib/droidloom-qualification"):
            fd = open_dir(path)
            node = f5(os.fstat(fd))
            need(stat.S_ISDIR(node[2]) and node[3:5] == [0, 0] and not node[2] & 0o022,
                 "native22 ancestor is foreign or writable")
            self.parents.append((path, fd, node))
        self.record["original_parent_chain"] = [
            {"path": path, "f5": node} for path, _, node in self.parents]

    def parent_guard(self):
        for path, fd, node in self.parents:
            named = open_dir(path)
            try:
                need(node == f5(os.fstat(fd)) == f5(os.fstat(named)),
                     "native22 original ancestor changed")
            finally:
                os.close(named)

    def global_view(self):
        # Only this intentional proc magic link selects PID 1's root. Every
        # ordinary component below it is opened relative to held directory FDs
        # with O_NOFOLLOW, and every parent must be the admitted original inode.
        fd = os.open("/proc/1/root", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            need(f5(os.fstat(fd)) == self.parents[0][2], "global root differs")
            for part, (_, _, expected) in zip(
                    ("var", "lib", "droidloom-qualification"), self.parents[1:]):
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                                | os.O_CLOEXEC, dir_fd=fd)
                os.close(fd)
                fd = child
                need(f5(os.fstat(fd)) == expected, "global native22 ancestor changed")
            leaf = os.open("p4-normal-native22-builds", os.O_RDONLY | os.O_DIRECTORY
                           | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            return leaf
        finally:
            os.close(fd)

    def original_guard(self):
        need(self.originalfd is not None, "original native22 base descriptor absent")
        self.parent_guard()
        need(f9(os.fstat(self.originalfd)) == self.original_node,
             "covered original native22 base inode changed")
        need(os.listdir(self.originalfd) == [], "covered original native22 base acquired content")
        # /proc/1/root gives the host PID 1 mount view. It is inspected, never entered.
        globalfd = self.global_view()
        try:
            need(f9(os.fstat(globalfd)) == self.original_node and not os.listdir(globalfd),
                 "native22 bind escaped the private namespace or global base changed")
        finally:
            os.close(globalfd)

    def install(self):
        global NATIVE22_BIND_RETIRED
        volume_guard()
        need(os.readlink("/proc/self/ns/mnt") != R["mount_namespace"]["original"],
             "native22 bind needs the original owner private mount namespace")
        need(os.readlink("/proc/self/ns/mnt") == R["mount_namespace"]["owner"],
             "owner mount namespace changed before native22 binding")
        self.capture_parents()
        self.originalfd = open_dir(NATIVE22_WORK_BASE)
        self.original_node = f9(os.fstat(self.originalfd))
        need(self.original_node == self.spec["native22_original_base_f9"],
             "native22 global work-base original pin differs")
        need(self.original_node[2] == stat.S_IFDIR | 0o700
             and self.original_node[4:6] == [0, 0] and not os.listdir(self.originalfd),
             "native22 original work base is not empty root:root0700")
        self.original_guard()
        self.record["current_use_preflight"] = native22_current_use(self.original_node)
        for pin in self.spec["native22_original_inputs"]:
            need(all(path != NATIVE22_WORK_BASE and not path.startswith(NATIVE22_WORK_BASE + "/")
                     for path in (pin["path"], pin["resolved"])),
                 "proposed bind would hide a locked native22 input")
            hold(pin["path"], pin)
        name = self.spec["native22_fresh_name"]
        need(name and "/" not in name and name not in (".", "..")
             and name not in os.listdir(self.mountfd), "native22 backing name not fresh")
        self.backing_path = MOUNT + "/" + name
        self.backingfd, self.backing_node = new_dir(self.mountfd, name, mode=0o700)
        self.backing_identity = f5(os.fstat(self.backingfd))
        need(self.backing_node[4:6] == [0, 0] and not os.listdir(self.backingfd),
             "fresh native22 backing directory custody differs")
        self.record.update(original_base_f9=self.original_node,
                           backing_path=self.backing_path, backing_f9=self.backing_node)
        # The 52 whole-input hashes may take time. Recheck the real original
        # host base and all current users after them, immediately before effect.
        self.original_guard()
        self.record["late_current_use_preflight"] = native22_current_use(self.original_node)
        self.original_guard()
        emit("NATIVE22_BIND_INTENT", **self.record)
        self.bind_attempted = True
        NATIVE22_BIND_RETIRED = False
        # Both operands are the exact held original descriptors, not re-resolved names.
        self.bind_effect.run(["/usr/bin/mount", "--no-canonicalize", "--bind",
                              "/proc/self/fd/%d" % self.backingfd,
                              "/proc/self/fd/%d" % self.originalfd],
                             pass_fds=(self.backingfd, self.originalfd))
        self.reconcile_mount()
        need(self.installed, "successful bind command did not install the original bind")
        self.record.update(installed=True, bound_mount_id=self.bound_mount_id,
                           namespace=os.readlink("/proc/self/ns/mnt"))
        self.guard()
        self.original_guard()
        emit("NATIVE22_BIND_READY", **self.record)
        return self.record

    def reconcile_mount(self):
        """Inspect the original attempted bind; never repeat a mount effect."""
        self.bind_effect.require_retired()
        self.unmount_effect.require_retired()
        need(os.readlink("/proc/self/ns/mnt") == R["mount_namespace"]["owner"],
             "native22 reconciliation left its original namespace")
        all_rows = native22_mount_rows()
        if self.bound_mount_id is not None:
            need(all(row["path"] == NATIVE22_WORK_BASE for row in all_rows
                     if row["id"] == self.bound_mount_id),
                 "original native22 mount moved elsewhere; retain its backing volume")
        rows = [row for row in all_rows if row["path"] == NATIVE22_WORK_BASE]
        named = open_dir(NATIVE22_WORK_BASE)
        try:
            if not rows:
                need(f5(os.fstat(named))[:2] == f5(os.fstat(self.originalfd))[:2]
                     == self.original_node[:2],
                     "unknown bind outcome did not reveal the original inode identity")
                self.installed = False
                return
            need(len(rows) == 1 and self.backingfd is not None
                 and f5(os.fstat(named)) == self.backing_identity
                 == f5(os.fstat(self.backingfd)),
                 "unknown bind outcome contains a foreign mount or inode")
            actual_mount_id = mount_id(named)
            need(rows[0]["id"] == actual_mount_id, "reconciled bind mount id differs")
            if self.bound_mount_id is None:
                # Capture only the original outcome of an issued, now-retired
                # mount command. A later remount never replaces this identity.
                need(self.bind_attempted and not self.unmount_attempted,
                     "cannot capture a new bind generation during retirement")
                self.bound_mount_id = actual_mount_id
            else:
                need(actual_mount_id == self.bound_mount_id,
                     "native22 bind was remounted under the same backing inode")
            if self.boundfd is not None:
                os.close(self.boundfd)
            self.boundfd = os.dup(named)
            self.installed = True
            self.record["bound_mount_id"] = self.bound_mount_id
        finally:
            os.close(named)

    def guard(self, check_space=True, check_original=True):
        need(self.installed and not self.closed and self.boundfd is not None,
             "native22 bind is not live")
        volume_guard()
        need(os.readlink("/proc/self/ns/mnt") == R["mount_namespace"]["owner"],
             "native22 original owner namespace changed")
        expected = self.backing_identity
        need(expected == f5(os.fstat(self.backingfd)) == f5(os.fstat(self.boundfd))
             == f5(os.stat(NATIVE22_WORK_BASE, follow_symlinks=False)),
             "native22 bound inode/path differs from the exact fresh backing inode")
        need(mount_id(self.boundfd) == self.bound_mount_id,
             "native22 original bound mount id changed")
        rows = [row for row in native22_mount_rows() if row["path"] == NATIVE22_WORK_BASE]
        device = "%d:%d" % (os.major(expected[0]), os.minor(expected[0]))
        need(len(rows) == 1 and rows[0]["id"] == self.bound_mount_id
             and rows[0]["dev"] == device and rows[0]["fstype"] == "ext4"
             and "rw" in rows[0]["options"]
             and not any(x.startswith(("shared:", "master:")) for x in rows[0]["optional"]),
             "native22 original bind mount or propagation differs")
        if check_space:
            free = os.fstatvfs(self.boundfd)
            need(free.f_bavail * free.f_frsize >= 128 * 1024**3,
                 "native22 bound work base is below the unchanged 128GiB floor")
        if check_original:
            self.original_guard()

    def retire(self):
        global NATIVE22_BIND_RETIRED
        need(NORMAL_RETIRED, "producer/helper original cgroup has not retired")
        if self.closed:
            return self.record  # no repeated effect; original terminal result
        self.bind_effect.require_retired()
        self.unmount_effect.require_retired()
        original_error = None
        if self.originalfd is not None:
            try:
                self.original_guard()
            except BaseException:
                # A legitimate global owner may have added files to the
                # covered host directory. Preserve them and fail this build,
                # but do not turn their existence into a busy private bind.
                original_error = traceback.format_exc()
                self.record["global_base_change_error"] = original_error
        if self.bind_attempted:
            self.reconcile_mount()
        if self.installed:
            # Exhaustion is a reason to cancel the child, never a reason to
            # prevent the ordinary cleanup of our already retired child's bind.
            self.guard(check_space=False, check_original=False)
            need(not self.unmount_attempted,
                 "original unmount was already attempted and bind remains; retain volume")
            if self.boundfd is not None:
                os.close(self.boundfd)
                self.boundfd = None
            emit("NATIVE22_ORDINARY_UNMOUNT_INTENT", path=NATIVE22_WORK_BASE,
                 bound_mount_id=self.bound_mount_id)
            self.unmount_attempted = True
            try:
                self.unmount_effect.run(["/usr/bin/umount", NATIVE22_WORK_BASE], cleanup=True)
            except BaseException as error:
                self.unmount_effect.require_retired()
                self.reconcile_mount()
                if self.installed:
                    raise
                self.record["ordinary_unmount_error_reconciled"] = str(error)[:1024]
            self.installed = False
            need(not [x for x in native22_mount_rows()
                      if x["path"] == NATIVE22_WORK_BASE or x["id"] == self.bound_mount_id],
                 "native22 original bind still mounted")
            namedfd = open_dir(NATIVE22_WORK_BASE)
            try:
                need(f5(os.fstat(namedfd))[:2] == self.original_node[:2],
                     "native22 ordinary unmount did not reveal the original host inode")
            finally:
                os.close(namedfd)
            self.record["ordinary_unmount"] = True
        if self.originalfd is not None:
            os.close(self.originalfd)
            self.originalfd = None
            self.record["global_base_unchanged"] = original_error is None
        if self.boundfd is not None:
            os.close(self.boundfd)
            self.boundfd = None
        if self.backingfd is not None:
            inode_guard(self.backing_path, self.backingfd, self.backing_node)
            os.close(self.backingfd)
            self.backingfd = None
        for _, fd, _ in self.parents:
            os.close(fd)
        self.parents = []
        self.closed = True
        NATIVE22_BIND_RETIRED = True
        self.record["retired"] = True
        self.record["mount_effect"] = self.bind_effect.record
        self.record["unmount_effect"] = self.unmount_effect.record
        emit("NATIVE22_BIND_RETIRED", **self.record)
        if original_error is not None:
            raise RuntimeError("original global WORK_BASE changed; private bind retired, global contents preserved")
        return self.record
