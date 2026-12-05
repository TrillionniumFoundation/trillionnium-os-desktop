"""The original private volume and NBD mapper each have one effect lifecycle."""

OUTER_VOLUME = None
ORIGINAL_DISCONNECT = None


class StorageCommandEffect(Native22MountEffect):
    allowed_tools = ("/usr/bin/qemu-nbd", "/usr/sbin/blockdev")

    def run(self, argv, pass_fds=(), cleanup=False):
        need(argv in (["/usr/bin/qemu-nbd", "--disconnect", DEVICE],
                      ["/usr/sbin/blockdev", "--flushbufs", DEVICE]) and not pass_fds,
             "unreviewed finite storage command")
        return super().run(argv, cleanup=cleanup)


class OriginalBuildMount:
    def __init__(self):
        self.mount_effect = Native22MountEffect("outer-volume-mount")
        self.unmount_effect = Native22MountEffect("outer-volume-unmount")
        self.mount_id = None
        self.backing_identity = None
        self.target_fd = None
        self.target_node = None
        self.retired = False
        self.record = {"path": MOUNT, "retired": False}

    def inspect(self):
        self.mount_effect.require_retired()
        self.unmount_effect.require_retired()
        need(os.readlink("/proc/self/ns/mnt") == R["mount_namespace"]["owner"],
             "outer volume reconciliation left its original namespace")
        rows = native22_mount_rows()
        if self.mount_id is not None:
            need(all(row["path"] == MOUNT for row in rows if row["id"] == self.mount_id),
                 "original outer volume mount moved; retain its mapper")
        selected = [row for row in rows if row["path"] == MOUNT]
        fd = open_dir(MOUNT)
        try:
            if not selected:
                need(f5(os.fstat(fd))[:2] == self.target_node[:2],
                     "outer unmount did not reveal the original private mountpoint")
                return False
            need(len(selected) == 1, "stacked or foreign outer mount")
            row = selected[0]
            node = f5(os.fstat(fd))
            need(row["dev"] == R["device_rdev"] == "43:15"
                 and row["fstype"] == "ext4" and "rw" in row["options"]
                 and not any(x.startswith(("shared:", "master:")) for x in row["optional"])
                 and node[0] == os.makedev(43, 15)
                 and node[2:] == [stat.S_IFDIR | 0o755, 0, 0],
                 "outer volume does not match its original ext4 device/root")
            actual_id = mount_id(fd)
            need(row["id"] == actual_id, "outer mount row/FD identity differs")
            if self.mount_id is None:
                need(self.mount_effect.attempted and not self.unmount_effect.attempted,
                     "cannot adopt another outer mount generation during cleanup")
                self.mount_id, self.backing_identity = actual_id, node
            need(actual_id == self.mount_id and node == self.backing_identity,
                 "outer volume original mount identity changed")
            return True
        finally:
            os.close(fd)

    def mount(self, blockfd, targetfd, original):
        self.target_fd, self.target_node = targetfd, original
        need(not mounted_here(), "new private mountpoint is already mounted")
        inode_guard(MOUNT, targetfd, original)
        emit("OUTER_VOLUME_MOUNT_INTENT", path=MOUNT, original_target_f9=original,
             device=DEVICE, device_f9=R["device_f9"])
        self.mount_effect.run(["/usr/bin/mount", "--no-canonicalize", "-t", "ext4",
                               "-o", "rw,nosuid,nodev,noatime",
                               "/proc/self/fd/%d" % blockfd,
                               "/proc/self/fd/%d" % targetfd],
                              pass_fds=(blockfd, targetfd))
        need(self.inspect(), "outer mount command returned without its original mount")
        self.record.update(mount_id=self.mount_id, backing_f5=self.backing_identity,
                           mount_effect=self.mount_effect.record)

    def retire(self):
        need(NORMAL_RETIRED and NATIVE22_BIND_RETIRED,
             "original full producer/helper/native22 bind remains; retain outer volume")
        if self.retired:
            return self.record
        if self.target_fd is None:
            need(not self.mount_effect.attempted, "outer mount target identity missing")
            self.retired = True
            self.record["retired"] = True
            return self.record
        present = self.inspect()
        if present:
            need(not self.unmount_effect.attempted,
                 "original outer unmount was already attempted; reconcile only, do not retry")
            emit("OUTER_VOLUME_UNMOUNT_INTENT", path=MOUNT, mount_id=self.mount_id)
            try:
                self.unmount_effect.run(["/usr/bin/umount", MOUNT], cleanup=True)
            except BaseException as error:
                self.unmount_effect.require_retired()
                need(not self.inspect(), "original outer unmount failed; mapper retained")
                self.record["unmount_error_reconciled"] = str(error)[:1024]
            need(not self.inspect(), "original outer mount remains after its one ordinary unmount")
        self.mount_effect.require_retired()
        self.unmount_effect.require_retired()
        need(self.mount_id is None or all(row["id"] != self.mount_id
                                         for row in native22_mount_rows()),
             "original outer mount ID remains elsewhere")
        self.retired = True
        self.record.update(retired=True, mount_effect=self.mount_effect.record,
                           unmount_effect=self.unmount_effect.record)
        emit("OUTER_VOLUME_RETIRED", **self.record)
        return self.record


class OriginalMapperDisconnect:
    def __init__(self, mapper, blockfd):
        self.mapper, self.blockfd = mapper, blockfd
        self.flush = StorageCommandEffect("original-device-flush")
        self.disconnect = StorageCommandEffect("original-mapper-disconnect")
        self.retired = False
        self.record = {"device": DEVICE, "mapper_pid": mapper.p.pid,
                       "mapper_start_ticks": mapper.start, "retired": False}

    def device_guard(self):
        need(f9(os.fstat(self.blockfd))[:6] == R["device_f9"][:6]
             == f9(os.stat(DEVICE, follow_symlinks=False))[:6]
             and os.fstat(self.blockfd).st_rdev == os.makedev(43, 15),
             "original settled NBD inode changed")
        return nbd_state(NBD_NAME)

    def current_mapper_guard(self, state):
        need(self.mapper.p.poll() is None and not pid_ready(self.mapper.pidfd)
             and start_ticks(self.mapper.p.pid) == self.mapper.start,
             "original live mapper changed before its disconnect")
        thread = R["mapper_kernel_thread"]
        need(state["size"] * 512 == RAW_BYTES and state["pid"] == str(thread["pid"])
             and not state["holders"] and not state["slaves"],
             "NBD sysfs owner is no longer the original mapper thread")
        status = pathlib.Path("/proc/%d/status" % thread["pid"]).read_text()
        tgid = int(next(line for line in status.splitlines()
                        if line.startswith("Tgid:")).split()[1])
        need(tgid == self.mapper.p.pid == thread["tgid"]
             and start_ticks(thread["pid"]) == thread["start_ticks"],
             "NBD mapper original kernel-thread identity changed")

    def no_device_mounts(self):
        seen, matches = set(), []
        for path in pathlib.Path("/proc").iterdir():
            if not path.name.isdigit():
                continue
            try:
                namespace = os.readlink(path / "ns/mnt")
                if namespace in seen:
                    continue
                rows = native22_mount_rows(path.name)
                seen.add(namespace)
                matches.extend({"namespace": namespace, "pid": int(path.name), **row}
                               for row in rows if row["dev"] == R["device_rdev"])
            except (FileNotFoundError, ProcessLookupError):
                continue
        need(not matches, "an original or foreign namespace still mounts this exact NBD")
        return {"namespaces": len(seen), "mounts": matches}

    def retire(self):
        need(NORMAL_RETIRED and NATIVE22_BIND_RETIRED
             and OUTER_VOLUME is not None and OUTER_VOLUME.retired,
             "original mounted clients remain; mapper disconnect is forbidden")
        if self.retired:
            return self.record
        self.flush.require_retired()
        self.disconnect.require_retired()
        state = self.device_guard()
        unused = not state["size"] and not state["pid"] and not state["holders"] and not state["slaves"]
        self.record["no_device_mounts"] = self.no_device_mounts()
        if not unused:
            need(not self.disconnect.attempted,
                 "original disconnect already attempted; reconcile only, do not repeat")
            self.current_mapper_guard(state)
            if not self.flush.attempted:
                emit("ORIGINAL_DEVICE_FLUSH_INTENT", **self.record)
                self.flush.run(["/usr/sbin/blockdev", "--flushbufs", DEVICE], cleanup=True)
            else:
                need(self.flush.retired and self.flush.child is not None
                     and self.flush.child.rec["exit_code"] == 0,
                     "original flush failed; no disconnect follows an unknown flush")
            self.current_mapper_guard(self.device_guard())
            self.record["no_device_mounts"] = self.no_device_mounts()
            emit("ORIGINAL_MAPPER_DISCONNECT_INTENT", **self.record)
            try:
                self.disconnect.run(["/usr/bin/qemu-nbd", "--disconnect", DEVICE], cleanup=True)
            except BaseException as error:
                self.disconnect.require_retired()
                state = self.device_guard()
                need(not state["size"] and not state["pid"]
                     and not state["holders"] and not state["slaves"],
                     "original disconnect outcome remains attached; no effect replay")
                self.record["disconnect_error_reconciled"] = str(error)[:1024]
        # The mapper is the original retained Child, never a PID rediscovered
        # after the device is released. It must really exit and be reaped.
        if not self.mapper.closed:
            self.record["mapper_exit_code"] = self.mapper.wait(remain(30, True))
            R["commands"].append(self.mapper.rec)
        else:
            self.record["mapper_exit_code"] = self.mapper.rec["exit_code"]
        need(self.mapper.closed and self.mapper.rec["pidfd_retired"]
             and self.mapper.rec["process_group_retired"],
             "original mapper process/group has not retired")
        self.retired = True
        if self.record["mapper_exit_code"] != 0:
            self.record["retired_with_nonzero_exit"] = True
            R.setdefault("storage_failures", []).append({
                "role": "original_mapper", "pid": self.mapper.p.pid,
                "start_ticks": self.mapper.start,
                "exit_code": self.record["mapper_exit_code"]})
        self.record.update(retired=True, flush_effect=self.flush.record,
                           disconnect_effect=self.disconnect.record)
        emit("ORIGINAL_MAPPER_RETIRED", **self.record)
        return self.record
