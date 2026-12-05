"""One original mount command, held before exec, retired before reconciliation.

The two fork gates use the existing owner's Child retirement API. In particular,
neither an exception nor a zero-row mountinfo snapshot can substitute for proof
that the one effect command and its original process group have ended.
"""


class Native22MountEffect:
    allowed_tools = ("/usr/bin/mount", "/usr/bin/umount")

    def __init__(self, label):
        self.label = label
        self.attempted = self.exec_released = self.retired = False
        self.child = None
        self.record = {"label": label, "attempted": False, "exec_released": False,
                       "original_command_retired": False}

    def require_retired(self):
        need(not self.attempted or self.retired,
             "native22 effect owner is not retired; mountinfo cannot settle its outcome")

    def run(self, argv, pass_fds=(), cleanup=False):
        global CLEANING
        need(not self.attempted, "native22 effect cannot be issued twice")
        need(argv[0] in self.allowed_tools,
             "unexpected native22 effect command")
        # This check precedes fork. The second gate still protects every error
        # after fork and before the actual original executable is released.
        deadline = time.monotonic() + remain(30, cleanup)
        if not cleanup:
            space()
        need(len(R["commands"]) < 32, "fixed command receipt bound")
        selected = [(pin, fd) for pin, fd in HELD if pin["path"] == argv[0]]
        need(selected, "native22 command was not captured with the actual tool closure")
        pin, programfd = selected[0]
        need(f9(os.fstat(programfd)) == pin["f9"]
             == f9(os.stat(pin["resolved"], follow_symlinks=False))
             and os.path.realpath(argv[0]) == pin["resolved"],
             "native22 original command inode changed")
        gate_r, gate_w = os.pipe2(os.O_CLOEXEC)
        ready_r, ready_w = os.pipe2(os.O_CLOEXEC)
        out_r, out_w = os.pipe2(os.O_CLOEXEC)
        err_r, err_w = os.pipe2(os.O_CLOEXEC)
        parent_read = [ready_r, out_r, err_r]
        child_write = [ready_w, out_w, err_w]
        forked = None
        registered = False
        first_gate_released = False
        buffers = {out_r: bytearray(), err_r: bytearray()}
        failure = None
        self.attempted = True
        self.record.update(attempted=True, argv=argv, command_deadline=deadline)
        try:
            need(time.monotonic() < deadline, "native22 original effect deadline before fork")
            pid = os.fork()
            if pid == 0:
                try:
                    os.close(gate_w)
                    for fd in parent_read:
                        os.close(fd)
                    if os.read(gate_r, 1) != b"G":
                        os._exit(126)
                    if time.monotonic() >= deadline:
                        os._exit(126)
                    os.setsid()
                    null = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
                    os.dup2(null, 0)
                    os.close(null)
                    os.dup2(out_w, 1)
                    os.dup2(err_w, 2)
                    os.close(out_w)
                    os.close(err_w)
                    exact_write(ready_w, b"READY\n")
                    if os.read(gate_r, 1) != b"X":
                        os._exit(126)
                    os.close(gate_r)
                    os.set_inheritable(programfd, True)
                    for fd in pass_fds:
                        os.set_inheritable(fd, True)
                    if time.monotonic() >= deadline:
                        os._exit(126)
                    os.execve("/proc/self/fd/%d" % programfd, argv,
                              {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                               "LANG": "C", "LC_ALL": "C"})
                except BaseException:
                    os._exit(126)
            forked = ForkProcess(pid)
            os.close(gate_r)
            gate_r = None
            for fd in child_write:
                os.close(fd)
            child_write = []
            c = Child.__new__(Child)
            c.argv, c.p = argv, forked
            c.pidfd = os.pidfd_open(pid)
            self.child = c
            c.start = start_ticks(pid)
            c.rec = {"argv": argv, "pid": pid, "start_ticks": c.start,
                     "started": time.monotonic(), "native22_effect": self.label}
            c.closed = False
            CHILDREN.append(c)
            registered = True
            self.record["original_child"] = c.rec
            need(time.monotonic() < deadline, "native22 original effect deadline before first gate")
            exact_write(gate_w, b"G")
            first_gate_released = True
            received = bytearray()
            while b"\n" not in received:
                need(time.monotonic() < deadline, "native22 effect preparation deadline")
                poll = select.poll()
                poll.register(ready_r, select.POLLIN | select.POLLHUP | select.POLLERR)
                if not poll.poll(100):
                    continue
                data = os.read(ready_r, 32)
                need(data, "native22 effect child ended before its second gate")
                received.extend(data)
                need(len(received) <= 32, "native22 effect preparation record bound")
            need(received == b"READY\n" and start_ticks(pid) == c.start
                 and os.getpgid(pid) == pid and os.getsid(pid) == pid
                 and os.readlink("/proc/%d/ns/mnt" % pid)
                     == os.readlink("/proc/self/ns/mnt"),
                 "native22 original effect child namespace/session changed")
            emit("NATIVE22_EFFECT_EXEC_INTENT", label=self.label,
                 pid=pid, start_ticks=c.start, argv=argv)
            need(time.monotonic() < deadline, "native22 original effect deadline before exec release")
            self.exec_released = True
            self.record["exec_released"] = True
            exact_write(gate_w, b"X")
            os.close(gate_w)
            gate_w = None
            os.close(ready_r)
            parent_read.remove(ready_r)
            ready_r = None
            for fd in buffers:
                os.set_blocking(fd, False)
            active = set(buffers)
            while active or c.p.poll() is None:
                need(time.monotonic() < deadline, "native22 original effect command deadline")
                poll = select.poll()
                for fd in active:
                    poll.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
                for fd, _ in poll.poll(100):
                    try:
                        data = os.read(fd, 4096)
                    except BlockingIOError:
                        continue
                    if not data:
                        active.remove(fd)
                        continue
                    buffers[fd].extend(data)
                    need(len(buffers[fd]) <= 65536, "native22 effect output bound")
            need(c.p.returncode == 0, "native22 original effect command exited nonzero")
        except BaseException:
            failure = sys.exc_info()
            self.record["command_error"] = traceback.format_exc()
        finally:
            previous_cleaning = CLEANING
            CLEANING = True
            try:
                if gate_w is not None:
                    os.close(gate_w)
                    gate_w = None
                if registered:
                    c = self.child
                    if c.p.poll() is None or not c.retired():
                        c.terminate_owned_group()
                    c.wait(30)
                    need(c.closed and c.rec["pidfd_retired"]
                         and c.rec["process_group_retired"],
                         "native22 original effect command/group did not retire")
                    self.retired = True
                    for label, fd in (("stdout", out_r), ("stderr", err_r)):
                        body = bytes(buffers[fd])
                        c.rec[label + "_bytes"] = len(body)
                        c.rec[label + "_sha256"] = sha(body)
                    R["commands"].append(c.rec)
                elif forked is not None:
                    # No first G was released. Closing the parent's original
                    # gate can only let this unreaped direct child exit126.
                    need(not first_gate_released, "unregistered effect child was released")
                    code = forked.wait(30)
                    c = self.child
                    if c is not None:
                        need(pid_ready(c.pidfd), "unadmitted effect fork still live")
                        os.close(c.pidfd)
                    self.retired = True
                    self.record["unadmitted_fork"] = {
                        "pid": forked.pid, "exit_code": code,
                        "first_gate_never_released": True,
                        "original_waitpid_completed": True}
                else:
                    self.retired = True  # fork never created an effect owner
                self.record["original_command_retired"] = self.retired
            except BaseException:
                self.record["retirement_error"] = traceback.format_exc()
                raise
            finally:
                for fd in ([gate_r] if gate_r is not None else []) + parent_read + child_write:
                    os.close(fd)
                CLEANING = previous_cleaning
        if failure is not None:
            raise failure[1].with_traceback(failure[2])
        return self.record
