"""Gate the actual SSH, qemu and finite-command executable before its effects.

Popen first runs only the held isolated Python gate program. Its stdin/stdout
remain the original command's separate streams. No real command is executed
until its parent holds the original PIDFD and records birth/session/namespace.
"""

_OriginalChildMethods = Child

_STORAGE_EXEC_GATE = r'''
import os,sys,json,time
gate,report,program,python = map(int,sys.argv[1:5])
argv = json.loads(sys.argv[5])
deadline = float(sys.argv[6])
try:
    if os.read(gate,1) != b"X":
        os._exit(126)
    os.close(gate)
    os.set_inheritable(report,False)
    if python != program:
        os.close(python)
    os.set_inheritable(program,True)
    if time.monotonic() >= deadline:
        raise RuntimeError("storage child original deadline before exec")
    os.execve("/proc/self/fd/%d" % program,argv,dict(os.environ))
except BaseException as error:
    try:
        os.write(report,(type(error).__name__+": "+str(error)).encode()[:4096])
    except BaseException:
        pass
    os._exit(126)
'''


class Child(_OriginalChildMethods):
    def __init__(self, a, pass_fds=(), stdin=subprocess.DEVNULL,
                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=None,
                 cleanup=False, command_end=None):
        global CLEANING
        deadline = time.monotonic() + remain(30, cleanup)
        if command_end is not None:
            deadline = min(deadline, command_end)
        need(time.monotonic() < deadline, "storage child original deadline before birth")
        programs = [(pin, fd) for pin, fd in HELD if pin["path"] == a[0]]
        pythons = [(pin, fd) for pin, fd in HELD if pin["resolved"] == PYTHON_PATH]
        need(programs and pythons, "storage child executable/Python not in held tool closure")
        for pin, fd in (programs[0], pythons[0]):
            need(f9(os.fstat(fd)) == pin["f9"]
                 == f9(os.stat(pin["resolved"], follow_symlinks=False))
                 and os.path.realpath(pin["path"]) == pin["resolved"],
                 "storage child original executable inode/alias changed")
        programfd, pythonfd = programs[0][1], pythons[0][1]
        selected_env = env if env is not None else {
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C",
            "DEBIAN_FRONTEND": "noninteractive"}
        gate_r, gate_w = os.pipe2(os.O_CLOEXEC)
        report_r, report_w = os.pipe2(os.O_CLOEXEC)
        self.argv = a
        self.pidfd = None
        self.closed = False
        self.p = None
        registered = released = succeeded = False
        try:
            args = [PYTHON_PATH, "-I", "-S", "-B", "-c", _STORAGE_EXEC_GATE,
                    str(gate_r), str(report_w), str(programfd), str(pythonfd),
                    json.dumps(a), repr(deadline)]
            need(time.monotonic() < deadline, "storage child original deadline before birth")
            self.p = subprocess.Popen(
                args, executable="/proc/self/fd/%d" % pythonfd,
                stdin=stdin, stdout=stdout, stderr=stderr,
                pass_fds=tuple(set(pass_fds) | {gate_r, report_w, programfd, pythonfd}),
                start_new_session=True, env=selected_env)
            os.close(gate_r)
            gate_r = None
            os.close(report_w)
            report_w = None
            self.pidfd = os.pidfd_open(self.p.pid)
            self.start = start_ticks(self.p.pid)
            self.rec = {"argv": a, "pid": self.p.pid, "start_ticks": self.start,
                        "started": time.monotonic(), "storage_exec_gate_released": False,
                        "exec_deadline": deadline, "cleanup_admission": cleanup}
            CHILDREN.append(self)
            registered = True
            need(not pid_ready(self.pidfd) and os.getpgid(self.p.pid) == self.p.pid
                 and os.getsid(self.p.pid) == self.p.pid
                 and os.readlink("/proc/%d/ns/mnt" % self.p.pid)
                     == os.readlink("/proc/self/ns/mnt")
                 and start_ticks(self.p.pid) == self.start,
                 "storage child original session/namespace changed before exec")
            emit("STORAGE_CHILD_EXEC_INTENT", pid=self.p.pid, start_ticks=self.start, argv=a)
            need(time.monotonic() < deadline, "storage child original deadline before exec release")
            self.rec["storage_exec_gate_released"] = True
            released = True
            exact_write(gate_w, b"X")
            os.close(gate_w)
            gate_w = None
            report = bytearray()
            while True:
                need(time.monotonic() < deadline, "storage child original exec handshake deadline")
                poll = select.poll()
                poll.register(report_r, select.POLLIN | select.POLLHUP | select.POLLERR)
                if not poll.poll(100):
                    continue
                data = os.read(report_r, 4096)
                if not data:
                    break
                report.extend(data)
                need(len(report) <= 4096, "storage child exec error record bound")
            need(not report, "original storage executable failed: " + report.decode("utf-8", "replace"))
            self.rec["original_exec_report_closed"] = True
            succeeded = True
        finally:
            previous_cleaning = CLEANING
            try:
                if not succeeded:
                    CLEANING = True
                for fd in (gate_w, gate_r, report_w, report_r):
                    if fd is not None:
                        os.close(fd)
                if not succeeded and self.p is not None:
                    if registered:
                        # The original global record also exists if the caller
                        # cannot assign q/localq/ssh because construction failed.
                        if self.p.poll() is None or not self.retired():
                            self.terminate_owned_group()
                        self.wait(30)
                        R["commands"].append(self.rec)
                    else:
                        need(not released, "unregistered storage child was admitted to exec")
                        code = self.p.wait(timeout=30)
                        if self.pidfd is not None:
                            need(pid_ready(self.pidfd), "unadmitted storage gate child did not retire")
                            os.close(self.pidfd)
                            self.pidfd = None
                        R.setdefault("unadmitted_storage_forks", []).append({
                            "pid": self.p.pid, "exit_code": code,
                            "actual_executable_never_released": True,
                            "original_waitpid_completed": True})
                    for stream in (self.p.stdin, self.p.stdout, self.p.stderr):
                        if stream is not None:
                            stream.close()
            finally:
                CLEANING = previous_cleaning
