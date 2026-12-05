#!/usr/bin/python3
"""One current full normal producer using the original retained Pocket4 volume.
Private mount namespace; original native22 work base bound before child birth;
same-invocation package publication and boot selection; never reboot here.
A completed build/publication is not runtime production qualification.
"""

import os,sys,json,hashlib,pathlib,stat,fcntl,subprocess,signal,select,time,uuid,ctypes,shlex,pwd,traceback,resource,socket,struct,math

RUN_ID = 'p4-full-normal-volume-cc15097a-20261205-r1'

UNIT = 'p4-full-normal-volume-cc15097a-20261205-r1.service'

P = pathlib.Path('/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1')

TASK="p4-cp4a-build-f39d-20261203-r1"

RAW_BYTES=601295421440

RAW_F9 = [66306, 111153987, 33152, 1, 0, 0, 601295421440, 1796486104129309970, 1796486104129309970]

RAW_UUID="45ca2a2d-2451-4821-b415-0ead6f9c4f71"

RAW_SUPERBLOCK_SHA = '012a4ba48996654d3bfd5b386e4d1e111e161d52b89dc0cd84e05798d7d33215'

REMOTE_BASE="/var/lib/droidloom-build-volumes"

REMOTE_DIR=REMOTE_BASE+"/"+TASK

RAW_NAME="cp4a-build-560g.raw"

RAW_PATH=REMOTE_DIR+"/"+RAW_NAME

RUN="/run/"+RUN_ID

REMOTE_SOCKET=RUN+"/sockets/export.sock"

FORWARD_SOCKET=RUN+"/sockets/forward.sock"

ATTACH_SOCKET=RUN+"/attach.sock"

MOUNT=RUN+"/mnt"

DEVICE="/dev/nbd15"

NBD_NAME="nbd15"

EXPORT=TASK

PACKAGE_VERSION="1:10.2.1+ds-1ubuntu3.3"

POCKET_FLOOR=80*1024**3

AI_FLOOR=32*1024**3

R=None

HELD=[]

CHILDREN=[]

END=None

LOCAL=True

EVENTS=None

BUILD_LOG_LIMIT=512*1024**2

MEMORY_FLOOR=16*1024**3

NORMAL_RETIRED=True

CLEANING=False

MAX_SECONDS = 90000
RETIREMENT_RESERVE = 1800

BUILD_DISK_FLOOR=128*1024**3

SOURCE_HEAD = '34f4dbe04326a196d903928c509b092adba80acd'
SOURCE_TREE = 'ec46e7ce11d55437d3775f7435e6cfca18ec1b4b'
PACKAGE_RELEASE = 31
PRODUCER_SHA = '9ef63d28e5da91158d14b6952ba7c265a53088d93195c8105813dd723bb625bd'

PYTHON_PATH="/usr/bin/python3.14"

PRIVATE_IDENTITY="/home/qq/.ssh/id_ed25519_ai395_mesh"

OUTPUT_PATH = '/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1/full-normal-volume-r1-audit'

def f9(s):
    return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]

def sha(b): return hashlib.sha256(b).hexdigest()

def fdhash(fd):
    h=hashlib.sha256();os.lseek(fd,0,os.SEEK_SET)
    while True:
        b=os.read(fd,1024*1024)
        if not b: break
        h.update(b)
    return h.hexdigest()

def json_bytes(v): return (json.dumps(v,sort_keys=True,indent=2)+"\n").encode()

def exact_write(fd,b):
    off=0
    while off<len(b):
        n=os.write(fd,b[off:])
        if n<=0: raise RuntimeError("short write")
        off+=n

def emit(kind,**v):
    e={"event":kind,"monotonic":time.monotonic(),**v}
    if kind in ("HEARTBEAT","NORMAL_PROGRESS"):
        counters=R.setdefault("periodic_events",{})
        previous=counters.get(kind,{"count":0})
        counters[kind]={"count":previous["count"]+1,"last":e}
    else:R["events"].append(e)
    if EVENTS is not None:
        exact_write(EVENTS,(json.dumps(e,sort_keys=True)+"\n").encode());os.fsync(EVENTS)
    print(json.dumps(e,sort_keys=True),flush=True)

def remain(cap=60,cleanup=False):
    n=END-time.monotonic()-(20 if cleanup else RETIREMENT_RESERVE)
    if n<2: raise RuntimeError("original owner deadline exhausted")
    return min(cap,n)

def available(path):
    s=os.statvfs(path);return s.f_frsize*s.f_bavail

def space():
    path=str(P) if LOCAL else REMOTE_BASE
    if not os.path.exists(path): path="/var/lib"
    free=available(path)
    floor=AI_FLOOR if LOCAL else POCKET_FLOOR
    if free<floor: raise RuntimeError("reserved free-space floor reached")
    return free

def hold(path,expected=None):
    real=os.path.realpath(path)
    fd=os.open(real,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    s=os.fstat(fd)
    if not stat.S_ISREG(s.st_mode): raise RuntimeError("nonregular input")
    rec={"path":path,"resolved":real,"f9":f9(s),"sha256":fdhash(fd)}
    if f9(os.fstat(fd))!=rec["f9"]: raise RuntimeError("input changed during hash")
    if expected is not None:
        if rec["resolved"]!=expected["resolved"] or rec["f9"]!=expected["f9"] or rec["sha256"]!=expected["sha256"]:
            raise RuntimeError("input pin differs: "+path)
    HELD.append((rec,fd))
    return fd,rec

def guards():
    for rec,fd in HELD:
        if os.path.realpath(rec["path"])!=rec["resolved"] or f9(os.stat(rec["resolved"],follow_symlinks=False))!=rec["f9"] or f9(os.fstat(fd))!=rec["f9"] or fdhash(fd)!=rec["sha256"]:
            raise RuntimeError("held input changed: "+rec["path"])

def start_ticks(pid):
    s=pathlib.Path("/proc/%d/stat"%pid).read_text()
    return int(s[s.rfind(")")+2:].split()[19])

class Child:
    def __init__(self,a,pass_fds=(),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=None):
        self.argv=a
        self.p=subprocess.Popen(a,stdin=stdin,stdout=stdout,stderr=stderr,
                                pass_fds=pass_fds,start_new_session=True,
                                env=env if env is not None else {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C","DEBIAN_FRONTEND":"noninteractive"})
        self.pidfd=os.pidfd_open(self.p.pid)
        self.start=start_ticks(self.p.pid)
        self.rec={"argv":a,"pid":self.p.pid,"start_ticks":self.start,"started":time.monotonic()}
        self.closed=False
        CHILDREN.append(self)
    def retired(self):
        ready=pid_ready(self.pidfd)
        try: os.killpg(self.p.pid,0); group=False
        except ProcessLookupError: group=True
        self.rec["pidfd_retired"]=ready;self.rec["process_group_retired"]=group
        return ready and group
    def signal(self,sig):
        if self.p.poll() is None:
            if start_ticks(self.p.pid)!=self.start: raise RuntimeError("original child identity mismatch")
            signal.pidfd_send_signal(self.pidfd,sig)
    def terminate_owned_group(self):
        # Only members of the session created by this Popen can be selected.
        held=[]
        for pp in pathlib.Path("/proc").iterdir():
            if not pp.name.isdigit():continue
            pid=int(pp.name)
            try:
                text=(pp/"stat").read_text();fields=text[text.rfind(")")+2:].split()
                if int(fields[2])!=self.p.pid or int(fields[3])!=self.p.pid:continue
                born=int(fields[19])
                if born<self.start:raise RuntimeError("older process in original child session")
                pf=os.pidfd_open(pid)
                if start_ticks(pid)!=born:os.close(pf);raise RuntimeError("child identity raced")
                held.append((pid,born,pf))
            except (FileNotFoundError,ProcessLookupError):continue
        self.rec["timeout_original_session_members"]=[{"pid":pid,"start_ticks":born} for pid,born,pf in held]
        for pid,born,pf in sorted(held,key=lambda x:x[0]==self.p.pid):
            if not pid_ready(pf):signal.pidfd_send_signal(pf,signal.SIGTERM)
        stop=time.monotonic()+8
        while time.monotonic()<stop and any(not pid_ready(pf) for _,_,pf in held):time.sleep(.05)
        for pid,born,pf in held:
            if not pid_ready(pf):signal.pidfd_send_signal(pf,signal.SIGKILL)
        for _,_,pf in held:os.close(pf)
    def wait(self,seconds=30):
        if self.closed:return self.p.returncode
        self.p.wait(timeout=seconds)
        self.rec["exit_code"]=self.p.returncode
        self.rec["ended"]=time.monotonic()
        quiet_until=time.monotonic()+min(3,max(0,END-time.monotonic()-5))
        while not self.retired() and time.monotonic()<quiet_until:time.sleep(.05)
        if not self.retired(): raise RuntimeError("original child/group still live")
        if not self.closed: os.close(self.pidfd);self.closed=True
        return self.p.returncode

def run(a,timeout=60,pass_fds=(),ok=(0,),cleanup=False):
    if len(R["commands"])>=32:raise RuntimeError("fixed owner command receipt limit exceeded")
    if not cleanup: space()
    command_end=time.monotonic()+remain(timeout,cleanup)  # before child birth
    c=Child(a,pass_fds=pass_fds,cleanup=cleanup,command_end=command_end)
    try:
        remaining=command_end-time.monotonic()
        if remaining<=0:raise subprocess.TimeoutExpired(a,timeout)
        out,err=c.p.communicate(timeout=remaining)
    except subprocess.TimeoutExpired:
        c.terminate_owned_group()
        out,err=c.p.communicate(timeout=5)
        c.rec["timed_out"]=True
    except BaseException:
        c.terminate_owned_group()
        out,err=c.p.communicate(timeout=5)
        c.wait(30)
        R["commands"].append(c.rec)
        raise
    rc=c.wait(1)
    c.rec["stdout_bytes"]=len(out);c.rec["stdout_sha256"]=sha(out)
    c.rec["stderr_bytes"]=len(err);c.rec["stderr_sha256"]=sha(err)
    if len(out)<=8192: c.rec["stdout"]=out.decode("utf-8","replace")
    if len(err)<=8192: c.rec["stderr"]=err.decode("utf-8","replace")
    R["commands"].append(c.rec)
    if rc not in ok or c.rec.get("timed_out"): raise RuntimeError("normal command failed: "+a[0])
    return out,err,c.rec

def open_dir(path):
    fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        for part in pathlib.PurePosixPath(path).parts[1:]:
            n=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            os.close(fd);fd=n
        return fd
    except BaseException: os.close(fd);raise

def new_dir(parentfd,name,mode=0o700,uid=0,gid=0):
    if "/" in name or name in ("",".",".."): raise RuntimeError("invalid new basename")
    os.mkdir(name,mode,dir_fd=parentfd)
    fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parentfd)
    os.fchown(fd,uid,gid);os.fchmod(fd,mode);os.fsync(parentfd)
    return fd,f9(os.fstat(fd))

def inode_guard(path,fd,initial):
    a=os.fstat(fd);b=os.stat(path,follow_symlinks=False)
    if (a.st_dev,a.st_ino)!=(initial[0],initial[1]) or (b.st_dev,b.st_ino)!=(a.st_dev,a.st_ino):
        raise RuntimeError("original inode/name changed: "+path)

def mount_id(fd):
    for line in pathlib.Path("/proc/self/fdinfo/%d"%fd).read_text().splitlines():
        if line.startswith("mnt_id:"): return int(line.split()[1])
    raise RuntimeError("no original mount id")

def decode_mount(s):
    for a,b in (("\\040"," "),("\\011","\t"),("\\012","\n"),("\\134","\\")):s=s.replace(a,b)
    return s

def mount_rows():
    return [line.split() for line in pathlib.Path("/proc/self/mountinfo").read_text().splitlines()]

def mounted_here():
    return [x for x in mount_rows() if decode_mount(x[4])==MOUNT]

def nbd_state(name):
    p=pathlib.Path("/sys/class/block")/name
    if not p.exists(): return {"exists":False}
    r={"exists":True,"name":name,"dev":(p/"dev").read_text().strip(),
       "size":int((p/"size").read_text()),"holders":sorted(x.name for x in (p/"holders").iterdir()),
       "slaves":sorted(x.name for x in (p/"slaves").iterdir())}
    r["pid"]=(p/"pid").read_text().strip() if (p/"pid").exists() else None
    return r

def nbd_unused(name):
    s=nbd_state(name)
    if not s["exists"] or s["size"] or s["pid"] or s["holders"] or s["slaves"]: raise RuntimeError("NBD is not unused")
    return s

def superblock(fd):
    b=os.pread(fd,1024,1024)
    if len(b)!=1024 or b[56:58]!=b"\x53\xef":raise RuntimeError("not ext4 superblock")
    le=lambda o,n:int.from_bytes(b[o:o+n],"little")
    log=le(24,4);incompat=le(96,4)
    blocks=le(4,4)+(le(336,4)<<32 if incompat&0x80 else 0)
    return {"bytes":blocks*(1024<<log),"block_size":1024<<log,"inodes":le(0,4),
            "inode_size":le(88,2),"uuid":str(uuid.UUID(bytes=b[104:120])),
            "state":le(58,2),"superblock_sha256":sha(b)}

def ext4_fd(fd):
    buf=ctypes.create_string_buffer(256);libc=ctypes.CDLL(None,use_errno=True)
    if libc.fstatfs(fd,ctypes.byref(buf))!=0:raise OSError(ctypes.get_errno(),"fstatfs original descriptor")
    if int.from_bytes(buf.raw[:8],sys.byteorder)!=0xef53:raise RuntimeError("original backing filesystem is not ext4")

def original_raw_guard(fd,dirfd,initial):
    s=os.fstat(fd);n=os.stat(RAW_NAME,dir_fd=dirfd,follow_symlinks=False)
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=0 or s.st_gid!=0 or stat.S_IMODE(s.st_mode)!=0o600 or s.st_size!=RAW_BYTES:
        raise RuntimeError("raw descriptor policy changed")
    if (s.st_dev,s.st_ino)!=(initial[0],initial[1]) or (n.st_dev,n.st_ino)!=(s.st_dev,s.st_ino):
        raise RuntimeError("raw inode/name changed")
    return f9(s)

def io_idle():
    assert os.uname().machine=="x86_64"
    # Linux x86-64 ioprio_set(IOPRIO_WHO_PROCESS,0,IOPRIO_CLASS_IDLE<<13).
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.syscall(251,1,0,3<<13)!=0:raise OSError(ctypes.get_errno(),"ioprio_set")

def tool_set(rows):
    for x in rows:hold(x["path"],x)

def report_child(c):
    return {**c.rec,"returncode":c.p.poll()}

def interrupted(sig,frame):
    if not CLEANING:raise RuntimeError("original owner received signal %d"%sig)

def pid_ready(fd):
    p=select.poll();p.register(fd,select.POLLIN);return bool(p.poll(0))

def cpu_list(value):
    result=set()
    for field in value.strip().split(","):
        if not field:raise RuntimeError("empty CPU field")
        pair=field.split("-")
        if len(pair)==1:pair=pair*2
        if len(pair)!=2 or any(not x.isdecimal() for x in pair):raise RuntimeError("nonordinary CPU field")
        lo,hi=map(int,pair)
        if lo>hi or hi>4095:raise RuntimeError("CPU range outside closed bound")
        result.update(range(lo,hi+1))
    return result

def proc_group(pid):
    lines=pathlib.Path("/proc/%d/cgroup"%pid).read_text().splitlines()
    selected=[x[3:] for x in lines if x.startswith("0::")]
    if len(selected)!=1:raise RuntimeError("one original cgroup v2 membership required")
    return selected[0]

class OwnedNormalGroup:
    def __init__(self,spec):
        self.parent_path="/system.slice/"+UNIT
        if proc_group(os.getpid())!=self.parent_path:raise RuntimeError("owner was not launched in its one reviewed root system unit")
        self.parent=open_dir("/sys/fs/cgroup"+self.parent_path)
        self.parent_node=f9(os.fstat(self.parent))
        if self.parent_node[4:6]!=[0,0]:raise RuntimeError("foreign system service cgroup")
        actual_cpus=cpu_list(pathlib.Path("/sys/fs/cgroup"+self.parent_path+"/cpuset.cpus.effective").read_text())
        host_cpus=cpu_list(pathlib.Path("/sys/fs/cgroup/cpuset.cpus.effective").read_text())
        if actual_cpus!=set(spec["unit_cpus"]) or spec["controller_cpu"] not in actual_cpus or len(host_cpus-actual_cpus)<2:
            raise RuntimeError("reviewed owner CPU allowance does not retain two host CPUs")
        for name,expected in (("memory.max",spec["memory_max_bytes"]),("pids.max",spec["tasks_max"])):
            value=pathlib.Path("/sys/fs/cgroup"+self.parent_path+"/"+name).read_text().strip()
            if value!=str(expected):raise RuntimeError("root unit resource limit differs: "+name)
        os.mkdir("normal",0o755,dir_fd=self.parent)
        self.fd=os.open("normal",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.parent)
        self.node=f9(os.fstat(self.fd));self.path=self.parent_path+"/normal"
        self.procs=os.open("cgroup.procs",os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.fd)
        self.held={};self.observed=0;self.retired_observed=0;self.peak=0;self.birth=None
        self.guard()
        if self.members():raise RuntimeError("new original normal cgroup is populated")
    def guard(self):
        current=f9(os.fstat(self.fd));named=f9(os.stat("normal",dir_fd=self.parent,follow_symlinks=False))
        if current[:6]!=self.node[:6] or named[:6]!=self.node[:6]:raise RuntimeError("original normal cgroup changed")
        p=f9(os.fstat(self.parent));n=f9(os.stat("/sys/fs/cgroup"+self.parent_path,follow_symlinks=False))
        key=lambda x:x[:3]+x[4:6]
        if key(p)!=key(self.parent_node) or key(n)!=key(self.parent_node):raise RuntimeError("original system cgroup parent changed")
    def members(self):
        self.guard();f=os.open("cgroup.procs",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.fd)
        try:b=os.read(f,65537)
        finally:os.close(f)
        if len(b)>65536:raise RuntimeError("normal cgroup process roster exceeds bound")
        return sorted(set(int(x) for x in b.decode().split()))
    def observe(self):
        for key,(pid,born,pf) in list(self.held.items()):
            if pid_ready(pf):os.close(pf);del self.held[key];self.retired_observed+=1
        for pid in self.members():
            try:
                born=start_ticks(pid);key=(pid,born)
                if key in self.held:continue
                if self.birth is None or born<self.birth:raise RuntimeError("foreign older member entered the new original normal cgroup")
                pf=os.pidfd_open(pid)
                if start_ticks(pid)!=born or proc_group(pid)!=self.path:os.close(pf);raise RuntimeError("normal cgroup process identity raced")
                self.held[key]=(pid,born,pf);self.observed+=1
            except (FileNotFoundError,ProcessLookupError):continue
        self.peak=max(self.peak,len(self.held))
        return len(self.held)
    def stop(self,seconds=120):
        deadline=time.monotonic()+remain(seconds,True);term=set();killed=set();force=time.monotonic()+30
        while True:
            self.observe()
            if not self.members() and not self.held:break
            if time.monotonic()>deadline:raise RuntimeError("original normal cgroup did not retire; no unmount permitted")
            for key,(pid,born,pf) in list(self.held.items()):
                try:
                    if key not in term and not pid_ready(pf):signal.pidfd_send_signal(pf,signal.SIGTERM);term.add(key)
                    elif time.monotonic()>force and key not in killed and not pid_ready(pf):signal.pidfd_send_signal(pf,signal.SIGKILL);killed.add(key)
                except ProcessLookupError:pass
            time.sleep(.1)
        return {"term_original_members":len(term),"kill_original_members":len(killed)}
    def empty(self):
        self.observe();values={}
        f=os.open("cgroup.events",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.fd)
        try:body=os.read(f,4096).decode()
        finally:os.close(f)
        for line in body.splitlines():
            k,v=line.split();values[k]=int(v)
        if self.members() or self.held or values.get("populated")!=0:raise RuntimeError("original normal cgroup still populated")
        return {"path":self.path,"populated":0,"observed_members":self.observed,"observed_pidfds_retired":self.retired_observed,"peak_observed_live":self.peak}
    def remove_empty(self):
        result=self.empty();self.guard();os.close(self.procs);os.close(self.fd);os.rmdir("normal",dir_fd=self.parent);os.close(self.parent);return result

class ControlLines:
    def __init__(self,stream):self.fd=stream.fileno();self.buffer=bytearray();self.eof=False
    def receive(self,seconds):
        if b"\n" not in self.buffer:
            p=select.poll();p.register(self.fd,select.POLLIN|select.POLLHUP|select.POLLERR)
            if not p.poll(int(seconds*1000)):return None
            data=os.read(self.fd,65536)
            if not data:self.eof=True;raise EOFError("original owner control channel closed")
            self.buffer.extend(data)
            if len(self.buffer)>1048576:raise RuntimeError("oversized original owner control record")
        if b"\n" not in self.buffer:return None
        at=self.buffer.index(10);line=bytes(self.buffer[:at]);del self.buffer[:at+1]
        return json.loads(line)

def control_message(channel,seconds):
    until=time.monotonic()+seconds
    while time.monotonic()<until:
        value=channel.receive(min(1,max(.001,until-time.monotonic())))
        if value is not None:return value
    raise TimeoutError("original control channel deadline")

def bounded_unused(blockfd):
    if blockfd is not None:os.close(blockfd)
    run(["/usr/bin/udevadm","settle","--timeout=30"],35,cleanup=True)
    until=time.monotonic()+remain(30,True);last=None
    while time.monotonic()<until:
        last=nbd_state(NBD_NAME)
        if last["exists"] and not last["size"] and not last["pid"] and not last["holders"] and not last["slaves"]:
            return last
        time.sleep(.1)
    raise RuntimeError("original NBD did not become unused after mapper retirement and descriptor close: "+str(last))

def ordinary_path(path):
    if not isinstance(path,str):raise RuntimeError("normal path is not text")
    p=pathlib.PurePosixPath(path)
    if not path.startswith("/") or str(p)!=path or any(x in (".","..","") for x in path.split("/")[1:]):
        raise RuntimeError("normal input path is not ordinary absolute")
    return p

def strict_json(body):
    def pairs(rows):
        result={}
        for key,value in rows:
            if key in result:raise RuntimeError("duplicate original JSON member: "+key)
            result[key]=value
        return result
    def bad_number(value):raise RuntimeError("non-finite original JSON number: "+value)
    def finite_number(value):
        result=float(value)
        if not math.isfinite(result):return bad_number(value)
        return result
    return json.loads(body,object_pairs_hook=pairs,parse_constant=bad_number,parse_float=finite_number)

def ordinary_sha(value):
    return isinstance(value,str) and len(value)==64 and all(c in "0123456789abcdef" for c in value)

class ForkProcess:
    def __init__(self,pid):self.pid=pid;self.returncode=None
    def poll(self):
        if self.returncode is None:
            p,s=os.waitpid(self.pid,os.WNOHANG)
            if p:self.returncode=os.waitstatus_to_exitcode(s)
        return self.returncode
    def wait(self,timeout):
        until=time.monotonic()+timeout
        while self.poll() is None:
            if time.monotonic()>until:raise subprocess.TimeoutExpired("original normal child",timeout)
            time.sleep(.02)
        return self.returncode

def remote_wait_for_close(q,rawfd,rawdirfd,original):
    channel=ControlLines(sys.stdin.buffer);last_report=0;floor_ok=True
    while time.monotonic()<END-600:
        if q.p.poll() is not None:raise RuntimeError("original exporter retired while its normal owner is live")
        original_raw_guard(rawfd,rawdirfd,original)
        if time.monotonic()-last_report>=15:
            free=available(REMOTE_BASE);floor_ok=free>=POCKET_FLOOR
            emit("HEARTBEAT",task=TASK,free_bytes=free,floor_ok=floor_ok,raw_inode=original[:2]);last_report=time.monotonic()
        msg=channel.receive(1)
        if msg is not None:
            if msg.get("command") not in ("STOP","ABORT") or msg.get("task")!=TASK:raise RuntimeError("invalid original owner stop record")
            return msg
    raise RuntimeError("original remote owner exhausted its normal-build retirement reserve")

def remote_main(frame):
    global R,LOCAL,END,EVENTS,CLEANING
    LOCAL=False;END=time.monotonic()+frame["seconds"]
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    R={"schema":"p4-original-build-volume-remote-owner.v1","events":[],"commands":[],"success":False}
    assert os.geteuid()==0 and 60<=frame["seconds"]<=MAX_SECONDS
    assert frame["task"]==TASK and frame["raw_bytes"]==RAW_BYTES
    assert sha(pathlib.Path("/etc/machine-id").read_bytes())==frame["machine_id_sha256"]
    allowed=sorted(os.sched_getaffinity(0));assert len(allowed)>=3
    os.sched_setaffinity(0,{allowed[-1]});os.nice(15);io_idle()
    runfd=open_dir(RUN);run_initial=f9(os.fstat(runfd))
    sourcefd=globals()["_BOOT_SOURCE_FD"]
    sourceinitial=f9(os.fstat(sourcefd));sourcehash=fdhash(sourcefd)
    assert sourcehash==frame["source_sha256"]
    q=None;rawfd=None;rawdirfd=None;basefd=None;parentfd=None;sockinitial=None
    try:
        tool_set(frame["tools"])
        R["free_before"]=space()
        # This is the already allocated, exact original 560 GiB inode. No
        # second raw allocation occurs, so only its original free-space floor
        # is required; the full raw identity/geometry is checked below.
        if R["free_before"]<POCKET_FLOOR:raise RuntimeError("existing-volume owner would cross Pocket4 floor")
        if frame["original_raw"]["f9"]!=RAW_F9 or frame["original_raw"]["uuid"]!=RAW_UUID or frame["original_raw"]["superblock_sha256"]!=RAW_SUPERBLOCK_SHA:
            raise RuntimeError("actual existing raw differs from the closed original scope")
        if pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()!=frame["original_raw"]["boot_id"]:
            raise RuntimeError("original raw host boot changed")
        ver,_,_=run(["/usr/bin/dpkg-query","-W","-f="+"$"+"{Version}","qemu-utils"],30)
        if ver.decode()!=PACKAGE_VERSION:raise RuntimeError("installed package version differs")
        qf,qrec=hold("/usr/bin/qemu-nbd",frame["qemu_nbd_pin"])
        R["qemu_nbd"]=qrec
        parentfd=open_dir("/var/lib")
        basefd=os.open("droidloom-build-volumes",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parentfd)
        bs=os.fstat(basefd);ext4_fd(basefd)
        if bs.st_uid!=0 or bs.st_gid!=0 or stat.S_IMODE(bs.st_mode)!=0o700:raise RuntimeError("existing raw-volume parent changed")
        rawdirfd=os.open(TASK,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=basefd)
        ds=os.fstat(rawdirfd)
        if ds.st_uid!=0 or ds.st_gid!=0 or stat.S_IMODE(ds.st_mode)!=0o700:raise RuntimeError("existing raw directory changed")
        rawfd=os.open(RAW_NAME,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=rawdirfd)
        fcntl.flock(rawfd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        original=f9(os.fstat(rawfd))
        if original!=RAW_F9 or f9(os.stat(RAW_NAME,dir_fd=rawdirfd,follow_symlinks=False))!=RAW_F9:
            raise RuntimeError("original existing raw full identity changed")
        ext4_fd(rawfd)
        if os.fstat(rawfd).st_dev!=bs.st_dev or mount_id(rawfd)!=mount_id(basefd):raise RuntimeError("existing raw backing mount differs")
        # The prior export was retired. Fresh custody requires no other process
        # to hold this inode, as well as this original exclusive flock.
        references=[];scanned=0;scan_end=time.monotonic()+remain(30)
        for pp in pathlib.Path("/proc").iterdir():
            if not pp.name.isdigit() or int(pp.name)==os.getpid():continue
            try:
                for fp in (pp/"fd").iterdir():
                    if time.monotonic()>scan_end:raise RuntimeError("raw original-reference scan deadline")
                    try:
                        st=fp.stat();scanned+=1
                        if (st.st_dev,st.st_ino)==tuple(RAW_F9[:2]):references.append({"pid":int(pp.name),"fd":fp.name})
                    except (FileNotFoundError,ProcessLookupError):continue
            except (FileNotFoundError,ProcessLookupError):continue
        if references:raise RuntimeError("another original raw owner remains: "+str(references))
        R["raw_reference_scan"]={"other_references":references,"descriptors":scanned}
        R["raw_initial"]=original;R["raw_path"]=RAW_PATH;R["raw_bytes"]=RAW_BYTES
        R["raw_backing_mount_id"]=mount_id(rawfd)
        fsuuid=RAW_UUID;R["filesystem_uuid"]=fsuuid
        sb=superblock(rawfd)
        if sb["bytes"]!=RAW_BYTES or sb["uuid"]!=RAW_UUID or sb["superblock_sha256"]!=RAW_SUPERBLOCK_SHA or sb["state"]!=1:
            raise RuntimeError("original existing filesystem geometry/UUID/superblock changed")
        run(["/usr/sbin/e2fsck","-f","-n","/proc/self/fd/%d"%rawfd],120,pass_fds=(rawfd,))
        if f9(os.fstat(rawfd))!=RAW_F9:raise RuntimeError("read-only filesystem inspection changed the original raw")
        R["superblock_before_export"]=superblock(rawfd)
        if R["superblock_before_export"]!=sb:raise RuntimeError("raw superblock changed across read-only inspection")
        emit("reopened_original_existing_descriptor",raw_path=RAW_PATH,raw_bytes=RAW_BYTES,uuid=fsuuid,raw_f9=original)
        space();original_raw_guard(rawfd,rawdirfd,original);guards()
        qlog=os.open("qemu-server.log",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600,dir_fd=runfd)
        q=Child(["/usr/bin/qemu-nbd","--verbose","--persistent","--shared=1",
                 "--socket="+REMOTE_SOCKET,"--export-name="+EXPORT,
                 "--cache=writeback","--aio=threads","--format=raw","/proc/self/fd/%d"%rawfd],
                pass_fds=(rawfd,),stdout=qlog,stderr=qlog)
        os.close(qlog)
        waitend=time.monotonic()+remain(30)
        while not os.path.lexists(REMOTE_SOCKET):
            if q.p.poll() is not None or time.monotonic()>waitend:raise RuntimeError("server did not produce its private socket")
            time.sleep(.1)
        ss=os.lstat(REMOTE_SOCKET);assert stat.S_ISSOCK(ss.st_mode)
        sockinitial=f9(ss)
        os.chown(REMOTE_SOCKET,1000,1000,follow_symlinks=False);os.chmod(REMOTE_SOCKET,0o600,follow_symlinks=False)
        if os.lstat(REMOTE_SOCKET).st_ino!=sockinitial[1]:raise RuntimeError("new server socket replaced")
        emit("READY",raw_identity=original,raw_path=RAW_PATH,uuid=fsuuid,raw_bytes=RAW_BYTES,
             qemu_pid=q.p.pid,qemu_start_ticks=q.start,free_bytes=space())
        msg=remote_wait_for_close(q,rawfd,rawdirfd,original)
        if msg.get("command") not in ("STOP","ABORT") or msg.get("task")!=TASK:raise RuntimeError("invalid closed control command")
        q.signal(signal.SIGTERM)
        if q.wait(remain(30,True))!=0:raise RuntimeError("original server exit was not zero")
        R["commands"].append(q.rec)
        q=None
        os.fsync(rawfd);original_raw_guard(rawfd,rawdirfd,original)
        run(["/usr/sbin/e2fsck","-f","-n","/proc/self/fd/%d"%rawfd],600,pass_fds=(rawfd,),cleanup=True)
        R["superblock_after_close"]=superblock(rawfd)
        if R["superblock_after_close"]["uuid"]!=fsuuid:raise RuntimeError("post-close UUID mismatch")
        if R["superblock_after_close"]["bytes"]!=RAW_BYTES or R["superblock_after_close"]["state"]!=1:
            raise RuntimeError("post-close original filesystem is not clean or differs in geometry")
        if msg["command"]=="STOP":
            if msg.get("normal_child_retired") is not True or msg.get("original_nbd_unused") is not True:
                raise RuntimeError("normal owner stop omits complete original retirement")
            R["success"]=True
        R["raw_final"]=original_raw_guard(rawfd,rawdirfd,original)
        R["free_after"]=space()
        guards()
    except BaseException:
        R["error"]=traceback.format_exc()
    finally:
        CLEANING=True
        if q is not None:
            try:q.signal(signal.SIGTERM);q.wait(remain(30,True));R["commands"].append(q.rec)
            except BaseException:R["server_retirement_error"]=traceback.format_exc()
        if rawfd is not None:
            try:os.fsync(rawfd);R["retained_raw_f9"]=f9(os.fstat(rawfd))
            except BaseException:R["raw_fsync_error"]=traceback.format_exc()
            os.close(rawfd)
        for fd in (rawdirfd,basefd,parentfd):
            if fd is not None:os.close(fd)
        try:
            if fdhash(sourcefd)!=sourcehash or f9(os.fstat(sourcefd))!=sourceinitial:raise RuntimeError("original worker source changed")
            guards();R["input_bookends_equal"]=True
        except BaseException:R["bookend_error"]=traceback.format_exc();R["success"]=False
        for rec,fd in HELD:os.close(fd)
        R["all_original_children_retired"]=all(c.closed for c in CHILDREN)
        if not R["all_original_children_retired"]:R["success"]=False
        b=json_bytes(R);rf=os.open("REMOTE-RESULT.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600,dir_fd=runfd)
        exact_write(rf,b);os.fsync(rf);os.close(rf);os.close(runfd)
        wire=json.dumps({"event":"FINAL","result":R,"result_sha256":sha(b),"result_bytes":len(b)})
        wire_ok=len(wire.encode("utf-8"))+1<=900*1024
        if not wire_ok:
            wire=json.dumps({"event":"FINAL","result":{"success":False,"all_original_children_retired":R["all_original_children_retired"],"error":"complete original FINAL exceeds900KiB; full original remote RESULT is retained"},
                             "full_result_path":RUN+"/REMOTE-RESULT.json","full_result_sha256":sha(b),"full_result_bytes":len(b),"original_success_observed":R["success"],"full_wire_bytes":len(wire.encode("utf-8"))+1})
        print(wire,flush=True)
    return 0 if R["success"] and wire_ok else 1

class NormalChild(Child):
    def __init__(self,args,programfd,spec,group,stdout,stderr,*,uid,cwd,inherited):
        need(uid == 1000 and cwd == spec["workspace_path"], "fixed current full producer role/path")
        self.argv=args;gate_r,gate_w=os.pipe2(os.O_CLOEXEC);report_r,report_w=os.pipe2(os.O_CLOEXEC)
        env=dict(spec["environment"])
        if uid==0:env.update(HOME="/root",USER="root",LOGNAME="root")
        pid=os.fork()
        if pid==0:
            try:
                os.close(gate_w);os.close(report_r)
                if os.read(gate_r,1)!=b"G":raise RuntimeError("original parent did not admit child identity")
                os.setsid();exact_write(group.procs,str(os.getpid()).encode())
                if proc_group(os.getpid())!=group.path:raise RuntimeError("normal child lost original cgroup")
                os.close(group.procs);os.sched_setaffinity(0,set(spec["build_cpus"]))
                if resource.getrlimit(resource.RLIMIT_NOFILE)!=(1048576,1048576):
                    raise RuntimeError("normal child lost the original finite descriptor budget")
                os.setgroups([]);os.setresgid(uid,uid,uid);os.setresuid(uid,uid,uid)
                os.chdir(cwd);null=os.open("/dev/null",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
                os.dup2(null,0);os.close(null);os.dup2(stdout,1);os.dup2(stderr,2)
                exact_write(report_w,b'{"stage":"READY"}\n')
                if os.read(gate_r,1)!=b"X":raise RuntimeError("original parent did not admit namespace/privilege state")
                os.close(gate_r);os.set_inheritable(programfd,True)
                for fd in inherited:os.set_inheritable(fd,True)
                os.execve("/proc/self/fd/%d"%programfd,args,env)
            except BaseException as error:
                try:exact_write(report_w,(json.dumps({"stage":"ERROR","error":str(error)[:2048]})+"\n").encode())
                except BaseException:pass
                os._exit(126)
        os.close(gate_r);os.close(report_w);self.p=ForkProcess(pid);registered=False
        try:
            # The child cannot join its cgroup or execute until this original
            # pidfd/start identity is retained by the parent and its group.
            self.pidfd=os.pidfd_open(pid);self.start=start_ticks(pid);group.birth=self.start
            self.rec={"argv":args,"pid":pid,"start_ticks":self.start,"started":time.monotonic()}
            self.closed=False;CHILDREN.append(self);group.original_child=self;registered=True
            exact_write(gate_w,b"G");data=bytearray();until=time.monotonic()+remain(30)
            while b"\n" not in data:
                if time.monotonic()>until:raise TimeoutError("original normal child preparation handshake")
                poll=select.poll();poll.register(report_r,select.POLLIN|select.POLLHUP)
                if not poll.poll(100):continue
                block=os.read(report_r,4096)
                if not block:raise RuntimeError("normal child closed before original READY")
                data.extend(block)
                if len(data)>4096:raise RuntimeError("oversized normal child preparation report")
            if json.loads(data)!={"stage":"READY"}:raise RuntimeError("normal child pre-exec failed: "+data.decode())
            ns=os.readlink("/proc/%d/ns/mnt"%pid);status=pathlib.Path("/proc/%d/status"%pid).read_text()
            if ns!=os.readlink("/proc/self/ns/mnt") or proc_group(pid)!=group.path or start_ticks(pid)!=self.start:
                raise RuntimeError("original normal child lost its mount namespace/cgroup identity")
            for field in ("Uid:","Gid:"):
                values=next(x for x in status.splitlines() if x.startswith(field)).split()[1:]
                if list(map(int,values))!=[uid]*4:raise RuntimeError("normal child privilege drop differs")
            self.rec["pre_exec_original_namespace"]=ns;self.rec["pre_exec_uid_gid"]=[uid,uid]
            group.observe();exact_write(gate_w,b"X");os.close(gate_w);gate_w=None
            # CLOEXEC of the original report descriptor proves exec completed;
            # an exec failure emits ERROR before exiting and remains retained.
            data=bytearray();until=time.monotonic()+remain(30)
            while True:
                if time.monotonic()>until:raise TimeoutError("original normal ELF exec handshake")
                poll=select.poll();poll.register(report_r,select.POLLIN|select.POLLHUP)
                if not poll.poll(100):continue
                block=os.read(report_r,4096)
                if not block:break
                data.extend(block)
                if len(data)>4096:raise RuntimeError("oversized original normal exec report")
            if data:raise RuntimeError("original normal ELF exec failed: "+data.decode())
        finally:
            if gate_w is not None:os.close(gate_w)
            os.close(report_r)
            if not registered:
                # No G was sent: this direct child cannot join/mutate/exec.
                # Closing its original gate releases it only to exit126.
                code=self.p.wait(30)
                pf=getattr(self,"pidfd",None)
                if pf is not None:
                    if not pid_ready(pf):raise RuntimeError("unadmitted fork pidfd is not retired")
                    os.close(pf)
                R["unadmitted_normal_fork_retired"]={"pid":pid,"exit_code":code,"first_gate_never_released":True,"original_waitpid_completed":True}

VOLUME_FD = None

VOLUME_NODE = None

VOLUME_MOUNT_ID = None

ROUTE = None

def need(value, message):
    if not value:
        raise RuntimeError(message)

def f5(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid]

def full_body(fd, maximum):
    before = f9(os.fstat(fd))
    need(stat.S_ISREG(before[2]) and 0 <= before[6] <= maximum,
         "bounded original regular body differs")
    pieces = []
    at = 0
    while at < before[6]:
        remain(30, True)
        block = os.pread(fd, min(1024**2, before[6] - at), at)
        need(block, "original body shortened")
        pieces.append(block)
        at += len(block)
    need(not os.pread(fd, 1, at) and before == f9(os.fstat(fd)),
         "original body changed during complete read")
    return b"".join(pieces)

class OriginalFixedRoute:
    """Root keeps original public files; private identity is O_PATH only.

    The only caller remains sudo -u qq /usr/bin/ssh pocket4. This comparison
    comes from the actual r3 route, not from an alternative endpoint/config.
    """
    def __init__(self, expected):
        self.expected = expected
        self.private = []
        self.aliases = []
        self.parents = []
        self.config = None
        seen = set()
        for row in expected["inputs"]:
            for path in (row["path"], row["canonical"]):
                current = pathlib.Path(path).parent
                for directory in [*reversed(current.parents), current]:
                    if str(directory) in seen:
                        continue
                    seen.add(str(directory))
                    requested = str(directory)
                    canonical = os.path.realpath(requested)
                    if canonical != requested:
                        need(requested == "/bin" and canonical == "/usr/bin",
                             "unexpected original route parent alias")
                        alias = os.open(requested, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
                        alias_node = f9(os.fstat(alias))
                        link = os.readlink(requested)
                        self.aliases.append((requested, alias, alias_node, link))
                        need(stat.S_ISLNK(alias_node[2]) and alias_node[3:6] == [1, 0, 0]
                             and link == "usr/bin"
                             and alias_node == f9(os.stat(requested, follow_symlinks=False))
                             and os.path.realpath(requested) == canonical,
                             "original /bin parent alias changed")
                    fd = open_dir(canonical)
                    node = f5(os.fstat(fd))
                    need(node[3] in (0, 1000) and not node[2] & 0o022,
                         "original route parent is foreign or writable")
                    self.parents.append((canonical, fd, node))
            alias = os.open(row["path"], os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
            alias_node = f9(os.fstat(alias))
            self.aliases.append((row["path"], alias, alias_node,
                                 os.readlink(row["path"]) if stat.S_ISLNK(alias_node[2]) else None))
            need(os.path.realpath(row["path"]) == row["canonical"],
                 "actual fixed SSH route canonical path changed")
            if row["body_read"]:
                need(row["body_hashed"] and ordinary_sha(row["sha256"]),
                     "public route body pin missing")
                hold(row["path"], {"path": row["path"], "resolved": row["canonical"],
                                   "f9": row["f9"], "sha256": row["sha256"]})
            else:
                need(row["path"] == PRIVATE_IDENTITY and row["canonical"] == PRIVATE_IDENTITY
                     and row["body_hashed"] is False and row["sha256"] is None
                     and alias_node == row["f9"]
                     and alias_node[2:6] == [stat.S_IFREG | 0o600, 1, 1000, 1000],
                     "original private identity metadata differs")
                self.private.append((alias, row))
        need(len(self.private) == 1, "one original metadata-only private identity required")
        self.config = open_dir("/etc/ssh/ssh_config.d")
        self.config_f5 = f5(os.fstat(self.config))
        self.guard()

    def guard(self):
        for name, fd, node in self.parents:
            need(f5(os.fstat(fd)) == node == f5(os.stat(name, follow_symlinks=False)),
                 "original SSH route parent FD/name changed")
        for name, fd, node, link in self.aliases:
            need(f9(os.fstat(fd)) == node == f9(os.stat(name, follow_symlinks=False))
                 and (os.readlink(name) if stat.S_ISLNK(node[2]) else None) == link,
                 "original route alias or private O_PATH changed")
        for path in self.expected["absent_adjuncts"]:
            need(not os.path.lexists(path), "originally absent SSH adjunct appeared")
        need(f5(os.fstat(self.config)) == self.config_f5
             == f5(os.stat("/etc/ssh/ssh_config.d", follow_symlinks=False))
             and sorted(os.listdir(self.config)) == self.expected["config_directory_names"],
             "original SSH configuration directory changed")
        guards()

    def close(self):
        for _, fd, _, _ in self.aliases:
            os.close(fd)
        for _, fd, _ in self.parents:
            os.close(fd)
        if self.config is not None:
            os.close(self.config)

def volume_guard():
    need(VOLUME_FD is not None and f5(os.fstat(VOLUME_FD)) == VOLUME_NODE
         == f5(os.stat(MOUNT, follow_symlinks=False))
         and mount_id(VOLUME_FD) == VOLUME_MOUNT_ID,
         "original private volume mount FD/name changed")
    rows = mounted_here()
    need(len(rows) == 1 and int(rows[0][0]) == VOLUME_MOUNT_ID
         and rows[0][2] == "43:15" and rows[0][rows[0].index("-") + 1] == "ext4"
         and "rw" in rows[0][5].split(","), "original private writable ext4 mount differs")

def long_resources():
    local_free = space()
    volume_guard()
    if FULL_BINDING is not None and not FULL_BINDING.closed:
        FULL_BINDING.guard()
    v = os.fstatvfs(VOLUME_FD)
    free = v.f_frsize * v.f_bavail
    need(free >= BUILD_DISK_FLOOR, "original writable build volume below128GiB")
    memory = dict((a, int(b.split()[0]) * 1024) for a, b in
                  (line.split(":", 1) for line in pathlib.Path("/proc/meminfo").read_text().splitlines()))
    need(memory["MemAvailable"] >= MEMORY_FLOOR, "host available memory below16GiB")
    if ROUTE is not None:
        ROUTE.guard()
    return {"local_free_bytes": local_free, "original_volume_free_bytes": free,
            "original_volume_mount_id": VOLUME_MOUNT_ID,
            "available_memory_bytes": memory["MemAvailable"]}

def sealed_output(path, maximum, require_single=True):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOATIME)
    try:
        node = f9(os.fstat(fd))
        need(stat.S_ISREG(node[2]) and (node[3] == 1 if require_single else node[3] > 0)
             and node[4] in (0, 1000, 65000) and not node[2] & 0o022,
             "original retired output protection differs: " + str(path))
        body = full_body(fd, maximum)
        need(node == f9(os.fstat(fd)) == f9(os.stat(path, follow_symlinks=False)),
             "original retired output FD/name changed")
        pin = {"path": str(path), "resolved": str(path), "f9": node, "sha256": sha(body)}
        HELD.append((pin, fd))
        return body, pin
    except BaseException:
        os.close(fd)
        raise

def save_private_output(output, name, body):
    need("/" not in name and name not in ("", ".", ".."), "private output basename")
    fd = os.open(output / name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        exact_write(fd, body)
        os.fchown(fd, 1000, 1000)
        os.fchmod(fd, 0o400)
        os.fsync(fd)
        node = f9(os.fstat(fd))
        need(node == f9(os.stat(output / name, follow_symlinks=False))
             and full_body(fd, len(body)) == body, "new private output did not retain exact body")
        return {"path": str(output / name), "f9": node, "bytes": len(body), "sha256": sha(body)}
    finally:
        os.close(fd)

def private_stage(stage, spec, args, programfd, uid, cwd, inherited, seconds, ssh, channel, output):
    global NORMAL_RETIRED, CLEANING
    need(stage == "FULL_NORMAL" and uid == 1000, "one current full producer stage")
    group = OwnedNormalGroup(spec)
    NORMAL_RETIRED = False
    CLEANING = False
    child = None
    result = {"stage": stage, "success": False, "seconds": seconds, "uid": uid}
    R.setdefault("private_stages", []).append(result)
    logfds = []
    try:
        for name in (stage + "-STDOUT.log", stage + "-STDERR.log"):
            fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            os.fchown(fd, 1000, 1000)
            logfds.append(fd)
        long_resources()
        guards()
        need(END - time.monotonic() >= seconds + 120 + RETIREMENT_RESERVE,
             "preparation consumed fixed private stage retirement reserve")
        child = NormalChild(args, programfd, spec, group, logfds[0], logfds[1],
                            uid=uid, cwd=cwd, inherited=inherited)
        result["original_child"] = child.rec
        emit("PRIVATE_STAGE_STARTED", stage=stage, pid=child.p.pid,
             start_ticks=child.start, argv=args, uid=uid)
        last_remote = time.monotonic()
        deadline = min(child.rec["started"] + seconds + 120, END - RETIREMENT_RESERVE)
        last_report = 0
        while child.p.poll() is None:
            group.observe()
            need(time.monotonic() < deadline, "private original stage deadline exceeded")
            need(ssh.p.poll() is None, "original exporter SSH retired during private stage")
            msg = channel.receive(1)
            if msg is not None:
                need(msg.get("event") == "HEARTBEAT" and msg.get("task") == TASK,
                     "unexpected original exporter heartbeat")
                last_remote = time.monotonic()
                result["last_remote_heartbeat"] = msg
                need(msg.get("floor_ok") is True, "original backing-volume free floor")
            need(time.monotonic() - last_remote <= 90, "original exporter heartbeat expired")
            need(all(os.fstat(fd).st_size <= BUILD_LOG_LIMIT for fd in logfds),
                 "private stage log bound")
            if time.monotonic() - last_report >= 15:
                metrics = long_resources()
                emit("NORMAL_PROGRESS", stage=stage, pid=child.p.pid,
                     elapsed=time.monotonic() - child.rec["started"], **metrics)
                last_report = time.monotonic()
        result["exit_code"] = child.wait(remain(30, True))
        R["commands"].append(child.rec)
        child = None
        result["cgroup_retirement"] = group.empty()
        result["success"] = result["exit_code"] == 0
    except BaseException:
        result["error"] = traceback.format_exc()
    finally:
        CLEANING = True
        original = getattr(group, "original_child", None)
        if original is not None:
            result["original_child"] = original.rec
        if child is None:
            pending = original
            if pending is not None and not pending.closed:
                child = pending
        if child is not None or group.members():
            result["cancellation"] = group.stop()
            if child is not None:
                child.signal(signal.SIGTERM)
                result["exit_code"] = child.wait(remain(30, True))
                R["commands"].append(child.rec)
                child = None
        result["cgroup_retirement"] = group.remove_empty()
        NORMAL_RETIRED = True
        for fd in logfds:
            os.fsync(fd)
            os.close(fd)
        result["logs"] = []
        for name in (stage + "-STDOUT.log", stage + "-STDERR.log"):
            if os.path.exists(output / name):
                _, pin = sealed_output(output / name, BUILD_LOG_LIMIT)
                result["logs"].append(pin)
        emit("PRIVATE_STAGE_RETIRED", stage=stage, success=result["success"],
             exit_code=result.get("exit_code"), cgroup=result["cgroup_retirement"])
    return result

BOOTSTRAP=r'''
import os,sys,hashlib,pathlib
n=int(sys.argv[1]);want=sys.argv[2];task=sys.argv[3];peer=sys.argv[4]
assert 1<n<262144 and len(want)==64 and task=='p4-workspace-volume-boot-f39d-20261205-r11'
assert os.geteuid()==0 and hashlib.sha256(pathlib.Path("/etc/machine-id").read_bytes()).hexdigest()==peer
b=sys.stdin.buffer.read(n);assert len(b)==n and hashlib.sha256(b).hexdigest()==want
parent=os.open("/run",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
os.mkdir(task,0o711,dir_fd=parent)
d=os.open(task,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
os.fchmod(d,0o711)
os.mkdir("sockets",0o700,dir_fd=d)
sd=os.open("sockets",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=d)
os.fchown(sd,1000,1000);os.fchmod(sd,0o700);os.close(sd)
f=os.open("worker.py",os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)
at=0
while at<len(b):at+=os.write(f,b[at:])
os.fsync(f);os.fsync(d);os.close(d);os.close(parent)
os.lseek(f,0,0);assert hashlib.sha256(os.read(f,len(b)+1)).hexdigest()==want
sys.argv=["/proc/self/fd/%d"%f,"--remote"]
exec(compile(b,sys.argv[0],"exec"),{"__name__":"__main__","__file__":sys.argv[0],"_BOOT_SOURCE_FD":f})
'''


# BEGIN storage_child_birth.py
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

# END storage_child_birth.py


# BEGIN native22_mount_effect.py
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

# END native22_mount_effect.py


# BEGIN native22_private_bind.py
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

# END native22_private_bind.py


# BEGIN outer_volume_lifecycle.py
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

# END outer_volume_lifecycle.py


# BEGIN full_producer_stage.py
"""One current maintained full producer inside the admitted storage owner.

No saved build result constructs normal product authority. The actual updater
must perform its entire typed build and same-invocation publication itself.
"""

FULL_BINDING = None


def build_argv(spec):
    flags = [
        ("--aosp", spec["aosp"]),
        ("--engine", spec["engine"]),
        ("--work", spec["work"]),
        ("--out", spec["out"]),
        ("--linux-board", spec["linux_board"]),
        ("--rust-toolchain", spec["rust_toolchain"]),
        ("--ubuntu-apparmor-archive", spec["ubuntu_apparmor_archive"]),
    ]
    need(all(isinstance(value, str) and value.startswith("/") and "\0" not in value
             for _, value in flags), "full build requires every real admitted input path")
    argv = [spec["producer"]["path"], "--source", spec["repository"],
            "-j", str(spec["jobs"]), "complete-android17-r2-build"]
    for flag, value in flags:
        argv.extend([flag, value])
    for flag, field in (("--working-communication-fixtures", "working_communication_fixtures"),
                        ("--working-readonly-fixtures", "working_readonly_fixtures")):
        value = spec[field]
        if value is not None:
            need(isinstance(value, str) and value.startswith("/") and "\0" not in value,
                 "optional fixture must be a real admitted absolute path")
            argv.extend([flag, value])
    need(spec["publish_pocket4"] is True, "same-owner publication must be selected before the build")
    argv.append("--publish-pocket4")
    return argv


def admit_build(spec):
    need(spec["schema"] == "p4.current-full-normal-existing-volume-build.v1",
         "full producer specification schema differs")
    need(spec["inputs_ready"] is True and spec["pending_inputs"] == [],
         "WebView originals, resource budget or exact build pins remain pending")
    need(spec["source_head"] == SOURCE_HEAD and spec["source_tree"] == SOURCE_TREE
         and spec["package_release"] == PACKAGE_RELEASE,
         "full producer source/release is not the reviewed current checkpoint")
    need(spec["normal_seconds"] == 86400 and spec["nofile"] == 1048576
         and spec["free_floor_bytes"] == 128 * 1024**3,
         "original full-producer deadline/descriptor/floor differs")
    need(spec["workspace_path"] == MOUNT + "/" + spec["workspace_name"]
         and spec["work"] == spec["workspace_path"] + "/work"
         and spec["out"] == spec["workspace_path"] + "/out"
         and spec["tmp"] == spec["workspace_path"] + "/tmp",
         "full work/out/tmp are not the original fresh same-volume names")
    cpus = set(spec["unit_cpus"])
    need(cpus and set(spec["build_cpus"]) < cpus
         and spec["controller_cpu"] in cpus - set(spec["build_cpus"])
         and len(cpu_list(pathlib.Path("/sys/fs/cgroup/cpuset.cpus.effective").read_text()) - cpus) >= 2
         and type(spec["jobs"]) is int and 0 < spec["jobs"] <= max(1, len(spec["build_cpus"]) - 2),
         "full producer CPU budget does not preserve its controller and host allowance")
    need(spec["memory_max_bytes"] >= 32 * 1024**3 and spec["tasks_max"] >= 4096,
         "full producer resource plan is absent or below the reviewed base owner")
    need(len(spec["native22_original_inputs"]) == 52
         and len({pin["path"] for pin in spec["native22_original_inputs"]}) == 52,
         "complete original native22 lock roster required")
    for pin in spec["native22_original_inputs"]:
        need(all(path != NATIVE22_WORK_BASE and not path.startswith(NATIVE22_WORK_BASE + "/")
                 for path in (pin["path"], pin["resolved"])),
             "native22 input would be hidden by the proposed private bind")
    roles = spec["closed_public_inputs"]
    expected_roles = {
        "ubuntu_apparmor", "linux_board",
        "webview_recipe", "current_producer_receipt"}
    expected_paths = {"ubuntu_apparmor": spec["ubuntu_apparmor_archive"],
                      "linux_board": spec["linux_board"],
                      "webview_recipe": spec["repository"]
                          + "/android/production-android17-r2/webview-provider/SOURCE.json"}
    for role, field in (("communication_fixtures", "working_communication_fixtures"),
                        ("readonly_fixtures", "working_readonly_fixtures")):
        if spec[field] is not None:
            expected_roles.add(role)
            need(any(row["role"] == role and row["pin"]["path"] == spec[field] for row in roles),
                 "optional CLI fixture does not match its captured original pin")
    need({row["role"] for row in roles} == expected_roles and len(roles) == len(expected_roles),
        "full producer input roles differ from the reviewed fixed set")
    for row in roles:
        if row["role"] in expected_paths:
            need(row["pin"]["path"] == expected_paths[row["role"]],
                 "captured original file does not match its actual typed CLI/recipe input")
        fd, _ = hold(row["pin"]["path"], row["pin"])
        if row["role"] == "current_producer_receipt":
            receipt = strict_json(full_body(fd, 1024**2))
            need(receipt["schema"] == "p4.normal-producer-only-build-result.v1"
                 and receipt["head"] == SOURCE_HEAD and receipt["tree"] == SOURCE_TREE
                 and receipt["package_release"] == PACKAGE_RELEASE
                 and receipt["build_success"] is True and receipt["exit_code"] == 0
                 and receipt["source_clean_after"] is True and receipt["source_head_unchanged"] is True
                 and receipt["producer"]["sha256"] == spec["producer"]["sha256"] == PRODUCER_SHA
                 and receipt["producer"]["bytes"] == spec["producer"]["f9"][6],
                 "compiled current producer/source checkpoint comparison differs")
    need(len(spec["webview_originals"]) == 10
         and len({row["path"] for row in spec["webview_originals"]}) == 10,
         "ten real same-generation WebView originals are required")
    for row in spec["webview_originals"]:
        hold(row["path"], row)
    # The helper is a separate exact current root inode; it is not replaced here.
    helperfd, helper = hold(spec["native22_helper"]["path"], spec["native22_helper"])
    need(helper["sha256"] == spec["producer"]["sha256"]
         and helper["f9"][3:6] == [1, 0, 0]
         and helper["f9"][2] == stat.S_IFREG | 0o755,
         "current producer and canonical root helper are not one exact generation")
    programfd, program = hold(spec["producer"]["path"], spec["producer"])
    need(program["f9"][3:6] == [1, 1000, 1000]
         and program["f9"][2] == stat.S_IFREG | 0o500
         and os.pread(programfd, 6, 0) == b"\x7fELF\x02\x01",
         "actual current producer ELF custody differs")
    need(build_argv(spec) == spec["argv"], "full producer argv differs from fixed typed inputs")
    need(spec["environment"]["TMPDIR"] == spec["tmp"]
         and spec["environment"]["HOME"] == "/home/qq"
         and set(spec["environment"]) <= {
             "PATH", "LANG", "LC_ALL", "HOME", "USER", "LOGNAME", "TMPDIR",
             "RUSTC", "RUSTDOC", "RUSTFLAGS", "DROIDLOOM_GUARDIAN_IMAGE_PATH",
             "DROIDLOOM_GUARDIAN_IMAGE_BYTES", "DROIDLOOM_GUARDIAN_IMAGE_SHA256",
             "DROIDLOOM_GUARDIAN_IMAGE_F9"},
         "producer environment introduces an unreviewed output or code route")
    return programfd


def current_source_guard(spec):
    prefix = ["/usr/bin/sudo", "-n", "-H", "-u", "qq", "--",
              "/usr/bin/git", "--no-optional-locks", "-C", spec["repository"]]
    original, _, _ = run(prefix + ["rev-parse", "HEAD", "HEAD^{tree}"], 30)
    observed = original.decode().splitlines()
    dirty, _, _ = run(prefix + ["status", "--porcelain=v1", "--untracked-files=all"], 30)
    need(observed == [SOURCE_HEAD, SOURCE_TREE] and dirty == b"",
         "current producer source is not the exact reviewed clean checkpoint")
    return {"head": observed[0], "tree": observed[1], "clean": True}


def admit_predecessor(inputs):
    fd, pin = hold(inputs["completed_predecessor"]["path"], inputs["completed_predecessor"])
    prior = strict_json(full_body(fd, 4 * 1024**2))
    need(prior["schema"] == "p4-private-mm-original-existing-volume-owner.v1"
         and prior["success"] is True
         and prior["known_remaining_children"] == [] and prior["final_mount_rows"] == []
         and prior["input_bookends_equal"] is True
         and prior["original_route_bookends_equal"] is True
         and prior["introduced_nbd_module_removed"] is True
         and prior["nbd_after_descriptor_close"]["pid"] is None
         and prior["nbd_after_descriptor_close"]["size"] == 0,
         "last actual storage owner did not completely retire")
    need(all(row["pidfd_retired"] and row["process_group_retired"]
             for row in prior["commands"])
         and all(stage["cgroup_retirement"]["populated"] == 0
                 and stage["cgroup_retirement"]["observed_members"]
                     == stage["cgroup_retirement"]["observed_pidfds_retired"]
                 for stage in prior["private_stages"]),
         "last actual storage owner has an unretired command or original helper")
    retired = prior["remote_final"]["result"]
    need(retired["success"] is True and retired["all_original_children_retired"] is True
         and retired["input_bookends_equal"] is True
         and retired["raw_final"] == retired["retained_raw_f9"] == inputs["original_raw"]["f9"]
         and retired["superblock_after_close"]["superblock_sha256"]
             == inputs["original_raw"]["superblock_sha256"]
         and retired["superblock_after_close"]["state"] == 1
         and all(row["pidfd_retired"] and row["process_group_retired"]
                 for row in retired["commands"]),
         "last actual raw epoch does not match the exact retained clean inode")
    need(inputs["original_raw"]["f9"] == RAW_F9
         and inputs["original_raw"]["superblock_sha256"] == RAW_SUPERBLOCK_SHA,
         "fresh raw pins differ from the compiled candidate")
    R["completed_storage_predecessor"] = pin
    R["historical_result_used_as_normal_authority"] = False


def probe_native22_sudo_view(spec, binding):
    """Same user and sudo privilege route, before any full producer is born."""
    script = (
        "import os,json,stat,resource; p=" + repr(NATIVE22_WORK_BASE) + "; "
        "f=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);s=os.fstat(f);"
        "print(json.dumps({'uid':os.geteuid(),'namespace':os.readlink('/proc/self/ns/mnt'),"
        "'f5':[s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid],"
        "'names':os.listdir(f),'nofile':list(resource.getrlimit(resource.RLIMIT_NOFILE))}));"
        "os.close(f)"
    )
    python = next(pin["path"] for pin, _ in HELD if pin["resolved"] == PYTHON_PATH)
    # sudo -u qq would restore supplementary groups and could produce a false
    # positive. These are the actual NormalChild credential/cwd/affinity steps.
    drop = (
        "import os,sys,json,resource;"
        "os.sched_setaffinity(0,set(json.loads(sys.argv[1])));"
        "assert resource.getrlimit(resource.RLIMIT_NOFILE)==(1048576,1048576);"
        "os.setgroups([]);os.setresgid(1000,1000,1000);os.setresuid(1000,1000,1000);"
        "os.chdir(sys.argv[2]);"
        "assert os.geteuid()==1000 and os.getegid()==1000 and os.getgroups()==[];"
        "os.execve('/usr/bin/sudo',['/usr/bin/sudo','-n','--',sys.argv[3],"
        "'-I','-S','-B','-c',sys.argv[4]],json.loads(sys.argv[5]))"
    )
    body, _, _ = run([python, "-I", "-S", "-B", "-c", drop,
                      json.dumps(spec["build_cpus"]), spec["workspace_path"],
                      PYTHON_PATH, script, json.dumps(spec["environment"])], 30)
    actual = strict_json(body)
    need(actual["uid"] == 0 and actual["namespace"] == os.readlink("/proc/self/ns/mnt")
         and actual["f5"] == binding.backing_identity and actual["names"] == []
         and actual["nofile"] == [spec["nofile"], spec["nofile"]],
         "real sudo helper route lost the private original WORK_BASE or FD budget")
    binding.guard()
    return actual


def normal_build(spec, programfd, mountfd, ssh, channel, output):
    global CLEANING, FULL_BINDING
    volume_guard()
    old_names = sorted(os.listdir(mountfd))
    names = [spec["workspace_name"], spec["native22_fresh_name"]]
    need(len(old_names) <= 512 and len(set(names)) == 2
         and all(name not in old_names for name in names), "full run names are not fresh")
    old_nodes = {name: f9(os.stat(name, dir_fd=mountfd, follow_symlinks=False)) for name in old_names}
    workfd = tmpfd = None
    binding = Native22WorkBaseBinding(mountfd, spec)
    result = {"success": False, "normal_producer_spawned": False,
              "production_runtime_qualified": False, "reboot": False,
              "unbound_fixture_roles": [role for role, field in (
                  ("communication", "working_communication_fixtures"),
                  ("readonly_accounts", "working_readonly_fixtures")) if spec[field] is None],
              "new_names": [], "old_volume_children": old_nodes}
    R["normal_build"] = result
    first_stage = len(R.get("private_stages", []))
    try:
        workfd, worknode = new_dir(mountfd, spec["workspace_name"], mode=0o700, uid=1000, gid=1000)
        result["new_names"].append(spec["workspace_name"])
        tmpfd, _ = new_dir(workfd, "tmp", mode=0o700, uid=1000, gid=1000)
        need(not os.path.lexists(spec["work"]) and not os.path.lexists(spec["out"]),
             "full producer must create its own fresh independent work and output directories")
        # Binding and the privilege-route check both precede the sole producer birth.
        FULL_BINDING = binding
        result["native22_bind"] = binding.install()
        result["same_route_sudo_view"] = probe_native22_sudo_view(spec, binding)
        result["normal_producer_spawned"] = None
        stage = private_stage("FULL_NORMAL", spec, spec["argv"], programfd, 1000,
                              spec["workspace_path"], (), spec["normal_seconds"],
                              ssh, channel, output)
        result["normal_producer_spawned"] = "original_child" in stage
        result["stage"] = stage
        need(stage["success"] and stage["exit_code"] == 0,
             "original full normal producer did not complete its same-owner publication")
        # These are comparisons of the just-retired real child, never input authority.
        body, route_pin = copy_volume_report(pathlib.Path(spec["out"]) /
            "droidloom-complete-release-route.json", 64 * 1024**2, output, "FULL-NORMAL-ROUTE.json")
        route = strict_json(body)
        need(route["schema"] == "droidloom-complete-original-normal-route-v1"
             and route["original_source_restored"] is True
             and route["private_projection_retired"] is True
             and route["production_runtime_qualified"] is False,
             "actual normal source/secret retirement comparison differs")
        _, publication_pin = copy_volume_report(pathlib.Path(spec["out"]) /
            "normal-physical-publication/publication-result.json", 64 * 1024**2,
            output, "FULL-NORMAL-PUBLICATION.json")
        result["source_after"] = current_source_guard(spec)
        result.update(success=True, original_route_result=route_pin,
                      original_publication_result=publication_pin)
    finally:
        CLEANING = True
        # The wrapper may not unmount/disconnect the backing volume while this
        # bind survives. A failed retirement leaves NATIVE22_BIND_RETIRED false.
        errors = []
        stages = R.get("private_stages", [])[first_stage:]
        if stages:
            if len(stages) != 1 or stages[0]["stage"] != "FULL_NORMAL":
                errors.append("unexpected additional full producer stage")
            result["normal_producer_spawned"] = any("original_child" in stage for stage in stages)
        try:
            result["native22_bind_retirement"] = binding.retire()
        except BaseException:
            errors.append(traceback.format_exc())
            result["native22_bind_retirement"] = binding.record
        # install can fail after it created the fresh backing directory. It
        # remains an admitted new output, not an unexplained root mutation.
        if "backing_path" in binding.record:
            result["new_names"].append(spec["native22_fresh_name"])
        if binding.closed:
            FULL_BINDING = None
        for fd in (tmpfd, workfd):
            if fd is not None:
                try:
                    if fd == workfd:
                        inode_guard(spec["workspace_path"], workfd, worknode)
                except BaseException:
                    errors.append(traceback.format_exc())
                finally:
                    os.close(fd)
        try:
            for name, node in old_nodes.items():
                need(f9(os.stat(name, dir_fd=mountfd, follow_symlinks=False)) == node,
                     "previous original volume child changed: " + name)
            need(sorted(os.listdir(mountfd)) == sorted(old_names + result["new_names"]),
                 "full run changed an unadmitted volume-root name")
            result["old_volume_children_unchanged"] = True
        except BaseException:
            errors.append(traceback.format_exc())
        CLEANING = False
        if errors:
            result["success"] = False
            result["retirement_errors"] = errors
            raise RuntimeError("full producer retirement/comparison failed; see original phase records")
    return result


def copy_volume_report(path, maximum, output, name):
    """Copy exact small post-exit evidence; hold no output FD across umount."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOATIME)
    try:
        node = f9(os.fstat(fd))
        need(stat.S_ISREG(node[2]) and node[3] == 1 and node[4] in (0, 1000, 65000)
             and not node[2] & 0o022, "retired full-product report custody differs")
        body = full_body(fd, maximum)
        need(node == f9(os.fstat(fd)) == f9(os.stat(path, follow_symlinks=False)),
             "retired full-product report changed")
        original = {"path": str(path), "f9": node, "bytes": len(body), "sha256": sha(body)}
        copy = save_private_output(output, name, body)
        need(copy["sha256"] == original["sha256"] and copy["bytes"] == original["bytes"],
             "exact retired report copy differs")
        return body, {"original": original, "audit_copy": copy,
                      "used_as_normal_authority": False}
    finally:
        os.close(fd)

# END full_producer_stage.py

def main(auth_path,auth_sha):
    global R,LOCAL,END,EVENTS,CLEANING,VOLUME_FD,VOLUME_NODE,VOLUME_MOUNT_ID,ROUTE,OUTER_VOLUME,ORIGINAL_DISCONNECT
    LOCAL=True;END=time.monotonic()+MAX_SECONDS
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    assert os.geteuid()==0
    os.nice(15);io_idle()
    af=os.open(auth_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    ast=os.fstat(af);ab=os.read(af,65537)
    assert stat.S_ISREG(ast.st_mode) and ast.st_uid==0 and ast.st_nlink==1 and stat.S_IMODE(ast.st_mode)==0o600
    assert len(ab)<65537 and sha(ab)==auth_sha and f9(os.fstat(af))==f9(ast)
    A=json.loads(ab)
    need(A["schema"]=="p4-current-full-normal-existing-volume-authorization.v1" and A["review_only"] is False
         and A["task"]==TASK and A["run_id"]==RUN_ID and A["system_unit"]==UNIT
         and A["raw_path"]==RAW_PATH and A["original_raw_f9"]==RAW_F9 and A["raw_uuid"]==RAW_UUID
         and A["raw_bytes"]==RAW_BYTES and A["mountpoint"]==MOUNT and A["device"]==DEVICE
         and A["max_seconds"]==MAX_SECONDS and A["full_producer_seconds"]==86400
         and A["free_floor_bytes"]==128*1024**3
         and A["private_mount_namespace"] is True and A["existing_raw_only"] is True
         and A["allow_format"] is False and A["allow_package_install"] is True
         and A["allow_owned_build_helpers"] is True and A["allow_same_owner_publication"] is True
         and A["allow_next_boot_selection"] is True and A["allow_runtime_activation"] is False
         and A["allow_reboot"] is False and A["nbd_timeout_seconds"]==30,
         "current full normal existing-volume authorization scope differs")
    sourcefd,sourcepin=hold(os.path.abspath(__file__))
    source=os.pread(sourcefd,sourcepin["f9"][6],0)
    assert sourcepin["sha256"]==A["controller_sha256"]
    ip=pathlib.Path(__file__).with_name("INPUTS.json")
    inf,inp=hold(str(ip));ib=os.pread(inf,inp["f9"][6],0)
    assert sha(ib)==A["inputs_sha256"]
    I=json.loads(ib)
    assert I["schema"]=="p4-current-full-normal-volume-inputs.v1"
    buildpath=pathlib.Path(__file__).with_name("BUILD.json")
    buildfd,buildpin=hold(str(buildpath));buildbytes=os.pread(buildfd,buildpin["f9"][6]+1,0)
    if len(buildbytes)>65536 or sha(buildbytes)!=A["build_sha256"]:raise RuntimeError("original closed build specification differs")
    BUILD=json.loads(buildbytes)
    programfd=admit_build(BUILD)
    os.sched_setaffinity(0,{BUILD["controller_cpu"]})
    OUTER_VOLUME=OriginalBuildMount()
    assert sha(pathlib.Path("/etc/machine-id").read_bytes())==I["ai395_machine_id_sha256"]
    assert pathlib.Path("/proc/sys/kernel/osrelease").read_text().strip()==I["ai395_kernel"]
    assert pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()==I["ai395_boot_id"]
    O=pathlib.Path(OUTPUT_PATH)
    O.mkdir(mode=0o700);os.chown(O,1000,1000)
    R={"schema":"p4-current-full-normal-original-volume-owner.v1","events":[],"commands":[],"success":False,
       "authorization":{"path":auth_path,"sha256":auth_sha,"f9":f9(ast)},"source":sourcepin,"inputs":inp,"build_specification":buildpin,
       "scope":{"raw":RAW_PATH,"raw_bytes":RAW_BYTES,"mountpoint":MOUNT,"device":DEVICE,"duration":MAX_SECONDS,
                "normal_product_created":False,"same_owner_publication_requested":True,"publication":False,
                "reboot":False,"runtime_qualified":False,"runtime_activation":False,
                "native_package_count":27,"native_package_families":5}}
    EVENTS=os.open(O/"EVENTS.jsonl",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600);os.fchown(EVENTS,1000,1000)
    ssh=None;localq=None;blockfd=None;mountfd=None;mountparent=None;mount_original=None;runfd=None
    own_module=False;attached=False;mounted=False;remote_final=None;module_before=None;mounttarget=None;channel=None
    retired_mapper=None;retired_export_ssh=None
    try:
        tool_set(I["ai395_tools"]);R["free_before"]=space()
        ROUTE=OriginalFixedRoute(I["original_fixed_route"])
        R["original_route"]=I["original_fixed_route"]
        # The reviewed root system unit already supplies this finite budget.
        # Confirm the real inherited limits before the long producer starts;
        # do not discover a 1024-FD caller at the final 476-source publication.
        soft_nofile,hard_nofile=resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft_nofile!=1048576 or hard_nofile!=1048576:
            raise RuntimeError("original owner NOFILE differs from its reviewed system unit")
        R["original_nofile"]={"soft":soft_nofile,"hard":hard_nofile,"unchanged":True}
        admit_predecessor(I)
        R["source_before"]=current_source_guard(BUILD)
        if proc_group(os.getpid())!="/system.slice/"+UNIT:
            raise RuntimeError("owner must start in its exact reviewed root system service")
        kmod_pin=next(x for x in I["ai395_tools"] if x["path"]=="/usr/sbin/modprobe")
        hold("/usr/sbin/insmod",kmod_pin);hold("/usr/sbin/rmmod",kmod_pin)
        modulefd=next(fd for rec,fd in HELD if rec["path"].endswith("/nbd.ko.zst"))
        assert I["nbd_timeout_header_lines"]==["#define NBD_SET_TIMEOUT _IO( 0xab, 9 )"]
        oldns=os.readlink("/proc/self/ns/mnt")
        libc=ctypes.CDLL(None,use_errno=True)
        if libc.unshare(0x00020000)!=0:raise OSError(ctypes.get_errno(),"private mount namespace")
        newns=os.readlink("/proc/self/ns/mnt");assert newns!=oldns
        run(["/usr/bin/mount","--make-rprivate","/"],30)
        R["mount_namespace"]={"original":oldns,"owner":newns}
        rfd=open_dir("/run");runfd,runinitial=new_dir(rfd,RUN_ID,mode=0o755);os.close(rfd)
        sockdir,_=new_dir(runfd,"sockets",uid=1000,gid=1000);os.close(sockdir)
        mountparent=open_dir(RUN)
        mounttarget,mount_original=new_dir(mountparent,"mnt")
        module_before=pathlib.Path("/sys/module/nbd").exists()
        R["nbd_module_originally_loaded"]=module_before
        if module_before:raise RuntimeError("NBD module changed from the approved absent preflight")
        run(["/usr/sbin/insmod","/proc/self/fd/%d"%modulefd,"nbds_max=16","max_part=0"],30,pass_fds=(modulefd,))
        own_module=True
        if pathlib.Path("/sys/module/nbd/parameters/nbds_max").read_text().strip()!="16" or pathlib.Path("/sys/module/nbd/parameters/max_part").read_text().strip()!="0":
            raise RuntimeError("NBD module parameters differ")
        R["all_nbd_before"]={p.name:nbd_unused(p.name) for p in pathlib.Path("/sys/class/block").glob("nbd*")}
        nbd_unused(NBD_NAME)
        # Device add uevents are asynchronous. Wait for the admitted normal
        # daemon before capturing the original device node; never rewrite its
        # permissions or permit an identity change after it has been captured.
        R["device_before_udev_settle"]=f9(os.stat(DEVICE,follow_symlinks=False)) if os.path.lexists(DEVICE) else None
        run(["/usr/bin/udevadm","settle","--timeout=30"],35)
        info,_,_=run(["/usr/bin/udevadm","info","--wait-for-initialization=30","--query=property","--name="+DEVICE],35)
        props=dict(line.split("=",1) for line in info.decode().splitlines() if "=" in line)
        if props.get("DEVNAME")!=DEVICE or props.get("SUBSYSTEM")!="block" or props.get("DEVPATH")!="/devices/virtual/block/nbd15":
            raise RuntimeError("settled original udev node properties differ")
        ds=os.stat(DEVICE,follow_symlinks=False)
        if not stat.S_ISBLK(ds.st_mode) or ds.st_uid!=0 or ds.st_gid!=6 or stat.S_IMODE(ds.st_mode)!=0o660 or ds.st_nlink!=1:
            raise RuntimeError("settled original device node does not match normal block policy")
        R["device_after_udev_settle"]=f9(ds);R["udev_properties"]=props
        rdev="%d:%d"%(os.major(ds.st_rdev),os.minor(ds.st_rdev))
        if rdev!=nbd_state(NBD_NAME)["dev"]:raise RuntimeError("block device/sysfs mismatch")
        R["device_f9"]=f9(ds);R["device_rdev"]=rdev
        # Inspect every live mount namespace before attaching this exact unused device.
        seen=set()
        for pp in pathlib.Path("/proc").iterdir():
            if not pp.name.isdigit():continue
            try:
                ns=os.readlink(pp/"ns/mnt")
                if ns in seen:continue
                lines=(pp/"mountinfo").read_text().splitlines();seen.add(ns)
                if any(x.split()[2]==rdev for x in lines):raise RuntimeError("selected NBD is mounted elsewhere")
            except (FileNotFoundError,ProcessLookupError):continue
        R["mount_namespaces_checked"]=len(seen)
        blockfd=os.open(DEVICE,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
        assert os.fstat(blockfd).st_rdev==ds.st_rdev
        scmd=["/usr/bin/sudo","-n","-H","-u","qq","--","/usr/bin/ssh",
              "-T","-a","-S","none","-o","ControlMaster=no","-o","BatchMode=yes",
              "-o","StrictHostKeyChecking=yes","-o","ConnectTimeout=10",
              "-o","ServerAliveInterval=5","-o","ServerAliveCountMax=3",
              "-o","ExitOnForwardFailure=yes","-o","StreamLocalBindUnlink=no",
              "-L",FORWARD_SOCKET+":"+REMOTE_SOCKET,"pocket4",
              "/usr/bin/sudo -n -- /usr/bin/python3 -I -c "+shlex.quote(BOOTSTRAP)+" "+
              str(len(source))+" "+shlex.quote(sha(source))+" "+shlex.quote(RUN_ID)+" "+shlex.quote(I["pocket4_machine_id_sha256"])]
        serr=os.open(O/"SSH-STDERR.log",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600);os.fchown(serr,1000,1000)
        ROUTE.guard()
        ssh=Child(scmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=serr);os.close(serr)
        channel=ControlLines(ssh.p.stdout)
        frame={"task":TASK,"raw_bytes":RAW_BYTES,"seconds":int(min(MAX_SECONDS,END-time.monotonic()-30)),
               "machine_id_sha256":I["pocket4_machine_id_sha256"],"source_sha256":sha(source),
               "tools":I["pocket4_tools"],"qemu_nbd_pin":I["qemu_nbd_pin"],"original_raw":I["original_raw"]}
        ssh.p.stdin.write(source+json.dumps(frame).encode()+b"\n");ssh.p.stdin.flush()
        while True:
            msg=control_message(channel,remain(600))
            R["events"].append({"remote":msg})
            if msg.get("event")=="READY":ready=msg;break
            if msg.get("event")=="FINAL":remote_final=msg;raise RuntimeError("remote provisioning did not reach READY")
        assert ready["raw_path"]==RAW_PATH and ready["raw_bytes"]==RAW_BYTES
        R["remote_ready"]=ready;emit("attach_new_nbd",device=DEVICE,uuid=ready["uuid"])
        qlog=os.open(O/"LOCAL-QEMU.log",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600);os.fchown(qlog,1000,1000)
        opts="driver=nbd,server.type=unix,server.path="+FORWARD_SOCKET+",export="+EXPORT
        localq=Child(["/usr/bin/qemu-nbd","--connect="+DEVICE,"--verbose","--socket="+ATTACH_SOCKET,
                      "--cache=writeback","--image-opts",opts],stdout=qlog,stderr=qlog)
        os.close(qlog)
        until=time.monotonic()+remain(30)
        while True:
            st=nbd_state(NBD_NAME)
            if st["size"]*512==RAW_BYTES and st["pid"]:
                # The in-kernel owner can be the client thread TID, not only the process PID.
                tid=int(st["pid"])
                tstatus=pathlib.Path("/proc/%d/status"%tid).read_text()
                tgid=int(next(x for x in tstatus.splitlines() if x.startswith("Tgid:")).split()[1])
                if tgid!=localq.p.pid:raise RuntimeError("NBD attached by another original process")
                attached=True;R["attached_nbd"]=st
                R["mapper_kernel_thread"]={"pid":tid,"tgid":tgid,"start_ticks":start_ticks(tid)}
                ORIGINAL_DISCONNECT=OriginalMapperDisconnect(localq,blockfd)
                break
            if localq.p.poll() is not None or time.monotonic()>until:raise RuntimeError("original local mapper did not attach")
            time.sleep(.1)
        fcntl.ioctl(blockfd,0xab09,30)  # NBD_SET_TIMEOUT from the held linux/nbd.h.
        R["nbd_request_timeout_seconds"]=30
        qp=pathlib.Path("/sys/class/block")/NBD_NAME/"queue/io_timeout"
        if qp.exists():R["nbd_queue_io_timeout_ms"]=int(qp.read_text())
        run(["/usr/bin/udevadm","settle","--timeout=30"],35)
        R["device_after_attach_settle"]=f9(os.stat(DEVICE,follow_symlinks=False))
        if R["device_after_attach_settle"][:6]!=R["device_f9"][:6] or f9(os.fstat(blockfd))[:6]!=R["device_f9"][:6]:
            raise RuntimeError("original settled device node changed")
        sb=superblock(blockfd)
        if sb["bytes"]!=RAW_BYTES or sb["uuid"]!=ready["uuid"]:raise RuntimeError("mapped original UUID/geometry mismatch")
        inode_guard(MOUNT,mounttarget,mount_original)
        OUTER_VOLUME.mount(blockfd,mounttarget,mount_original)
        mounted=True
        rows=mounted_here()
        if len(rows)!=1 or rows[0][2]!=rdev or rows[0][rows[0].index("-")+1]!="ext4":raise RuntimeError("mount identity differs")
        mountfd=open_dir(MOUNT)
        if os.fstat(mountfd).st_dev!=os.makedev(*map(int,rdev.split(":"))):raise RuntimeError("mounted FD device differs")
        rootstat=os.fstat(mountfd)
        if not stat.S_ISDIR(rootstat.st_mode) or rootstat.st_uid!=0 or rootstat.st_gid!=0 or stat.S_IMODE(rootstat.st_mode)!=0o755:
            raise RuntimeError("original ext4 root does not permit the admitted qq traversal; permissions are not modified")
        R["original_build_mount"]={"mount_id":mount_id(mountfd),"row":rows[0],"root_f9":f9(rootstat)}
        VOLUME_FD=mountfd;VOLUME_NODE=f5(os.fstat(mountfd));VOLUME_MOUNT_ID=mount_id(mountfd)
        R["normal_build"]=normal_build(BUILD,programfd,mountfd,ssh,channel,O)
        if not NORMAL_RETIRED or not NATIVE22_BIND_RETIRED or not R["normal_build"]["success"]:
            raise RuntimeError("original full producer and fixed-work bind did not close")
        R["scope"]["normal_product_created"]=True;R["scope"]["publication"]=True
        if libc.syncfs(mountfd)!=0:raise OSError(ctypes.get_errno(),"syncfs original complete build mount")
        os.close(mountfd);mountfd=None
        R["outer_volume_retirement"]=OUTER_VOLUME.retire();mounted=False
        R["mapper_retirement"]=ORIGINAL_DISCONNECT.retire();attached=False
        retired_mapper=localq;localq=None
        closing=blockfd;blockfd=None;R["nbd_after_descriptor_close"]=bounded_unused(closing)
        ssh.p.stdin.write(json.dumps({"command":"STOP","task":TASK,"normal_child_retired":True,"original_nbd_unused":True}).encode()+b"\n");ssh.p.stdin.flush()
        while True:
            msg=control_message(channel,remain(660,True))
            R["events"].append({"remote":msg})
            if msg.get("event")=="FINAL":remote_final=msg;break
        ssh.p.stdin.close()
        if ssh.wait(remain(30,True))!=0:raise RuntimeError("original SSH exit was not zero")
        R["commands"].append(ssh.rec);retired_export_ssh=ssh;ssh=None
        if not remote_final["result"]["success"] or not remote_final["result"]["all_original_children_retired"]:
            raise RuntimeError("remote original owner did not close")
        R["remote_final"]=remote_final
        guards();R["success"]=True
    except BaseException:
        R["error"]=traceback.format_exc()
    finally:
        CLEANING=True
        # No force/lazy umount and no signals to unrelated processes.
        try:
            if not NORMAL_RETIRED:raise RuntimeError("original producer/helper cgroup remains; retain storage")
            if FULL_BINDING is not None and not FULL_BINDING.closed:
                try:FULL_BINDING.retire()
                except BaseException:
                    R["native22_reconcile_error"]=traceback.format_exc()
            if not NATIVE22_BIND_RETIRED:raise RuntimeError("original native22 mount/effect remains; retain storage")
            if mountfd is not None:os.close(mountfd);mountfd=None
            R["outer_volume_retirement"]=OUTER_VOLUME.retire();mounted=False
            if ORIGINAL_DISCONNECT is not None:
                R["mapper_retirement"]=ORIGINAL_DISCONNECT.retire();attached=False;localq=None
            elif localq is not None:
                # An attach command which never reached its original TID
                # observation cannot be treated as an unrelated unused device.
                if nbd_state(NBD_NAME)["size"] or nbd_state(NBD_NAME)["pid"]:
                    raise RuntimeError("original attach outcome unknown; retain mapper, no disconnect replay")
                if localq.p.poll() is None:localq.signal(signal.SIGTERM)
                localq.wait(remain(30,True));R["commands"].append(localq.rec);localq=None
            if blockfd is not None:
                closing=blockfd;blockfd=None;R["nbd_after_descriptor_close"]=bounded_unused(closing)
            if ssh is not None:
                if ssh.p.poll() is None:
                    try:ssh.p.stdin.write(json.dumps({"command":"ABORT","task":TASK}).encode()+b"\n");ssh.p.stdin.flush()
                    except (BrokenPipeError,ValueError):pass
                    try:
                        while True:
                            m=control_message(channel,remain(660,True))
                            if m.get("event")=="FINAL":remote_final=m;break
                    except (EOFError,TimeoutError):pass
                ssh.wait(remain(30,True));R["commands"].append(ssh.rec);ssh=None
            if blockfd is not None:os.close(blockfd);blockfd=None
            if own_module:
                states={p.name:nbd_state(p.name) for p in pathlib.Path("/sys/class/block").glob("nbd*")}
                if all(not s["size"] and not s["pid"] and not s["holders"] and not s["slaves"] for s in states.values()):
                    run(["/usr/sbin/rmmod","nbd"],30,cleanup=True)
                    R["introduced_nbd_module_removed"]=not pathlib.Path("/sys/module/nbd").exists()
                else:R["module_retained_for_new_other_owner"]=states
            if mountparent is not None and mount_original is not None:
                s=os.stat("mnt",dir_fd=mountparent,follow_symlinks=False)
                if (s.st_dev,s.st_ino)!=(mount_original[0],mount_original[1]):raise RuntimeError("new empty mountpoint replaced")
                if mounttarget is not None:os.close(mounttarget);mounttarget=None
                os.rmdir("mnt",dir_fd=mountparent)
        except BaseException:
            R["cleanup_error"]=traceback.format_exc();R["success"]=False
        R["known_remaining_children"]=[report_child(c) for c in CHILDREN if not c.closed]
        if R["known_remaining_children"]:R["success"]=False
        def authorization_guard():
            if f9(os.fstat(af))!=f9(ast) or f9(os.stat(auth_path,follow_symlinks=False))!=f9(ast) or fdhash(af)!=auth_sha:
                raise RuntimeError("root authorization changed")
        try:
            guards();authorization_guard()
            R["input_bookends_equal"]=True
        except BaseException:R["bookend_error"]=traceback.format_exc();R["success"]=False
        if ROUTE is not None:
            try:ROUTE.guard();R["original_route_bookends_equal"]=True
            except BaseException:R["route_bookend_error"]=traceback.format_exc();R["success"]=False
            ROUTE.close();ROUTE=None
        R["known_remaining_children"]=[report_child(c) for c in CHILDREN if not c.closed]
        if R["known_remaining_children"] or R.get("storage_failures"):R["success"]=False
        if remote_final is not None:R["remote_final"]=remote_final
        R["final_mount_rows"]=mounted_here()
        R["native22_bind_retired"]=NATIVE22_BIND_RETIRED
        R["final_native22_mount_rows"]=[row for row in native22_mount_rows()
            if row["path"]==NATIVE22_WORK_BASE]
        if not NATIVE22_BIND_RETIRED or R["final_native22_mount_rows"]:R["success"]=False
        R["free_after"]=available(P);R["duration_seconds"]=MAX_SECONDS-(END-time.monotonic())
        for fd in (mounttarget,mountparent,runfd,af):
            if fd is not None:os.close(fd)
        for rec,fd in HELD:os.close(fd)
        if EVENTS is not None:os.fsync(EVENTS);os.close(EVENTS)
        b=json_bytes(R);rf=os.open(O/"RESULT.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        exact_write(rf,b);os.fsync(rf);os.fchown(rf,1000,1000);os.close(rf)
        print(json.dumps({"event":"RESULT","path":str(O/"RESULT.json"),"bytes":len(b),"sha256":sha(b),"success":R["success"],"known_remaining_children":R["known_remaining_children"]}),flush=True)
    return 0 if R["success"] else 1

if __name__=="__main__":
    if sys.argv[1:]==["--remote"]:
        frame=json.loads(sys.stdin.buffer.readline(1048577))
        raise SystemExit(remote_main(frame))
    if len(sys.argv)==4 and sys.argv[1]=="--owner":
        raise SystemExit(main(sys.argv[2],sys.argv[3]))
    raise SystemExit("Only the fixed current full owner or its original exporter is executable.")
