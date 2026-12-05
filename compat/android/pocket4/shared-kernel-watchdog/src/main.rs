#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
// Source-only candidate. Only "handover ... --execute-bounded-trial" actuates.
// Boot acceptance requires actual host health, never Android/app qualification.
mod health;
mod lifecycle;
mod sysfs;
use std::{
    collections::BTreeMap,
    ffi::c_void,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::UnixDatagram,
        },
    },
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
const CUR: &str = "7.0.14-p4cred1";
const TARGET: &str = "6.18.64-p4ctx6181-fusectl-aafs-peer-r1";
const BOOT: &str = "35b00187-d384-4dc5-adbf-e74fa843b88c";
const KERNEL:&str="/boot/droidloom/kernels/19052ac77e40a86147f6bc186739763628916033f7c36f3448b4a872914090df/vmlinuz";
const KSHA: &str = "19052ac77e40a86147f6bc186739763628916033f7c36f3448b4a872914090df";
const GRUB: &str = "/boot/grub/grubenv";
const KEXEC: &str = "/usr/sbin/kexec";
const EDIT: &str = "/usr/bin/grub-editenv";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const FALLBACK:&str="gnulinux-advanced-01c27223-3933-481e-9836-7bd0ef1be8c9>gnulinux-7.0.14-p4cred1-advanced-01c27223-3933-481e-9836-7bd0ef1be8c9";
const ORIGINAL_INIT: &str = "eca0482dafc96e4221ecc67b0c65cb3f7a86e4ed142419b90df741017221570c";
const ROOTARG: &str = "root=UUID=01c27223-3933-481e-9836-7bd0ef1be8c9";
const EARLY: &str = "/dev/droidloom-pocket4-watchdog.sock";
const COMMIT: &str = "/run/droidloom-pocket4-watchdog/commit.sock";
const HW: u32 = 180;
const BOOT_END: u64 = 600_000;
const LEASE: u64 = 5_000;
const SOURCE_END: u64 = 30_000;
const SHUTDOWN_END: u64 = 30_000;
const NOFOLLOW: i32 = 0x20000;
const CLOEXEC: i32 = 0x80000;
const PACKET: usize = 80;
#[repr(C)]
struct TS {
    sec: i64,
    ns: i64,
}
#[repr(C)]
struct Poll {
    fd: i32,
    events: i16,
    revents: i16,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Cred {
    pid: i32,
    uid: u32,
    gid: u32,
}
#[repr(C)]
struct Iov {
    base: *mut c_void,
    len: usize,
}
#[repr(C)]
struct Msg {
    name: *mut c_void,
    namelen: u32,
    iov: *mut Iov,
    iovlen: usize,
    control: *mut c_void,
    controllen: usize,
    flags: i32,
}
#[repr(C)]
struct Cmsg {
    len: usize,
    level: i32,
    kind: i32,
}
extern "C" {
    fn geteuid() -> u32;
    fn getegid() -> u32;
    fn getpid() -> i32;
    fn clock_gettime(c: i32, t: *mut TS) -> i32;
    fn mmap(p: *mut c_void, n: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
    fn munmap(p: *mut c_void, n: usize) -> i32;
    fn ioctl(fd: i32, req: u64, ...) -> i32;
    fn syscall(n: i64, ...) -> i64;
    fn poll(p: *mut Poll, n: usize, ms: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn setsockopt(fd: i32, l: i32, n: i32, p: *const c_void, z: u32) -> i32;
    fn recvmsg(fd: i32, m: *mut Msg, flags: i32) -> isize;
    fn sendto(fd: i32, p: *const c_void, n: usize, flags: i32, a: *const c_void, z: u32) -> isize;
    fn getrandom(p: *mut c_void, n: usize, f: u32) -> isize;
    fn flock(fd: i32, op: i32) -> i32;
    fn openat(fd: i32, path: *const i8, flags: i32, ...) -> i32;
    fn fstatfs(fd: i32, buf: *mut c_void) -> i32;
    #[cfg(test)]
    fn sendmsg(fd: i32, msg: *const Msg, flags: i32) -> isize;
}

// These original mount FDs survive the actual initramfs move/run-init cleanup.
// Early never relies on its obsolete absolute /proc or /sys paths afterwards.
struct Roots {
    proc: File,
    sys: File,
}
static ROOTS: std::sync::OnceLock<Roots> = std::sync::OnceLock::new();
fn mount_root(path: &str, want: i64) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW | CLOEXEC | 0x10000)
        .open(path)?;
    let mut raw = [0i64; 32];
    if unsafe { fstatfs(f.as_raw_fd(), raw.as_mut_ptr().cast()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    need(raw[0] == want, "original proc/sys filesystem type differs")?;
    Ok(f)
}
fn roots() -> io::Result<&'static Roots> {
    if let Some(r) = ROOTS.get() {
        return Ok(r);
    }
    let r = Roots {
        proc: mount_root("/proc", 0x9fa0)?,
        sys: mount_root("/sys", 0x62656572)?,
    };
    let _ = ROOTS.set(r);
    ROOTS
        .get()
        .ok_or_else(|| err("original mount retention failed"))
}
fn beneath(dir: &File, relative: &str, flags: i32) -> io::Result<File> {
    need(
        !relative.starts_with('/') && !relative.split('/').any(|x| x == ".."),
        "relative proc/sys path",
    )?;
    let c = std::ffi::CString::new(relative).map_err(|_| err("path NUL"))?;
    let n = unsafe { openat(dir.as_raw_fd(), c.as_ptr(), flags | CLOEXEC) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(n) })
}
fn original_read(path: &str) -> io::Result<File> {
    if let Some(rel) = path.strip_prefix("/proc/") {
        beneath(&roots()?.proc, rel, NOFOLLOW)
    } else if let Some(rel) = path.strip_prefix("/sys/") {
        sysfs::read(&roots()?.sys, rel)
    } else {
        OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW | CLOEXEC)
            .open(path)
    }
}
fn process_exe(pid: &str) -> io::Result<File> {
    beneath(&roots()?.proc, &format!("{pid}/exe"), 0)
}

fn err(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn need(v: bool, s: &str) -> io::Result<()> {
    if v {
        Ok(())
    } else {
        Err(err(s))
    }
}
fn root() -> io::Result<()> {
    need(
        unsafe { geteuid() == 0 && getegid() == 0 },
        "root uid/gid required",
    )
}
fn now() -> io::Result<u64> {
    let mut t = TS { sec: 0, ns: 0 };
    if unsafe { clock_gettime(7, &mut t) } < 0 {
        return Err(io::Error::last_os_error());
    }
    need(
        t.sec >= 0 && (0..1_000_000_000).contains(&t.ns),
        "CLOCK_BOOTTIME invalid",
    )?;
    (t.sec as u64)
        .checked_mul(1000)
        .and_then(|v| v.checked_add(t.ns as u64 / 1_000_000))
        .ok_or_else(|| err("clock overflow"))
}
fn txt(p: &str, n: usize) -> io::Result<String> {
    let mut f = original_read(p)?;
    let mut b = Vec::new();
    Read::by_ref(&mut f)
        .take(n as u64 + 1)
        .read_to_end(&mut b)?;
    need(b.len() <= n, "text bound")?;
    String::from_utf8(b).map_err(|_| err("UTF8"))
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex<const N: usize>(s: &str) -> io::Result<[u8; N]> {
    need(s.len() == N * 2 && s.is_ascii(), "hex length/encoding")?;
    let mut a = [0; N];
    for (i, v) in a.iter_mut().enumerate() {
        *v = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| err("hex syntax"))?;
    }
    Ok(a)
}
fn ident(m: &fs::Metadata) -> [i128; 11] {
    [
        m.dev() as i128,
        m.ino() as i128,
        m.mode() as i128,
        m.uid() as i128,
        m.gid() as i128,
        m.nlink() as i128,
        m.size() as i128,
        m.mtime() as i128,
        m.mtime_nsec() as i128,
        m.ctime() as i128,
        m.ctime_nsec() as i128,
    ]
}
fn hash_file(f: &mut File, max: u64) -> io::Result<([u8; 32], [i128; 11])> {
    let m = f.metadata()?;
    need(m.is_file() && m.len() <= max, "regular file bound")?;
    let id = ident(&m);
    let mut h = Sha::new();
    let mut b = [0; 65536];
    loop {
        let n = f.read(&mut b)?;
        if n == 0 {
            break;
        }
        h.update(&b[..n]);
    }
    need(ident(&f.metadata()?) == id, "file changed while hashing")?;
    Ok((h.finish(), id))
}
struct Held {
    f: File,
    path: PathBuf,
    id: [i128; 11],
    sha: [u8; 32],
    root: bool,
}
impl Held {
    fn open(p: impl AsRef<Path>, max: u64, root: bool) -> io::Result<Self> {
        let p = p.as_ref();
        let mut f = OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW | CLOEXEC)
            .open(p)?;
        if root {
            let m = f.metadata()?;
            need(
                m.uid() == 0 && m.mode() & 0o022 == 0,
                "unprotected root input",
            )?;
        }
        let (sha, id) = hash_file(&mut f, max)?;
        Ok(Self {
            f,
            path: p.to_owned(),
            id,
            sha,
            root,
        })
    }
    fn pin(p: &str, h: &str) -> io::Result<Self> {
        let x = Self::open(p, 512 * 1024 * 1024, true)?;
        need(x.sha == unhex::<32>(h)?, "selected full SHA differs")?;
        Ok(x)
    }
    fn guard(&self) -> io::Result<()> {
        need(ident(&self.f.metadata()?) == self.id, "held inode changed")?;
        let x = Self::open(&self.path, self.id[6] as u64, self.root)?;
        need(
            x.id == self.id && x.sha == self.sha,
            "path/full bytes changed",
        )
    }
}
fn release(w: &str) -> io::Result<()> {
    need(
        txt("/proc/sys/kernel/osrelease", 128)?.trim() == w,
        "kernel release differs",
    )
}
fn bootid() -> io::Result<[u8; 16]> {
    unhex::<16>(
        &txt("/proc/sys/kernel/random/boot_id", 64)?
            .trim()
            .replace('-', ""),
    )
}
fn absent(p: &str) -> io::Result<()> {
    if let Some(rel) = p.strip_prefix("/sys/") {
        match beneath(&roots()?.sys, rel, 0x200000 | NOFOLLOW) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            _ => Err(err("sysfs path exists or absence cannot be established")),
        }
    } else {
        match fs::symlink_metadata(p) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            _ => Err(err("path exists or absence cannot be established")),
        }
    }
}
fn no_driver() -> io::Result<()> {
    absent("/sys/module/sp5100_tco")?;
    absent("/sys/devices/platform/sp5100-tco/driver")
}
fn unbound() -> io::Result<()> {
    absent("/sys/devices/platform/sp5100-tco/driver")?;
    absent("/sys/class/watchdog/watchdog0")
}
fn pci() -> io::Result<()> {
    for (f, w) in [
        ("vendor", "0x1022"),
        ("device", "0x790b"),
        ("revision", "0x71"),
    ] {
        need(
            txt(&format!("/sys/bus/pci/devices/0000:00:14.0/{f}"), 64)?.trim() == w,
            "EFCH PCI identity",
        )?;
    }
    Ok(())
}
fn control(c: u32, n: u32, active: bool) -> io::Result<()> {
    need(c & 0x0c == 0, "disabled watchdog or poweroff action")?;
    need((c & 1 != 0) == active, "watchdog activation differs")?;
    need(n > 0 && n <= 65535, "hardware count range")
}
fn ping_bits(c: u32, n: u32) -> io::Result<u32> {
    control(c, n, true)?;
    need(n <= HW, "inherited timeout exceeds fixed bound")?;
    Ok(c | 0x80)
}
struct Reg {
    p: *mut u32,
    _f: File,
}
impl Reg {
    fn open() -> io::Result<Self> {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(NOFOLLOW | CLOEXEC | 0x101000)
            .open("/dev/mem")?;
        let m = f.metadata()?;
        need(
            m.file_type().is_char_device() && m.rdev() == 0x101 && m.uid() == 0,
            "/dev/mem identity",
        )?;
        let p = unsafe { mmap(std::ptr::null_mut(), 4096, 3, 1, f.as_raw_fd(), 0xfeb00000) };
        if p as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { p: p.cast(), _f: f })
    }
    fn read(&self) -> (u32, u32) {
        unsafe {
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            (
                std::ptr::read_volatile(self.p),
                std::ptr::read_volatile(self.p.add(1)),
            )
        }
    }
    fn ping(&mut self, deadline: u64) -> io::Result<()> {
        let (c, n) = self.read();
        let v = ping_bits(c, n)?;
        need(
            now()? < deadline,
            "physical ping would cross fixed deadline",
        )?;
        unsafe {
            core::arch::asm!("mfence", options(nostack, preserves_flags));
            std::ptr::write_volatile(self.p, v);
            core::arch::asm!("mfence", options(nostack, preserves_flags));
        }
        let (a, n) = self.read();
        control(a, n, true)?;
        need(
            a & !0x82 == c & !0x82,
            "control changed outside trigger/fired bits",
        )
    }
}
impl Drop for Reg {
    fn drop(&mut self) {
        unsafe {
            munmap(self.p.cast(), 4096);
        }
    }
}
fn reset_wait(reason: &str) -> ! {
    eprintln!("P4_CONTROLLED_HARDWARE_RESET: {reason}; stop all ping, retain ownership, never stop/rebind/reboot");
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ctx {
    nonce: [u8; 16],
    boot: [u8; 16],
}
impl Ctx {
    fn read() -> io::Result<Self> {
        root()?;
        release(TARGET)?;
        no_driver()?;
        pci()?;
        let s = txt("/proc/cmdline", 8192)?;
        let ns: Vec<_> = s
            .split_ascii_whitespace()
            .filter_map(|x| x.strip_prefix("p4_wdt_trial="))
            .collect();
        let bs: Vec<_> = s
            .split_ascii_whitespace()
            .filter_map(|x| x.strip_prefix("module_blacklist="))
            .collect();
        need(
            ns.len() == 1 && bs.len() == 1 && bs[0].split(',').any(|x| x == "sp5100_tco"),
            "unique trial nonce/kernel blacklist missing",
        )?;
        Ok(Self {
            nonce: unhex(ns[0])?,
            boot: bootid()?,
        })
    }
    fn guard(&self) -> io::Result<()> {
        need(Self::read()? == *self, "original boot context changed")
    }
}
fn own_sha() -> io::Result<[u8; 32]> {
    let mut f = process_exe("self")?;
    Ok(hash_file(&mut f, 16 * 1024 * 1024)?.0)
}
struct Peer {
    pid: i32,
    pidfd: File,
    exe: File,
    id: [i128; 11],
}
impl Peer {
    fn new(c: Cred, sha: [u8; 32]) -> io::Result<Self> {
        need(
            c.pid > 0 && c.uid == 0 && c.gid == 0,
            "foreign peer credentials",
        )?;
        let fd = unsafe { syscall(434, c.pid, 0u32) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let pidfd = unsafe { File::from_raw_fd(fd as i32) };
        let mut exe = process_exe(&c.pid.to_string())?;
        let (h, id) = hash_file(&mut exe, 16 * 1024 * 1024)?;
        need(h == sha, "peer is not same source-built ELF")?;
        let x = Self {
            pid: c.pid,
            pidfd,
            exe,
            id,
        };
        x.guard(c)?;
        Ok(x)
    }
    fn alive(&self) -> io::Result<bool> {
        let mut p = Poll {
            fd: self.pidfd.as_raw_fd(),
            events: 1,
            revents: 0,
        };
        let n = unsafe { poll(&mut p, 1, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n == 0 && p.revents == 0)
    }
    fn guard(&self, c: Cred) -> io::Result<()> {
        need(
            c.pid == self.pid && c.uid == 0 && c.gid == 0 && self.alive()?,
            "original peer exited/credentials differ",
        )?;
        let f = process_exe(&self.pid.to_string())?;
        need(
            ident(&f.metadata()?) == self.id && ident(&self.exe.metadata()?) == self.id,
            "peer exec identity changed",
        )
    }
}

fn packet(c: Ctx, op: u8, seq: u64, state: u64) -> [u8; PACKET] {
    let mut b = [0; PACKET];
    b[..8].copy_from_slice(b"P4WDTv1\0");
    b[8..24].copy_from_slice(&c.nonce);
    b[24..40].copy_from_slice(&c.boot);
    b[40] = op;
    b[48..56].copy_from_slice(&seq.to_le_bytes());
    b[56..64].copy_from_slice(&state.to_le_bytes());
    b
}
fn parse(b: &[u8], c: Ctx) -> io::Result<(u8, u64, u64)> {
    need(
        b.len() == PACKET && b[..8] == *b"P4WDTv1\0" && b[8..24] == c.nonce && b[24..40] == c.boot,
        "packet width/magic/boot differs",
    )?;
    need(
        b[41..48].iter().chain(&b[64..80]).all(|v| *v == 0),
        "nonzero reserved bytes",
    )?;
    Ok((
        b[40],
        u64::from_le_bytes(b[48..56].try_into().unwrap()),
        u64::from_le_bytes(b[56..64].try_into().unwrap()),
    ))
}
struct Received {
    bytes: [u8; PACKET],
    cred: Cred,
    addr: [u8; 110],
    len: u32,
}
fn credentials(s: &UnixDatagram) -> io::Result<()> {
    let v = 1i32;
    if unsafe { setsockopt(s.as_raw_fd(), 1, 16, (&v as *const i32).cast(), 4) } < 0 {
        return Err(io::Error::last_os_error());
    }
    s.set_read_timeout(Some(Duration::from_millis(500)))?;
    s.set_write_timeout(Some(Duration::from_millis(500)))
}
fn receive(s: &UnixDatagram) -> io::Result<Received> {
    let mut bytes = [0; PACKET];
    let mut addr = [0; 110];
    let mut ancillary = [0usize; 16];
    let mut io = Iov {
        base: bytes.as_mut_ptr().cast(),
        len: PACKET,
    };
    let mut m = Msg {
        name: addr.as_mut_ptr().cast(),
        namelen: 110,
        iov: &mut io,
        iovlen: 1,
        control: ancillary.as_mut_ptr().cast(),
        controllen: 128,
        flags: 0,
    };
    let n = unsafe { recvmsg(s.as_raw_fd(), &mut m, 0x40000000) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut at = 0;
    let mut cred = None;
    let mut invalid = false;
    while at + 16 <= m.controllen {
        let c = unsafe {
            std::ptr::read_unaligned(ancillary.as_ptr().cast::<u8>().add(at).cast::<Cmsg>())
        };
        if c.len < 16 || at + c.len > m.controllen {
            invalid = true;
            break;
        }
        let p = unsafe { ancillary.as_ptr().cast::<u8>().add(at + 16) };
        if c.level == 1 && c.kind == 1 {
            for i in 0..(c.len - 16) / 4 {
                unsafe {
                    close(std::ptr::read_unaligned(p.add(i * 4).cast::<i32>()));
                }
            }
            invalid = true;
        } else if c.level == 1 && c.kind == 2 && c.len == 28 && cred.is_none() {
            cred = Some(unsafe { std::ptr::read_unaligned(p.cast::<Cred>()) });
        } else {
            invalid = true;
        }
        at = (at + c.len + 7) & !7;
    }
    need(
        !invalid && n == PACKET as isize && m.flags & 0x28 == 0 && (3..=110).contains(&m.namelen),
        "truncated/foreign fixed packet",
    )?;
    need(u16::from_ne_bytes([addr[0], addr[1]]) == 1, "not AF_UNIX")?;
    Ok(Received {
        bytes,
        cred: cred.ok_or_else(|| err("SCM credentials absent"))?,
        addr,
        len: m.namelen,
    })
}
fn answer(s: &UnixDatagram, m: &Received, b: &[u8]) -> io::Result<()> {
    let n = unsafe {
        sendto(
            s.as_raw_fd(),
            b.as_ptr().cast(),
            b.len(),
            0x4000,
            m.addr.as_ptr().cast(),
            m.len,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    need(n == b.len() as isize, "short answer")
}
struct Socket {
    s: UnixDatagram,
    path: Option<PathBuf>,
}
impl Socket {
    fn abstract_name(name: &[u8]) -> io::Result<Self> {
        use std::os::linux::net::SocketAddrExt;
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
        let s = UnixDatagram::bind_addr(&addr)?;
        credentials(&s)?;
        Ok(Self { s, path: None })
    }
    fn bind(p: impl AsRef<Path>) -> io::Result<Self> {
        let p = p.as_ref();
        absent(p.to_str().ok_or_else(|| err("socket path encoding"))?)?;
        let s = UnixDatagram::bind(p)?;
        fs::set_permissions(p, fs::Permissions::from_mode(0o600))?;
        credentials(&s)?;
        Ok(Self {
            s,
            path: Some(p.to_owned()),
        })
    }
}
impl Drop for Socket {
    fn drop(&mut self) {
        if let Some(p) = &self.path {
            let _ = fs::remove_file(p);
        }
    }
}
struct Client {
    s: Socket,
    peer: Option<Peer>,
    seq: u64,
    c: Ctx,
    sha: [u8; 32],
}
impl Client {
    fn new(c: Ctx) -> io::Result<Self> {
        Ok(Self {
            s: Socket::abstract_name(
                format!("droidloom-wdt-{}-{}", hex(&c.nonce), unsafe { getpid() }).as_bytes(),
            )?,
            peer: None,
            seq: 0,
            c,
            sha: own_sha()?,
        })
    }
    fn call(&mut self, path: &str, op: u8) -> io::Result<u64> {
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| err("sequence overflow"))?;
        need(
            self.s.s.send_to(&packet(self.c, op, self.seq, 0), path)? == PACKET,
            "short request",
        )?;
        let m = receive(&self.s.s)?;
        let (got, seq, state) = parse(&m.bytes, self.c)?;
        need(
            got == (op | 0x80) && seq == self.seq,
            "negative/stale answer",
        )?;
        if let Some(p) = &self.peer {
            p.guard(m.cred)?;
        } else {
            self.peer = Some(Peer::new(m.cred, self.sha)?);
        }
        Ok(state)
    }
}
#[derive(Debug)]
struct Policy {
    committed: bool,
    owner: bool,
    end: u64,
    seq: u64,
    shutdown_end: Option<u64>,
}
impl Policy {
    fn new() -> Self {
        Self {
            committed: false,
            owner: false,
            end: 0,
            seq: 0,
            shutdown_end: None,
        }
    }
    fn feed(&self, n: u64, alive: bool) -> bool {
        if let Some(end) = self.shutdown_end {
            // One authenticated shutdown transition owns this bounded grace.
            // Neither a new peer nor a restarted service can extend it.
            return n < end;
        }
        (self.committed || n < BOOT_END) && (!self.owner || (alive && n < self.end))
    }
    fn accept(&mut self, op: u8, seq: u64, n: u64) -> io::Result<()> {
        need(seq > self.seq, "stale sequence")?;
        need(self.shutdown_end.is_none(), "shutdown transition is final")?;
        match op {
            1 => {
                need(
                    !self.owner && !self.committed && n < BOOT_END,
                    "attach outside original trial",
                )?;
                self.owner = true;
            }
            2 => need(self.owner && self.feed(n, true), "expired owner lease")?,
            3 => {
                need(
                    self.owner && self.feed(n, true) && (self.committed || n < BOOT_END),
                    "commit outside live original trial",
                )?;
                self.committed = true;
            }
            5 => {
                need(
                    self.owner && self.feed(n, true),
                    "shutdown without a live original owner",
                )?;
                let end = n
                    .checked_add(SHUTDOWN_END)
                    .ok_or_else(|| err("shutdown deadline overflow"))?;
                self.shutdown_end = Some(if self.committed {
                    end
                } else {
                    end.min(BOOT_END)
                });
            }
            _ => return Err(err("unknown owner op")),
        }
        self.seq = seq;
        self.end = n.checked_add(LEASE).ok_or_else(|| err("lease overflow"))?;
        Ok(())
    }
    fn deadline(&self) -> u64 {
        if let Some(end) = self.shutdown_end {
            return end;
        }
        let d = if self.owner { self.end } else { BOOT_END };
        if self.committed {
            d
        } else {
            d.min(BOOT_END)
        }
    }
    fn state(&self) -> u64 {
        if self.shutdown_end.is_some() {
            3
        } else if self.committed {
            2
        } else if self.owner {
            1
        } else {
            0
        }
    }
}
fn timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}
fn early() -> io::Result<()> {
    let c = Ctx::read()?;
    need(now()? < BOOT_END, "original boot deadline passed")?;
    let mut r = Reg::open()?;
    let (x, n) = r.read();
    ping_bits(x, n)?;
    let sock = Socket::bind(EARLY)?;
    let sha = own_sha()?;
    let mut peer: Option<Peer> = None;
    let mut policy = Policy::new();
    eprintln!(
        "P4_EARLY_READY boot={} nonce={} deadline_boottime_ms={BOOT_END}",
        hex(&c.boot),
        hex(&c.nonce)
    );
    loop {
        let n = now().unwrap_or_else(|e| reset_wait(&format!("clock: {e}")));
        let alive = peer
            .as_ref()
            .map(|p| p.alive().unwrap_or(false))
            .unwrap_or(true);
        if !policy.feed(n, alive) {
            reset_wait("trial/lease/original owner expired");
        }
        if let Err(e) = c.guard().and_then(|_| r.ping(policy.deadline())) {
            reset_wait(&format!("early guard/ping: {e}"));
        }
        match receive(&sock.s) {
            Ok(m) => {
                let result = (|| {
                    let (op, seq, state) = parse(&m.bytes, c)?;
                    need(state == 0, "caller supplied state")?;
                    if op == 4 {
                        let _ = Peer::new(m.cred, sha)?;
                        return Ok((op, seq));
                    }
                    if op == 1 {
                        need(peer.is_none(), "owner already attached")?;
                        let p = Peer::new(m.cred, sha)?;
                        policy.accept(op, seq, now()?)?;
                        peer = Some(p);
                    } else {
                        peer.as_ref()
                            .ok_or_else(|| err("owner absent"))?
                            .guard(m.cred)?;
                        policy.accept(op, seq, now()?)?;
                    }
                    Ok::<_, io::Error>((op, seq))
                })();
                match result {
                    Ok((op, seq)) => {
                        let _ = answer(&sock.s, &m, &packet(c, op | 0x80, seq, policy.state()));
                    }
                    Err(e) => eprintln!("P4_PACKET_REJECTED {e}"),
                }
            }
            Err(e) if timeout(&e) => {}
            Err(e) => eprintln!("P4_PACKET_REJECTED {e}"),
        }
    }
}
fn probe() -> io::Result<()> {
    let c = Ctx::read()?;
    let end = now()?
        .checked_add(5000)
        .ok_or_else(|| err("probe clock overflow"))?;
    loop {
        let result = (|| {
            let mut cli = Client::new(c)?;
            cli.call(EARLY, 4)
        })();
        match result {
            Ok(s) => {
                println!("P4_PROBE_OK state={s}");
                return Ok(());
            }
            Err(e) => {
                if now()? >= end {
                    return Err(e);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
fn steady() -> io::Result<()> {
    let c = Ctx::read()?;
    let mut cli = Client::new(c)?;
    cli.call(EARLY, 1)?;
    let dir = Path::new("/run/droidloom-pocket4-watchdog");
    match fs::create_dir(dir) {
        Ok(()) => fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let m = fs::symlink_metadata(dir)?;
    need(
        m.is_dir() && m.uid() == 0 && m.mode() & 0o077 == 0,
        "unprotected controller directory",
    )?;
    let local = Socket::bind(COMMIT)?;
    let sha = own_sha()?;
    loop {
        c.guard()?;
        cli.call(EARLY, 2)?;
        match receive(&local.s) {
            Ok(m) => {
                let result = (|| {
                    let (op, seq, state) = parse(&m.bytes, c)?;
                    need(
                        matches!(op, 3 | 5) && state == 0,
                        "not explicit host acceptance/shutdown",
                    )?;
                    let p = Peer::new(m.cred, sha)?;
                    c.guard()?;
                    p.guard(m.cred)?;
                    if op == 5 {
                        health::is_stopping()?;
                    }
                    let state = cli.call(EARLY, op)?;
                    answer(&local.s, &m, &packet(c, op | 0x80, seq, state))?;
                    if op == 3 {
                        println!("P4_BOOT_WATCHDOG_ACCEPTED boot={} nonce={} (host health, not Android/app qualification)",hex(&c.boot),hex(&c.nonce));
                    } else {
                        println!(
                            "P4_SHUTDOWN_BOUNDED boot={} nonce={} grace_ms={SHUTDOWN_END}",
                            hex(&c.boot),
                            hex(&c.nonce)
                        );
                    }
                    Ok::<bool, io::Error>(op == 5)
                })();
                match result {
                    Ok(true) => return Ok(()),
                    Ok(false) => {}
                    Err(e) => eprintln!("P4_ACCEPT_REJECTED {e}"),
                }
            }
            Err(e) if timeout(&e) => {}
            Err(e) => eprintln!("P4_PACKET_REJECTED {e}"),
        }
    }
}
fn accept() -> io::Result<()> {
    let c = Ctx::read()?;
    health::check(health::Mode::Trial)?;
    c.guard()?;
    let mut cli = Client::new(c)?;
    need(cli.call(COMMIT, 3)? == 2, "steady acceptance missing")?;
    println!(
        "P4_ACCEPT_ACK boot={} nonce={} (host health and watchdog ownership; no Android/app claim)",
        hex(&c.boot),
        hex(&c.nonce)
    );
    Ok(())
}

fn prepare_shutdown() -> io::Result<()> {
    let c = Ctx::read()?;
    health::is_stopping()?;
    c.guard()?;
    let mut cli = Client::new(c)?;
    need(
        cli.call(COMMIT, 5)? == 3,
        "bounded shutdown transition missing",
    )?;
    println!(
        "P4_SHUTDOWN_ACK boot={} nonce={} grace_ms={SHUTDOWN_END}",
        hex(&c.boot),
        hex(&c.nonce)
    );
    Ok(())
}

fn pairs(s: &str) -> io::Result<BTreeMap<String, String>> {
    let mut m = BTreeMap::new();
    for l in s.lines() {
        if l.is_empty() {
            continue;
        }
        let (k, v) = l.split_once('=').ok_or_else(|| err("missing '='"))?;
        need(
            !k.is_empty() && !v.contains('\0') && m.insert(k.into(), v.into()).is_none(),
            "empty/duplicate key",
        )?;
    }
    Ok(m)
}
struct Plan {
    initrd: String,
    sha: String,
    cmd: String,
    edit_sha: String,
    systemctl_sha: String,
}
impl Plan {
    fn read(p: &str) -> io::Result<Self> {
        let h = Held::open(p, 16384, true)?;
        let s = txt(p, 16384)?;
        h.guard()?;
        let mut m = pairs(&s)?;
        need(
            m.remove("schema").as_deref() == Some("pocket4-watchdog-bounded-trial-v1"),
            "plan schema",
        )?;
        let mut take = |k: &str| m.remove(k).ok_or_else(|| err("required plan field absent"));
        let a = Self {
            initrd: take("selected_initrd")?,
            sha: take("selected_initrd_sha256")?,
            cmd: take("selected_cmdline")?,
            edit_sha: take("grub_editenv_sha256")?,
            systemctl_sha: take("systemctl_sha256")?,
        };
        need(m.is_empty(), "unknown plan fields")?;
        need(
            a.initrd.starts_with("/boot/droidloom/")
                && a.initrd.len() < 512
                && !a.initrd.split('/').any(|x| x == ".."),
            "initrd must be staged under /boot/droidloom",
        )?;
        for h in [&a.sha, &a.edit_sha, &a.systemctl_sha] {
            let _ = unhex::<32>(h)?;
        }
        need(
            a.cmd.len() <= 4096 && a.cmd.split_ascii_whitespace().any(|x| x == ROOTARG),
            "selected root/cmdline bound",
        )?;
        need(
            !a.cmd
                .split_ascii_whitespace()
                .any(|x| x.starts_with("p4_wdt_trial=")),
            "preexisting trial nonce",
        )?;
        Ok(a)
    }
}
fn env_map(b: &[u8]) -> io::Result<BTreeMap<String, String>> {
    need(
        b.len() == 1024 && b.starts_with(b"# GRUB Environment Block\n"),
        "grubenv format/size",
    )?;
    let s = std::str::from_utf8(b).map_err(|_| err("grubenv encoding"))?;
    let mut m = BTreeMap::new();
    for l in s.lines().skip(1) {
        if l.starts_with('#') {
            // grub-editenv emits this standard warning in current GRUB builds.
            // It is metadata, not an assignment; preserve the original block
            // and still reject every other comment rather than weakening pins.
            need(
                l == "# WARNING: Do not edit this file by tools other than grub-editenv!!!"
                    || l.bytes().all(|x| x == b'#'),
                "grubenv unexpected comment",
            )?;
            continue;
        }
        if l.is_empty() {
            continue;
        }
        let (k, v) = l.split_once('=').ok_or_else(|| err("grubenv entry"))?;
        need(
            m.insert(k.into(), v.into()).is_none(),
            "duplicate grubenv key",
        )?;
    }
    Ok(m)
}
fn expected_env(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> io::Result<()> {
    let mut want = before.clone();
    want.insert("next_entry".into(), FALLBACK.into());
    need(&want == after, "fallback edit changed another GRUB field")
}
fn cmdline(s: &str, nonce: [u8; 16]) -> io::Result<String> {
    let mut a = Vec::new();
    let mut seen = false;
    for x in s.split_ascii_whitespace() {
        if let Some(v) = x.strip_prefix("module_blacklist=") {
            need(!seen, "duplicate kernel blacklist")?;
            seen = true;
            let mut names: Vec<_> = v.split(',').map(str::to_owned).collect();
            if !names.iter().any(|n| n == "sp5100_tco") {
                names.push("sp5100_tco".into());
            }
            a.push(format!("module_blacklist={}", names.join(",")));
        } else {
            a.push(x.to_owned());
        }
    }
    if !seen {
        a.push("module_blacklist=sp5100_tco".into());
    }
    a.push(format!("p4_wdt_trial={}", hex(&nonce)));
    Ok(a.join(" "))
}
fn tool(h: &Held, args: &[&str]) -> io::Result<()> {
    h.guard()?;
    // Execute the original held inode. O_CLOEXEC takes effect after the kernel
    // has resolved /proc/self/fd for exec, so pathname replacement cannot swap it.
    let mut child = Command::new(format!("/proc/self/fd/{}", h.f.as_raw_fd()))
        .args(args)
        .spawn()?;
    let fd = unsafe { syscall(434, child.id() as i32, 0u32) };
    if fd < 0 {
        let e = io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    let pidfd = unsafe { File::from_raw_fd(fd as i32) };
    let status = child.wait()?;
    let mut p = Poll {
        fd: pidfd.as_raw_fd(),
        events: 1,
        revents: 0,
    };
    let n = unsafe { poll(&mut p, 1, 0) };
    need(n == 1 && p.revents & 1 != 0, "tool PIDFD not retired")?;
    h.guard()?;
    need(status.success(), "selected tool failed")
}
fn preflight(p: &Plan) -> io::Result<Vec<Held>> {
    root()?;
    release(CUR)?;
    pci()?;
    need(
        txt("/sys/kernel/security/lockdown", 128)?.starts_with("[none] "),
        "lockdown active",
    )?;
    need(
        txt("/proc/sys/kernel/random/boot_id", 64)?.trim() == BOOT,
        "original source boot changed; requalification required",
    )?;
    for (file, want) in [
        ("identity", "SP5100 TCO timer"),
        ("state", "inactive"),
        ("nowayout", "0"),
    ] {
        need(
            txt(&format!("/sys/class/watchdog/watchdog0/{file}"), 128)?.trim() == want,
            "original watchdog state differs",
        )?;
    }
    for path in ["/sys/kernel/kexec_loaded", "/sys/kernel/kexec_crash_loaded"] {
        need(txt(path, 64)?.trim() == "0", "another kexec image loaded")?;
    }
    let pins = [
        (
            "/boot/vmlinuz-7.0.14-p4cred1",
            "83d50d51be0f6a2d574f6b04ab80205613383c60da7b96788c9c3122efb7b5ad",
        ),
        (KERNEL, KSHA),
        (
            "/boot/initrd.img-7.0.14-p4cred1",
            "d9fd106a34f018fcf9805ce740b7aa3ab45cf18f3aaa1ba1335be4d4c6f8866d",
        ),
        (
            "/boot/grub/grub.cfg",
            "5a4bc7834d5d60ac57b25182edad08e0cb6f30981e90c049d38335ae07a8cd40",
        ),
        (
            GRUB,
            "0e8344eff0b558d225092d5ccc2aef2247f81e3d829e2edfe48eb04a19fdbc11",
        ),
        (
            KEXEC,
            "4d042bac2a519f942d98b445ed3e39a3b8a5c6925b6b8465a1c04cfb6c5deffe",
        ),
        (&p.initrd, &p.sha),
        (EDIT, &p.edit_sha),
        (SYSTEMCTL, &p.systemctl_sha),
    ];
    let mut hs = Vec::new();
    for (path, sha) in pins {
        hs.push(Held::pin(path, sha)?);
    }
    let cfg = txt("/boot/grub/grub.cfg", 32768)?;
    let next_default = ["set default=\"$", "{next_entry}\""].concat();
    need(
        cfg.contains(&next_default)
            && cfg.contains("save_env next_entry")
            && cfg
                .contains("gnulinux-7.0.14-p4cred1-advanced-01c27223-3933-481e-9836-7bd0ef1be8c9"),
        "audited one-shot GRUB fallback logic differs",
    )?;
    let env = env_map(&fs::read(GRUB)?)?;
    need(
        env.get("next_entry").map(|s| s.is_empty()).unwrap_or(true),
        "preexisting GRUB one-shot entry",
    )?;
    for h in &hs {
        h.guard()?;
    }
    Ok(hs)
}
fn syswrite(p: &str, b: &[u8]) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .custom_flags(NOFOLLOW | CLOEXEC)
        .open(p)?
        .write_all(b)
}
fn restore_prearm(before: &BTreeMap<String, String>, hs: &[Held]) -> io::Result<()> {
    let find = |p: &str| hs.iter().find(|h| h.path == Path::new(p)).unwrap();
    let after = env_map(&fs::read(GRUB)?)?;
    if &after != before {
        expected_env(before, &after)?;
        if let Some(v) = before.get("next_entry") {
            tool(find(EDIT), &[GRUB, "set", &format!("next_entry={v}")])?;
        } else {
            tool(find(EDIT), &[GRUB, "unset", "next_entry"])?;
        }
        need(
            env_map(&fs::read(GRUB)?)? == *before,
            "pre-arm GRUB rollback differs",
        )?;
    }
    if txt("/sys/kernel/kexec_loaded", 64)?.trim() == "1" {
        tool(find(KEXEC), &["-s", "-u"])?;
    }
    need(
        txt("/sys/kernel/kexec_loaded", 64)?.trim() == "0",
        "pre-arm kexec rollback failed",
    )
}
fn handover(p: &Plan) -> io::Result<()> {
    let hs = preflight(p)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(NOFOLLOW | CLOEXEC)
        .open("/run/droidloom-pocket4-watchdog-transition.lock")?;
    let lm = lock.metadata()?;
    need(
        lm.is_file() && lm.uid() == 0 && lm.nlink() == 1 && lm.mode() & 0o077 == 0,
        "foreign transition lock",
    )?;
    if unsafe { flock(lock.as_raw_fd(), 2 | 4) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // Recheck after acquiring the sole-controller lock.
    for h in &hs {
        h.guard()?;
    }
    need(
        txt("/sys/kernel/kexec_loaded", 64)?.trim() == "0",
        "kexec changed before controller lock",
    )?;
    let find = |path: &str| hs.iter().find(|h| h.path == Path::new(path)).unwrap();
    let before = env_map(&fs::read(GRUB)?)?;
    let mut nonce = [0; 16];
    need(
        unsafe { getrandom(nonce.as_mut_ptr().cast(), 16, 0) } == 16,
        "random nonce",
    )?;
    let cmd = cmdline(&p.cmd, nonce)?;
    let prepared = (|| {
        tool(
            find(EDIT),
            &[GRUB, "set", &format!("next_entry={FALLBACK}")],
        )?;
        expected_env(&before, &env_map(&fs::read(GRUB)?)?)?;
        tool(
            find(KEXEC),
            &[
                "-s",
                "-l",
                KERNEL,
                &format!("--initrd={}", p.initrd),
                &format!("--command-line={cmd}"),
            ],
        )?;
        need(
            txt("/sys/kernel/kexec_loaded", 64)?.trim() == "1",
            "own image did not load",
        )?;
        // Any MMIO access or flag change belongs only to this explicit actuating
        // command. plancheck never opens /dev/mem or /dev/watchdog.
        let r = Reg::open()?;
        let (c, n) = r.read();
        control(c, n, false)?;
        Ok::<_, io::Error>(r)
    })();
    let mut r = match prepared {
        Ok(r) => r,
        Err(e) => {
            let cleanup = restore_prearm(&before, &hs);
            return Err(err(&format!(
                "pre-arm preparation failed: {e}; rollback={cleanup:?}"
            )));
        }
    };
    let deadline = now()?
        .checked_add(SOURCE_END)
        .ok_or_else(|| err("source deadline overflow"))?;
    if let Err(e) = syswrite("/sys/class/watchdog/watchdog0/nowayout", b"1\n").and_then(|_| {
        need(
            txt("/sys/class/watchdog/watchdog0/nowayout", 64)?.trim() == "1",
            "nowayout latch failed",
        )
    }) {
        if r.read().0 & 1 != 0 {
            reset_wait(&format!("unexpected activation during nowayout: {e}"));
        }
        let cleanup = restore_prearm(&before, &hs);
        return Err(err(&format!(
            "inactive nowayout failure: {e}; rollback={cleanup:?}"
        )));
    }
    let opened = OpenOptions::new()
        .write(true)
        .custom_flags(NOFOLLOW | CLOEXEC)
        .open("/dev/watchdog0");
    let wd = match opened {
        Ok(f) => f,
        Err(e) => {
            if r.read().0 & 1 != 0 {
                reset_wait(&format!("watchdog open partially activated: {e}"));
            }
            let cleanup = restore_prearm(&before, &hs);
            return Err(err(&format!(
                "nowayout latched but START=0, open failed: {e}; rollback={cleanup:?}"
            )));
        }
    };
    // From the successful open onward, no error can drop the active owner and
    // pretend recovery. All failures park without ping; hardware expiry resets
    // into the verified one-shot fallback. Do not invoke reboot while bound:
    // that notifier bypasses nowayout and would stop the timer.
    let active = (|| {
        let mut t = HW as i32;
        if unsafe { ioctl(wd.as_raw_fd(), 0xc0045706u64, &mut t as *mut i32) } < 0 {
            return Err(io::Error::last_os_error());
        }
        need(t == HW as i32, "SETTIMEOUT changed requested value")?;
        if unsafe { ioctl(wd.as_raw_fd(), 0x80045707u64, &mut t as *mut i32) } < 0 {
            return Err(io::Error::last_os_error());
        }
        need(t == HW as i32, "GETTIMEOUT differs")?;
        if unsafe { ioctl(wd.as_raw_fd(), 0x80045705u64, 0usize) } < 0 {
            return Err(io::Error::last_os_error());
        }
        need(now()? < deadline, "deadline before unbind")?;
        r.ping(deadline)?;
        syswrite(
            "/sys/bus/platform/drivers/sp5100-tco/unbind",
            b"sp5100-tco\n",
        )?;
        unbound()?;
        need(now()? < deadline, "deadline after unbind")?;
        r.ping(deadline)?;
        tool(find(SYSTEMCTL), &["kexec", "--no-block"])?;
        eprintln!(
            "P4_KEXEC_REQUESTED nonce={} source_deadline_boottime_ms={deadline}",
            hex(&nonce)
        );
        Ok::<(), io::Error>(())
    })();
    if let Err(e) = active {
        reset_wait(&format!("post-activation failure: {e}"));
    }
    // Systemd performs the normal sync/unmount sequence. Its SIGTERM can end
    // this process; the unbound timer remains running. A stalled shutdown is
    // bounded by this fixed source deadline plus the hardware timeout.
    loop {
        match now() {
            Ok(n) if n < deadline => {}
            _ => reset_wait("systemd did not complete the source handover"),
        }
        if let Err(e) = r.ping(deadline) {
            reset_wait(&format!("source ping: {e}"));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

const INIT_HOOK: &str = r#"
# Pocket4 shared-kernel bounded trial. The helper never starts a stopped timer.
case " $(cat /proc/cmdline) " in
  *" p4_wdt_trial="*)
    /sbin/droidloom-pocket4-watchdog early &
    if ! /sbin/droidloom-pocket4-watchdog probe; then
      echo "Pocket4 watchdog ownership failed; awaiting hardware fallback" >&2
      while :; do sleep 60; done
    fi
    ;;
esac
"#;
const UNIT:&str="[Unit]\nDescription=Pocket4 shared-kernel trial watchdog owner\nDefaultDependencies=no\nAfter=local-fs.target\nBefore=multi-user.target shutdown.target\nConflicts=shutdown.target\nWants=droidloom-boot-trial-health.service\nConditionKernelCommandLine=p4_wdt_trial\n\n[Service]\nType=simple\nExecStart=/usr/libexec/droidloom-pocket4-watchdog steady\nExecStop=/usr/libexec/droidloom-pocket4-watchdog prepare-shutdown\nRestart=no\nKillMode=control-group\nTimeoutStopSec=5\nOOMScoreAdjust=-900\n\n[Install]\nWantedBy=multi-user.target\n";
fn derive(init: &str, out: &str) -> io::Result<()> {
    let held = Held::open(init, 16384, false)?;
    need(
        held.sha == unhex::<32>(ORIGINAL_INIT)?,
        "original complete r13 init differs",
    )?;
    let text = fs::read_to_string(init)?;
    let anchor = "mount -t devtmpfs -o nosuid,mode=0755 udev /dev\n";
    need(
        text.matches(anchor).count() == 1,
        "unique original early init anchor",
    )?;
    let next = text.replacen(anchor, &format!("{anchor}{INIT_HOOK}"), 1);
    let dir = Path::new(out);
    fs::create_dir(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let exe = fs::read("/proc/self/exe")?;
    let policy = lifecycle::policy();
    let mut pins = Vec::new();
    for (name, bytes, mode) in [
        ("init", next.as_bytes(), 0o755),
        ("droidloom-pocket4-watchdog", exe.as_slice(), 0o755),
        ("droidloom-pocket4-watchdog.service", UNIT.as_bytes(), 0o644),
        (
            "droidloom-boot-trial-health.service",
            lifecycle::TRIAL_HEALTH_UNIT.as_bytes(),
            0o644,
        ),
        ("boot-health.conf", policy.as_bytes(), 0o644),
        (
            "droidloom-pocket4-watchdog.conf",
            b"blacklist sp5100_tco\ninstall sp5100_tco /bin/false\n".as_slice(),
            0o644,
        ),
    ] {
        let p = dir.join(name);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(NOFOLLOW)
            .open(&p)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        let mut h = Sha::new();
        h.update(bytes);
        pins.push(format!("{} {} {}", hex(&h.finish()), bytes.len(), name));
    }
    held.guard()?;
    let manifest=format!("schema=pocket4-watchdog-normal-producer-inputs-v1\noriginal_init_sha256={ORIGINAL_INIT}\noriginal_initramfs_sha256=ef47aaa1e203c0a3df54839d2196735845924c1ff767e167a415603a992f6a9e\nselected_kernel_sha256={KSHA}\ntrial_deadline_boottime_ms={BOOT_END}\nhardware_timeout_seconds={HW}\nrequired_kernel_argument=module_blacklist=sp5100_tco\nruntime_qualified=false\nnormal_producer_reassembly_required=true\nsource_tree_modified=false\n{}\n",pins.join("\n"));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("MANIFEST.txt"))?;
    f.write_all(manifest.as_bytes())?;
    f.sync_all()?;
    println!("{manifest}");
    Ok(())
}
fn main() {
    let a: Vec<_> = std::env::args().collect();
    let result=match a.get(1).map(String::as_str){
  Some("early")if a.len()==2=>early(),
  Some("probe")if a.len()==2=>probe(),
  Some("steady")if a.len()==2=>steady(),
  Some("accept")if a.len()==2=>accept(),
  Some("prepare-shutdown")if a.len()==2=>prepare_shutdown(),
  Some("host-health")if a.len()==3&&a[2]=="normal"=>health::check(health::Mode::Normal),
  Some("host-health")if a.len()==3&&a[2]=="trial"=>Ctx::read().and_then(|_|health::check(health::Mode::Trial)),
  Some("plancheck")if a.len()==3=>Plan::read(&a[2]).and_then(|p|{let h=preflight(&p)?;for f in h{println!("{} {} {}",hex(&f.sha),f.id[6],f.path.display());}println!("READ_ONLY_PREFLIGHT_OK: no device open, mode write, image load, service change or boot");Ok(())}),
  Some("handover")if a.len()==4&&a[3]=="--execute-bounded-trial"=>Plan::read(&a[2]).and_then(|p|handover(&p)),
  Some("derive-inputs")if a.len()==4=>derive(&a[2],&a[3]),
  Some("derive-lifecycle")if a.len()==3=>lifecycle::derive(&a[2]),
  _=>Err(err("usage: plancheck PLAN | handover PLAN --execute-bounded-trial | early | probe | steady | accept | prepare-shutdown | host-health normal|trial | derive-inputs ORIGINAL_INIT NEW_DIR | derive-lifecycle NEW_DIR"))
 };
    if let Err(e) = result {
        eprintln!("P4_WATCHDOG_ERROR: {e}");
        if a.get(1).map(String::as_str) == Some("early") {
            reset_wait("early ownership failed before the first ping");
        }
        std::process::exit(1);
    }
}
// Complete SHA-256 pins without an external crypto/shared-library dependency.
struct Sha {
    s: [u32; 8],
    buf: [u8; 64],
    used: usize,
    len: u64,
}
impl Sha {
    fn new() -> Self {
        Self {
            s: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
            used: 0,
            len: 0,
        }
    }
    fn update(&mut self, mut b: &[u8]) {
        self.len = self
            .len
            .checked_add(b.len() as u64)
            .expect("SHA byte overflow");
        if self.used != 0 {
            let n = (64 - self.used).min(b.len());
            self.buf[self.used..self.used + n].copy_from_slice(&b[..n]);
            self.used += n;
            b = &b[n..];
            if self.used == 64 {
                let block = self.buf;
                self.block(&block);
                self.used = 0;
            }
        }
        while b.len() >= 64 {
            self.block(b[..64].try_into().unwrap());
            b = &b[64..];
        }
        if !b.is_empty() {
            self.buf[..b.len()].copy_from_slice(b);
            self.used = b.len();
        }
    }
    fn block(&mut self, b: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let a = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let z = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(a)
                .wrapping_add(w[i - 7])
                .wrapping_add(z);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.s;
        for i in 0..64 {
            let s = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t = h
                .wrapping_add(s)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                .wrapping_add((a & b) ^ (a & c) ^ (b & c));
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t);
            d = c;
            c = b;
            b = a;
            a = t.wrapping_add(t2);
        }
        for (x, y) in self.s.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *x = x.wrapping_add(y);
        }
    }
    fn finish(mut self) -> [u8; 32] {
        let bits = self.len.checked_mul(8).expect("SHA bit overflow");
        let mut tail = [0; 128];
        tail[..self.used].copy_from_slice(&self.buf[..self.used]);
        tail[self.used] = 0x80;
        let n = if self.used < 56 { 64 } else { 128 };
        tail[n - 8..n].copy_from_slice(&bits.to_be_bytes());
        self.block(tail[..64].try_into().unwrap());
        if n == 128 {
            self.block(tail[64..].try_into().unwrap());
        }
        let mut out = [0; 32];
        for (i, v) in self.s.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
        }
        out
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_scm_peer_reply_and_rights_rejection() {
        let id = unsafe { getpid() };
        let server = Socket::abstract_name(format!("p4-wdt-test-server-{id}").as_bytes()).unwrap();
        let client = Socket::abstract_name(format!("p4-wdt-test-client-{id}").as_bytes()).unwrap();
        let c = Ctx {
            nonce: [0x31; 16],
            boot: [0x42; 16],
        };
        let b = packet(c, 4, 1, 0);
        client
            .s
            .send_to_addr(&b, &server.s.local_addr().unwrap())
            .unwrap();
        let m = receive(&server.s).unwrap();
        assert_eq!(m.cred.pid, id);
        assert_eq!(m.cred.uid, unsafe { geteuid() });
        assert_eq!(parse(&m.bytes, c).unwrap(), (4, 1, 0));
        let sha = own_sha().unwrap();
        if unsafe { geteuid() == 0 && getegid() == 0 } {
            let peer = Peer::new(m.cred, sha).unwrap();
            peer.guard(m.cred).unwrap();
            assert!(peer.alive().unwrap());
        } else {
            assert!(Peer::new(m.cred, sha).is_err());
        }
        answer(&server.s, &m, &packet(c, 0x84, 1, 1)).unwrap();
        let r = receive(&client.s).unwrap();
        assert_eq!(r.cred.pid, id);
        assert_eq!(parse(&r.bytes, c).unwrap(), (0x84, 1, 1));
        client
            .s
            .send_to_addr(&b[..79], &server.s.local_addr().unwrap())
            .unwrap();
        assert!(receive(&server.s).is_err());
        // Actual received SCM_RIGHTS must be rejected and closed, not leaked.
        let null = File::open("/dev/null").unwrap();
        let count = || fs::read_dir("/proc/self/fd").unwrap().count();
        let before = count();
        use std::os::linux::net::SocketAddrExt;
        let destination = server.s.local_addr().unwrap();
        let name = destination.as_abstract_name().unwrap();
        let mut addr = [0u8; 110];
        addr[..2].copy_from_slice(&1u16.to_ne_bytes());
        addr[3..3 + name.len()].copy_from_slice(name);
        let mut ctl = [0usize; 3];
        let cm = Cmsg {
            len: 20,
            level: 1,
            kind: 1,
        };
        unsafe {
            std::ptr::write_unaligned(ctl.as_mut_ptr().cast::<Cmsg>(), cm);
            std::ptr::write_unaligned(
                ctl.as_mut_ptr().cast::<u8>().add(16).cast::<i32>(),
                null.as_raw_fd(),
            );
        }
        let mut bytes = b;
        let mut iov = Iov {
            base: bytes.as_mut_ptr().cast(),
            len: PACKET,
        };
        let msg = Msg {
            name: addr.as_mut_ptr().cast(),
            namelen: (3 + name.len()) as u32,
            iov: &mut iov,
            iovlen: 1,
            control: ctl.as_mut_ptr().cast(),
            controllen: 24,
            flags: 0,
        };
        assert_eq!(
            unsafe { sendmsg(client.s.as_raw_fd(), &msg, 0x4000) },
            PACKET as isize
        );
        assert!(receive(&server.s).is_err());
        assert_eq!(count(), before);
    }

    #[test]
    fn full_sha_vectors_and_streamed_boundaries() {
        for (s, want) in [
            (
                b"".as_slice(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc".as_slice(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
        ] {
            let mut h = Sha::new();
            h.update(s);
            assert_eq!(hex(&h.finish()), want);
        }
        let input = vec![b'a'; 1_000_000];
        let mut h = Sha::new();
        for b in input.chunks(13) {
            h.update(b);
        }
        assert_eq!(
            hex(&h.finish()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }
    #[test]
    fn ping_never_arms_stops_changes_action_or_reprograms_count() {
        for c in [0, 4, 8, 12, 5, 9] {
            assert!(ping_bits(c, 120).is_err());
        }
        assert!(ping_bits(1, 0).is_err());
        assert!(ping_bits(1, HW + 1).is_err());
        for c in [1, 3, 0x101, 0xffff_fff1] {
            let v = ping_bits(c, 1).unwrap();
            assert_eq!(v, c | 0x80);
            assert_eq!(v & !0x80, c & !0x80);
        }
    }
    #[test]
    fn original_boot_deadline_cannot_be_extended_by_renewal_or_restart() {
        let mut p = Policy::new();
        p.accept(1, 1, BOOT_END - 1000).unwrap();
        p.accept(2, 2, BOOT_END - 1).unwrap();
        assert!(!p.feed(BOOT_END, true));
        assert!(p.accept(3, 3, BOOT_END).is_err());
        assert!(!Policy::new().feed(BOOT_END, true));
    }
    #[test]
    fn probe_reports_four_states_without_changing_policy_or_deadlines() {
        let c = Ctx {
            nonce: [0x31; 16],
            boot: [0x42; 16],
        };
        let observe = |p: &Policy, expected: u64| {
            let before = (p.committed, p.owner, p.end, p.seq, p.shutdown_end);
            let deadline = p.deadline();
            // Exercise the status response's real wire codec repeatedly. A
            // status request must neither attach an owner nor renew its lease.
            for seq in 1..=3 {
                let response = packet(c, 0x84, seq, p.state());
                assert_eq!(parse(&response, c).unwrap(), (0x84, seq, expected));
                assert_eq!(p.deadline(), deadline);
                assert_eq!(
                    (p.committed, p.owner, p.end, p.seq, p.shutdown_end),
                    before
                );
            }
        };
        let mut p = Policy::new();
        observe(&p, 0);
        assert_eq!(p.deadline(), BOOT_END);
        assert!(!p.feed(BOOT_END, true));

        p.accept(1, 1, 100).unwrap();
        observe(&p, 1);
        assert_eq!(p.deadline(), 100 + LEASE);
        assert!(!p.feed(100 + LEASE, true));
        assert!(!p.feed(101, false));

        p.accept(3, 2, 101).unwrap();
        observe(&p, 2);
        assert_eq!(p.deadline(), 101 + LEASE);
        assert!(!p.feed(101 + LEASE, true));
        assert!(!p.feed(102, false));

        p.accept(5, 3, 102).unwrap();
        observe(&p, 3);
        assert_eq!(p.deadline(), 102 + SHUTDOWN_END);
        assert!(p.feed(103, false));
        assert!(!p.feed(102 + SHUTDOWN_END, true));
        assert!(p.accept(2, 4, 103).is_err());
    }
    #[test]
    fn probe_unaccepted_shutdown_stays_state_three_and_boot_bounded() {
        let mut p = Policy::new();
        p.accept(1, 1, BOOT_END - 1000).unwrap();
        assert_eq!(p.state(), 1);
        p.accept(5, 2, BOOT_END - 999).unwrap();
        assert!(!p.committed);
        assert_eq!(p.state(), 3);
        assert_eq!(p.deadline(), BOOT_END);
        assert!(!p.feed(BOOT_END, false));
        assert!(p.accept(3, 3, BOOT_END - 998).is_err());
    }
    #[test]
    fn steady_requires_original_live_owner_sequence_and_unexpired_lease() {
        let mut p = Policy::new();
        assert!(p.accept(3, 1, 0).is_err());
        p.accept(1, 1, 100).unwrap();
        assert!(p.accept(2, 1, 101).is_err());
        p.accept(3, 2, 102).unwrap();
        assert!(p.feed(5000, true));
        assert!(!p.feed(5000, false));
        assert!(!p.feed(102 + LEASE, true));
        assert!(p.accept(2, 3, 102 + LEASE).is_err());
    }
    #[test]
    fn authenticated_shutdown_has_one_nonrenewable_deadline() {
        let mut p = Policy::new();
        assert!(p.accept(5, 1, 10).is_err());
        p.accept(1, 1, 100).unwrap();
        p.accept(3, 2, 101).unwrap();
        p.accept(5, 3, 102).unwrap();
        assert_eq!(p.state(), 3);
        assert_eq!(p.deadline(), 102 + SHUTDOWN_END);
        assert!(p.feed(103, false));
        assert!(!p.feed(102 + SHUTDOWN_END, true));
        assert!(p.accept(2, 4, 103).is_err());
        assert!(p.accept(3, 4, 103).is_err());
        assert!(p.accept(5, 4, 103).is_err());
    }
    #[test]
    fn shutdown_never_extends_unaccepted_trial_boot_deadline() {
        let mut p = Policy::new();
        p.accept(1, 1, BOOT_END - 1000).unwrap();
        p.accept(5, 2, BOOT_END - 999).unwrap();
        assert_eq!(p.deadline(), BOOT_END);
        assert!(!p.feed(BOOT_END, false));
    }
    #[test]
    fn fixed_packet_rejects_wrong_boot_width_reserved_bytes() {
        let c = Ctx {
            nonce: [1; 16],
            boot: [2; 16],
        };
        let b = packet(c, 1, 1, 0);
        assert_eq!(parse(&b, c).unwrap(), (1, 1, 0));
        assert!(parse(&b[..79], c).is_err());
        let mut x = b;
        x[24] ^= 1;
        assert!(parse(&x, c).is_err());
        let mut x = b;
        x[79] = 1;
        assert!(parse(&x, c).is_err());
    }
    #[test]
    fn blacklist_preserves_other_modules_and_rejects_duplicates() {
        let s = cmdline("root=x module_blacklist=bad_driver quiet", [3; 16]).unwrap();
        assert!(s.contains("module_blacklist=bad_driver,sp5100_tco"));
        assert!(s.contains("quiet p4_wdt_trial="));
        assert!(cmdline("module_blacklist=a module_blacklist=b", [0; 16]).is_err());
    }
    #[test]
    fn fallback_changes_only_next_entry() {
        let before = BTreeMap::from([
            ("saved_entry".into(), "ordinary".into()),
            ("next_entry".into(), "".into()),
        ]);
        let mut after = before.clone();
        after.insert("next_entry".into(), FALLBACK.into());
        expected_env(&before, &after).unwrap();
        after.insert("saved_entry".into(), "foreign".into());
        assert!(expected_env(&before, &after).is_err());
    }
    #[test]
    fn actual_grub_environment_warning_is_not_an_assignment() {
        let mut observed = b"# GRUB Environment Block\n# WARNING: Do not edit this file by tools other than grub-editenv!!!\nnext_entry=\n".to_vec();
        observed.resize(1024, b'#');
        assert_eq!(
            env_map(&observed).unwrap(),
            BTreeMap::from([("next_entry".into(), String::new())])
        );
        let mut duplicate = b"# GRUB Environment Block\nnext_entry=\nnext_entry=foreign\n".to_vec();
        duplicate.resize(1024, b'#');
        assert!(env_map(&duplicate).is_err());
        let mut foreign =
            b"# GRUB Environment Block\n# ignored next_entry=foreign\nnext_entry=\n".to_vec();
        foreign.resize(1024, b'#');
        assert!(env_map(&foreign).is_err());
    }
    #[test]
    fn plan_duplicate_and_malformed_keys_are_rejected() {
        assert!(pairs("x=1\nx=2\n").is_err());
        assert!(pairs("x\n").is_err());
    }
}
