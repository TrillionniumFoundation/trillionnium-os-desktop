//! Actual read-only host admission for the shared-kernel boot lifecycle.
//! No watchdog/memory device is opened; no services, modules or GRUB are changed.
use super::*;
use std::net::{SocketAddr, TcpStream};
use std::os::unix::process::CommandExt;
use std::process::Stdio;
use std::time::Instant;

const POLICY: &str = "/etc/droidloom/boot-health.conf";
const LIMIT: usize = 65_536;
const TIMEOUT: Duration = Duration::from_secs(2);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Trial,
    Normal,
}

#[derive(Debug)]
struct Config {
    units: Vec<String>,
    ssh: SocketAddr,
    minimum_free_bytes: u64,
}
impl Config {
    fn parse(s: &str) -> io::Result<Self> {
        let mut m = pairs(s)?;
        need(
            m.remove("schema").as_deref() == Some("pocket4-host-health-v1"),
            "host-health schema",
        )?;
        need(
            m.remove("kernel_release").as_deref() == Some(TARGET),
            "host-health selected kernel",
        )?;
        need(
            m.remove("root_argument").as_deref() == Some(ROOTARG),
            "host-health selected root",
        )?;
        need(
            m.remove("required_lsms").as_deref() == Some("apparmor,selinux"),
            "host-health required LSMs",
        )?;
        let raw = m
            .remove("critical_units")
            .ok_or_else(|| err("critical units absent"))?;
        let units: Vec<_> = raw.split(',').map(str::to_owned).collect();
        need(
            !units.is_empty() && units.len() <= 16,
            "critical unit roster bound",
        )?;
        let mut seen = std::collections::BTreeSet::new();
        for unit in &units {
            need(
                unit.len() <= 128
                    && unit.ends_with(".service")
                    && !unit.starts_with('-')
                    && unit
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
                    && seen.insert(unit),
                "invalid/duplicate critical service",
            )?;
        }
        // These are actual Pocket4 unit names, read from the machine before
        // authoring this policy. Config cannot erase required health checks.
        for name in [
            "ssh.service",
            "NetworkManager.service",
            "gdm.service",
            "user@1000.service",
            "systemd-logind.service",
        ] {
            need(
                units.iter().any(|v| v == name),
                "required Pocket4 service omitted",
            )?;
        }
        let ssh: SocketAddr = m
            .remove("ssh_endpoint")
            .ok_or_else(|| err("SSH endpoint absent"))?
            .parse()
            .map_err(|_| err("invalid numeric SSH endpoint"))?;
        need(
            ssh.ip().is_loopback() && ssh.port() == 22,
            "SSH probe must be loopback port 22",
        )?;
        let minimum_free_bytes = m
            .remove("minimum_free_bytes")
            .ok_or_else(|| err("free space requirement absent"))?
            .parse::<u64>()
            .map_err(|_| err("invalid free space requirement"))?;
        need(
            ((1u64 << 30)..=(1u64 << 40)).contains(&minimum_free_bytes),
            "free space requirement outside 1 GiB..1 TiB",
        )?;
        need(m.is_empty(), "unknown host-health policy field")?;
        Ok(Self {
            units,
            ssh,
            minimum_free_bytes,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UnitIdentity {
    unit: String,
    pid: u32,
    invocation: String,
    start_ticks: u64,
}
fn unit_identity(unit: &str, output: &str, proc_stat: &str) -> io::Result<UnitIdentity> {
    let m = pairs(output)?;
    for (key, value) in [
        ("LoadState", "loaded"),
        ("ActiveState", "active"),
        ("SubState", "running"),
    ] {
        need(
            m.get(key).map(String::as_str) == Some(value),
            "critical service is not running",
        )?;
    }
    let pid = m
        .get("MainPID")
        .ok_or_else(|| err("service PID absent"))?
        .parse::<u32>()
        .map_err(|_| err("invalid service PID"))?;
    need(pid > 1, "critical service has no live main process")?;
    let invocation = m
        .get("InvocationID")
        .ok_or_else(|| err("service invocation absent"))?
        .clone();
    need(
        invocation.len() == 32
            && invocation.bytes().all(|v| v.is_ascii_hexdigit())
            && invocation.bytes().any(|v| v != b'0'),
        "invalid service invocation",
    )?;
    let (proc_pid, _) = proc_stat
        .split_once(' ')
        .ok_or_else(|| err("proc stat PID missing"))?;
    need(
        proc_pid.parse::<u32>().ok() == Some(pid),
        "service process identity differs",
    )?;
    let end = proc_stat
        .rfind(')')
        .ok_or_else(|| err("proc stat name missing"))?;
    let fields: Vec<_> = proc_stat[end + 1..].split_ascii_whitespace().collect();
    need(
        fields.len() >= 20 && !matches!(fields[0], "Z" | "X" | "x"),
        "critical service process is dead",
    )?;
    let start_ticks = fields[19]
        .parse::<u64>()
        .map_err(|_| err("proc start time invalid"))?;
    need(start_ticks > 0, "proc start time missing")?;
    Ok(UnitIdentity {
        unit: unit.to_owned(),
        pid,
        invocation,
        start_ticks,
    })
}
fn root_mount(s: &str) -> io::Result<String> {
    let mut roots = Vec::new();
    for line in s.lines() {
        let (left, right) = line
            .split_once(" - ")
            .ok_or_else(|| err("malformed mountinfo"))?;
        let a: Vec<_> = left.split_ascii_whitespace().collect();
        let b: Vec<_> = right.split_ascii_whitespace().collect();
        need(a.len() >= 6 && b.len() >= 3, "malformed mountinfo fields")?;
        if a[4] == "/" {
            need(
                a[5].split(',').any(|v| v == "rw")
                    && !a[5].split(',').any(|v| v == "ro")
                    && b[2].split(',').any(|v| v == "rw"),
                "host root is not writable",
            )?;
            need(b[0] == "ext4", "host root filesystem differs")?;
            roots.push(format!("{}:{}:{}:{}", a[0], a[2], b[0], b[1]));
        }
    }
    need(roots.len() == 1, "host root mount is ambiguous")?;
    Ok(roots.remove(0))
}
fn check_cmdline(s: &str, mode: Mode) -> io::Result<()> {
    let words: Vec<_> = s.split_ascii_whitespace().collect();
    need(
        words.iter().filter(|v| v.starts_with("root=")).count() == 1 && words.contains(&ROOTARG),
        "live root argument differs",
    )?;
    let trials: Vec<_> = words
        .iter()
        .filter_map(|v| v.strip_prefix("p4_wdt_trial="))
        .collect();
    let blacklisted = words
        .iter()
        .filter_map(|v| v.strip_prefix("module_blacklist="))
        .any(|v| v.split(',').any(|name| name == "sp5100_tco"));
    match mode {
        Mode::Trial => {
            need(
                trials.len() == 1 && blacklisted,
                "trial lifecycle arguments absent",
            )?;
            let _ = unhex::<16>(trials[0])?;
            Ok(())
        }
        Mode::Normal => need(
            trials.is_empty() && !blacklisted,
            "normal boot still has trial-only arguments",
        ),
    }
}
fn validate_banner(b: &[u8]) -> io::Result<()> {
    need(
        b.len() <= 255 && b.starts_with(b"SSH-2.0-") && b.ends_with(b"\n") && !b.contains(&0),
        "SSH daemon did not return a protocol banner",
    )
}

extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
    fn fcntl(fd: i32, op: i32, ...) -> i32;
}
/// Only pinned read-only systemctl queries, with bounded stdout and child life.
fn query(args: &[&str]) -> io::Result<String> {
    let h = Held::open(SYSTEMCTL, 32 * 1024 * 1024, true)?;
    let mut child = Command::new(format!("/proc/self/fd/{}", h.f.as_raw_fd()))
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    let mut pipe = child
        .stdout
        .take()
        .ok_or_else(|| err("systemctl output missing"))?;
    let flags = unsafe { fcntl(pipe.as_raw_fd(), 3) };
    if flags < 0 || unsafe { fcntl(pipe.as_raw_fd(), 4, flags | 0x800) } < 0 {
        let e = io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    let deadline = Instant::now() + TIMEOUT;
    let mut bytes = Vec::new();
    let mut status = None;
    let mut eof = false;
    let result = (|| {
        loop {
            let mut b = [0; 4096];
            match pipe.read(&mut b) {
                Ok(0) => eof = true,
                Ok(n) => {
                    bytes.extend_from_slice(&b[..n]);
                    need(bytes.len() <= LIMIT, "systemctl health output bound")?;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
            if status.is_none() {
                status = child.try_wait()?;
            }
            if eof && status.is_some() {
                break;
            }
            need(
                Instant::now() < deadline,
                "systemctl health query timed out",
            )?;
            std::thread::sleep(Duration::from_millis(5));
        }
        need(status.unwrap().success(), "systemctl health query failed")?;
        h.guard()?;
        String::from_utf8(bytes).map_err(|_| err("systemctl health output is not UTF-8"))
    })();
    if result.is_err() && status.is_none() {
        // The owned, still-unreaped group leader cannot have its PID recycled.
        unsafe {
            kill(-(child.id() as i32), 9);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}
fn ssh_banner(address: SocketAddr) -> io::Result<()> {
    let mut stream = TcpStream::connect_timeout(&address, TIMEOUT)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    let deadline = Instant::now() + TIMEOUT;
    let mut banner = Vec::new();
    loop {
        need(Instant::now() < deadline, "SSH protocol banner timed out")?;
        let mut b = [0];
        need(stream.read(&mut b)? == 1, "SSH closed without a banner")?;
        banner.push(b[0]);
        need(banner.len() <= 255, "SSH protocol banner exceeded bound")?;
        if b[0] == b'\n' {
            return validate_banner(&banner);
        }
    }
}
fn free_root_bytes() -> io::Result<u64> {
    let f = File::open("/")?;
    let mut raw = [0i64; 32];
    if unsafe { fstatfs(f.as_raw_fd(), raw.as_mut_ptr().cast()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    need(
        raw[1] > 0 && raw[4] >= 0,
        "invalid root filesystem counters",
    )?;
    (raw[1] as u64)
        .checked_mul(raw[4] as u64)
        .ok_or_else(|| err("root free space overflow"))
}

const SELINUX_FS_MAGIC: u64 = 0xf97cff8c;
const MAX_POLICY_BYTES: u64 = 64 * 1024 * 1024;
fn loaded_policy_digest(mut source: impl Read, length: u64, end: Instant) -> io::Result<[u8; 32]> {
    need(
        (32..=MAX_POLICY_BYTES).contains(&length),
        "loaded SELinux policy has an invalid bounded length",
    )?;
    let mut header = [0u8; 16];
    source.read_exact(&mut header)?;
    need(
        u32::from_le_bytes(header[..4].try_into().unwrap()) == SELINUX_FS_MAGIC as u32
            && u32::from_le_bytes(header[4..8].try_into().unwrap()) == 8
            && &header[8..] == b"SE Linux",
        "loaded SELinux policy lacks the kernel policydb serialization header",
    )?;
    let mut digest = Sha::new();
    digest.update(&header);
    let mut left = length - header.len() as u64;
    let mut bytes = [0u8; 65_536];
    while left != 0 {
        need(Instant::now() < end, "loaded SELinux policy read timed out")?;
        let count = usize::try_from(left.min(bytes.len() as u64))
            .map_err(|_| err("policy width overflow"))?;
        source.read_exact(&mut bytes[..count])?;
        digest.update(&bytes[..count]);
        left -= count as u64;
    }
    let mut extra = [0u8; 1];
    need(
        source.read(&mut extra)? == 0,
        "loaded SELinux policy grew beyond its complete snapshot",
    )?;
    need(Instant::now() < end, "loaded SELinux policy read timed out")?;
    Ok(digest.finish())
}
fn loaded_selinux_policy() -> io::Result<[u8; 32]> {
    // sel_open_policy calls security_read_policy under the kernel policy mutex.
    // No policy returns EINVAL; a successful open holds one complete immutable
    // serialized snapshot. Enforcing=1 alone does not establish a loaded policy.
    // Upstream: security/selinux/{selinuxfs.c,ss/services.c,ss/policydb.c}.
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW | CLOEXEC)
        .open("/sys/fs/selinux/policy")?;
    let mut raw = [0i64; 32];
    if unsafe { fstatfs(f.as_raw_fd(), raw.as_mut_ptr().cast()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    need(
        raw[0] as u64 == SELINUX_FS_MAGIC,
        "loaded SELinux policy is outside actual selinuxfs",
    )?;
    let length = f.metadata()?.len();
    loaded_policy_digest(f, length, Instant::now() + TIMEOUT)
}

#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    boot: [u8; 16],
    root: String,
    selinux_policy: [u8; 32],
    units: Vec<UnitIdentity>,
}
fn snapshot(config: &Config, mode: Mode) -> io::Result<Snapshot> {
    release(TARGET)?;
    check_cmdline(&txt("/proc/cmdline", 8192)?, mode)?;
    let lsm = txt("/sys/kernel/security/lsm", 2048)?;
    for name in ["apparmor", "selinux"] {
        need(
            lsm.trim().split(',').any(|v| v == name),
            "required live LSM absent",
        )?;
    }
    need(
        txt("/sys/fs/selinux/enforce", 64)?.trim() == "1",
        "host SELinux is not enforcing",
    )?;
    need(
        txt("/sys/module/apparmor/parameters/enabled", 64)?.trim() == "Y",
        "host AppArmor is disabled",
    )?;
    let selinux_policy = loaded_selinux_policy()?;
    let root = root_mount(&txt("/proc/self/mountinfo", 128 * 1024)?)?;
    need(
        free_root_bytes()? >= config.minimum_free_bytes,
        "host root free space below admission threshold",
    )?;
    ssh_banner(config.ssh)?;
    let mut units = Vec::new();
    for unit in &config.units {
        let output = query(&[
            "show",
            "--no-pager",
            "--property=LoadState,ActiveState,SubState,MainPID,InvocationID",
            unit,
        ])?;
        let fields = pairs(&output)?;
        let pid = fields
            .get("MainPID")
            .ok_or_else(|| err("service PID absent"))?
            .parse::<u32>()
            .map_err(|_| err("service PID invalid"))?;
        let stat = txt(&format!("/proc/{pid}/stat"), 8192)?;
        units.push(unit_identity(unit, &output, &stat)?);
    }
    if mode == Mode::Normal {
        normal_watchdog()?;
    }
    Ok(Snapshot {
        boot: bootid()?,
        root,
        selinux_policy,
        units,
    })
}
fn normal_watchdog() -> io::Result<()> {
    need(
        txt("/sys/class/watchdog/watchdog0/identity", 128)?.trim() == "SP5100 TCO timer",
        "normal watchdog identity differs",
    )?;
    need(
        txt("/sys/class/watchdog/watchdog0/state", 64)?.trim() == "active",
        "normal watchdog inactive",
    )?;
    need(
        txt("/sys/class/watchdog/watchdog0/timeout", 64)?
            .trim()
            .parse::<u32>()
            .ok()
            == Some(HW),
        "normal watchdog timeout differs",
    )?;
    // Metadata only: opening the character device would arm hardware.
    let device = fs::metadata("/dev/watchdog0")?;
    need(
        device.file_type().is_char_device(),
        "normal watchdog is not a character device",
    )?;
    let mut owned = 0;
    for entry in fs::read_dir("/proc/1/fd")? {
        if let Ok(meta) = fs::metadata(entry?.path()) {
            if meta.file_type().is_char_device() && meta.rdev() == device.rdev() {
                owned += 1;
            }
        }
    }
    need(
        owned == 1,
        "PID 1 does not own exactly one observed watchdog descriptor",
    )?;
    absent("/etc/modprobe.d/droidloom-pocket4-watchdog.conf")?;
    absent(EARLY)?;
    absent(COMMIT)?;
    Ok(())
}
pub fn check(mode: Mode) -> io::Result<()> {
    root()?;
    let held = Held::open(POLICY, 16_384, true)?;
    let config = Config::parse(&txt(POLICY, 16_384)?)?;
    held.guard()?;
    let first = snapshot(&config, mode)?;
    std::thread::sleep(Duration::from_secs(1));
    let second = snapshot(&config, mode)?;
    need(
        first == second,
        "host boot/root/loaded policy/service generation changed during admission",
    )?;
    held.guard()?;
    println!("P4_HOST_HEALTH_OK mode={mode:?} boot={} critical_services={} (host health only; Android/app acceptance remains separate)", hex(&second.boot), second.units.len());
    Ok(())
}
pub fn is_stopping() -> io::Result<()> {
    root()?;
    let text = query(&["show", "--property=SystemState", "--value"])?;
    need(
        text.trim() == "stopping",
        "bounded shutdown requires actual systemd stopping state",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> String {
        format!("schema=pocket4-host-health-v1\nkernel_release={TARGET}\nroot_argument={ROOTARG}\nrequired_lsms=apparmor,selinux\ncritical_units=ssh.service,NetworkManager.service,gdm.service,user@1000.service,systemd-logind.service\nssh_endpoint=127.0.0.1:22\nminimum_free_bytes=1073741824\n")
    }

    #[test]
    fn loaded_policy_requires_the_complete_nonempty_kernel_serialization() {
        let mut bytes = vec![0u8; 64];
        bytes[..4].copy_from_slice(&(SELINUX_FS_MAGIC as u32).to_le_bytes());
        bytes[4..8].copy_from_slice(&8u32.to_le_bytes());
        bytes[8..16].copy_from_slice(b"SE Linux");
        let end = Instant::now() + Duration::from_secs(2);
        let hash = loaded_policy_digest(&bytes[..], bytes.len() as u64, end).unwrap();
        let mut changed = bytes.clone();
        changed[63] = 1;
        assert_ne!(
            loaded_policy_digest(&changed[..], changed.len() as u64, end).unwrap(),
            hash
        );
        for length in [0, 16, 31, 65, MAX_POLICY_BYTES + 1] {
            assert!(loaded_policy_digest(&bytes[..], length, end).is_err());
        }
        for at in [0, 4, 8] {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            assert!(loaded_policy_digest(&changed[..], changed.len() as u64, end).is_err());
        }
        assert!(loaded_policy_digest(&bytes[..63], 64, end).is_err());
        assert!(loaded_policy_digest(&bytes[..], 63, end).is_err());
        assert!(loaded_policy_digest(&bytes[..], 64, Instant::now()).is_err());
    }
    #[test]
    fn policy_cannot_omit_checks_or_probe_external_host() {
        Config::parse(&policy()).unwrap();
        assert!(Config::parse(&policy().replace("ssh.service,", "")).is_err());
        assert!(Config::parse(&policy().replace("127.0.0.1", "203.0.113.4")).is_err());
        assert!(Config::parse(&policy().replace("1073741824", "0")).is_err());
        assert!(Config::parse(&(policy() + "unknown=ok\n")).is_err());
        assert!(Config::parse(&(policy() + "ssh_endpoint=127.0.0.1:22\n")).is_err());
    }
    #[test]
    fn mount_rejects_read_only_ambiguous_or_foreign_root() {
        let good = "35 1 259:2 / / rw,relatime - ext4 /dev/nvme0n1p2 rw\n";
        assert!(root_mount(good).is_ok());
        assert!(root_mount(&good.replace("rw,relatime", "ro,relatime")).is_err());
        assert!(root_mount(&(good.to_owned() + good)).is_err());
        assert!(root_mount(&good.replace("ext4", "tmpfs")).is_err());
    }
    #[test]
    fn ordinary_boot_cannot_reuse_trial_nonce_or_blacklist() {
        check_cmdline(ROOTARG, Mode::Normal).unwrap();
        let trial = format!(
            "{ROOTARG} p4_wdt_trial=00000000000000000000000000000001 module_blacklist=sp5100_tco"
        );
        check_cmdline(&trial, Mode::Trial).unwrap();
        assert!(check_cmdline(&trial, Mode::Normal).is_err());
        assert!(check_cmdline(&format!("{ROOTARG} root=UUID=foreign"), Mode::Normal).is_err());
    }
    #[test]
    fn service_receipt_needs_live_original_process_generation() {
        let status = "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=2749\nInvocationID=b40506f9e5c44e5b8611898d21a19823\n";
        let mut fields = vec!["S".to_string(); 20];
        fields[19] = "10042".into();
        let proc = format!("2749 (sshd: listener) {}", fields.join(" "));
        let id = unit_identity("ssh.service", status, &proc).unwrap();
        assert_eq!(id.start_ticks, 10042);
        assert!(unit_identity(
            "ssh.service",
            &status.replace("active\n", "inactive\n"),
            &proc
        )
        .is_err());
        assert!(unit_identity("ssh.service", status, &proc.replacen(") S", ") Z", 1)).is_err());
        assert!(unit_identity("ssh.service", status, &proc.replacen("2749", "2750", 1)).is_err());
        assert_ne!(
            id,
            unit_identity("ssh.service", status, &proc.replace("10042", "10043")).unwrap()
        );
    }
    #[test]
    fn listening_socket_alone_is_not_ssh_health() {
        validate_banner(b"SSH-2.0-OpenSSH_10.0\r\n").unwrap();
        assert!(validate_banner(b"HTTP/1.1 200 OK\r\n").is_err());
        assert!(validate_banner(b"SSH-2.0-truncated").is_err());
    }
}
