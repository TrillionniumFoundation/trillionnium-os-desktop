//! Normal source-owned IME receiver APK producer. Host compilation only.
//! It grants no Android install, selected IME, input, or application authority.
use crate::util::{fail, Result};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::{Component, Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

// The normal producer holds and whole-hashes the fixed SDK, archives and
// executable before/after every tool command. The observed debug producer
// needed 388 seconds for the first six commands, mostly these bookends.
// Keep that custody intact and bound the full host build at thirty minutes.
const BUILD_SECONDS: u64 = 1800;
const TERM_SECONDS: u64 = 20;
const KILL_SECONDS: u64 = 20;
const TOOL_LIMIT: u64 = 256 * 1024 * 1024;
const PRODUCER_LIMIT: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct Identity {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u64,
    bytes: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
impl Identity {
    fn of(m: &Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            nlink: m.nlink(),
            bytes: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct Pin {
    path: PathBuf,
    bytes: u64,
    sha256: String,
}

struct Held {
    file: File,
    pin: Pin,
    identity: Identity,
}
impl Held {
    fn open(path: &Path, limit: u64) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() == 0 || meta.size() > limit || meta.mode() & 0o022 != 0 {
            return fail(format!(
                "IME receiver tool input has an unsupported shape: {}",
                path.display()
            ));
        }
        let identity = Identity::of(&meta);
        let pin = Pin {
            path: path.to_owned(),
            bytes: meta.size(),
            sha256: hash_file(&file, meta.size())?,
        };
        let held = Self {
            file,
            pin,
            identity,
        };
        held.verify()?;
        Ok(held)
    }
    fn exact(path: &Path, bytes: u64, sha256: &str) -> Result<Self> {
        let input = Self::open(path, bytes)?;
        if input.pin.bytes != bytes || input.pin.sha256 != sha256 {
            return fail(format!(
                "IME receiver tool input differs from the fixed source: {}",
                path.display()
            ));
        }
        Ok(input)
    }
    fn verify(&self) -> Result<()> {
        self.identity_only()?;
        if hash_file(&self.file, self.pin.bytes)? != self.pin.sha256 {
            return fail(format!(
                "IME receiver tool input bytes changed: {}",
                self.pin.path.display()
            ));
        }
        self.identity_only()
    }
    fn identity_only(&self) -> Result<()> {
        if Identity::of(&self.file.metadata()?) != self.identity
            || Identity::of(&fs::symlink_metadata(&self.pin.path)?) != self.identity
        {
            return fail(format!(
                "IME receiver tool held input identity changed: {}",
                self.pin.path.display()
            ));
        }
        Ok(())
    }
}

fn bytes_sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn hash_file(file: &File, bytes: u64) -> Result<String> {
    let mut sha = Sha256::new();
    let mut offset = 0;
    let mut buffer = [0u8; 131_072];
    while offset < bytes {
        let length = usize::try_from((bytes - offset).min(buffer.len() as u64))?;
        let n = file.read_at(&mut buffer[..length], offset)?;
        if n == 0 {
            return fail("short read of a held IME receiver tool input");
        }
        sha.update(&buffer[..n]);
        offset += n as u64;
    }
    if file.read_at(&mut buffer[..1], bytes)? != 0 {
        return fail("held IME receiver tool input grew during its complete read");
    }
    Ok(hex::encode(sha.finalize()))
}

fn safe_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path.components().all(|part| match part {
            Component::RootDir => true,
            Component::Normal(s) => s
                .as_encoded_bytes()
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b)),
            _ => false,
        })
}

fn new_work(path: &Path) -> Result<()> {
    if !safe_absolute(path) {
        return fail(
            "IME receiver tools work must be an absolute plain path without shell or Make metacharacters",
        );
    }
    let parent = path
        .parent()
        .ok_or("IME receiver tools work has no parent")?;
    if parent.canonicalize()? != parent {
        return fail("IME receiver tools work parent is not a canonical directory");
    }
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn create(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn save(path: &Path, value: &Value) -> Result<Pin> {
    let mut raw = serde_json::to_vec_pretty(value)?;
    raw.push(b'\n');
    create(path, &raw, 0o400)?;
    let held = Held::exact(path, raw.len() as u64, &bytes_sha256(&raw))?;
    Ok(held.pin)
}

fn selected_cpus() -> Result<Vec<usize>> {
    // The established normal controller may already have reserved the other
    // host CPUs. Otherwise choose two and leave at least two in this cpuset.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    if unsafe { libc::sched_getaffinity(0, std::mem::size_of_val(&set), &mut set) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let cpus: Vec<_> = (0..libc::CPU_SETSIZE as usize)
        .filter(|cpu| unsafe { libc::CPU_ISSET(*cpu, &set) })
        .collect();
    let reserved = std::env::var_os("DROIDLOOM_COMPILER_CPUS_RESERVED").as_deref()
        == Some(std::ffi::OsStr::new("1"));
    if cpus.len() < if reserved { 2 } else { 4 } {
        return fail(
            "IME receiver tools require two build CPUs and the normal host CPU reservation",
        );
    }
    Ok(cpus.into_iter().take(2).collect())
}

fn group_absent(pid: u32) -> Result<bool> {
    if unsafe { libc::kill(-(pid as i32), 0) } == 0 {
        return Ok(false);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(true)
    } else {
        Err(error.into())
    }
}

struct OwnedChild {
    child: Child,
    pidfd: OwnedFd,
    retired: bool,
    stop_attempted: bool,
    whole_end: Instant,
}
impl OwnedChild {
    fn wait(&mut self, end: Instant) -> Result<ExitStatus> {
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return fail("IME receiver tool command exceeded its original deadline");
            }
            let mut pfd = libc::pollfd {
                fd: self.pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ms = remaining.as_millis().min(1000) as i32;
            let result = unsafe { libc::poll(&mut pfd, 1, ms.max(1)) };
            if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return Err(io::Error::last_os_error().into());
            }
        }
    }
    fn prove_retired(&mut self) -> Result<()> {
        let mut poll = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let readable =
            unsafe { libc::poll(&mut poll, 1, 0) } > 0 && poll.revents & libc::POLLIN != 0;
        let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", self.pidfd.as_raw_fd()))?;
        if !readable
            || !info.lines().any(|line| line == "Pid:\t-1")
            || !group_absent(self.child.id())?
        {
            return fail(
                "IME receiver tool child or its original process group is not proven retired",
            );
        }
        self.retired = true;
        Ok(())
    }
    fn stop(&mut self) -> Result<()> {
        if self.retired {
            return Ok(());
        }
        if self.stop_attempted {
            return fail(
                "IME receiver tool termination already attempted without proven retirement",
            );
        }
        self.stop_attempted = true;
        for (signal, seconds) in [(libc::SIGTERM, TERM_SECONDS), (libc::SIGKILL, KILL_SECONDS)] {
            if !group_absent(self.child.id())?
                && unsafe { libc::kill(-(self.child.id() as i32), signal) } != 0
                && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
            {
                return Err(io::Error::last_os_error().into());
            }
            let end = self
                .whole_end
                .min(Instant::now() + Duration::from_secs(seconds));
            loop {
                let _ = self.child.try_wait()?;
                if self.prove_retired().is_ok() {
                    return Ok(());
                }
                if Instant::now() >= end {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        fail("IME receiver tool retirement remains unproven after bounded termination")
    }
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !self.retired && !self.stop_attempted {
            if let Err(error) = self.stop() {
                eprintln!("IME receiver tool child retirement failed: {error}");
            }
        }
    }
}

struct Build {
    work: PathBuf,
    end: Instant,
    cpus: Vec<usize>,
    inputs: Vec<Held>,
    commands: Vec<Value>,
    trees: Vec<(PathBuf, Vec<(PathBuf, Identity)>)>,
}
impl Build {
    fn verify(&self) -> Result<()> {
        for input in &self.inputs {
            input.verify()?;
        }
        for (root, original) in &self.trees {
            if &tree_identity(root)? != original {
                return fail("IME receiver immutable SDK/source tree changed");
            }
        }
        if Instant::now() >= self.end {
            return fail("IME receiver tools build exhausted its original total deadline");
        }
        Ok(())
    }
    fn run(
        &mut self,
        name: &str,
        program: &Path,
        args: Vec<OsString>,
        cwd: &Path,
        pass_fd: Option<RawFd>,
        success_code: i32,
    ) -> Result<()> {
        self.verify()?;
        let stdout_path = self.work.join(format!("{name}.stdout"));
        let stderr_path = self.work.join(format!("{name}.stderr"));
        let output = |path: &Path| -> Result<File> {
            Ok(OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)?)
        };
        let stdout = output(&stdout_path)?;
        let stderr = output(&stderr_path)?;
        let executable = program.canonicalize()?;
        if !self.inputs.iter().any(|input| input.pin.path == executable) {
            return fail("IME receiver tool command does not name a held executable");
        }
        let argv: Vec<_> = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        if Instant::now() + Duration::from_secs(40) >= self.end {
            return fail("IME receiver has no time left before its original retirement reserve");
        }
        let mut command = Command::new(&executable);
        command
            .args(&args)
            .current_dir(cwd)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("TMPDIR", self.work.join("tmp"))
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .process_group(0);
        let mut cpuset: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        for cpu in &self.cpus {
            unsafe { libc::CPU_SET(*cpu, &mut cpuset) };
        }
        // Only async-signal-safe calls occur between fork and exec. The sole
        // optional inherited input is the already-held exact archive/patch FD.
        unsafe {
            command.pre_exec(move || {
                libc::umask(0o077);
                if libc::sched_setaffinity(0, std::mem::size_of_val(&cpuset), &cpuset) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if let Some(fd) = pass_fd {
                    if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let began = Instant::now();
        let mut child = command.spawn()?;
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) };
        if fd < 0 {
            let error = io::Error::last_os_error();
            unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
            let end = Instant::now() + Duration::from_secs(KILL_SECONDS);
            while child.try_wait()?.is_none() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(10));
            }
            return Err(error.into());
        }
        let mut owned = OwnedChild {
            child,
            pidfd: unsafe { OwnedFd::from_raw_fd(fd as i32) },
            retired: false,
            stop_attempted: false,
            whole_end: self.end,
        };
        let pid = owned.child.id();
        let birth = Identity::of(&File::from(owned.pidfd.try_clone()?).metadata()?);
        let waited =
            owned.wait((self.end - Duration::from_secs(40)).min(began + Duration::from_secs(90)));
        let exit_code = waited.as_ref().ok().and_then(ExitStatus::code);
        let wait_error = waited.as_ref().err().map(ToString::to_string);
        let mut retirement = owned.prove_retired();
        if retirement.is_err() {
            retirement = owned.stop();
        }
        let retired = retirement.is_ok();
        let out = Held::open(&stdout_path, TOOL_LIMIT)?;
        let err = Held::open(&stderr_path, TOOL_LIMIT)?;
        self.commands.push(json!({"name": name, "program": executable, "args": argv, "cwd": cwd,
            "pid": pid, "pidfd_birth": birth, "exit_code": exit_code, "wait_error": wait_error,
            "elapsed_seconds": began.elapsed().as_secs_f64(), "pidfd_and_process_group_retired": retired,
            "stdout": out.pin, "stderr": err.pin}));
        retirement?;
        waited?;
        if exit_code != Some(success_code) {
            return fail(format!(
                "normal IME receiver tool command {name} failed with {exit_code:?}"
            ));
        }
        self.verify()
    }
}

fn copy_output(input: &Held, destination: &Path, mode: u32) -> Result<Held> {
    input.verify()?;
    let mut output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(destination)?;
    let mut offset = 0;
    let mut buffer = [0u8; 131_072];
    while offset < input.pin.bytes {
        let size = usize::try_from((input.pin.bytes - offset).min(buffer.len() as u64))?;
        let read = input.file.read_at(&mut buffer[..size], offset)?;
        if read == 0 {
            return fail("normal IME receiver tool output became short");
        }
        output.write_all(&buffer[..read])?;
        offset += read as u64;
    }
    output.sync_all()?;
    output.set_permissions(fs::Permissions::from_mode(mode))?;
    input.verify()?;
    let copied = Held::exact(destination, input.pin.bytes, &input.pin.sha256)?;
    if copied.identity.nlink != 1
        || copied.identity.ino == input.identity.ino && copied.identity.dev == input.identity.dev
    {
        return fail("normal IME receiver tools output is not an independent single-link file");
    }
    Ok(copied)
}

const ARCHIVES: [(&str, u64, &str); 3] = [
    (
        "openjdk-21.0.2_linux-x64_bin.tar.gz",
        203_616_881,
        "a2def047a73941e01a73739f92755f86b895811afb1f91243db214cff5bdac3f",
    ),
    (
        "platform-31_r01.zip",
        56_475_526,
        "1d69fe1d7f9788d82ff3a374faf4f6ccc9d1d372aa84a86b5bcfb517523b0b3f",
    ),
    (
        "build-tools_r37_linux.zip",
        66_135_704,
        "01af179347cbcd9c208b7f8171f7b21f6dd1d2f85bcd15e88caa51d5d7b86060",
    ),
];
const SOURCES: [(&str, &[u8]); 4] = [
    (
        "AndroidManifest.xml",
        include_bytes!("../resources/ime-receiver/AndroidManifest.xml"),
    ),
    (
        "res/values/ids.xml",
        include_bytes!("../resources/ime-receiver/res/values/ids.xml"),
    ),
    (
        "ReceiverActivity.java",
        include_bytes!("../resources/ime-receiver/ReceiverActivity.java"),
    ),
    (
        "ReceiverStateProvider.java",
        include_bytes!("../resources/ime-receiver/ReceiverStateProvider.java"),
    ),
];
const PACKAGE: &str = "org.droidloom.qa.ime.r1";
const RECIPE: &[u8] = include_bytes!("ime_receiver.rs");

fn tree_identity(root: &Path) -> Result<Vec<(PathBuf, Identity)>> {
    fn walk(root: &Path, path: &Path, out: &mut Vec<(PathBuf, Identity)>) -> Result<()> {
        let meta = fs::symlink_metadata(path)?;
        if (!meta.is_dir() && !meta.is_file())
            || meta.mode() & 0o022 != 0
            || (meta.is_file() && (meta.nlink() != 1 || meta.len() > TOOL_LIMIT))
        {
            return fail("IME receiver immutable tree has an unsafe inode");
        }
        out.push((path.strip_prefix(root)?.to_owned(), Identity::of(&meta)));
        if out.len() > 512 {
            return fail("IME receiver SDK tree exceeded its source bound");
        }
        if meta.is_dir() {
            for entry in fs::read_dir(path)? {
                walk(root, &entry?.path(), out)?;
            }
        }
        Ok(())
    }
    let mut rows = Vec::new();
    walk(root, root, &mut rows)?;
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(rows)
}
fn seal_tree(build: &mut Build, root: &Path) -> Result<usize> {
    // Both fixed upstream ZIPs carry writable build modes. Only this fresh
    // private extraction is normalized; the original archives remain held.
    fn normalize(path: &Path) -> Result<()> {
        let meta = fs::symlink_metadata(path)?;
        if meta.is_dir() {
            for entry in fs::read_dir(path)? {
                normalize(&entry?.path())?;
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o500))?;
        } else if meta.is_file() && meta.nlink() == 1 {
            let mode = if meta.mode() & 0o111 != 0 {
                0o500
            } else {
                0o400
            };
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        } else {
            return fail("IME SDK extraction produced a symlink or special inode");
        }
        Ok(())
    }
    normalize(root)?;
    let rows = tree_identity(root)?;
    let mut count = 0;
    for (relative, identity) in &rows {
        if identity.mode & libc::S_IFMT == libc::S_IFREG {
            build
                .inputs
                .push(Held::open(&root.join(relative), TOOL_LIMIT)?);
            count += 1;
        }
    }
    build.trees.push((root.to_owned(), rows));
    build.verify()?;
    Ok(count)
}
fn args(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}
fn java_args(work: &Path) -> Vec<OsString> {
    vec![
        "-XX:ActiveProcessorCount=2".into(),
        "-XX:+UseSerialGC".into(),
        "-Xmx256m".into(),
        format!("-Djava.io.tmpdir={}", work.join("tmp").display()).into(),
        format!("-Duser.home={}", work.join("private-signing").display()).into(),
    ]
}
fn read_output(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let held = Held::open(path, limit)?;
    let mut body = vec![0; usize::try_from(held.pin.bytes)?];
    held.file.read_exact_at(&mut body, 0)?;
    held.verify()?;
    Ok(body)
}
fn signature_digest(raw: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(raw)?;
    let prefix = "V3.0 Signer: certificate SHA-256 digest: ";
    let values: Vec<_> = text
        .lines()
        .filter_map(|line| line.strip_prefix(prefix))
        .collect();
    if values.len() != 1
        || values[0].len() != 64
        || !values[0]
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        || text
            .lines()
            .filter(|l| l.contains("certificate SHA-256 digest:"))
            .count()
            != 1
        || !text.lines().any(|l| l == "Number of signers: 1")
        || !text
            .lines()
            .any(|l| l == "Verified using v3 scheme (APK Signature Scheme v3): true")
    {
        return fail("IME receiver lacks one actual normal v3 signature");
    }
    Ok(values[0].to_owned())
}
fn artifact_manifest(badging: &[u8], permissions: &[u8], xml: &[u8]) -> Result<()> {
    let badge = std::str::from_utf8(badging)?;
    let permissions = std::str::from_utf8(permissions)?;
    let xml = std::str::from_utf8(xml)?;
    if !badge
        .lines()
        .any(|l| l.starts_with("package: name='org.droidloom.qa.ime.r1' versionCode='1' "))
        || !badge.lines().any(|l| l == "minSdkVersion:'33'")
        || !badge.lines().any(|l| l == "targetSdkVersion:'33'")
        || badge.contains("application-debuggable")
        || permissions.contains("uses-permission:")
        || xml.contains("E: uses-permission")
        || xml.contains("E: service ")
        || xml.contains("E: receiver ")
        || xml.contains("E: activity-alias ")
        || xml.contains("E: instrumentation ")
    {
        return fail("IME receiver actual decoded APK identity or permissions changed");
    }
    // Independent APK decoding must recover both fixed component class names
    // and the signature/system read permission on the sole read-only provider.
    for wanted in [
        "org.droidloom.qa.ime.r1",
        ".ReceiverActivity",
        ".ReceiverStateProvider",
        "org.droidloom.qa.ime.r1.state",
        "android.permission.DUMP",
    ] {
        if !xml.contains(&format!("\"{wanted}\"")) {
            return fail(format!("IME receiver actual manifest lacks {wanted}"));
        }
    }
    for kind in ["activity", "provider"] {
        if xml
            .lines()
            .filter(|l| l.trim_start().starts_with(&format!("E: {kind} ")))
            .count()
            != 1
        {
            return fail("IME receiver component census differs");
        }
    }
    Ok(())
}

/// Build exactly the maintained ordinary receiver from three fixed public SDK
/// archives. Paths select copies of these bytes; they do not select tools,
/// Java sources, package names, signing aliases, keys or compiler arguments.
pub(super) fn build(tool_archives: &Path, work: &Path) -> Result<Value> {
    let began = Instant::now();
    if !safe_absolute(tool_archives) || tool_archives.canonicalize()? != tool_archives {
        return fail("IME receiver SDK source must have a canonical absolute path");
    }
    let cpus = selected_cpus()?;
    let inputs = ARCHIVES
        .iter()
        .map(|(name, size, sha)| Held::exact(&tool_archives.join(name), *size, sha))
        .collect::<Result<Vec<_>>>()?;
    new_work(work)?;
    for name in [
        "tmp",
        "sdk",
        "source",
        "resources",
        "generated",
        "classes",
        "dex",
        "private-signing",
        "public",
    ] {
        fs::DirBuilder::new().mode(0o700).create(work.join(name))?;
    }
    let mut b = Build {
        work: work.to_owned(),
        end: began + Duration::from_secs(BUILD_SECONDS),
        cpus,
        inputs,
        commands: Vec::new(),
        trees: Vec::new(),
    };
    let producer = std::env::current_exe()?.canonicalize()?;
    b.inputs.push(Held::open(&producer, PRODUCER_LIMIT)?);
    for name in ["tar", "unzip", "zip"] {
        b.inputs.push(Held::open(
            &Path::new("/usr/bin").join(name).canonicalize()?,
            TOOL_LIMIT,
        )?);
    }
    let operation = (|| -> Result<Value> {
        let sdk = work.join("sdk");
        let jdk_fd = b.inputs[0].file.as_raw_fd();
        b.run(
            "extract-jdk",
            Path::new("/usr/bin/tar"),
            vec![
                "--extract".into(),
                "--gzip".into(),
                "--no-same-owner".into(),
                "--no-same-permissions".into(),
                "--keep-old-files".into(),
                "--exclude=jdk-21.0.2/lib/src.zip".into(),
                format!("--file=/proc/self/fd/{jdk_fd}").into(),
                "jdk-21.0.2/bin/java".into(),
                "jdk-21.0.2/bin/javac".into(),
                "jdk-21.0.2/lib".into(),
                "jdk-21.0.2/conf".into(),
                "jdk-21.0.2/release".into(),
            ],
            &sdk,
            Some(jdk_fd),
            0,
        )?;
        for (index, name, selected) in [
            (1, "extract-platform", vec!["android-12/android.jar"]),
            (
                2,
                "extract-build-tools",
                vec![
                    "android-37.0/aapt2",
                    "android-37.0/zipalign",
                    "android-37.0/lib/d8.jar",
                    "android-37.0/lib/apksigner.jar",
                    "android-37.0/lib64/libc++.so",
                ],
            ),
        ] {
            let fd = b.inputs[index].file.as_raw_fd();
            let mut argv = vec![
                "-q".into(),
                "-n".into(),
                format!("/proc/self/fd/{fd}").into(),
            ];
            argv.extend(selected.into_iter().map(OsString::from));
            b.run(name, Path::new("/usr/bin/unzip"), argv, &sdk, Some(fd), 0)?;
        }
        let sdk_members = seal_tree(&mut b, &sdk)?;
        if sdk_members != 82 {
            return fail(format!(
                "fixed SDK selected census is {sdk_members}, expected 82"
            ));
        }
        let source = work.join("source");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(source.join("res"))?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(source.join("res/values"))?;
        for (name, raw) in SOURCES {
            create(&source.join(name), raw, 0o400)?;
        }
        if seal_tree(&mut b, &source)? != SOURCES.len() {
            return fail("IME receiver source census");
        }
        let aapt = sdk.join("android-37.0/aapt2");
        let align = sdk.join("android-37.0/zipalign");
        let java = sdk.join("jdk-21.0.2/bin/java");
        let javac = sdk.join("jdk-21.0.2/bin/javac");
        let android = sdk.join("android-12/android.jar");
        let signer = sdk.join("android-37.0/lib/apksigner.jar");
        let resources = work.join("resources/resources.zip");
        let unsigned = work.join("unsigned.apk");
        b.run(
            "aapt-compile",
            &aapt,
            vec![
                "compile".into(),
                "--dir".into(),
                source.join("res").into(),
                "-o".into(),
                resources.clone().into(),
            ],
            work,
            None,
            0,
        )?;
        b.run(
            "aapt-link",
            &aapt,
            vec![
                "link".into(),
                "-o".into(),
                unsigned.clone().into(),
                "-I".into(),
                android.clone().into(),
                "--manifest".into(),
                source.join("AndroidManifest.xml").into(),
                "--java".into(),
                work.join("generated").into(),
                "--min-sdk-version".into(),
                "33".into(),
                "--target-sdk-version".into(),
                "33".into(),
                resources.into(),
            ],
            work,
            None,
            0,
        )?;
        let mut compiler = args(&[
            "-J-XX:ActiveProcessorCount=2",
            "-J-XX:+UseSerialGC",
            "-J-Xmx256m",
            "-proc:none",
            "-encoding",
            "UTF-8",
            "-source",
            "8",
            "-target",
            "8",
            "-bootclasspath",
        ]);
        compiler.push(android.clone().into());
        compiler.push("-d".into());
        compiler.push(work.join("classes").into());
        compiler.push(source.join("ReceiverActivity.java").into());
        compiler.push(source.join("ReceiverStateProvider.java").into());
        compiler.push(work.join("generated/org/droidloom/qa/ime/r1/R.java").into());
        b.run("javac", &javac, compiler, work, None, 0)?;
        let class_root = work.join("classes");
        let class_rows = tree_identity(&class_root)?;
        let mut classes = Vec::new();
        for (path, identity) in &class_rows {
            if identity.mode & libc::S_IFMT == libc::S_IFREG {
                if path.extension() != Some(std::ffi::OsStr::new("class"))
                    || identity.bytes > 262_144
                {
                    return fail("IME receiver javac produced an unexpected member");
                }
                classes.push(class_root.join(path));
            }
        }
        if classes.is_empty() || classes.len() > 64 {
            return fail("IME receiver actual class census");
        }
        let mut dex = java_args(work);
        dex.extend(vec![
            "-cp".into(),
            sdk.join("android-37.0/lib/d8.jar").into(),
            "com.android.tools.r8.D8".into(),
            "--lib".into(),
            android.into(),
            "--min-api".into(),
            "33".into(),
            "--output".into(),
            work.join("dex").into(),
        ]);
        dex.extend(classes.into_iter().map(OsString::from));
        b.run("d8", &java, dex, work, None, 0)?;
        if fs::read_dir(work.join("dex"))?.count() != 1 {
            return fail("IME receiver must have one actual classes.dex");
        }
        let dex = Held::open(&work.join("dex/classes.dex"), 2 * 1024 * 1024)?;
        b.run(
            "package-dex",
            Path::new("/usr/bin/zip"),
            vec![
                "-q".into(),
                "-X".into(),
                unsigned.clone().into(),
                "classes.dex".into(),
            ],
            &work.join("dex"),
            None,
            0,
        )?;
        dex.verify()?;
        b.run(
            "align",
            &align,
            vec!["4".into(), unsigned.into(), work.join("aligned.apk").into()],
            work,
            None,
            0,
        )?;
        let password = work.join("private-signing/password.txt");
        let key = work.join("private-signing/receiver.p12");
        let mut random = [0u8; 32];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        create(
            &password,
            format!("{}\n", hex::encode(random)).as_bytes(),
            0o600,
        )?;
        let mut keygen = java_args(work);
        keygen.extend(args(&[
            "-m",
            "java.base/sun.security.tools.keytool.Main",
            "-genkeypair",
            "-noprompt",
            "-storetype",
            "PKCS12",
            "-keystore",
        ]));
        keygen.push(key.clone().into());
        keygen.push("-storepass:file".into());
        keygen.push(password.clone().into());
        keygen.extend(args(&[
            "-alias",
            "owned-ime-receiver",
            "-keyalg",
            "RSA",
            "-keysize",
            "3072",
            "-validity",
            "3650",
            "-dname",
            "CN=Droidloom Owned IME Receiver,O=Owned Test,C=US",
        ]));
        b.run("create-owned-signing-key", &java, keygen, work, None, 0)?;
        let apk = work.join("receiver.apk");
        let mut sign = java_args(work);
        sign.extend(vec!["-jar".into(), signer.clone().into()]);
        sign.extend(args(&["sign", "--ks"]));
        sign.push(key.clone().into());
        sign.push("--ks-pass".into());
        sign.push(format!("file:{}", password.display()).into());
        sign.extend(args(&[
            "--ks-key-alias",
            "owned-ime-receiver",
            "--min-sdk-version",
            "33",
            "--v1-signing-enabled",
            "false",
            "--v2-signing-enabled",
            "true",
            "--v3-signing-enabled",
            "true",
            "--out",
        ]));
        sign.push(apk.clone().into());
        sign.push(work.join("aligned.apk").into());
        b.run("sign", &java, sign, work, None, 0)?;
        let mut verify = java_args(work);
        verify.extend(vec!["-jar".into(), signer.into()]);
        verify.extend(args(&[
            "verify",
            "--verbose",
            "--print-certs",
            "--min-sdk-version",
            "33",
        ]));
        verify.push(apk.clone().into());
        b.run("signature", &java, verify, work, None, 0)?;
        let certificate = signature_digest(&read_output(&work.join("signature.stdout"), 65536)?)?;
        let der = work.join("signer.der");
        let mut export = java_args(work);
        export.extend(args(&[
            "-m",
            "java.base/sun.security.tools.keytool.Main",
            "-exportcert",
            "-keystore",
        ]));
        export.push(key.into());
        export.push("-storepass:file".into());
        export.push(password.into());
        export.extend(args(&["-alias", "owned-ime-receiver", "-file"]));
        export.push(der.clone().into());
        b.run("export-public-certificate", &java, export, work, None, 0)?;
        let der = Held::open(&der, 16384)?;
        if der.pin.sha256 != certificate {
            return fail("normal verifier certificate differs from actually exported public DER");
        }
        b.run(
            "verify-alignment",
            &align,
            vec!["-c".into(), "4".into(), apk.clone().into()],
            work,
            None,
            0,
        )?;
        for (name, verb, tail) in [
            ("badging", "badging", vec![]),
            ("permissions", "permissions", vec![]),
            ("manifest", "xmltree", vec!["--file", "AndroidManifest.xml"]),
        ] {
            let mut av = vec!["dump".into(), verb.into(), apk.clone().into()];
            av.extend(tail.into_iter().map(OsString::from));
            b.run(name, &aapt, av, work, None, 0)?;
        }
        artifact_manifest(
            &read_output(&work.join("badging.stdout"), 65536)?,
            &read_output(&work.join("permissions.stdout"), 65536)?,
            &read_output(&work.join("manifest.stdout"), 65536)?,
        )?;
        b.run(
            "apk-members",
            Path::new("/usr/bin/unzip"),
            vec!["-Z1".into(), apk.clone().into()],
            work,
            None,
            0,
        )?;
        let members = String::from_utf8(read_output(&work.join("apk-members.stdout"), 65536)?)?;
        let mut names = members.lines().collect::<Vec<_>>();
        names.sort_unstable();
        if names != ["AndroidManifest.xml", "classes.dex", "resources.arsc"] {
            return fail("IME receiver actual APK member closure differs");
        }
        let apk = Held::open(&apk, 2 * 1024 * 1024)?;
        let public = work.join("public");
        let published_apk = copy_output(&apk, &public.join("receiver.apk"), 0o400)?;
        let published_der = copy_output(&der, &public.join("signer.der"), 0o400)?;
        let manifest = json!({"schema":"droidloom.normal-ime-receiver.v1","package":PACKAGE,"version_code":1,
            "compile_sdk":31,"min_sdk":33,"target_sdk":33,"activities":[".ReceiverActivity"],
            "providers":[{"class":".ReceiverStateProvider","authority":"org.droidloom.qa.ime.r1.state","read_permission":"android.permission.DUMP"}],
            "requested_permissions":[],"actual_apk":published_apk.pin,"certificate":published_der.pin,
            "source":SOURCES.iter().map(|(name,raw)|json!({"relative":name,"bytes":raw.len(),"sha256":bytes_sha256(raw)})).collect::<Vec<_>>(),
            "recipe":{"bytes":RECIPE.len(),"sha256":bytes_sha256(RECIPE)},"tool_archives":b.inputs[..3].iter().map(|v|&v.pin).collect::<Vec<_>>(),
            "sdk_regular_members":sdk_members,"commands":b.commands,
            "installation_performed":false,"input_injected":false,"runtime_authority_created":false,"private_signing_key_published":false});
        let manifest_pin = save(&public.join("SOURCE.json"), &manifest)?;
        b.verify()?;
        published_apk.verify()?;
        published_der.verify()?;
        Ok(json!({"manifest":manifest_pin,"apk":published_apk.pin,"certificate":published_der.pin}))
    })();
    let custody = b.verify();
    let result = json!({"schema":"droidloom.normal-ime-receiver-build.v1","success":operation.is_ok()&&custody.is_ok(),
        "work":work,"producer":producer,"budget_seconds":BUILD_SECONDS,"elapsed_seconds":began.elapsed().as_secs_f64(),
        "commands":b.commands,"input_bookends_unchanged":custody.is_ok(),"outputs":operation.as_ref().ok(),
        "error":operation.as_ref().err().map(ToString::to_string),"custody_error":custody.as_ref().err().map(ToString::to_string),
        "android_executed":false,"original_userdata_opened":false,"automatic_retry":false});
    save(&work.join("RESULT.json"), &result)?;
    custody?;
    operation?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ime_receiver_build_sources_have_no_caller_text_settings_or_key_injection() {
        let activity = std::str::from_utf8(SOURCES[2].1).unwrap();
        for forbidden in [
            "Settings.Secure",
            "injectInputEvent",
            "setInputMethod(",
            "performGlobalAction",
            "setText(",
        ] {
            // Button labels are ordinary UI strings; they do not write editor text.
            assert!(
                !activity
                    .replace("value.setText(text)", "")
                    .contains(forbidden),
                "{forbidden}"
            );
        }
        for callback in [
            "target.setComposingText(t, p)",
            "target.commitText(t, p)",
            "target.setSelection(a, b)",
        ] {
            assert!(activity.contains(callback));
        }
        assert_eq!(ARCHIVES.len(), 3);
        assert_eq!(SOURCES.len(), 4);
    }
    #[test]
    fn ime_receiver_state_has_no_caller_session_or_text_and_keeps_actual_metadata() {
        let provider = std::str::from_utf8(SOURCES[3].1).unwrap();
        for fixed in [
            "Binder.getCallingUid() == 2000",
            "\"state\".equals(method)",
            "arg == null",
            "extras == null || extras.isEmpty()",
            "ReceiverActivity.snapshot()",
            "\"/proc/self/attr/selinux/current\"",
            "\"prefs\", JSONObject.NULL",
            "Arrays.equals(ceIdentity, stable(Os.fstat(ceFd)))",
            "Arrays.equals(deIdentity, stable(Os.fstat(deFd)))",
        ] {
            assert!(provider.contains(fixed), "{fixed}");
        }
        let activity = std::str::from_utf8(SOURCES[2].1).unwrap();
        assert!(activity.contains("new SecureRandom().nextBytes(random)"));
        assert!(activity.contains("original.getExtras() == null"));
        assert!(!activity.contains("getStringExtra"));
        assert!(activity.contains("generation == 1"));
    }
    #[test]
    fn ime_receiver_signature_requires_actual_one_v3_signer_and_complete_digest() {
        let positive = format!(
            "Number of signers: 1\nVerified using v3 scheme (APK Signature Scheme v3): true\nV3.0 Signer: certificate SHA-256 digest: {}\n",
            "1".repeat(64)
        );
        assert!(signature_digest(positive.as_bytes()).is_ok());
        for negative in [
            positive.replace("signers: 1", "signers: 2"),
            positive.replace(": true", ": false"),
            format!(
                "{positive}V3.0 Signer: certificate SHA-256 digest: {}\n",
                "2".repeat(64)
            ),
            positive.replace(&"1".repeat(64), "1"),
            positive.replace("V3.0 Signer:", "Signer #1"),
            format!(
                "{positive}Signer #1 certificate SHA-256 digest: {}\n",
                "1".repeat(64)
            ),
        ] {
            assert!(signature_digest(negative.as_bytes()).is_err());
        }
    }
    #[test]
    fn ime_receiver_sdk37_actual_artifact_decode_is_exact_and_rejects_mutation() {
        // Fixed public aapt2/apksigner output from the failed r5 admission.
        // This is a parser regression, not adoption of that failed APK.
        let badging = r###"package: name='org.droidloom.qa.ime.r1' versionCode='1' versionName='1' platformBuildVersionName='12' platformBuildVersionCode='31' compileSdkVersion='31' compileSdkVersionCodename='12'
minSdkVersion:'33'
targetSdkVersion:'33'
application-label:'Droidloom owned IME receiver'
application: label='Droidloom owned IME receiver' icon=''
launchable-activity: name='org.droidloom.qa.ime.r1.ReceiverActivity'  label='' icon=''
feature-group: label=''
  uses-feature: name='android.hardware.faketouch'
  uses-implied-feature: name='android.hardware.faketouch' reason='default feature for all apps'
main
supports-screens: 'small' 'normal' 'large' 'xlarge'
supports-any-density: 'true'
locales: '--_--'
densities: '160'
"###;
        let permissions = r###"package: org.droidloom.qa.ime.r1
"###;
        let xml = r###"N: android=http://schemas.android.com/apk/res/android (line=1)
  E: manifest (line=1)
    A: http://schemas.android.com/apk/res/android:versionCode(0x0101021b)=1
    A: http://schemas.android.com/apk/res/android:versionName(0x0101021c)="1" (Raw: "1")
    A: http://schemas.android.com/apk/res/android:compileSdkVersion(0x01010572)=31
    A: http://schemas.android.com/apk/res/android:compileSdkVersionCodename(0x01010573)="12" (Raw: "12")
    A: package="org.droidloom.qa.ime.r1" (Raw: "org.droidloom.qa.ime.r1")
    A: platformBuildVersionCode=31
    A: platformBuildVersionName=12
      E: uses-sdk (line=3)
        A: http://schemas.android.com/apk/res/android:minSdkVersion(0x0101020c)=33
        A: http://schemas.android.com/apk/res/android:targetSdkVersion(0x01010270)=33
      E: application (line=4)
        A: http://schemas.android.com/apk/res/android:theme(0x01010000)=@0x01030241
        A: http://schemas.android.com/apk/res/android:label(0x01010001)="Droidloom owned IME receiver" (Raw: "Droidloom owned IME receiver")
        A: http://schemas.android.com/apk/res/android:debuggable(0x0101000f)=false
        A: http://schemas.android.com/apk/res/android:allowBackup(0x01010280)=false
        A: http://schemas.android.com/apk/res/android:usesCleartextTraffic(0x010104ec)=false
          E: activity (line=7)
            A: http://schemas.android.com/apk/res/android:name(0x01010003)=".ReceiverActivity" (Raw: ".ReceiverActivity")
            A: http://schemas.android.com/apk/res/android:exported(0x01010010)=true
            A: http://schemas.android.com/apk/res/android:excludeFromRecents(0x01010017)=true
            A: http://schemas.android.com/apk/res/android:launchMode(0x0101001d)=1
            A: http://schemas.android.com/apk/res/android:windowSoftInputMode(0x0101022b)=0x00000013
              E: intent-filter (line=10)
                  E: action (line=11)
                    A: http://schemas.android.com/apk/res/android:name(0x01010003)="android.intent.action.MAIN" (Raw: "android.intent.action.MAIN")
                  E: category (line=12)
                    A: http://schemas.android.com/apk/res/android:name(0x01010003)="android.intent.category.LAUNCHER" (Raw: "android.intent.category.LAUNCHER")
          E: provider (line=15)
            A: http://schemas.android.com/apk/res/android:name(0x01010003)=".ReceiverStateProvider" (Raw: ".ReceiverStateProvider")
            A: http://schemas.android.com/apk/res/android:permission(0x01010006)="android.permission.DUMP" (Raw: "android.permission.DUMP")
            A: http://schemas.android.com/apk/res/android:exported(0x01010010)=true
            A: http://schemas.android.com/apk/res/android:authorities(0x01010018)="org.droidloom.qa.ime.r1.state" (Raw: "org.droidloom.qa.ime.r1.state")
"###;
        let signature = r###"Verifies
Verified using v1 scheme (JAR signing): false
Verified using v2 scheme (APK Signature Scheme v2): false
Verified using v3 scheme (APK Signature Scheme v3): true
Verified using v3.1 scheme (APK Signature Scheme v3.1): false
Verified using v3.2 scheme (APK Signature Scheme v3.2): false
Verified using v4 scheme (APK Signature Scheme v4): false
Verified for SourceStamp: false
Number of signers: 1
V3.0 Signer: certificate DN: CN=Droidloom Owned IME Receiver, O=Owned Test, C=US
V3.0 Signer: certificate SHA-256 digest: e86396334072f4ccf3668861c661be309f726aaa29078da53ae08a156fd9ee13
V3.0 Signer: certificate SHA-1 digest: a402be4190b09be56e10cbb10090741d389f55f6
V3.0 Signer: certificate MD5 digest: 5b51fa94ad750c2cdfffef7554255055
V3.0 Signer: key algorithm: RSA
V3.0 Signer: key size (bits): 3072
V3.0 Signer: public key SHA-256 digest: c4b40b61b890a385c0b0e5554da101552cbb99c7fd8a254598b2944ba3ec9fb7
V3.0 Signer: public key SHA-1 digest: 446fd73b2ad6d7c7a6a01480e058cf64e48cc88e
V3.0 Signer: public key MD5 digest: 85dd606b25bf76ee0ecc1743baac9776
"###;
        assert!(
            artifact_manifest(badging.as_bytes(), permissions.as_bytes(), xml.as_bytes()).is_ok()
        );
        assert_eq!(
            signature_digest(signature.as_bytes()).unwrap(),
            "e86396334072f4ccf3668861c661be309f726aaa29078da53ae08a156fd9ee13"
        );
        for altered in [
            badging.replace("minSdkVersion:'33'", "sdkVersion:'33'"),
            badging.replace("minSdkVersion:'33'", "minSdkVersion:'32'"),
            badging.replace("targetSdkVersion:'33'", "targetSdkVersion:'34'"),
            badging.replace("versionCode='1'", "versionCode='2'"),
            badging.replace("org.droidloom.qa.ime.r1", "org.droidloom.qa.other"),
            format!("{badging}application-debuggable\n"),
        ] {
            assert!(
                artifact_manifest(altered.as_bytes(), permissions.as_bytes(), xml.as_bytes())
                    .is_err()
            );
        }
        assert!(artifact_manifest(
            badging.as_bytes(),
            b"uses-permission: name='android.permission.INTERNET'\n",
            xml.as_bytes()
        )
        .is_err());
        for altered in [
            xml.replace("android.permission.DUMP", "android.permission.INTERNET"),
            xml.replace(".ReceiverActivity", ".AnotherActivity"),
            format!("{xml} E: service (line=1)\n"),
            format!("{xml} E: provider (line=1)\n"),
            format!("{xml} E: uses-permission (line=1)\n"),
        ] {
            assert!(artifact_manifest(
                badging.as_bytes(),
                permissions.as_bytes(),
                altered.as_bytes()
            )
            .is_err());
        }
    }
}
