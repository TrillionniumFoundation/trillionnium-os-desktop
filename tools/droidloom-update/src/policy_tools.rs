//! Build the reviewed AOSP policy compiler and library from their fixed source archive.
//!
//! The output is an ordinary offline build artifact. This producer never loads a
//! policy, edits a policy binary, or changes the Android neverallow assertions.
use crate::util::{Result, fail};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Write},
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

const REVISION: &str = "a8c5e74f85f869bf236a01ba24181b78f5e39a52";
const ARCHIVE_BYTES: u64 = 1_001_762;
const ARCHIVE_SHA256: &str = "954c85324374c457a7df79bdf96b082f523f87ea660d6426647bf0b18fe22118";
const UPSTREAM_FILES: usize = 344;
const UPSTREAM_BYTES: u64 = 4_379_823;
// Sorted relative-path NUL decimal-size NUL SHA256 LF records of the original
// 344 Git blobs. The archive's two unrelated prebuilt tools are never extracted.
const UPSTREAM_INVENTORY_SHA256: &str =
    "a8b3842715a94b21a791d0c8c559e18a542417a2ac45422600766450a467d085";
const PATCH: &[u8] =
    include_bytes!("../../../packaging/ubuntu/production/libsepol-empty-ioctl.patch");
const PATCH_SHA256: &str = "3c201c3f117eeb813e6346ab6fa7ccc00f7e01ee8246bc60077e45cac3934223";
const RECIPE: &[u8] = include_bytes!("policy_tools.rs");
const PATCHED: [(&str, &str); 2] = [
    (
        "libsepol/cil/src/cil_binary.c",
        "dba77f6bb4d8c1e014a7c903efffe21be421a5bf3546e7de098d4b8071e59451",
    ),
    (
        "libsepol/src/kernel_to_cil.c",
        "205dab251962e6179c638bdfc893b3feff3bf664b0ad468c2e5da89cd73c5621",
    ),
];
const CFLAGS: &str = "-Werror -Wall -W -Wundef -Wshadow -Wmissing-format-attribute -O2 -fno-semantic-interposition -Wno-unused-function";
const BUILD_SECONDS: u64 = 1_800;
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
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() == 0 || meta.size() > limit || meta.mode() & 0o022 != 0 {
            return fail(format!(
                "policy tool input has an unsupported shape: {}",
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
                "policy tool input differs from the fixed source: {}",
                path.display()
            ));
        }
        Ok(input)
    }
    fn verify(&self) -> Result<()> {
        self.identity_only()?;
        if hash_file(&self.file, self.pin.bytes)? != self.pin.sha256 {
            return fail(format!(
                "policy tool input bytes changed: {}",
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
                "policy tool held input identity changed: {}",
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
            return fail("short read of a held policy tool input");
        }
        sha.update(&buffer[..n]);
        offset += n as u64;
    }
    if file.read_at(&mut buffer[..1], bytes)? != 0 {
        return fail("held policy tool input grew during its complete read");
    }
    Ok(hex::encode(sha.finalize()))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct Member {
    relative: String,
    bytes: u64,
    sha256: String,
}

fn source_members(root: &Path) -> Result<Vec<Member>> {
    fn visit(root: &Path, dir: &Path, rows: &mut Vec<Member>) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                visit(root, &path, rows)?;
            } else if meta.is_file() {
                let held = Held::open(&path, UPSTREAM_BYTES)?;
                rows.push(Member {
                    relative: path
                        .strip_prefix(root)?
                        .to_str()
                        .ok_or("non-UTF-8 upstream source path")?
                        .to_owned(),
                    bytes: held.pin.bytes,
                    sha256: held.pin.sha256.clone(),
                });
            } else {
                return fail("policy compiler source contains a symlink or special inode");
            }
        }
        Ok(())
    }
    let mut rows = Vec::new();
    visit(root, root, &mut rows)?;
    rows.sort_by(|a, b| a.relative.cmp(&b.relative));
    Ok(rows)
}

fn inventory_sha256(rows: &[Member]) -> String {
    let mut hash = Sha256::new();
    for row in rows {
        hash.update(row.relative.as_bytes());
        hash.update([0]);
        hash.update(row.bytes.to_string().as_bytes());
        hash.update([0]);
        hash.update(row.sha256.as_bytes());
        hash.update(b"\n");
    }
    hex::encode(hash.finalize())
}

fn original_members(rows: &[Member]) -> Result<()> {
    if rows.len() != UPSTREAM_FILES
        || rows.iter().map(|r| r.bytes).sum::<u64>() != UPSTREAM_BYTES
        || inventory_sha256(rows) != UPSTREAM_INVENTORY_SHA256
    {
        return fail("policy tool archive did not produce the exact 344 reviewed AOSP Git blobs");
    }
    Ok(())
}

fn patched_members(before: &[Member], after: &[Member]) -> Result<()> {
    if before.len() != after.len() {
        return fail("policy tool patch changed the source member set");
    }
    let mut changed = 0;
    for (old, new) in before.iter().zip(after) {
        if old.relative != new.relative {
            return fail("policy tool patch changed a source path");
        }
        if let Some((_, expected)) = PATCHED.iter().find(|(path, _)| *path == old.relative) {
            if new.sha256 != *expected {
                return fail("policy tool patch did not produce its reviewed exact bytes");
            }
            changed += 1;
        } else if old != new {
            return fail(format!(
                "policy tool patch changed an unreviewed source: {}",
                old.relative
            ));
        }
    }
    if changed != PATCHED.len() {
        return fail("policy tool patch lost a reviewed target");
    }
    Ok(())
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
            "policy tools work must be an absolute plain path without shell or Make metacharacters",
        );
    }
    let parent = path.parent().ok_or("policy tools work has no parent")?;
    if parent.canonicalize()? != parent {
        return fail("policy tools work parent is not a canonical directory");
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
        return fail("policy tools require two build CPUs and the normal host CPU reservation");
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
}
impl OwnedChild {
    fn wait(&mut self, end: Instant) -> Result<ExitStatus> {
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return fail("policy tool command exceeded its original deadline");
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
            return fail("policy tool child or its original process group is not proven retired");
        }
        self.retired = true;
        Ok(())
    }
    fn stop(&mut self) -> Result<()> {
        if self.retired {
            return Ok(());
        }
        if self.stop_attempted {
            return fail("policy tool termination already attempted without proven retirement");
        }
        self.stop_attempted = true;
        for (signal, seconds) in [(libc::SIGTERM, TERM_SECONDS), (libc::SIGKILL, KILL_SECONDS)] {
            if !group_absent(self.child.id())?
                && unsafe { libc::kill(-(self.child.id() as i32), signal) } != 0
                && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
            {
                return Err(io::Error::last_os_error().into());
            }
            let end = Instant::now() + Duration::from_secs(seconds);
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
        fail("policy tool retirement remains unproven after bounded termination")
    }
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !self.retired && !self.stop_attempted {
            if let Err(error) = self.stop() {
                eprintln!("policy tool child retirement failed: {error}");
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
}
impl Build {
    fn verify(&self) -> Result<()> {
        for input in &self.inputs {
            input.verify()?;
        }
        if Instant::now() >= self.end {
            return fail("policy tools build exhausted its original total deadline");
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
            return fail("policy tool command does not name a held executable");
        }
        let argv: Vec<_> = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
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
        };
        let pid = owned.child.id();
        let birth = Identity::of(&File::from(owned.pidfd.try_clone()?).metadata()?);
        let waited = owned.wait(self.end);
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
                "normal policy tool command {name} failed with {exit_code:?}"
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
            return fail("normal policy tool output became short");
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
        return fail("normal policy tools output is not an independent single-link file");
    }
    Ok(copied)
}

/// The caller supplies only an existing exact archive and a fresh work root.
/// Revision, patch, members, tools, flags, targets, concurrency and deadline are fixed.
pub(super) fn build(source_archive: &Path, work: &Path) -> Result<Value> {
    let began = Instant::now();
    if !safe_absolute(source_archive) || source_archive.canonicalize()? != source_archive {
        return fail("policy tool archive must have a canonical absolute source path");
    }
    let archive = Held::exact(source_archive, ARCHIVE_BYTES, ARCHIVE_SHA256)?;
    if PATCH.len() != 1875 || bytes_sha256(PATCH) != PATCH_SHA256 {
        return fail("compiled policy tool patch differs from the reviewed patch");
    }
    let cpus = selected_cpus()?;
    new_work(work)?;
    for name in ["tmp", "build-source", "bin", "lib"] {
        fs::DirBuilder::new().mode(0o700).create(work.join(name))?;
    }
    let patch = work.join("libsepol-empty-ioctl.patch");
    create(&patch, PATCH, 0o400)?;
    let patch = Held::exact(&patch, PATCH.len() as u64, PATCH_SHA256)?;
    let archive_fd = archive.file.as_raw_fd();
    let patch_fd = patch.file.as_raw_fd();
    let mut build = Build {
        work: work.to_owned(),
        end: began + Duration::from_secs(BUILD_SECONDS),
        cpus,
        inputs: vec![archive, patch],
        commands: Vec::new(),
    };
    let producer = std::env::current_exe()?.canonicalize()?;
    build.inputs.push(Held::open(&producer, PRODUCER_LIMIT)?);
    for tool in [
        "tar", "patch", "make", "gcc", "flex", "m4", "as", "ld", "ar", "ranlib", "readelf", "ldd",
    ] {
        let path = Path::new("/usr/bin").join(tool).canonicalize()?;
        build.inputs.push(Held::open(&path, TOOL_LIMIT)?);
    }
    let source = work.join("build-source");
    let operation = (|| -> Result<Value> {
        build.run(
            "extract-fixed-source",
            Path::new("/usr/bin/tar"),
            vec![
                "--extract".into(),
                "--gzip".into(),
                "--no-same-owner".into(),
                "--no-same-permissions".into(),
                "--keep-old-files".into(),
                "--strip-components=2".into(),
                "--wildcards".into(),
                format!("--file=/proc/self/fd/{archive_fd}").into(),
                "external/selinux/libsepol/*".into(),
                "external/selinux/secilc/*".into(),
            ],
            &source,
            Some(archive_fd),
            0,
        )?;
        let original = source_members(&source)?;
        original_members(&original)?;
        build.run(
            "apply-reviewed-patch",
            Path::new("/usr/bin/patch"),
            vec![
                "--batch".into(),
                "--fuzz=0".into(),
                "--forward".into(),
                "-p1".into(),
                "-i".into(),
                format!("/proc/self/fd/{patch_fd}").into(),
            ],
            &source,
            Some(patch_fd),
            0,
        )?;
        let patched = source_members(&source)?;
        patched_members(&original, &patched)?;
        for row in &patched {
            build.inputs.push(Held::exact(
                &source.join(&row.relative),
                row.bytes,
                &row.sha256,
            )?);
        }
        let sources = save(
            &work.join("SOURCE-MANIFEST.json"),
            &json!({
                "schema": "droidloom.normal-policy-tools-source.v1", "revision": REVISION,
                "original": original, "patched": patched,
            }),
        )?;
        let libdir = source.join("libsepol/src");
        build.run(
            "make-libsepol",
            Path::new("/usr/bin/make"),
            vec![
                "-C".into(),
                libdir.as_os_str().to_owned(),
                "-j2".into(),
                "CC=/usr/bin/gcc".into(),
                "LEX=/usr/bin/flex".into(),
                format!("CFLAGS={CFLAGS}").into(),
                "all".into(),
            ],
            &source,
            None,
            0,
        )?;
        build.run(
            "make-secilc",
            Path::new("/usr/bin/make"),
            vec![
                "-C".into(),
                source.join("secilc").into_os_string(),
                "-j2".into(),
                "CC=/usr/bin/gcc".into(),
                format!(
                    "CPPFLAGS=-DANDROID -I{} -I{}",
                    source.join("libsepol/include").display(),
                    source.join("libsepol/cil/include").display()
                )
                .into(),
                format!(
                    "LDFLAGS=-L{} -Wl,-rpath,'$$ORIGIN/../lib'",
                    libdir.display()
                )
                .into(),
                "secilc".into(),
            ],
            &source,
            None,
            0,
        )?;
        let compiler = Held::open(&source.join("secilc/secilc"), TOOL_LIMIT)?;
        let library = Held::open(&libdir.join("libsepol.so.2"), TOOL_LIMIT)?;
        let installed_compiler = copy_output(&compiler, &work.join("bin/secilc"), 0o500)?;
        let installed_library = copy_output(&library, &work.join("lib/libsepol.so.2"), 0o400)?;
        let compiler_pin = installed_compiler.pin.clone();
        let library_pin = installed_library.pin.clone();
        build
            .inputs
            .extend([compiler, library, installed_compiler, installed_library]);
        build.run(
            "copied-secilc-dynamic-tags",
            Path::new("/usr/bin/readelf"),
            vec!["-d".into(), compiler_pin.path.as_os_str().to_owned()],
            work,
            None,
            0,
        )?;
        let dynamic = fs::read_to_string(work.join("copied-secilc-dynamic-tags.stdout"))?;
        let search: Vec<_> = dynamic
            .lines()
            .filter(|line| line.contains("(RUNPATH)") || line.contains("(RPATH)"))
            .collect();
        if search.len() != 1
            || search[0]
                .split_once('[')
                .and_then(|(_, value)| value.strip_suffix(']'))
                != Some("$ORIGIN/../lib")
        {
            return fail("copied secilc does not have the sole fixed relative library search path");
        }
        // run() clears the environment; no LD_LIBRARY_PATH, LD_PRELOAD or
        // LD_AUDIT can hide a build-directory or system-library fallback.
        build.run(
            "copied-secilc-loader",
            Path::new("/usr/bin/ldd"),
            vec![compiler_pin.path.as_os_str().to_owned()],
            work,
            None,
            0,
        )?;
        let loaded = fs::read_to_string(work.join("copied-secilc-loader.stdout"))?;
        let selected: Vec<_> = loaded
            .lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                (fields.len() >= 3 && fields[0] == "libsepol.so.2" && fields[1] == "=>")
                    .then(|| PathBuf::from(fields[2]))
            })
            .collect();
        if loaded.contains("not found")
            || loaded.contains("build-source")
            || selected.len() != 1
            || selected[0].canonicalize()? != library_pin.path
        {
            return fail("copied secilc did not load its exact adjacent normal libsepol");
        }
        File::open(work.join("bin"))?.sync_all()?;
        File::open(work.join("lib"))?.sync_all()?;
        // AOSP usage() exits 1 even for --help; this is its original documented
        // implementation, not a waiver of any compile/assertion result.
        build.run(
            "secilc-help",
            &compiler_pin.path,
            vec!["--help".into()],
            work,
            None,
            1,
        )?;
        let usage = fs::read_to_string(work.join("secilc-help.stdout"))?;
        if !usage.contains("neverallow") || !usage.contains("policyvers") {
            return fail("normally built secilc did not expose the original compiler interface");
        }
        build.verify()?;
        Ok(
            json!({"schema": "droidloom.normal-policy-tools.v1", "source_revision": REVISION,
            "source_archive": build.inputs[0].pin,
            "recipe": {"path": "tools/droidloom-update/src/policy_tools.rs", "bytes": RECIPE.len(), "sha256": bytes_sha256(RECIPE)},
            "patch": {"path": "packaging/ubuntu/production/libsepol-empty-ioctl.patch", "bytes": PATCH.len(), "sha256": PATCH_SHA256},
            "producer": build.inputs[2].pin, "source_manifest": sources,
            "original_source_files": UPSTREAM_FILES, "original_source_bytes": UPSTREAM_BYTES,
            "original_source_inventory_sha256": UPSTREAM_INVENTORY_SHA256,
            "tools": {"secilc": compiler_pin, "libsepol": library_pin},
            "jobs": 2, "cpus": build.cpus, "budget_seconds": BUILD_SECONDS,
            "library_runpath": "$ORIGIN/../lib", "loader_environment_overrides": false,
            "actual_copied_library_selected": true,
            "elapsed_seconds": began.elapsed().as_secs_f64(), "commands": build.commands,
            "all_command_pidfds_and_groups_retired": true, "source_input_bookends_equal": true,
            "policy_qualification_performed": false, "policy_loads": 0}),
        )
    })();
    let bookends = build.inputs.iter().try_for_each(Held::verify);
    let custody = save(
        &work.join("SOURCE-CUSTODY.json"),
        &json!({
            "schema": "droidloom.normal-policy-tools-custody.v1", "equal": bookends.is_ok(),
            "inputs": build.inputs.iter().map(|held| json!({"pin": held.pin, "identity": held.identity})).collect::<Vec<_>>()
        }),
    )?;
    let result = match (operation, bookends) {
        (Ok(mut manifest), Ok(())) => {
            manifest["source_custody"] = serde_json::to_value(custody)?;
            save(&work.join("TOOLS.json"), &manifest)?;
            File::open(work)?.sync_all()?;
            Ok(manifest)
        }
        (operation, bookends) => {
            let error = operation
                .err()
                .or_else(|| bookends.err())
                .ok_or("missing policy tools failure")?;
            save(
                &work.join("FAILED.json"),
                &json!({"schema": "droidloom.normal-policy-tools-failed.v1",
                "error": error.to_string(), "commands": build.commands, "source_custody": custody,
                "policy_qualification_performed": false, "policy_loads": 0}),
            )?;
            Err(error)
        }
    };
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_source_rejects_same_bytes_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source");
        create(&path, b"source", 0o600).unwrap();
        let held = Held::exact(&path, 6, &bytes_sha256(b"source")).unwrap();
        let next = dir.path().join("next");
        create(&next, b"source", 0o600).unwrap();
        fs::rename(next, &path).unwrap();
        assert!(held.verify().is_err());
    }

    #[test]
    fn archive_admission_rejects_unpinned_bytes_and_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("archive");
        create(&path, b"not-the-fixed-archive", 0o600).unwrap();
        assert!(Held::exact(&path, ARCHIVE_BYTES, ARCHIVE_SHA256).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(Held::open(&link, ARCHIVE_BYTES).is_err());
    }

    #[test]
    fn work_rejects_reuse_and_make_metacharacters() {
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("owned");
        new_work(&work).unwrap();
        create(&work.join("evidence"), b"retained", 0o400).unwrap();
        assert!(new_work(&work).is_err());
        assert_eq!(fs::read(work.join("evidence")).unwrap(), b"retained");
        assert!(!safe_absolute(&dir.path().join("$(touch-injected)")));
        assert!(!safe_absolute(Path::new("/tmp/../foreign")));
        assert!(!safe_absolute(Path::new("relative")));
    }
}
