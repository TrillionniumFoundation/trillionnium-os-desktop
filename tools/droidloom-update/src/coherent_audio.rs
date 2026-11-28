//! Read the fixed audio APEX from the selected complete vendor image.
//!
//! A normal build derives its declaration from these bytes. Historical JSON
//! paths are never reopened as an authority for the selected vendor.
use super::*;
use std::{
    cell::Cell,
    os::{
        fd::AsRawFd,
        unix::{fs::PermissionsExt, process::CommandExt},
    },
};

const APEX_NAME: &str = "com.android.hardware.audio.droidloom";
const APEX_INSIDE: &str = "/apex/com.android.hardware.audio.droidloom.apex";
const SERVICE_INSIDE: &str = "/bin/hw/android.hardware.audio.service-aidl.droidloom";
const RC_INSIDE: &str = "/etc/droidloom.audio.service.rc";
const AUDIO_RC: &[u8] =
    include_bytes!("../../../android/device/droidloom_arm64/audio-apex/droidloom.audio.service.rc");
const MANIFEST_SOURCE: &[u8] =
    include_bytes!("../../../android/device/droidloom_arm64/audio-apex/manifest.json");
const LABEL_SOURCE: &[u8] =
    include_bytes!("../../../android/device/droidloom_arm64/audio-apex/file_contexts");
const MAX_VENDOR: u64 = 2 * 1024 * 1024 * 1024;
const MAX_APEX: u64 = 32 * 1024 * 1024;
const MAX_PAYLOAD: u64 = 64 * 1024 * 1024;
const MAX_SERVICE: u64 = 16 * 1024 * 1024;
const MAX_LOG: u64 = 64 * 1024;

struct Captured {
    file: File,
    pin: FileRef,
    limit: u64,
}

impl Captured {
    fn open(reference: FileRef, limit: u64) -> Result<Self> {
        if reference.bytes == 0 || reference.bytes > limit {
            return fail("empty or oversized selected audio input");
        }
        recheck(&reference, limit)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&reference.path)?;
        let value = Self {
            file,
            pin: reference,
            limit,
        };
        value.guard()?;
        Ok(value)
    }

    fn guard(&self) -> Result<()> {
        ordinary_absolute(&self.pin.path, false)?;
        if identity(&self.file.metadata()?)? != self.pin.identity
            || identity(&fs::symlink_metadata(&self.pin.path)?)? != self.pin.identity
        {
            return fail("selected audio held input or its exact name changed");
        }
        resources::checkpoint()
    }

    fn revalidate(&self) -> Result<()> {
        self.guard()?;
        recheck(&self.pin, self.limit)?;
        self.guard()
    }
}

fn private_directory(parent: &Path, prefix: &str) -> Result<tempfile::TempDir> {
    ordinary_absolute(parent, true)?;
    let temp = tempfile::Builder::new()
        .prefix(prefix)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let m = fs::symlink_metadata(temp.path())?;
    if !m.is_dir() || m.mode() & 0o7777 != 0o700 || m.uid() != unsafe { libc::geteuid() } {
        return fail("audio readback directory was not born private");
    }
    Ok(temp)
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
struct ImageEntry {
    inode: u64,
    kind: String,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    bytes: u64,
    selinux: String,
}

fn stat_field<'a>(text: &'a str, line_start: &str, field: &str) -> Result<&'a str> {
    let mut lines = text.lines().filter(|line| line.starts_with(line_start));
    let line = lines
        .next()
        .ok_or("audio image stat is missing its fixed metadata line")?;
    if lines.next().is_some() {
        return fail("audio image stat repeats a fixed metadata line");
    }
    let words: Vec<_> = line.split_whitespace().collect();
    let indices: Vec<_> = words
        .iter()
        .enumerate()
        .filter_map(|(i, word)| (*word == field).then_some(i))
        .collect();
    if indices.len() != 1 {
        return fail("ambiguous audio image metadata field");
    }
    words
        .get(indices[0] + 1)
        .copied()
        .ok_or_else(|| "truncated audio image metadata field".into())
}

fn parse_stat(text: &str, label: &[u8]) -> Result<ImageEntry> {
    if text.len() > MAX_LOG as usize || !text.is_ascii() {
        return fail("unbounded or non-ASCII image metadata");
    }
    let label = label
        .strip_suffix(&[0])
        .ok_or("image SELinux label lacks its terminal NUL")?;
    if label.is_empty() || label.len() > 256 || label.contains(&0) {
        return fail("malformed audio image SELinux label");
    }
    let value = ImageEntry {
        inode: stat_field(text, "Inode:", "Inode:")?.parse()?,
        kind: stat_field(text, "Inode:", "Type:")?.to_owned(),
        mode: u32::from_str_radix(stat_field(text, "Inode:", "Mode:")?, 8)?,
        uid: stat_field(text, "User:", "User:")?.parse()?,
        gid: stat_field(text, "User:", "Group:")?.parse()?,
        links: stat_field(text, "Links:", "Links:")?.parse()?,
        bytes: stat_field(text, "User:", "Size:")?.parse()?,
        selinux: std::str::from_utf8(label)?.to_owned(),
    };
    if value.inode == 0
        || value.mode & !0o7777 != 0
        || !["regular", "directory"].contains(&value.kind.as_str())
    {
        return fail("audio image entry is not an ordinary fixed inode");
    }
    Ok(value)
}

impl ImageEntry {
    fn require(&self, directory: bool, mode: u32, label: &str, limit: u64) -> Result<()> {
        if self.kind != if directory { "directory" } else { "regular" }
            || self.mode != mode
            || self.mode & 0o7022 != 0
            || self.selinux != label
            || self.bytes == 0
            || self.bytes > limit
            || if directory {
                self.links < 2
            } else {
                self.links != 1
            }
        {
            return fail(
                "fixed audio image entry has unexpected type, permissions, links, size or label",
            );
        }
        // UID/GID are actual image metadata, not the host builder's identity.
        // The complete image and APEX hashes bind them; no ownership is invented.
        Ok(())
    }
}

struct ImageReader {
    tool: FileRef,
    directory: PathBuf,
    sequence: Cell<u32>,
}

impl ImageReader {
    fn new(directory: &Path) -> Result<Self> {
        Ok(Self {
            tool: reader_tool("debugfs")?,
            directory: directory.to_owned(),
            sequence: Cell::new(0),
        })
    }

    fn name(&self, prefix: &str) -> Result<String> {
        let next = self
            .sequence
            .get()
            .checked_add(1)
            .ok_or("audio readback sequence overflow")?;
        self.sequence.set(next);
        Ok(format!("{prefix}-{next}"))
    }

    fn command(&self, image: &Captured, operation: &str, output_limit: u64) -> Result<Vec<u8>> {
        image.guard()?;
        let stdout = self.directory.join(self.name("stdout")?);
        let stderr = self.directory.join(self.name("stderr")?);
        let output = |path: &Path| -> Result<File> {
            Ok(OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)?)
        };
        let mut command = Command::new(&self.tool.path);
        let image_fd = image.file.as_raw_fd();
        command
            .args(["-R", operation])
            .arg(format!("/proc/self/fd/{image_fd}"))
            .current_dir(&self.directory)
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/bin:/bin")
            .env_remove("LD_PRELOAD")
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("LD_AUDIT")
            .stdout(Stdio::from(output(&stdout)?))
            .stderr(Stdio::from(output(&stderr)?));
        let limit = libc::rlimit {
            rlim_cur: output_limit.max(MAX_LOG),
            rlim_max: output_limit.max(MAX_LOG),
        };
        // Only this read-only image FD is retained across the fixed tool exec.
        // The command contains fixed in-image paths and fresh private basenames.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(image_fd, libc::F_SETFD, 0) < 0
                    || libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let executed = checked_tool(&self.tool, &mut command);
        let guarded = image.guard();
        executed?;
        guarded?;
        let output = bound_body(&pin(&stdout, MAX_LOG)?, MAX_LOG)?;
        let errors = bound_body(&pin(&stderr, MAX_LOG)?, MAX_LOG)?;
        let errors = std::str::from_utf8(&errors)?;
        // debugfs can return zero for a rejected request; its error stream is
        // therefore checked in addition to actual child retirement/exit status.
        if errors.lines().any(|line| !line.starts_with("debugfs ")) {
            return fail(format!("read-only audio image request failed: {errors}"));
        }
        Ok(output)
    }

    fn entry(&self, image: &Captured, inside: &str) -> Result<ImageEntry> {
        let metadata = self.command(image, &format!("stat {inside}"), MAX_LOG)?;
        let name = self.name("label")?;
        self.command(
            image,
            &format!("ea_get -f {name} {inside} security.selinux"),
            MAX_LOG,
        )?;
        let label = pin(&self.directory.join(name), 257)?;
        parse_stat(std::str::from_utf8(&metadata)?, &bound_body(&label, 257)?)
    }

    fn dump(
        &self,
        image: &Captured,
        inside: &str,
        entry: &ImageEntry,
        limit: u64,
    ) -> Result<Captured> {
        if entry.kind != "regular" || entry.links != 1 || entry.bytes == 0 || entry.bytes > limit {
            return fail("selected audio dump is not a bounded regular single-link image member");
        }
        let name = self.name("member")?;
        self.command(image, &format!("dump {inside} {name}"), entry.bytes)?;
        let path = self.directory.join(name);
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() != entry.bytes {
            return fail("audio image dump differs from its fixed in-image inode size");
        }
        file.set_permissions(fs::Permissions::from_mode(0o400))?;
        file.sync_all()?;
        let captured = Captured::open(pin(&path, limit)?, limit)?;
        if captured.pin.bytes != entry.bytes {
            return fail("audio image dump was replaced before binding");
        }
        Ok(captured)
    }
}

fn require_ext4(image: &Captured) -> Result<()> {
    let header = bound_header(&image.pin, 1082)?;
    if header.get(1080..1082) != Some(&[0x53, 0xef]) {
        return fail("normal selected audio filesystem must be the complete ext4 image");
    }
    image.guard()
}

#[derive(Clone, Debug, Serialize)]
struct OriginalReader {
    path: PathBuf,
    bytes: u64,
    sha256: String,
    identity: [u64; 9],
}

struct CopiedUnzip {
    original: File,
    original_pin: OriginalReader,
    parents: Vec<(PathBuf, File, [u64; 5])>,
    copy: Captured,
}

fn directory_identity(m: &fs::Metadata) -> [u64; 5] {
    [
        m.dev(),
        m.ino(),
        u64::from(m.mode()),
        u64::from(m.uid()),
        u64::from(m.gid()),
    ]
}

impl CopiedUnzip {
    fn capture(directory: &Path) -> Result<Self> {
        // Ubuntu installs unzip and zipinfo as two names of one immutable
        // root-owned executable. Keep that original inode held; no system
        // alias is changed and the generic single-link product guard is intact.
        let source = Path::new("/usr/bin/unzip");
        let mut parents = Vec::new();
        for path in source.ancestors().skip(1) {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)?;
            let m = file.metadata()?;
            if !m.is_dir()
                || m.uid() != 0
                || m.gid() != 0
                || m.mode() & 0o022 != 0
                || directory_identity(&m) != directory_identity(&fs::symlink_metadata(path)?)
            {
                return fail("fixed unzip reader has a mutable or aliased system ancestor");
            }
            parents.push((path.to_owned(), file, directory_identity(&m)));
        }
        let original = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(source)?;
        let metadata = original.metadata()?;
        let original_identity = identity(&metadata)?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.gid() != 0
            || metadata.nlink() == 0
            || metadata.mode() & 0o7022 != 0
            || metadata.mode() & 0o111 == 0
            || metadata.len() < 64
            || metadata.len() > 256 * 1024 * 1024
            || identity(&fs::symlink_metadata(source)?)? != original_identity
        {
            return fail("fixed unzip reader is not a bounded root-owned immutable executable");
        }
        let destination = directory.join("normal-unzip");
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&destination)?;
        let mut input = original.try_clone()?;
        let mut hash = Sha256::new();
        let mut count = 0u64;
        let mut buffer = [0u8; 65536];
        loop {
            resources::checkpoint()?;
            let n = input.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            count = count
                .checked_add(n as u64)
                .ok_or("unzip reader length overflow")?;
            if count > metadata.len() {
                return fail("fixed unzip reader grew during its private copy");
            }
            output.write_all(&buffer[..n])?;
            hash.update(&buffer[..n]);
        }
        if count != metadata.len()
            || identity(&original.metadata()?)? != original_identity
            || identity(&fs::symlink_metadata(source)?)? != original_identity
        {
            return fail("fixed unzip reader changed during its private copy");
        }
        output.set_permissions(fs::Permissions::from_mode(0o500))?;
        output.sync_all()?;
        drop(output);
        let original_pin = OriginalReader {
            path: source.to_owned(),
            bytes: count,
            sha256: hex::encode(hash.finalize()),
            identity: original_identity,
        };
        let copy = Captured::open(pin(&destination, 256 * 1024 * 1024)?, 256 * 1024 * 1024)?;
        let header = bound_header(&copy.pin, 20)?;
        if copy.pin.bytes != original_pin.bytes
            || copy.pin.sha256 != original_pin.sha256
            || !header.starts_with(b"\x7fELF\x02\x01\x01")
            || header[18..20] != 62u16.to_le_bytes()
        {
            return fail("private single-link unzip is not the complete original x86_64 ELF");
        }
        let value = Self {
            original,
            original_pin,
            parents,
            copy,
        };
        value.revalidate()?;
        Ok(value)
    }

    fn revalidate(&self) -> Result<()> {
        for (path, file, before) in &self.parents {
            if directory_identity(&file.metadata()?) != *before
                || directory_identity(&fs::symlink_metadata(path)?) != *before
            {
                return fail("fixed unzip system ancestor changed");
            }
        }
        if identity(&self.original.metadata()?)? != self.original_pin.identity
            || identity(&fs::symlink_metadata(&self.original_pin.path)?)?
                != self.original_pin.identity
        {
            return fail("fixed unzip original held or named inode changed");
        }
        let mut file = self.original.try_clone()?;
        file.rewind()?;
        let mut hash = Sha256::new();
        let mut bytes = 0u64;
        let mut buffer = [0u8; 65536];
        loop {
            resources::checkpoint()?;
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            bytes = bytes
                .checked_add(n as u64)
                .ok_or("unzip reader length overflow")?;
            if bytes > self.original_pin.bytes {
                return fail("fixed unzip reader grew");
            }
            hash.update(&buffer[..n]);
        }
        if bytes != self.original_pin.bytes
            || hex::encode(hash.finalize()) != self.original_pin.sha256
            || identity(&file.metadata()?)? != self.original_pin.identity
            || identity(&fs::symlink_metadata(&self.original_pin.path)?)?
                != self.original_pin.identity
        {
            return fail("fixed unzip complete body or metadata changed");
        }
        self.copy.revalidate()
    }

    fn proof(&self) -> Value {
        json!({"original":self.original_pin,"private_single_link_copy":self.copy.pin})
    }
}

fn extract_member(
    unzip: &CopiedUnzip,
    archive: &Captured,
    member: &str,
    destination: &Path,
    limit: u64,
) -> Result<Captured> {
    if !["apex_manifest.pb", "apex_payload.img"].contains(&member) {
        return fail("audio ZIP extraction only accepts its two fixed APEX members");
    }
    archive.revalidate()?;
    unzip.revalidate()?;
    // The existing complete central-directory parser rejects duplicate names,
    // encrypted/ZIP64 members, truncation and ambiguous end records.
    let expected = zip_member_size(&archive.pin.path, member)?;
    if expected == 0 || expected > limit {
        return fail("fixed audio ZIP member exceeds its independent length bound");
    }
    let output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(destination)?;
    let error_path = destination.with_extension("stderr");
    let errors = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&error_path)?;
    let archive_fd = archive.file.as_raw_fd();
    let reader_fd = unzip.copy.file.as_raw_fd();
    let mut command = Command::new(format!("/proc/self/fd/{reader_fd}"));
    command
        .arg0("/usr/bin/unzip")
        .arg("-p")
        .arg(format!("/proc/self/fd/{archive_fd}"))
        .arg(member)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .env_remove("LD_PRELOAD")
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("LD_AUDIT")
        .stdout(Stdio::from(output))
        .stderr(Stdio::from(errors));
    let file_limit = libc::rlimit {
        rlim_cur: expected,
        rlim_max: expected,
    };
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(archive_fd, libc::F_SETFD, 0) < 0
                || libc::fcntl(reader_fd, libc::F_SETFD, 0) < 0
                || libc::setrlimit(libc::RLIMIT_FSIZE, &file_limit) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let executed = checked_tool(&unzip.copy.pin, &mut command);
    let unchanged = archive.revalidate().and_then(|()| unzip.revalidate());
    executed?;
    unchanged?;
    if !bound_body(&pin(&error_path, MAX_LOG)?, MAX_LOG)?.is_empty() {
        return fail("fixed audio ZIP reader reported an error");
    }
    let result = Captured::open(pin(destination, limit)?, limit)?;
    if result.pin.bytes != expected {
        return fail("actual audio ZIP member differs from its admitted complete length");
    }
    Ok(result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceManifest {
    name: String,
    version: u64,
}

fn varint(body: &[u8], offset: &mut usize) -> Result<u64> {
    let start = *offset;
    let mut value = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *body
            .get(*offset)
            .ok_or("truncated audio APEX manifest varint")?;
        *offset += 1;
        if shift == 63 && byte > 1 {
            return fail("overflowing audio APEX manifest varint");
        }
        value |= u64::from(byte & 127) << shift;
        if byte & 128 == 0 {
            if *offset - start > 1 && byte == 0 {
                return fail("noncanonical audio APEX manifest varint");
            }
            return Ok(value);
        }
    }
    fail("unterminated audio APEX manifest varint")
}

fn manifest(body: &[u8]) -> Result<Vec<String>> {
    let source: SourceManifest = serde_json::from_slice(MANIFEST_SOURCE)?;
    if source.name != APEX_NAME || source.version != 1 || body.is_empty() || body.len() > 4096 {
        return fail(
            "audio APEX source or bounded protobuf manifest is not the fixed normal package",
        );
    }
    let mut offset = 0usize;
    let mut name = None;
    let mut version = None;
    let mut libraries = BTreeSet::new();
    while offset < body.len() {
        let key = varint(body, &mut offset)?;
        match (key >> 3, key & 7) {
            (1, 2) | (8, 2) => {
                let length: usize = varint(body, &mut offset)?.try_into()?;
                let end = offset
                    .checked_add(length)
                    .ok_or("APEX manifest offset overflow")?;
                let value = std::str::from_utf8(
                    body.get(offset..end)
                        .ok_or("truncated APEX manifest string")?,
                )?;
                offset = end;
                if key >> 3 == 1 {
                    if name.replace(value).is_some() {
                        return fail("duplicate audio APEX package name");
                    }
                } else if value.is_empty()
                    || value.len() > 255
                    || !value.ends_with(".so")
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
                    || !libraries.insert(value.to_owned())
                    || libraries.len() > 64
                {
                    return fail("invalid or duplicate APEX required native library");
                }
            }
            (2, 0) => {
                let value = varint(body, &mut offset)?;
                if version.replace(value).is_some() {
                    return fail("duplicate audio APEX version");
                }
            }
            _ => {
                return fail(
                    "unexpected field or wire type in the fixed normal audio APEX manifest",
                );
            }
        }
    }
    if name != Some(source.name.as_str()) || version != Some(source.version) {
        return fail("selected audio APEX has a different package name or version");
    }
    Ok(libraries.into_iter().collect())
}

fn require_service(service: &Captured) -> Result<BTreeSet<String>> {
    let needed = elf_needed(&service.pin.path)?;
    if !["libbinder_ndk.so", "libc.so", "liblog.so"]
        .iter()
        .all(|name| needed.contains(*name))
    {
        return fail("selected audio service is not the normal x86_64 Android binder ELF");
    }
    service.revalidate()?;
    Ok(needed)
}

/// This value can only be produced by fixed-path image readback, never JSON.
pub(super) struct Selected {
    files: Vec<Captured>,
    tools: Vec<FileRef>,
    unzip: CopiedUnzip,
    rc_index: usize,
    declaration: contract::AudioDeclaration,
    report: Value,
    _readback: tempfile::TempDir,
    _conversion: Option<tempfile::TempDir>,
}

impl Selected {
    fn read_raw(vendor: &FileRef, workspace: &Path) -> Result<Self> {
        let _scope = resources::Scope::writing(workspace, MAX_APEX + MAX_PAYLOAD + MAX_SERVICE)?;
        let temp = private_directory(workspace, "audio-image-readback-")?;
        let reader = ImageReader::new(temp.path())?;
        let unzip = CopiedUnzip::capture(temp.path())?;
        let vendor = Captured::open(vendor.clone(), MAX_VENDOR)?;
        require_ext4(&vendor)?;
        let mut entries = BTreeMap::new();
        for (inside, label) in [
            ("/", "u:object_r:vendor_file:s0"),
            ("/apex", "u:object_r:vendor_apex_file:s0"),
        ] {
            let entry = reader.entry(&vendor, inside)?;
            entry.require(true, 0o755, label, 1024 * 1024)?;
            entries.insert(format!("/vendor{inside}"), entry);
        }
        let apex_entry = reader.entry(&vendor, APEX_INSIDE)?;
        apex_entry.require(false, 0o644, "u:object_r:vendor_apex_file:s0", MAX_APEX)?;
        let apex = reader.dump(&vendor, APEX_INSIDE, &apex_entry, MAX_APEX)?;
        entries.insert(format!("/vendor{APEX_INSIDE}"), apex_entry);
        for (name, limit) in [
            ("apex_manifest.pb", 4096),
            ("apex_payload.img", MAX_PAYLOAD),
        ] {
            if zip_member_size(&apex.pin.path, name)? > limit {
                return fail("selected audio APEX member exceeds its independent extraction bound");
            }
        }
        let protobuf = extract_member(
            &unzip,
            &apex,
            "apex_manifest.pb",
            &temp.path().join("apex_manifest.pb"),
            4096,
        )?;
        let required_libraries = manifest(&bound_body(&protobuf.pin, 4096)?)?;
        let payload = extract_member(
            &unzip,
            &apex,
            "apex_payload.img",
            &temp.path().join("apex_payload.img"),
            MAX_PAYLOAD,
        )?;
        require_ext4(&payload)?;
        let inner_manifest_entry = reader.entry(&payload, "/apex_manifest.pb")?;
        inner_manifest_entry.require(
            false,
            0o644,
            "u:object_r:vendor_apex_metadata_file:s0",
            4096,
        )?;
        let inner_manifest =
            reader.dump(&payload, "/apex_manifest.pb", &inner_manifest_entry, 4096)?;
        if inner_manifest.pin.bytes != protobuf.pin.bytes
            || inner_manifest.pin.sha256 != protobuf.pin.sha256
            || bound_body(&inner_manifest.pin, 4096)? != bound_body(&protobuf.pin, 4096)?
        {
            return fail("selected audio APEX outer and activated payload manifests differ");
        }
        entries.insert(
            format!("/apex/{APEX_NAME}/apex_manifest.pb"),
            inner_manifest_entry,
        );
        for (inside, label) in [
            ("/", "u:object_r:vendor_file:s0"),
            ("/bin", "u:object_r:vendor_file:s0"),
            ("/bin/hw", "u:object_r:vendor_file:s0"),
            ("/etc", "u:object_r:vendor_configs_file:s0"),
        ] {
            let entry = reader.entry(&payload, inside)?;
            entry.require(true, 0o755, label, 1024 * 1024)?;
            entries.insert(format!("/apex/{APEX_NAME}{inside}"), entry);
        }
        let service_entry = reader.entry(&payload, SERVICE_INSIDE)?;
        service_entry.require(
            false,
            0o755,
            "u:object_r:hal_audio_default_exec:s0",
            MAX_SERVICE,
        )?;
        let service = reader.dump(&payload, SERVICE_INSIDE, &service_entry, MAX_SERVICE)?;
        let needed = require_service(&service)?;
        entries.insert(format!("/apex/{APEX_NAME}{SERVICE_INSIDE}"), service_entry);
        let rc_entry = reader.entry(&payload, RC_INSIDE)?;
        rc_entry.require(false, 0o644, "u:object_r:vendor_configs_file:s0", 4096)?;
        let rc = reader.dump(&payload, RC_INSIDE, &rc_entry, 4096)?;
        if bound_body(&rc.pin, 4096)? != AUDIO_RC {
            return fail("selected audio APEX init RC differs from the current normal source");
        }
        entries.insert(format!("/apex/{APEX_NAME}{RC_INSIDE}"), rc_entry);
        let declaration = contract::AudioDeclaration {
            apex_bytes: apex.pin.bytes,
            apex_sha256: apex.pin.sha256.clone(),
            service_bytes: service.pin.bytes,
            service_sha256: service.pin.sha256.clone(),
            init_rc_bytes: rc.pin.bytes,
            init_rc_sha256: rc.pin.sha256.clone(),
        };
        if !declaration.valid() {
            return fail("invalid actual selected audio declaration");
        }
        let report = json!({
            "scope":"fixed-selected-vendor-audio-readback-v1",
            "vendor":vendor.pin,"apex":apex.pin,"manifest":protobuf.pin,"payload_manifest":inner_manifest.pin,"payload":payload.pin,
            "service":service.pin,"init_rc":rc.pin,"image_entries":entries,
            "manifest_name":APEX_NAME,"manifest_version":1,
            "required_native_libraries":required_libraries,"service_needed":needed,
            "apex_member_reader":unzip.proof(),
            "compiled_manifest_sha256":hex::encode(Sha256::digest(MANIFEST_SOURCE)),
            "compiled_init_rc_sha256":hex::encode(Sha256::digest(AUDIO_RC)),
            "compiled_file_contexts_sha256":hex::encode(Sha256::digest(LABEL_SOURCE)),
            "android_executed":false,
        });
        let selected = Self {
            files: vec![vendor, apex, protobuf, payload, service, rc, inner_manifest],
            tools: vec![reader.tool],
            unzip,
            rc_index: 5,
            declaration,
            report,
            _readback: temp,
            _conversion: None,
        };
        selected.revalidate()?;
        Ok(selected)
    }

    pub(super) fn from_product(
        product: &Path,
        vendor_build: &Path,
        workspace: &Path,
    ) -> Result<Self> {
        let _scope = resources::Scope::writing(
            workspace,
            MAX_VENDOR + MAX_APEX + MAX_PAYLOAD + MAX_SERVICE,
        )?;
        let temp = private_directory(workspace, "audio-vendor-conversion-")?;
        let original = Captured::open(pin(&product.join("vendor.img"), MAX_VENDOR)?, MAX_VENDOR)?;
        if bound_header(&original.pin, 4)? == [0x3a, 0xff, 0x26, 0xed] {
            let header = bound_header(&original.pin, 28)?;
            let block = u64::from(u32::from_le_bytes(header[12..16].try_into()?));
            let blocks = u64::from(u32::from_le_bytes(header[16..20].try_into()?));
            if block == 0
                || block
                    .checked_mul(blocks)
                    .is_none_or(|size| size == 0 || size > MAX_VENDOR)
            {
                return fail(
                    "normal audio vendor sparse image exceeds the fixed complete-image bound",
                );
            }
        }
        let converter = normal_sparse_converter(vendor_build)?;
        let (raw, _) = decode_image(
            &original.pin,
            &temp.path().join("vendor.raw.img"),
            Some(&converter),
        )?;
        if raw.bytes > MAX_VENDOR {
            return fail("decoded audio vendor exceeds its source bound");
        }
        let installed = Captured::open(
            pin(
                &product.join("vendor/apex/com.android.hardware.audio.droidloom.apex"),
                MAX_APEX,
            )?,
            MAX_APEX,
        )?;
        let mut selected = Self::read_raw(&raw, workspace)?;
        let delivered = &selected.files[1].pin;
        if delivered.sha256 != installed.pin.sha256 || delivered.bytes != installed.pin.bytes {
            return fail(
                "selected vendor audio APEX differs from the same normal product installation",
            );
        }
        selected.report["normal_installed_apex"] = json!(installed.pin);
        selected.report["normal_vendor_image"] = json!(original.pin);
        selected.report["normal_sparse_reader"] = json!(converter);
        selected.files.extend([original, installed]);
        selected.tools.push(converter);
        selected._conversion = Some(temp);
        selected.revalidate()?;
        Ok(selected)
    }

    pub(super) fn verify(
        vendor: &FileRef,
        expected: &contract::AudioDeclaration,
        workspace: &Path,
    ) -> Result<Self> {
        if !expected.valid() {
            return fail("invalid retained audio declaration");
        }
        let selected = Self::read_raw(vendor, workspace)?;
        if selected.declaration != *expected {
            return fail(
                "actual selected vendor APEX, service or RC differs from the retained declaration",
            );
        }
        selected.revalidate()?;
        Ok(selected)
    }

    pub(super) fn declaration(&self) -> Result<contract::AudioDeclaration> {
        self.revalidate()?;
        Ok(self.declaration.clone())
    }

    pub(super) fn init_rc(&self) -> &Path {
        &self.files[self.rc_index].pin.path
    }

    pub(super) fn revalidate(&self) -> Result<()> {
        self.unzip.revalidate()?;
        for input in &self.files {
            input.revalidate()?;
        }
        for tool in &self.tools {
            recheck(tool, 256 * 1024 * 1024)?;
        }
        Ok(())
    }

    pub(super) fn proof(&self) -> Result<Value> {
        self.revalidate()?;
        Ok(self.report.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pb_name(name: &str) -> Vec<u8> {
        let mut result = vec![10, u8::try_from(name.len()).unwrap()];
        result.extend(name.as_bytes());
        result.extend([16, 1]);
        result
    }

    #[test]
    fn coherent_audio_manifest_rejects_wrong_identity_duplicate_and_noncanonical_fields() {
        let source = pb_name(APEX_NAME);
        assert_eq!(manifest(&source).unwrap(), Vec::<String>::new());
        assert!(manifest(&pb_name("com.android.hardware.audio.example")).is_err());
        let mut duplicate = source.clone();
        duplicate.extend([16, 1]);
        assert!(manifest(&duplicate).is_err());
        let mut version = source.clone();
        *version.last_mut().unwrap() = 2;
        assert!(manifest(&version).is_err());
        let mut malformed = source.clone();
        malformed.extend([16, 0x81, 0]);
        assert!(manifest(&malformed).is_err());
        let mut unknown = source.clone();
        unknown.extend([24, 1]);
        assert!(manifest(&unknown).is_err());
        let mut truncated = source;
        truncated.extend([66, 10, b'a']);
        assert!(manifest(&truncated).is_err());
    }

    #[test]
    fn coherent_audio_metadata_keeps_actual_android_owners_but_rejects_aliases_and_write_bits() {
        let source = "Inode: 18 Type: regular Mode: 0644 Flags: 0x80000\nUser: 1000 Group: 1000 Project: 0 Size: 858\nLinks: 1 Blockcount: 8\n";
        let label = b"u:object_r:vendor_configs_file:s0\0";
        let entry = parse_stat(source, label).unwrap();
        entry
            .require(false, 0o644, "u:object_r:vendor_configs_file:s0", 4096)
            .unwrap();
        assert_eq!((entry.uid, entry.gid), (1000, 1000));
        for changed in [
            source.replace("regular", "symlink"),
            source.replace("0644", "0664"),
            source.replace("Links: 1", "Links: 2"),
            format!("{source}{source}"),
        ] {
            assert!(
                parse_stat(&changed, label)
                    .and_then(|entry| entry.require(
                        false,
                        0o644,
                        "u:object_r:vendor_configs_file:s0",
                        4096
                    ))
                    .is_err()
            );
        }
        assert!(parse_stat(source, b"u:object_r:vendor_configs_file:s0").is_err());
    }

    fn front() -> InstalledFrontend {
        let file = |tag: char| FileRef {
            path: PathBuf::from("/unused-test-only"),
            bytes: 512,
            sha256: tag.to_string().repeat(64),
            identity: [0; 9],
        };
        InstalledFrontend {
            input_bridge_wrapper: file('1'),
            input_bridge_jar: file('2'),
            input_bridge_init_rc: file('3'),
            task_launcher: file('4'),
            camera: None,
            audio: None,
        }
    }

    #[test]
    fn coherent_audio_current_receipt_requires_audio_and_carrier_keeps_its_actual_member_scope() {
        let mut value = front();
        assert!(value.digests().is_ok());
        assert!(value.current_digests().is_err());
        value.audio = Some(contract::AudioDeclaration {
            apex_bytes: 4096,
            apex_sha256: "a".repeat(64),
            service_bytes: 512,
            service_sha256: "b".repeat(64),
            init_rc_bytes: AUDIO_RC.len() as u64,
            init_rc_sha256: hex::encode(Sha256::digest(AUDIO_RC)),
        });
        let frontend = value.current_digests().unwrap();
        let parents = receipt_parents(
            &"1".repeat(64),
            &"2".repeat(64),
            contract::OBSERVER_ONLY_RC_SHA256,
            &frontend,
        )
        .unwrap();
        assert!(parents["frontend"].get("audio").is_none());
        assert_eq!(value.paths().len(), 4);
        assert_eq!(
            verifier_inputs("observer", &frontend).last().unwrap(),
            &hex::encode(Sha256::digest(AUDIO_RC))
        );
        let image = FileRef {
            path: PathBuf::from("/never-opened"),
            bytes: 4096,
            sha256: "c".repeat(64),
            identity: [0; 9],
        };
        let normal = json!({"installed_elf":{"bytes":64,"sha256":"d".repeat(64)},
            "installed_rc":{"bytes":64,"sha256":contract::OBSERVER_ONLY_RC_SHA256},
            "installed_frontend":front()});
        let temp = tempfile::tempdir().unwrap();
        let error = verify_retained(&image, &image, &image, image.clone(), &normal, temp.path())
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("normal readiness requires selected audio"),
            "{error}"
        );
    }

    fn command(mut value: Command) {
        let tool = pin(Path::new(value.get_program()), 256 * 1024 * 1024).unwrap();
        checked_tool(&tool, &mut value).unwrap();
    }

    fn debug(image: &Path, request: &str) {
        let tool = reader_tool("debugfs").unwrap();
        let mut value = Command::new(&tool.path);
        value
            .args(["-w", "-R", request])
            .arg(image)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env("LC_ALL", "C");
        checked_tool(&tool, &mut value).unwrap();
    }

    fn attributes(
        image: &Path,
        name: &str,
        mode: &str,
        uid: u32,
        gid: u32,
        label: &str,
        work: &Path,
    ) {
        for (key, value) in [
            ("mode", mode.to_owned()),
            ("uid", uid.to_string()),
            ("gid", gid.to_string()),
        ] {
            debug(image, &format!("set_inode_field {name} {key} {value}"));
        }
        let attribute = work.join("attribute");
        fs::write(&attribute, format!("{label}\0")).unwrap();
        debug(
            image,
            &format!("ea_set -f {} {name} security.selinux", attribute.display()),
        );
    }

    fn image(work: &Path, name: &str, bytes: u64, label: &str) -> PathBuf {
        let path = work.join(name);
        File::create(&path).unwrap().set_len(bytes).unwrap();
        let tool = reader_tool("mke2fs").unwrap();
        let mut cmd = Command::new(&tool.path);
        cmd.args(["-q", "-F", "-t", "ext4", "-b", "4096"])
            .arg(&path);
        command(cmd);
        attributes(&path, "/", "040755", 1000, 1000, label, work);
        path
    }

    fn directory(image: &Path, name: &str, label: &str, work: &Path) {
        debug(image, &format!("mkdir {name}"));
        attributes(image, name, "040755", 0, 2000, label, work);
    }

    fn image_file(
        image: &Path,
        name: &str,
        body: &Path,
        mode: &str,
        uid: u32,
        gid: u32,
        label: &str,
        work: &Path,
    ) {
        debug(image, &format!("write {} {name}", body.display()));
        attributes(image, name, mode, uid, gid, label, work);
    }

    fn android_elf() -> Vec<u8> {
        // Synthetic ELF64 structure for the reader test; it is never executed.
        let mut b = vec![0u8; 512];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        b[16..18].copy_from_slice(&3u16.to_le_bytes());
        b[18..20].copy_from_slice(&62u16.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes());
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[52..54].copy_from_slice(&64u16.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&2u16.to_le_bytes());
        b[64..68].copy_from_slice(&1u32.to_le_bytes());
        b[96..104].copy_from_slice(&512u64.to_le_bytes());
        b[120..124].copy_from_slice(&2u32.to_le_bytes());
        b[128..136].copy_from_slice(&176u64.to_le_bytes());
        b[152..160].copy_from_slice(&96u64.to_le_bytes());
        let names = b"libbinder_ndk.so\0libc.so\0liblog.so\0";
        for (i, (tag, value)) in [
            (1u64, 0u64),
            (1, 17),
            (1, 25),
            (5, 272),
            (10, names.len() as u64),
            (0, 0),
        ]
        .into_iter()
        .enumerate()
        {
            b[176 + i * 16..184 + i * 16].copy_from_slice(&tag.to_le_bytes());
            b[184 + i * 16..192 + i * 16].copy_from_slice(&value.to_le_bytes());
        }
        b[272..272 + names.len()].copy_from_slice(names);
        b
    }

    const fn crc_table() -> [u32; 256] {
        let mut out = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut value = i as u32;
            let mut bit = 0;
            while bit < 8 {
                value = if value & 1 != 0 {
                    0xedb88320 ^ (value >> 1)
                } else {
                    value >> 1
                };
                bit += 1;
            }
            out[i] = value;
            i += 1;
        }
        out
    }

    fn crc32(body: &[u8]) -> u32 {
        const TABLE: [u32; 256] = crc_table();
        let mut crc = !0u32;
        for byte in body {
            crc = TABLE[((crc ^ u32::from(*byte)) & 255) as usize] ^ (crc >> 8);
        }
        !crc
    }

    fn zip_fixture(path: &Path, members: &[(&str, Vec<u8>, bool)]) {
        fn short(b: &mut Vec<u8>, v: u16) {
            b.extend(v.to_le_bytes());
        }
        fn long(b: &mut Vec<u8>, v: u32) {
            b.extend(v.to_le_bytes());
        }
        let mut body = Vec::new();
        let mut central = Vec::new();
        for (name, data, deflate) in members {
            let crc = crc32(data);
            let compressed = if *deflate {
                assert!(data.len() <= 65535);
                let mut result = vec![1];
                short(&mut result, data.len() as u16);
                short(&mut result, !(data.len() as u16));
                result.extend(data);
                result
            } else {
                data.clone()
            };
            let offset = u32::try_from(body.len()).unwrap();
            let flags = if *deflate { 0x808 } else { 0x800 };
            let method = if *deflate { 8 } else { 0 };
            long(&mut body, 0x04034b50);
            short(&mut body, 20);
            short(&mut body, flags);
            short(&mut body, method);
            short(&mut body, 0);
            short(&mut body, 0);
            for value in [crc, compressed.len() as u32, data.len() as u32] {
                long(&mut body, if *deflate { 0 } else { value });
            }
            short(&mut body, name.len() as u16);
            short(&mut body, 0);
            body.extend(name.as_bytes());
            body.extend(&compressed);
            if *deflate {
                long(&mut body, 0x08074b50);
                long(&mut body, crc);
                long(&mut body, compressed.len() as u32);
                long(&mut body, data.len() as u32);
            }
            long(&mut central, 0x02014b50);
            short(&mut central, 20);
            short(&mut central, 20);
            short(&mut central, flags);
            short(&mut central, method);
            short(&mut central, 0);
            short(&mut central, 0);
            long(&mut central, crc);
            long(&mut central, compressed.len() as u32);
            long(&mut central, data.len() as u32);
            short(&mut central, name.len() as u16);
            for _ in 0..4 {
                short(&mut central, 0);
            }
            long(&mut central, 0);
            long(&mut central, offset);
            central.extend(name.as_bytes());
        }
        let central_offset = body.len() as u32;
        let central_bytes = central.len() as u32;
        body.extend(central);
        long(&mut body, 0x06054b50);
        short(&mut body, 0);
        short(&mut body, 0);
        short(&mut body, members.len() as u16);
        short(&mut body, members.len() as u16);
        long(&mut body, central_bytes);
        long(&mut body, central_offset);
        short(&mut body, 0);
        fs::write(path, body).unwrap();
    }

    struct Fixture {
        vendor: PathBuf,
        payload: PathBuf,
        archive: PathBuf,
    }

    fn fixture(work: &Path, rc_body: &[u8], inner_name: &str) -> Fixture {
        let payload = image(
            work,
            "payload.img",
            8 * 1024 * 1024,
            "u:object_r:vendor_file:s0",
        );
        for (name, label) in [
            ("/bin", "u:object_r:vendor_file:s0"),
            ("/bin/hw", "u:object_r:vendor_file:s0"),
            ("/etc", "u:object_r:vendor_configs_file:s0"),
        ] {
            directory(&payload, name, label, work);
        }
        let elf = work.join("service");
        fs::write(&elf, android_elf()).unwrap();
        image_file(
            &payload,
            SERVICE_INSIDE,
            &elf,
            "0100755",
            0,
            2000,
            "u:object_r:hal_audio_default_exec:s0",
            work,
        );
        let rc = work.join("service.rc");
        fs::write(&rc, rc_body).unwrap();
        image_file(
            &payload,
            RC_INSIDE,
            &rc,
            "0100644",
            1000,
            1000,
            "u:object_r:vendor_configs_file:s0",
            work,
        );
        let manifest = work.join("manifest.pb");
        fs::write(&manifest, pb_name(APEX_NAME)).unwrap();
        let inner_manifest = work.join("inner-manifest.pb");
        fs::write(&inner_manifest, pb_name(inner_name)).unwrap();
        image_file(
            &payload,
            "/apex_manifest.pb",
            &inner_manifest,
            "0100644",
            1000,
            1000,
            "u:object_r:vendor_apex_metadata_file:s0",
            work,
        );
        let archive = work.join("audio.apex");
        zip_fixture(
            &archive,
            &[
                ("apex_manifest.pb", fs::read(&manifest).unwrap(), true),
                ("apex_payload.img", fs::read(&payload).unwrap(), false),
            ],
        );
        let vendor = image(
            work,
            "vendor.img",
            16 * 1024 * 1024,
            "u:object_r:vendor_file:s0",
        );
        directory(&vendor, "/apex", "u:object_r:vendor_apex_file:s0", work);
        image_file(
            &vendor,
            APEX_INSIDE,
            &archive,
            "0100644",
            0,
            0,
            "u:object_r:vendor_apex_file:s0",
            work,
        );
        Fixture {
            vendor,
            payload,
            archive,
        }
    }

    #[test]
    fn coherent_audio_real_private_ext4_apex_roundtrip_rejects_changes_and_wrong_member_labels() {
        let temp = private_directory(&std::env::temp_dir(), "coherent-audio-test-").unwrap();
        let work = temp.path();
        let _scope = resources::Scope::read_only().unwrap();
        let fixture = fixture(work, AUDIO_RC, APEX_NAME);
        let vendor = pin(&fixture.vendor, MAX_VENDOR).unwrap();
        let selected = Selected::read_raw(&vendor, work).unwrap();
        let declaration = selected.declaration().unwrap();
        assert_eq!(
            declaration.apex_sha256,
            pin(&fixture.archive, MAX_APEX).unwrap().sha256
        );
        assert_eq!(
            declaration.service_sha256,
            hex::encode(Sha256::digest(android_elf()))
        );
        assert_eq!(
            declaration.init_rc_sha256,
            hex::encode(Sha256::digest(AUDIO_RC))
        );
        assert_eq!(
            selected.report["image_entries"][format!("/apex/{APEX_NAME}{RC_INSIDE}")]["uid"],
            1000
        );
        Selected::verify(&vendor, &declaration, work).unwrap();
        let mut wrong = declaration.clone();
        wrong.service_sha256 = "e".repeat(64);
        assert!(Selected::verify(&vendor, &wrong, work).is_err());
        fs::set_permissions(selected.init_rc(), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(selected.init_rc(), b"changed current private copy").unwrap();
        assert!(selected.revalidate().is_err());
        attributes(
            &fixture.vendor,
            APEX_INSIDE,
            "0100644",
            0,
            0,
            "u:object_r:vendor_file:s0",
            work,
        );
        assert!(Selected::read_raw(&pin(&fixture.vendor, MAX_VENDOR).unwrap(), work).is_err());
        assert!(vendor.sha256 != pin(&fixture.vendor, MAX_VENDOR).unwrap().sha256);
        assert!(fixture.payload.exists());
    }

    #[test]
    fn coherent_audio_actual_held_file_replacement_and_old_rc_are_rejected() {
        let temp = private_directory(&std::env::temp_dir(), "coherent-audio-custody-").unwrap();
        let work = temp.path();
        let _scope = resources::Scope::read_only().unwrap();
        let path = work.join("source");
        fs::write(&path, b"immutable input").unwrap();
        let held = Captured::open(pin(&path, 1024).unwrap(), 1024).unwrap();
        let newer = work.join("replacement");
        fs::write(&newer, b"immutable input").unwrap();
        fs::rename(&newer, &path).unwrap();
        assert!(held.revalidate().is_err());
        let old = String::from_utf8(AUDIO_RC.to_vec()).unwrap().replace(
            "/dev/socket/droidloom-frontend/audio",
            "/dev/socket/droidloom/audio",
        );
        assert_ne!(old.as_bytes(), AUDIO_RC);
        let fixture = fixture(work, old.as_bytes(), APEX_NAME);
        let error = Selected::read_raw(&pin(&fixture.vendor, MAX_VENDOR).unwrap(), work)
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("init RC differs from the current normal source"),
            "{error}"
        );
    }

    #[test]
    fn coherent_audio_fixed_zip_reader_rejects_crc_duplicate_and_oversize() {
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        let temp = private_directory(&std::env::temp_dir(), "coherent-audio-zip-").unwrap();
        let work = temp.path();
        let _scope = resources::Scope::read_only().unwrap();
        let unzip = CopiedUnzip::capture(work).unwrap();
        assert_eq!(unzip.copy.file.metadata().unwrap().nlink(), 1);
        assert_eq!(unzip.copy.pin.sha256, unzip.original_pin.sha256);
        let archive = work.join("fixed.zip");
        zip_fixture(
            &archive,
            &[(
                "apex_manifest.pb",
                b"only-this-exact-test-body".to_vec(),
                true,
            )],
        );
        let held = Captured::open(pin(&archive, MAX_APEX).unwrap(), MAX_APEX).unwrap();
        assert!(
            extract_member(
                &unzip,
                &held,
                "apex_manifest.pb",
                &work.join("too-large"),
                1
            )
            .is_err()
        );
        let bytes =
            extract_member(&unzip, &held, "apex_manifest.pb", &work.join("good"), 4096).unwrap();
        assert_eq!(
            bound_body(&bytes.pin, 4096).unwrap(),
            b"only-this-exact-test-body"
        );
        assert!(extract_member(&unzip, &held, "../outside", &work.join("outside"), 4096).is_err());
        drop(held);
        let mut data = fs::read(&archive).unwrap();
        let offset = data
            .windows(b"only-this-exact-test-body".len())
            .position(|b| b == b"only-this-exact-test-body")
            .unwrap();
        data[offset] ^= 1;
        fs::write(&archive, data).unwrap();
        let bad = Captured::open(pin(&archive, MAX_APEX).unwrap(), MAX_APEX).unwrap();
        assert!(
            extract_member(
                &unzip,
                &bad,
                "apex_manifest.pb",
                &work.join("crc-rejected"),
                4096
            )
            .is_err()
        );
        let duplicate = work.join("duplicate.zip");
        zip_fixture(
            &duplicate,
            &[
                ("apex_manifest.pb", b"one".to_vec(), false),
                ("apex_manifest.pb", b"two".to_vec(), false),
            ],
        );
        let duplicate = Captured::open(pin(&duplicate, MAX_APEX).unwrap(), MAX_APEX).unwrap();
        assert!(
            extract_member(
                &unzip,
                &duplicate,
                "apex_manifest.pb",
                &work.join("duplicate-rejected"),
                4096
            )
            .is_err()
        );
    }

    #[test]
    fn coherent_audio_payload_manifest_must_equal_outer_package_manifest() {
        let temp = private_directory(&std::env::temp_dir(), "coherent-audio-inner-").unwrap();
        let work = temp.path();
        let _scope = resources::Scope::read_only().unwrap();
        let fixture = fixture(work, AUDIO_RC, "com.android.hardware.audio.other");
        let error = Selected::read_raw(&pin(&fixture.vendor, MAX_VENDOR).unwrap(), work)
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("outer and activated payload manifests differ"),
            "{error}"
        );
    }
}
