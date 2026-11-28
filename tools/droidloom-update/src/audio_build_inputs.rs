//! Fixed, external inputs for the normal offline audio and Wayland host build.
//! The source archives remain held until the caller finishes building and staging.
//! No package is installed and no archive control script is executed.
use crate::util::Result;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CStr, CString, OsStr},
    fs::{self, File},
    io::{self, Read, Seek, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const ROOT: &str = "/var/lib/droidloom-public-build-inputs/audio-output/20261128-r2";
const LOCK_BYTES: u64 = 59501;
const LOCK_SHA256: &str = "f7785057428e4c694833342b9bce293229112862d9938b612ac0488e141d5015";
const MAX_MEMBERS: usize = 12000;
const MAX_FILE: u64 = 16 * 1024 * 1024;
const DPKG: &str = "/usr/bin/dpkg-deb";

#[derive(Clone, Copy)]
struct Spec {
    name: &'static str,
    bytes: u64,
    sha256: &'static str,
    members: usize,
    directories: usize,
    regular: usize,
    symlinks: usize,
    body: u64,
    vendor: bool,
}
const INPUTS: [Spec; 18] = [
    Spec {
        name: "libpipewire-0.3-dev_1.6.2-1ubuntu1.3_amd64.deb",
        bytes: 60486,
        sha256: "6063120f443d30738e5cb85c6885096b50672a9a638f231e7ca2c060d87f1c98",
        members: 76,
        directories: 13,
        regular: 61,
        symlinks: 2,
        body: 319445,
        vendor: false,
    },
    Spec {
        name: "libspa-0.2-dev_1.6.2-1ubuntu1.3_amd64.deb",
        bytes: 127554,
        sha256: "78998f561591656f0d394eac50c52aabbb9f9e895725d7fda11a16c90d5eb4a6",
        members: 206,
        directories: 27,
        regular: 179,
        symlinks: 0,
        body: 724290,
        vendor: false,
    },
    Spec {
        name: "libpipewire-0.3-0t64_1.6.2-1ubuntu1.3_amd64.deb",
        bytes: 299762,
        sha256: "d07cc658cf1238e22523513428b86968e6c87b76519fce399f1abf0755b655e2",
        members: 11,
        directories: 7,
        regular: 2,
        symlinks: 2,
        body: 933885,
        vendor: false,
    },
    Spec {
        name: "libclang-common-21-dev_21.1.8-6ubuntu1_amd64.deb",
        bytes: 769884,
        sha256: "c7188f593d77017a4ebb6fea76bb4b5180a3e5a1e7b9f0e3dbd5f5abf7e7183e",
        members: 315,
        directories: 27,
        regular: 282,
        symlinks: 6,
        body: 14845976,
        vendor: false,
    },
    Spec {
        name: "rust-vendor.tar",
        bytes: 215316480,
        sha256: "f2b14705d7fe1e9a92991a4059171d9f3a0d3d07eeebf5cd5a7dc3fa7f0a094a",
        members: 11203,
        directories: 2107,
        regular: 9096,
        symlinks: 0,
        body: 207090850,
        vendor: true,
    },
    Spec {
        name: "libdrm2_2.4.131-1_amd64.deb",
        bytes: 42304,
        sha256: "b87e6f715d0795a88b53fbe268004a1acbd0d728da0cc0ab9108aff5ab4e1929",
        members: 11,
        directories: 7,
        regular: 3,
        symlinks: 1,
        body: 102156,
        vendor: false,
    },
    Spec {
        name: "libffi-dev_3.5.2-4_amd64.deb",
        bytes: 66458,
        sha256: "6f594146dc6f5d77694811c38c6743a99424e5bdd2e955afa82fcd19883f42cc",
        members: 49,
        directories: 15,
        regular: 32,
        symlinks: 2,
        body: 331638,
        vendor: false,
    },
    Spec {
        name: "libffi8_3.5.2-4_amd64.deb",
        bytes: 26348,
        sha256: "4a7423124bbd459c0aa38b7389ec7802fa6899654767a95fc27de70967fedd48",
        members: 11,
        directories: 7,
        regular: 3,
        symlinks: 1,
        body: 75316,
        vendor: false,
    },
    Spec {
        name: "libwayland-client0_1.24.0-2_amd64.deb",
        bytes: 28530,
        sha256: "094db0e190b53872e4d5310cd5fa09ca28ee3936386cd09e5f7d13e645aa12ab",
        members: 11,
        directories: 7,
        regular: 3,
        symlinks: 1,
        body: 76702,
        vendor: false,
    },
    Spec {
        name: "libwayland-cursor0_1.24.0-2_amd64.deb",
        bytes: 10770,
        sha256: "941affa9ef61b0cca5cfac1fab13e8e78168af306709df4adf546c76be82a1de",
        members: 11,
        directories: 7,
        regular: 2,
        symlinks: 2,
        body: 37856,
        vendor: false,
    },
    Spec {
        name: "libwayland-dev_1.24.0-2_amd64.deb",
        bytes: 75830,
        sha256: "a548bfe425ed52952a3f4317e4c18b8d85ae10e9455745ff49062523ba8c177e",
        members: 33,
        directories: 10,
        regular: 18,
        symlinks: 5,
        body: 620229,
        vendor: false,
    },
    Spec {
        name: "libwayland-egl1_1.24.0-2_amd64.deb",
        bytes: 6248,
        sha256: "692358c252186b132f6807548cffffe6f358d5b2139e8d57d0763b1f3ba28c61",
        members: 11,
        directories: 7,
        regular: 3,
        symlinks: 1,
        body: 18071,
        vendor: false,
    },
    Spec {
        name: "libwayland-server0_1.24.0-2_amd64.deb",
        bytes: 35942,
        sha256: "9f0278d02d401c9fd0f2b4b06d37ea0b1e7cecbb6a8d2539427f810d80c409dc",
        members: 11,
        directories: 7,
        regular: 3,
        symlinks: 1,
        body: 93278,
        vendor: false,
    },
    Spec {
        name: "libxkbcommon-dev_1.13.1-1_amd64.deb",
        bytes: 63926,
        sha256: "dff586e787d464b6b9870d1f0958d97a296af0e3900ecaae1ba17616199936e9",
        members: 19,
        directories: 10,
        regular: 7,
        symlinks: 2,
        body: 381449,
        vendor: false,
    },
    Spec {
        name: "libxkbcommon0_1.13.1-1_amd64.deb",
        bytes: 159038,
        sha256: "7988d2375d10277ab4a54641aa6181accfaf3f5d25e48b050bf42a9583d4f926",
        members: 11,
        directories: 7,
        regular: 3,
        symlinks: 1,
        body: 388836,
        vendor: false,
    },
    Spec {
        name: "libexpat1_2.7.4-1ubuntu0.3_amd64.deb",
        bytes: 103386,
        sha256: "9204c4d870591e984903b3ebb78c5b1bcd684f3722acc014d5b59df4cf78b55e",
        members: 14,
        directories: 7,
        regular: 5,
        symlinks: 2,
        body: 388775,
        vendor: false,
    },
    Spec {
        name: "libgbm-dev_26.0.8-1ubuntu0.3_amd64.deb",
        bytes: 11946,
        sha256: "bd9537834c98cbb3b7c2ae6e1d739b14ffaa568e8cc311274bdeedd72b8c6e32",
        members: 19,
        directories: 11,
        regular: 6,
        symlinks: 2,
        body: 46257,
        vendor: false,
    },
    Spec {
        name: "libgbm1_26.0.8-1ubuntu0.3_amd64.deb",
        bytes: 49194,
        sha256: "5d2d1eaf0f72c5a2c4aef692e5660c6fa61e46542c4d9cb5593ba8bd020b2eea",
        members: 21,
        directories: 12,
        regular: 7,
        symlinks: 2,
        body: 177878,
        vendor: false,
    },
];

// rustix 0.38.44 probes rustc with `-o -`, which makes rustc 1.93 create
// and remove a metadata directory in the immutable crate source directory.
// Its can_compile calls are synchronous and only consume the child's exit
// status. Put that ignored output in Cargo's separate per-unit OUT_DIR.
// The admitted upstream archive and Cargo.lock remain unchanged. Only these
// two whole-pinned members are derived, before their first file creation;
// all other extracted bytes and the complete post-extraction F9 guard remain.
struct VendorTransform {
    path: &'static str,
    upstream_bytes: usize,
    upstream_sha256: &'static str,
    derived_bytes: usize,
    derived_sha256: &'static str,
    from: &'static [u8],
    to: &'static [u8],
}
const VENDOR_TRANSFORMS: [VendorTransform; 2] = [
    VendorTransform {
        path: "vendor/rustix-0.38.44/build.rs",
        upstream_bytes: 9305,
        upstream_sha256: "7cc60a1a80836bff6c4f82dd938049dcec84736100bb81ebe6ac84513b0f4a45",
        derived_bytes: 9383,
        derived_sha256: "24e066e95362351cce4961e0d345d02966db20ab057d67eee7f99bf9a040b309",
        from: b"        .arg(\"-o\")\n        .arg(\"-\")\n",
        to: b"        .arg(\"-o\")\n        .arg(std::path::PathBuf::from(var(\"OUT_DIR\").unwrap()).join(\"rustix_test_can_compile\"))\n",
    },
    VendorTransform {
        path: "vendor/rustix-0.38.44/.cargo-checksum.json",
        upstream_bytes: 31138,
        upstream_sha256: "ba41a76117be2d0382cd5253b0111ab2cf69d57f3450a86ee047777c89444d98",
        derived_bytes: 31138,
        derived_sha256: "0e154854d55d4b3a51adb6e1b73d5b59ea2476972368810956afed8357d1e48d",
        from: b"\"build.rs\":\"7cc60a1a80836bff6c4f82dd938049dcec84736100bb81ebe6ac84513b0f4a45\"",
        to: b"\"build.rs\":\"24e066e95362351cce4961e0d345d02966db20ab057d67eee7f99bf9a040b309\"",
    },
 ];
fn derived_vendor_member(spec: &VendorTransform, upstream: &[u8]) -> io::Result<Vec<u8>> {
    need(
        upstream.len() == spec.upstream_bytes
            && hex::encode(Sha256::digest(upstream)) == spec.upstream_sha256,
        "reviewed vendor transformation upstream bytes differ",
    )?;
    let mut positions = upstream
        .windows(spec.from.len())
        .enumerate()
        .filter_map(|(offset, bytes)| (bytes == spec.from).then_some(offset));
    let position = positions
        .next()
        .ok_or_else(|| bad("reviewed vendor transformation hunk is absent"))?;
    need(
        positions.next().is_none(),
        "reviewed vendor transformation hunk is not unique",
    )?;
    let mut derived = Vec::with_capacity(spec.derived_bytes);
    derived.extend_from_slice(&upstream[..position]);
    derived.extend_from_slice(spec.to);
    derived.extend_from_slice(&upstream[position + spec.from.len()..]);
    need(
        derived.len() == spec.derived_bytes
            && hex::encode(Sha256::digest(&derived)) == spec.derived_sha256,
        "reviewed vendor transformation output differs",
    )?;
    Ok(derived)
}

fn bad(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
fn need(ok: bool, reason: &str) -> io::Result<()> {
    if ok { Ok(()) } else { Err(bad(reason)) }
}
type F9 = [i128; 9];
fn f9(m: &fs::Metadata) -> F9 {
    [
        m.dev().into(),
        m.ino().into(),
        m.mode().into(),
        m.uid().into(),
        m.gid().into(),
        m.nlink().into(),
        m.len().into(),
        i128::from(m.mtime()) * 1_000_000_000 + i128::from(m.mtime_nsec()),
        i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec()),
    ]
}
fn open_at(parent: &File, name: &CStr, flags: i32) -> io::Result<File> {
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(raw) })
    }
}
fn directory(file: &File, root_only: bool) -> io::Result<[i128; 5]> {
    let m = file.metadata()?;
    need(
        m.is_dir()
            && m.mode() & 0o022 == 0
            && if root_only {
                m.uid() == 0 && m.gid() == 0
            } else {
                m.uid() == 0 || m.uid() == unsafe { libc::geteuid() }
            },
        "audio build ancestor is not an owned, nonwritable directory",
    )?;
    Ok(f9(&m)[..5].try_into().expect("five directory fields"))
}
struct DirectoryNode {
    file: File,
    before: [i128; 5],
    name: CString,
    parent: Option<usize>,
}
struct DirectoryChain {
    nodes: Vec<DirectoryNode>,
    root_only: bool,
}
impl DirectoryChain {
    fn open(path: &Path, root_only: bool) -> io::Result<Self> {
        let text = path
            .to_str()
            .ok_or_else(|| bad("audio build directory is not UTF-8"))?;
        need(
            text.starts_with('/') && !text.contains(['\n', '\r', '\0']),
            "audio build directory must be absolute",
        )?;
        let raw = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(raw) };
        let mut nodes = vec![DirectoryNode {
            before: directory(&file, root_only)?,
            file,
            name: CString::new("/")?,
            parent: None,
        }];
        if text != "/" {
            for component in text[1..].split('/') {
                need(
                    !component.is_empty() && component != "." && component != "..",
                    "audio build directory contains an alias component",
                )?;
                let parent = nodes.len() - 1;
                let name = CString::new(component)?;
                let file = open_at(&nodes[parent].file, &name, libc::O_PATH | libc::O_DIRECTORY)?;
                nodes.push(DirectoryNode {
                    before: directory(&file, root_only)?,
                    file,
                    name,
                    parent: Some(parent),
                });
            }
        }
        let value = Self { nodes, root_only };
        value.guard()?;
        Ok(value)
    }
    fn leaf(&self) -> &File {
        &self.nodes.last().expect("root retained").file
    }
    fn guard(&self) -> io::Result<()> {
        for node in &self.nodes {
            need(
                directory(&node.file, self.root_only)? == node.before,
                "audio build held directory changed",
            )?;
            let named = if let Some(parent) = node.parent {
                open_at(
                    &self.nodes[parent].file,
                    &node.name,
                    libc::O_PATH | libc::O_DIRECTORY,
                )?
            } else {
                let raw = unsafe {
                    libc::open(
                        c"/".as_ptr(),
                        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if raw < 0 {
                    return Err(io::Error::last_os_error());
                }
                unsafe { File::from_raw_fd(raw) }
            };
            need(
                directory(&named, self.root_only)? == node.before,
                "audio build named directory changed",
            )?;
        }
        Ok(())
    }
}
fn names(parent: &File) -> io::Result<BTreeSet<Vec<u8>>> {
    let read = open_at(parent, c".", libc::O_RDONLY | libc::O_DIRECTORY)?;
    let raw = unsafe { libc::fcntl(read.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let dir = unsafe { libc::fdopendir(raw) };
    if dir.is_null() {
        let e = io::Error::last_os_error();
        unsafe {
            libc::close(raw);
        }
        return Err(e);
    }
    let mut found = BTreeSet::new();
    loop {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let row = unsafe { libc::readdir(dir) };
        if row.is_null() {
            let errno = unsafe { *libc::__errno_location() };
            unsafe {
                libc::closedir(dir);
            }
            return if errno == 0 {
                Ok(found)
            } else {
                Err(io::Error::from_raw_os_error(errno))
            };
        }
        let bytes = unsafe { CStr::from_ptr((*row).d_name.as_ptr()) }.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if found.len() >= MAX_MEMBERS || !found.insert(bytes.to_vec()) {
            unsafe {
                libc::closedir(dir);
            }
            return Err(bad("audio build directory exceeds its finite member bound"));
        }
    }
}
fn hash_at(file: &File, bytes: u64) -> io::Result<String> {
    let mut sha = Sha256::new();
    let mut offset = 0;
    let mut buffer = [0u8; 131072];
    while offset < bytes {
        let count = ((bytes - offset) as usize).min(buffer.len());
        let n = file.read_at(&mut buffer[..count], offset)?;
        need(n != 0, "audio build input ended before its complete body")?;
        sha.update(&buffer[..n]);
        offset += n as u64;
    }
    need(
        file.read_at(&mut [0u8; 1], bytes)? == 0,
        "audio build input has trailing bytes",
    )?;
    Ok(hex::encode(sha.finalize()))
}
struct Held {
    file: File,
    before: F9,
    name: CString,
    sha256: String,
}
impl Held {
    fn capture(
        parent: &File,
        name: &str,
        bytes: u64,
        sha: &str,
        external: bool,
    ) -> io::Result<Self> {
        let name = CString::new(name)?;
        let file = open_at(parent, &name, libc::O_RDONLY)?;
        let m = file.metadata()?;
        need(
            m.is_file()
                && m.nlink() == 1
                && m.len() == bytes
                && if external {
                    m.uid() == 0 && m.gid() == 0 && m.mode() == 0o100444
                } else {
                    m.mode() & 0o022 == 0 && (m.uid() == 0 || m.uid() == unsafe { libc::geteuid() })
                },
            "audio build input must be its complete owned single-link regular file",
        )?;
        let value = Self {
            before: f9(&m),
            file,
            name,
            sha256: sha.to_owned(),
        };
        value.guard(parent)?;
        Ok(value)
    }
    fn guard(&self, parent: &File) -> io::Result<()> {
        let named = open_at(parent, &self.name, libc::O_RDONLY)?;
        need(
            f9(&self.file.metadata()?) == self.before && f9(&named.metadata()?) == self.before,
            "audio build held/named input changed",
        )?;
        need(
            hash_at(&self.file, self.before[6] as u64)? == self.sha256,
            "audio build input whole SHA256 differs",
        )?;
        need(
            f9(&self.file.metadata()?) == self.before && f9(&named.metadata()?) == self.before,
            "audio build input changed during complete readback",
        )
    }
}
struct Materials {
    chain: DirectoryChain,
    files: Vec<Held>,
}
impl Materials {
    fn capture() -> io::Result<Self> {
        let chain = DirectoryChain::open(Path::new(ROOT), true)?;
        need(
            chain.leaf().metadata()?.mode() == 0o40755,
            "audio build input root must retain mode 0755",
        )?;
        let expected = INPUTS.iter().map(|s| s.name.as_bytes().to_vec()).collect();
        need(
            names(chain.leaf())? == expected,
            "audio build input directory differs from the fixed canonical member roster",
        )?;
        let mut files = Vec::new();
        for spec in &INPUTS {
            files.push(Held::capture(
                chain.leaf(),
                spec.name,
                spec.bytes,
                spec.sha256,
                true,
            )?);
        }
        let value = Self { chain, files };
        value.guard()?;
        Ok(value)
    }
    fn guard(&self) -> io::Result<()> {
        self.chain.guard()?;
        need(
            self.chain.leaf().metadata()?.mode() == 0o40755
                && names(self.chain.leaf())?
                    == INPUTS.iter().map(|s| s.name.as_bytes().to_vec()).collect(),
            "audio build input roster or root mode changed",
        )?;
        for file in &self.files {
            file.guard(self.chain.leaf())?;
        }
        self.chain.guard()
    }
}

fn tar_text(raw: &[u8]) -> io::Result<String> {
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    need(
        raw[end..].iter().all(|b| *b == 0),
        "tar text has nonzero bytes after terminator",
    )?;
    String::from_utf8(raw[..end].to_vec()).map_err(|_| bad("tar path is not UTF-8"))
}
fn octal(raw: &[u8]) -> io::Result<u64> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| bad("non-octal tar number"))?
        .trim_matches(['\0', ' ']);
    need(
        !text.is_empty() && text.bytes().all(|b| (b'0'..=b'7').contains(&b)),
        "non-octal tar number",
    )?;
    u64::from_str_radix(text, 8).map_err(|_| bad("tar number overflow"))
}
fn member_path(name: &str, vendor: bool) -> io::Result<Vec<String>> {
    let name = if vendor {
        name
    } else {
        name.strip_prefix("./").unwrap_or(name)
    };
    let name = name.strip_suffix('/').unwrap_or(name);
    if !vendor && (name == "." || name.is_empty()) {
        return Ok(Vec::new());
    }
    need(
        !name.is_empty()
            && !name.starts_with('/')
            && name.len() <= 255
            && !name.contains(['\\', '\0', '\n', '\r']),
        "archive member path is not confined",
    )?;
    let parts: Vec<_> = name.split('/').map(str::to_owned).collect();
    need(
        parts.len() <= 24 && parts.iter().all(|p| !p.is_empty() && p != "." && p != ".."),
        "archive member has an alias component",
    )?;
    need(
        if vendor {
            parts[0] == "vendor" && parts.len() >= 2
        } else {
            parts[0] == "usr"
        },
        "archive member is outside its fixed extraction root",
    )?;
    Ok(parts)
}
fn inside_link(parts: &[String], target: &str) -> io::Result<()> {
    need(
        !target.is_empty()
            && !target.starts_with('/')
            && target.len() <= 255
            && !target.contains(['\\', '\0', '\n', '\r']),
        "archive symlink target is not relative",
    )?;
    let mut depth = parts
        .len()
        .checked_sub(1)
        .ok_or_else(|| bad("root symlink forbidden"))?;
    for piece in target.split('/') {
        match piece {
            "" => return Err(bad("empty symlink component")),
            "." => {}
            ".." => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| bad("archive symlink escapes sysroot"))?;
            }
            _ => depth += 1,
        }
    }
    need(depth > 0, "archive symlink targets extraction root")
}
fn descend(root: &File, components: &[String]) -> io::Result<File> {
    let mut parent = open_at(root, c".", libc::O_RDONLY | libc::O_DIRECTORY)?;
    for part in components {
        let name = CString::new(part.as_str())?;
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o755) } != 0
            && io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST)
        {
            return Err(io::Error::last_os_error());
        }
        parent = open_at(&parent, &name, libc::O_RDONLY | libc::O_DIRECTORY)?;
        let m = parent.metadata()?;
        need(
            m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o022 == 0,
            "archive parent is not this private extraction",
        )?;
    }
    Ok(parent)
}
#[derive(Default, Debug, Serialize, PartialEq)]
struct Counts {
    members: usize,
    directories: usize,
    regular: usize,
    symlinks: usize,
    body_bytes: u64,
}
impl Counts {
    fn complete(&self, spec: &Spec) -> io::Result<()> {
        need(
            (
                self.members,
                self.directories,
                self.regular,
                self.symlinks,
                self.body_bytes,
            ) == (
                spec.members,
                spec.directories,
                spec.regular,
                spec.symlinks,
                spec.body,
            ),
            "complete archive member census differs from its admitted bytes",
        )
    }
}
fn extract(reader: &mut impl Read, root: &File, vendor: bool) -> io::Result<Counts> {
    let mut seen = BTreeSet::new();
    let mut counts = Counts::default();
    let mut header = [0u8; 512];
    loop {
        reader.read_exact(&mut header)?;
        if header.iter().all(|b| *b == 0) {
            reader.read_exact(&mut header)?;
            need(
                header.iter().all(|b| *b == 0),
                "archive has only one end marker",
            )?;
            let mut rest = Vec::new();
            reader.take(65537).read_to_end(&mut rest)?;
            need(
                rest.len() <= 65536 && rest.len() % 512 == 0 && rest.iter().all(|b| *b == 0),
                "archive has trailing nonzero or excessive data",
            )?;
            return Ok(counts);
        }
        let expected = octal(&header[148..156])?;
        let sum: u64 = header
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    u64::from(b' ')
                } else {
                    u64::from(*b)
                }
            })
            .sum();
        need(expected == sum, "archive header checksum differs")?;
        let ustar = &header[257..263] == b"ustar\0" && &header[263..265] == b"00";
        let gnu = &header[257..265] == b"ustar  \0";
        need(
            ustar || (!vendor && gnu),
            "unsupported tar format or extension",
        )?;
        let mut name = tar_text(&header[..100])?;
        if ustar {
            let prefix = tar_text(&header[345..500])?;
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}");
            }
        }
        let mode = octal(&header[100..108])?;
        let size = octal(&header[124..136])?;
        let kind = header[156];
        need(
            octal(&header[108..116])? == 0 && octal(&header[116..124])? == 0,
            "archive ownership is not its admitted root metadata",
        )?;
        need(
            size <= MAX_FILE && counts.members < MAX_MEMBERS,
            "archive exceeds finite extraction bounds",
        )?;
        counts.members += 1;
        counts.body_bytes = counts
            .body_bytes
            .checked_add(size)
            .ok_or_else(|| bad("archive body overflow"))?;
        need(
            counts.body_bytes <= 224 * 1024 * 1024,
            "archive total body exceeds its finite bound",
        )?;
        let parts = member_path(&name, vendor)?;
        let logical = parts.join("/");
        need(seen.insert(logical.clone()), "duplicate archive member")?;
        if parts.is_empty() {
            need(kind == b'5' && size == 0, "archive root is not a directory")?;
            counts.directories += 1;
            continue;
        }
        let parent = descend(root, &parts[..parts.len() - 1])?;
        let leaf = CString::new(parts.last().expect("member leaf").as_str())?;
        match kind {
            b'5' => {
                need(
                    size == 0 && matches!(mode, 0o555 | 0o755),
                    "invalid archive directory",
                )?;
                descend(root, &parts)?;
                counts.directories += 1;
            }
            b'0' | 0 => {
                need(
                    matches!(mode, 0o444 | 0o555 | 0o644 | 0o755),
                    "archive regular mode exceeds readonly build requirements",
                )?;
                // Derive only whole-pinned reviewed vendor members, before
                // opening their new destination. Raw archive census/padding
                // continue to use the original admitted member size.
                let transformed = if vendor {
                    if let Some(spec) = VENDOR_TRANSFORMS.iter().find(|s| s.path == logical) {
                        need(
                            size == spec.upstream_bytes as u64,
                            "reviewed vendor member size differs",
                        )?;
                        let mut upstream = vec![0u8; spec.upstream_bytes];
                        reader.read_exact(&mut upstream)?;
                        Some(derived_vendor_member(spec, &upstream)?)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let raw = unsafe {
                    libc::openat(
                        parent.as_raw_fd(),
                        leaf.as_ptr(),
                        libc::O_WRONLY
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        0o600,
                    )
                };
                if raw < 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut file = unsafe { File::from_raw_fd(raw) };
                if let Some(derived) = transformed {
                    file.write_all(&derived)?;
                } else {
                    need(
                        io::copy(&mut (&mut *reader).take(size), &mut file)? == size,
                        "archive file body is truncated",
                    )?;
                }
                file.flush()?;
                if unsafe { libc::fchmod(file.as_raw_fd(), (mode & 0o555) as libc::mode_t) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                file.sync_all()?;
                counts.regular += 1;
            }
            b'2' if !vendor => {
                need(
                    size == 0 && mode == 0o777,
                    "invalid archive symlink metadata",
                )?;
                let target = tar_text(&header[157..257])?;
                inside_link(&parts, &target)?;
                let target = CString::new(target)?;
                if unsafe { libc::symlinkat(target.as_ptr(), parent.as_raw_fd(), leaf.as_ptr()) }
                    != 0
                {
                    return Err(io::Error::last_os_error());
                }
                counts.symlinks += 1;
            }
            _ => {
                return Err(bad(
                    "archive extension, hardlink, special file or vendor symlink is forbidden",
                ));
            }
        }
        let padding = (512 - size % 512) % 512;
        let mut pad = [0u8; 511];
        reader.read_exact(&mut pad[..padding as usize])?;
        need(
            pad[..padding as usize].iter().all(|b| *b == 0),
            "archive body padding is not zero",
        )?;
    }
}

#[derive(Clone, Debug, Serialize, PartialEq)]
struct TreeNode {
    f9: F9,
    kind: &'static str,
    sha256: Option<String>,
    target: Option<String>,
}
type Tree = BTreeMap<String, TreeNode>;
fn require_same_tree(before: &Tree, after: &Tree) -> io::Result<()> {
    if before == after {
        return Ok(());
    }
    // Keep the complete identity/body comparison. A bounded diagnostic must
    // survive TempDir cleanup without turning any observed mutation into an
    // accepted timestamp or content exception.
    let paths: BTreeSet<_> = before.keys().chain(after.keys()).collect();
    let mut changed = 0;
    let mut sample = Vec::new();
    for path in paths {
        if before.get(path) != after.get(path) {
            changed += 1;
            if sample.len() < 32 {
                sample.push(json!({"path":path,"before":before.get(path),"after":after.get(path)}));
            }
        }
    }
    Err(bad(&format!(
        "private extracted audio tree changed: {}",
        json!({"changed_members":changed,"sample_limit":32,"differences":sample})
    )))
}
fn tree(root: &Path) -> io::Result<Tree> {
    fn walk(path: &Path, relative: &str, out: &mut Tree) -> io::Result<()> {
        need(
            out.len() < MAX_MEMBERS && relative.split('/').count() <= 26,
            "extracted audio tree exceeds its finite bound",
        )?;
        let before = fs::symlink_metadata(path)?;
        need(
            before.uid() == unsafe { libc::geteuid() }
                && before.gid() == unsafe { libc::getegid() },
            "extracted audio member ownership changed",
        )?;
        let entry = if before.is_dir() {
            need(
                before.mode() & 0o022 == 0,
                "extracted audio directory became writable to others",
            )?;
            let mut children: Vec<_> = fs::read_dir(path)?.collect::<io::Result<_>>()?;
            children.sort_by_key(|x| x.file_name());
            for child in children {
                let name = child
                    .file_name()
                    .into_string()
                    .map_err(|_| bad("extracted audio name is not UTF-8"))?;
                let next = if relative.is_empty() {
                    name
                } else {
                    format!("{relative}/{name}")
                };
                walk(&child.path(), &next, out)?;
            }
            TreeNode {
                f9: f9(&before),
                kind: "directory",
                sha256: None,
                target: None,
            }
        } else if before.is_file() {
            need(
                before.nlink() == 1 && before.mode() & 0o222 == 0 && before.len() <= MAX_FILE,
                "extracted audio file is not a private readonly single-link member",
            )?;
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(path)?;
            need(
                f9(&file.metadata()?) == f9(&before),
                "extracted audio file changed while opening",
            )?;
            let sha = hash_at(&file, before.len())?;
            need(
                f9(&file.metadata()?) == f9(&before),
                "extracted audio file changed while hashing",
            )?;
            TreeNode {
                f9: f9(&before),
                kind: "regular",
                sha256: Some(sha),
                target: None,
            }
        } else if before.file_type().is_symlink() {
            let target = fs::read_link(path)?
                .into_os_string()
                .into_string()
                .map_err(|_| bad("extracted audio link is not UTF-8"))?;
            need(relative.starts_with("sysroot/"), "vendor link is forbidden")?;
            inside_link(
                &relative[8..]
                    .split('/')
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
                &target,
            )?;
            TreeNode {
                f9: f9(&before),
                kind: "symlink",
                sha256: None,
                target: Some(target),
            }
        } else {
            return Err(bad("extracted audio special file is forbidden"));
        };
        need(
            f9(&fs::symlink_metadata(path)?) == f9(&before),
            "extracted audio named member changed",
        )?;
        need(
            out.insert(relative.to_owned(), entry).is_none(),
            "duplicate extracted audio member",
        )
    }
    let mut output = BTreeMap::new();
    walk(root, "", &mut output)?;
    Ok(output)
}

pub(super) struct AudioBuildInputs {
    materials: Materials,
    repo: DirectoryChain,
    lock: Held,
    work: DirectoryChain,
    temporary: tempfile::TempDir,
    temporary_identity: [i128; 5],
    contents: Tree,
    extraction: Vec<Value>,
    tool: Value,
}
impl AudioBuildInputs {
    pub(super) fn prepare(repo: &Path, work: &Path) -> Result<Self> {
        let materials = Materials::capture()?;
        let repo = DirectoryChain::open(repo, false)?;
        let lock = Held::capture(repo.leaf(), "Cargo.lock", LOCK_BYTES, LOCK_SHA256, false)?;
        let work_chain = DirectoryChain::open(work, false)?;
        let temporary = tempfile::Builder::new()
            .prefix(".audio-build-inputs-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(work)?;
        let scratch = File::open(temporary.path())?;
        let temporary_identity = directory(&scratch, false)?;
        need(
            scratch.metadata()?.mode() & 0o7777 == 0o700,
            "audio extraction root is not private",
        )?;
        if unsafe { libc::mkdirat(scratch.as_raw_fd(), c"sysroot".as_ptr(), 0o755) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let sysroot = open_at(&scratch, c"sysroot", libc::O_RDONLY | libc::O_DIRECTORY)?;
        let tools = DirectoryChain::open(Path::new("/usr/bin"), true)?;
        let tool_file = open_at(tools.leaf(), c"dpkg-deb", libc::O_RDONLY)?;
        let metadata = tool_file.metadata()?;
        need(
            metadata.is_file()
                && metadata.uid() == 0
                && metadata.gid() == 0
                && metadata.mode() & 0o022 == 0
                && metadata.mode() & 0o111 != 0,
            "normal dpkg-deb is not an owned executable",
        )?;
        let tool_before = f9(&metadata);
        let tool_sha = hash_at(&tool_file, metadata.len())?;
        let mut extraction = Vec::new();
        for (spec, input) in INPUTS.iter().zip(&materials.files) {
            input.guard(materials.chain.leaf())?;
            let counts = if spec.vendor {
                let mut source = input.file.try_clone()?;
                source.rewind()?;
                extract(&mut source, &scratch, true)?
            } else {
                let mut tar = tempfile::NamedTempFile::new_in(temporary.path())?;
                let mut source = input.file.try_clone()?;
                source.rewind()?;
                // exec resolves this original held tool before CLOEXEC closes it.
                // dpkg-deb emits only data.tar; it does not install a package or run control scripts.
                let executable = format!("/proc/self/fd/{}", tool_file.as_raw_fd());
                // util::run intentionally replaces stdin with /dev/null; this
                // fixed data-only command instead needs the retained archive as FD 0.
                let status = Command::new(executable)
                    .args(["--fsys-tarfile", "/proc/self/fd/0"])
                    .env("LC_ALL", "C")
                    .env_remove("LD_PRELOAD")
                    .env_remove("LD_LIBRARY_PATH")
                    .env_remove("LD_AUDIT")
                    .env("PATH", "/usr/bin:/bin")
                    .stdin(Stdio::from(source))
                    .stdout(Stdio::from(tar.as_file().try_clone()?))
                    .status()?;
                need(
                    status.success(),
                    "normal dpkg-deb data-only extraction failed",
                )?;
                need(
                    tar.as_file().metadata()?.len() <= 32 * 1024 * 1024,
                    "normal data.tar exceeds finite bound",
                )?;
                tar.as_file_mut().rewind()?;
                extract(tar.as_file_mut(), &sysroot, false)?
            };
            counts.complete(spec)?;
            input.guard(materials.chain.leaf())?;
            extraction.push(json!({"archive":spec.name,"census":counts}));
        }
        tools.guard()?;
        let named = open_at(tools.leaf(), c"dpkg-deb", libc::O_RDONLY)?;
        need(
            f9(&tool_file.metadata()?) == tool_before
                && f9(&named.metadata()?) == tool_before
                && hash_at(&tool_file, metadata.len())? == tool_sha,
            "normal archive tool changed during extraction",
        )?;
        let vendor = temporary.path().join("vendor");
        let crates: Vec<_> = fs::read_dir(&vendor)?.collect::<io::Result<_>>()?;
        need(
            crates.len() == 224
                && crates
                    .iter()
                    .all(|e| e.file_type().is_ok_and(|t| t.is_dir())),
            "offline vendor crate roster differs",
        )?;
        for entry in &crates {
            let p = entry.path().join(".cargo-checksum.json");
            let checksum: Value = serde_json::from_slice(&fs::read(&p)?)?;
            need(
                checksum
                    .get("package")
                    .and_then(Value::as_str)
                    .is_some_and(|s| {
                        s.len() == 64
                            && s.bytes()
                                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                    })
                    && checksum.get("files").is_some_and(Value::is_object),
                "offline vendor checksum record is incomplete",
            )?;
        }
        let contents = tree(temporary.path())?;
        for spec in &VENDOR_TRANSFORMS {
            let member = contents
                .get(spec.path)
                .ok_or_else(|| bad("reviewed derived vendor member is absent"))?;
            need(
                member.kind == "regular"
                    && member.f9[6] == spec.derived_bytes as i128
                    && member.sha256.as_deref() == Some(spec.derived_sha256),
                "reviewed derived vendor member readback differs",
            )?;
        }
        let value = Self {
            materials,
            repo,
            lock,
            work: work_chain,
            temporary,
            temporary_identity,
            contents,
            extraction,
            tool: json!({"path":DPKG,"bytes":metadata.len(),"sha256":tool_sha,"f9":tool_before,"held_exec":true}),
        };
        value.revalidate()?;
        Ok(value)
    }
    pub(super) fn revalidate(&self) -> Result<()> {
        self.materials.guard()?;
        self.repo.guard()?;
        self.lock.guard(self.repo.leaf())?;
        self.work.guard()?;
        let name = CString::new(
            self.temporary
                .path()
                .file_name()
                .ok_or("audio temporary directory has no leaf")?
                .as_bytes(),
        )?;
        let named = open_at(self.work.leaf(), &name, libc::O_PATH | libc::O_DIRECTORY)?;
        need(
            directory(&named, false)? == self.temporary_identity
                && named.metadata()?.mode() & 0o7777 == 0o700,
            "private audio extraction root was replaced",
        )?;
        require_same_tree(&self.contents, &tree(self.temporary.path())?)?;
        self.work.guard()?;
        Ok(())
    }
    pub(super) fn configure(&self, command: &mut Command) -> Result<()> {
        self.revalidate()?;
        need(
            Path::new(command.get_program()).file_name() == Some(OsStr::new("cargo")),
            "audio inputs configure only the normal Cargo build",
        )?;
        let base = self
            .temporary
            .path()
            .to_str()
            .ok_or("audio extraction path is not UTF-8")?;
        need(
            !base
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '\\')),
            "audio tool argument contains ambiguous quoting",
        )?;
        if !command.get_args().any(|x| x == "--offline") {
            command.arg("--offline");
        }
        if !command.get_args().any(|x| x == "--locked") {
            command.arg("--locked");
        }
        command.arg("--config").arg("source.crates-io.replace-with=\"droidloom-audio-vendored\"")
            .arg("--config").arg(format!("source.droidloom-audio-vendored.directory={}", serde_json::to_string(&format!("{base}/vendor"))?))
            .env("CARGO_NET_OFFLINE", "true")
            .env("PKG_CONFIG_SYSROOT_DIR", format!("{base}/sysroot"))
            .env("PKG_CONFIG_LIBDIR", format!("{base}/sysroot/usr/lib/x86_64-linux-gnu/pkgconfig:{base}/sysroot/usr/share/pkgconfig"))
            .env("PKG_CONFIG_PATH", "")
            .env("BINDGEN_EXTRA_CLANG_ARGS", format!("-resource-dir={base}/sysroot/usr/lib/llvm-21/lib/clang/21"))
            .env("LIBCLANG_PATH", "/usr/lib/x86_64-linux-gnu");
        Ok(())
    }
    pub(super) fn proof(&self) -> Result<Value> {
        self.revalidate()?;
        Ok(
            json!({"schema":"droidloom-audio-offline-build-inputs-v1","root":ROOT,
            "inputs":INPUTS.iter().zip(&self.materials.files).map(|(s,f)|json!({"name":s.name,"bytes":s.bytes,"sha256":s.sha256,"f9":f.before})).collect::<Vec<_>>(),
            "cargo_lock":{"bytes":LOCK_BYTES,"sha256":LOCK_SHA256,"f9":self.lock.before},
            "private_extraction":{"root":self.temporary.path(),"vendor":self.temporary.path().join("vendor"),
            "sysroot":self.temporary.path().join("sysroot"),"stable_identity":self.temporary_identity},
            "extraction":self.extraction,"normal_archive_tool":self.tool,"tree_members":self.contents.len(),
            "tree_sha256":hex::encode(Sha256::digest(serde_json::to_vec(&self.contents)?)),
            "vendor_crates":224,"cargo_offline":true,"package_installation":false,"control_scripts_executed":false,
            "source_transforms":VENDOR_TRANSFORMS.iter().map(|s|json!({
                "path":s.path,"upstream_archive":INPUTS[4].name,"upstream_archive_sha256":INPUTS[4].sha256,
                "upstream":{"bytes":s.upstream_bytes,"sha256":s.upstream_sha256},
                "derived":{"bytes":s.derived_bytes,"sha256":s.derived_sha256,"f9":self.contents[s.path].f9},
                "reason":"rustix-probe-output-in-per-unit-OUT_DIR","applied_before_first_file_creation":true
            })).collect::<Vec<_>>()}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(dst: &mut [u8], body: &[u8]) {
        assert!(body.len() <= dst.len());
        dst[..body.len()].copy_from_slice(body);
    }
    fn member(name: &str, kind: u8, body: &[u8], link: &str) -> Vec<u8> {
        let mut header = [0u8; 512];
        put(&mut header[..100], name.as_bytes());
        let mode = if kind == b'5' {
            0o755
        } else if kind == b'2' {
            0o777
        } else {
            0o644
        };
        put(&mut header[100..108], format!("{mode:07o}\0").as_bytes());
        put(&mut header[108..116], b"0000000\0");
        put(&mut header[116..124], b"0000000\0");
        put(
            &mut header[124..136],
            format!("{:011o}\0", body.len()).as_bytes(),
        );
        put(&mut header[136..148], b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = kind;
        put(&mut header[157..257], link.as_bytes());
        put(&mut header[257..263], b"ustar\0");
        put(&mut header[263..265], b"00");
        let sum: u64 = header.iter().map(|x| u64::from(*x)).sum();
        put(&mut header[148..156], format!("{sum:06o}\0 ").as_bytes());
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(body);
        bytes.resize(bytes.len().div_ceil(512) * 512, 0);
        bytes
    }
    fn archive(members: &[Vec<u8>]) -> Vec<u8> {
        let mut raw: Vec<_> = members.iter().flatten().copied().collect();
        raw.extend_from_slice(&[0; 1024]);
        raw
    }
    fn unpack(raw: &[u8], dir: &Path, vendor: bool) -> io::Result<Counts> {
        extract(&mut io::Cursor::new(raw), &File::open(dir)?, vendor)
    }

    #[test]
    fn audio_build_input_extracts_confined_relative_links_and_readonly_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let raw = archive(&[
            member("./", b'5', b"", ""),
            member("./usr/lib/libaudio.so.1", b'0', b"original-library", ""),
            member("./usr/lib/libaudio.so", b'2', b"", "libaudio.so.1"),
            member(
                "./usr/include/clang/21/include",
                b'2',
                b"",
                "../../../lib/llvm-21/lib/clang/21/include",
            ),
        ]);
        let counts = unpack(&raw, temp.path(), false).unwrap();
        assert_eq!((counts.regular, counts.symlinks), (1, 2));
        assert_eq!(
            fs::read(temp.path().join("usr/lib/libaudio.so")).unwrap(),
            b"original-library"
        );
        assert_eq!(
            fs::metadata(temp.path().join("usr/lib/libaudio.so.1"))
                .unwrap()
                .mode()
                & 0o7777,
            0o444
        );
        assert_eq!(
            fs::read_link(temp.path().join("usr/include/clang/21/include")).unwrap(),
            Path::new("../../../lib/llvm-21/lib/clang/21/include")
        );
    }
    #[test]
    fn audio_build_input_rejects_escape_alias_and_special_members() {
        for path in [
            "/usr/escape",
            "../escape",
            "./usr/../escape",
            "usr//escape",
            "etc/escape",
        ] {
            let temp = tempfile::tempdir().unwrap();
            assert!(
                unpack(
                    &archive(&[member(path, b'0', b"x", "")]),
                    temp.path(),
                    false
                )
                .is_err(),
                "{path}"
            );
        }
        for (kind, target) in [
            (b'1', "usr/existing"),
            (b'3', ""),
            (b'x', ""),
            (b'L', ""),
            (b'2', "/etc/passwd"),
            (b'2', "../../../outside"),
        ] {
            let temp = tempfile::tempdir().unwrap();
            assert!(
                unpack(
                    &archive(&[member("usr/lib/member", kind, b"", target)]),
                    temp.path(),
                    false
                )
                .is_err()
            );
        }
    }
    #[test]
    fn audio_build_input_never_writes_through_an_extracted_symlink() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir_all(temp.path().join("usr/target")).unwrap();
        let raw = archive(&[
            member("usr/link", b'2', b"", "target"),
            member("usr/link/hidden", b'0', b"unexpected", ""),
        ]);
        assert!(unpack(&raw, temp.path(), false).is_err());
        assert!(!temp.path().join("usr/target/hidden").exists());
    }
    #[test]
    fn audio_build_input_rejects_duplicate_truncated_and_extra_archive_data() {
        let one = member("usr/file", b'0', b"body", "");
        let mut cases = vec![
            archive(&[one.clone(), one.clone()]),
            one[..one.len() - 1].to_vec(),
        ];
        let mut checksum = archive(&[one.clone()]);
        checksum[0] ^= 1;
        cases.push(checksum);
        let mut suffix = archive(&[one.clone()]);
        suffix.extend_from_slice(&[1; 512]);
        cases.push(suffix);
        let mut single_end = one;
        single_end.extend_from_slice(&[0; 512]);
        cases.push(single_end);
        for raw in cases {
            let temp = tempfile::tempdir().unwrap();
            assert!(unpack(&raw, temp.path(), false).is_err());
        }
    }
    #[test]
    fn audio_build_input_vendor_forbids_links_and_requires_fixed_prefix() {
        let temp = tempfile::tempdir().unwrap();
        unpack(
            &archive(&[member(
                "vendor/example-1.0.0/source.rs",
                b'0',
                b"source",
                "",
            )]),
            temp.path(),
            true,
        )
        .unwrap();
        for (path, kind, target) in [
            ("vendor/example-1.0.0/alias", b'2', "source.rs"),
            ("vendor/example-1.0.0/alias", b'1', "source.rs"),
            ("elsewhere/source.rs", b'0', ""),
        ] {
            let temp = tempfile::tempdir().unwrap();
            assert!(
                unpack(
                    &archive(&[member(path, kind, b"", target)]),
                    temp.path(),
                    true
                )
                .is_err()
            );
        }
    }
    #[test]
    fn audio_build_input_held_source_rejects_hardlinks_mutation_and_name_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let parent = File::open(temp.path()).unwrap();
        let path = temp.path().join("input");
        fs::write(&path, b"fixed").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let sha = hex::encode(Sha256::digest(b"fixed"));
        let source = Held::capture(&parent, "input", 5, &sha, false).unwrap();
        source.guard(&parent).unwrap();
        fs::hard_link(&path, temp.path().join("alias")).unwrap();
        assert!(source.guard(&parent).is_err());
        assert!(Held::capture(&parent, "input", 5, &sha, false).is_err());
        fs::remove_file(temp.path().join("alias")).unwrap();
        let source = Held::capture(&parent, "input", 5, &sha, false).unwrap();
        fs::write(&path, b"wrong").unwrap();
        assert!(source.guard(&parent).is_err());
        fs::write(&path, b"fixed").unwrap();
        let source = Held::capture(&parent, "input", 5, &sha, false).unwrap();
        fs::rename(&path, temp.path().join("old")).unwrap();
        fs::write(&path, b"fixed").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(source.guard(&parent).is_err());
    }
    #[test]
    fn audio_build_input_directory_scan_is_repeatable_and_rejects_aliases() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let parent = File::open(temp.path()).unwrap();
        fs::create_dir(temp.path().join("actual")).unwrap();
        symlink("actual", temp.path().join("alias")).unwrap();
        assert!(open_at(&parent, c"alias", libc::O_PATH | libc::O_DIRECTORY).is_err());
        let first = names(&parent).unwrap();
        assert_eq!(first, names(&parent).unwrap());
        fs::write(temp.path().join("extra"), b"x").unwrap();
        assert_ne!(first, names(&parent).unwrap());
    }
    #[test]
    fn audio_build_input_tree_rejects_metadata_only_changes_with_bounded_details() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("source");
        fs::write(&path, b"unchanged source").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        let before = tree(temp.path()).unwrap();
        require_same_tree(&before, &tree(temp.path()).unwrap()).unwrap();
        let file = File::open(&path).unwrap();
        file.set_modified(std::time::UNIX_EPOCH).unwrap();
        let after = tree(temp.path()).unwrap();
        assert_eq!(before["source"].sha256, after["source"].sha256);
        assert_ne!(before["source"].f9, after["source"].f9);
        let error = require_same_tree(&before, &after).unwrap_err().to_string();
        let details: Value = serde_json::from_str(
            error
                .strip_prefix("private extracted audio tree changed: ")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(details["changed_members"], 1);
        assert_eq!(details["sample_limit"], 32);
        assert_eq!(details["differences"][0]["path"], "source");
    }
    #[test]
    fn audio_build_input_vendor_transform_rejects_unreviewed_preimages() {
        for spec in &VENDOR_TRANSFORMS {
            let wrong = vec![b'x'; spec.upstream_bytes];
            assert!(derived_vendor_member(spec, &wrong).is_err());
            let temp = tempfile::tempdir().unwrap();
            let raw = archive(&[member(spec.path, b'0', &wrong, "")]);
            assert!(unpack(&raw, temp.path(), true).is_err());
            assert!(!temp.path().join(spec.path).exists());
        }
    }
    #[test]
    #[ignore = "requires the eighteen canonical root-owned inputs; never installs packages"]
    fn audio_build_input_actual_canonical_materials_extract_and_configure() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let work = tempfile::Builder::new()
            .prefix("audio-input-gate-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(repo.parent().unwrap())
            .unwrap();
        let inputs = AudioBuildInputs::prepare(repo, work.path()).unwrap();
        let outside = work.path().join("outside-pkg-config");
        fs::create_dir(&outside).unwrap();
        fs::write(
            outside.join("droidloom-outside-sysroot.pc"),
            "Name: outside\nDescription: forbidden external search path\nVersion: 1\nLibs: -loutside\n",
        )
        .unwrap();
        let mut command = Command::new("cargo");
        command
            .arg("build")
            .env("CARGO_HOME", "/unchanged-cargo-home")
            .env("RUSTUP_HOME", "/unchanged-rustup-home")
            .env("PKG_CONFIG_PATH", &outside)
            .env("PKG_CONFIG_LIBDIR", &outside);
        inputs.configure(&mut command).unwrap();
        let args: Vec<_> = command.get_args().collect();
        assert!(args.contains(&OsStr::new("--offline")) && args.contains(&OsStr::new("--locked")));
        let env: BTreeMap<_, _> = command.get_envs().collect();
        assert_eq!(
            env[OsStr::new("CARGO_HOME")],
            Some(OsStr::new("/unchanged-cargo-home"))
        );
        assert_eq!(
            env[OsStr::new("RUSTUP_HOME")],
            Some(OsStr::new("/unchanged-rustup-home"))
        );
        let proof = inputs.proof().unwrap();
        assert_eq!(proof["inputs"].as_array().unwrap().len(), 18);
        assert_eq!(
            proof["private_extraction"]["root"],
            json!(inputs.temporary.path())
        );
        assert_eq!(
            proof["private_extraction"]["vendor"],
            json!(inputs.temporary.path().join("vendor"))
        );
        assert_eq!(
            proof["private_extraction"]["sysroot"],
            json!(inputs.temporary.path().join("sysroot"))
        );
        assert_eq!(
            proof["private_extraction"]["stable_identity"],
            json!(inputs.temporary_identity)
        );
        assert_eq!(
            env[OsStr::new("PKG_CONFIG_SYSROOT_DIR")],
            Some(inputs.temporary.path().join("sysroot").as_os_str())
        );
        assert_eq!(proof["extraction"][4]["census"]["members"], 11203);
        assert_eq!(proof["extraction"][4]["census"]["body_bytes"], 207090850);
        assert_eq!(proof["source_transforms"].as_array().unwrap().len(), 2);
        for (spec, row) in VENDOR_TRANSFORMS
            .iter()
            .zip(proof["source_transforms"].as_array().unwrap())
        {
            let derived = fs::read(inputs.temporary.path().join(spec.path)).unwrap();
            assert_eq!(derived.len(), spec.derived_bytes);
            assert_eq!(hex::encode(Sha256::digest(&derived)), spec.derived_sha256);
            assert_eq!(row["upstream"]["sha256"], spec.upstream_sha256);
            assert_eq!(row["derived"]["sha256"], spec.derived_sha256);
            let positions: Vec<_> = derived
                .windows(spec.to.len())
                .enumerate()
                .filter_map(|(i, b)| (b == spec.to).then_some(i))
                .collect();
            assert_eq!(positions.len(), 1);
            let position = positions[0];
            let mut upstream = derived[..position].to_vec();
            upstream.extend_from_slice(spec.from);
            upstream.extend_from_slice(&derived[position + spec.to.len()..]);
            assert_eq!(upstream.len(), spec.upstream_bytes);
            assert_eq!(hex::encode(Sha256::digest(&upstream)), spec.upstream_sha256);
            assert_eq!(derived_vendor_member(spec, &upstream).unwrap(), derived);
            let mut wrong = upstream.clone();
            wrong[0] ^= 1;
            assert!(derived_vendor_member(spec, &wrong).is_err());
            if spec.path.ends_with(".json") {
                let before: Value = serde_json::from_slice(&upstream).unwrap();
                let after: Value = serde_json::from_slice(&derived).unwrap();
                let mut expected = before.clone();
                expected["files"]["build.rs"] = json!(VENDOR_TRANSFORMS[0].derived_sha256);
                assert_eq!(after, expected);
                assert_eq!(after["files"].as_object().unwrap().len(), 323);
                assert_eq!(
                    after["package"],
                    "fdb5bc1ae2baa591800df16c9ca78619bf65c0488b41b96ccec5d11220d8c154"
                );
            }
        }
        // Exercise the actual pkg-config resolver against only the held private
        // sysroot. The ordinary host's installed development metadata is excluded.
        let pkg_config = |arguments: &[&str]| {
            let mut check = Command::new("/usr/bin/pkg-config");
            check
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("LC_ALL", "C");
            for (key, value) in command.get_envs() {
                if let Some(value) = value {
                    check.env(key, value);
                }
            }
            check.args(arguments).output().unwrap()
        };
        let expected_pc = inputs
            .temporary
            .path()
            .join("sysroot/usr/lib/x86_64-linux-gnu/pkgconfig");
        for package in [
            "libpipewire-0.3",
            "libspa-0.2",
            "wayland-client",
            "wayland-server",
            "wayland-cursor",
            "wayland-egl",
            "libffi",
            "xkbcommon",
            "gbm",
        ] {
            let location = pkg_config(&["--variable=pcfiledir", package]);
            assert!(location.status.success(), "{package}: {:?}", location);
            assert_eq!(
                Path::new(std::str::from_utf8(&location.stdout).unwrap().trim()),
                expected_pc,
                "{package}",
            );
            let flags = pkg_config(&["--libs", "--cflags", package]);
            assert!(flags.status.success(), "{package}: {:?}", flags);
            let flags = std::str::from_utf8(&flags.stdout).unwrap();
            for flag in flags.split_whitespace() {
                if let Some(path) = flag.strip_prefix("-I").or_else(|| flag.strip_prefix("-L")) {
                    assert!(
                        Path::new(path).starts_with(inputs.temporary.path().join("sysroot")),
                        "{package}: {flag}"
                    );
                }
            }
        }
        assert!(
            !pkg_config(&["--exists", "droidloom-outside-sysroot"])
                .status
                .success()
        );
        inputs.revalidate().unwrap();
        let file = inputs
            .temporary
            .path()
            .join("vendor")
            .join("adler2-2.0.1")
            .join("Cargo.toml");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(inputs.revalidate().is_err());
    }
}
