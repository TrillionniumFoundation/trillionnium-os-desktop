#[path = "../../../packaging/ubuntu/production/cold_modules.rs"]
pub(crate) mod cold_modules;

use crate::{
    Result,
    boot_files::{self, FilePin},
    ensure, fs,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub mode: u32,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDirectory {
    pub path: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub empty: bool,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostManifest {
    pub commit: String,
    pub tree: String,
    pub stage: String,
    pub files: Vec<HostFile>,
    pub directories: Vec<HostDirectory>,
}
const STATE: &str = "var/lib/droidloom-mac-calibration";
const PUBLIC_APKS: &str = "var/lib/droidloom-public-apks";
const NATIVE_RUNTIME_DROPIN: &str =
    "etc/systemd/system/user-runtime-dir@.service.d/50-droidloom-native-session.conf";
fn valid_path(path: &str) -> bool {
    // Admit only the exact installed template path containing @. All other
    // archive paths retain the original character and traversal restrictions.
    path == NATIVE_RUNTIME_DROPIN
        || (!path.is_empty()
            && !path.starts_with('/')
            && path.split('/').all(|p| {
                !p.is_empty()
                    && p != "."
                    && p != ".."
                    && p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            }))
}
pub fn validate_manifest(m: &HostManifest) -> Result<()> {
    let git_id = |s: &str| {
        s.len() == 40
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    };
    ensure(
        git_id(&m.commit) && git_id(&m.tree),
        "invalid normal source identity",
    )?;
    ensure(
        !m.files.is_empty() && m.files.len() <= 128,
        "unexpected host file count",
    )?;
    let mut paths = BTreeSet::new();
    let mut bytes = 0u64;
    for f in &m.files {
        ensure(
            valid_path(&f.path)
                && (f.path == NATIVE_RUNTIME_DROPIN
                    || f.path.starts_with("usr/")
                    || f.path.starts_with("etc/selinux/"))
                && paths.insert(f.path.clone()),
            "host file outside normal export or duplicate",
        )?;
        ensure(
            f.size > 0
                && f.size < 32 * 1024 * 1024
                && fs::valid_digest(&f.sha256)
                && f.mode & !0o777 == 0
                && f.mode & 0o022 == 0,
            "invalid host file size/mode/digest",
        )?;
        bytes = bytes.checked_add(f.size).ok_or("host size overflow")?;
    }
    ensure(
        bytes < 512 * 1024 * 1024,
        "host archive expansion exceeds limit",
    )?;
    ensure(
        m.directories.len() == 2,
        "unexpected normal host directory count",
    )?;
    let expected = [(STATE, 0o700), (PUBLIC_APKS, 0o755)];
    let mut seen = BTreeSet::new();
    for d in &m.directories {
        let mode = expected
            .iter()
            .find(|(path, _)| *path == d.path)
            .map(|(_, mode)| *mode)
            .ok_or("unexpected normal host directory")?;
        ensure(
            seen.insert(d.path.as_str()) && d.uid == 0 && d.gid == 0 && d.mode == mode && d.empty,
            "fixed host directory owner, mode or emptiness differs",
        )?;
    }
    Ok(())
}

/// All three programs and the fixed audio files come from one admitted host manifest.
/// This returns comparison configuration; it does not install or execute them.
pub(crate) fn normal_host_release(
    root: &Path,
    manifest: &HostManifest,
) -> Result<crate::normal_host_release::NormalHostRelease> {
    use crate::normal_host_release::{
        AUDIO_OUTPUT, MANAGER, NormalHostProgramPin, NormalHostRelease, PRESENTER, SCHEMA,
    };
    validate_manifest(manifest)?;
    let read = |path: &str| -> Result<NormalHostProgramPin> {
        let relative = path.strip_prefix('/').ok_or("normal host program path")?;
        let rows: Vec<_> = manifest
            .files
            .iter()
            .filter(|row| row.path == relative)
            .collect();
        ensure(
            rows.len() == 1,
            "normal host program must occur exactly once in the same manifest",
        )?;
        let row = rows[0];
        ensure(
            row.mode == 0o755,
            "normal host program manifest mode differs",
        )?;
        let pin = FilePin {
            path: root.join(relative),
            bytes: row.size,
            sha256: row.sha256.clone(),
        };
        let (file, before) = boot_files::open_pin(&pin)?;
        ensure(
            before.uid == 0
                && before.gid == 0
                && before.nlink == 1
                && before.mode == 0o100755
                && fs::xattrs(&file)?.is_empty(),
            "normal host program lost its fixed executable custody",
        )?;
        ensure(
            fs::hash(&file)? == pin.sha256 && fs::stat(&file)? == before,
            "normal host program complete bytes changed",
        )?;
        let (named, after) = boot_files::open_pin(&pin)?;
        ensure(
            after == before && fs::stat(&file)? == before && fs::stat(&named)? == before,
            "normal host program named and held identity differ",
        )?;
        Ok(NormalHostProgramPin {
            path: path.into(),
            bytes: pin.bytes,
            sha256: pin.sha256,
        })
    };
    let value = NormalHostRelease {
        schema: SCHEMA.into(),
        manager: read(MANAGER)?,
        presenter: read(PRESENTER)?,
        // None is accepted by the historical deserializer, never by this
        // current normal release producer.
        audio_output: Some(read(AUDIO_OUTPUT)?),
    };
    for (relative, mode, expected) in [
        (
            "usr/lib/systemd/user/droidloom-production-audio.service",
            0o644,
            include_bytes!("../../../packaging/systemd/user/droidloom-production-audio.service").as_slice(),
        ),
        (
            "usr/share/droidloom/audio/droidloom-audio-client.conf",
            0o444,
            include_bytes!("../../../runtime/droidloom-audio-output/src/pipewire_backend/client.conf").as_slice(),
        ),
    ] {
        let row = manifest.files.iter().find(|row| row.path == relative)
            .ok_or("current normal host manifest lacks fixed audio unit or configuration")?;
        ensure(row.mode == mode && row.size == expected.len() as u64,
            "normal audio unit or configuration manifest shape differs")?;
        let pin = FilePin { path: root.join(relative), bytes: row.size, sha256: row.sha256.clone() };
        let (mut file, before) = boot_files::open_pin(&pin)?;
        ensure(before.uid == 0 && before.gid == 0 && before.nlink == 1
            && before.mode == (0o100000 | mode) && fs::xattrs(&file)?.is_empty(),
            "normal audio unit or configuration custody differs")?;
        let mut actual = Vec::with_capacity(expected.len());
        Read::by_ref(&mut file).take(expected.len() as u64 + 1).read_to_end(&mut actual)?;
        ensure(actual == expected && fs::digest(&actual) == pin.sha256 && fs::stat(&file)? == before,
            "normal audio unit or configuration differs from the fixed source")?;
        let (named, named_id) = boot_files::open_pin(&pin)?;
        ensure(named_id == before && fs::stat(&file)? == before && fs::stat(&named)? == before,
            "normal audio unit or configuration name changed during admission")?;
    }
    value.validate().map_err(str::to_owned)?;
    Ok(value)
}

pub(crate) fn octal(field: &[u8]) -> Result<u64> {
    ensure(
        field
            .iter()
            .all(|b| *b == 0 || *b == b' ' || (b'0'..=b'7').contains(b)),
        "non-octal tar field",
    )?;
    let value = std::str::from_utf8(field)?.trim_matches(|c| c == '\0' || c == ' ');
    if value.is_empty() {
        Ok(0)
    } else {
        Ok(u64::from_str_radix(value, 8)?)
    }
}
pub(crate) fn text_field(field: &[u8]) -> Result<&str> {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    ensure(
        field[end..].iter().all(|b| *b == 0),
        "nonzero tar string padding",
    )?;
    Ok(std::str::from_utf8(&field[..end])?)
}
struct Header {
    path: String,
    kind: u8,
    mode: u32,
    size: u64,
}
fn header(block: &[u8; 512]) -> Result<Header> {
    let stored = octal(&block[148..156])?;
    let sum: u64 = block
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if (148..156).contains(&i) {
                32
            } else {
                u64::from(*b)
            }
        })
        .sum();
    ensure(
        stored == sum && &block[257..263] == b"ustar\0" && &block[263..265] == b"00",
        "noncanonical or corrupt normal ustar header",
    )?;
    let kind = block[156];
    ensure(
        kind == b'0' || kind == 0 || kind == b'5',
        "links, extensions and special archive objects are refused",
    )?;
    ensure(
        octal(&block[108..116])? == 0
            && octal(&block[116..124])? == 0
            && octal(&block[136..148])? == 0,
        "normal archive owner/time differs",
    )?;
    ensure(
        text_field(&block[157..257])?.is_empty(),
        "unexpected link target",
    )?;
    let name = text_field(&block[..100])?;
    let prefix = text_field(&block[345..500])?;
    let mut path = if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    };
    if kind == b'5' && path.ends_with('/') {
        path.pop();
    }
    ensure(valid_path(&path), "unsafe archive path")?;
    let mode = u32::try_from(octal(&block[100..108])?)?;
    let size = octal(&block[124..136])?;
    Ok(Header {
        path,
        kind,
        mode,
        size,
    })
}
fn decode(input: &mut File, m: &HostManifest, root: &Path) -> Result<usize> {
    let expected: BTreeMap<_, _> = m.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let mut seen = BTreeSet::new();
    let mut block = [0u8; 512];
    loop {
        input.read_exact(&mut block)?;
        if block.iter().all(|v| *v == 0) {
            let mut second = [0u8; 512];
            input.read_exact(&mut second)?;
            ensure(
                second.iter().all(|v| *v == 0),
                "archive lacks two zero terminators",
            )?;
            let mut tail = Vec::new();
            input.take(10241).read_to_end(&mut tail)?;
            ensure(
                tail.len() <= 10240 && tail.iter().all(|v| *v == 0),
                "nonzero or excessive archive tail",
            )?;
            break;
        }
        let h = header(&block)?;
        ensure(seen.insert(h.path.clone()), "duplicate archive path")?;
        let guest = format!("/{}", h.path);
        if h.path == STATE || h.path == PUBLIC_APKS {
            let mode = if h.path == STATE { 0o700 } else { 0o755 };
            ensure(
                h.kind == b'5' && h.size == 0 && h.mode == mode,
                "fixed host directory entry differs",
            )?;
            let parent = Path::new(&guest)
                .parent()
                .and_then(Path::to_str)
                .ok_or("invalid archive parent")?;
            boot_files::ensure_dir(root, parent, 0o755)?;
            let tree = fs::Tree::open(&fs::absolute_string(root)?, 0)?;
            tree.mkdir(&guest)?;
            rustix::fs::fchmod(&tree.dir(&guest)?, rustix::fs::Mode::from_raw_mode(mode))?;
            ensure(
                tree.list(&guest)?.is_empty(),
                "fixed host directory was not freshly empty",
            )?;
            continue;
        }
        let want = expected
            .get(h.path.as_str())
            .ok_or("unrecorded archive member")?;
        ensure(
            (h.kind == b'0' || h.kind == 0) && h.size == want.size && h.mode == want.mode,
            "archive file differs from normal manifest",
        )?;
        let mut bytes = vec![0; usize::try_from(h.size)?];
        input.read_exact(&mut bytes)?;
        ensure(
            fs::digest(&bytes) == want.sha256,
            "normal archive member digest differs",
        )?;
        let padding = (512 - h.size % 512) % 512;
        let mut pad = vec![0; usize::try_from(padding)?];
        input.read_exact(&mut pad)?;
        ensure(pad.iter().all(|b| *b == 0), "nonzero member padding")?;
        let parent = Path::new(&guest)
            .parent()
            .and_then(Path::to_str)
            .ok_or("invalid archive parent")?;
        boot_files::ensure_dir(root, parent, 0o755)?;
        boot_files::write_new(&boot_files::guest_path(root, &guest)?, &bytes, h.mode)?;
    }
    ensure(
        seen.len() == m.files.len() + 2
            && seen.contains(STATE)
            && seen.contains(PUBLIC_APKS)
            && m.files.iter().all(|f| seen.contains(&f.path)),
        "normal archive member set incomplete",
    )?;
    Ok(seen.len())
}

pub fn install(
    root: &Path,
    work: &Path,
    manifest_pin: &FilePin,
    archive_pin: &FilePin,
) -> Result<serde_json::Value> {
    let manifest: HostManifest =
        serde_json::from_slice(&boot_files::read_pin(manifest_pin, 1024 * 1024)?)?;
    validate_manifest(&manifest)?;
    ensure(
        archive_pin.bytes <= 64 * 1024 * 1024,
        "compressed host export exceeds limit",
    )?;
    let input = boot_files::checked_file(archive_pin)?;
    let original = fs::stat(&input)?;
    let tar_path = work.join("normal-host.ustar");
    let out = boot_files::new_file(&tar_path, 0o600)?;
    let err_path = work.join("host-xz.log");
    let err = boot_files::new_file(&err_path, 0o600)?;
    let mut command = Command::new("/usr/bin/xz");
    command
        .args(["--decompress", "--stdout"])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::from(input.try_clone()?))
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    let mut child = crate::boot_child::OwnedChild::spawn(&mut command)?;
    let began = Instant::now();
    let limit = manifest
        .files
        .iter()
        .map(|f| (f.size + 511) / 512 * 512 + 512)
        .sum::<u64>()
        + 16384;
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if began.elapsed() > Duration::from_secs(120) || std::fs::metadata(&tar_path)?.len() > limit
        {
            child.stop_and_reap()?;
            return Err("bounded normal archive decompression failed".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    ensure(
        status.success()
            && std::fs::metadata(&tar_path)?.len() <= limit
            && fs::stat(&input)? == original,
        "normal archive decompression or source identity changed",
    )?;
    let tar_pin = boot_files::pin_file(&tar_path)?;
    let mut tar = boot_files::checked_file(&tar_pin)?;
    let entries = decode(&mut tar, &manifest, root)?;
    let installed = fs::Tree::open(&fs::absolute_string(root)?, 0)?;
    for f in &manifest.files {
        let guest = format!("/{}", f.path);
        let id = installed.identity(&guest)?;
        let actual = boot_files::pin_file(&root.join(&f.path))?;
        ensure(
            id.uid == 0
                && id.gid == 0
                && id.nlink == 1
                && id.mode & 0o7777 == f.mode
                && actual.bytes == f.size
                && actual.sha256 == f.sha256,
            "normal host installed file readback differs",
        )?;
    }
    for (relative, mode) in [(STATE, 0o700), (PUBLIC_APKS, 0o755)] {
        let directory = installed.identity(&format!("/{relative}"))?;
        ensure(
            directory.uid == 0
                && directory.gid == 0
                && directory.mode & 0o7777 == mode
                && installed.list(&format!("/{relative}"))?.is_empty(),
            "normal fixed empty directory readback differs",
        )?;
    }
    let policy = root.join("etc/selinux/droidloom/policy/policy.30");
    let early = root.join("usr/lib/droidloom/production/current/board-policy/joint.policy");
    ensure(
        boot_files::pin_file(&policy)?.sha256 == boot_files::pin_file(&early)?.sha256,
        "native discovery and initial kernel policy bytes differ",
    )?;
    let config = std::fs::read_to_string(root.join("etc/selinux/config"))?;
    ensure(
        config
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
            .map(str::trim)
            .eq(["SELINUX=enforcing", "SELINUXTYPE=droidloom"]),
        "native enforcement configuration differs",
    )?;
    for (relative, expected) in [
        (
            "usr/lib/droidloom/production/current/droidloom-maintenance.py",
            include_bytes!("../../../packaging/ubuntu/production/release.py").as_slice(),
        ),
        (
            "etc/selinux/droidloom/contexts/dbus_contexts",
            include_bytes!("../../../android/framework/droidloom-readiness/board-policy/ubuntu-dbus_contexts").as_slice(),
        ),
        (
            "etc/selinux/droidloom/seusers",
            include_bytes!("../../../android/framework/droidloom-readiness/board-policy/ubuntu-seusers").as_slice(),
        ),
        (
            "etc/selinux/droidloom/contexts/default_contexts",
            include_bytes!("../../../android/framework/droidloom-readiness/board-policy/ubuntu-default_contexts").as_slice(),
        ),
        (
            NATIVE_RUNTIME_DROPIN,
            include_bytes!("../../../android/framework/droidloom-readiness/board-policy/ubuntu-user-runtime-dir.conf").as_slice(),
        ),
        (
            "usr/lib/udev/rules.d/00-droidloom-native-hardware.rules",
            include_bytes!("../../../android/framework/droidloom-readiness/board-policy/00-droidloom-native-hardware.rules").as_slice(),
        ),
        (
            "usr/lib/systemd/system/systemd-udevd.service.d/50-droidloom-hardware-label.conf",
            include_bytes!("../../../android/framework/droidloom-readiness/board-policy/ubuntu-udev-hardware-label.conf").as_slice(),
        ),
    ]
    .into_iter()
    .chain(cold_modules::FILES.iter().copied())
    {
        let entry = manifest
            .files
            .iter()
            .find(|f| f.path == relative)
            .ok_or("normal host archive lacks required source-owned configuration or module")?;
        ensure(
            entry.mode == 0o444
                && entry.size == expected.len() as u64
                && entry.sha256 == fs::digest(expected)
                && std::fs::read(root.join(relative))? == expected,
            "source-owned native configuration or cold module differs from the normal publisher",
        )?;
    }
    let maintenance = manifest
        .files
        .iter()
        .find(|entry| entry.path == "usr/lib/droidloom/production/current/droidloom-maintenance")
        .ok_or("normal host archive lacks the fixed maintenance executable")?;
    ensure(
        maintenance.mode == 0o755 && maintenance.size > 0,
        "normal maintenance executable mode or size differs",
    )?;
    Ok(
        serde_json::json!({"normal_host_manifest":manifest_pin,"normal_host_archive":archive_pin,
        "source_commit":manifest.commit,"source_tree":manifest.tree,"entries":entries,
        "decompressed_tar":tar_pin,"full_file_readback":true,"empty_state_readback":true,
        "empty_public_input_root_readback":true,
        "guest_qualified":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(path: &str, kind: u8) -> [u8; 512] {
        let mut b = [0u8; 512];
        b[..path.len()].copy_from_slice(path.as_bytes());
        b[100..108].copy_from_slice(b"0000644\0");
        b[108..116].copy_from_slice(b"0000000\0");
        b[116..124].copy_from_slice(b"0000000\0");
        b[124..136].copy_from_slice(b"00000000000\0");
        b[136..148].copy_from_slice(b"00000000000\0");
        b[148..156].fill(b' ');
        b[156] = kind;
        b[257..263].copy_from_slice(b"ustar\0");
        b[263..265].copy_from_slice(b"00");
        let sum: u64 = b.iter().map(|v| u64::from(*v)).sum();
        b[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        b
    }
    #[test]
    fn accepts_normal_header_but_rejects_traversal_links_and_damage() {
        assert!(header(&sample("usr/bin/droidloomctl", b'0')).is_ok());
        assert!(header(&sample("../escape", b'0')).is_err());
        assert!(header(&sample("usr/bin/droidloomctl", b'2')).is_err());
        let mut damaged = sample("usr/bin/droidloomctl", b'0');
        damaged[3] = b'x';
        assert!(header(&damaged).is_err());
    }

    #[test]
    fn exact_public_and_calibration_directories_are_required() {
        let source = serde_json::json!({
            "commit": "a".repeat(40), "tree": "b".repeat(40), "stage": "/normal/stage",
            "files": [{"path":"usr/bin/droidloomctl","size":4,"sha256":"c".repeat(64),"mode":365}],
            "directories": [
                {"path":STATE,"uid":0,"gid":0,"mode":448,"empty":true},
                {"path":PUBLIC_APKS,"uid":0,"gid":0,"mode":493,"empty":true}
            ]
        });
        let value: HostManifest = serde_json::from_value(source.clone()).unwrap();
        validate_manifest(&value).unwrap();
        for case in 0..7 {
            let mut changed = source.clone();
            match case {
                0 => {
                    changed["directories"].as_array_mut().unwrap().pop();
                }
                1 => {
                    changed["directories"][1]["path"] = STATE.into();
                }
                2 => {
                    changed["directories"][1]["uid"] = 1000.into();
                }
                3 => {
                    changed["directories"][1]["mode"] = 511.into();
                }
                4 => {
                    changed["directories"][1]["empty"] = false.into();
                }
                5 => {
                    changed["directories"][1]["path"] =
                        "var/lib/droidloom-public-apks/u1000".into();
                }
                _ => {
                    changed["directories"][0]["mode"] = 493.into();
                }
            }
            let value: HostManifest = serde_json::from_value(changed).unwrap();
            assert!(validate_manifest(&value).is_err(), "case {case}");
        }
    }
    #[test]
    #[ignore = "requires a root-owned private fixture; never touches installed files"]
    fn current_normal_audio_requires_same_manifest_program_unit_and_configuration() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        assert_eq!(std::fs::metadata("/proc/self").unwrap().uid(), 0);
        let root = tempfile::Builder::new().prefix("droidloom-audio-host-")
            .permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let rows: [(&str, u32, &[u8]); 5] = [
            ("usr/lib/droidloom/production/current/droidloomd", 0o755, b"MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM"),
            ("usr/bin/droidloom-wayland", 0o755, b"PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP"),
            ("usr/bin/droidloom-audio-output", 0o755, b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            ("usr/lib/systemd/user/droidloom-production-audio.service", 0o644,
                include_bytes!("../../../packaging/systemd/user/droidloom-production-audio.service")),
            ("usr/share/droidloom/audio/droidloom-audio-client.conf", 0o444,
                include_bytes!("../../../runtime/droidloom-audio-output/src/pipewire_backend/client.conf")),
        ];
        let mut manifest = HostManifest { commit: "a".repeat(40), tree: "b".repeat(40),
            stage: root.path().display().to_string(), files: Vec::new(),
            directories: vec![
                HostDirectory { path: STATE.into(), uid:0, gid:0, mode:0o700, empty:true },
                HostDirectory { path: PUBLIC_APKS.into(), uid:0, gid:0, mode:0o755, empty:true },
            ] };
        for (relative, mode, body) in rows {
            let path = root.path().join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let pin = boot_files::pin_file(&path).unwrap();
            manifest.files.push(HostFile { path:relative.into(), size:pin.bytes,
                sha256:pin.sha256, mode });
        }
        let current = normal_host_release(root.path(), &manifest).unwrap();
        assert_eq!(current.audio_output.unwrap().path, crate::normal_host_release::AUDIO_OUTPUT);
        for index in [2,3,4] {
            let removed = manifest.files.remove(index);
            assert!(normal_host_release(root.path(), &manifest).is_err());
            manifest.files.insert(index, removed);
        }
        let unit = root.path().join(rows[3].0);
        let changed = b"[Service]\nExecStart=/usr/bin/other\n";
        std::fs::write(&unit, changed).unwrap();
        let pin = boot_files::pin_file(&unit).unwrap();
        manifest.files[3].size=pin.bytes; manifest.files[3].sha256=pin.sha256;
        assert!(normal_host_release(root.path(), &manifest).is_err(),
            "a caller-updated manifest does not authorize another unit or profile");
    }

}
