// SPDX-License-Identifier: GPL-3.0-or-later
//! Build and compare the complete selected initramfs in an exclusive staging directory.
//! This program never opens a watchdog, writes boot configuration, or loads a kernel.
//! Compile independently of the watchdog ELF so its admitted bytes remain unchanged.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{symlink, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
const ORIGINAL_SHA: &str = "ef47aaa1e203c0a3df54839d2196735845924c1ff767e167a415603a992f6a9e";
const ORIGINAL_BYTES: u64 = 91_993_739;
const INIT_SHA: &str = "eca0482dafc96e4221ecc67b0c65cb3f7a86e4ed142419b90df741017221570c";
const WATCHDOG_SHA: &str = "b5807a691b7724c8d307f45cff301e7444ee49d705a712d5cfb39c134beb3a5e";
const TARGET: &str = "6.18.64-p4ctx6181-fusectl-aafs-peer-r1";
const PREFIX: u64 = 32_285_184;
const NOFOLLOW: i32 = 0x20000;
const CLOEXEC: i32 = 0x80000;
const ADDED_ELF: &str = "usr/sbin/droidloom-pocket4-watchdog";
const ADDED_CONF: &str = "etc/modprobe.d/droidloom-pocket4-watchdog.conf";
const INPUT_FILES: [&str; 5] = [
    "usr/libexec/droidloom-pocket4-watchdog",
    "usr/lib/systemd/system/droidloom-pocket4-watchdog.service",
    "usr/lib/systemd/system/droidloom-boot-trial-health.service",
    "etc/modprobe.d/droidloom-pocket4-watchdog.conf",
    "etc/droidloom/boot-health.conf",
];
unsafe extern "C" {
    fn geteuid() -> u32;
}

fn fail(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}
fn need(value: bool, message: impl Into<String>) -> io::Result<()> {
    if value {
        Ok(())
    } else {
        Err(fail(message))
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|x| format!("{x:02x}")).collect()
}
fn id(m: &fs::Metadata) -> [i128; 11] {
    [
        m.dev() as _,
        m.ino() as _,
        m.mode() as _,
        m.uid() as _,
        m.gid() as _,
        m.nlink() as _,
        m.size() as _,
        m.mtime() as _,
        m.mtime_nsec() as _,
        m.ctime() as _,
        m.ctime_nsec() as _,
    ]
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pin {
    path: PathBuf,
    identity: [i128; 11],
    bytes: u64,
    sha: String,
}
fn pin(path: &Path) -> io::Result<Pin> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW | CLOEXEC)
        .open(path)?;
    let before = file.metadata()?;
    need(
        before.is_file() && before.len() <= 512 * 1024 * 1024,
        "regular input exceeds bound",
    )?;
    let mut digest = Sha::new();
    let mut buffer = [0u8; 65536];
    let mut total = 0;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
        total += n as u64;
    }
    need(
        total == before.len() && id(&file.metadata()?) == id(&before),
        format!("held input changed: {}", path.display()),
    )?;
    need(
        id(&fs::symlink_metadata(path)?) == id(&before),
        "input name changed while reading",
    )?;
    Ok(Pin {
        path: path.into(),
        identity: id(&before),
        bytes: total,
        sha: hex(&digest.finish()),
    })
}
fn check_pin(path: &Path, sha: &str, bytes: Option<u64>) -> io::Result<Pin> {
    let actual = pin(path)?;
    need(
        actual.sha == sha && bytes.is_none_or(|n| n == actual.bytes),
        format!("selected bytes differ: {}", path.display()),
    )?;
    Ok(actual)
}
fn write_new(path: &Path, content: &[u8], mode: u32) -> io::Result<Pin> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(NOFOLLOW | CLOEXEC)
        .open(path)?;
    f.write_all(content)?;
    f.set_permissions(fs::Permissions::from_mode(mode))?;
    f.sync_all()?;
    let observed = pin(path)?;
    let mut sha = Sha::new();
    sha.update(content);
    need(
        observed.sha == hex(&sha.finish()) && observed.bytes == content.len() as u64,
        "written bytes differ",
    )?;
    Ok(observed)
}
fn new_dir(path: &Path, mode: u32) -> io::Result<()> {
    fs::create_dir(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}
fn safe_member(value: &str) -> bool {
    value == "."
        || (!value.is_empty()
            && !value.starts_with(['/', '#'])
            && value != "-"
            && value
                .split('/')
                .all(|s| !s.is_empty() && s != ".." && s != ".")
            && value
                .bytes()
                .all(|c| c >= 0x20 && c != 0x7f && c != b'\t' && c != b'\n' && c != b'\r'))
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Semantic {
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    mtime_nsec: i64,
    nlink: Option<u64>,
    body_bytes: Option<u64>,
    sha: Option<String>,
    link: Option<PathBuf>,
    rdev: Option<u64>,
    hardlinks: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    identity: [i128; 11],
    semantic: Semantic,
}
type Roster = BTreeMap<String, Entry>;

fn roster(root: &Path) -> io::Result<Roster> {
    fn visit(
        root: &Path,
        name: &str,
        entries: &mut Roster,
        groups: &mut BTreeMap<(u64, u64), Vec<String>>,
    ) -> io::Result<()> {
        let path = if name == "." {
            root.to_owned()
        } else {
            root.join(name)
        };
        let m = fs::symlink_metadata(&path)?;
        let ty = m.file_type();
        let mut e = Semantic {
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            mtime: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            nlink: None,
            body_bytes: None,
            sha: None,
            link: None,
            rdev: None,
            hardlinks: Vec::new(),
        };
        if ty.is_dir() {
            e.nlink = Some(m.nlink());
        } else if ty.is_file() {
            let p = pin(&path)?;
            need(p.identity == id(&m), "roster file identity differs")?;
            e.nlink = Some(m.nlink());
            e.body_bytes = Some(m.len());
            e.sha = Some(p.sha);
            groups
                .entry((m.dev(), m.ino()))
                .or_default()
                .push(name.into());
        } else if ty.is_symlink() {
            e.link = Some(fs::read_link(&path)?);
        } else if ty.is_char_device() || ty.is_block_device() {
            e.rdev = Some(m.rdev());
        } else {
            need(
                ty.is_fifo(),
                "unexpected socket or type in complete initramfs",
            )?;
        }
        need(
            entries
                .insert(
                    name.into(),
                    Entry {
                        identity: id(&m),
                        semantic: e,
                    },
                )
                .is_none(),
            "duplicate roster member",
        )?;
        if ty.is_dir() {
            let mut children = fs::read_dir(&path)?
                .map(|x| x.map(|v| v.file_name()))
                .collect::<io::Result<Vec<_>>>()?;
            children.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            for child in children {
                let child = child
                    .to_str()
                    .ok_or_else(|| fail("non-UTF8 archive name"))?;
                let child = if name == "." {
                    child.to_owned()
                } else {
                    format!("{name}/{child}")
                };
                need(
                    safe_member(&child),
                    "unrepresentable complete archive member",
                )?;
                visit(root, &child, entries, groups)?;
            }
        }
        need(
            id(&fs::symlink_metadata(&path)?) == id(&m),
            format!("roster changed: {}", path.display()),
        )
    }
    let mut entries = BTreeMap::new();
    let mut groups = BTreeMap::new();
    visit(root, ".", &mut entries, &mut groups)?;
    for members in groups.values_mut() {
        members.sort();
        if members.len() > 1 {
            for name in members.iter() {
                entries.get_mut(name).unwrap().semantic.hardlinks = members.clone();
            }
        }
    }
    Ok(entries)
}
fn exact_projection(
    before: &Roster,
    after: &Roster,
    init: &Pin,
    elf: &Pin,
    conf: &Pin,
) -> io::Result<()> {
    let added = after
        .keys()
        .filter(|k| !before.contains_key(*k))
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    need(
        added == BTreeSet::from([ADDED_ELF, ADDED_CONF]),
        "added member set differs",
    )?;
    need(
        before.keys().all(|k| after.contains_key(k)),
        "original member removed",
    )?;
    for (name, old) in before {
        let mut expected = old.semantic.clone();
        if name == "init" {
            expected.sha = Some(init.sha.clone());
            expected.body_bytes = Some(init.bytes);
        }
        need(
            after[name].semantic == expected,
            format!("unrelated original semantic changed: {name}"),
        )?;
    }
    for (name, p, mode) in [(ADDED_ELF, elf, 0o100755), (ADDED_CONF, conf, 0o100644)] {
        let e = &after[name].semantic;
        need(
            e.mode == mode
                && e.uid == 0
                && e.gid == 0
                && e.mtime == 0
                && e.mtime_nsec == 0
                && e.nlink == Some(1)
                && e.body_bytes == Some(p.bytes)
                && e.sha.as_deref() == Some(&p.sha)
                && e.link.is_none()
                && e.rdev.is_none()
                && e.hardlinks.is_empty(),
            format!("new exact member differs: {name}"),
        )?;
    }
    Ok(())
}
fn layout(text: &str, bytes: u64) -> io::Result<Vec<Vec<String>>> {
    let lines = text
        .lines()
        .map(|l| l.split('\t').map(str::to_owned).collect::<Vec<_>>())
        .collect::<Vec<_>>();
    need(
        lines.len() == 4 && lines.iter().all(|l| l.len() == 5),
        "four-part original layout required",
    )?;
    need(
        lines.iter().map(|l| l[3].as_str()).collect::<Vec<_>>() == ["cpio", "cpio", "cpio", "zstd"],
        "original archive formats differ",
    )?;
    need(
        lines[3][0].parse::<u64>().ok() == Some(PREFIX)
            && lines[3][1].parse::<u64>().ok() == Some(bytes),
        "selected archive boundaries differ",
    )?;
    Ok(lines)
}
fn command(
    out: &Path,
    name: &str,
    program: &Path,
    args: &[&str],
    input: Option<&[u8]>,
) -> io::Result<Vec<u8>> {
    let stdout = out.join(format!("{name}.stdout"));
    let stderr = out.join(format!("{name}.stderr"));
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&stdout)?,
        )
        .stderr(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&stderr)?,
        )
        .spawn()?;
    if let Some(bytes) = input {
        child
            .stdin
            .take()
            .ok_or_else(|| fail("missing child stdin"))?
            .write_all(bytes)?;
    }
    let began = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if began.elapsed() > Duration::from_secs(180) {
            child.kill()?;
            child.wait()?;
            return Err(fail(format!("bounded build command expired: {name}")));
        }
        thread::sleep(Duration::from_millis(50));
    };
    need(
        status.success(),
        format!("build command failed: {name}; inspect {}", stderr.display()),
    )?;
    let output = pin(&stdout)?;
    need(
        output.bytes <= 16 * 1024 * 1024,
        "command stdout exceeds bound",
    )?;
    println!("COMMAND_OK {name}");
    fs::read(stdout)
}
fn utf(bytes: Vec<u8>) -> io::Result<String> {
    String::from_utf8(bytes).map_err(|_| fail("command output is not UTF8"))
}
fn pathstr(path: &Path) -> io::Result<&str> {
    path.to_str().ok_or_else(|| fail("non-UTF8 input path"))
}
fn manifest_inputs(root: &Path) -> io::Result<BTreeMap<String, Pin>> {
    let manifest = pin(&root.join("MANIFEST.txt"))?;
    let text = fs::read_to_string(&manifest.path)?;
    need(
        text.starts_with("schema=pocket4-shared-kernel-lifecycle-inputs-v1\nprofile=trial\n"),
        "trial input profile differs",
    )?;
    need(
        text.contains(&format!(
            "selected_kernel_release={TARGET}\ninstalled=false\nruntime_qualified=false\n"
        )),
        "input manifest lifecycle differs",
    )?;
    let mut result = BTreeMap::new();
    for line in text.lines().skip(5) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        need(
            fields.len() == 4 && safe_member(fields[3]),
            "malformed complete input manifest",
        )?;
        let length = fields[1]
            .parse::<u64>()
            .map_err(|_| fail("manifest length"))?;
        let mode = u32::from_str_radix(fields[2], 8).map_err(|_| fail("manifest mode"))?;
        let p = check_pin(&root.join(fields[3]), fields[0], Some(length))?;
        need(
            (p.identity[2] as u32 & 0o7777) == mode,
            "manifest mode differs",
        )?;
        need(
            result.insert(fields[3].into(), p).is_none(),
            "duplicate input member",
        )?;
    }
    need(
        result.keys().map(String::as_str).collect::<BTreeSet<_>>() == BTreeSet::from(INPUT_FILES),
        "complete selected input set differs",
    )?;
    need(
        result[INPUT_FILES[0]].sha == WATCHDOG_SHA,
        "final v4 watchdog ELF differs",
    )?;
    let actual = roster(root)?;
    let files = actual
        .iter()
        .filter(|(_, e)| e.semantic.sha.is_some())
        .map(|(k, _)| k.as_str())
        .collect::<BTreeSet<_>>();
    let mut expected = BTreeSet::from(INPUT_FILES);
    expected.insert("MANIFEST.txt");
    need(
        files == expected && actual.values().all(|e| e.semantic.link.is_none()),
        "unexpected staged input member",
    )?;
    need(pin(&manifest.path)? == manifest, "manifest changed")?;
    result.insert("MANIFEST.txt".into(), manifest);
    Ok(result)
}
fn run() -> io::Result<()> {
    let args = std::env::args().collect::<Vec<_>>();
    need(
        args.len() == 4,
        "usage: assemble_trial ORIGINAL_INITRAMFS V4_TRIAL_INPUT_ROOT NEW_STAGING_DIRECTORY",
    )?;
    need(
        unsafe { geteuid() } == 0,
        "archive ownership verification requires root in isolated staging",
    )?;
    let original = Path::new(&args[1]);
    let input = Path::new(&args[2]);
    let out = Path::new(&args[3]);
    need(
        original.is_absolute() && input.is_absolute() && out.is_absolute(),
        "absolute paths required",
    )?;
    need(
        out.starts_with("/home/alex/work/p4-watchdog-lifecycle-state-v4-20261205")
            && out.file_name().is_some_and(|v| v == "assembly"),
        "exclusive staging destination differs",
    )?;
    let original_pin = check_pin(original, ORIGINAL_SHA, Some(ORIGINAL_BYTES))?;
    let inputs = manifest_inputs(input)?;
    let input_roster = roster(input)?;
    let mut tools = BTreeMap::new();
    for tool in [
        "/usr/bin/3cpio",
        "/usr/bin/unmkinitramfs",
        "/usr/bin/zstd",
        "/usr/bin/dash",
        "/usr/bin/readelf",
        "/usr/sbin/modprobe",
    ] {
        let resolved = fs::canonicalize(tool)?;
        tools.insert(tool, pin(&resolved)?);
    }
    need(
        tools["/usr/bin/3cpio"].sha
            == "6d35c7dfe26dafbc1ae9a5a63e1f352eaf42f64c5882f1ca995e4fd06028d004",
        "3cpio differs from original admitted builder",
    )?;
    need(
        tools["/usr/bin/unmkinitramfs"].sha
            == "11d8b0f9f8f3fbcdcc14db8c3819a3ddb7d00db02f80a11097bdc821bb9a1a72",
        "unmkinitramfs differs from original admitted builder",
    )?;
    new_dir(out, 0o700)?;
    let run = |name: &str, program: &str, args: &[&str], stdin: Option<&[u8]>| {
        command(out, name, Path::new(program), args, stdin)
    };
    need(
        utf(run(
            "original-count",
            "/usr/bin/3cpio",
            &["--count", pathstr(original)?],
            None,
        )?)?
        .trim()
            == "4",
        "original archive count",
    )?;
    let original_layout = layout(
        &utf(run(
            "original-layout",
            "/usr/bin/3cpio",
            &["--examine", "--raw", pathstr(original)?],
            None,
        )?)?,
        ORIGINAL_BYTES,
    )?;
    let member_text = utf(run(
        "original-main-members",
        "/usr/bin/3cpio",
        &["--list", "--parts", "4", pathstr(original)?],
        None,
    )?)?;
    let names = member_text.lines().collect::<BTreeSet<_>>();
    need(
        names.len() == member_text.lines().count()
            && names.len() == 2022
            && names.contains("init")
            && names.iter().all(|n| safe_member(n)),
        "original complete main roster differs",
    )?;
    let old = out.join("original-unpacked");
    run(
        "unpack-original",
        "/usr/bin/unmkinitramfs",
        &[pathstr(original)?, pathstr(&old)?],
        None,
    )?;
    let before = roster(&old)?;
    need(
        before.len() == 2246 && names.iter().all(|n| before.contains_key(*n)),
        "original complete extraction roster differs",
    )?;
    need(
        before["init"].semantic.sha.as_deref() == Some(INIT_SHA)
            && before["init"].semantic.body_bytes == Some(7827),
        "original init differs",
    )?;
    need(
        before["sbin"].semantic.link.as_deref() == Some(Path::new("usr/sbin")),
        "original sbin mapping differs",
    )?;
    for parent in ["usr", "usr/sbin", "etc", "etc/modprobe.d"] {
        need(
            before[parent].semantic.mode & 0o170000 == 0o040000,
            "original new-member parent is not directory",
        )?;
    }
    need(
        !before.contains_key(ADDED_ELF) && !before.contains_key(ADDED_CONF),
        "original already owns trial additions",
    )?;
    let derived = out.join("derived-inputs");
    let watchdog = input.join(INPUT_FILES[0]);
    run(
        "derive-v2-inputs",
        pathstr(&watchdog)?,
        &[
            "derive-inputs",
            pathstr(&old.join("init"))?,
            pathstr(&derived)?,
        ],
        None,
    )?;
    let init = pin(&derived.join("init"))?;
    let elf = check_pin(
        &derived.join("droidloom-pocket4-watchdog"),
        WATCHDOG_SHA,
        None,
    )?;
    let conf = pin(&derived.join("droidloom-pocket4-watchdog.conf"))?;
    need(
        conf.sha == inputs["etc/modprobe.d/droidloom-pocket4-watchdog.conf"].sha,
        "derived blacklist differs",
    )?;
    for (generated, selected) in [
        ("droidloom-pocket4-watchdog.service", INPUT_FILES[1]),
        ("droidloom-boot-trial-health.service", INPUT_FILES[2]),
        ("boot-health.conf", INPUT_FILES[4]),
    ] {
        need(
            pin(&derived.join(generated))?.sha == inputs[selected].sha,
            "derived final host input differs",
        )?;
    }
    let text = fs::read_to_string(&init.path)?;
    need(
        text.matches("/sbin/droidloom-pocket4-watchdog early &")
            .count()
            == 1,
        "early owner count",
    )?;
    let anchors = [
        "mount -t sysfs",
        "mount -t proc",
        "mount -t devtmpfs",
        "/sbin/droidloom-pocket4-watchdog early &",
        "/sbin/droidloom-pocket4-watchdog probe",
        "run_scripts /scripts/init-top",
        "\nload_modules",
        "exec run-init",
    ];
    let positions = anchors
        .iter()
        .map(|s| {
            text.find(s)
                .ok_or_else(|| fail("required init phase absent"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    need(
        positions.windows(2).all(|v| v[0] < v[1]),
        "early watchdog is not before module loading",
    )?;
    run(
        "init-syntax",
        "/usr/bin/dash",
        &["-n", pathstr(&init.path)?],
        None,
    )?;
    let meta = &before["init"].semantic;
    need(
        meta.mtime_nsec == 0,
        "original CPIO timestamp precision differs",
    )?;
    let mut manifest = String::from("#cpio: zstd -1\n");
    let all = names
        .into_iter()
        .chain([ADDED_ELF, ADDED_CONF])
        .collect::<BTreeSet<_>>();
    for name in all {
        let override_input = match name {
            "init" => Some((&init, meta.mode & 0o7777, meta.uid, meta.gid, meta.mtime)),
            ADDED_ELF => Some((&elf, 0o755, 0, 0, 0)),
            ADDED_CONF => Some((&conf, 0o644, 0, 0, 0)),
            _ => None,
        };
        if let Some((p, mode, uid, gid, mtime)) = override_input {
            manifest.push_str(&format!(
                "{}\t{name}\tfile\t{mode:o}\t{uid}\t{gid}\t{mtime}\t{}\n",
                p.path.display(),
                p.bytes
            ));
        } else {
            manifest.push_str(&format!("{}\t{name}\n", old.join(name).display()));
        }
    }
    write_new(&out.join("MAIN.manifest"), manifest.as_bytes(), 0o600)?;
    let main = out.join("main.cpio.zst");
    run(
        "create-main",
        "/usr/bin/3cpio",
        &["--create", pathstr(&main)?],
        Some(manifest.as_bytes()),
    )?;
    let main_pin = pin(&main)?;
    need(
        utf(run(
            "main-count",
            "/usr/bin/3cpio",
            &["--count", pathstr(&main)?],
            None,
        )?)?
        .trim()
            == "1",
        "rebuilt main count",
    )?;
    let image = out.join("initramfs.img");
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(NOFOLLOW | CLOEXEC)
        .open(&image)?;
    let mut source = File::open(original)?;
    let mut buffer = [0u8; 65536];
    let mut remaining = PREFIX;
    let mut prefix = Sha::new();
    while remaining > 0 {
        let take = buffer.len().min(remaining as usize);
        let n = source.read(&mut buffer[..take])?;
        need(n > 0, "short original archive prefix")?;
        prefix.update(&buffer[..n]);
        output.write_all(&buffer[..n])?;
        remaining -= n as u64;
    }
    need(
        io::copy(&mut File::open(&main)?, &mut output)? == main_pin.bytes,
        "rebuilt main changed while copying",
    )?;
    output.sync_all()?;
    drop(output);
    let image_pin = pin(&image)?;
    need(
        image_pin.bytes == PREFIX + main_pin.bytes,
        "rebuilt complete size differs",
    )?;
    need(
        utf(run(
            "derived-count",
            "/usr/bin/3cpio",
            &["--count", pathstr(&image)?],
            None,
        )?)?
        .trim()
            == "4",
        "derived archive count",
    )?;
    let new_layout = layout(
        &utf(run(
            "derived-layout",
            "/usr/bin/3cpio",
            &["--examine", "--raw", pathstr(&image)?],
            None,
        )?)?,
        image_pin.bytes,
    )?;
    need(
        new_layout[..3] == original_layout[..3],
        "original three prefix layouts changed",
    )?;
    let new = out.join("unpacked");
    run(
        "unpack-derived",
        "/usr/bin/unmkinitramfs",
        &[pathstr(&image)?, pathstr(&new)?],
        None,
    )?;
    let after = roster(&new)?;
    exact_projection(&before, &after, &init, &elf, &conf)?;
    let static_elf = utf(run(
        "static-elf",
        "/usr/bin/readelf",
        &["-lW", "-dW", pathstr(&new.join(ADDED_ELF))?],
        None,
    )?)?;
    need(
        !static_elf.contains("INTERP") && !static_elf.contains("(NEEDED)"),
        "trial ELF has runtime loader dependencies",
    )?;
    let deny = utf(run(
        "blacklist-dry-run",
        "/usr/sbin/modprobe",
        &[
            "-n",
            "-v",
            "--show-depends",
            "-C",
            pathstr(&new.join("etc/modprobe.d"))?,
            "-d",
            pathstr(&new)?,
            "-S",
            TARGET,
            "sp5100_tco",
        ],
        None,
    )?)?;
    need(
        deny.trim() == "install /bin/false",
        "sp5100 dry-run is not blocked",
    )?;
    let control = utf(run(
        "module-control-dry-run",
        "/usr/sbin/modprobe",
        &[
            "-n",
            "-v",
            "--show-depends",
            "--ignore-install",
            "-C",
            pathstr(&new.join("etc/modprobe.d"))?,
            "-d",
            pathstr(&new)?,
            "-S",
            TARGET,
            "sp5100_tco",
        ],
        None,
    )?)?;
    need(
        control.trim()
            == format!(
                "insmod {}/lib/modules/{TARGET}/kernel/drivers/watchdog/sp5100_tco.ko",
                new.display()
            ),
        "dry-run did not resolve actual selected module",
    )?;
    let host = out.join("host-root");
    new_dir(&host, 0o700)?;
    for name in INPUT_FILES {
        let target = host.join(name);
        let parent = target.parent().unwrap();
        fs::create_dir_all(parent)?;
        let bytes = fs::read(&inputs[name].path)?;
        let mode = if name == INPUT_FILES[0] { 0o755 } else { 0o644 };
        let published = write_new(&target, &bytes, mode)?;
        need(
            published.sha == inputs[name].sha,
            "host staging bytes differ",
        )?;
    }
    let wants = host.join("etc/systemd/system/multi-user.target.wants");
    fs::create_dir_all(&wants)?;
    symlink(
        "/usr/lib/systemd/system/droidloom-pocket4-watchdog.service",
        wants.join("droidloom-pocket4-watchdog.service"),
    )?;
    let host_roster = roster(&host)?;
    need(
        roster(&old)? == before && roster(&new)? == after && roster(input)? == input_roster,
        "complete source/candidate bookend changed",
    )?;
    for expected in inputs.values().chain(tools.values()).chain([
        &original_pin,
        &main_pin,
        &image_pin,
        &init,
        &elf,
        &conf,
    ]) {
        need(
            pin(&expected.path)? == *expected,
            format!(
                "final full-byte identity changed: {}",
                expected.path.display()
            ),
        )?;
    }
    write_new(
        &out.join("ORIGINAL-ROSTER.txt"),
        format!("{before:#?}\n").as_bytes(),
        0o600,
    )?;
    write_new(
        &out.join("DERIVED-ROSTER.txt"),
        format!("{after:#?}\n").as_bytes(),
        0o600,
    )?;
    write_new(
        &out.join("HOST-ROOT-ROSTER.txt"),
        format!("{host_roster:#?}\n").as_bytes(),
        0o600,
    )?;
    let result=format!(
        "schema=pocket4-complete-trial-assembly-v3\nshared_host_kernel=true\noriginal_path={}\noriginal_sha256={}\noriginal_bytes={}\nimage_path={}\nimage_sha256={}\nimage_bytes={}\nwatchdog_sha256={}\noriginal_members={}\nderived_members={}\nchanged_original_members=init\nadded_members={ADDED_ELF},{ADDED_CONF}\npreserved_prefix_bytes={PREFIX}\npreserved_prefix_sha256={}\noriginal_parts=4\nderived_parts=4\ncomplete_metadata_hardlinks_and_bytes_checked=true\nsource_and_derived_bookends_checked=true\ninstalled=false\nbooted=false\nruntime_qualified=false\naccept_authorized=false\nhost_root={}\n",
        original.display(),original_pin.sha,original_pin.bytes,image.display(),image_pin.sha,image_pin.bytes,
        elf.sha,before.len(),after.len(),hex(&prefix.finish()),host.display()
    );
    write_new(&out.join("ASSEMBLY.txt"), result.as_bytes(), 0o600)?;
    println!("{result}");
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("ASSEMBLY_FAILED: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cpio_paths_reject_manifest_injection_and_escape() {
        for good in [".", "init", "usr/sbin/tool", "lib/modules/6.18.64/test.ko"] {
            assert!(safe_member(good));
        }
        for bad in [
            "",
            "/init",
            "a/../init",
            "./init",
            "a//b",
            "a/./b",
            "#cpio: zstd -1",
            "-",
            "a\tb",
            "a\nb",
        ] {
            assert!(!safe_member(bad));
        }
    }
    #[test]
    fn selected_layout_rejects_prefix_or_compression_changes() {
        let text=format!("0\t1\t2\tcpio\t4\n1\t2\t3\tcpio\t5\n2\t{PREFIX}\t3\tcpio\t5\n{PREFIX}\t{ORIGINAL_BYTES}\t3\tzstd\t5\n");
        assert!(layout(&text, ORIGINAL_BYTES).is_ok());
        assert!(layout(&text.replace("zstd", "gzip"), ORIGINAL_BYTES).is_err());
        assert!(layout(&text, ORIGINAL_BYTES + 1).is_err());
        assert!(layout(&(text.clone() + "extra\n"), ORIGINAL_BYTES).is_err());
    }
    #[test]
    fn sha_pins_cover_stream_boundaries() {
        let mut empty = Sha::new();
        empty.update(b"");
        assert_eq!(
            hex(&empty.finish()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut abc = Sha::new();
        abc.update(b"a");
        abc.update(b"b");
        abc.update(b"c");
        assert_eq!(
            hex(&abc.finish()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
    #[test]
    fn complete_projection_rejects_untargeted_metadata_hardlink_and_content_changes() {
        let sem = Semantic {
            mode: 0o100755,
            uid: 0,
            gid: 0,
            mtime: 1,
            mtime_nsec: 0,
            nlink: Some(1),
            body_bytes: Some(3),
            sha: Some("old".into()),
            link: None,
            rdev: None,
            hardlinks: vec![],
        };
        let entry = Entry {
            identity: [0; 11],
            semantic: sem,
        };
        let before = BTreeMap::from([
            ("init".into(), entry.clone()),
            ("unchanged".into(), entry.clone()),
        ]);
        let p = |sha: &str, bytes: u64| Pin {
            path: PathBuf::from("/selected"),
            identity: [0; 11],
            bytes,
            sha: sha.into(),
        };
        let init = p("new", 5);
        let elf = p("elf", 9);
        let conf = p("conf", 11);
        let mut after = before.clone();
        after.get_mut("init").unwrap().semantic.sha = Some(init.sha.clone());
        after.get_mut("init").unwrap().semantic.body_bytes = Some(init.bytes);
        for (name, pin, mode) in [(ADDED_ELF, &elf, 0o100755), (ADDED_CONF, &conf, 0o100644)] {
            let mut e = entry.clone();
            e.semantic.mode = mode;
            e.semantic.mtime = 0;
            e.semantic.sha = Some(pin.sha.clone());
            e.semantic.body_bytes = Some(pin.bytes);
            after.insert(name.into(), e);
        }
        exact_projection(&before, &after, &init, &elf, &conf).unwrap();
        for which in 0..4 {
            let mut changed = after.clone();
            let e = &mut changed.get_mut("unchanged").unwrap().semantic;
            match which {
                0 => e.uid = 1000,
                1 => e.mode = 0o100777,
                2 => e.sha = Some("different".into()),
                _ => e.hardlinks = vec!["unexpected".into()],
            }
            assert!(exact_projection(&before, &changed, &init, &elf, &conf).is_err());
        }
        after.remove("unchanged");
        assert!(exact_projection(&before, &after, &init, &elf, &conf).is_err());
    }
}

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
