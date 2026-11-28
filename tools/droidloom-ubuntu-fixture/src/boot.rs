use crate::{
    Result,
    boot_files::{self, FilePin},
    boot_native::{self, ImportedPublicInputs, NativeInputs, PublicInputCustody},
    ensure, fs,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativePlan {
    pub schema: String,
    pub work_directory: PathBuf,
    pub fixture_manifest: FilePin,
    pub fixture_root: PathBuf,
    #[serde(default)]
    pub public_packages: Option<FilePin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_public_inputs: Option<ImportedPublicInputs>,
    pub native: NativeInputs,
}

pub fn create_work(path: &Path) -> Result<()> {
    ensure(
        path.parent() == Some(Path::new("/var/lib/droidloom-qualification")),
        "qualification work must be a direct child of the protected qualification directory",
    )?;
    let name = path
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or("invalid work name")?;
    ensure(
        !name.is_empty()
            && name.len() <= 96
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),
        "invalid work name",
    )?;
    let parent = fs::Tree::open("/var/lib/droidloom-qualification", 0)?;
    rustix::fs::mkdirat(&parent.root, name, rustix::fs::Mode::from_raw_mode(0o700))?;
    let fresh = fs::Tree::open(&fs::absolute_string(path)?, 0)?;
    ensure(
        fs::stat(&fresh.root)?.mode & 0o7777 == 0o700,
        "fresh work directory is not private",
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostImportPlan {
    schema: String,
    work_directory: PathBuf,
    host_manifest: FilePin,
    host_archive: FilePin,
}

pub fn verify_host_import(config: &Path, expected: &str) -> Result<()> {
    let plan: HostImportPlan = fs::read_json(&fs::absolute_string(config)?, expected)?;
    ensure(
        plan.schema == "droidloom.normal-host-import-smoke.v1",
        "unsupported import plan",
    )?;
    create_work(&plan.work_directory)?;
    let root = plan.work_directory.join("root");
    boot_files::private_dir(&root)?;
    fs::write_json(
        &fs::absolute_string(&plan.work_directory.join("INPUTS.json"))?,
        &plan,
        0,
    )?;
    let imported = crate::boot_host::install(
        &root,
        &plan.work_directory,
        &plan.host_manifest,
        &plan.host_archive,
    )?;
    let path = plan.work_directory.join("HOST-IMPORT-VERIFIED.json");
    let result = serde_json::json!({"schema":"droidloom.normal-host-import-verified.v1",
        "input_sha256":expected,"root":root,"import":imported,
        "parser_and_copy_only":true,"guest_started":false,
        "guest_qualified":false,"production_ready":false});
    let sha = fs::write_json(&fs::absolute_string(&path)?, &result, 0)?;
    println!(
        "{}",
        serde_json::json!({"receipt":path,"sha256":sha,
        "guest_qualified":false,"production_ready":false})
    );
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MaterialSmokePlan {
    schema: String,
    work_directory: PathBuf,
    fixture_manifest: FilePin,
    fixture_root: PathBuf,
    host_manifest: FilePin,
    host_archive: FilePin,
    base_initrd: FilePin,
    initrd_tools: crate::boot_runtime::InitrdTools,
    libselinux_candidate: crate::boot_candidate::LibselinuxCandidate,
    libapparmor_candidate: Option<crate::boot_apparmor_candidate::LibapparmorCandidate>,
    gdm_candidate: Option<crate::boot_gdm_candidate::GdmCandidate>,
}

/// Exercise normal archive, candidate and initrd code on an independent copy of
/// the public root. This deliberately does not prepare accounts, Android data,
/// a bootable root disk, or a guest runtime acceptance receipt.
pub fn verify_boot_materials(config: &Path, expected: &str) -> Result<()> {
    let plan: MaterialSmokePlan = fs::read_json(&fs::absolute_string(config)?, expected)?;
    ensure(
        plan.schema == "droidloom.boot-material-smoke-plan.v1",
        "unsupported material smoke plan",
    )?;
    create_work(&plan.work_directory)?;
    fs::write_json(
        &fs::absolute_string(&plan.work_directory.join("INPUTS.json"))?,
        &plan,
        0,
    )?;
    let root = plan.work_directory.join("root");
    let clone = boot_files::clone_materialized(&plan.fixture_manifest, &plan.fixture_root, &root)?;
    let manifest: crate::model::Manifest = serde_json::from_slice(&boot_files::read_pin(
        &plan.fixture_manifest,
        128 * 1024 * 1024,
    )?)?;
    // Explicit construction-only layout: these are the ordinary usrmerge
    // aliases, not substitutes for any native executable or service.
    let tree = fs::Tree::open(&fs::absolute_string(&root)?, 0)?;
    let aliases = [
        ("/bin", "usr/bin"),
        ("/sbin", "usr/sbin"),
        ("/lib", "usr/lib"),
        ("/lib64", "usr/lib64"),
    ];
    for (path, target) in aliases {
        tree.symlink(path, target, &boot_files::clean_metadata(0o120777))?;
    }
    for path in ["/dev", "/proc", "/sys", "/run"] {
        boot_files::ensure_dir(&root, path, 0o755)?;
    }
    let boot = plan.work_directory.join("boot");
    boot_files::private_dir(&boot)?;
    let host = crate::boot_host::install(&root, &boot, &plan.host_manifest, &plan.host_archive)?;
    let candidate =
        crate::boot_candidate::apply(&root, &boot, &manifest, &plan.libselinux_candidate)?;
    let apparmor_candidate = plan
        .libapparmor_candidate
        .as_ref()
        .map(|input| crate::boot_apparmor_candidate::apply(&root, &boot, &manifest, input))
        .transpose()?;
    let gdm_candidate = plan
        .gdm_candidate
        .as_ref()
        .map(|input| crate::boot_gdm_candidate::apply(&root, &boot, &manifest, input))
        .transpose()?;
    let initrd =
        crate::boot_runtime::build_initrd(&root, &boot, &plan.base_initrd, &plan.initrd_tools)?;
    let result = serde_json::json!({"schema":"droidloom.boot-material-smoke-verified.v1",
        "input_sha256":expected,"public_clone":clone,"root":root,"host_import":host,
        "candidate":candidate,"libapparmor_candidate":apparmor_candidate,"gdm_candidate":gdm_candidate,"initrd":initrd,"construction_only_aliases":aliases,
        "construction_only_runtime_directories":["/dev","/proc","/sys","/run"],
        "accounts_initialized":false,"android_userdata_copied":false,"guest_started":false,
        "materials_only":true,"guest_qualified":false,"production_ready":false});
    let output = plan.work_directory.join("MATERIALS-VERIFIED.json");
    let sha = fs::write_json(&fs::absolute_string(&output)?, &result, 0)?;
    println!(
        "{}",
        serde_json::json!({"receipt":output,"sha256":sha,"guest_qualified":false})
    );
    Ok(())
}

pub fn prepare_native(config: &Path, expected_sha: &str) -> Result<()> {
    let plan: NativePlan = fs::read_json(&fs::absolute_string(config)?, expected_sha)?;
    ensure(
        plan.schema == "droidloom.ubuntu-native-boot-plan.v1",
        "unsupported native boot plan",
    )?;
    ensure(
        plan.fixture_root.is_absolute() && plan.fixture_root != Path::new("/"),
        "fixture must be an independent materialized root",
    )?;
    let public_inputs = PublicInputCustody::acquire(&plan)?;
    create_work(&plan.work_directory)?;
    fs::write_json(
        &fs::absolute_string(&plan.work_directory.join("INPUTS.json"))?,
        &plan,
        0,
    )?;
    let root = plan.work_directory.join("root");
    let clone = boot_files::clone_materialized(&plan.fixture_manifest, &plan.fixture_root, &root)?;
    fs::write_json(
        &fs::absolute_string(&plan.work_directory.join("PUBLIC-CLONE.json"))?,
        &clone,
        0,
    )?;
    let original: crate::model::Manifest = serde_json::from_slice(&boot_files::read_pin(
        &plan.fixture_manifest,
        128 * 1024 * 1024,
    )?)?;
    let supplement = plan
        .public_packages
        .as_ref()
        .map(|input| {
            crate::boot_packages::apply(
                &root,
                &plan.work_directory,
                input,
                &original,
                &plan.fixture_manifest.sha256,
                &public_inputs,
            )
        })
        .transpose()?;
    let initialized =
        boot_native::initialize(&root, &plan.work_directory, &plan.native, &public_inputs)?;
    let supplement_readback = supplement
        .as_ref()
        .map(|pin| crate::boot_packages::verify(&root, pin))
        .transpose()?;
    let receipt = serde_json::json!({
        "schema":"droidloom.ubuntu-native-prepared.v1",
        "input_sha256":expected_sha,
        "work_directory":plan.work_directory,
        "root":root,
        "root_identity":fs::stat(&fs::Tree::open(&fs::absolute_string(&root)?,0)?.root)?,
        "fixture_manifest":plan.fixture_manifest,
        "root_filesystem_uuid":plan.native.root_filesystem_uuid,
        "network_connection_uuid":plan.native.network_connection_uuid,
        "native_initialization":initialized,
        "public_package_supplement":supplement,
        "public_package_readback":supplement_readback,
        "guest_qualified":false,
        "production_ready":false,
        "next_required":"Install the normal selected host/Android release, build the ordinary initramfs layer, label using the selected joint policy, and boot the shared kernel with enforcing SELinux and AppArmor."
    });
    let path = plan.work_directory.join("NATIVE-PREPARED.json");
    let sha = fs::write_json(&fs::absolute_string(&path)?, &receipt, 0)?;
    println!(
        "{}",
        serde_json::json!({"receipt":path,"sha256":sha,"guest_qualified":false,"production_ready":false})
    );
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootPlan {
    pub schema: String,
    pub native_receipt: FilePin,
    pub host_manifest: FilePin,
    pub host_archive: FilePin,
    pub kernel: FilePin,
    pub base_initrd: FilePin,
    pub replacement_kernel: Option<crate::boot_kernel::KernelMaterial>,
    pub android: crate::boot_release::AndroidInputs,
    pub label_tools: crate::boot_runtime::LabelTools,
    pub initrd_tools: crate::boot_runtime::InitrdTools,
    pub libselinux_candidate: Option<crate::boot_candidate::LibselinuxCandidate>,
    pub libapparmor_candidate: Option<crate::boot_apparmor_candidate::LibapparmorCandidate>,
    pub gdm_candidate: Option<crate::boot_gdm_candidate::GdmCandidate>,
    pub root_image_gib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_apks: Option<FilePin>,
}

fn board_devices(root: &Path) -> Result<()> {
    let declaration = root.join("usr/share/droidloom/board/ubuntu-real-root-devices");
    let pin = boot_files::pin_file(&declaration)?;
    let bytes = boot_files::read_pin(&pin, 65536)?;
    let text = std::str::from_utf8(&bytes)?;
    let base = "/usr/lib/droidloom/production/current/board-devices";
    let mut entries = std::collections::BTreeMap::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        ensure(
            fields.len() == 7 && fields[1] == "c" && fields[3] == "0" && fields[4] == "0",
            "unexpected normal board device declaration",
        )?;
        let name = Path::new(fields[0])
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or("invalid board node")?;
        ensure(
            Path::new(fields[0]).parent() == Some(Path::new(base.trim_start_matches('/'))),
            "normal board node is outside its protected source directory",
        )?;
        ensure(
            entries
                .insert(
                    name.to_owned(),
                    (
                        u32::from_str_radix(fields[2], 8)?,
                        fields[5].parse::<u32>()?,
                        fields[6].parse::<u32>()?,
                    ),
                )
                .is_none(),
            "duplicate board device",
        )?;
    }
    ensure(
        entries
            == std::collections::BTreeMap::from([
                ("console".into(), (0o600, 5, 1)),
                ("kmsg".into(), (0o600, 1, 11)),
                ("null".into(), (0o666, 1, 3)),
                ("full".into(), (0o666, 1, 7)),
            ]),
        "normal board standard-device set differs",
    )?;
    boot_files::ensure_dir(root, base, 0o755)?;
    let tree = fs::Tree::open(&fs::absolute_string(root)?, 0)?;
    let parent = tree.dir(base)?;
    for (name, (mode, major, minor)) in entries {
        rustix::fs::mknodat(
            &parent,
            name.as_str(),
            rustix::fs::FileType::CharacterDevice,
            rustix::fs::Mode::from_raw_mode(mode),
            rustix::fs::makedev(major, minor),
        )?;
        rustix::fs::chmodat(
            &parent,
            name.as_str(),
            rustix::fs::Mode::from_raw_mode(mode),
            rustix::fs::AtFlags::empty(),
        )?;
        let s = rustix::fs::statat(
            &parent,
            name.as_str(),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )?;
        ensure(
            s.st_uid == 0
                && s.st_gid == 0
                && s.st_mode & 0o7777 == mode
                && s.st_rdev == rustix::fs::makedev(major, minor),
            "fresh board node metadata differs",
        )?;
    }
    Ok(())
}

pub(super) fn admit_boot_mode(plan: &BootPlan, is_complete: bool) -> Result<&'static str> {
    // Keep the same exclusive calibration/normal-release contract as the
    // installation consumer, but reject incompatible inputs before mutation.
    ensure(
        plan.android.calibrate != plan.android.mac_release.is_some(),
        "select exactly calibration or a normal five-file MAC release",
    )?;
    ensure(
        !plan.android.calibrate || plan.android.persistent_data.is_none(),
        "real working data is not used in factory calibration",
    )?;
    ensure(
        plan.public_apks.is_none()
            || (!plan.android.calibrate && plan.android.persistent_data.is_none()),
        "public APK import requires a fresh normal guest without original userdata",
    )?;
    if let Some(diagnostic) = &plan.android.empty_meituan_diagnostic {
        ensure(
            !plan.android.calibrate
                && plan.android.persistent_data.is_none()
                && plan.public_apks.is_none()
                && diagnostic.official_apk.bytes == crate::empty_meituan_contract::APK_BYTES
                && diagnostic.official_apk.sha256 == crate::empty_meituan_contract::APK_SHA256,
            "EMPTY diagnostic requires its sole fixed official APK, no prior data and an actual normal MAC release",
        )?;
    }
    if is_complete {
        ensure(
            plan.libselinux_candidate.is_none()
                && plan.libapparmor_candidate.is_none()
                && plan.gdm_candidate.is_none(),
            "complete normal boot consumes the normally installed native families without overlays",
        )?;
    }
    Ok(if plan.android.calibrate {
        "mac_calibration"
    } else {
        "android_runtime"
    })
}

pub fn prepare_boot(config: &Path, expected: &str) -> Result<()> {
    let plan: BootPlan = fs::read_json(&fs::absolute_string(config)?, expected)?;
    ensure(
        plan.schema == "droidloom.full-ubuntu-boot-plan.v1",
        "unsupported full boot plan",
    )?;
    let native: serde_json::Value = serde_json::from_slice(&boot_files::read_pin(
        &plan.native_receipt,
        4 * 1024 * 1024,
    )?)?;
    ensure(
        (native["schema"] == "droidloom.ubuntu-native-prepared.v1"
            || native["schema"] == crate::boot_complete::PREPARED_SCHEMA)
            && native["guest_qualified"] == false
            && native["production_ready"] == false,
        "native receipt must describe an unbooted prepared fixture",
    )?;
    let work = PathBuf::from(
        native["work_directory"]
            .as_str()
            .ok_or("native work absent")?,
    );
    let root = PathBuf::from(native["root"].as_str().ok_or("native root absent")?);
    ensure(
        work.parent() == Some(Path::new("/var/lib/droidloom-qualification"))
            && root == work.join("root"),
        "native root is outside protected qualification work",
    )?;
    let enclosing = fs::Tree::open(&fs::absolute_string(&work)?, 0)?;
    ensure(
        fs::stat(&enclosing.root)?.mode & 0o777 == 0o700,
        "native work is no longer private",
    )?;
    let root_tree = fs::Tree::open(&fs::absolute_string(&root)?, 0)?;
    let identity: crate::model::Identity = serde_json::from_value(native["root_identity"].clone())?;
    ensure(
        fs::stat(&root_tree.root)? == identity,
        "native root identity changed before release admission",
    )?;
    let is_complete = native["schema"] == crate::boot_complete::PREPARED_SCHEMA;
    let boot_phase = admit_boot_mode(&plan, is_complete)?;
    let (complete, original) = if is_complete {
        let pin: FilePin = serde_json::from_value(native["complete_fixture_manifest"].clone())?;
        let manifest = crate::boot_complete::admitted_manifest(&pin)?;
        ensure(
            native["normal_native_packages"]
                == crate::boot_complete::normal_families(&manifest.packages)?,
            "native prepared receipt and complete candidate cohort disagree",
        )?;
        ensure(
            native
                .get("public_package_supplement")
                .is_none_or(|v| v.is_null()),
            "complete normal source cannot consume a historical public supplement",
        )?;
        (Some((pin, manifest)), None)
    } else {
        let pin: FilePin = serde_json::from_value(native["fixture_manifest"].clone())?;
        let manifest: crate::model::Manifest =
            serde_json::from_slice(&boot_files::read_pin(&pin, 128 * 1024 * 1024)?)?;
        (None, Some(manifest))
    };
    let target_release = if let Some((_, manifest)) = &complete {
        manifest.target_kernel_release.clone()
    } else {
        original
            .as_ref()
            .ok_or("native source absent")?
            .target_kernel_release
            .clone()
    };
    if let Some(value) = native
        .get("public_package_supplement")
        .filter(|v| !v.is_null())
    {
        let pin: FilePin = serde_json::from_value(value.clone())?;
        crate::boot_packages::verify(&root, &pin)?;
    }
    let old_kernel = original.as_ref().and_then(|m| m.kernel.as_ref());
    ensure(
        is_complete || old_kernel.is_some(),
        "original fixture lacks target kernel binding",
    )?;
    let boot = work.join("boot");
    boot_files::private_dir(&boot)?;
    fs::write_json(
        &fs::absolute_string(&boot.join("BOOT-INPUTS.json"))?,
        &plan,
        0,
    )?;
    let (kernel_report, release) = if is_complete {
        let replacement = plan
            .replacement_kernel
            .as_ref()
            .ok_or("complete normal source requires separately admitted shared-kernel materials")?;
        ensure(
            replacement.image.sha256 == plan.kernel.sha256
                && replacement.image.bytes == plan.kernel.bytes
                && replacement.normal_initrd.sha256 == plan.base_initrd.sha256
                && replacement.normal_initrd.bytes == plan.base_initrd.bytes,
            "initial complete kernel/initrd inputs disagree",
        )?;
        let result = crate::boot_kernel::install_initial(&root, &boot, replacement)?;
        ensure(
            result["target_kernel_release"] == target_release,
            "complete native source and shared-kernel producer differ",
        )?;
        (result, target_release.clone())
    } else if let Some(replacement) = &plan.replacement_kernel {
        ensure(
            replacement.image.sha256 == plan.kernel.sha256
                && replacement.image.bytes == plan.kernel.bytes
                && replacement.normal_initrd.sha256 == plan.base_initrd.sha256
                && replacement.normal_initrd.bytes == plan.base_initrd.bytes,
            "candidate kernel/initrd inputs disagree",
        )?;
        let result = crate::boot_kernel::install(&root, &boot, &target_release, replacement)?;
        let release = result["target_kernel_release"]
            .as_str()
            .ok_or("candidate release absent")?
            .to_owned();
        (result, release)
    } else {
        ensure(
            plan.kernel.sha256
                == old_kernel
                    .ok_or("original kernel absent")?
                    .binding
                    .image_sha256
                && plan.kernel.bytes
                    == old_kernel
                        .ok_or("original kernel absent")?
                        .image_identity
                        .size,
            "original kernel image does not match complete selected modules",
        )?;
        (
            serde_json::json!({"original_kernel_binding":old_kernel}),
            target_release.clone(),
        )
    };
    let host = crate::boot_host::install(&root, &boot, &plan.host_manifest, &plan.host_archive)?;
    let candidate = plan
        .libselinux_candidate
        .as_ref()
        .map(|input| {
            crate::boot_candidate::apply(
                &root,
                &boot,
                original.as_ref().ok_or("legacy native source absent")?,
                input,
            )
        })
        .transpose()?;
    ensure(
        plan.android.calibrate || plan.libapparmor_candidate.is_some() || is_complete,
        "full native boot requires the admitted AppArmor peer-label candidate",
    )?;
    if plan.libapparmor_candidate.is_some() || is_complete {
        ensure(
            release == crate::boot_apparmor_candidate::REQUIRED_KERNEL_RELEASE,
            "AppArmor peer-label candidate requires its matching complete kernel batch",
        )?;
    }
    let apparmor_candidate = plan
        .libapparmor_candidate
        .as_ref()
        .map(|input| {
            crate::boot_apparmor_candidate::apply(
                &root,
                &boot,
                original.as_ref().ok_or("legacy native source absent")?,
                input,
            )
        })
        .transpose()?;
    ensure(
        plan.android.calibrate || plan.gdm_candidate.is_some() || is_complete,
        "full native boot requires the admitted GDM filesystem-credential candidate",
    )?;
    let gdm_candidate = plan
        .gdm_candidate
        .as_ref()
        .map(|input| {
            crate::boot_gdm_candidate::apply(
                &root,
                &boot,
                original.as_ref().ok_or("legacy native source absent")?,
                input,
            )
        })
        .transpose()?;
    for path in [
        "usr/bin/droidloomctl",
        "usr/bin/droidloom-wayland",
        "usr/bin/droidloom-applications",
        "usr/bin/droidloom-doctor",
    ] {
        let (parent, name) = fs::absolute_parent(&fs::absolute_string(&root.join(path))?)?;
        let s = rustix::fs::statat(
            &parent,
            name.as_str(),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )?;
        ensure(
            rustix::fs::FileType::from_raw_mode(s.st_mode) == rustix::fs::FileType::RegularFile
                && s.st_nlink == 1
                && s.st_uid == 0
                && s.st_mode & 0o7777 == 0o755,
            "normal host release lacks a complete public desktop executable",
        )?;
    }
    let android =
        crate::boot_release::install_android(&root, &boot, &plan.android, &plan.host_manifest)?;
    let public_apks = plan
        .public_apks
        .as_ref()
        .map(|input| {
            crate::boot_public_apks::install(
                &root,
                &boot,
                input,
                !plan.android.calibrate && plan.android.persistent_data.is_none(),
            )
        })
        .transpose()?;
    // Qualification traces belong to the fresh guest user-manager environment.
    // Keep the exported production desktop unit unchanged and without drop-ins.
    // Calibration has no desktop qualification and leaves tracing disabled.
    let presenter_trace_environment = if plan.android.calibrate {
        None
    } else {
        let directory = "/etc/systemd/system/user@1000.service.d";
        boot_files::ensure_dir(&root, directory, 0o755)?;
        let path = boot_files::guest_path(
            &root,
            "/etc/systemd/system/user@1000.service.d/99-droidloom-qualification-traces.conf",
        )?;
        boot_files::write_new(
            &path,
            b"# Fresh qualification guest only.\n[Service]\nEnvironment=DROIDLOOM_INPUT_TRACE=1 DROIDLOOM_FRAME_TRACE=1\n",
            0o644,
        )?;
        Some(boot_files::pin_file(&path)?)
    };
    let unit = "droidloom-production-desktop.service";
    let installed = root.join(format!("usr/lib/systemd/user/{unit}"));
    if std::fs::symlink_metadata(&installed)
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        let template = root.join(format!("usr/share/droidloom/production/{unit}"));
        let pin = boot_files::pin_file(&template)?;
        boot_files::ensure_dir(&root, "/usr/lib/systemd/user", 0o755)?;
        boot_files::copy_pin(&pin, &installed, 0o644)?;
    }
    let desktop_unit = boot_files::pin_file(&installed)?;
    let desktop_enable = boot_files::run_logged(
        &boot,
        "enable-production-desktop",
        "/usr/bin/systemctl",
        &[
            "--root".into(),
            root.to_string_lossy().into(),
            "--global".into(),
            "enable".into(),
            unit.into(),
        ],
        30,
    )?;
    let desktop_wants =
        "/etc/systemd/user/graphical-session.target.wants/droidloom-production-desktop.service";
    let tree = fs::Tree::open(&fs::absolute_string(&root)?, 0)?;
    let (desktop_link, desktop_target) = tree.read_link(desktop_wants)?;
    ensure(
        desktop_link.uid == 0
            && desktop_link.gid == 0
            && crate::paths::normalize_link(desktop_wants, &desktop_target)?
                == "/usr/lib/systemd/user/droidloom-production-desktop.service"
            && boot_files::pin_file(&installed)?.sha256 == desktop_unit.sha256,
        "stock global enable did not retain the admitted desktop unit and target link",
    )?;
    let audio_name = "droidloom-production-audio.service";
    let audio_installed = root.join(format!("usr/lib/systemd/user/{audio_name}"));
    let audio_unit = boot_files::pin_file(&audio_installed)?;
    ensure(
        boot_files::read_pin(&audio_unit, 65536)?
            == include_bytes!("../../../packaging/systemd/user/droidloom-production-audio.service"),
        "current normal guest requires the fixed audio unit and profile",
    )?;
    let audio_enable = boot_files::run_logged(
        &boot, "enable-production-audio", "/usr/bin/systemctl",
        &["--root".into(), root.to_string_lossy().into(), "--global".into(),
          "enable".into(), audio_name.into()], 30,
    )?;
    let audio_wants =
        "/etc/systemd/user/graphical-session.target.wants/droidloom-production-audio.service";
    let (audio_link, audio_target) = tree.read_link(audio_wants)?;
    ensure(
        audio_link.uid == 0 && audio_link.gid == 0
            && crate::paths::normalize_link(audio_wants, &audio_target)?
                == "/usr/lib/systemd/user/droidloom-production-audio.service"
            && boot_files::pin_file(&audio_installed)?.sha256 == audio_unit.sha256,
        "stock global enable did not retain the admitted audio unit and target link",
    )?;
    let journal_gid = native["native_initialization"]["accounts"]["groups"]["systemd-journal"]
        .as_u64()
        .ok_or("native journal group missing")?;
    persistent_journal(&root, &boot, u32::try_from(journal_gid)?)?;
    board_devices(&root)?;
    let kernel = boot.join("vmlinuz");
    boot_files::copy_pin(&plan.kernel, &kernel, 0o400)?;
    let initrd =
        crate::boot_runtime::build_initrd(&root, &boot, &plan.base_initrd, &plan.initrd_tools)?;
    let query_runtime = android["fixed_query_inputs"]["runtime_manifest_sha256"].as_str();
    let labels = crate::boot_runtime::label_root(&root, &boot, &plan.label_tools, query_runtime)?;
    let uuid = native["root_filesystem_uuid"]
        .as_str()
        .ok_or("native root UUID absent")?;
    let disk = crate::boot_runtime::make_root_image(
        &root,
        &boot,
        uuid,
        plan.root_image_gib,
        &labels,
        public_apks.as_ref(),
        complete.as_ref().map(|(pin, _)| pin),
    )?;
    let result = serde_json::json!({"schema":"droidloom.full-ubuntu-boot-prepared.v1",
        "input_sha256":expected,"native_receipt":plan.native_receipt,"work_directory":work,
        "boot_directory":boot,"root_filesystem_uuid":uuid,"target_kernel_release":release,
        "kernel":boot_files::pin_file(&kernel)?,"initrd":initrd,"root_image":disk,
        "kernel_admission":kernel_report,"host_release":host,"android_release":android,
        "public_apk_import":public_apks,
        "libselinux_candidate":candidate,
        "complete_native_package_admission":complete.as_ref().map(|(pin,_)|
            serde_json::json!({"manifest":pin,"normal_native_packages":native["normal_native_packages"]})) ,
        "libapparmor_candidate":apparmor_candidate,
        "qualification_presenter_trace_environment":presenter_trace_environment,
        "gdm_candidate":gdm_candidate,
        "desktop_enable":{"command":desktop_enable,"unit":desktop_unit,
            "wants_path":desktop_wants,"target":desktop_target,"identity":desktop_link},
        "audio_enable":{"command":audio_enable,"unit":audio_unit,
            "wants_path":audio_wants,"target":audio_target,"identity":audio_link},
        "labels":boot_files::pin_file(&boot.join("ROOT-LABELS.json"))?,
        "boot_phase":boot_phase,
        "calibration_requested":plan.android.calibrate,"guest_qualified":false,"production_ready":false});
    let path = boot.join("BOOT-PREPARED.json");
    let sha = fs::write_json(&fs::absolute_string(&path)?, &result, 0)?;
    println!(
        "{}",
        serde_json::json!({"receipt":path,"sha256":sha,"boot_phase":boot_phase,
            "guest_qualified":false,"production_ready":false})
    );
    Ok(())
}

fn persistent_journal(root: &Path, work: &Path, gid: u32) -> Result<serde_json::Value> {
    ensure(
        gid > 0 && gid < 1000,
        "journal group must be the admitted native service group",
    )?;
    let log_path = root.join("var/log");
    let (var, log_name) = fs::absolute_parent(&fs::absolute_string(&log_path)?)?;
    match rustix::fs::mkdirat(
        &var,
        log_name.as_str(),
        rustix::fs::Mode::from_raw_mode(0o755),
    ) {
        Ok(()) => (),
        Err(e) if e == rustix::io::Errno::EXIST => (),
        Err(e) => return Err(e.into()),
    }
    let logs = std::fs::File::from(rustix::fs::openat(
        &var,
        log_name.as_str(),
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    let before = fs::stat(&logs)?;
    ensure(
        before.uid == 0 && before.mode & 0o002 == 0,
        "native log directory is untrusted or world writable",
    )?;
    match rustix::fs::mkdirat(&logs, "journal", rustix::fs::Mode::from_raw_mode(0o700)) {
        Ok(()) => (),
        Err(e) if e == rustix::io::Errno::EXIST => (),
        Err(e) => return Err(e.into()),
    }
    let journal = std::fs::File::from(rustix::fs::openat(
        &logs,
        "journal",
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    ensure(
        fs::stat(&journal)?.uid == 0,
        "native journal directory has an unexpected owner",
    )?;
    let mut listing = rustix::fs::Dir::read_from(&journal)?;
    for entry in &mut listing {
        let entry = entry?;
        let name = entry.file_name().to_str()?;
        ensure(
            name == "." || name == "..",
            "fresh fixture unexpectedly contains previous native journals",
        )?;
    }
    rustix::fs::fchown(
        &journal,
        Some(rustix::process::Uid::from_raw(0)),
        Some(rustix::process::Gid::from_raw(gid)),
    )?;
    rustix::fs::fchmod(&journal, rustix::fs::Mode::from_raw_mode(0o2755))?;
    rustix::fs::fsync(&journal)?;
    boot_files::ensure_dir(root, "/etc/systemd/journald.conf.d", 0o755)?;
    let config = root.join("etc/systemd/journald.conf.d/99-droidloom-qualification.conf");
    boot_files::write_new(&config,b"[Journal]\nStorage=persistent\nSyncIntervalSec=1s\nSystemMaxUse=256M\nRuntimeMaxUse=64M\n",0o644)?;
    let result = serde_json::json!({"configuration":boot_files::pin_file(&config)?,
        "journal_directory":fs::stat(&journal)?,"original_journald_unit_modified":false,
        "fresh_journal_empty":true,"guest_qualified":false});
    fs::write_json(
        &fs::absolute_string(&work.join("JOURNAL-CONFIGURATION.json"))?,
        &result,
        0,
    )?;
    Ok(result)
}

#[cfg(test)]
mod boot_mode_tests {
    use super::*;
    use serde_json::{Value, json};

    fn pin() -> Value {
        json!({"path":"/unused-mode-test-input","bytes":1,"sha256":"a".repeat(64)})
    }

    fn plan(calibrate: bool) -> BootPlan {
        let mac: Value = if calibrate {
            Value::Null
        } else {
            [
                "contract.json",
                "manager-label.json",
                "policy.bin",
                "policy-export.bin",
                "derivation.json",
            ]
            .into_iter()
            .map(|name| (name.to_owned(), pin()))
            .collect()
        };
        serde_json::from_value(json!({
            "schema":"droidloom.full-ubuntu-boot-plan.v1",
            "native_receipt":pin(),"host_manifest":pin(),"host_archive":pin(),
            "kernel":pin(),"base_initrd":pin(),"replacement_kernel":null,
            "android":{"cohort":pin(),"runtime":pin(),"query_inputs":null,
                "device_manifest":pin(),"images":{},"device_bank":pin(),
                "cell_template":pin(),"persistent_data":null,
                "mac_release":mac,"calibrate":calibrate},
            "label_tools":{"setfiles":pin(),"matchpathcon":pin(),"producer_libsepol":pin()},
            "initrd_tools":{"package_name":"initramfs-tools-core","package_version":"test",
                "hook_functions":pin()},
            "libselinux_candidate":null,"libapparmor_candidate":null,"gdm_candidate":null,
            "root_image_gib":64,"public_apks":null
        }))
        .unwrap()
    }

    #[test]
    fn complete_boot_mode_admits_calibration_then_normal_material() {
        assert_eq!(
            admit_boot_mode(&plan(true), true).unwrap(),
            "mac_calibration"
        );
        assert_eq!(
            admit_boot_mode(&plan(false), true).unwrap(),
            "android_runtime"
        );
        // These are input phases only; this function issues no runtime witness.
    }

    #[test]
    fn complete_boot_mode_preserves_exclusive_mac_authority() {
        let mut missing = plan(false);
        missing.android.mac_release = None;
        assert!(admit_boot_mode(&missing, true).is_err());
        let mut both = plan(true);
        both.android.mac_release = plan(false).android.mac_release;
        assert!(admit_boot_mode(&both, true).is_err());
    }

    #[test]
    fn complete_boot_mode_keeps_calibration_free_of_apps_and_original_data() {
        let mut apps = plan(true);
        apps.public_apks = Some(serde_json::from_value(pin()).unwrap());
        assert!(admit_boot_mode(&apps, true).is_err());
        let mut data = plan(true);
        data.android.persistent_data = Some(crate::boot_release::WorkingDataInputs {
            receipt: serde_json::from_value(pin()).unwrap(),
            images: Default::default(),
        });
        assert!(admit_boot_mode(&data, true).is_err());
        let mut normal = plan(false);
        normal.public_apks = apps.public_apks;
        assert_eq!(admit_boot_mode(&normal, true).unwrap(), "android_runtime");
        normal.android.persistent_data = data.android.persistent_data;
        assert!(admit_boot_mode(&normal, true).is_err());
    }

    #[test]
    fn empty_meituan_mode_rejects_other_imports_and_prior_data_before_root_mutation() {
        let mut selected = plan(false);
        selected.android.empty_meituan_diagnostic = Some(crate::boot_empty_meituan::Inputs {
            official_apk: FilePin {
                path: "/unused-fixed-official.apk".into(),
                bytes: crate::empty_meituan_contract::APK_BYTES,
                sha256: crate::empty_meituan_contract::APK_SHA256.into(),
            },
        });
        assert_eq!(admit_boot_mode(&selected, true).unwrap(), "android_runtime");
        selected.public_apks = Some(serde_json::from_value(pin()).unwrap());
        assert!(admit_boot_mode(&selected, true).is_err());
        selected.public_apks = None;
        selected.android.persistent_data = Some(crate::boot_release::WorkingDataInputs {
            receipt: serde_json::from_value(pin()).unwrap(),
            images: Default::default(),
        });
        assert!(admit_boot_mode(&selected, true).is_err());
        selected.android.persistent_data = None;
        selected.android.calibrate = true;
        selected.android.mac_release = None;
        assert!(admit_boot_mode(&selected, true).is_err());
    }

    #[test]
    fn complete_boot_mode_rejects_each_native_overlay_in_both_phases() {
        let mut common = json!({
            "declaration":pin(),"package":pin(),"source_commit":pin(),"source_dsc":pin(),
            "source_debian_archive":pin(),"source_orig_archive":pin()
        });
        let apparmor = common.clone();
        common["source_orig_signature"] = pin();
        for (field, candidate) in [
            ("libselinux_candidate", common),
            ("libapparmor_candidate", apparmor),
            ("gdm_candidate", json!({"artifacts":{}})),
        ] {
            for calibrate in [true, false] {
                let mut value = serde_json::to_value(plan(calibrate)).unwrap();
                value[field] = candidate.clone();
                let input: BootPlan = serde_json::from_value(value).unwrap();
                assert!(admit_boot_mode(&input, true).is_err(), "{field}");
                assert!(admit_boot_mode(&input, false).is_ok(), "{field}");
            }
        }
    }
}
