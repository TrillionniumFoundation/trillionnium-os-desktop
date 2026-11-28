use super::*;
use droidloom_contracts::system_ext as contract;

#[path = "coherent_audio.rs"]
mod audio;

#[cfg(test)]
#[path = "coherent_readiness_tests.rs"]
mod tests;

const NAME: &str = contract::READINESS_FILE;
const BUILDER: &str = include_str!("official_readiness_image.py");
const RC: &[u8] =
    include_bytes!("../../../android/framework/droidloom-readiness/droidloom-readiness.rc");
const INPUT_RC: &[u8] =
    include_bytes!("../../../android/framework/droidloom-input-bridge/droidloom-input-bridge.rc");
const CAMERA_RC: &[u8] = include_bytes!(
    "../../../android/framework/droidloom-camera-producer/droidloom-camera-producer.rc"
);
const CAMERA_PROVIDER_RC: &[u8] = include_bytes!(
    "../../../android/framework/droidloom-camera-producer/droidloom-virtual-camera.rc"
);
const INPUT_WRAPPER: &[u8] =
    include_bytes!("../../../android/framework/droidloom-input-bridge/droidloom-input-bridge");

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstalledCamera {
    jar: FileRef,
    init_rc: FileRef,
    provider: FileRef,
    provider_init_rc: FileRef,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstalledFrontend {
    input_bridge_wrapper: FileRef,
    input_bridge_jar: FileRef,
    input_bridge_init_rc: FileRef,
    task_launcher: FileRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    camera: Option<InstalledCamera>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audio: Option<contract::AudioDeclaration>,
}

impl InstalledFrontend {
    fn read(install: &Path, product: &Path) -> Result<Self> {
        let value = Self {
            input_bridge_wrapper: pin(&install.join("bin/droidloom-input-bridge"), 4096)?,
            input_bridge_jar: pin(
                &install.join("framework/droidloom-input-bridge.jar"),
                8 * 1024 * 1024,
            )?,
            input_bridge_init_rc: pin(&install.join("etc/init/droidloom-input-bridge.rc"), 4096)?,
            task_launcher: pin(
                &install.join("bin/droidloom-task-launcher"),
                8 * 1024 * 1024,
            )?,
            // These are outputs of the same normal vendor build. The provider
            // retains its upstream target; only its immutable carrier path differs.
            audio: None,
            camera: Some(InstalledCamera {
                jar: pin(
                    &install.join("framework/droidloom-camera-producer.jar"),
                    8 * 1024 * 1024,
                )?,
                init_rc: pin(&install.join("etc/init/droidloom-camera-producer.rc"), 4096)?,
                provider: pin(&product.join("system/bin/virtual_camera"), 8 * 1024 * 1024)?,
                provider_init_rc: pin(&install.join("etc/init/droidloom-virtual-camera.rc"), 4096)?,
            }),
        };
        value.digests()?;
        if bound_body(&value.input_bridge_wrapper, 4096)? != INPUT_WRAPPER
            || bound_body(&value.input_bridge_init_rc, 4096)? != INPUT_RC
        {
            return fail(
                "the installed frontend wrapper or init script differs from the normal product",
            );
        }
        let camera = value
            .camera
            .as_ref()
            .ok_or("normal camera outputs missing")?;
        if bound_body(&camera.init_rc, 4096)? != CAMERA_RC
            || bound_body(&camera.provider_init_rc, 4096)? != CAMERA_PROVIDER_RC
        {
            return fail("installed camera init scripts differ from the fixed normal product");
        }
        Ok(value)
    }

    fn entries(&self) -> Vec<(&str, &FileRef, u64)> {
        let mut entries = vec![
            ("input_bridge_wrapper", &self.input_bridge_wrapper, 4096),
            ("input_bridge_jar", &self.input_bridge_jar, 8 * 1024 * 1024),
            ("input_bridge_init_rc", &self.input_bridge_init_rc, 4096),
            ("task_launcher", &self.task_launcher, 8 * 1024 * 1024),
        ];
        if let Some(camera) = &self.camera {
            entries.extend([
                ("camera_jar", &camera.jar, 8 * 1024 * 1024),
                ("camera_init_rc", &camera.init_rc, 4096),
                ("camera_provider", &camera.provider, 8 * 1024 * 1024),
                ("camera_provider_init_rc", &camera.provider_init_rc, 4096),
            ]);
        }
        entries
    }

    fn digests(&self) -> Result<contract::FrontendDeclaration> {
        if self
            .entries()
            .iter()
            .any(|(_, file, limit)| file.bytes == 0 || file.bytes > *limit)
        {
            return fail("invalid normal installed frontend member size");
        }
        let value = contract::FrontendDeclaration {
            input_bridge_wrapper_sha256: self.input_bridge_wrapper.sha256.clone(),
            input_bridge_jar_sha256: self.input_bridge_jar.sha256.clone(),
            input_bridge_init_rc_sha256: self.input_bridge_init_rc.sha256.clone(),
            task_launcher_sha256: self.task_launcher.sha256.clone(),
            camera: self
                .camera
                .as_ref()
                .map(|camera| contract::CameraDeclaration {
                    jar_sha256: camera.jar.sha256.clone(),
                    init_rc_sha256: camera.init_rc.sha256.clone(),
                    provider_sha256: camera.provider.sha256.clone(),
                    provider_init_rc_sha256: camera.provider_init_rc.sha256.clone(),
                }),
            audio: self.audio.clone(),
        };
        if !value.valid() {
            return fail("invalid normal installed frontend member digest");
        }
        Ok(value)
    }

    fn current_digests(&self) -> Result<contract::FrontendDeclaration> {
        let value = self.digests()?;
        if value.audio.is_none() {
            return fail("normal readiness requires selected audio from the same actual vendor");
        }
        Ok(value)
    }

    fn paths(&self) -> BTreeMap<&str, &Path> {
        self.entries()
            .into_iter()
            .map(|(name, file, _)| (name, file.path.as_path()))
            .collect()
    }

    fn recheck(&self) -> Result<()> {
        for (_, file, limit) in self.entries() {
            recheck(file, limit)?;
        }
        Ok(())
    }
}

fn verifier_inputs(rc: &str, frontend: &contract::FrontendDeclaration) -> Vec<String> {
    let mut values = vec![rc.to_owned(), frontend.input_bridge_init_rc_sha256.clone()];
    if let Some(camera) = &frontend.camera {
        values.extend([
            camera.init_rc_sha256.clone(),
            camera.provider_init_rc_sha256.clone(),
        ]);
    }
    if let Some(audio) = &frontend.audio {
        values.push(audio.init_rc_sha256.clone());
    }
    values
}

fn receipt_parents(
    system: &str,
    elf: &str,
    rc: &str,
    frontend: &contract::FrontendDeclaration,
) -> Result<Value> {
    if !frontend.valid() {
        return fail("incomplete selected normal frontend digests");
    }
    // The fourth filesystem carries the eight input/camera members. Audio is
    // independently read from the selected vendor APEX; it is never smuggled
    // into the carrier builder's exact member set or accepted from JSON paths.
    let mut carrier = frontend.clone();
    carrier.audio = None;
    let mut parents = json!({"system":system,"elf":elf,"rc":rc,"frontend":carrier});
    if let Some(digest) = contract::shutdown_property_for_rc(rc) {
        parents["shutdown_property_contexts"] = json!(digest);
    } else if rc != contract::OBSERVER_ONLY_RC_SHA256 {
        return fail("unsupported normal system_ext init script");
    }
    Ok(parents)
}

pub(crate) fn build(
    system: &Path,
    product: &Path,
    vendor_build: &Path,
    output: &Path,
) -> Result<Value> {
    let _scope = resources::Scope::writing(output, 32 * 1024 * 1024)?;
    let system = pin(system, MAX_IMAGE)?;
    let mut candidates = BTreeSet::new();
    for relative in ["system_ext", "system/system_ext"] {
        let dir = product.join(relative);
        if dir.join("bin/droidloom-readiness").is_file() {
            let location = dir.canonicalize()?;
            if !location.starts_with(product) {
                return fail("readiness install escaped its product");
            }
            candidates.insert(location);
        }
    }
    if candidates.len() != 1 {
        return fail("expected one system_ext installation of the normal readiness service");
    }
    let install = candidates
        .into_iter()
        .next()
        .expect("one checked candidate");
    let elf = pin(&install.join("bin/droidloom-readiness"), 8 * 1024 * 1024)?;
    let rc = pin(&install.join("etc/init/droidloom-readiness.rc"), 4096)?;
    if bound_body(&rc, 4096)? != RC {
        return fail("the installed readiness init script differs from the normal product");
    }
    let selected_audio = audio::Selected::from_product(product, vendor_build, output)?;
    let mut frontend = InstalledFrontend::read(&install, product)?;
    frontend.audio = Some(selected_audio.declaration()?);
    let frontend_digests = frontend.current_digests()?;
    let host = vendor_build.join("host/linux-x86/bin");
    let host_tool = |name: &str| -> Result<FileRef> {
        let path = host.join(name).canonicalize()?;
        if !path.starts_with(vendor_build) {
            return fail("Android readiness build tool outside its normal output");
        }
        pin(&path, 256 * 1024 * 1024)
    };
    let verifier = host_tool("host_init_verifier")?;
    checked_tool(&verifier, Command::new(&verifier.path).arg(&rc.path))?;
    checked_tool(
        &verifier,
        Command::new(&verifier.path).arg(&frontend.input_bridge_init_rc.path),
    )?;
    let camera = frontend
        .camera
        .as_ref()
        .ok_or("normal camera outputs missing")?;
    for input in [&camera.init_rc, &camera.provider_init_rc] {
        checked_tool(&verifier, Command::new(&verifier.path).arg(&input.path))?;
    }
    checked_tool(
        &verifier,
        Command::new(&verifier.path).arg(selected_audio.init_rc()),
    )?;
    let tools = BTreeMap::from([
        ("debugfs", reader_tool("debugfs")?),
        ("e2fsck", reader_tool("e2fsck")?),
        ("mke2fs", host_tool("mke2fs")?),
    ]);
    let tool_paths: BTreeMap<_, _> = tools.iter().map(|(k, v)| (k, &v.path)).collect();
    let temp = tempfile::Builder::new()
        .prefix("build-readiness-")
        .tempdir_in(output)?;
    let work = temp.path();
    let image = work.join(NAME);
    let config = json!({"system":system.path,"elf":elf.path,"rc":rc.path,"output":image,
        "frontend":frontend.paths(),
        "sha256":receipt_parents(&system.sha256, &elf.sha256, &rc.sha256, &frontend_digests)?,"tools":tool_paths});
    write(&work.join("inputs.json"), serde_json::to_vec(&config)?)?;
    let python = reader_tool("python3")?;
    let record = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(work.join("readback.json"))?;
    checked_tool(
        &python,
        Command::new(&python.path)
            .args(["-I", "-c", BUILDER, "inputs.json"])
            .current_dir(work)
            .stdout(Stdio::from(record)),
    )?;
    let (_, readback) = read_json(&work.join("readback.json"))?;
    let artifact = pin(&image, 16 * 1024 * 1024)?;
    if readback["sha256"].as_str() != Some(artifact.sha256.as_str())
        || readback["bytes"].as_u64() != Some(artifact.bytes)
    {
        return fail("readiness carrier readback differs from its complete ext4 bytes");
    }
    for tool in tools.values() {
        recheck(tool, 256 * 1024 * 1024)?;
    }
    recheck(&system, MAX_IMAGE)?;
    recheck(&elf, 8 * 1024 * 1024)?;
    recheck(&rc, 4096)?;
    frontend.recheck()?;
    let audio_readback = selected_audio.proof()?;
    recheck(&verifier, 256 * 1024 * 1024)?;
    fs::hard_link(&artifact.path, output.join(NAME))?;
    File::open(output)?.sync_all()?;
    Ok(
        json!({"file":NAME,"bytes":artifact.bytes,"sha256":artifact.sha256,
        "source_system_sha256":system.sha256,"installed_elf":elf,"installed_rc":rc,
        "installed_frontend":frontend,"selected_audio_readback":audio_readback,
        "mount_subtrees": contract::READINESS_TARGETS,
        "host_init_verifier_inputs":verifier_inputs(&rc.sha256, &frontend_digests),
        "readback":readback,"host_init_verifier":verifier,"production_signed":false}),
    )
}

pub(super) struct Checked {
    pub(super) image: FileRef,
    pub(super) declaration: contract::ReadinessDeclaration,
}

/// Check a completed normal component directly against the selected whole GSI,
/// the normal Soong installation digests, and the contents and labels of the
/// fourth filesystem. No paths from the recorded builder are reopened here.
pub(super) fn verify_retained(
    system: &FileRef,
    vendor: &FileRef,
    library: &FileRef,
    image: FileRef,
    normal: &Value,
    workspace: &Path,
) -> Result<Checked> {
    let installed = |name: &str, limit: u64| -> Result<&str> {
        let entry = &normal[name];
        if !entry["bytes"].as_u64().is_some_and(|n| n > 0 && n <= limit) {
            return fail("invalid normal installed observer member size");
        }
        entry["sha256"]
            .as_str()
            .ok_or_else(|| "missing normal observer member digest".into())
    };
    let elf_sha = installed("installed_elf", 8 * 1024 * 1024)?;
    let rc_sha = installed("installed_rc", 4096)?;
    let frontend: InstalledFrontend = serde_json::from_value(normal["installed_frontend"].clone())?;
    let frontend_digests = frontend.current_digests()?;
    if normal["file"] != NAME
        || normal["bytes"].as_u64() != Some(image.bytes)
        || normal["sha256"].as_str() != Some(&image.sha256)
        || normal["source_system_sha256"].as_str() != Some(&system.sha256)
        || normal["mount_subtrees"] != json!(contract::READINESS_TARGETS)
        || normal["readback"]["parents"]
            != receipt_parents(&system.sha256, elf_sha, rc_sha, &frontend_digests)?
        || normal["host_init_verifier_inputs"] != json!(verifier_inputs(rc_sha, &frontend_digests))
        || !normal["host_init_verifier"]["bytes"]
            .as_u64()
            .is_some_and(|n| n > 0)
    {
        return fail(
            "the normal readiness receipt does not bind these installed members and source",
        );
    }
    let (checked, members) = verify_members(
        system,
        vendor,
        library,
        image,
        elf_sha,
        rc_sha,
        &frontend_digests,
        workspace,
    )?;
    if members != normal["readback"]["members"] {
        return fail("fourth filesystem contents differ from the normal build");
    }
    Ok(checked)
}

/// Compare all three complete subtrees to the original GSI and the normal installed additions.
pub(super) fn verify_members(
    system: &FileRef,
    vendor: &FileRef,
    library: &FileRef,
    image: FileRef,
    elf_sha: &str,
    rc_sha: &str,
    frontend: &contract::FrontendDeclaration,
    workspace: &Path,
) -> Result<(Checked, Value)> {
    // None remains readable only at this explicit historical comparison layer.
    // The normal build and normal retained-release entry require Some above.
    let selected_audio = frontend
        .audio
        .as_ref()
        .map(|expected| audio::Selected::verify(vendor, expected, workspace))
        .transpose()?;
    let decl = contract::ReadinessDeclaration {
        file: NAME.to_owned(),
        bytes: image.bytes,
        sha256: image.sha256.clone(),
        targets: contract::READINESS_TARGETS.map(str::to_owned),
        source_system_sha256: system.sha256.clone(),
        source_vendor_sha256: vendor.sha256.clone(),
        source_system_ext_lib64_sha256: library.sha256.clone(),
        observer_sha256: elf_sha.to_owned(),
        init_rc_sha256: rc_sha.to_owned(),
        frontend: frontend.clone(),
        shutdown_property_contexts_sha256: contract::shutdown_property_for_rc(rc_sha)
            .map(str::to_owned),
    };
    let temp = tempfile::Builder::new()
        .prefix("verify-system-readiness-")
        .tempdir_in(workspace)?;
    let cwd = temp.path();
    let python = reader_tool("python3")?;
    let debug = reader_tool("debugfs")?;
    let fsck = reader_tool("e2fsck")?;
    let inputs = json!({"system":system.path,"existing_image":image.path,
        "sha256":receipt_parents(&system.sha256, elf_sha, rc_sha, frontend)?,
        "tools":{"debugfs":debug.path,"e2fsck":fsck.path}});
    write(&cwd.join("inputs.json"), serde_json::to_vec(&inputs)?)?;
    let log = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(cwd.join("readback.json"))?;
    checked_tool(
        &python,
        Command::new(&python.path)
            .args(["-I", "-c", BUILDER, "inputs.json"])
            .current_dir(cwd)
            .stdout(Stdio::from(log)),
    )?;
    let (_, actual) = read_json(&cwd.join("readback.json"))?;
    if actual["sha256"].as_str() != Some(&image.sha256)
        || actual["bytes"].as_u64() != Some(image.bytes)
    {
        return fail("fourth image members differ from the normal build and the original GSI");
    }
    for tool in [&debug, &fsck] {
        recheck(tool, 256 * 1024 * 1024)?;
    }
    if let Some(audio) = &selected_audio {
        audio.revalidate()?;
    }
    for input in [system, vendor, library, &image] {
        recheck(input, MAX_IMAGE)?;
    }
    Ok((
        Checked {
            image,
            declaration: decl,
        },
        actual["members"].clone(),
    ))
}
