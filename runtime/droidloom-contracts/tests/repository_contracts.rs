//! Consistency checks for checked-in, language-neutral contracts.

use std::fs;
use std::path::{Path, PathBuf};

use droidloom_contracts::{
    PINNED_AOSP_COMMIT, PINNED_AOSP_TAG, PINNED_MESA_SHA256, PINNED_MESA_VERSION,
};
use serde_json::Value;
use std::collections::BTreeSet;

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn checked_in_json_contracts_are_well_formed() {
    let root = repository_root();
    for relative in [
        "android/manifest/source-lock.json",
        "android/manifest/source-lock-x86_64.json",
        "android/manifest/m2-sparse-source-lock.json",
        "protocol/schemas/image-manifest-v1.schema.json",
        "protocol/schemas/doctor-report-v1.schema.json",
        "docs/examples/cell-spec-u1000.json",
        "android/hardware/composer/aidl-lock.json",
        "android/hardware/composer/service-contract.json",
        "android/device/droidloom-arm64-product.json",
        "android/device/droidloom-x86_64-product.json",
    ] {
        let value = json(&root.join(relative));
        assert!(value.is_object(), "{relative} must contain a JSON object");
    }
}

#[test]
fn rust_and_source_lock_pins_match() {
    let root = repository_root();
    let lock = json(&root.join("android/manifest/source-lock.json"));
    assert_eq!(lock["aosp"]["tag"], PINNED_AOSP_TAG);
    assert_eq!(lock["aosp"]["commit"], PINNED_AOSP_COMMIT);
    assert_eq!(lock["mesa"]["version"], PINNED_MESA_VERSION);
    assert_eq!(lock["mesa"]["sha256"], PINNED_MESA_SHA256);
    assert_eq!(
        lock["aosp_ci_base"]["framework_res"]["path"],
        "system/framework/framework-res.apk"
    );
    assert_eq!(
        lock["aosp_ci_base"]["framework_res"]["sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );

    let x86 = json(&root.join("android/manifest/source-lock-x86_64.json"));
    assert_eq!(x86["architecture"], "x86_64");
    assert_eq!(x86["aosp"]["tag"], PINNED_AOSP_TAG);
    assert_eq!(x86["aosp"]["commit"], PINNED_AOSP_COMMIT);
    assert_eq!(x86["mesa"]["version"], PINNED_MESA_VERSION);
    assert_eq!(x86["mesa"]["sha256"], PINNED_MESA_SHA256);
    assert_eq!(x86["aosp_ci_base"]["cpu_abi"], "x86_64");
    assert_eq!(
        x86["aosp_ci_base"]["framework_res"],
        lock["aosp_ci_base"]["framework_res"]
    );
}

#[test]
fn sparse_aosp_lock_is_exact_and_bounded() {
    let lock = json(&repository_root().join("android/manifest/m2-sparse-source-lock.json"));
    assert_eq!(lock["policy"]["allow_unrestricted_repo_sync"], false);
    assert_eq!(lock["policy"]["require_exact_commits"], true);

    let projects = lock["projects"].as_array().unwrap();
    assert!(!projects.is_empty());
    let mut paths = BTreeSet::new();
    let mut names = BTreeSet::new();
    for project in projects {
        let path = project["path"].as_str().unwrap();
        let name = project["name"].as_str().unwrap();
        let commit = project["commit"].as_str().unwrap();
        assert!(
            !path.starts_with('/') && !path.split('/').any(|part| part.is_empty() || part == ".."),
            "invalid sparse project path {path}"
        );
        assert!(
            name.starts_with("platform/")
                || name.starts_with("kernel/")
                || name.starts_with("toolchain/")
                || name == "tools/platform-compat",
            "project {name} is outside the bounded official namespaces"
        );
        assert!(
            commit.len() == 40 && commit.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "project {path} must use an exact commit"
        );
        assert!(paths.insert(path), "duplicate sparse path {path}");
        assert!(names.insert(name), "duplicate sparse project {name}");
    }
}

#[test]
fn android_graphics_abi_lock_comes_from_the_sparse_source_commit() {
    let root = repository_root();
    let sparse = json(&root.join("android/manifest/m2-sparse-source-lock.json"));
    let aidl = json(&root.join("android/hardware/composer/aidl-lock.json"));
    let hardware_interfaces = sparse["projects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|project| project["name"] == "platform/hardware/interfaces")
        .unwrap();
    assert_eq!(aidl["source"]["commit"], hardware_interfaces["commit"]);
    assert_eq!(aidl["composer"]["version"], 5);
    assert_eq!(aidl["composer"]["backend"], "rust");
    assert_eq!(aidl["allocator"]["version"], 3);
    for hash in [&aidl["composer"]["hash"], &aidl["allocator"]["hash"]] {
        let hash = hash.as_str().unwrap();
        assert!(
            hash.len() == 40 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "frozen AIDL hashes must be exact SHA-1 values"
        );
    }
}

#[test]
fn android_tasks_are_native_windows_not_one_emulator_window() {
    let contract = json(&repository_root().join("android/hardware/composer/service-contract.json"));
    assert_eq!(
        contract["composition"]["display_model"],
        "one_host_managed_android_logical_display_per_top_level_task"
    );
    assert_eq!(
        contract["composition"]["combined_android_desktop_window"],
        false
    );
    assert_eq!(contract["composition"]["maximum_task_displays"], 4096);
}

#[test]
fn host_presentation_is_ordinary_wayland_without_plugin_artifacts() {
    let root = repository_root();
    let workspace = fs::read_to_string(root.join("Cargo.toml")).expect("read workspace manifest");
    assert!(workspace.contains("graphics/droidloom-wayland"));
    assert!(!workspace.contains("graphics/droidloom-denial-plugin"));
    assert!(!root.join("graphics/droidloom-denial-plugin").exists());
    assert!(
        !root
            .join("packaging/systemd/denial.service.d/50-droidloom-native-app-plugin.conf")
            .exists()
    );

    let presenter = fs::read_to_string(root.join("graphics/droidloom-wayland/src/main.rs"))
        .expect("read Wayland presenter");
    for required in [
        "create_window",
        "set_app_id",
        "get_default_feedback",
        "set_acquire_point",
        "set_release_point",
        "KeyboardHandler",
        "PointerHandler",
        "TouchHandler",
    ] {
        assert!(
            presenter.contains(required),
            "Wayland presenter is missing {required}"
        );
    }

    let service = fs::read_to_string(root.join("packaging/systemd/user/droidloom.service"))
        .expect("read user service");
    assert!(service.contains("Type=notify"));
    assert!(service.contains("ExecStart=/usr/bin/droidloom-wayland"));
    assert!(service.contains("ExecStartPost=/usr/bin/droidloomctl start"));
    assert!(service.contains("ExecStopPost=/usr/bin/droidloomctl stop"));
    assert!(service.contains("Wants=droidloom-applications.service"));

    let catalog_service =
        fs::read_to_string(root.join("packaging/systemd/user/droidloom-applications.service"))
            .expect("read application catalog service");
    assert!(catalog_service.contains("ExecStart=/usr/bin/droidloom-applications"));

    let catalog = fs::read_to_string(root.join("runtime/droidloom-applications/src/lib.rs"))
        .expect("read XDG application catalog");
    assert!(catalog.contains("/usr/bin/droidloomctl launch"));
    assert!(!catalog.contains("/usr/bin/droidloomctl start"));

    let android_catalog = fs::read_to_string(root.join(
        "android/framework/droidloom-input-bridge/src/com/android/droidloom/catalog/ApplicationCatalog.java",
    ))
    .expect("read Android application catalog adapter");
    assert!(android_catalog.contains("Intent.CATEGORY_LAUNCHER"));
    assert!(android_catalog.contains("queryIntentActivities"));
    assert!(android_catalog.contains("Bitmap.CompressFormat.PNG"));
}


#[test]
fn shared_kernel_vintf_reports_the_real_kernel_policy_version() {
    let root = repository_root();
    let matrix =
        fs::read_to_string(root.join("android/vintf-compat/compatibility_matrix.device.xml"))
            .expect("read shared-kernel VINTF matrix");
    assert!(matrix.contains("<kernel-sepolicy-version>0</kernel-sepolicy-version>"));

    let spec = json(&root.join("packaging/cell-spec-x86_64-u1000.json"));
    let overrides = spec["android_file_overrides"].as_array().unwrap();
    assert!(overrides.iter().any(|entry| {
        entry["source"] == "/usr/lib/droidloom/current/compat/vintf/compatibility_matrix.device.xml"
            && entry["target"] == "/system/etc/vintf/compatibility_matrix.device.xml"
    }));
}

// Blueprint modules in this file end at an unindented closing brace. Restrict
// checks to one named module so a property on another module cannot satisfy it.
fn android_build_module<'a>(source: &'a str, kind: &str, name: &str) -> Result<&'a str, String> {
    let name_field = format!("name: \"{name}\",");
    let modules: Vec<_> = source
        .split("\n}\n")
        .filter(|module| module.lines().any(|line| line.trim() == name_field))
        .collect();
    match modules.as_slice() {
        [module] if module.lines().any(|line| line == format!("{kind} {{")) => Ok(*module),
        _ => Err(format!("expected one {kind} module named {name}")),
    }
}

fn android_partition_contract(source: &str) -> Result<(), String> {
    // HALs stay vendor-only. Protocol libraries shared with framework clients
    // need both core and vendor variants; framework clients belong to system_ext.
    let groups: [(&str, &[&str], &str); 8] = [
        (
            "rust_library",
            &[
                "libdroidloom_input_protocol",
                "libdroidloom_syncobj",
                "libdroidloom_surface_bridge",
                "libdroidloom_composer",
                "libdroidloom_minigbm",
                "libdroidloom_composer_aidl",
            ],
            "vendor",
        ),
        (
            "rust_binary",
            &[
                "android.hardware.graphics.composer3-service.droidloom",
                "droidloom-lmkd-compat",
                "droidloom-classpath-wrapper",
            ],
            "vendor",
        ),
        ("rust_test", &["droidloom-composer-aidl-tests"], "vendor"),
        (
            "rust_library",
            &[
                "libdroidloom_transport",
                "libdroidloom_denial_protocol",
                "libdroidloom_denial_ipc",
                "libdroidloom_task_control",
                "libdroidloom_cpu_placement",
            ],
            "vendor_available",
        ),
        (
            "rust_library",
            &["libdroidloom_task_launcher"],
            "system_ext_specific",
        ),
        (
            "rust_binary",
            &["droidloom-task-launcher"],
            "system_ext_specific",
        ),
        (
            "java_binary",
            &["droidloom-input-bridge"],
            "system_ext_specific",
        ),
        ("android_app", &["DroidloomSystemUI"], "system_ext_specific"),
    ];
    for (kind, names, partition) in groups {
        for name in names {
            let module = android_build_module(source, kind, name)?;
            for field in [
                "vendor",
                "vendor_available",
                "system_ext_specific",
                "product_specific",
                "device_specific",
                "soc_specific",
            ] {
                let prefix = format!("    {field}:");
                let values: Vec<_> = module
                    .lines()
                    .filter_map(|line| line.strip_prefix(&prefix))
                    .map(|value| {
                        value
                            .split("//")
                            .next()
                            .unwrap()
                            .trim()
                            .trim_end_matches(',')
                            .trim()
                    })
                    .collect();
                if values.len() > 1
                    || values
                        .iter()
                        .any(|value| !["true", "false"].contains(value))
                    || (values.first() == Some(&"true")) != (field == partition)
                {
                    return Err(format!("{name} must use {partition}; invalid {field}"));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn android_vendor_build_uses_the_safe_rust_composer_core() {
    let android_bp =
        fs::read_to_string(repository_root().join("Android.bp")).expect("read Android.bp");
    android_partition_contract(&android_bp).expect("Android module partition contract");
    for (name, path) in [
        (
            "libdroidloom_composer",
            "graphics/droidloom-composer/src/lib.rs",
        ),
        (
            "libdroidloom_minigbm",
            "graphics/droidloom-minigbm/src/lib.rs",
        ),
        (
            "libdroidloom_composer_aidl",
            "graphics/droidloom-composer-aidl/src/lib.rs",
        ),
        (
            "libdroidloom_denial_protocol",
            "graphics/droidloom-denial-protocol/src/lib.rs",
        ),
        (
            "libdroidloom_denial_ipc",
            "graphics/droidloom-denial-ipc/src/lib.rs",
        ),
    ] {
        let module = android_build_module(&android_bp, "rust_library", name).unwrap();
        assert!(
            module
                .lines()
                .any(|line| line.trim() == format!("crate_root: \"{path}\",")),
            "{name} lost its safe core or audited adapter"
        );
    }
    for (kind, name) in [
        (
            "rust_binary",
            "android.hardware.graphics.composer3-service.droidloom",
        ),
        ("rust_library", "libdroidloom_composer_aidl"),
    ] {
        let module = android_build_module(&android_bp, kind, name).unwrap();
        let libraries = module
            .split_once("    rustlibs: [")
            .expect("Rust dependencies")
            .1
            .split_once(']')
            .expect("complete Rust dependencies")
            .0
            .lines()
            .map(|line| line.split("//").next().unwrap())
            .collect::<String>();
        for required in [
            "android.hardware.graphics.composer3-V5-rust",
            "libbinder_rs",
            "libdroidloom_composer",
            "libdroidloom_denial_protocol",
            "libdroidloom_denial_ipc",
            "libdroidloom_minigbm",
            "libdroidloom_syncobj",
            "libdroidloom_transport",
        ] {
            assert!(
                libraries.contains(&format!("\"{required}\"")),
                "{name} must consume {required} in its own vendor variant"
            );
        }
    }

    // Swapping the HAL and framework launcher partitions preserves the global
    // vendor count, but must still fail the module-specific contract.
    let composer = android_build_module(
        &android_bp,
        "rust_binary",
        "android.hardware.graphics.composer3-service.droidloom",
    )
    .unwrap();
    let launcher =
        android_build_module(&android_bp, "rust_binary", "droidloom-task-launcher").unwrap();
    let swapped = android_bp
        .replacen(
            composer,
            &composer.replace("    vendor: true,", "    system_ext_specific: true,"),
            1,
        )
        .replacen(
            launcher,
            &launcher.replace("    system_ext_specific: true,", "    vendor: true,"),
            1,
        );
    assert_eq!(
        swapped.matches("vendor: true").count(),
        android_bp.matches("vendor: true").count()
    );
    assert!(android_partition_contract(&swapped).is_err());
    let transport =
        android_build_module(&android_bp, "rust_library", "libdroidloom_transport").unwrap();
    let unavailable = android_bp.replacen(
        transport,
        &transport.replace(
            "    vendor_available: true,",
            "    // vendor_available: true,",
        ),
        1,
    );
    assert!(android_partition_contract(&unavailable).is_err());
    assert!(android_partition_contract(&format!("{android_bp}{transport}\n}}\n")).is_err());
    // An unrelated module may change the total without moving any required one.
    android_partition_contract(&format!("{android_bp}\nrust_library {{\n    name: \"unrelated_vendor_module\",\n    vendor: true,\n}}\n")).unwrap();

    let product = fs::read_to_string(
        repository_root().join("android/device/droidloom_arm64/droidloom_arm64.mk"),
    )
    .expect("read Droidloom product");
    assert!(product.contains("PRODUCT_BUILD_VENDOR_IMAGE := true"));
    assert!(product.contains("android.hardware.graphics.allocator-service.minigbm"));
    assert!(product.contains("mapper.minigbm"));
    assert!(product.contains("droidloom-classpath-wrapper"));
    assert!(product.contains("DroidloomConnectivityOverlay"));
    assert!(product.contains("android.hardware.ethernet.prebuilt.xml"));
    for forbidden in [
        "PRODUCT_BUILD_SYSTEM_IMAGE := true",
        "PRODUCT_BUILD_BOOT_IMAGE := true",
        "PRODUCT_BUILD_VENDOR_BOOT_IMAGE := true",
    ] {
        assert!(
            !product.contains(forbidden),
            "forbidden product output {forbidden}"
        );
    }
}

#[test]
fn native_targeted_input_keeps_the_boot_framework_abi_untouched() {
    let root = repository_root();
    let bridge = fs::read_to_string(root.join(
        "android/framework/droidloom-input-bridge/src/com/android/droidloom/input/InputBridge.java",
    ))
    .expect("read Droidloom input bridge");
    let surfaceflinger_patch = fs::read_to_string(
        root.join("android/surfaceflinger/0002-droidloom-task-input-token.patch"),
    )
    .expect("read SurfaceFlinger task-token patch");
    let inputflinger_patch = fs::read_to_string(
        root.join("android/inputflinger/0002-droidloom-targeted-injection-binder.patch"),
    )
    .expect("read InputFlinger targeted-injection patch");
    let init_patch = fs::read_to_string(
        root.join("android/apex-compat/0001-droidloom-classpath-projection.patch"),
    )
    .expect("read Android cell init patch");

    assert!(bridge.contains("0x00444c01"));
    assert!(surfaceflinger_patch.contains("0x00444c01"));
    assert!(bridge.contains("0x00444c02"));
    assert!(inputflinger_patch.contains("0x00444c02"));
    assert!(bridge.contains("SurfaceFlinger"));
    assert!(bridge.contains("inputflinger"));
    assert!(init_patch.contains("setprop debug.wm.disable_deprecated_target_sdk_dialog true"));
    for forbidden in [
        "core/java/android/app/IActivityTaskManager.aidl",
        "core/java/android/hardware/input/IInputManager.aidl",
        "core/java/android/hardware/input/InputManagerGlobal.java",
    ] {
        assert!(
            !surfaceflinger_patch.contains(forbidden) && !inputflinger_patch.contains(forbidden),
            "native task-targeted input must not change boot framework ABI through {forbidden}"
        );
    }
}

#[test]
fn android_task_geometry_does_not_conflate_density_with_wayland_scale() {
    let root = repository_root();
    let bridge = fs::read_to_string(root.join(
        "android/framework/droidloom-input-bridge/src/com/android/droidloom/input/InputBridge.java",
    ))
    .expect("read Droidloom input bridge");
    assert!(bridge.contains("mResizeTask.invoke(activityTaskManager, record.taskId, requestedBounds,"));
    assert!(!bridge.contains("setDensityDpi"));
    assert!(!bridge.contains("scaledDensity"));

    let surfaceflinger = fs::read_to_string(
        root.join("android/surfaceflinger/0001-droidloom-direct-denial-render-surface.patch"),
    )
    .expect("read Droidloom SurfaceFlinger patch");
    assert!(surfaceflinger.contains(".sourceCrop = compositionCrop"));
    assert!(!surfaceflinger.contains(".sourceCrop = frame.sourceCrop"));
}

#[test]
fn x86_64_product_uses_native_amd_and_intel_dmabufs_and_drivers() {
    let root = repository_root();
    let board = fs::read_to_string(root.join("android/device/droidloom_x86_64/BoardConfig.mk"))
        .expect("read x86_64 BoardConfig");
    assert!(board.contains("TARGET_ARCH := x86_64"));
    assert!(board.contains("SOONG_CONFIG_minigbm_platform := droidloom_x86"));
    assert!(board.contains("BOARD_MESA3D_GALLIUM_DRIVERS := radeonsi iris"));
    assert!(board.contains("BOARD_MESA3D_VULKAN_DRIVERS := amd"));
    assert!(board.contains("BOARD_MESA3D_MESON_ARGS := -Damd-use-llvm=false"));
    for forbidden in ["gfxstream", "virgl", "llvmpipe"] {
        assert!(
            !board
                .lines()
                .any(|line| { !line.trim_start().starts_with('#') && line.contains(forbidden) }),
            "x86_64 BoardConfig enables forbidden fallback {forbidden}"
        );
    }

    let product =
        fs::read_to_string(root.join("android/device/droidloom_x86_64/droidloom_x86_64.mk"))
            .expect("read x86_64 product");
    assert!(product.contains("PRODUCT_BUILD_VENDOR_IMAGE := true"));
    assert!(product.contains("android.hardware.graphics.allocator-service.minigbm"));
    assert!(product.contains("vulkan.radeon"));
    assert!(product.contains("ro.hardware.vulkan=radeon"));
}

#[test]
fn android_task_displays_are_permanently_own_content_displays() {
    let root = repository_root();
    let product =
        fs::read_to_string(root.join("android/device/droidloom_arm64/droidloom_arm64.mk"))
            .expect("read Droidloom product");
    assert!(product.contains("DroidloomFrameworkDisplayOverlay"));

    let overlay_root = root.join("android/device/droidloom_arm64/framework-display-overlay");
    let blueprint = fs::read_to_string(overlay_root.join("Android.bp"))
        .expect("read Droidloom framework display overlay blueprint");
    assert!(blueprint.contains("name: \"DroidloomFrameworkDisplayOverlay\""));
    assert!(blueprint.contains("vendor: true"));

    let manifest = fs::read_to_string(overlay_root.join("AndroidManifest.xml"))
        .expect("read Droidloom framework display overlay manifest");
    assert!(manifest.contains("android:targetPackage=\"android\""));
    assert!(manifest.contains("android:isStatic=\"true\""));

    let resources = fs::read_to_string(overlay_root.join("res/values/config.xml"))
        .expect("read Droidloom framework display overlay resources");
    assert!(resources.contains("<bool name=\"config_localDisplaysMirrorContent\">false</bool>"));
}

#[test]
fn private_host_protocol_has_the_v1_contract() {
    let specification =
        fs::read_to_string(repository_root().join("protocol/droidloom-host-v1.md")).unwrap();
    assert!(specification.contains("SOCK_SEQPACKET"));
    assert!(specification.contains("SCM_RIGHTS"));
    assert!(specification.contains("one ordinary Wayland toplevel"));
    assert!(specification.contains("descriptor-free"));
    assert!(
        !repository_root()
            .join("protocol/droidloom-shell-v1.xml")
            .exists()
    );
}

#[test]
fn packaged_artifact_compatibility_regressions() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = std::process::Command::new("python3")
        .args(["-m", "unittest", "discover", "-s", "packaging/tests"])
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .current_dir(root)
        .output()
        .expect("python3 is required for package contract tests");
    assert!(output.status.success(), "{}{}",
        String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
}
