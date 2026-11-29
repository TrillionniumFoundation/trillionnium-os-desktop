//! Admit and seal the declared five-role v2 or eight-role v3 original inputs.
//! Fixture preparation proves input custody only; application execution remains
//! an independently observed boot outcome.
use crate::{
    Result,
    boot_files::{self, FilePin},
    ensure, fs,
};
use rustix::fs::{FileType, XattrFlags};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

#[path = "../../../runtime/droidloom-supervisor/src/production_query_input_profile.rs"]
pub(crate) mod fixed;
#[path = "../../../runtime/droidloom-supervisor/src/production_cp3a_init_identity.rs"]
mod original_init;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeEntry {
    schema: u32,
    scope: String,
    base_cohort_sha256: String,
    source_system_sha256: String,
    init_path: String,
    init_bytes: u64,
    init_sha256: String,
    argv: Vec<String>,
    #[serde(default, deserialize_with = "present_query")]
    query_inputs: Option<QueryDeclaration>,
}

fn present_query<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<QueryDeclaration>, D::Error> {
    // Absent is allowed for v1; an explicit null is never a declaration.
    QueryDeclaration::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryDeclaration {
    scope: String,
    source_system_sha256: String,
    cmd: QuerySource,
    toybox: QuerySource,
    toolbox: QuerySource,
    contacts: ContactsInputs,
    #[serde(default, deserialize_with = "present_native_ui")]
    native_ui: Option<NativeUiInputs>,
}

fn present_native_ui<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<NativeUiInputs>, D::Error> {
    // Absence belongs only to v2. Explicit null is not a v3 declaration.
    NativeUiInputs::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeUiInputs {
    scope: String,
    am_jar: QuerySource,
    dumpsys: QuerySource,
    screencap: QuerySource,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContactsInputs {
    scope: String,
    app_process64: QuerySource,
    content_jar: QuerySource,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuerySource {
    original: ImageDeclaration,
    source_path: String,
    #[serde(deserialize_with = "explicit_interpreter")]
    interpreter: Option<String>,
}
fn explicit_interpreter<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImageDeclaration {
    file: String,
    bytes: u64,
    sha256: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueryKind {
    V2,
    V3,
}

#[derive(Debug, PartialEq, Eq)]
struct DeclaredProfile {
    runtime: String,
    kind: QueryKind,
}

impl DeclaredProfile {
    fn roles(&self) -> &'static [fixed::FixedQueryInput] {
        match self.kind {
            QueryKind::V2 => &fixed::INPUTS,
            QueryKind::V3 => &fixed::KERNEL_FIRST_INPUTS,
        }
    }

    fn input_scope(&self) -> &'static str {
        match self.kind {
            QueryKind::V2 => fixed::INPUT_SCOPE,
            QueryKind::V3 => fixed::KERNEL_FIRST_INPUT_SCOPE,
        }
    }

    fn paths(&self) -> Vec<String> {
        self.roles()
            .iter()
            .map(|role| {
                format!(
                    "/var/lib/droidloom/runtime-cohorts/{}/images/{}",
                    self.runtime, role.output_name
                )
            })
            .collect()
    }
}

pub struct QueryPlan {
    profile: DeclaredProfile,
    pins: Vec<FilePin>,
}

/// Both initial admission and later root/image stages parse the original bytes.
/// A Value round trip would silently erase duplicate authority-bearing fields.
fn parse_runtime(raw: &[u8], runtime: &str) -> Result<RuntimeEntry> {
    ensure(
        raw.len() <= 256 * 1024 && fs::valid_digest(runtime) && fs::digest(raw) == runtime,
        "kernel-first runtime bytes or selected manifest digest differ",
    )?;
    let entry: RuntimeEntry = serde_json::from_slice(raw)?;
    ensure(
        fs::valid_digest(&entry.base_cohort_sha256)
            && entry.source_system_sha256 == fixed::SYSTEM_SHA256
            && entry.init_path == "/system/bin/init"
            && entry.init_bytes == original_init::INIT_BYTES
            && entry.init_sha256 == original_init::INIT_SHA256
            && entry.argv == ["/system/bin/init", "second_stage"],
        "kernel-first runtime must bind the original CP3A system, init and a cohort digest",
    )?;
    Ok(entry)
}

fn declared_profile(entry: RuntimeEntry, runtime: &str) -> Result<Option<DeclaredProfile>> {
    match (entry.schema, entry.scope.as_str(), entry.query_inputs) {
        (1, "android_kernel_first_stage_v1", None) => Ok(None),
        (2, "android_kernel_first_stage_v2", Some(query)) => {
            ensure(
                query.source_system_sha256 == fixed::SYSTEM_SHA256
                    && query.contacts.scope == "fixed_contacts_content_query_v1",
                "kernel-first query declaration scope or original system differs",
            )?;
            let mut sources = vec![
                query.cmd,
                query.toybox,
                query.contacts.app_process64,
                query.contacts.content_jar,
                query.toolbox,
            ];
            let kind = match (query.scope.as_str(), query.native_ui) {
                ("fixed_application_query_v2", None) => QueryKind::V2,
                ("fixed_application_query_v3", Some(native_ui)) => {
                    ensure(
                        native_ui.scope == "fixed_native_ui_query_v1",
                        "kernel-first native UI declaration scope differs",
                    )?;
                    sources.extend([native_ui.am_jar, native_ui.dumpsys, native_ui.screencap]);
                    QueryKind::V3
                }
                _ => return Err("query version and native UI declaration disagree".into()),
            };
            let profile = DeclaredProfile {
                runtime: runtime.to_owned(),
                kind,
            };
            ensure(
                sources.len() == profile.roles().len(),
                "declared query role count differs",
            )?;
            for (source, role) in sources.iter().zip(profile.roles()) {
                ensure(
                    source.original.file == role.output_name
                        && source.original.bytes == role.bytes
                        && source.original.sha256 == role.sha256
                        && source.source_path == role.source_path
                        && source.interpreter.as_deref() == role.interpreter,
                    "kernel-first query member differs from the fixed original CP3A role",
                )?;
            }
            Ok(Some(profile))
        }
        _ => Err("kernel-first runtime schema, scope and query declaration disagree".into()),
    }
}

pub fn admit(
    raw: &[u8],
    cohort: &str,
    runtime: &str,
    system: &FilePin,
    pins: Option<&BTreeMap<String, FilePin>>,
) -> Result<Option<QueryPlan>> {
    let entry = parse_runtime(raw, runtime)?;
    ensure(
        fs::valid_digest(cohort)
            && entry.base_cohort_sha256 == cohort
            && system.bytes == fixed::SYSTEM_BYTES
            && system.sha256 == fixed::SYSTEM_SHA256,
        "kernel-first runtime differs from the selected original system or cohort",
    )?;
    let Some(profile) = declared_profile(entry, runtime)? else {
        ensure(
            pins.is_none(),
            "kernel-first v1 cannot import query authority",
        )?;
        return Ok(None);
    };
    let pins = pins.ok_or("declared query profile requires its complete original input set")?;
    ensure(
        pins.keys().map(String::as_str).collect::<BTreeSet<_>>()
            == profile
                .roles()
                .iter()
                .map(|role| role.output_name)
                .collect(),
        "query input set differs from the exact declared five/eight-role profile",
    )?;
    let mut selected = Vec::with_capacity(profile.roles().len());
    for role in profile.roles() {
        let pin = &pins[role.output_name];
        ensure(
            pin.path.is_absolute()
                && pin.path.file_name().and_then(|name| name.to_str()) == Some(role.output_name)
                && pin.bytes == role.bytes
                && pin.sha256 == role.sha256,
            "external query pin is not the exact named original role",
        )?;
        selected.push(pin.clone());
    }
    Ok(Some(QueryPlan {
        profile,
        pins: selected,
    }))
}

/// Carries the original runtime FD across one label/readback phase. The profile
/// comes only from its full digest-bound declaration, never directory contents
/// or a serialized label report. All constructors remain private to this module.
pub(crate) struct InstalledProfile {
    profile: DeclaredProfile,
    tree: fs::Tree,
    file: File,
    path: String,
    before: crate::model::Identity,
}

impl InstalledProfile {
    pub(crate) fn paths(&self) -> Vec<String> {
        self.profile.paths()
    }
    pub(crate) fn roles(&self) -> &'static [fixed::FixedQueryInput] {
        self.profile.roles()
    }
    pub(crate) fn input_scope(&self) -> &'static str {
        self.profile.input_scope()
    }

    pub(crate) fn revalidate(&self) -> Result<()> {
        let mut file = &self.file;
        file.seek(SeekFrom::Start(0))?;
        ensure(
            fs::stat(file)? == self.before
                && fs::hash(file)? == self.profile.runtime
                && fs::xattrs(file)?.is_empty()
                && fs::stat(file)? == self.before
                && self.tree.identity(&self.path)? == self.before,
            "installed runtime declaration changed during query custody",
        )
    }
}

fn installed_profile(root: &Path, runtime: &str) -> Result<InstalledProfile> {
    ensure(
        fs::valid_digest(runtime),
        "invalid fixed-query runtime namespace",
    )?;
    let tree = fs::Tree::open(&fs::absolute_string(root)?, 0)?;
    let path = format!("/etc/droidloom/runtime-cohorts/{runtime}.json");
    let file = tree.file(&path)?;
    let before = fs::stat(&file)?;
    ensure(
        before.mode & 0o7777 == 0o400
            && before.uid == 0
            && before.gid == 0
            && before.nlink == 1
            && before.size <= 256 * 1024
            && fs::xattrs(&file)?.is_empty(),
        "installed runtime is not one sealed original declaration",
    )?;
    let mut raw = Vec::new();
    (&file).take(256 * 1024 + 1).read_to_end(&mut raw)?;
    let entry = parse_runtime(&raw, runtime)?;
    let profile = declared_profile(entry, runtime)?.ok_or("runtime declares no query roles")?;
    let installed = InstalledProfile {
        profile,
        tree,
        file,
        path,
        before,
    };
    installed.revalidate()?;
    Ok(installed)
}

pub fn guest_paths(root: &Path, runtime: &str) -> Result<Vec<String>> {
    Ok(installed_profile(root, runtime)?.paths())
}

fn sealed_file(
    root: &Path,
    guest: &str,
    role: fixed::FixedQueryInput,
    labelled: bool,
) -> Result<File> {
    let tree = fs::Tree::open(&fs::absolute_string(root)?, 0)?;
    let file = tree.file(guest)?;
    let before = fs::stat(&file)?;
    ensure(
        FileType::from_raw_mode(before.mode) == FileType::RegularFile
            && before.mode & 0o7777 == role.installed_mode()
            && before.uid == 0
            && before.gid == 0
            && before.nlink == 1
            && before.size == role.bytes
            && fs::xattrs(&file)?.is_empty()
            && fs::hash(&file)? == role.sha256,
        "installed query input bytes, singleton owner, sealed mode or privilege attributes differ",
    )?;
    if labelled {
        let mut raw = [0u8; 256];
        let count = rustix::fs::fgetxattr(&file, "security.selinux", &mut raw[..])?;
        ensure(
            &raw[..count] == role.original_label,
            "installed query input lost its original role label",
        )?;
    }
    ensure(
        fs::stat(&file)? == before && tree.identity(guest)? == before,
        "installed query input changed during descriptor admission",
    )?;
    Ok(file)
}

pub fn install(root: &Path, plan: &QueryPlan) -> Result<Value> {
    let installed = installed_profile(root, &plan.profile.runtime)?;
    ensure(
        installed.profile == plan.profile,
        "installed runtime differs from the admitted query plan",
    )?;
    ensure(
        plan.pins.len() == plan.profile.roles().len(),
        "fixed query plan count differs",
    )?;
    // All external byte pins are checked before the first query directory write.
    for (pin, role) in plan.pins.iter().zip(plan.profile.roles()) {
        let file = boot_files::checked_file(pin)?;
        let before = fs::stat(&file)?;
        ensure(
            before.nlink == 1 && fs::xattrs(&file)?.is_empty() && fs::stat(&file)? == before,
            "published query source has extra links or privilege attributes",
        )?;
        ensure(
            pin.bytes == role.bytes && pin.sha256 == role.sha256,
            "fixed query plan changed",
        )?;
    }
    installed.revalidate()?;
    let paths = plan.profile.paths();
    let parent = format!(
        "/var/lib/droidloom/runtime-cohorts/{}/images",
        plan.profile.runtime
    );
    boot_files::ensure_dir(root, &parent, 0o755)?;
    let mut rows = Vec::new();
    for ((pin, role), guest) in plan.pins.iter().zip(plan.profile.roles()).zip(paths) {
        boot_files::copy_pin(
            pin,
            &boot_files::guest_path(root, &guest)?,
            role.installed_mode(),
        )?;
        let file = sealed_file(root, &guest, *role, false)?;
        rows.push(
            json!({"path":guest,"source":pin,"identity":fs::stat(&file)?,
            "original_source_mode":role.original_mode,"original_source_gid":role.original_gid,
            "required_original_label_hex":hex::encode(role.original_label),
            "original_label_observed":false}),
        );
    }
    installed.revalidate()?;
    Ok(
        json!({"input_scope":plan.profile.input_scope(),"runtime_manifest_sha256":plan.profile.runtime,
        "source_system_sha256":fixed::SYSTEM_SHA256,"files":rows,
        "query_executions":0,"guest_qualified":false}),
    )
}

/// Global Linux file_contexts normally give /var data its Linux label. The
/// sealed original Android roles retain their original stock labels, matching
/// the production consumer; label them before recording the complete inventory.
pub fn label_inputs(root: &Path, runtime: &str) -> Result<Value> {
    let profile = installed_profile(root, runtime)?;
    let paths = profile.paths();
    let mut rows = Vec::new();
    for (guest, role) in paths.iter().zip(profile.roles()) {
        let file = sealed_file(root, guest, *role, false)?;
        rustix::fs::fsetxattr(
            &file,
            "security.selinux",
            role.original_label,
            XattrFlags::empty(),
        )?;
        file.sync_all()?;
        let observed = sealed_file(root, guest, *role, true)?;
        rows.push(json!({"path":guest,"bytes":role.bytes,"sha256":role.sha256,
            "identity":fs::stat(&observed)?,"label_hex":hex::encode(role.original_label),
            "original_label_observed":true,"privilege_attributes_absent":true}));
    }
    profile.revalidate()?;
    Ok(
        json!({"input_scope":profile.input_scope(),"runtime_manifest_sha256":runtime,
        "source_system_sha256":fixed::SYSTEM_SHA256,"files":rows,
        "query_executions":0,"guest_qualified":false}),
    )
}

pub fn verify_sealed(root: &Path, runtime: &str) -> Result<InstalledProfile> {
    let profile = installed_profile(root, runtime)?;
    for (guest, role) in profile.paths().iter().zip(profile.roles()) {
        sealed_file(root, guest, *role, true)?;
    }
    profile.revalidate()?;
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Value, String, FilePin, BTreeMap<String, FilePin>) {
        let role = |index: usize| {
            let r = fixed::INPUTS[index];
            json!({"original":{"file":r.output_name,"bytes":r.bytes,"sha256":r.sha256},
                "source_path":r.source_path,"interpreter":r.interpreter})
        };
        let cohort = "a".repeat(64);
        let runtime = json!({"schema":2,"scope":"android_kernel_first_stage_v2",
            "base_cohort_sha256":cohort,"source_system_sha256":fixed::SYSTEM_SHA256,
            "init_path":"/system/bin/init","init_bytes":original_init::INIT_BYTES,
            "init_sha256":original_init::INIT_SHA256,"argv":["/system/bin/init","second_stage"],
            "query_inputs":{"scope":"fixed_application_query_v2","source_system_sha256":fixed::SYSTEM_SHA256,
                "cmd":role(0),"toybox":role(1),"toolbox":role(4),"contacts":{"scope":"fixed_contacts_content_query_v1",
                    "app_process64":role(2),"content_jar":role(3)}}});
        let system = FilePin {
            path: "/intentionally-absent/system.img".into(),
            bytes: fixed::SYSTEM_BYTES,
            sha256: fixed::SYSTEM_SHA256.into(),
        };
        let pins = fixed::INPUTS
            .iter()
            .map(|r| {
                (
                    r.output_name.into(),
                    FilePin {
                        path: Path::new("/intentionally-absent").join(r.output_name),
                        bytes: r.bytes,
                        sha256: r.sha256.into(),
                    },
                )
            })
            .collect();
        (runtime, cohort, system, pins)
    }
    fn fixture_v3() -> (Value, String, FilePin, BTreeMap<String, FilePin>) {
        let (mut value, cohort, system, mut pins) = fixture();
        let role = |index: usize| {
            let r = fixed::NATIVE_UI_INPUTS[index];
            json!({"original":{"file":r.output_name,"bytes":r.bytes,"sha256":r.sha256},
                "source_path":r.source_path,"interpreter":r.interpreter})
        };
        value["query_inputs"]["scope"] = json!("fixed_application_query_v3");
        value["query_inputs"]["native_ui"] = json!({"scope":"fixed_native_ui_query_v1",
            "am_jar":role(0),"dumpsys":role(1),"screencap":role(2)});
        for role in fixed::NATIVE_UI_INPUTS {
            pins.insert(
                role.output_name.into(),
                FilePin {
                    path: Path::new("/intentionally-absent").join(role.output_name),
                    bytes: role.bytes,
                    sha256: role.sha256.into(),
                },
            );
        }
        (value, cohort, system, pins)
    }
    fn check(
        value: &Value,
        cohort: &str,
        system: &FilePin,
        pins: Option<&BTreeMap<String, FilePin>>,
    ) -> Result<Option<QueryPlan>> {
        let bytes = serde_json::to_vec(value)?;
        admit(&bytes, cohort, &fs::digest(&bytes), system, pins)
    }
    #[test]
    fn complete_v2_admission_is_metadata_only_and_binds_all_five_paths() -> Result<()> {
        let (value, cohort, system, pins) = fixture();
        let plan = check(&value, &cohort, &system, Some(&pins))?.ok_or("query plan missing")?;
        let paths = plan.profile.paths();
        assert_eq!(paths.len(), 5);
        assert_eq!(plan.profile.kind, QueryKind::V2);
        assert_eq!(plan.profile.input_scope(), fixed::INPUT_SCOPE);
        for (path, role) in paths.iter().zip(fixed::INPUTS) {
            assert_eq!(
                Path::new(path).file_name().and_then(|v| v.to_str()),
                Some(role.output_name)
            );
        }
        assert!(guest_paths(Path::new("/intentionally-absent"), "../outside").is_err());
        assert!(guest_paths(Path::new("/intentionally-absent"), &"A".repeat(64)).is_err());
        Ok(())
    }
    #[test]
    fn original_cohort_system_init_and_schema_are_jointly_bound() {
        let (value, cohort, system, pins) = fixture();
        for (path, bad) in [
            ("/schema", json!(1)),
            ("/scope", json!("android_kernel_first_stage_v1")),
            ("/base_cohort_sha256", json!("b".repeat(64))),
            ("/source_system_sha256", json!("b".repeat(64))),
            ("/init_path", json!("/init")),
            ("/init_bytes", json!(10)),
            ("/init_sha256", json!("b".repeat(64))),
            ("/argv", json!(["/system/bin/init"])),
        ] {
            let mut changed = value.clone();
            *changed.pointer_mut(path).unwrap() = bad;
            assert!(
                check(&changed, &cohort, &system, Some(&pins)).is_err(),
                "{path}"
            );
        }
        let mut changed = system.clone();
        changed.bytes += 1;
        assert!(check(&value, &cohort, &changed, Some(&pins)).is_err());
        changed = system.clone();
        changed.sha256 = "b".repeat(64);
        assert!(check(&value, &cohort, &changed, Some(&pins)).is_err());
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(admit(&bytes, &cohort, &"b".repeat(64), &system, Some(&pins)).is_err());
    }
    #[test]
    fn all_declared_role_fields_are_fixed_and_contacts_are_required() {
        let (value, cohort, system, pins) = fixture();
        for prefix in [
            "/query_inputs/cmd",
            "/query_inputs/toybox",
            "/query_inputs/toolbox",
            "/query_inputs/contacts/app_process64",
            "/query_inputs/contacts/content_jar",
        ] {
            for (suffix, bad) in [
                ("/original/file", json!("other")),
                ("/original/bytes", json!(1)),
                ("/original/sha256", json!("b".repeat(64))),
                ("/source_path", json!("/bin/sh")),
                ("/interpreter", json!("/other/linker")),
            ] {
                let mut changed = value.clone();
                *changed.pointer_mut(&format!("{prefix}{suffix}")).unwrap() = bad;
                assert!(
                    check(&changed, &cohort, &system, Some(&pins)).is_err(),
                    "{prefix}{suffix}"
                );
            }
            for missing in ["original", "source_path", "interpreter"] {
                let mut changed = value.clone();
                changed
                    .pointer_mut(prefix)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove(missing);
                assert!(
                    check(&changed, &cohort, &system, Some(&pins)).is_err(),
                    "{prefix}/{missing}"
                );
            }
        }
        let mut changed = value.clone();
        changed["query_inputs"]
            .as_object_mut()
            .unwrap()
            .remove("contacts");
        assert!(check(&changed, &cohort, &system, Some(&pins)).is_err());
    }
    #[test]
    fn missing_extra_and_disguised_external_pins_are_rejected_before_io() {
        let (value, cohort, system, pins) = fixture();
        assert!(check(&value, &cohort, &system, None).is_err());
        for role in fixed::INPUTS {
            let mut changed = pins.clone();
            changed.remove(role.output_name);
            assert!(check(&value, &cohort, &system, Some(&changed)).is_err());
            changed = pins.clone();
            changed.get_mut(role.output_name).unwrap().bytes += 1;
            assert!(check(&value, &cohort, &system, Some(&changed)).is_err());
            changed = pins.clone();
            changed.get_mut(role.output_name).unwrap().sha256 = "c".repeat(64);
            assert!(check(&value, &cohort, &system, Some(&changed)).is_err());
            changed = pins.clone();
            changed.get_mut(role.output_name).unwrap().path = "/outside/alias".into();
            assert!(check(&value, &cohort, &system, Some(&changed)).is_err());
        }
        let mut changed = pins.clone();
        changed.insert("arbitrary".into(), pins["cmd-original"].clone());
        assert!(check(&value, &cohort, &system, Some(&changed)).is_err());
    }
    #[test]
    fn v1_has_no_query_declaration_or_import_authority() -> Result<()> {
        let (mut value, cohort, system, pins) = fixture();
        value["schema"] = json!(1);
        value["scope"] = json!("android_kernel_first_stage_v1");
        assert!(check(&value, &cohort, &system, None).is_err());
        value["query_inputs"] = Value::Null;
        assert!(check(&value, &cohort, &system, None).is_err());
        value.as_object_mut().unwrap().remove("query_inputs");
        assert!(check(&value, &cohort, &system, None)?.is_none());
        assert!(check(&value, &cohort, &system, Some(&pins)).is_err());
        Ok(())
    }
    #[test]
    fn duplicate_keys_and_extra_authority_are_not_erased_by_json_value() {
        let (value, cohort, system, pins) = fixture();
        for pointer in [
            "",
            "/query_inputs",
            "/query_inputs/cmd",
            "/query_inputs/cmd/original",
            "/query_inputs/toolbox",
            "/query_inputs/contacts",
            "/query_inputs/contacts/content_jar",
        ] {
            let mut changed = value.clone();
            changed
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("unexpected".into(), json!(true));
            assert!(
                check(&changed, &cohort, &system, Some(&pins)).is_err(),
                "{pointer}"
            );
        }
        let raw = serde_json::to_string(&value).unwrap();
        for (needle, replacement) in [
            (r#""schema":2"#, r#""schema":1,"schema":2"#),
            (
                r#""source_path":"/system/bin/cmd""#,
                r#""source_path":"/bin/sh","source_path":"/system/bin/cmd""#,
            ),
            (
                r#""file":"cmd-original""#,
                r#""file":"other","file":"cmd-original""#,
            ),
        ] {
            assert!(raw.contains(needle));
            let changed = raw.replace(needle, replacement);
            assert!(
                admit(
                    changed.as_bytes(),
                    &cohort,
                    &fs::digest(changed.as_bytes()),
                    &system,
                    Some(&pins)
                )
                .is_err()
            );
        }
    }

    #[test]
    fn complete_v3_binds_eight_roles_without_changing_outer_runtime_version() -> Result<()> {
        let (value, cohort, system, pins) = fixture_v3();
        assert_eq!(value["schema"], 2);
        assert_eq!(value["scope"], "android_kernel_first_stage_v2");
        let plan = check(&value, &cohort, &system, Some(&pins))?.ok_or("query plan missing")?;
        assert_eq!(plan.profile.kind, QueryKind::V3);
        assert_eq!(plan.profile.input_scope(), fixed::KERNEL_FIRST_INPUT_SCOPE);
        assert_eq!(plan.pins.len(), 8);
        assert_eq!(plan.profile.paths().len(), 8);
        for ((pin, path), role) in plan
            .pins
            .iter()
            .zip(plan.profile.paths())
            .zip(fixed::KERNEL_FIRST_INPUTS)
        {
            assert_eq!(pin.path.file_name(), Path::new(&path).file_name());
            assert_eq!(pin.sha256, role.sha256);
            assert_eq!(pin.bytes, role.bytes);
        }
        let mut changed = value;
        changed["schema"] = json!(3);
        assert!(check(&changed, &cohort, &system, Some(&pins)).is_err());
        Ok(())
    }

    #[test]
    fn version_and_role_cardinality_cannot_upgrade_or_downgrade_each_other() {
        let (v2, cohort, system, five) = fixture();
        let (v3, _, _, eight) = fixture_v3();
        assert!(check(&v2, &cohort, &system, Some(&eight)).is_err());
        assert!(check(&v3, &cohort, &system, Some(&five)).is_err());
        assert!(check(&v3, &cohort, &system, None).is_err());
        let mut changed = v3.clone();
        changed["query_inputs"]["scope"] = json!("fixed_application_query_v2");
        assert!(check(&changed, &cohort, &system, Some(&eight)).is_err());
        changed = v2;
        changed["query_inputs"]["scope"] = json!("fixed_application_query_v3");
        assert!(check(&changed, &cohort, &system, Some(&five)).is_err());
        for scope in ["fixed_application_query_v2", "fixed_application_query_v3"] {
            changed = v3.clone();
            changed["query_inputs"]["scope"] = json!(scope);
            changed["query_inputs"]["native_ui"] = Value::Null;
            assert!(check(&changed, &cohort, &system, Some(&eight)).is_err());
        }
        for role in fixed::KERNEL_FIRST_INPUTS {
            let mut altered = eight.clone();
            altered.remove(role.output_name);
            assert!(check(&v3, &cohort, &system, Some(&altered)).is_err());
            altered = eight.clone();
            altered.get_mut(role.output_name).unwrap().path =
                Path::new("relative").join(role.output_name);
            assert!(check(&v3, &cohort, &system, Some(&altered)).is_err());
            altered = eight.clone();
            altered.get_mut(role.output_name).unwrap().bytes += 1;
            assert!(check(&v3, &cohort, &system, Some(&altered)).is_err());
            altered = eight.clone();
            altered.get_mut(role.output_name).unwrap().sha256 = "f".repeat(64);
            assert!(check(&v3, &cohort, &system, Some(&altered)).is_err());
        }
        let mut altered = eight;
        altered.insert("other".into(), altered["cmd-original"].clone());
        assert!(check(&v3, &cohort, &system, Some(&altered)).is_err());
    }

    #[test]
    fn v3_native_ui_sources_scopes_and_required_fields_are_fixed() {
        let (value, cohort, system, pins) = fixture_v3();
        for scope in ["/query_inputs/scope", "/query_inputs/native_ui/scope"] {
            let mut changed = value.clone();
            *changed.pointer_mut(scope).unwrap() = json!("foreign");
            assert!(check(&changed, &cohort, &system, Some(&pins)).is_err());
        }
        for name in ["am_jar", "dumpsys", "screencap"] {
            let prefix = format!("/query_inputs/native_ui/{name}");
            for (suffix, bad) in [
                ("/original/file", json!("other")),
                ("/original/bytes", json!(1)),
                ("/original/sha256", json!("b".repeat(64))),
                ("/source_path", json!("/bin/sh")),
                ("/interpreter", json!("/other/linker")),
            ] {
                let mut changed = value.clone();
                *changed.pointer_mut(&format!("{prefix}{suffix}")).unwrap() = bad;
                assert!(
                    check(&changed, &cohort, &system, Some(&pins)).is_err(),
                    "{prefix}{suffix}"
                );
            }
            for missing in ["original", "source_path", "interpreter"] {
                let mut changed = value.clone();
                changed
                    .pointer_mut(&prefix)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove(missing);
                assert!(
                    check(&changed, &cohort, &system, Some(&pins)).is_err(),
                    "{prefix}/{missing}"
                );
            }
            let mut changed = value.clone();
            changed["query_inputs"]["native_ui"]
                .as_object_mut()
                .unwrap()
                .remove(name);
            assert!(check(&changed, &cohort, &system, Some(&pins)).is_err());
        }
    }

    #[test]
    fn v3_native_ui_rejects_unknown_fields_and_raw_duplicate_keys() {
        let (value, cohort, system, pins) = fixture_v3();
        for pointer in [
            "/query_inputs/native_ui",
            "/query_inputs/native_ui/am_jar",
            "/query_inputs/native_ui/am_jar/original",
            "/query_inputs/native_ui/dumpsys",
            "/query_inputs/native_ui/screencap",
        ] {
            let mut changed = value.clone();
            changed
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("unexpected".into(), json!(true));
            assert!(
                check(&changed, &cohort, &system, Some(&pins)).is_err(),
                "{pointer}"
            );
        }
        let raw = serde_json::to_string(&value).unwrap();
        for (needle, replacement) in [
            (r#""native_ui":{"#, r#""native_ui":null,"native_ui":{"#),
            (
                r#""scope":"fixed_native_ui_query_v1""#,
                r#""scope":"foreign","scope":"fixed_native_ui_query_v1""#,
            ),
            (
                r#""file":"native-ui-am-jar-original""#,
                r#""file":"other","file":"native-ui-am-jar-original""#,
            ),
            (
                r#""source_path":"/system/bin/dumpsys""#,
                r#""source_path":"/bin/sh","source_path":"/system/bin/dumpsys""#,
            ),
            (
                r#""interpreter":null"#,
                r#""interpreter":"/bin/sh","interpreter":null"#,
            ),
        ] {
            assert!(raw.contains(needle));
            let changed = raw.replace(needle, replacement);
            assert!(
                admit(
                    changed.as_bytes(),
                    &cohort,
                    &fs::digest(changed.as_bytes()),
                    &system,
                    Some(&pins)
                )
                .is_err()
            );
        }
    }

    #[test]
    #[ignore = "requires root; private manifest fixture only, no images or boot"]
    fn installed_profiles_use_held_runtime_bytes_and_reject_inode_or_body_changes() -> Result<()> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        ensure(
            rustix::process::geteuid().as_raw() == 0,
            "root fixture required",
        )?;
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        std::fs::create_dir_all(root.join("etc/droidloom/runtime-cohorts"))?;
        std::fs::create_dir_all(root.join("var/lib/droidloom/runtime-cohorts"))?;
        for (value, cohort, system, pins) in [fixture(), fixture_v3()] {
            let raw = serde_json::to_vec(&value)?;
            let runtime = fs::digest(&raw);
            let file_path = root.join(format!("etc/droidloom/runtime-cohorts/{runtime}.json"));
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(&file_path)?;
            file.write_all(&raw)?;
            file.sync_all()?;
            let declared = check(&value, &cohort, &system, Some(&pins))?.unwrap();
            let held = installed_profile(root, &runtime)?;
            assert_eq!(held.profile, declared.profile);
            assert_eq!(guest_paths(root, &runtime)?, declared.profile.paths());
            // More names cannot grant native UI roles to v2; missing names do not
            // downgrade v3. Sealed verification must still require actual bytes.
            let images = root.join(format!(
                "var/lib/droidloom/runtime-cohorts/{runtime}/images"
            ));
            std::fs::create_dir_all(&images)?;
            for role in fixed::KERNEL_FIRST_INPUTS {
                std::fs::write(images.join(role.output_name), b"not an admitted input")?;
            }
            assert_eq!(guest_paths(root, &runtime)?, declared.profile.paths());
            assert!(verify_sealed(root, &runtime).is_err());
            held.revalidate()?;
            std::fs::hard_link(&file_path, root.join("duplicate-runtime"))?;
            assert!(installed_profile(root, &runtime).is_err());
            assert!(held.revalidate().is_err());
            std::fs::remove_file(root.join("duplicate-runtime"))?;
            let held = installed_profile(root, &runtime)?;
            std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o600))?;
            assert!(installed_profile(root, &runtime).is_err());
            assert!(held.revalidate().is_err());
            std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o400))?;
            let held = installed_profile(root, &runtime)?;
            std::fs::rename(&file_path, root.join("old-runtime"))?;
            let mut replacement = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(&file_path)?;
            replacement.write_all(&raw)?;
            replacement.sync_all()?;
            assert!(held.revalidate().is_err());
            std::fs::remove_file(root.join("old-runtime"))?;
            let held = installed_profile(root, &runtime)?;
            replacement.write_all(b"\n")?;
            replacement.sync_all()?;
            assert!(held.revalidate().is_err());
            assert!(installed_profile(root, &runtime).is_err());
        }
        Ok(())
    }
}
