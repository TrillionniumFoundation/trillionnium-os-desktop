//! Pure comparison of the three normal source-publication directory deltas.
//! This module opens no path and grants no publication, deletion, restoration,
//! CURRENT-CAS, Main, runtime, or production authority. Its caller must retain
//! real directory/member descriptors, original inventory, full metadata and
//! original-owner retirement. A matching byte prefix alone is not custody.
use super::{Binding, Current, c};
use crate::{Result, boot_files::FilePin, ensure, fs};
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::PathBuf};

pub(crate) const DIRECTORIES: [&str; 3] = [
    "/etc/droidloom/native-application-leaves/catalogs",
    "/etc/droidloom/native-application-leaves/current-preimages",
    "/etc/droidloom/native-application-leaves/releases",
];
const TYPES: &str =
    include_str!("../../../runtime/droidloom-supervisor/src/working_qualification_source.rs");
const EPOCH_TYPES: &str =
    include_str!("../../../runtime/droidloom-supervisor/src/application_probe.rs");
const PUBLISHER: &[u8] =
    include_bytes!("../../../runtime/droidloom-applications/src/leaf_working_adoption.rs");
const CONTENT_WRITER: &[u8] =
    include_bytes!("../../../runtime/droidloom-applications/src/leaf_adoption.rs");
const INITIAL_OWNER: &[u8] =
    include_bytes!("../../../runtime/droidloom-supervisor/src/working_qualification.rs");
const OWNER_EVIDENCE: &[u8] =
    include_bytes!("../../../runtime/droidloom-supervisor/src/working_qualification_evidence.rs");

/// Complete observed bytes of the single expected name, whether it was already
/// present or was added in this candidate. The caller supplies actual held bytes.
#[derive(Clone, Copy)]
pub(crate) struct ObservedFile<'a> {
    pub(crate) name: &'a str,
    pub(crate) raw: &'a [u8],
}
pub(crate) struct Directory<'a> {
    pub(crate) path: &'a str,
    pub(crate) before_names: &'a [String],
    pub(crate) after_names: &'a [String],
    pub(crate) expected_file: Option<ObservedFile<'a>>,
}
pub(crate) struct ExpectedFile {
    pub(crate) name: String,
    pub(crate) raw: Vec<u8>,
    pub(crate) pin: FilePin,
}
pub(crate) struct DirectoryComparison {
    pub(crate) added_name: Option<String>,
    pub(crate) complete_body: Option<bool>,
    pub(crate) expected: Option<FilePin>,
    pub(crate) actual_bytes: Option<u64>,
    pub(crate) actual_sha256: Option<String>,
}
pub(crate) struct Comparison {
    pub(crate) directories: [DirectoryComparison; 3],
    pub(crate) report: Value,
}

fn normal_source_contract() -> Result<()> {
    // The actual checked normal publisher writes catalog, preimage and release
    // in this order, directly to their final names, before CURRENT CAS.
    // Its real owner must durably record OWNER-START before returning acquire().
    // Source changes require an explicit review of these comparison assumptions.
    for (raw, bytes, sha) in [
        (
            PUBLISHER,
            9993usize,
            "30d6e9e952b7d161e2d375c2dd758341ffc8e1cc29e71f68d074f34f65ce71e7",
        ),
        (
            CONTENT_WRITER,
            13859,
            "317b9f7862a1bfbdcd17f29a6d1a0b337c39dfc52220d8990dda2ca5636c9460",
        ),
        (
            INITIAL_OWNER,
            23333,
            "e6ec71ad2923b3e95db86e28ebbb966edcb53547a860d91e4ce9e14b8243b857",
        ),
        (
            OWNER_EVIDENCE,
            4690,
            "9f8b56d2bd6fe349df07e59c39ba6f4d86b3a983847d650d72f0c456e9465433",
        ),
    ] {
        ensure(
            raw.len() == bytes && fs::digest(raw) == sha,
            "normal source-publication sequence or durable initial-owner contract changed",
        )?;
    }
    Ok(())
}

/// These fixed plain records derive serde Serialize. Reading their declarations
/// preserves the actual normal producer's field order, including nested records;
/// serializing a serde_json::Value directly would sort those struct fields.
fn declaration(name: &str) -> Result<Vec<(&'static str, &'static str)>> {
    let source = match name {
        "RuntimeEpoch" => EPOCH_TYPES,
        "WorkingLeafManifest"
        | "WorkingSourceFilePin"
        | "WorkingCurrentPreimage"
        | "WorkingForegroundOwner"
        | "WorkingSourceOrigin"
        | "WorkingProgramPin"
        | "WorkingUnitIdentity" => TYPES,
        _ => return Err("normal publication has an unreviewed record type".into()),
    };
    let marker = format!("pub struct {name} {{\n");
    ensure(
        source.matches(&marker).count() == 1,
        "normal publication record declaration is not unique",
    )?;
    let start = source
        .find(&marker)
        .ok_or("normal publication record absent")?;
    let mut prefix = source[..start].trim_end().lines().rev();
    ensure(
        prefix.next() == Some("#[serde(deny_unknown_fields)]"),
        "normal publication record lost its exact serde field contract",
    )?;
    let derive = prefix.next().ok_or("normal record derive absent")?;
    let derive = derive
        .strip_prefix("#[derive(")
        .and_then(|s| s.strip_suffix(")]"))
        .ok_or("normal record is not an ordinary derived struct")?;
    ensure(
        derive.split(',').any(|s| s.trim() == "Serialize"),
        "normal publication record no longer derives serialization",
    )?;
    let rest = &source[start + marker.len()..];
    let end = rest.find("\n}").ok_or("normal record end absent")?;
    let mut fields = Vec::new();
    for line in rest[..end].lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("///") {
            continue;
        }
        let field = line
            .strip_prefix("pub ")
            .and_then(|s| s.strip_suffix(','))
            .ok_or("normal publication record has an unreviewed field attribute")?;
        let (field, ty) = field
            .split_once(':')
            .ok_or("normal record field type absent")?;
        let field = field.trim();
        let ty = ty.trim();
        ensure(
            !field.is_empty()
                && field
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                && !ty.is_empty(),
            "normal publication record field differs",
        )?;
        fields.push((field, ty));
    }
    ensure(
        !fields.is_empty() && fields.len() <= 32,
        "normal publication record field bound",
    )?;
    Ok(fields)
}

fn wire_value(value: &Value, ty: &str, out: &mut Vec<u8>, depth: usize) -> Result<()> {
    ensure(depth <= 4, "normal publication nested record bound")?;
    match ty {
        "String" | "PathBuf" => {
            ensure(value.is_string(), "normal publication string field differs")?;
            serde_json::to_writer(&mut *out, value)?;
        }
        "u64" | "u32" => {
            let n = value
                .as_u64()
                .ok_or("normal publication unsigned field differs")?;
            ensure(
                ty != "u32" || n <= u64::from(u32::MAX),
                "normal publication u32 field overflow",
            )?;
            serde_json::to_writer(&mut *out, value)?;
        }
        "bool" => {
            ensure(
                value.is_boolean(),
                "normal publication boolean field differs",
            )?;
            serde_json::to_writer(&mut *out, value)?;
        }
        "[u64; 5]" | "[u64; 9]" => {
            let a = value
                .as_array()
                .ok_or("normal publication identity array absent")?;
            ensure(
                a.len() == (if ty == "[u64; 5]" { 5 } else { 9 })
                    && a.iter().all(|v| v.as_u64().is_some()),
                "normal publication identity array differs",
            )?;
            serde_json::to_writer(&mut *out, value)?;
        }
        _ => {
            let fields = declaration(ty)?;
            let names = fields.iter().map(|(name, _)| *name).collect::<Vec<_>>();
            super::keys(value, &names)?;
            out.push(b'{');
            for (i, (name, child)) in fields.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, name)?;
                out.push(b':');
                wire_value(&value[*name], child, out, depth + 1)?;
            }
            out.push(b'}');
        }
    }
    ensure(
        out.len() <= 65536,
        "normal source manifest exceeds its actual producer bound",
    )
}
fn manifest_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    wire_value(value, "WorkingLeafManifest", &mut raw, 0)?;
    raw.push(b'\n');
    ensure(
        raw.len() <= 65536,
        "normal source manifest newline exceeds producer bound",
    )?;
    Ok(raw)
}
fn expected_file(index: usize, raw: Vec<u8>) -> ExpectedFile {
    let sha256 = fs::digest(&raw);
    let name = format!("{sha256}.json");
    ExpectedFile {
        pin: FilePin {
            path: PathBuf::from(format!("{}/{name}", DIRECTORIES[index])),
            bytes: raw.len() as u64,
            sha256,
        },
        name,
        raw,
    }
}

/// Reconstruct only deterministic comparison bytes from already observed normal
/// inputs. No candidate boot or owner record is invented when one is missing.
pub(crate) fn expected_files(
    binding: &Binding<'_>,
    before: &Current<'_>,
) -> Result<Option<[ExpectedFile; 3]>> {
    super::classify(binding, before, before, None)?;
    let Some(owner_start) = binding.owner_start else {
        return Ok(None);
    };
    let boot = binding
        .candidate_boot_id
        .ok_or("normal leaf publication lacks actual candidate boot")?;
    normal_source_contract()?;
    let config: c::WorkingReturnConfiguration = serde_json::from_value(super::parse_json(
        binding.return_configuration.raw,
        4 * 1024 * 1024,
    )?)?;
    let observed = super::parse_json(owner_start.raw, 1024 * 1024)?;
    let origin = &observed["source_origin"];
    let foreground = super::origin(origin, &config, boot, owner_start)?;
    let selection = super::fixed_leaf_sources()?;
    let catalog = expected_file(0, super::CATALOG.to_vec());
    let preimage = expected_file(1, before.raw.to_vec());
    let manifest = json!({
        "schema":"pocket4-native-application-leaf-release-v2",
        "protocol":"droidloom-gallery-image-custody-v1",
        "binary":{"path":c::APPLICATIONS_EXECUTABLE,"bytes":config.applications.bytes,
            "sha256":config.applications.sha256},
        "selection":selection,"catalog":catalog.pin,"foreground_owner":foreground,
        "owner_expires_unix_seconds":origin["owner_expires_unix_seconds"],
        "before_current":{"path":super::CURRENT,"bytes":before.raw.len() as u64,
            "sha256":fs::digest(before.raw),"f9":before.f9},
        "before_current_copy":preimage.pin,
        "source_tree":config.host_source_tree,"source_commit":config.host_source_commit,
        "working_owner":origin,"runtime_qualified":false,"production_ready":false
    });
    let release = expected_file(2, manifest_bytes(&manifest)?);
    Ok(Some([catalog, preimage, release]))
}

fn names(values: &[String]) -> Result<BTreeSet<&str>> {
    ensure(
        values.len() <= 65536,
        "normal publication directory inventory bound",
    )?;
    let mut set = BTreeSet::new();
    for value in values {
        ensure(
            !value.is_empty()
                && value.len() <= 255
                && value != "."
                && value != ".."
                && !value.contains('/')
                && !value.contains('\0')
                && set.insert(value.as_str()),
            "normal publication directory has an invalid or duplicate member name",
        )?;
    }
    Ok(set)
}
fn name_pin(values: &[String]) -> Result<Value> {
    let sorted = names(values)?.into_iter().collect::<Vec<_>>();
    let raw = serde_json::to_vec(&sorted)?;
    Ok(json!({"count":sorted.len(),"sha256":fs::digest(&raw)}))
}

pub(crate) fn classify(
    binding: &Binding<'_>,
    before: &Current<'_>,
    directories: &[Directory<'_>; 3],
) -> Result<Comparison> {
    let expected = expected_files(binding, before)?;
    let mut added: [Option<String>; 3] = [None, None, None];
    let mut after_sets = Vec::new();
    for (i, directory) in directories.iter().enumerate() {
        ensure(
            directory.path == DIRECTORIES[i],
            "normal publication comparison changed a fixed directory or its order",
        )?;
        let old = names(directory.before_names)?;
        let now = names(directory.after_names)?;
        ensure(
            old.is_subset(&now),
            "normal publication removed an original member",
        )?;
        let new = now.difference(&old).copied().collect::<Vec<_>>();
        ensure(
            new.len() <= 1,
            "normal publication has extra unowned new members",
        )?;
        if let Some(name) = new.first() {
            let files = expected
                .as_ref()
                .ok_or("new publication member lacks actual initial owner")?;
            ensure(
                *name == files[i].name,
                "new publication member is not its normal deterministic name",
            )?;
            added[i] = Some((*name).to_owned());
        }
        after_sets.push(now);
    }
    let changed = added.iter().any(Option::is_some);
    let mut full = [false; 3];
    let mut rows = Vec::new();
    for (i, directory) in directories.iter().enumerate() {
        let file = expected.as_ref().map(|files| &files[i]);
        let present = file.is_some_and(|file| after_sets[i].contains(file.name.as_str()));
        if changed {
            ensure(
                present == directory.expected_file.is_some(),
                "publication order requires actual bytes for every present expected member",
            )?;
        }
        let (actual_bytes, actual_sha256) = if let Some(observed) = directory.expected_file {
            let file = file.ok_or("observed publication bytes have no original owner")?;
            ensure(
                present && observed.name == file.name && observed.raw.len() <= 2 * 1024 * 1024,
                "observed publication body is not the bounded expected member",
            )?;
            full[i] = observed.raw == file.raw;
            if added[i].is_some() {
                ensure(
                    observed.raw.len() <= file.raw.len() && file.raw.starts_with(observed.raw),
                    "new publication body is not the exact normal write prefix",
                )?;
            }
            (
                Some(observed.raw.len() as u64),
                Some(fs::digest(observed.raw)),
            )
        } else {
            (None, None)
        };
        if added[i].is_some() {
            ensure(
                directory.expected_file.is_some(),
                "new publication member has no held whole-byte observation",
            )?;
            ensure(
                full[..i].iter().all(|v| *v),
                "normal publication advanced past an absent, corrupt or partial prior member",
            )?;
        }
        rows.push(DirectoryComparison {
            added_name: added[i].clone(),
            complete_body: directory.expected_file.map(|_| full[i]),
            expected: file.map(|v| v.pin.clone()),
            actual_bytes,
            actual_sha256,
        });
    }
    let mut details = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        details.push(json!({
            "directory":DIRECTORIES[i],
            "before_names":name_pin(directories[i].before_names)?,
            "after_names":name_pin(directories[i].after_names)?,
            "allowed_added_name":row.added_name,
            "expected":row.expected,"observed_complete_body":row.complete_body,
            "actual_body_bytes":row.actual_bytes,"actual_body_sha256":row.actual_sha256,
            "original_member_identity_checked_by_caller":false,
            "directory_and_member_custody_established":false
        }));
    }
    let last = added.iter().rposition(Option::is_some);
    let report = json!({
        "schema":"droidloom.working-leaf-publication-prefix-comparison.v1",
        "candidate_id":binding.candidate_id,"first_once_candidate":binding.first_once_candidate,
        "intent_sha256":binding.intent_sha256,"return_configuration":binding.return_configuration.pin,
        "observed_candidate_boot_id":binding.candidate_boot_id,
        "actual_owner_start":binding.owner_start.map(|v|v.pin),
        "directories":details,
        "new_member_count":added.iter().filter(|v|v.is_some()).count(),
        "last_new_member_step":last.map(|i|i+1),
        "last_new_body_complete":last.map(|i|full[i]),
        "no_new_members":!changed,
        "normal_order_prefix_compared":changed,
        "historical_write_or_fsync_completion_claimed":false,
        "current_cas_observed_or_assigned":false,
        "partial_files_rewritten_or_deleted":false,
        "runtime_authority_reconstructed":false,"production_ready":false
    });
    let directories: [DirectoryComparison; 3] = rows
        .try_into()
        .map_err(|_| "fixed publication comparison arity changed")?;
    Ok(Comparison {
        directories,
        report,
    })
}

#[cfg(test)]
mod tests {
    use crate::cold_working_recovery::current_evidence as current;
    use super::*;
    use current::tests::Fixture;
    const WIRE: &[u8] = include_bytes!("cold_working_leaf_manifest_wire.json");
    const SELECTION: &[u8] = include_bytes!(
        "../../../runtime/droidloom-applications/tests/fixtures/selection-14-20261126.json"
    );

    struct Inventory {
        before: [Vec<String>; 3],
        after: [Vec<String>; 3],
        names: [Option<String>; 3],
        bodies: [Option<Vec<u8>>; 3],
    }
    impl Inventory {
        fn new() -> Self {
            let before =
                std::array::from_fn(|_| vec![".layout".into(), "retained-original.json".into()]);
            Self {
                after: before.clone(),
                before,
                names: [None, None, None],
                bodies: [None, None, None],
            }
        }
        fn add(&mut self, i: usize, file: &ExpectedFile, length: usize) {
            self.after[i].push(file.name.clone());
            self.names[i] = Some(file.name.clone());
            self.bodies[i] = Some(file.raw[..length].to_vec());
        }
        fn existing(&mut self, i: usize, file: &ExpectedFile, raw: &[u8]) {
            self.before[i].push(file.name.clone());
            self.after[i].push(file.name.clone());
            self.names[i] = Some(file.name.clone());
            self.bodies[i] = Some(raw.to_vec());
        }
        fn directories(&self) -> [Directory<'_>; 3] {
            std::array::from_fn(|i| Directory {
                path: DIRECTORIES[i],
                before_names: &self.before[i],
                after_names: &self.after[i],
                expected_file: self.names[i].as_ref().map(|name| ObservedFile {
                    name,
                    raw: self.bodies[i].as_ref().expect("test actual bytes"),
                }),
            })
        }
    }

    #[test]
    fn leaf_publication_wire_matches_the_actual_runtime_struct_serialization_witness() -> Result<()>
    {
        let value = current::parse_json(WIRE, 65536)?;
        assert_eq!(manifest_bytes(&value)?, WIRE);
        let mut sorted = serde_json::to_vec(&value)?;
        sorted.push(b'\n');
        assert_ne!(sorted, WIRE);
        assert_eq!(declaration("WorkingSourceOrigin")?.len(), 18);
        Ok(())
    }

    #[test]
    fn leaf_publication_expected_sources_retain_exact_initial_owner_and_compiled_inputs()
    -> Result<()> {
        let f = Fixture::new();
        let files = expected_files(&f.binding(), &f.before())?.unwrap();
        assert_eq!(files[0].raw, current::CATALOG);
        assert_eq!(files[1].raw, f.before().raw);
        let m: Value = serde_json::from_slice(&files[2].raw)?;
        let binding = f.binding();
        let owner: Value = serde_json::from_slice(binding.owner_start.unwrap().raw)?;
        assert_eq!(m["working_owner"], owner["source_origin"]);
        assert_eq!(m["before_current"]["f9"], json!(f.before().f9));
        assert_eq!(m["runtime_qualified"], false);
        assert_eq!(m["production_ready"], false);
        for (i, file) in files.iter().enumerate() {
            assert_eq!(file.name, format!("{}.json", fs::digest(&file.raw)));
            assert_eq!(
                file.pin.path,
                PathBuf::from(format!("{}/{}", DIRECTORIES[i], file.name))
            );
            assert_eq!(file.pin.bytes, file.raw.len() as u64);
        }
        Ok(())
    }

    #[test]
    fn leaf_publication_no_new_members_need_no_invented_initial_owner() -> Result<()> {
        let f = Fixture::new();
        let mut binding = f.binding();
        binding.owner_start = None;
        binding.candidate_boot_id = None;
        assert!(expected_files(&binding, &f.before())?.is_none());
        let mut inventory = Inventory::new();
        let result = classify(&binding, &f.before(), &inventory.directories())?;
        assert_eq!(result.report["no_new_members"], true);
        assert_eq!(result.report["new_member_count"], 0);
        assert!(result.directories.iter().all(|d| d.added_name.is_none()));
        inventory.after[0].push(format!("{}.json", "a".repeat(64)));
        assert!(classify(&binding, &f.before(), &inventory.directories()).is_err());
        Ok(())
    }

    #[test]
    fn leaf_publication_accepts_every_creation_and_whole_write_prefix_without_claiming_fsync()
    -> Result<()> {
        let f = Fixture::new();
        let files = expected_files(&f.binding(), &f.before())?.unwrap();
        for last in 0..3 {
            let len = files[last].raw.len();
            for cut in [0, 1, len / 2, len - 1, len] {
                let mut inventory = Inventory::new();
                for (i, file) in files.iter().enumerate().take(last) {
                    inventory.add(i, file, file.raw.len());
                }
                inventory.add(last, &files[last], cut);
                let result = classify(&f.binding(), &f.before(), &inventory.directories())?;
                assert_eq!(result.report["new_member_count"], last + 1);
                assert_eq!(result.report["last_new_member_step"], last + 1);
                assert_eq!(result.report["last_new_body_complete"], cut == len);
                assert_eq!(
                    result.report["historical_write_or_fsync_completion_claimed"],
                    false
                );
                assert_eq!(result.report["current_cas_observed_or_assigned"], false);
                assert_eq!(result.report["partial_files_rewritten_or_deleted"], false);
                assert_eq!(result.directories[last].actual_bytes, Some(cut as u64));
            }
        }
        Ok(())
    }

    #[test]
    fn leaf_publication_existing_complete_inputs_allow_only_the_actual_new_later_member()
    -> Result<()> {
        let f = Fixture::new();
        let files = expected_files(&f.binding(), &f.before())?.unwrap();
        for new_index in 0..3 {
            let mut inventory = Inventory::new();
            for (i, file) in files.iter().enumerate() {
                if i != new_index {
                    inventory.existing(i, file, &file.raw);
                }
            }
            inventory.add(new_index, &files[new_index], files[new_index].raw.len() / 2);
            let result = classify(&f.binding(), &f.before(), &inventory.directories())?;
            assert_eq!(result.report["new_member_count"], 1);
            assert_eq!(
                result.directories[new_index].added_name.as_deref(),
                Some(files[new_index].name.as_str())
            );
            for i in 0..3 {
                if i != new_index {
                    assert!(result.directories[i].added_name.is_none());
                }
            }
        }
        Ok(())
    }

    #[test]
    fn leaf_publication_rejects_advancing_past_absent_corrupt_or_partial_predecessors() -> Result<()>
    {
        let f = Fixture::new();
        let files = expected_files(&f.binding(), &f.before())?.unwrap();
        for later in 1..3 {
            for bad in 0..later {
                for state in 0..3 {
                    let mut inventory = Inventory::new();
                    for (i, file) in files.iter().enumerate().take(later) {
                        if i != bad {
                            inventory.existing(i, file, &file.raw);
                        } else if state == 1 {
                            inventory.existing(i, file, b"foreign");
                        } else if state == 2 {
                            inventory.add(i, file, 0);
                        }
                    }
                    inventory.add(later, &files[later], files[later].raw.len());
                    assert!(classify(&f.binding(), &f.before(), &inventory.directories()).is_err());
                }
            }
        }
        Ok(())
    }

    #[test]
    fn leaf_publication_rejects_extra_names_old_deletion_duplicates_and_directory_substitution()
    -> Result<()> {
        let f = Fixture::new();
        let files = expected_files(&f.binding(), &f.before())?.unwrap();
        for mode in 0..4 {
            let mut inventory = Inventory::new();
            inventory.add(0, &files[0], files[0].raw.len());
            match mode {
                0 => inventory.after[0].push("unknown.json".into()),
                1 => {
                    inventory.after[1].remove(0);
                }
                2 => inventory.after[2].push(".layout".into()),
                _ => inventory.after[1].push("../foreign".into()),
            }
            assert!(classify(&f.binding(), &f.before(), &inventory.directories()).is_err());
        }
        let inventory = Inventory::new();
        let mut dirs = inventory.directories();
        dirs.swap(0, 1);
        assert!(classify(&f.binding(), &f.before(), &dirs).is_err());
        Ok(())
    }

    #[test]
    fn leaf_publication_rejects_nonprefix_or_trailing_bytes_at_each_write_step() -> Result<()> {
        let f = Fixture::new();
        let files = expected_files(&f.binding(), &f.before())?.unwrap();
        for last in 0..3 {
            for trailing in [false, true] {
                let mut inventory = Inventory::new();
                for (i, file) in files.iter().enumerate().take(last + 1) {
                    inventory.add(i, file, file.raw.len());
                }
                let raw = inventory.bodies[last].as_mut().unwrap();
                if trailing {
                    raw.push(b' ');
                } else {
                    raw[0] ^= 1;
                }
                assert!(classify(&f.binding(), &f.before(), &inventory.directories()).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn leaf_publication_unchanged_original_bad_body_is_never_claimed_as_an_owned_addition()
    -> Result<()> {
        let f = Fixture::new();
        let files = expected_files(&f.binding(), &f.before())?.unwrap();
        let mut inventory = Inventory::new();
        inventory.existing(0, &files[0], b"preexisting-incomplete");
        let result = classify(&f.binding(), &f.before(), &inventory.directories())?;
        assert_eq!(result.report["no_new_members"], true);
        assert!(result.directories[0].added_name.is_none());
        assert_eq!(result.directories[0].complete_body, Some(false));
        inventory.add(1, &files[1], 0);
        assert!(classify(&f.binding(), &f.before(), &inventory.directories()).is_err());
        Ok(())
    }

    #[test]
    fn leaf_publication_requires_the_same_actual_initial_owner_and_boot_for_any_addition()
    -> Result<()> {
        let f = Fixture::new();
        let files = expected_files(&f.binding(), &f.before())?.unwrap();
        let mut inventory = Inventory::new();
        inventory.add(0, &files[0], 0);
        for mode in 0..3 {
            let mut binding = f.binding();
            match mode {
                0 => binding.owner_start = None,
                1 => binding.candidate_boot_id = None,
                _ => binding.candidate_boot_id = Some("99999999-2222-4333-8444-555555555555"),
            }
            assert!(classify(&binding, &f.before(), &inventory.directories()).is_err());
        }
        Ok(())
    }

    #[test]
    fn leaf_publication_rejects_rebound_cold_current_bytes_or_identity() -> Result<()> {
        let f = Fixture::new();
        let mut before = f.before();
        before.f9[1] += 1;
        assert!(expected_files(&f.binding(), &before).is_err());
        let mut body = f.before().raw.to_vec();
        body.push(b' ');
        let mut before = f.before();
        before.raw = &body;
        before.f9[6] = body.len() as u64;
        assert!(expected_files(&f.binding(), &before).is_err());
        Ok(())
    }

    #[test]
    fn leaf_publication_complete_expected_wire_feeds_the_same_normal_current_classifier()
    -> Result<()> {
        let f = Fixture::new();
        let binding = f.binding();
        let before = f.before();
        let files = expected_files(&binding, &before)?.unwrap();
        let release: Value = serde_json::from_slice(&files[2].raw)?;
        let selection = current::fixed_leaf_sources()?;
        let after = current::successor(
            &serde_json::from_slice(before.raw)?,
            &release["foreground_owner"],
            &selection,
            &files[2].pin,
        )?;
        let mut raw = serde_json::to_vec(&after)?;
        raw.push(b'\n');
        let mut f9 = before.f9;
        f9[1] += 1;
        f9[6] = raw.len() as u64;
        f9[7] += 1;
        f9[8] += 1;
        let sources = current::Sources {
            catalog: current::RawFile {
                pin: &files[0].pin,
                raw: &files[0].raw,
            },
            preimage_copy: current::RawFile {
                pin: &files[1].pin,
                raw: &files[1].raw,
            },
            release: current::RawFile {
                pin: &files[2].pin,
                raw: &files[2].raw,
            },
            selection: current::RawFile {
                pin: &selection,
                raw: SELECTION,
            },
        };
        let result = current::classify(
            &binding,
            &before,
            &Current { raw: &raw, f9 },
            Some(&sources),
        )?;
        assert_eq!(result.kind, current::Kind::ExactOwnedSuccessor);
        assert_eq!(result.report["writer_commit_receipt_observed"], false);
        Ok(())
    }
}
