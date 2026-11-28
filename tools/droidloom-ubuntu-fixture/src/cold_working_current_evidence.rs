//! Pure comparison of the actual CURRENT preimage and its observed successor.
//! No filesystem open, flock, generation recovery, installation, Main factory
//! or publication syscall exists here. Descriptor/path/label custody remains
//! with the actual cold Working owner. ExactOwnedSuccessor does not claim a
//! historical CAS receipt or an original unlinked inode survived a reboot.
use crate::{Result, boot_files::FilePin, cold_working_recovery::contract as c, ensure, fs};
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Value, json};
use std::{fmt, path::PathBuf};

#[path = "cold_working_leaf_publication_evidence.rs"]
pub(crate) mod leaf_publication;

const CURRENT: &str = "/home/alex/work/pocket4-android-final/CONTINUATION_CURRENT.json";
const ROOT: &str = "/etc/droidloom/native-application-leaves";
const SELECTION_PATH: &str = "/usr/libexec/droidloom/native-application-leaves/cohorts/cp3a-20261126-apps-r2/selection/selection-14.json";
const SELECTION_BYTES: u64 = 4769;
const SELECTION_SHA: &str = "7c959f52ee12bd849ddddec1ce8f4a184ee414d01bde2a51fb05f031d0f5b285";
const CATALOG: &[u8] =
    include_bytes!("../../../runtime/droidloom-applications/src/leaf_sources.json");
const ROUTES: &str = include_str!("../../../runtime/droidloom-applications/src/leaf_routes.rs");
const PRODUCER_FUNCTION: &str = r#"pub(super) fn compiled_release_sources() -> (FilePin, &'static str) {
    (
        FilePin {
            path: SELECTION_PATH.into(),
            bytes: SELECTION_BYTES,
            sha256: SELECTION_SHA.into(),
        },
        SOURCE_CATALOG,
    )
}"#;

#[derive(Clone, Copy)]
pub(crate) struct RawFile<'a> {
    pub(crate) pin: &'a FilePin,
    pub(crate) raw: &'a [u8],
}
pub(crate) struct Current<'a> {
    pub(crate) raw: &'a [u8],
    pub(crate) f9: [u64; 9],
}
pub(crate) struct Binding<'a> {
    pub(crate) candidate_id: &'a str,
    pub(crate) first_once_candidate: &'a str,
    pub(crate) intent_sha256: &'a str,
    pub(crate) return_configuration: RawFile<'a>,
    pub(crate) candidate_boot_id: Option<&'a str>,
    pub(crate) owner_start: Option<RawFile<'a>>,
}
pub(crate) struct Sources<'a> {
    pub(crate) release: RawFile<'a>,
    pub(crate) preimage_copy: RawFile<'a>,
    pub(crate) catalog: RawFile<'a>,
    pub(crate) selection: RawFile<'a>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Unchanged,
    ExactOwnedSuccessor,
}
impl Kind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::ExactOwnedSuccessor => "exact-owned-successor",
        }
    }
}
pub(crate) struct Comparison {
    pub(crate) kind: Kind,
    pub(crate) report: Value,
}

struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("finite JSON with unique object keys")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Bool(v)))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Number(v.into())))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Number(v.into())))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Unique, E> {
                serde_json::Number::from_f64(v)
                    .map(|v| Unique(Value::Number(v)))
                    .ok_or_else(|| E::custom("nonfinite source number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::String(v.into())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::String(v)))
            }
            fn visit_none<E: de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut s: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut a = Vec::new();
                while let Some(Unique(v)) = s.next_element()? {
                    a.push(v)
                }
                Ok(Unique(Value::Array(a)))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut m: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut a = serde_json::Map::new();
                while let Some(k) = m.next_key::<String>()? {
                    if a.contains_key(&k) {
                        return Err(de::Error::custom("duplicate source key"));
                    }
                    let Unique(v) = m.next_value()?;
                    a.insert(k, v);
                }
                Ok(Unique(Value::Object(a)))
            }
        }
        d.deserialize_any(V)
    }
}

fn parse_json(raw: &[u8], limit: usize) -> Result<Value> {
    ensure(
        !raw.is_empty() && raw.len() <= limit,
        "Working CURRENT JSON byte bound",
    )?;
    Ok(serde_json::from_slice::<Unique>(raw)?.0)
}
fn keys(value: &Value, expected: &[&str]) -> Result<()> {
    let object = value
        .as_object()
        .ok_or("Working CURRENT comparison requires an object")?;
    ensure(
        object.len() == expected.len() && expected.iter().all(|k| object.contains_key(*k)),
        "Working CURRENT source field set differs",
    )
}
fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name]
        .as_str()
        .ok_or_else(|| format!("Working CURRENT missing string {name}").into())
}
fn integer(value: &Value, name: &str) -> Result<u64> {
    value[name]
        .as_u64()
        .ok_or_else(|| format!("Working CURRENT missing unsigned integer {name}").into())
}
fn raw_file(value: RawFile<'_>, limit: u64) -> Result<()> {
    let text = fs::absolute_string(&value.pin.path)?;
    ensure(
        !text.contains('\0')
            && text[1..]
                .split('/')
                .all(|p| !p.is_empty() && p != "." && p != "..")
            && value.pin.bytes > 0
            && value.pin.bytes <= limit
            && value.pin.bytes == value.raw.len() as u64
            && fs::valid_digest(&value.pin.sha256)
            && fs::digest(value.raw) == value.pin.sha256,
        "Working CURRENT complete source bytes or canonical pin differ",
    )
}
fn current(value: &Current<'_>) -> Result<Value> {
    ensure(
        value.f9[0] > 0
            && value.f9[1] > 0
            && value.f9[2..6] == [0o100600, 1000, 1000, 1]
            && value.f9[6] == value.raw.len() as u64
            && value.f9[6] > 0
            && value.f9[6] <= 2 * 1024 * 1024,
        "Working CURRENT complete F9 differs from its fixed actual file layout",
    )?;
    let v = parse_json(value.raw, 2 * 1024 * 1024)?;
    ensure(
        v.is_object(),
        "Working CURRENT whole body must be an object",
    )?;
    Ok(v)
}
fn reference(value: &Current<'_>) -> FilePin {
    FilePin {
        path: CURRENT.into(),
        bytes: value.raw.len() as u64,
        sha256: fs::digest(value.raw),
    }
}
fn fixed_leaf_sources() -> Result<FilePin> {
    for line in [
        format!("const SELECTION_PATH: &str = \"{SELECTION_PATH}\";"),
        format!("const SELECTION_BYTES: u64 = {SELECTION_BYTES};"),
        format!("const SELECTION_SHA: &str = \"{SELECTION_SHA}\";"),
        "const SOURCE_CATALOG: &str = include_str!(\"leaf_sources.json\");".into(),
        PRODUCER_FUNCTION.into(),
    ] {
        ensure(
            ROUTES.matches(&line).count() == 1,
            "actual normal applications compiled source contract changed; explicit review required",
        )?;
    }
    ensure(
        !CATALOG.is_empty() && CATALOG.len() <= 65536,
        "normal compiled CURRENT catalog bound",
    )?;
    Ok(FilePin {
        path: SELECTION_PATH.into(),
        bytes: SELECTION_BYTES,
        sha256: SELECTION_SHA.into(),
    })
}
fn program_projection(pin: &c::PayloadPin) -> Value {
    json!({"bytes":pin.bytes,"sha256":pin.sha256})
}
fn expected_boot(configuration: &c::WorkingReturnConfiguration, boot: &str) -> Value {
    json!({"schema":"droidloom.working-boot-source-custody.v1","candidate_id":configuration.candidate_id,
        "first_once_candidate":configuration.first_once_candidate,"actual_boot_id":boot,
        "host_source_commit":configuration.host_source_commit,"host_source_tree":configuration.host_source_tree,
        "admitted_materials_sha256":configuration.admitted_materials_sha256,
        "joint_policy_sha256":configuration.joint_policy_sha256,
        "applications":configuration.applications,"selection":configuration.selection,"cell":configuration.cell,
        "private_original_data_opened":false,"account_business_accepted":false,"production_ready":false})
}
fn utc_text(seconds: u64) -> Result<String> {
    ensure(
        seconds < 253_402_300_800,
        "working lease UTC is outside the fixed calendar bound",
    )?;
    let mut days = seconds / 86400;
    let mut year = 1970u64;
    loop {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let count = if leap { 366 } else { 365 };
        if days < count {
            break;
        }
        days -= count;
        year += 1;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let months = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 0;
    while days >= months[month] {
        days -= months[month];
        month += 1;
    }
    let time = seconds % 86400;
    Ok(format!(
        "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        month + 1,
        days + 1,
        time / 3600,
        time % 3600 / 60,
        time % 60
    ))
}

fn origin(
    value: &Value,
    configuration: &c::WorkingReturnConfiguration,
    boot: &str,
    owner_start: RawFile<'_>,
) -> Result<Value> {
    keys(
        value,
        &[
            "schema",
            "candidate_id",
            "first_once_candidate",
            "boot_id",
            "source_commit",
            "source_tree",
            "admitted_materials_sha256",
            "joint_policy_sha256",
            "applications",
            "selected_configuration",
            "cell_configuration",
            "unit",
            "original_end_monotonic_ns",
            "lease_sample_monotonic_ns",
            "lease_sample_unix_seconds",
            "owner_expires_unix_seconds",
            "main_epoch",
            "main_custody_sha256",
        ],
    )?;
    ensure(
        value["schema"] == "droidloom.working-source-owner.v1"
            && value["candidate_id"] == configuration.candidate_id
            && value["first_once_candidate"] == configuration.first_once_candidate
            && c::uuid(boot)
            && value["boot_id"] == boot
            && value["source_commit"] == configuration.host_source_commit
            && value["source_tree"] == configuration.host_source_tree
            && value["admitted_materials_sha256"] == configuration.admitted_materials_sha256
            && value["joint_policy_sha256"] == configuration.joint_policy_sha256
            && value["applications"] == program_projection(&configuration.applications)
            && value["selected_configuration"] == program_projection(&configuration.selection)
            && value["cell_configuration"] == program_projection(&configuration.cell)
            && c::digest(field(value, "main_custody_sha256")?),
        "Working CURRENT source origin differs from the actual admitted normal boot",
    )?;
    let unit = &value["unit"];
    keys(
        unit,
        &[
            "unit",
            "invocation",
            "parent_pid",
            "parent_start_ticks",
            "cgroup",
            "cgroup_identity",
            "owner_start_monotonic_ns",
        ],
    )?;
    let invocation = field(unit, "invocation")?;
    let parent = integer(unit, "parent_pid")?;
    let cg = unit["cgroup_identity"]
        .as_array()
        .ok_or("Working CURRENT actual cgroup identity")?;
    ensure(
        unit["unit"] == c::PARENT_UNIT
            && unit["cgroup"] == format!("/sys/fs/cgroup/system.slice/{}", c::PARENT_UNIT)
            && invocation.len() == 32
            && invocation
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && (2..=i32::MAX as u64).contains(&parent)
            && integer(unit, "parent_start_ticks")? > 0
            && cg.len() == 5
            && cg.iter().all(|v| v.as_u64().is_some())
            && cg[0].as_u64().is_some_and(|v| v > 0)
            && cg[1].as_u64().is_some_and(|v| v > 0)
            && cg[2]
                .as_u64()
                .is_some_and(|m| m & 0o170000 == 0o040000 && m & 0o022 == 0)
            && cg[3] == 0
            && cg[4] == 0,
        "Working CURRENT source unit is not the actual fixed original runtime owner comparison",
    )?;
    let main = &value["main_epoch"];
    ensure(
        main.is_object()
            && main["boot_id"] == boot
            && main["cell_host_pid"]
                .as_u64()
                .is_some_and(|p| (2..=u64::from(u32::MAX)).contains(&p))
            && main["framework_host_pid"]
                .as_u64()
                .is_some_and(|p| (2..=u64::from(u32::MAX)).contains(&p))
            && main["framework_start_ticks"]
                .as_u64()
                .is_some_and(|p| p > 0),
        "Working CURRENT source does not describe the same actual Main boot",
    )?;
    let start = integer(unit, "owner_start_monotonic_ns")?;
    let end = c::WorkingSchedule::selected().authorization_end_ns(start)?;
    let sample = integer(value, "lease_sample_monotonic_ns")?;
    let wall = integer(value, "lease_sample_unix_seconds")?;
    ensure(
        sample >= start && sample < end && integer(value, "original_end_monotonic_ns")? == end,
        "Working CURRENT source extended its original monotonic work end",
    )?;
    let expiry = wall
        .checked_add((end - sample).div_ceil(1_000_000_000))
        .and_then(|n| n.checked_add(c::budget::RETIREMENT_SECONDS))
        .ok_or("Working CURRENT source original lease overflow")?;
    ensure(
        integer(value, "owner_expires_unix_seconds")? == expiry,
        "Working CURRENT source renewed or changed its original wall sample",
    )?;
    raw_file(owner_start, 1024 * 1024)?;
    ensure(
        owner_start
            .pin
            .path
            .file_name()
            .is_some_and(|n| n == "OWNER-START.json"),
        "Working CURRENT origin is not bound to its actual owner-start record",
    )?;
    let observed = parse_json(owner_start.raw, 1024 * 1024)?;
    keys(
        &observed,
        &[
            "schema",
            "phase",
            "original_start_monotonic_ns",
            "original_end_monotonic_ns",
            "boot",
            "source_origin",
            "source_publication",
            "source_current_replacement_committed",
            "watchdog",
            "retired_preparation",
            "retirement_observed",
            "permanent_acceptance_granted",
        ],
    )?;
    ensure(
        observed["schema"] == "droidloom.live-working-qualification-owner.v1"
            && observed["phase"] == "Preparing"
            && observed["source_origin"] == *value
            && observed["original_start_monotonic_ns"] == start
            && observed["original_end_monotonic_ns"] == end
            && observed["boot"] == expected_boot(configuration, boot)
            && observed["source_publication"].is_null()
            && observed["source_current_replacement_committed"] == false
            && observed["watchdog"].is_object()
            && observed["retired_preparation"].is_null()
            && observed["retirement_observed"] == false
            && observed["permanent_acceptance_granted"] == false,
        "Working CURRENT manifest origin is not the actual complete initial-owner record",
    )?;
    Ok(
        json!({"acquisition":"normal-returned-working-copy-qualification",
        "acquisition_id":invocation,"active_until_utc":utc_text(expiry)?,
        "generation":configuration.candidate_id,"name":"droidloom-working-qualification",
        "scope":format!("candidate={};boot={boot};unit={}",configuration.candidate_id,c::PARENT_UNIT)}),
    )
}
fn successor(
    before: &Value,
    owner: &Value,
    selection: &FilePin,
    release: &FilePin,
) -> Result<Value> {
    let mut after = before.clone();
    let object = after
        .as_object_mut()
        .ok_or("Working CURRENT original complete object")?;
    object.insert("foreground_owner".into(), owner.clone());
    object.insert(
        "application_qualification_preparations".into(),
        serde_json::to_value(selection)?,
    );
    object.insert(
        "native_application_leaf_release".into(),
        serde_json::to_value(release)?,
    );
    Ok(after)
}
fn evidence(
    kind: Kind,
    binding: &Binding<'_>,
    before: &Current<'_>,
    after: &Current<'_>,
    sources: Option<&Sources<'_>>,
) -> Value {
    json!({"schema":"droidloom.working-qualification-current-comparison.v1","classification":kind.name(),
        "candidate_id":binding.candidate_id,"first_once_candidate":binding.first_once_candidate,
        "intent_sha256":binding.intent_sha256,"return_configuration":binding.return_configuration.pin,
        "observed_candidate_boot_id":binding.candidate_boot_id,
        "before":{"source":reference(before),"full_f9":before.f9},
        "current":{"source":reference(after),"full_f9":after.f9},
        "source_release":sources.map(|s|s.release.pin),
        "source_preimage_copy":sources.map(|s|s.preimage_copy.pin),
        "source_catalog":sources.map(|s|s.catalog.pin),
        "source_selection":sources.map(|s|s.selection.pin),
        "actual_owner_start":binding.owner_start.map(|s|s.pin),
        "changed_json_fields":if kind==Kind::Unchanged{Vec::<&str>::new()}else{
            vec!["foreground_owner","application_qualification_preparations","native_application_leaf_release"]},
        "writer_commit_receipt_observed":false,"writer_outcome_assigned":false,
        "original_inode_continuity_across_boot_claimed":false,
        "current_filesystem_custody_established":false,
        "runtime_authority_reconstructed":false,"production_ready":false})
}
pub(crate) fn classify(
    binding: &Binding<'_>,
    before: &Current<'_>,
    after: &Current<'_>,
    sources: Option<&Sources<'_>>,
) -> Result<Comparison> {
    ensure(
        c::digest(binding.candidate_id)
            && c::digest(binding.first_once_candidate)
            && binding.candidate_id != binding.first_once_candidate
            && c::digest(binding.intent_sha256),
        "Working CURRENT actual binding requires distinct complete candidates and intent",
    )?;
    raw_file(binding.return_configuration, 4 * 1024 * 1024)?;
    let config: c::WorkingReturnConfiguration = serde_json::from_value(parse_json(
        binding.return_configuration.raw,
        4 * 1024 * 1024,
    )?)?;
    config.validate()?;
    ensure(
        config.candidate_id == binding.candidate_id
            && config.first_once_candidate == binding.first_once_candidate
            && config.intent_sha256 == binding.intent_sha256,
        "Working CURRENT return configuration belongs to another admitted owner",
    )?;
    let before_value = current(before)?;
    let after_value = current(after)?;
    ensure(
        before.f9 == config.current_publication.nodes[2].f9
            && before.raw.len() as u64 == config.current_publication.private_preimage.bytes
            && fs::digest(before.raw) == config.current_publication.private_preimage.sha256,
        "CURRENT cold preimage differs from its actual boot-bound normal label migration",
    )?;
    if before.raw == after.raw && before.f9 == after.f9 {
        ensure(
            sources.is_none(),
            "unchanged CURRENT cannot consume an unrelated publication",
        )?;
        if let Some(boot) = binding.candidate_boot_id {
            ensure(
                c::uuid(boot) && boot != config.original_boot_id,
                "unchanged CURRENT optional candidate boot differs",
            )?;
        }
        if let Some(observation) = binding.owner_start {
            let boot = binding
                .candidate_boot_id
                .ok_or("optional actual owner start lacks its independently observed boot")?;
            raw_file(observation, 1024 * 1024)?;
            let observed = parse_json(observation.raw, 1024 * 1024)?;
            origin(&observed["source_origin"], &config, boot, observation)?;
        }
        return Ok(Comparison {
            kind: Kind::Unchanged,
            report: evidence(Kind::Unchanged, binding, before, after, None),
        });
    }
    ensure(
        after.f9[6] < 2 * 1024 * 1024,
        "Working CURRENT normal successor exceeds its strict publication bound",
    )?;
    ensure(
        after.f9[0] == before.f9[0] && after.f9[1] != before.f9[1],
        "Working CURRENT successor must be a distinct inode on the same original filesystem",
    )?;
    let source =
        sources.ok_or("changed CURRENT lacks its actual complete normal publication sources")?;
    let boot = binding
        .candidate_boot_id
        .ok_or("Working CURRENT successor has no independently observed candidate boot")?;
    ensure(
        c::uuid(boot) && boot != config.original_boot_id,
        "Working CURRENT successor is not a separately observed selected boot",
    )?;
    let owner_start = binding
        .owner_start
        .ok_or("Working CURRENT successor has no actual initial-owner record")?;
    raw_file(source.release, 65536)?;
    raw_file(source.preimage_copy, 2 * 1024 * 1024)?;
    raw_file(source.catalog, 65536)?;
    raw_file(source.selection, 1024 * 1024)?;
    ensure(
        source.release.pin.path
            == PathBuf::from(format!(
                "{ROOT}/releases/{}.json",
                source.release.pin.sha256
            ))
            && source.preimage_copy.pin.path
                == PathBuf::from(format!(
                    "{ROOT}/current-preimages/{}.json",
                    source.preimage_copy.pin.sha256
                ))
            && source.catalog.pin.path
                == PathBuf::from(format!(
                    "{ROOT}/catalogs/{}.json",
                    source.catalog.pin.sha256
                )),
        "Working CURRENT publication is outside the fixed normal content-addressed namespace",
    )?;
    let selection = fixed_leaf_sources()?;
    ensure(
        serde_json::to_value(source.selection.pin)? == serde_json::to_value(&selection)?
            && source.catalog.raw == CATALOG
            && source.preimage_copy.raw == before.raw,
        "Working CURRENT publication changed its original body or independently compiled leaf sources",
    )?;
    let manifest = parse_json(source.release.raw, 65536)?;
    keys(
        &manifest,
        &[
            "schema",
            "protocol",
            "binary",
            "selection",
            "catalog",
            "foreground_owner",
            "owner_expires_unix_seconds",
            "before_current",
            "before_current_copy",
            "source_tree",
            "source_commit",
            "working_owner",
            "runtime_qualified",
            "production_ready",
        ],
    )?;
    ensure(
        manifest["schema"] == "pocket4-native-application-leaf-release-v2"
            && manifest["protocol"] == "droidloom-gallery-image-custody-v1"
            && manifest["runtime_qualified"] == false
            && manifest["production_ready"] == false
            && config.applications.bytes <= 64 * 1024 * 1024
            && manifest["binary"]
                == json!({"path":c::APPLICATIONS_EXECUTABLE,
            "bytes":config.applications.bytes,"sha256":config.applications.sha256})
            && manifest["selection"] == serde_json::to_value(source.selection.pin)?
            && manifest["catalog"] == serde_json::to_value(source.catalog.pin)?
            && manifest["before_current_copy"] == serde_json::to_value(source.preimage_copy.pin)?
            && manifest["source_commit"] == config.host_source_commit
            && manifest["source_tree"] == config.host_source_tree
            && manifest["before_current"]
                == json!({"path":CURRENT,"bytes":before.raw.len() as u64,
            "sha256":fs::digest(before.raw),"f9":before.f9}),
        "Working CURRENT manifest changed its complete actual original preimage or selected normal bytes",
    )?;
    let owner = origin(&manifest["working_owner"], &config, boot, owner_start)?;
    ensure(
        manifest["foreground_owner"] == owner
            && manifest["owner_expires_unix_seconds"]
                == manifest["working_owner"]["owner_expires_unix_seconds"],
        "Working CURRENT foreground record differs from the original normal owner",
    )?;
    let expected = successor(
        &before_value,
        &owner,
        source.selection.pin,
        source.release.pin,
    )?;
    let mut expected_raw = serde_json::to_vec(&expected)?;
    expected_raw.push(b'\n');
    ensure(
        after_value == expected && after.raw == expected_raw,
        "Working CURRENT is not the complete exact normal three-field successor",
    )?;
    Ok(Comparison {
        kind: Kind::ExactOwnedSuccessor,
        report: evidence(
            Kind::ExactOwnedSuccessor,
            binding,
            before,
            after,
            Some(source),
        ),
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    const BOOT: &str = "11111111-2222-4333-8444-555555555555";
    const ORIGINAL_BOOT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const SELECTED: &[u8] = include_bytes!(
        "../../../runtime/droidloom-applications/tests/fixtures/selection-14-20261126.json"
    );
    struct Owned {
        pin: FilePin,
        raw: Vec<u8>,
    }
    impl Owned {
        fn new(path: impl Into<PathBuf>, raw: Vec<u8>) -> Self {
            Self {
                pin: FilePin {
                    path: path.into(),
                    bytes: raw.len() as u64,
                    sha256: fs::digest(&raw),
                },
                raw,
            }
        }
        fn content(kind: &str, raw: Vec<u8>) -> Self {
            let path = format!("{ROOT}/{kind}/{}.json", fs::digest(&raw));
            Self::new(path, raw)
        }
        fn json(path: impl Into<PathBuf>, value: &Value) -> Self {
            Self::new(path, serde_json::to_vec(value).unwrap())
        }
        fn read(&self) -> RawFile<'_> {
            RawFile {
                pin: &self.pin,
                raw: &self.raw,
            }
        }
        fn value(&self) -> Value {
            serde_json::from_slice(&self.raw).unwrap()
        }
    }
    fn config() -> c::WorkingReturnConfiguration {
        let payload = |digit: &str| c::PayloadPin {
            bytes: 10000,
            sha256: digit.repeat(64),
        };
        c::WorkingReturnConfiguration {
            schema: "droidloom.working-qualification-return.v1".into(),
            intent_sha256: "9".repeat(64),
            candidate_id: "a".repeat(64),
            first_once_candidate: "b".repeat(64),
            original_boot_id: ORIGINAL_BOOT.into(),
            original_kernel: c::ORIGINAL_KERNEL.into(),
            original_entry: c::ORIGINAL_ENTRY.into(),
            root_uuid: c::ROOT_UUID.into(),
            early_config_sha256: "e".repeat(64),
            admitted_materials_sha256: "f".repeat(64),
            joint_policy_sha256: "1".repeat(64),
            host_source_commit: "2".repeat(40),
            host_source_tree: "3".repeat(40),
            recovery: c::WorkingBootSpec {
                schema: "droidloom.working-qualification-boot.v1".into(),
                kind: c::KIND.into(),
                candidate_id: "a".repeat(64),
                first_once_candidate: "b".repeat(64),
                helper_bytes: 10000,
                helper_sha256: "c".repeat(64),
                kernel_release: c::KERNEL.into(),
                kernel_sha256: c::KERNEL_SHA.into(),
                kernel_config_sha256: c::CONFIG_SHA.into(),
                module_relative: c::MODULE_REL.into(),
                module_bytes: c::MODULE_BYTES,
                module_sha256: c::MODULE_SHA.into(),
                panic_seconds: 10,
                schedule: c::WorkingSchedule::selected(),
            },
            executable: payload("4"),
            applications: payload("5"),
            current_publication: c::current_publication::test_fixture(),
            maintenance: payload("6"),
            installation: payload("7"),
            cell: payload("8"),
            selection: payload("9"),
            feishu_readonly_fixture: None,
            production_commit: None,
        }
    }
    fn identity(ino: u64, len: usize) -> [u64; 9] {
        [
            66306,
            ino,
            0o100600,
            1000,
            1000,
            1,
            len as u64,
            1_800_000_000_000_000_000,
            1_800_000_000_000_000_001,
        ]
    }
    pub(super) struct Fixture {
        configuration: c::WorkingReturnConfiguration,
        config_file: Owned,
        owner: Owned,
        release: Owned,
        copy: Owned,
        catalog: Owned,
        selection: Owned,
        before_raw: Vec<u8>,
        before_f9: [u64; 9],
        after_raw: Vec<u8>,
        after_f9: [u64; 9],
    }
    impl Fixture {
        pub(super) fn new() -> Self {
            let mut c = config();
            let before_raw =
                br#"{"account_status":{"keep":"untouched"},"production_ready":false,"prior":1}"#
                    .to_vec();
            let before_f9 = identity(123, before_raw.len());
            c.current_publication.nodes[2].f9 = before_f9;
            c.current_publication.private_preimage.bytes = before_raw.len() as u64;
            c.current_publication.private_preimage.sha256 = fs::digest(&before_raw);
            c.validate().unwrap();
            let config_file = Owned::json(c::RETURN_CONFIG, &serde_json::to_value(&c).unwrap());
            let copy = Owned::content("current-preimages", before_raw.clone());
            let catalog = Owned::content("catalogs", CATALOG.to_vec());
            let selection = Owned::new(SELECTION_PATH, SELECTED.to_vec());
            assert_eq!(selection.pin.bytes, SELECTION_BYTES);
            assert_eq!(selection.pin.sha256, SELECTION_SHA);
            let start = 100_000_000_000u64;
            let sample = start + 1_000_000_000;
            let end = c::WorkingSchedule::selected()
                .authorization_end_ns(start)
                .unwrap();
            let wall = 1_800_000_000u64;
            let expiry =
                wall + (end - sample).div_ceil(1_000_000_000) + c::budget::RETIREMENT_SECONDS;
            let source_origin = json!({"schema":"droidloom.working-source-owner.v1",
                "candidate_id":c.candidate_id,"first_once_candidate":c.first_once_candidate,"boot_id":BOOT,
                "source_commit":c.host_source_commit,"source_tree":c.host_source_tree,
                "admitted_materials_sha256":c.admitted_materials_sha256,"joint_policy_sha256":c.joint_policy_sha256,
                "applications":program_projection(&c.applications),"selected_configuration":program_projection(&c.selection),
                "cell_configuration":program_projection(&c.cell),
                "unit":{"unit":c::PARENT_UNIT,"invocation":"d".repeat(32),"parent_pid":123,"parent_start_ticks":456,
                    "cgroup":format!("/sys/fs/cgroup/system.slice/{}",c::PARENT_UNIT),
                    "cgroup_identity":[1,2,0o040755,0,0],"owner_start_monotonic_ns":start},
                "original_end_monotonic_ns":end,"lease_sample_monotonic_ns":sample,
                "lease_sample_unix_seconds":wall,"owner_expires_unix_seconds":expiry,
                "main_epoch":{"boot_id":BOOT,"cell_host_pid":789,"framework_host_pid":790,"framework_start_ticks":1234},
                "main_custody_sha256":"e".repeat(64)});
            let owner = Owned::json(
                "/actual/runtime-evidence/OWNER-START.json",
                &json!({"schema":"droidloom.live-working-qualification-owner.v1","phase":"Preparing",
                    "original_start_monotonic_ns":start,"original_end_monotonic_ns":end,
                    "boot":expected_boot(&c,BOOT),"source_origin":source_origin,"source_publication":null,
                    "source_current_replacement_committed":false,
                    "watchdog":{"fixture_comparison_only":true},"retired_preparation":null,
                    "retirement_observed":false,"permanent_acceptance_granted":false}),
            );
            let foreground = origin(&source_origin, &c, BOOT, owner.read()).unwrap();
            let manifest = json!({"schema":"pocket4-native-application-leaf-release-v2",
                "protocol":"droidloom-gallery-image-custody-v1",
                "binary":{"path":c::APPLICATIONS_EXECUTABLE,"bytes":c.applications.bytes,"sha256":c.applications.sha256},
                "selection":selection.pin,"catalog":catalog.pin,"foreground_owner":foreground,
                "owner_expires_unix_seconds":expiry,
                "before_current":{"path":CURRENT,"bytes":before_raw.len(),"sha256":fs::digest(&before_raw),"f9":before_f9},
                "before_current_copy":copy.pin,"source_tree":c.host_source_tree,"source_commit":c.host_source_commit,
                "working_owner":source_origin,"runtime_qualified":false,"production_ready":false});
            let mut f = Self {
                configuration: c,
                config_file,
                owner,
                release: Owned::content("releases", vec![b'0']),
                copy,
                catalog,
                selection,
                before_raw,
                before_f9,
                after_raw: Vec::new(),
                after_f9: identity(124, 0),
            };
            f.publish(manifest);
            f
        }
        pub(super) fn binding(&self) -> Binding<'_> {
            Binding {
                candidate_id: &self.configuration.candidate_id,
                first_once_candidate: &self.configuration.first_once_candidate,
                intent_sha256: &self.configuration.intent_sha256,
                return_configuration: self.config_file.read(),
                candidate_boot_id: Some(BOOT),
                owner_start: Some(self.owner.read()),
            }
        }
        fn sources(&self) -> Sources<'_> {
            Sources {
                release: self.release.read(),
                preimage_copy: self.copy.read(),
                catalog: self.catalog.read(),
                selection: self.selection.read(),
            }
        }
        pub(super) fn before(&self) -> Current<'_> {
            Current {
                raw: &self.before_raw,
                f9: self.before_f9,
            }
        }
        fn after(&self) -> Current<'_> {
            Current {
                raw: &self.after_raw,
                f9: self.after_f9,
            }
        }
        fn check(&self) -> Result<Comparison> {
            classify(
                &self.binding(),
                &self.before(),
                &self.after(),
                Some(&self.sources()),
            )
        }
        fn publish(&mut self, manifest: Value) {
            self.release = Owned::content("releases", serde_json::to_vec(&manifest).unwrap());
            let expected = successor(
                &serde_json::from_slice(&self.before_raw).unwrap(),
                &manifest["foreground_owner"],
                &self.selection.pin,
                &self.release.pin,
            )
            .unwrap();
            self.after_raw = serde_json::to_vec(&expected).unwrap();
            self.after_raw.push(b'\n');
            self.after_f9[6] = self.after_raw.len() as u64;
        }
        fn update_origin(&mut self, source: Value) {
            let mut owner = self.owner.value();
            owner["source_origin"] = source.clone();
            owner["original_start_monotonic_ns"] =
                source["unit"]["owner_start_monotonic_ns"].clone();
            owner["original_end_monotonic_ns"] = source["original_end_monotonic_ns"].clone();
            self.owner = Owned::json(self.owner.pin.path.clone(), &owner);
            let mut manifest = self.release.value();
            manifest["working_owner"] = source.clone();
            manifest["owner_expires_unix_seconds"] = source["owner_expires_unix_seconds"].clone();
            manifest["foreground_owner"]["active_until_utc"] =
                json!(utc_text(source["owner_expires_unix_seconds"].as_u64().unwrap()).unwrap());
            self.publish(manifest);
        }
    }

    #[test]
    fn working_current_unchanged_requires_identical_whole_bytes_and_f9() -> Result<()> {
        let f = Fixture::new();
        let mut b = f.binding();
        b.candidate_boot_id = None;
        b.owner_start = None;
        let same = classify(&b, &f.before(), &f.before(), None)?;
        assert_eq!(same.kind, Kind::Unchanged);
        assert!(classify(&b, &f.before(), &f.before(), Some(&f.sources())).is_err());
        let mut replaced = f.before();
        replaced.f9[1] += 1;
        assert!(classify(&b, &f.before(), &replaced, None).is_err());
        for index in [2usize, 3, 4, 5, 6, 7, 8] {
            let mut changed = f.before();
            changed.f9[index] += 1;
            assert!(classify(&b, &f.before(), &changed, None).is_err());
        }
        classify(&f.binding(), &f.before(), &f.before(), None)?;
        Ok(())
    }
    #[test]
    fn working_current_exact_successor_is_comparison_without_commit_or_authority() -> Result<()> {
        let f = Fixture::new();
        let result = f.check()?;
        assert_eq!(result.kind, Kind::ExactOwnedSuccessor);
        assert_eq!(
            result.report["changed_json_fields"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        for name in [
            "writer_commit_receipt_observed",
            "writer_outcome_assigned",
            "original_inode_continuity_across_boot_claimed",
            "current_filesystem_custody_established",
            "runtime_authority_reconstructed",
            "production_ready",
        ] {
            assert_eq!(result.report[name], false);
        }
        let after: Value = serde_json::from_slice(&f.after_raw)?;
        assert_eq!(after["account_status"], json!({"keep":"untouched"}));
        assert_eq!(after["prior"], 1);
        assert_eq!(result.report["before"]["full_f9"][8], f.before_f9[8]);
        Ok(())
    }
    #[test]
    fn working_current_rejects_missing_or_foreign_actual_boot_and_initial_owner() {
        let f = Fixture::new();
        let mut b = f.binding();
        b.owner_start = None;
        assert!(classify(&b, &f.before(), &f.after(), Some(&f.sources())).is_err());
        let mut b = f.binding();
        b.candidate_boot_id = None;
        assert!(classify(&b, &f.before(), &f.after(), Some(&f.sources())).is_err());
        let mut b = f.binding();
        b.candidate_boot_id = Some(ORIGINAL_BOOT);
        assert!(classify(&b, &f.before(), &f.after(), Some(&f.sources())).is_err());
        for (pointer, value) in [
            ("/phase", json!("Complete")),
            ("/source_current_replacement_committed", json!(true)),
            ("/source_origin/candidate_id", json!("f".repeat(64))),
            ("/boot/actual_boot_id", json!(ORIGINAL_BOOT)),
        ] {
            let mut changed = f.owner.value();
            *changed.pointer_mut(pointer).unwrap() = value;
            let owned = Owned::json(f.owner.pin.path.clone(), &changed);
            let mut b = f.binding();
            b.owner_start = Some(owned.read());
            assert!(
                classify(&b, &f.before(), &f.after(), Some(&f.sources())).is_err(),
                "{pointer}"
            );
        }
    }
    #[test]
    fn working_current_rejects_duplicate_json_keys_and_noncanonical_successor_bytes() {
        for raw in [
            br#"{"x":1,"x":2}"#.as_slice(),
            br#"{"x":{"a":1,"a":1}}"#.as_slice(),
            br#"{"x":[{"a":null,"a":null}]}"#.as_slice(),
        ] {
            assert!(parse_json(raw, 1024).is_err());
        }
        let mut f = Fixture::new();
        let mut manifest = f.release.value();
        manifest["production_ready"] = json!(0);
        f.publish(manifest);
        assert!(f.check().is_err());
        let mut f = Fixture::new();
        f.after_raw.insert(0, b' ');
        f.after_f9[6] = f.after_raw.len() as u64;
        assert!(f.check().is_err());
        let mut f = Fixture::new();
        f.release
            .raw
            .splice(1..1, b"\"production_ready\":false,".iter().copied());
        f.release = Owned::content("releases", f.release.raw.clone());
        assert!(f.check().is_err());
    }
    #[test]
    fn working_current_rejects_manifest_preimage_transplants_even_with_new_digest() {
        for (pointer, value) in [
            ("/before_current/f9/8", json!(1u64)),
            ("/before_current/sha256", json!("f".repeat(64))),
            ("/before_current/bytes", json!(1)),
            (
                "/before_current_copy/path",
                json!("/etc/droidloom/native-application-leaves/current-preimages/foreign.json"),
            ),
        ] {
            let mut f = Fixture::new();
            let mut manifest = f.release.value();
            *manifest.pointer_mut(pointer).unwrap() = value;
            f.publish(manifest);
            assert!(f.check().is_err(), "{pointer}");
        }
        let mut f = Fixture::new();
        f.copy = Owned::content("current-preimages", br#"{"other":true}"#.to_vec());
        let mut manifest = f.release.value();
        manifest["before_current_copy"] = serde_json::to_value(&f.copy.pin).unwrap();
        f.publish(manifest);
        assert!(f.check().is_err());
    }
    #[test]
    fn working_current_rejects_extended_shared_end_or_lease_even_with_matching_owner_start() {
        for field_name in ["original_end_monotonic_ns", "owner_expires_unix_seconds"] {
            let mut f = Fixture::new();
            let mut source = f.release.value()["working_owner"].clone();
            source[field_name] = json!(source[field_name].as_u64().unwrap() + 1);
            f.update_origin(source);
            assert!(f.check().is_err(), "{field_name}");
        }
        let mut f = Fixture::new();
        let mut source = f.release.value()["working_owner"].clone();
        source["unit"]["owner_start_monotonic_ns"] = json!(601_000_000_000u64);
        f.update_origin(source);
        assert!(f.check().is_err());
        let mut f = Fixture::new();
        let mut source = f.release.value()["working_owner"].clone();
        source["lease_sample_monotonic_ns"] = source["original_end_monotonic_ns"].clone();
        f.update_origin(source);
        assert!(f.check().is_err());
    }
    #[test]
    fn working_current_rejects_substituted_compiled_catalog_selection_or_source_namespace() {
        let mut f = Fixture::new();
        f.catalog = Owned::content("catalogs", br#"{"foreign":true}"#.to_vec());
        let mut manifest = f.release.value();
        manifest["catalog"] = serde_json::to_value(&f.catalog.pin).unwrap();
        f.publish(manifest);
        assert!(f.check().is_err());
        let mut f = Fixture::new();
        f.selection = Owned::new(SELECTION_PATH, br#"{"foreign":true}"#.to_vec());
        let mut manifest = f.release.value();
        manifest["selection"] = serde_json::to_value(&f.selection.pin).unwrap();
        f.publish(manifest);
        assert!(f.check().is_err());
        let mut f = Fixture::new();
        f.release.pin.path = PathBuf::from(format!("/foreign/{}.json", f.release.pin.sha256));
        assert!(f.check().is_err());
    }
    #[test]
    fn working_current_rejects_in_place_or_unrelated_whole_object_changes() {
        let mut f = Fixture::new();
        f.after_f9[0..2].copy_from_slice(&f.before_f9[0..2]);
        assert!(f.check().is_err());
        let mut f = Fixture::new();
        let mut after: Value = serde_json::from_slice(&f.after_raw).unwrap();
        after["account_status"]["keep"] = json!("changed");
        f.after_raw = serde_json::to_vec(&after).unwrap();
        f.after_raw.push(b'\n');
        f.after_f9[6] = f.after_raw.len() as u64;
        assert!(f.check().is_err());
        for name in ["runtime_qualified", "production_ready"] {
            let mut f = Fixture::new();
            let mut manifest = f.release.value();
            manifest[name] = json!(true);
            f.publish(manifest);
            assert!(f.check().is_err());
        }
    }
    #[test]
    fn working_current_preserves_original_inclusive_bound_but_strict_successor_bound() -> Result<()>
    {
        let f = Fixture::new();
        let mut raw = vec![b' '; 2 * 1024 * 1024];
        raw[0] = b'{';
        raw[1] = b'}';
        let value = Current {
            f9: identity(123, raw.len()),
            raw: &raw,
        };
        let mut c = config();
        c.current_publication.nodes[2].f9 = value.f9;
        c.current_publication.private_preimage.bytes = raw.len() as u64;
        c.current_publication.private_preimage.sha256 = fs::digest(&raw);
        let config_file = Owned::json(c::RETURN_CONFIG, &serde_json::to_value(&c)?);
        let mut b = f.binding();
        b.return_configuration = config_file.read();
        b.candidate_boot_id = None;
        b.owner_start = None;
        assert_eq!(classify(&b, &value, &value, None)?.kind, Kind::Unchanged);
        let mut after = value;
        after.f9[1] = 124;
        assert!(classify(&f.binding(), &f.before(), &after, Some(&f.sources())).is_err());
        raw.push(b' ');
        let over = Current {
            f9: identity(123, raw.len()),
            raw: &raw,
        };
        assert!(classify(&b, &over, &over, None).is_err());
        Ok(())
    }
    #[test]
    fn working_current_successor_cannot_cross_the_original_filesystem() {
        let mut f = Fixture::new();
        f.after_f9[0] += 1;
        assert!(f.check().is_err());
        f.after_f9[1] = f.before_f9[1];
        assert!(f.check().is_err());
    }

    #[test]
    fn working_current_requires_the_actual_initial_owner_field_set() {
        let f = Fixture::new();
        for value in [json!("not_committed"), json!("unknown"), Value::Null] {
            let mut owner = f.owner.value();
            owner["source_current_replacement_outcome"] = value;
            let raw = Owned::json(f.owner.pin.path.clone(), &owner);
            let mut binding = f.binding();
            binding.owner_start = Some(raw.read());
            assert!(classify(&binding, &f.before(), &f.after(), Some(&f.sources())).is_err());
        }
        let mut owner = f.owner.value();
        owner
            .as_object_mut()
            .unwrap()
            .remove("source_current_replacement_committed");
        let raw = Owned::json(f.owner.pin.path.clone(), &owner);
        let mut binding = f.binding();
        binding.owner_start = Some(raw.read());
        assert!(classify(&binding, &f.before(), &f.after(), Some(&f.sources())).is_err());
    }

    #[test]
    fn working_current_keeps_current_optional_production_binding() -> Result<()> {
        let mut f = Fixture::new();
        f.configuration.production_commit = Some(c::PayloadPin {
            bytes: 512,
            sha256: "d".repeat(64),
        });
        f.configuration.validate()?;
        f.config_file = Owned::json(c::RETURN_CONFIG, &serde_json::to_value(&f.configuration)?);
        let result = f.check()?;
        assert_eq!(result.kind, Kind::ExactOwnedSuccessor);
        assert_eq!(
            result.report["return_configuration"],
            serde_json::to_value(&f.config_file.pin)?
        );
        assert_eq!(result.report["production_ready"], false);
        Ok(())
    }
}
