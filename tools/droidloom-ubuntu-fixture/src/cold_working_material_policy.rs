//! Source-owned public materials for initial and returned-copy qualification.
//! New admissions use the same compiled current application table. Exact r6
//! history remains readable for recovery; neither a caller batch name nor an
//! input report can authorize an older batch for a new first boot.
use crate::{
    Result,
    boot_files::FilePin,
    boot_public_apks::{self, VerifiedInputs, VerifiedSourceDocument},
    ensure, fs,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[path = "cold_working_public_apks.rs"]
mod publication;
pub(super) use publication::PublishedApks;

const ADMISSIONS: &str =
    include_str!("../../../runtime/droidloom-applications/src/runtime_identity_admissions.json");
const CURRENT_BATCH: &str = "p4-continued-production-20261127-2ab09bea-r1-apps41-current-r2";
const LEGACY_ONCE_BATCH: &str = "p4-public-apk-candidate-4b91-r6";
const MAX_DOCUMENT: u64 = 16 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PublicMaterialInputs {
    pub(super) selection: FilePin,
    pub(super) signature_receipt: FilePin,
    pub(super) normal_import: FilePin,
    pub(super) normal_input_verification: FilePin,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BytesPin {
    bytes: u64,
    sha256: String,
}
impl BytesPin {
    fn valid(&self) -> bool {
        self.bytes > 0 && self.bytes <= MAX_DOCUMENT && fs::valid_digest(&self.sha256)
    }
    fn matches(&self, pin: &FilePin) -> bool {
        self.bytes == pin.bytes && self.sha256 == pin.sha256
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Admission {
    id: String,
    selection: BytesPin,
    signature_receipt: BytesPin,
    normal_import: BytesPin,
    normal_input_verification: BytesPin,
    package_count: usize,
    apk_file_count: usize,
    apk_total_bytes: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Admissions {
    schema: String,
    batches: Vec<Admission>,
}

fn admissions(source: &str) -> Result<Vec<Admission>> {
    let values: Admissions = serde_json::from_str(source)?;
    ensure(
        values.schema == "droidloom.application-material-admissions.v1"
            && !values.batches.is_empty()
            && values.batches.len() <= 32,
        "compiled application material table schema or bound differs",
    )?;
    let mut ids = BTreeSet::new();
    let mut selections = BTreeSet::new();
    let mut imports = BTreeSet::new();
    for a in &values.batches {
        ensure(
            !a.id.is_empty()
                && ids.insert(a.id.as_str())
                && selections.insert((a.selection.bytes, a.selection.sha256.as_str()))
                && imports.insert((a.normal_import.bytes, a.normal_import.sha256.as_str()))
                && matches!(a.package_count, 39 | 41)
                && a.apk_file_count >= a.package_count
                && a.apk_file_count <= a.package_count * 32
                && a.apk_total_bytes > 0
                && [
                    &a.selection,
                    &a.signature_receipt,
                    &a.normal_import,
                    &a.normal_input_verification,
                ]
                .into_iter()
                .all(BytesPin::valid),
            "compiled application admission is malformed or ambiguous",
        )?;
    }
    Ok(values.batches)
}

fn current_admission(source: &str) -> Result<Admission> {
    admissions(source)?
        .into_iter()
        .find(|a| a.id == CURRENT_BATCH)
        .ok_or_else(|| {
            "new qualification requires its source-reviewed current application admission".into()
        })
}

fn first_once_admission(source: &str, input: &FilePin, returned: bool) -> Result<Admission> {
    admissions(source)?
        .into_iter()
        .find(|a| {
            (a.id == CURRENT_BATCH || (returned && a.id == LEGACY_ONCE_BATCH))
                && a.normal_import.matches(input)
        })
        .ok_or_else(|| {
            "first-once public input differs from its permitted exact source admission".into()
        })
}

fn source_rows(value: &Value) -> Result<BTreeMap<String, (u64, String, bool)>> {
    let rows = value["sources"]
        .as_array()
        .ok_or("normal public source roster absent")?;
    ensure(
        !rows.is_empty() && rows.len() <= 41 * 32 + 16,
        "normal public source bound",
    )?;
    let mut result = BTreeMap::new();
    for row in rows {
        let pin: FilePin = serde_json::from_value(row["source"].clone())?;
        let path = fs::absolute_string(&pin.path)?;
        let apk = row["apk"]
            .as_bool()
            .ok_or("normal public source kind absent")?;
        ensure(
            pin.bytes > 0
                && fs::valid_digest(&pin.sha256)
                && row["complete_sha256_verified"] == true
                && result.insert(path, (pin.bytes, pin.sha256, apk)).is_none(),
            "normal public source is malformed or duplicated",
        )?;
    }
    Ok(result)
}
fn normal_report(value: &Value, admission: &Admission) -> Result<()> {
    ensure(
        value["schema"] == "droidloom.public-apk-inputs-verified.v1"
            && value["scope"] == "source_materials_only"
            && value["package_count"].as_u64() == Some(admission.package_count as u64)
            && value["apk_file_count"].as_u64() == Some(admission.apk_file_count as u64)
            && value["applications_installed"] == 0
            && value["application_business_accepted"] == false
            && value["guest_qualified"] == false
            && value["production_ready"] == false,
        "public material input is not the exact normal source-only contract",
    )?;
    let rows = source_rows(value)?;
    let apks: Vec<_> = rows.values().filter(|row| row.2).collect();
    let bytes = apks
        .iter()
        .try_fold(0_u64, |sum, row| sum.checked_add(row.0))
        .ok_or("public APK total overflow")?;
    ensure(
        apks.len() == admission.apk_file_count && bytes == admission.apk_total_bytes,
        "actual normal public APK closure differs from its compiled admission",
    )
}

fn first_once_report(input: &FilePin, report: &Value, admission: &Admission) -> Result<()> {
    normal_report(report, admission)?;
    let recorded: FilePin = serde_json::from_value(report["import"].clone())?;
    ensure(
        super::same_pin(&recorded, input)
            && admission.normal_import.matches(input)
            && report["files_staged"] == false
            && report["original_userdata_imported"] == false,
        "first-once source report changed its exact import or claimed runtime effects",
    )?;
    let rows = source_rows(report)?;
    let preparation = &report["prospective_runtime_preparation_inputs"];
    let selection: FilePin = serde_json::from_value(preparation["selection"].clone())?;
    let signature: FilePin = serde_json::from_value(preparation["source_receipt"].clone())?;
    ensure(
        admission.selection.matches(&selection) && admission.signature_receipt.matches(&signature),
        "first-once source report mixed selected or signer commitments",
    )?;
    ensure(
        rows.get(&fs::absolute_string(&input.path)?)
            == Some(&(input.bytes, input.sha256.clone(), false)),
        "first-once source report lost its completely verified import",
    )?;
    // Preparation pins name future guest destinations, whereas source rows
    // retain original input paths. Compare their complete byte commitments.
    for pin in [&selection, &signature] {
        ensure(
            rows.values()
                .filter(|row| **row == (pin.bytes, pin.sha256.clone(), false))
                .count()
                == 1,
            "first-once source report lost a unique verified selected or signer document",
        )?;
    }
    Ok(())
}

/// Reject obsolete inputs before acquiring a new owner or creating its work.
/// Restoring an existing r6 transaction is a separate, history-bound path below.
pub(super) fn require_current_first_once_input(input: &FilePin) -> Result<()> {
    first_once_admission(ADMISSIONS, input, false)?;
    Ok(())
}

/// This runs the ordinary full-byte verifier; it never stages or installs APKs.
pub(super) fn verify_first_once_public_inputs(input: &FilePin) -> Result<Value> {
    let admission = first_once_admission(ADMISSIONS, input, false)?;
    let actual = boot_public_apks::observe_inputs(&input.path, &input.sha256)?;
    first_once_report(input, actual.report(), &admission)?;
    actual.revalidate()?;
    Ok(actual.report().clone())
}

/// The caller already holds the actual saved plan, admitted report and journal.
/// Only those exact r6/current41 commitments may describe a returned transaction;
/// this check neither creates a new owner nor advances its boot/return history.
pub(super) fn verify_returned_first_once_public_inputs(
    input: &FilePin,
    report: &Value,
) -> Result<()> {
    let admission = first_once_admission(ADMISSIONS, input, true)?;
    first_once_report(input, report, &admission)
}

/// Only the actual normal verifier and compiled source table construct this.
/// All four documents and all actual normal material descriptors remain held.
pub(super) struct CurrentPublicMaterials {
    documents: Vec<VerifiedSourceDocument>,
    gate_registry: VerifiedSourceDocument,
    actual: VerifiedInputs,
    admission: Admission,
}
impl CurrentPublicMaterials {
    pub(super) fn publish_apks(&self, candidate: &str) -> Result<PublishedApks> {
        PublishedApks::publish(self, candidate)
    }
    pub(super) fn admit(inputs: &PublicMaterialInputs) -> Result<Self> {
        let admission = current_admission(ADMISSIONS)?;
        let pairs = [
            (&inputs.selection, &admission.selection),
            (&inputs.signature_receipt, &admission.signature_receipt),
            (&inputs.normal_import, &admission.normal_import),
            (
                &inputs.normal_input_verification,
                &admission.normal_input_verification,
            ),
        ];
        let mut documents = Vec::new();
        for (pin, expected) in pairs {
            ensure(
                expected.matches(pin),
                "H2 document differs from its compiled current commitment",
            )?;
            documents.push(VerifiedSourceDocument::observe(pin, MAX_DOCUMENT)?);
        }
        let import = documents[2].json(MAX_DOCUMENT)?;
        let selected: FilePin = serde_json::from_value(import["selection"].clone())?;
        let signature: FilePin = serde_json::from_value(import["source_receipt"].clone())?;
        ensure(
            super::same_pin(&selected, &inputs.selection)
                && super::same_pin(&signature, &inputs.signature_receipt),
            "normal import did not consume these exact selected and signature documents",
        )?;
        let gate_pin: FilePin = serde_json::from_value(import["gate_registry"].clone())?;
        let expected = include_bytes!(
            "../../droidloom-update/resources/working-preparation/apps41/APP-RELEASE-GATES.json"
        );
        ensure(
            gate_pin.bytes == expected.len() as u64 && gate_pin.sha256 == fs::digest(expected),
            "normal import gate registry differs from the complete compiled current source",
        )?;
        let gate_registry = VerifiedSourceDocument::observe(&gate_pin, MAX_DOCUMENT)?;
        ensure(
            gate_registry.bytes(MAX_DOCUMENT)? == expected,
            "actual held source gate registry bytes differ",
        )?;
        let original_report = documents[3].json(MAX_DOCUMENT)?;
        normal_report(&original_report, &admission)?;
        let old_import: FilePin = serde_json::from_value(original_report["import"].clone())?;
        ensure(
            super::same_pin(&old_import, &inputs.normal_import),
            "normal source receipt has another import",
        )?;

        let actual = boot_public_apks::observe_inputs(
            &inputs.normal_import.path,
            &inputs.normal_import.sha256,
        )?;
        normal_report(actual.report(), &admission)?;
        ensure(
            source_rows(actual.report())? == source_rows(&original_report)?,
            "fresh actual public input roster differs from the admitted normal source receipt",
        )?;
        let result = Self {
            documents,
            gate_registry,
            actual,
            admission,
        };
        result.revalidate()?;
        Ok(result)
    }
    pub(super) fn revalidate(&self) -> Result<()> {
        for document in &self.documents {
            document.revalidate()?;
        }
        self.gate_registry.revalidate()?;
        self.actual.revalidate()
    }
    pub(super) fn documents(&self) -> &[VerifiedSourceDocument] {
        &self.documents
    }
    pub(super) fn gate_registry(&self) -> &VerifiedSourceDocument {
        &self.gate_registry
    }
    pub(super) fn report(&self) -> Value {
        json!({
            "schema":"droidloom.working-qualification-public-materials.v1",
            "compiled_admission":self.admission,
            "compiled_table_sha256":fs::digest(ADMISSIONS.as_bytes()),
            "documents":self.documents.iter().map(|v| json!({
                "source":v.pin(),"identity":v.identity()
            })).collect::<Vec<_>>(),
            "gate_registry":{"source":self.gate_registry.pin(),"identity":self.gate_registry.identity()},
            "actual_normal_input_verification":self.actual.report(),
            "first_once_r6_history_changed":false,
            "runtime_or_business_authority":false
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn table(id: &str) -> Value {
        let pin = |letter: &str| json!({"bytes":1,"sha256":letter.repeat(64)});
        json!({"schema":"droidloom.application-material-admissions.v1","batches":[{
            "id":id,"selection":pin("a"),"signature_receipt":pin("b"),
            "normal_import":pin("c"),"normal_input_verification":pin("d"),
            "package_count":39,"apk_file_count":39,"apk_total_bytes":39
        }]})
    }

    fn compiled(id: &str) -> Admission {
        admissions(ADMISSIONS)
            .unwrap()
            .into_iter()
            .find(|a| a.id == id)
            .unwrap()
    }

    fn once_input(admission: &Admission) -> FilePin {
        FilePin {
            path: format!("/public/{}/IMPORT.json", admission.id).into(),
            bytes: admission.normal_import.bytes,
            sha256: admission.normal_import.sha256.clone(),
        }
    }

    // These are report-binding fixtures, not constructors for an owner, a
    // verified file descriptor or a real boot/return event.
    fn once_report(admission: &Admission, input: &FilePin) -> Value {
        let document = |name: &str, expected: &BytesPin| FilePin {
            path: format!("/public/{}/{name}", admission.id).into(),
            bytes: expected.bytes,
            sha256: expected.sha256.clone(),
        };
        let mut selected = document("SELECTED.json", &admission.selection);
        let mut signature = document("SIGNATURE-HANDOFF.json", &admission.signature_receipt);
        let mut sources = [input, &selected, &signature]
            .into_iter()
            .map(|pin| {
                json!({
                    "source":pin,"apk":false,"complete_sha256_verified":true
                })
            })
            .collect::<Vec<_>>();
        let per_apk = admission.apk_total_bytes / admission.apk_file_count as u64;
        for index in 0..admission.apk_file_count {
            let bytes = if index + 1 == admission.apk_file_count {
                admission.apk_total_bytes - per_apk * index as u64
            } else {
                per_apk
            };
            sources.push(json!({"source":{
                "path":format!("/public/{}/payloads/{index}.apk",admission.id),
                "bytes":bytes,"sha256":fs::digest(index.to_string().as_bytes())
            },"apk":true,"complete_sha256_verified":true}));
        }
        // The real verifier deliberately reports guest paths here, not the
        // original paths above; recovery must not mistake this for substitution.
        selected.path = format!(
            "{}/selected{}-source-selection.json",
            boot_public_apks::STAGE,
            admission.package_count
        )
        .into();
        signature.path = format!("{}/source-signatures.json", boot_public_apks::STAGE).into();
        json!({"schema":"droidloom.public-apk-inputs-verified.v1",
            "scope":"source_materials_only","import":input,
            "package_count":admission.package_count,"apk_file_count":admission.apk_file_count,
            "files_staged":false,"original_userdata_imported":false,
            "applications_installed":0,"application_business_accepted":false,
            "guest_qualified":false,"production_ready":false,"sources":sources,
            "prospective_runtime_preparation_inputs":{"selection":selected,"source_receipt":signature}})
    }

    #[test]
    fn first_once_new_admission_requires_exact_compiled_current41() -> Result<()> {
        let current = compiled(CURRENT_BATCH);
        assert_eq!((current.package_count, current.apk_file_count), (41, 67));
        let input = once_input(&current);
        require_current_first_once_input(&input)?;
        first_once_report(&input, &once_report(&current, &input), &current)?;
        for old in [
            LEGACY_ONCE_BATCH,
            "p4-public-apk-candidate-4b91-r5",
            "p4-public-apk-candidate-4b91-r7",
        ] {
            assert!(require_current_first_once_input(&once_input(&compiled(old))).is_err());
        }
        let mut changed = input.clone();
        changed.bytes += 1;
        assert!(require_current_first_once_input(&changed).is_err());
        changed = input;
        changed.sha256 = "0".repeat(64);
        assert!(require_current_first_once_input(&changed).is_err());
        Ok(())
    }

    #[test]
    fn first_once_recovery_preserves_only_exact_r6_or_current41_history() -> Result<()> {
        for id in [LEGACY_ONCE_BATCH, CURRENT_BATCH] {
            let admission = compiled(id);
            let input = once_input(&admission);
            verify_returned_first_once_public_inputs(&input, &once_report(&admission, &input))?;
        }
        for id in [
            "p4-public-apk-candidate-4b91-r5",
            "p4-public-apk-candidate-4b91-r7",
        ] {
            let admission = compiled(id);
            let input = once_input(&admission);
            assert!(
                verify_returned_first_once_public_inputs(&input, &once_report(&admission, &input))
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn first_once_recovery_rejects_mixed_pins_counts_byte_rosters_and_runtime_credit() -> Result<()>
    {
        let current = compiled(CURRENT_BATCH);
        let old = compiled(LEGACY_ONCE_BATCH);
        let input = once_input(&current);
        let old_input = once_input(&old);
        let valid = once_report(&current, &input);
        assert!(
            verify_returned_first_once_public_inputs(&input, &once_report(&old, &old_input))
                .is_err()
        );
        assert!(verify_returned_first_once_public_inputs(&old_input, &valid).is_err());
        for case in 0..12 {
            let mut changed = valid.clone();
            match case {
                0 => changed["import"]["path"] = json!("/public/another/IMPORT.json"),
                1 => {
                    changed["prospective_runtime_preparation_inputs"]["selection"]["sha256"] =
                        json!(old.selection.sha256)
                }
                2 => {
                    changed["prospective_runtime_preparation_inputs"]["source_receipt"]["bytes"] =
                        json!(old.signature_receipt.bytes)
                }
                3 => changed["package_count"] = json!(39),
                4 => changed["apk_file_count"] = json!(65),
                5 => {
                    changed["sources"][3]["source"]["bytes"] =
                        json!(changed["sources"][3]["source"]["bytes"].as_u64().unwrap() + 1)
                }
                6 => {
                    changed["sources"].as_array_mut().unwrap().pop();
                }
                7 => changed["sources"][0]["complete_sha256_verified"] = json!(false),
                8 => changed["sources"][1]["source"]["sha256"] = json!("0".repeat(64)),
                9 => changed["applications_installed"] = json!(1),
                10 => changed["production_ready"] = json!(true),
                _ => changed["files_staged"] = json!(true),
            }
            assert!(
                verify_returned_first_once_public_inputs(&input, &changed).is_err(),
                "case {case}"
            );
        }
        Ok(())
    }

    #[test]
    fn first_once_source_table_cannot_alias_current_and_historical_imports() {
        let mut value: Value = serde_json::from_str(ADMISSIONS).unwrap();
        let current = value["batches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == CURRENT_BATCH)
            .unwrap()["normal_import"]
            .clone();
        let historical = value["batches"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|row| row["id"] == LEGACY_ONCE_BATCH)
            .unwrap();
        historical["normal_import"] = current;
        assert!(admissions(&value.to_string()).is_err());
    }

    #[test]
    fn first_once_complete_file_bytes_cannot_be_replaced_by_a_claimed_pin() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("IMPORT.json");
        std::fs::write(&path, b"original material bytes")?;
        let input = crate::boot_files::pin_file(&path)?;
        let mut source = table(CURRENT_BATCH);
        source["batches"][0]["normal_import"] = json!({"bytes":input.bytes,"sha256":input.sha256});
        first_once_admission(&source.to_string(), &input, false)?;
        crate::boot_files::checked_file(&input)?;
        // Same size, different complete payload: retaining the old caller pin
        // cannot pass the real verifier's checked-file boundary.
        std::fs::write(&path, b"tampered material bytes")?;
        assert_eq!(std::fs::metadata(&path)?.len(), input.bytes);
        assert!(crate::boot_files::checked_file(&input).is_err());
        let changed = crate::boot_files::pin_file(&path)?;
        assert!(first_once_admission(&source.to_string(), &changed, false).is_err());
        Ok(())
    }
    #[test]
    fn compiled_working_material_policy_has_current_41_and_distinct_first_once_history() {
        // Synthetic tables cannot catch an omitted source integration. Exercise
        // the exact table embedded in the normal fixture executable.
        let current = current_admission(ADMISSIONS).unwrap();
        assert_eq!(current.package_count, 41);
        assert_eq!(current.apk_file_count, 67);
        assert_eq!(current.apk_total_bytes, 5_192_131_867);
        let compiled: Admissions = serde_json::from_str(ADMISSIONS).unwrap();
        let first_once = compiled
            .batches
            .iter()
            .find(|row| row.id == "p4-public-apk-candidate-4b91-r6")
            .unwrap();
        for (working, historical) in [
            (&current.selection, &first_once.selection),
            (&current.signature_receipt, &first_once.signature_receipt),
            (&current.normal_import, &first_once.normal_import),
            (
                &current.normal_input_verification,
                &first_once.normal_input_verification,
            ),
        ] {
            assert_ne!(working.sha256, historical.sha256);
        }
    }

    #[test]
    fn working_material_policy_has_no_legacy_or_caller_batch_fallback() {
        let admitted = table(CURRENT_BATCH);
        let parsed = current_admission(&admitted.to_string()).unwrap();
        assert_eq!(parsed.id, CURRENT_BATCH);
        for id in [
            "p4-public-apk-candidate-4b91-r6",
            "p4-public-apk-candidate-4b91-r8",
        ] {
            assert!(current_admission(&table(id).to_string()).is_err());
        }
        let mut duplicate = admitted.clone();
        let row = duplicate["batches"][0].clone();
        duplicate["batches"].as_array_mut().unwrap().push(row);
        assert!(current_admission(&duplicate.to_string()).is_err());
        let mut supplied = admitted.clone();
        supplied["passed"] = json!(true);
        assert!(current_admission(&supplied.to_string()).is_err());
        supplied = admitted;
        supplied["batches"][0]
            .as_object_mut()
            .unwrap()
            .remove("normal_input_verification");
        assert!(current_admission(&supplied.to_string()).is_err());
    }
    #[test]
    fn working_material_policy_requires_all_four_full_commitments() {
        let admitted = current_admission(&table(CURRENT_BATCH).to_string()).unwrap();
        for expected in [
            &admitted.selection,
            &admitted.signature_receipt,
            &admitted.normal_import,
            &admitted.normal_input_verification,
        ] {
            let mut actual = FilePin {
                path: "/public/source".into(),
                bytes: expected.bytes,
                sha256: expected.sha256.clone(),
            };
            assert!(expected.matches(&actual));
            actual.bytes += 1;
            assert!(!expected.matches(&actual));
            actual.bytes = expected.bytes;
            actual.sha256 = "0".repeat(64);
            assert!(!expected.matches(&actual));
        }
    }
    #[test]
    fn working_material_policy_rejects_partial_duplicate_or_runtime_credit_report() {
        let admitted = current_admission(&table(CURRENT_BATCH).to_string()).unwrap();
        let sources=(0..39).map(|index|json!({
            "source":{"path":format!("/public/{index}.apk"),"bytes":1,"sha256":"a".repeat(64)},
            "apk":true,"complete_sha256_verified":true
        })).collect::<Vec<_>>();
        let valid = json!({"schema":"droidloom.public-apk-inputs-verified.v1",
            "scope":"source_materials_only","package_count":39,"apk_file_count":39,
            "applications_installed":0,"application_business_accepted":false,
            "guest_qualified":false,"production_ready":false,"sources":sources});
        normal_report(&valid, &admitted).unwrap();
        let mut changed = valid.clone();
        changed["sources"].as_array_mut().unwrap().pop();
        assert!(normal_report(&changed, &admitted).is_err());
        changed = valid.clone();
        changed["sources"][38] = changed["sources"][0].clone();
        assert!(normal_report(&changed, &admitted).is_err());
        changed = valid.clone();
        changed["production_ready"] = json!(true);
        assert!(normal_report(&changed, &admitted).is_err());
        changed = valid.clone();
        changed["sources"][0]["source"]["sha256"] = json!("b".repeat(64));
        assert_ne!(source_rows(&changed).unwrap(), source_rows(&valid).unwrap());
    }
}
