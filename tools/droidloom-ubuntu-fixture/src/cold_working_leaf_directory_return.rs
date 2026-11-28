//! Exact directory evolution of this working owner's normal source publisher.
//! The three directories stay in the complete root inventory. A fresh data
//! owner, actual retired candidate, original inode generations and the normal
//! publisher's deterministic byte prefix are all required before metadata may
//! differ. This does not grant a runtime class or delete a publication.
use super::super::{
    LABEL, PlanSeal, Snapshot,
    scope::{Inventory, RootScope},
    snapshot,
};
use super::current_return::WorkingCurrentReturnObservation;
use super::working_writer::{Plan, Target};
use super::{
    DurableAttempt, Records, RuntimeRestoreAttempt,
    runtime::{EvolutionKind, ExactEvolution},
};
use crate::{
    Result,
    boot_files::{self as files, FilePin},
    cold_original_data::{self as data, WorkingReturnData},
    cold_original_qualification::{WorkingRecoverySources, WorkingReturnQuiescence},
    cold_working_recovery::current_evidence::{self as current, leaf_publication as evidence},
    ensure, fs,
};
use rustix::fs::{AtFlags, Mode, OFlags};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs::File,
    io::Write,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
};

const DIRECTORIES: [&str; 3] = evidence::DIRECTORIES;
const NEW_LABEL: &[u8] = b"u:object_r:p4_linux_native_leaf_release_t:s0\0";
const LIMIT: usize = 2 * 1024 * 1024;
const NAMES_LIMIT: usize = 32768;
const COPY_LIMIT: u64 = 8 * 1024 * 1024;

fn same_pin(a: &FilePin, b: &FilePin) -> bool {
    a.path == b.path && a.bytes == b.bytes && a.sha256 == b.sha256
}
fn directory_index(path: &Path) -> Option<usize> {
    DIRECTORIES.iter().position(|p| path == Path::new(p))
}
fn names(file: &File) -> Result<Vec<String>> {
    let scan = File::from(rustix::fs::openat(
        file,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let mut result = BTreeSet::new();
    for row in rustix::fs::Dir::read_from(&scan)? {
        let row = row?;
        let name = row.file_name().to_str()?;
        if matches!(name, "." | "..") {
            continue;
        }
        ensure(
            !name.contains('/')
                && name.len() <= 255
                && result.len() < NAMES_LIMIT
                && result.insert(name.to_owned()),
            "leaf publication directory has duplicate or unbounded names",
        )?;
    }
    Ok(result.into_iter().collect())
}
fn old_names(inventory: &Inventory, path: &Path) -> Result<Vec<String>> {
    let mut result = BTreeSet::new();
    for entry in &inventory.entries {
        if entry.path.parent() == Some(path) {
            let name = entry
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or("leaf original name is not UTF-8")?;
            ensure(
                result.len() < NAMES_LIMIT && result.insert(name.to_owned()),
                "leaf original names duplicate",
            )?;
        }
    }
    ensure(
        result.contains(".layout"),
        "normal leaf directory has no original layout sentinel",
    )?;
    Ok(result.into_iter().collect())
}
fn read_file(parent: &File, name: &str) -> Result<(File, Snapshot, Vec<u8>)> {
    ensure(
        !name.is_empty() && !name.contains('/') && name != "." && name != "..",
        "one leaf basename required",
    )?;
    let file = File::from(rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOATIME,
        Mode::empty(),
    )?);
    let before = snapshot(&file)?;
    ensure(
        before.identity.mode & 0o170000 == 0o100000 && before.identity.size <= LIMIT as u64,
        "bounded regular leaf publication body required",
    )?;
    let mut body = vec![0; before.identity.size as usize];
    file.read_exact_at(&mut body, 0)?;
    ensure(
        file.read_at(&mut [0; 1], body.len() as u64)? == 0
            && snapshot(&file)? == before
            && fs::identity(&rustix::fs::statat(
                parent,
                name,
                AtFlags::SYMLINK_NOFOLLOW,
            )?) == before.identity,
        "leaf publication changed during its full actual read",
    )?;
    Ok((file, before, body))
}
fn new_member(value: &Snapshot) -> Result<()> {
    ensure(
        value.identity.mode == 0o100400
            && value.identity.uid == 0
            && value.identity.gid == 0
            && value.identity.nlink == 1
            && value.identity.size <= LIMIT as u64
            && value.attributes.len() == 1
            && value.attributes.get(LABEL).is_some_and(|v| v == NEW_LABEL),
        "new normal leaf member lost its root-only single inode or exact complete birth attributes",
    )
}
fn same_directory_metadata_authority(before: &Snapshot, after: &Snapshot) -> bool {
    before.handle == after.handle
        && (
            before.identity.dev,
            before.identity.ino,
            before.identity.mode,
            before.identity.uid,
            before.identity.gid,
            before.identity.nlink,
        ) == (
            after.identity.dev,
            after.identity.ino,
            after.identity.mode,
            after.identity.uid,
            after.identity.gid,
            after.identity.nlink,
        )
        && after.identity.mode & 0o170000 == 0o040000
}
fn unchanged_authority(before: &Snapshot, after: &Snapshot) -> bool {
    before.attributes == after.attributes && same_directory_metadata_authority(before, after)
}
fn raw_copy(records: &Records, name: &str, raw: &[u8]) -> Result<FilePin> {
    ensure(
        !raw.is_empty() && raw.len() <= LIMIT,
        "bounded nonempty comparison source required",
    )?;
    if records.exists(name)? {
        let (file, _, actual) = records.read(name)?;
        ensure(
            actual == raw,
            "retained leaf source copy differs from the actual original bytes",
        )?;
        file.sync_all()?;
        records.held.sync_all()?;
    } else {
        let pending = format!("{name}.pending");
        records.preserve_interrupted(&pending)?;
        let mut file = File::from(rustix::fs::openat(
            &records.held,
            pending.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o400),
        )?);
        file.write_all(raw)?;
        file.sync_all()?;
        let (_, _, actual) = records.read(&pending)?;
        ensure(
            actual == raw,
            "leaf pending full source copy changed before publication",
        )?;
        rustix::fs::renameat_with(
            &records.held,
            pending.as_str(),
            &records.held,
            name,
            rustix::fs::RenameFlags::NOREPLACE,
        )?;
        records.held.sync_all()?;
        let (_, _, actual) = records.read(name)?;
        ensure(actual == raw, "leaf private copy readback differs")?;
    }
    Ok(FilePin {
        path: records.path.join(name),
        bytes: raw.len() as u64,
        sha256: fs::digest(raw),
    })
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceCopy {
    logical: FilePin,
    copy: FilePin,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Basis {
    candidate_id: String,
    first_once_candidate: String,
    intent_sha256: String,
    candidate_boot_id: Option<String>,
    return_configuration: SourceCopy,
    owner_start: Option<SourceCopy>,
    before: FilePin,
    before_f9: [u64; 9],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    name: String,
    snapshot: Snapshot,
    copy: FilePin,
    // The private JSON copy represents even a truly empty interrupted body.
    body_bytes: u64,
    body_sha256: String,
    added: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectoryRow {
    path: PathBuf,
    ordinal: u32,
    applied: Option<Snapshot>,
    observed: Snapshot,
    before_names: Vec<String>,
    after_names: Vec<String>,
    added_names: Vec<String>,
    expected: Option<Member>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    schema: String,
    candidate_id: String,
    source_input: FilePin,
    normal_sources: FilePin,
    boot_intent: FilePin,
    source_plan: FilePin,
    actual_data_retirement: FilePin,
    basis: Basis,
    directories: Vec<DirectoryRow>,
    classification: Value,
    source_metadata_durability: Value,
    publication_deleted: bool,
    runtime_class_granted: bool,
    production_ready: bool,
}
struct HeldDirectory {
    file: File,
    current: Snapshot,
}
struct HeldMember {
    directory: usize,
    name: String,
    file: File,
    snapshot: Snapshot,
}
pub(super) struct WorkingLeafDirectoryObservation {
    sources: Rc<WorkingRecoverySources>,
    data: FilePin,
    report: Arc<PlanSeal>,
    value: Report,
    directories: Vec<HeldDirectory>,
    members: Vec<HeldMember>,
    copies: Vec<Arc<PlanSeal>>,
}
fn pin_copy(source: current::RawFile<'_>, records: &Records, name: &str) -> Result<SourceCopy> {
    ensure(
        source.raw.len() as u64 == source.pin.bytes && fs::digest(source.raw) == source.pin.sha256,
        "leaf source copy is not its original logical whole-file pin",
    )?;
    Ok(SourceCopy {
        logical: source.pin.clone(),
        copy: raw_copy(records, name, source.raw)?,
    })
}
fn directory_view<'a>(
    rows: &'a [DirectoryRow],
    bodies: &'a [Option<Vec<u8>>],
) -> Result<[evidence::Directory<'a>; 3]> {
    ensure(
        rows.len() == 3
            && bodies.len() == 3
            && rows
                .iter()
                .zip(bodies)
                .all(|(row, body)| row.expected.is_some() == body.is_some()),
        "complete leaf directory source roster required",
    )?;
    Ok(std::array::from_fn(|i| evidence::Directory {
        path: DIRECTORIES[i],
        before_names: &rows[i].before_names,
        after_names: &rows[i].after_names,
        expected_file: rows[i].expected.as_ref().map(|m| evidence::ObservedFile {
            name: &m.name,
            raw: bodies[i].as_ref().expect("retained expected body"),
        }),
    }))
}
impl WorkingLeafDirectoryObservation {
    pub(super) fn capture(
        data: &WorkingReturnData,
        window: &WorkingReturnQuiescence,
        initial: &WorkingCurrentReturnObservation,
        plan: &Plan,
        seal: &Arc<PlanSeal>,
        scope: &RootScope,
        inventory: &Inventory,
        mut old_member: impl FnMut(&Target, &File, &Snapshot) -> Result<()>,
    ) -> Result<Self> {
        data.revalidate()?;
        window.require_sources(data.sources())?;
        initial.require_data(data)?;
        let binding = initial.publication_binding()?;
        let before = initial.original_current()?;
        let expected = evidence::expected_files(&binding, &before)?;
        let private = data
            .report()
            .path
            .parent()
            .ok_or("leaf returned epoch parent missing")?
            .join("leaf-publication");
        if !private.exists() {
            files::private_dir(&private)?;
        }
        let records = Records::open(&private)?;
        let basis = Basis {
            candidate_id: binding.candidate_id.into(),
            first_once_candidate: binding.first_once_candidate.into(),
            intent_sha256: binding.intent_sha256.into(),
            candidate_boot_id: binding.candidate_boot_id.map(str::to_owned),
            return_configuration: pin_copy(binding.return_configuration, &records, "RETURN.json")?,
            owner_start: binding
                .owner_start
                .map(|v| pin_copy(v, &records, "OWNER.json"))
                .transpose()?,
            before: raw_copy(&records, "BEFORE.json", before.raw)?,
            before_f9: before.f9,
        };
        let mut rows = Vec::new();
        let mut held = Vec::new();
        let mut members = Vec::new();
        let mut bodies = Vec::new();
        for (index, path) in DIRECTORIES.iter().enumerate() {
            window.require_sources(data.sources())?;
            initial.revalidate_custody()?;
            let path = Path::new(path);
            let file = scope.open_named(path)?;
            let observed = snapshot(&file)?;
            let target = plan
                .targets
                .iter()
                .find(|t| t.paths.contains(&path.to_owned()))
                .ok_or("leaf directory absent from original complete plan")?;
            ensure(
                !target.separate && target.paths == [path.to_owned()],
                "leaf directory is not one ordinary original target",
            )?;
            ensure(
                inventory
                    .entries
                    .iter()
                    .filter(|entry| entry.path == path && entry.snapshot == observed)
                    .count()
                    == 1,
                "leaf directory changed since the complete fresh root inventory",
            )?;
            let journal_path = plan.work.join(format!("inode-{:08}", target.ordinal));
            let applied = if journal_path.try_exists()? {
                let journal = Records::open(&journal_path)?;
                if journal.exists("PREIMAGE.json")? {
                    let (_, _, raw) = journal.read("PREIMAGE.json")?;
                    let preimage = FilePin {
                        path: journal.path.join("PREIMAGE.json"),
                        bytes: raw.len() as u64,
                        sha256: fs::digest(&raw),
                    };
                    let original =
                        DurableAttempt::load_unclassified(journal, &preimage, file.try_clone()?)?;
                    original.validate_intent()?;
                    ensure(
                        original.preimage.before == target.before
                            && same_pin(&original.preimage.source_plan, &seal.pin)
                            && original.preimage.logical_path == path
                            && original.preimage.desired == target.desired
                            && original.preimage.ordinal == target.ordinal
                            && original.preimage.candidate_id == plan.candidate_id
                            && original.preimage.attribute == LABEL,
                        "leaf directory APPLIED belongs to another source plan",
                    )?;
                    if original.records.exists("APPLIED.json")? {
                        Some(RuntimeRestoreAttempt::applied(&original)?.1)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let before_names = old_names(&plan.scope, path)?;
            let after_names = names(&file)?;
            let old = before_names.iter().collect::<BTreeSet<_>>();
            let after = after_names.iter().collect::<BTreeSet<_>>();
            ensure(
                old.is_subset(&after),
                "leaf publication removed an original member",
            )?;
            let added_names = after_names
                .iter()
                .filter(|n| !old.contains(n))
                .cloned()
                .collect::<Vec<_>>();
            // A prior completed label inverse is independently proved by the
            // writer callback. No metadata comparison turns it into authority.
            if let Some(applied) = &applied {
                if observed.attributes != applied.attributes || added_names.is_empty() {
                    old_member(target, &file, &observed)?;
                }
                let mut comparable = observed.clone();
                comparable.attributes = applied.attributes.clone();
                ensure(
                    unchanged_authority(applied, &comparable),
                    "leaf parent changed inode, authority, links or generation",
                )?;
            } else {
                ensure(
                    expected.is_none()
                        && added_names.is_empty()
                        && data.retirement().candidate_boot_id().is_none()
                        && data.sources().owner().boot_id() == data.sources().original_boot_id(),
                    "an unapplied directory cannot admit a runtime publication",
                )?;
                old_member(target, &file, &observed)?;
            }
            for name in &before_names {
                let child = path.join(name);
                let target = plan
                    .targets
                    .iter()
                    .find(|t| t.paths.contains(&child))
                    .ok_or("original leaf member missing its normal label target")?;
                let actual = scope.open_named(&child)?;
                let state = snapshot(&actual)?;
                ensure(
                    inventory
                        .entries
                        .iter()
                        .filter(|entry| entry.path == child && entry.snapshot == state)
                        .count()
                        == 1,
                    "old leaf member changed since the complete fresh root inventory",
                )?;
                old_member(target, &actual, &state)?;
            }
            let mut member = None;
            let mut body = None;
            if let Some(wanted) = expected.as_ref().map(|all| &all[index]) {
                if after_names.contains(&wanted.name) {
                    let (actual, state, raw) = read_file(&file, &wanted.name)?;
                    let added = added_names.contains(&wanted.name);
                    if added {
                        new_member(&state)?;
                    }
                    let value = json!({"schema":"droidloom.working-leaf-source-copy.v1","logical":wanted.pin,
                        "actual_snapshot":state,"actual_body_hex":hex::encode(&raw),
                        "actual_body_bytes":raw.len(),"actual_body_sha256":fs::digest(&raw)});
                    let copy = super::current_metadata::publish_exact(
                        &records,
                        &format!("MEMBER-{index}.json"),
                        &value,
                    )?;
                    member = Some(Member {
                        name: wanted.name.clone(),
                        snapshot: state.clone(),
                        copy,
                        body_bytes: raw.len() as u64,
                        body_sha256: fs::digest(&raw),
                        added,
                    });
                    members.push(HeldMember {
                        directory: index,
                        name: wanted.name.clone(),
                        file: actual,
                        snapshot: state,
                    });
                    body = Some(raw);
                }
            }
            ensure(
                snapshot(&file)? == observed && names(&file)? == after_names,
                "leaf directory changed across bounded source capture",
            )?;
            rows.push(DirectoryRow {
                path: path.into(),
                ordinal: target.ordinal,
                applied,
                observed: observed.clone(),
                before_names,
                after_names,
                added_names,
                expected: member,
            });
            held.push(HeldDirectory {
                file,
                current: observed,
            });
            bodies.push(body);
        }
        let compared = evidence::classify(&binding, &before, &directory_view(&rows, &bodies)?)?;
        initial.require_data(data)?;
        window.require_sources(data.sources())?;
        let durability = records.sync_target(&held[0].file, &held[0].current)?;
        ensure(
            held.iter()
                .all(|row| row.current.identity.dev == held[0].current.identity.dev),
            "leaf directories are not in the same actual original root filesystem",
        )?;
        for (i, row) in held.iter().enumerate() {
            ensure(
                snapshot(&row.file)? == row.current && names(&row.file)? == rows[i].after_names,
                "leaf source metadata changed across its actual filesystem synchronization",
            )?;
        }
        let value = Report {
            schema: "droidloom.working-leaf-directory-observation.v1".into(),
            candidate_id: data.sources().candidate().into(),
            source_input: data.sources().owner().input_pin().clone(),
            normal_sources: data.sources().normal_sources().source_pin().clone(),
            boot_intent: data.sources().boot_intent().clone(),
            source_plan: seal.pin.clone(),
            actual_data_retirement: data.report().clone(),
            basis,
            directories: rows,
            classification: compared.report,
            source_metadata_durability: durability,
            publication_deleted: false,
            runtime_class_granted: false,
            production_ready: false,
        };
        let report = super::current_metadata::publish_exact(&records, "OBSERVATION.json", &value)?;
        rustix::fs::syncfs(&records.held)?;
        let mut copies = vec![
            Arc::new(PlanSeal::open(&value.basis.return_configuration.copy)?),
            Arc::new(PlanSeal::open(&value.basis.before)?),
        ];
        if let Some(owner) = &value.basis.owner_start {
            copies.push(Arc::new(PlanSeal::open(&owner.copy)?));
        }
        for member in value.directories.iter().filter_map(|d| d.expected.as_ref()) {
            copies.push(Arc::new(PlanSeal::open(&member.copy)?));
        }
        let result = Self {
            sources: data.sources().clone(),
            data: data.report().clone(),
            report: Arc::new(PlanSeal::open(&report)?),
            value,
            directories: held,
            members,
            copies,
        };
        result.revalidate_custody(scope)?;
        data.revalidate()?;
        Ok(result)
    }
    pub(super) fn require_data(&self, data: &WorkingReturnData) -> Result<()> {
        ensure(
            Rc::ptr_eq(&self.sources, data.sources()) && same_pin(&self.data, data.report()),
            "leaf directory proof is not this actually acquired returned data owner",
        )
    }
    pub(super) fn report(&self) -> &FilePin {
        &self.report.pin
    }
    pub(super) fn label_sensitive_paths(&self) -> BTreeSet<PathBuf> {
        DIRECTORIES
            .iter()
            .map(PathBuf::from)
            .chain(
                self.members
                    .iter()
                    .map(|member| Path::new(DIRECTORIES[member.directory]).join(&member.name)),
            )
            .collect()
    }
    pub(super) fn revalidate_custody(&self, scope: &RootScope) -> Result<()> {
        self.sources.revalidate_custody()?;
        self.report.revalidate()?;
        for copy in &self.copies {
            copy.revalidate()?;
        }
        for (i, directory) in self.directories.iter().enumerate() {
            ensure(
                fs::stat(&directory.file)? == directory.current.identity
                    && fs::stat(&scope.open_named(Path::new(DIRECTORIES[i]))?)?
                        == directory.current.identity,
                "leaf directory changed after its full bounded actual snapshot",
            )?;
        }
        for member in &self.members {
            ensure(
                fs::stat(&member.file)? == member.snapshot.identity
                    && fs::identity(&rustix::fs::statat(
                        &self.directories[member.directory].file,
                        member.name.as_str(),
                        AtFlags::SYMLINK_NOFOLLOW,
                    )?) == member.snapshot.identity,
                "held leaf source changed after full bytes and attributes were captured",
            )?;
        }
        Ok(())
    }
    pub(super) fn verify_complete(&self, scope: &RootScope) -> Result<()> {
        self.revalidate_custody(scope)?;
        self.report.full_readback()?;
        for copy in &self.copies {
            copy.full_readback()?;
        }
        for (i, directory) in self.directories.iter().enumerate() {
            ensure(
                snapshot(&directory.file)? == directory.current
                    && names(&directory.file)? == self.value.directories[i].after_names,
                "leaf publication final complete directory readback differs",
            )?;
        }
        for member in &self.members {
            ensure(
                snapshot(&member.file)? == member.snapshot,
                "leaf publication complete attributes changed",
            )?;
        }
        Ok(())
    }
    pub(super) fn accept_label(
        &mut self,
        proof: &super::returned_proof::WorkingReturnedLabelRestoration,
    ) -> Result<()> {
        for path in proof.paths() {
            if let Some(index) = directory_index(path) {
                let row = &mut self.directories[index];
                let next = proof.require_held_transition(path, &row.file, &row.current.identity)?;
                let actual = snapshot(&row.file)?;
                let mut attrs = row.current.attributes.clone();
                match actual.attributes.get(LABEL) {
                    Some(v) => {
                        attrs.insert(LABEL.into(), v.clone());
                    }
                    None => {
                        attrs.remove(LABEL);
                    }
                }
                ensure(
                    actual.identity == next
                        && actual.handle == row.current.handle
                        && actual.attributes == attrs,
                    "leaf directory label adoption changed an unrelated attribute or generation",
                )?;
                row.current = actual;
            }
            for member in &mut self.members {
                if path == &Path::new(DIRECTORIES[member.directory]).join(&member.name) {
                    let next = proof.require_held_transition(
                        path,
                        &member.file,
                        &member.snapshot.identity,
                    )?;
                    let actual = snapshot(&member.file)?;
                    let mut attrs = member.snapshot.attributes.clone();
                    match actual.attributes.get(LABEL) {
                        Some(v) => {
                            attrs.insert(LABEL.into(), v.clone());
                        }
                        None => {
                            attrs.remove(LABEL);
                        }
                    }
                    ensure(
                        actual.identity == next
                            && actual.handle == member.snapshot.handle
                            && actual.attributes == attrs,
                        "leaf retained old member changed outside its actual label restoration",
                    )?;
                    member.snapshot = actual;
                }
            }
        }
        Ok(())
    }
    pub(super) fn evolution(
        &self,
        target: &Target,
        current: &Snapshot,
    ) -> Result<Option<ExactEvolution>> {
        let Some(index) = directory_index(&target.paths[0]) else {
            return Ok(None);
        };
        ensure(
            target.paths == [PathBuf::from(DIRECTORIES[index])]
                && current == &self.directories[index].current,
            "leaf directory evolution differs from its actual held observation",
        )?;
        if self.value.directories[index].added_names.is_empty() {
            return Ok(None);
        }
        ensure(
            self.value.directories[index].applied.is_some(),
            "leaf evolution lacks an actual pre-boot label application",
        )?;
        Ok(Some(ExactEvolution {
            kind: EvolutionKind::WorkingReturnedLeafDirectory,
            actual: current.clone(),
            evidence: self.report.pin.clone(),
        }))
    }
}

fn copy_body(pin: &FilePin, directory: &Path, name: &str) -> Result<Vec<u8>> {
    ensure(
        pin.path == directory.join(name),
        "leaf comparison copy escaped its exact returned epoch",
    )?;
    data::root_pin(pin, COPY_LIMIT)
}
/// Re-checks preserved evidence for the ordinary single-inode journal. This is
/// only a comparison; the runtime writer still has to hold the new real data
/// owner, current freezer and this file's opaque live observation.
pub(super) fn validate_record(
    pin: &FilePin,
    original: &DurableAttempt,
    applied: &Snapshot,
    current: &Snapshot,
    retirement: &FilePin,
) -> Result<()> {
    let parent = retirement
        .path
        .parent()
        .ok_or("leaf data epoch parent absent")?;
    let directory = parent.join("leaf-publication");
    ensure(
        pin.path == directory.join("OBSERVATION.json"),
        "leaf evolution is not its exact fresh data observation",
    )?;
    let report: Report = serde_json::from_slice(&data::root_pin(pin, 32 * 1024 * 1024)?)?;
    let retired: Value = serde_json::from_slice(&data::root_pin(retirement, 32 * 1024 * 1024)?)?;
    let plan: Plan = serde_json::from_slice(&data::root_pin(
        &original.preimage.source_plan,
        512 * 1024 * 1024,
    )?)?;
    let boot = retired["actual_original_boot_id"]
        .as_str()
        .ok_or("leaf data original boot absent")?;
    let stem = parent
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("leaf data epoch name absent")?;
    let attempt = stem
        .strip_prefix(&format!("working-return-data-{boot}-"))
        .and_then(|s| s.parse::<u32>().ok());
    let work = Path::new("/var/lib/droidloom-qualification")
        .join(format!("working-qualification-{}", report.candidate_id));
    ensure(
        report.schema == "droidloom.working-leaf-directory-observation.v1"
            && report.candidate_id == original.preimage.candidate_id
            && report.candidate_id == plan.candidate_id
            && report.basis.candidate_id == report.candidate_id
            && same_pin(&report.actual_data_retirement, retirement)
            && same_pin(&report.source_plan, &original.preimage.source_plan)
            && same_pin(&report.normal_sources, &plan.normal_sources)
            && same_pin(&report.boot_intent, &plan.boot_intent)
            && retired["schema"] == "droidloom.working-returned-data-custody.v1"
            && retired["candidate_id"] == report.candidate_id
            && retired["source_input"] == serde_json::to_value(&report.source_input)?
            && retired["normal_sources"] == serde_json::to_value(&report.normal_sources)?
            && retired["boot_intent"] == serde_json::to_value(&report.boot_intent)?
            && retired["actual_four_readonly_backing_locks_owned"] == true
            && retired["working_backings_synchronized"] == true
            && retired["original_backings_written"] == false
            && retired["original_backings_synchronized"] == false
            && crate::cold_working_recovery::contract::uuid(boot)
            && attempt.is_some_and(|n| n < 32)
            && parent.parent() == Some(work.as_path())
            && retirement.path.file_name() == Some(std::ffi::OsStr::new("DATA-RETIRED.json"))
            && report.source_metadata_durability["operation"] == "syncfs"
            && report.source_metadata_durability["filesystem_dev"] == current.identity.dev
            && !report.publication_deleted
            && !report.runtime_class_granted
            && !report.production_ready
            && report.directories.len() == 3,
        "leaf directory evolution lost its actual normal source and fresh returned data lineage",
    )?;
    let returned = copy_body(
        &report.basis.return_configuration.copy,
        &directory,
        "RETURN.json",
    )?;
    let owner = report
        .basis
        .owner_start
        .as_ref()
        .map(|r| copy_body(&r.copy, &directory, "OWNER.json"))
        .transpose()?;
    let before = copy_body(&report.basis.before, &directory, "BEFORE.json")?;
    let binding = current::Binding {
        candidate_id: &report.basis.candidate_id,
        first_once_candidate: &report.basis.first_once_candidate,
        intent_sha256: &report.basis.intent_sha256,
        return_configuration: current::RawFile {
            pin: &report.basis.return_configuration.logical,
            raw: &returned,
        },
        candidate_boot_id: report.basis.candidate_boot_id.as_deref(),
        owner_start: report
            .basis
            .owner_start
            .as_ref()
            .zip(owner.as_deref())
            .map(|(r, raw)| current::RawFile {
                pin: &r.logical,
                raw,
            }),
    };
    let before = current::Current {
        raw: &before,
        f9: report.basis.before_f9,
    };
    let expected = evidence::expected_files(&binding, &before)?;
    let mut bodies = Vec::new();
    for (i, row) in report.directories.iter().enumerate() {
        let path = Path::new(DIRECTORIES[i]);
        ensure(
            row.path == path && row.before_names == old_names(&plan.scope, path)?,
            "leaf history changed its exact original complete directory names",
        )?;
        let mut added = row
            .after_names
            .iter()
            .filter(|n| !row.before_names.contains(n))
            .cloned()
            .collect::<Vec<_>>();
        added.sort();
        ensure(
            added == row.added_names,
            "leaf added names differ from the actual complete delta",
        )?;
        let body = if let Some(member) = &row.expected {
            let wanted = expected
                .as_ref()
                .ok_or("leaf expected member has no initial owner")?
                .get(i)
                .ok_or("leaf index")?;
            ensure(
                member.name == wanted.name
                    && member.added == row.added_names.contains(&member.name),
                "leaf expected member is not the exact source-derived name",
            )?;
            let copy: Value = serde_json::from_slice(&copy_body(
                &member.copy,
                &directory,
                &format!("MEMBER-{i}.json"),
            )?)?;
            let raw = hex::decode(
                copy["actual_body_hex"]
                    .as_str()
                    .ok_or("leaf retained body absent")?,
            )?;
            ensure(
                copy["schema"] == "droidloom.working-leaf-source-copy.v1"
                    && copy["logical"] == serde_json::to_value(&wanted.pin)?
                    && copy["actual_snapshot"] == serde_json::to_value(&member.snapshot)?
                    && raw.len() as u64 == member.body_bytes
                    && raw.len() as u64 == member.snapshot.identity.size
                    && fs::digest(&raw) == member.body_sha256
                    && copy["actual_body_bytes"] == member.body_bytes
                    && copy["actual_body_sha256"] == member.body_sha256,
                "leaf retained partial or complete source lost its whole actual body or inode comparison",
            )?;
            if member.added {
                new_member(&member.snapshot)?;
            }
            Some(raw)
        } else {
            None
        };
        bodies.push(body);
    }
    let comparison = evidence::classify(
        &binding,
        &before,
        &directory_view(&report.directories, &bodies)?,
    )?;
    ensure(
        comparison.report == report.classification,
        "leaf source-prefix comparison is not reproducible from original bytes",
    )?;
    let index = directory_index(&original.preimage.logical_path)
        .ok_or("leaf evolution named another directory")?;
    let row = &report.directories[index];
    ensure(
        row.ordinal == original.preimage.ordinal
            && row.applied.as_ref() == Some(applied)
            && row.observed == *current
            && row.added_names.len() == 1
            && unchanged_authority(applied, current),
        "leaf directory current preimage is not its exact owned source-publication delta",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    fn state(mode: u32, nlink: u64) -> Snapshot {
        serde_json::from_value(json!({"identity":{"dev":66306,"ino":123,"mode":mode,
            "uid":0,"gid":0,"nlink":nlink,"size":0,"mtime_sec":1700000000,"mtime_nsec":1,
            "ctime_sec":1700000000,"ctime_nsec":2},
            "handle":{"handle_type":1,"bytes":[123,0,0,0,9,0,0,0]},"attributes":{}}))
        .unwrap()
    }
    #[test]
    fn leaf_directory_evolution_keeps_all_inode_and_attribute_authority() {
        let before = state(0o040700, 2);
        let mut after = before.clone();
        after.identity.size = 4096;
        after.identity.mtime_sec += 1;
        after.identity.ctime_sec += 1;
        assert!(unchanged_authority(&before, &after));
        for field in ["dev", "ino", "mode", "uid", "gid", "nlink"] {
            let mut value = serde_json::to_value(&after).unwrap();
            let n = value["identity"][field].as_u64().unwrap();
            value["identity"][field] = json!(n + 1);
            assert!(
                !unchanged_authority(&before, &serde_json::from_value(value).unwrap()),
                "{field}"
            );
        }
        let mut generation = after.clone();
        generation.handle.bytes[4] += 1;
        assert!(!unchanged_authority(&before, &generation));
        let mut attribute = after.clone();
        attribute
            .attributes
            .insert("user.foreign".into(), b"value".to_vec());
        assert!(!unchanged_authority(&before, &attribute));
        assert!(!unchanged_authority(
            &state(0o100400, 1),
            &state(0o100400, 1)
        ));
    }
    #[test]
    fn leaf_publication_birth_rejects_extra_acl_capability_and_wrong_label() {
        let mut value = state(0o100400, 1);
        value.attributes.insert(LABEL.into(), NEW_LABEL.to_vec());
        assert!(new_member(&value).is_ok());
        for key in [
            "user.unreviewed",
            "system.posix_acl_access",
            "security.capability",
        ] {
            let mut bad = value.clone();
            bad.attributes.insert(key.into(), vec![1]);
            assert!(new_member(&bad).is_err(), "{key}");
        }
        for label in [b"u:object_r:p4_linux_native_data_t:s0\0".as_slice(), &[]] {
            let mut bad = value.clone();
            bad.attributes.insert(LABEL.into(), label.to_vec());
            assert!(new_member(&bad).is_err());
        }
        for (mode, uid, gid, nlink, size) in [
            (0o100600, 0, 0, 1, 0),
            (0o100400, 1000, 0, 1, 0),
            (0o100400, 0, 1000, 1, 0),
            (0o100400, 0, 0, 2, 0),
            (0o100400, 0, 0, 1, LIMIT as u64 + 1),
            (0o120400, 0, 0, 1, 0),
        ] {
            let mut bad = value.clone();
            bad.identity.mode = mode;
            bad.identity.uid = uid;
            bad.identity.gid = gid;
            bad.identity.nlink = nlink;
            bad.identity.size = size;
            assert!(new_member(&bad).is_err());
        }
    }
    #[test]
    fn leaf_directories_do_not_gain_a_generic_runtime_mutability_class() {
        let candidate = "a".repeat(64);
        for path in DIRECTORIES {
            assert!(super::super::runtime::runtime_class(Path::new(path), &candidate).is_none());
            assert!(directory_index(Path::new(path)).is_some());
            assert!(directory_index(&Path::new(path).join("child")).is_none());
        }
        for path in [
            "/etc",
            "/etc/droidloom/native-application-leaves",
            "/var/lib/droidloom-qualification",
        ] {
            assert!(directory_index(Path::new(path)).is_none());
        }
    }
    #[test]
    #[ignore = "requires root on a new private ext4 fixture only"]
    fn actual_leaf_directory_source_capture_preserves_zero_partial_and_complete_bytes() {
        assert_eq!(rustix::process::geteuid().as_raw(), 0);
        let temp = tempfile::Builder::new()
            .prefix("p4-leaf-dir-return-")
            .tempdir_in("/var/lib/droidloom-qualification")
            .unwrap();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let parent = File::from(
            rustix::fs::open(
                temp.path(),
                OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap(),
        );
        let sentinel = temp.path().join(".layout");
        std::fs::write(&sentinel, b"fixed normal layout\n").unwrap();
        std::fs::set_permissions(&sentinel, std::fs::Permissions::from_mode(0o400)).unwrap();
        let old = snapshot(&parent).unwrap();
        assert_eq!(names(&parent).unwrap(), vec![".layout"]);
        let raw = b"a partial normal publication, then a complete body\n";
        let name = format!("{}.json", fs::digest(raw));
        let path = temp.path().join(&name);
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .custom_flags((OFlags::NOFOLLOW | OFlags::CLOEXEC).bits() as i32)
            .open(&path)
            .unwrap();
        let (held, zero, body) = read_file(&parent, &name).unwrap();
        assert!(body.is_empty());
        assert_eq!(zero.identity.size, 0);
        assert_eq!(zero.identity.mode, 0o100400);
        let changed = snapshot(&parent).unwrap();
        assert!(unchanged_authority(&old, &changed));
        // A filesystem may coarsen two timestamps into one tick. The closed
        // complete name observation, not a required clock increment, proves
        // the actual new entry.
        assert_eq!(
            names(&parent).unwrap(),
            vec![".layout".to_owned(), name.clone()]
        );
        writer.write_all(&raw[..7]).unwrap();
        writer.sync_all().unwrap();
        assert_ne!(fs::stat(&held).unwrap(), zero.identity);
        let (_, partial, body) = read_file(&parent, &name).unwrap();
        assert_eq!(body, &raw[..7]);
        assert_eq!(partial.identity.size, 7);
        writer.write_all(&raw[7..]).unwrap();
        writer.sync_all().unwrap();
        let (_, complete, body) = read_file(&parent, &name).unwrap();
        assert_eq!(body, raw);
        assert_eq!(complete.identity.ino, zero.identity.ino);
        let (_, _, actual_sentinel) = read_file(&parent, ".layout").unwrap();
        assert_eq!(actual_sentinel, b"fixed normal layout\n");
        std::os::unix::fs::symlink(&path, temp.path().join("foreign-link")).unwrap();
        assert!(read_file(&parent, "foreign-link").is_err());
        assert!(read_file(&parent, "../unowned").is_err());
        drop(writer);
        drop(held);
        drop(parent);
    }
}
