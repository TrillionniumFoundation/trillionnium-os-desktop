//! Fresh original-kernel inverse of the five fixed CURRENT objects.
//!
//! The serialized plans below are comparisons. Mutation always requires the
//! actual returned data owner and its new bounded freeze. The two CURRENT
//! locks are newly acquired and remain held through the caller's later inverse.
//! A proved CAS successor is preserved by an actual exchange with a new copy
//! of the original bytes. We never claim that its unlinked predecessor, ctime,
//! or inode number has been resurrected.
use super::super::{LABEL, PlanSeal, Snapshot, attributes, only_ctime_changed, set, snapshot};
use super::{
    Records, current_labels, current_metadata as metadata,
    returned_proof::WorkingReturnedLabelRestoration,
};
use crate::{
    Result,
    boot_files::{self as files, FilePin},
    cold_original_data::WorkingReturnData,
    cold_original_qualification::{
        WorkingBootRetirement, WorkingRecoverySources, WorkingReturnQuiescence,
    },
    cold_working_recovery::{
        contract::current_publication as publication, current_evidence as comparison,
    },
    ensure, fs,
    model::Identity,
};
use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Write,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
};

#[path = "../../../packaging/ubuntu/production/native_current_layout.rs"]
mod layout;

const JOURNAL: &str = "CURRENT-RETURN";
const OBSERVED: &str = "OBSERVED-CURRENT.json";
const EXCHANGE: &str = "CURRENT-EXCHANGE";
const STEPS: usize = 9;
const NAMES_LIMIT: usize = 4096;
const INPUT_LIMIT: u64 = 4 * 1024 * 1024;
const RELEASE_ROOT: &str = "/etc/droidloom/native-application-leaves";
const SELECTION: &str = "/usr/libexec/droidloom/native-application-leaves/cohorts/cp3a-20261126-apps-r2/selection/selection-14.json";
const ANCESTORS: [&str; 3] = ["/", "/home", "/home/alex"];

fn pin_eq(a: &FilePin, b: &FilePin) -> bool {
    a.path == b.path && a.bytes == b.bytes && a.sha256 == b.sha256
}
fn source_pin(p: &publication::SourcePin) -> FilePin {
    FilePin {
        path: p.path.clone().into(),
        bytes: p.bytes,
        sha256: p.sha256.clone(),
    }
}
fn read_body(file: &File, expected: &Snapshot, limit: u64) -> Result<Vec<u8>> {
    ensure(
        expected.identity.mode & 0o170000 == 0o100000
            && expected.identity.nlink == 1
            && expected.identity.size <= limit,
        "CURRENT whole read requires a bounded single-link regular inode",
    )?;
    ensure(
        snapshot(file)? == *expected,
        "CURRENT read lost its held preimage",
    )?;
    let mut raw = vec![0; usize::try_from(expected.identity.size)?];
    file.read_exact_at(&mut raw, 0)?;
    ensure(
        file.read_at(&mut [0; 1], expected.identity.size)? == 0 && snapshot(file)? == *expected,
        "CURRENT whole read changed size or complete metadata",
    )?;
    Ok(raw)
}
fn body_pin(path: &Path, raw: &[u8]) -> FilePin {
    FilePin {
        path: path.to_owned(),
        bytes: raw.len() as u64,
        sha256: fs::digest(raw),
    }
}
fn same_inode(a: &Snapshot, b: &Snapshot) -> bool {
    a.handle == b.handle && a.identity.dev == b.identity.dev && a.identity.ino == b.identity.ino
}
fn same_ctime(a: &Snapshot, b: &Snapshot) -> bool {
    a.handle == b.handle
        && a.attributes == b.attributes
        && only_ctime_changed(&a.identity, &b.identity)
}
fn directory_evolution(a: &Snapshot, b: &Snapshot) -> bool {
    let mut expected = a.clone();
    expected.identity.size = b.identity.size;
    expected.identity.mtime_sec = b.identity.mtime_sec;
    expected.identity.mtime_nsec = b.identity.mtime_nsec;
    same_ctime(&expected, b) && b.identity.mode & 0o170000 == 0o040000
}
fn ancestor_label_transition(path: &Path, before: &Snapshot, after: &Snapshot) -> Result<()> {
    ensure(
        ANCESTORS.iter().any(|name| path == Path::new(name))
            && before.identity.mode & 0o170000 == 0o040000,
        "CURRENT label adoption is outside its three fixed ancestry directories",
    )?;
    let mut expected = before.clone();
    if before.attributes.get(LABEL) == after.attributes.get(LABEL) {
        return ensure(
            before == after,
            "CURRENT ancestry no-op cannot adopt an unexplained change",
        );
    }
    expected.identity.ctime_sec = after.identity.ctime_sec;
    expected.identity.ctime_nsec = after.identity.ctime_nsec;
    match after.attributes.get(LABEL) {
        Some(value) => {
            expected.attributes.insert(LABEL.into(), value.clone());
        }
        None => {
            expected.attributes.remove(LABEL);
        }
    }
    ensure(
        expected == *after,
        "CURRENT ancestry restoration changed beyond its exact label and ctime",
    )
}
fn open_named(path: &Path, directory: bool) -> Result<File> {
    let mut flags =
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOATIME;
    if directory {
        flags |= OFlags::DIRECTORY;
    }
    Ok(File::from(rustix::fs::openat2(
        rustix::fs::CWD,
        path,
        flags,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?))
}

struct Input {
    seal: Arc<PlanSeal>,
    raw: Vec<u8>,
}
impl Input {
    fn open(pin: &FilePin, limit: u64) -> Result<Self> {
        ensure(
            pin.bytes > 0 && pin.bytes <= limit && fs::valid_digest(&pin.sha256),
            "CURRENT inverse source pin exceeds its fixed bound",
        )?;
        let seal = Arc::new(PlanSeal::open(pin)?);
        seal.full_readback()?;
        let observed = snapshot(&seal.file)?;
        let raw = read_body(&seal.file, &observed, limit)?;
        ensure(
            pin_eq(pin, &body_pin(&pin.path, &raw)),
            "CURRENT inverse source whole hash changed",
        )?;
        let value = Self { seal, raw };
        value.revalidate()?;
        Ok(value)
    }
    fn at(path: &Path, limit: u64) -> Result<Self> {
        let file = open_named(path, false)?;
        let before = snapshot(&file)?;
        ensure(
            before.identity.uid == 0
                && before.identity.gid == 0
                && before.identity.mode & 0o7022 == 0
                && !before.attributes.contains_key("security.capability")
                && !before.attributes.contains_key(layout::ACCESS_XATTR)
                && !before.attributes.contains_key(layout::DEFAULT_XATTR),
            "CURRENT inverse record is not an existing protected ordinary file",
        )?;
        let raw = read_body(&file, &before, limit)?;
        let value = Self::open(&body_pin(path, &raw), limit)?;
        ensure(
            snapshot(&file)? == before && value.seal.identity == before.identity,
            "CURRENT inverse record changed between actual descriptor observations",
        )?;
        Ok(value)
    }
    fn pin(&self) -> &FilePin {
        &self.seal.pin
    }
    fn json<T: for<'a> Deserialize<'a>>(&self) -> Result<T> {
        self.revalidate()?;
        Ok(serde_json::from_slice(&self.raw)?)
    }
    fn revalidate(&self) -> Result<()> {
        self.seal.full_readback()?;
        ensure(
            self.raw.len() as u64 == self.seal.pin.bytes
                && fs::digest(&self.raw) == self.seal.pin.sha256,
            "CURRENT inverse held comparison bytes changed",
        )
    }
    fn comparison(&self) -> comparison::RawFile<'_> {
        comparison::RawFile {
            pin: self.pin(),
            raw: &self.raw,
        }
    }
}

struct Inputs {
    metadata: metadata::Plan,
    metadata_input: Input,
    label_input: Input,
    layout_input: Input,
    label_result: Input,
    original_body: Input,
    configuration: Input,
    other: Vec<Input>,
    post_label: Vec<Snapshot>,
}
impl Inputs {
    fn open(sources: &WorkingRecoverySources) -> Result<Self> {
        sources.revalidate()?;
        let published = &sources.configuration().current_publication;
        published.validate(sources.candidate())?;
        let work = sources.work();
        ensure(
            work == metadata::work_for(sources.candidate())?
                && pin_eq(
                    &source_pin(&published.normal_sources),
                    sources.normal_sources().source_pin(),
                ),
            "CURRENT inverse is not this fresh owner's normal source",
        )?;
        let metadata_input = Input::at(&work.join("CURRENT-METADATA/PREIMAGE.json"), INPUT_LIMIT)?;
        let label_input = Input::at(&work.join("CURRENT-LABELS/PLAN.json"), INPUT_LIMIT)?;
        let layout_input = Input::open(&source_pin(&published.layout_result), INPUT_LIMIT)?;
        ensure(
            layout_input.pin().path == work.join("CURRENT-LAYOUT-RESULT.json"),
            "CURRENT layout result escaped this fixed candidate",
        )?;
        let m: metadata::Plan = metadata_input.json()?;
        let l: current_labels::Plan = label_input.json()?;
        metadata::validate_plan(&m)?;
        current_labels::verify_targets(&l)?;
        ensure(
            m.candidate_id == sources.candidate()
                && l.candidate_id == m.candidate_id
                && m.work == work
                && l.work == work
                && pin_eq(&m.normal_sources, sources.normal_sources().source_pin())
                && pin_eq(&l.normal_sources, &m.normal_sources)
                && pin_eq(&l.current_body, &m.current_body)
                && pin_eq(&m.current_body, &source_pin(&published.private_preimage)),
            "CURRENT source plans disagree on candidate, complete original bytes or normal producer",
        )?;
        let wanted = metadata::expected(&m, 3)?;
        ensure(
            l.targets
                .iter()
                .zip(&wanted)
                .all(|(t, before)| metadata::same_except_ctime(before, &t.before)),
            "CURRENT label plan is not the actual post-DAC phase of its metadata preimage",
        )?;
        let original_body = Input::open(&m.current_body, layout::CURRENT_LIMIT)?;
        let configuration = Input::open(sources.return_configuration_pin(), INPUT_LIMIT)?;
        let mut other = vec![Input::open(&l.normal_lookup, 32 * 1024 * 1024)?];
        let mut post_label = Vec::new();
        for index in 0..5 {
            let directory = work.join("CURRENT-LABELS").join(format!("{index:06}"));
            let preimage = Input::at(&directory.join("PREIMAGE.json"), INPUT_LIMIT)?;
            let applied = Input::at(&directory.join("APPLIED.json"), INPUT_LIMIT)?;
            let p: super::Preimage = preimage.json()?;
            let a: Value = applied.json()?;
            let before: Snapshot = serde_json::from_value(a["before"].clone())?;
            let after: Snapshot = serde_json::from_value(a["after"].clone())?;
            let target = &l.targets[index];
            let mut desired = target.before.clone();
            desired
                .attributes
                .insert(LABEL.into(), target.desired.clone());
            ensure(
                p.schema == "droidloom.original-label-preimage.v1"
                    && p.candidate_id == m.candidate_id
                    && p.ordinal as usize == index
                    && p.logical_path == Path::new(publication::PATHS[index])
                    && pin_eq(&p.source_plan, label_input.pin())
                    && p.before == target.before
                    && p.desired == target.desired
                    && p.attribute == LABEL
                    && a["schema"] == "droidloom.original-label-applied.v1"
                    && a["preimage"] == serde_json::to_value(preimage.pin())?
                    && before == target.before
                    && same_ctime(&desired, &after)
                    && a["target_metadata_durability"]["operation"] == "syncfs"
                    && a["target_metadata_durability"]["filesystem_dev"] == after.identity.dev
                    && metadata::f9(&after.identity)? == published.nodes[index].f9
                    && after
                        .attributes
                        .iter()
                        .map(|(k, v)| (k.clone(), hex::encode(v)))
                        .collect::<BTreeMap<_, _>>()
                        == published.nodes[index].attributes,
                "CURRENT post-label snapshot lacks its exact original durable derivation",
            )?;
            post_label.push(after);
            other.push(preimage);
            other.push(applied);
        }
        let label_result = Input::at(&work.join("CURRENT-LABELS/RESULT.json"), INPUT_LIMIT)?;
        let result: Value = layout_input.json()?;
        ensure(
            result["schema"] == "droidloom.normal-current-layout.v1"
                && result["candidate_id"] == sources.candidate()
                && result["normal_sources"] == serde_json::to_value(&m.normal_sources)?
                && result["current_cold_preimage"] == serde_json::to_value(original_body.pin())?
                && result["actual_metadata_preimage"]
                    == serde_json::to_value(metadata_input.pin())?
                && result["actual_label_plan"] == serde_json::to_value(label_input.pin())?
                && result["actual_label_result"] == serde_json::to_value(label_result.pin())?
                && result["post_publication_nodes"] == serde_json::to_value(&published.nodes)?,
            "CURRENT complete layout result disagrees with its boot-bound publication",
        )?;
        let value = Self {
            metadata: m,
            metadata_input,
            label_input,
            layout_input,
            label_result,
            original_body,
            configuration,
            other,
            post_label,
        };
        value.revalidate()?;
        sources.revalidate()?;
        Ok(value)
    }
    fn revalidate(&self) -> Result<()> {
        for input in [
            &self.metadata_input,
            &self.label_input,
            &self.layout_input,
            &self.label_result,
            &self.original_body,
            &self.configuration,
        ]
        .into_iter()
        .chain(self.other.iter())
        {
            input.revalidate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Neighbor {
    name: String,
    identity: Identity,
}

// Only this private constructor supplies production paths. Tests below use an
// isolated tree to exercise the real syscall core, never a fake live owner.
struct Names {
    paths: Vec<PathBuf>,
    ancestry: Vec<PathBuf>,
}
impl Names {
    fn fixed() -> Self {
        Self {
            paths: publication::PATHS.iter().map(PathBuf::from).collect(),
            ancestry: ANCESTORS.iter().map(PathBuf::from).collect(),
        }
    }
    fn leaf(&self, index: usize) -> Result<&str> {
        ensure(index < 5, "fixed CURRENT ordinal required")?;
        self.paths[index]
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "CURRENT fixed name is invalid".into())
    }
}
struct Five {
    names: Names,
    files: Vec<File>,
    ancestors: Vec<(File, Snapshot)>,
}
impl Five {
    fn open(names: Names) -> Result<Self> {
        ensure(
            names.paths.len() == 5,
            "CURRENT return requires exactly five objects",
        )?;
        let mut ancestors = Vec::new();
        for path in &names.ancestry {
            let file = open_named(path, true)?;
            let s = snapshot(&file)?;
            let owner = if path == Path::new("/home/alex") {
                1000
            } else {
                0
            };
            ensure(
                s.identity.mode & 0o170000 == 0o040000
                    && s.identity.uid == owner
                    && s.identity.gid == owner
                    && s.identity.mode & 0o7022 == 0
                    && s.identity.nlink >= 2
                    && !s.attributes.contains_key("security.capability")
                    && !s.attributes.contains_key(layout::ACCESS_XATTR)
                    && !s.attributes.contains_key(layout::DEFAULT_XATTR),
                "CURRENT return fixed ancestry lost its ordinary protected identity",
            )?;
            ancestors.push((file, s));
        }
        let mut files = Vec::new();
        for (index, path) in names.paths.iter().enumerate() {
            let file = open_named(path, index < 2)?;
            if index >= 3 {
                // No create, truncation, chmod or lock inode replacement.
                rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive)?;
            }
            files.push(file);
        }
        let value = Self {
            names,
            files,
            ancestors,
        };
        value.snapshots()?;
        Ok(value)
    }
    fn ancestors(&self) -> Result<()> {
        for ((held, before), path) in self.ancestors.iter().zip(&self.names.ancestry) {
            Self::ancestor_custody(held, before, path)?;
        }
        Ok(())
    }
    fn ancestor_custody(held: &File, before: &Snapshot, path: &Path) -> Result<()> {
        let now = snapshot(held)?;
        let named = open_named(path, true)?;
        ensure(
            snapshot(&named)? == now
                && snapshot(held)? == now
                && same_inode(before, &now)
                && (
                    now.identity.mode,
                    now.identity.uid,
                    now.identity.gid,
                    now.identity.nlink,
                ) == (
                    before.identity.mode,
                    before.identity.uid,
                    before.identity.gid,
                    before.identity.nlink,
                )
                && now.attributes == before.attributes,
            "CURRENT return lost an actual original ancestry inode or attributes",
        )
    }
    fn prepare_ancestor_restoration(
        &self,
        proof: &WorkingReturnedLabelRestoration,
    ) -> Result<Option<(usize, Snapshot)>> {
        ensure(
            self.names
                .ancestry
                .iter()
                .map(PathBuf::as_path)
                .eq(ANCESTORS.iter().map(Path::new))
                && self.ancestors.len() == ANCESTORS.len(),
            "CURRENT actual fixed ancestry roster changed",
        )?;
        let mut update = None;
        for (index, ((held, before), path)) in
            self.ancestors.iter().zip(&self.names.ancestry).enumerate()
        {
            if proof.paths().iter().any(|p| p == path) {
                ensure(
                    update.is_none(),
                    "one returned inode proof cannot replace two CURRENT ancestors",
                )?;
                let identity = proof.require_held_transition(path, held, &before.identity)?;
                let after = snapshot(held)?;
                ensure(
                    after.identity == identity,
                    "CURRENT ancestor changed after the actual completed proof",
                )?;
                ancestor_label_transition(path, before, &after)?;
                Self::ancestor_custody(held, &after, path)?;
                update = Some((index, after));
            } else {
                Self::ancestor_custody(held, before, path)?;
            }
        }
        proof.revalidate()?;
        Ok(update)
    }
    // Pure custody checks of the five excluded objects. The sole caller which
    // omits the ancestor check is a completed opaque ancestor-label adoption;
    // it validates the pending ancestor and every other one separately.
    fn object_snapshots(&self) -> Result<Vec<Snapshot>> {
        let mut result = Vec::new();
        let mut identities = BTreeSet::new();
        for (index, file) in self.files.iter().enumerate() {
            let current = snapshot(file)?;
            let named = open_named(&self.names.paths[index], index < 2)?;
            ensure(
                snapshot(&named)? == current
                    && snapshot(file)? == current
                    && identities.insert((current.identity.dev, current.identity.ino))
                    && current.identity.dev == fs::stat(&self.files[0])?.dev,
                "CURRENT five held/named objects changed, aliased or crossed filesystems",
            )?;
            if index >= 3 {
                ensure(
                    current.identity.mode == 0o100600
                        && current.identity.uid == 0
                        && current.identity.gid == 0
                        && current.identity.nlink == 1
                        && current.identity.size == 0
                        && file.read_at(&mut [0; 1], 0)? == 0,
                    "CURRENT fixed lock is no longer the empty protected inode",
                )?;
                rustix::fs::flock(file, FlockOperation::NonBlockingLockExclusive)?;
            }
            result.push(current);
        }
        Ok(result)
    }
    fn snapshots(&self) -> Result<Vec<Snapshot>> {
        self.ancestors()?;
        let result = self.object_snapshots()?;
        self.ancestors()?;
        Ok(result)
    }
    fn neighbors(&self) -> Result<Vec<Neighbor>> {
        let before = snapshot(&self.files[1])?;
        let mut rows = Vec::new();
        let own = [
            self.names.leaf(2)?,
            self.names.leaf(3)?,
            self.names.leaf(4)?,
        ];
        let mut observed = BTreeSet::new();
        for row in rustix::fs::Dir::read_from(&self.files[1])? {
            let row = row?;
            let name = row.file_name().to_str()?;
            if matches!(name, "." | "..") {
                continue;
            }
            ensure(
                observed.len() < NAMES_LIMIT && observed.insert(name.to_owned()),
                "CURRENT directory member inventory is repeated or unbounded",
            )?;
            if own.contains(&name) {
                continue;
            }
            rows.push(Neighbor {
                name: name.into(),
                identity: fs::identity(&rustix::fs::statat(
                    &self.files[1],
                    name,
                    AtFlags::SYMLINK_NOFOLLOW,
                )?),
            });
        }
        ensure(
            own.iter().all(|name| observed.contains(*name)) && snapshot(&self.files[1])? == before,
            "CURRENT inventory lost a fixed child or changed during complete enumeration",
        )?;
        rows.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(rows)
    }
}

// Each source is first read from its actual installed inode, then copied to
// this candidate's excluded private evidence directory. Later package inverse
// may remove the installed name; these bytes remain historical comparisons,
// never a claim that the old live pathname or its authority was recreated.
struct ArchivedSource {
    logical: FilePin,
    original: Snapshot,
    copy: Input,
    provenance: Input,
}
impl ArchivedSource {
    fn capture(
        records: &Records,
        name: &str,
        pin: &FilePin,
        limit: u64,
        sources: &WorkingRecoverySources,
    ) -> Result<Self> {
        ensure(
            matches!(
                name,
                "OWNER-START" | "RELEASE" | "PREIMAGE-COPY" | "CATALOG" | "SELECTION"
            ),
            "CURRENT comparison archive has no caller-selected member name",
        )?;
        let body_name = format!("SOURCE-{name}.json");
        let record_name = format!("SOURCE-{name}-CUSTODY.json");
        let record = if records.exists(&record_name)? {
            Input::at(&records.path.join(&record_name), INPUT_LIMIT)?
        } else {
            let actual = Input::open(pin, limit)?;
            let original = snapshot(&actual.seal.file)?;
            let copy = copy_bytes(records, &body_name, &actual.raw)?;
            actual.revalidate()?;
            ensure(
                (copy.seal.identity.dev, copy.seal.identity.ino)
                    != (original.identity.dev, original.identity.ino),
                "CURRENT historical comparison needs an independent private copy",
            )?;
            let pin=records.publish(&record_name,&json!({
                "schema":"droidloom.working-current-observed-source.v1","candidate_id":sources.candidate(),
                "normal_sources":sources.normal_sources().source_pin(),
                "return_configuration":sources.return_configuration_pin(),
                "logical_source":pin,"actual_live_snapshot":original,"private_copy":copy.pin(),
                "whole_source_and_copy_readback":true,"runtime_authority_reconstructed":false}))?;
            let record = Input::open(&pin, INPUT_LIMIT)?;
            actual.revalidate()?;
            record
        };
        let value: Value = record.json()?;
        let original: Snapshot = serde_json::from_value(value["actual_live_snapshot"].clone())?;
        let copy_pin: FilePin = serde_json::from_value(value["private_copy"].clone())?;
        ensure(
            value["schema"] == "droidloom.working-current-observed-source.v1"
                && value["candidate_id"] == sources.candidate()
                && value["normal_sources"]
                    == serde_json::to_value(sources.normal_sources().source_pin())?
                && value["return_configuration"]
                    == serde_json::to_value(sources.return_configuration_pin())?
                && value["logical_source"] == serde_json::to_value(pin)?
                && copy_pin.path == records.path.join(&body_name)
                && copy_pin.bytes == pin.bytes
                && copy_pin.sha256 == pin.sha256
                && original.identity.size == pin.bytes
                && original.identity.uid == 0
                && original.identity.gid == 0
                && original.identity.nlink == 1
                && original.identity.mode & 0o170000 == 0o100000
                && original.identity.mode & 0o7022 == 0
                && !original.attributes.contains_key("security.capability")
                && !original.attributes.contains_key(layout::ACCESS_XATTR)
                && !original.attributes.contains_key(layout::DEFAULT_XATTR),
            "CURRENT private source comparison is not the fixed actual captured input",
        )?;
        let copy = Input::open(&copy_pin, limit)?;
        ensure(
            (copy.seal.identity.dev, copy.seal.identity.ino)
                != (original.identity.dev, original.identity.ino),
            "CURRENT historical comparison copy aliases the original live inode",
        )?;
        let result = Self {
            logical: pin.clone(),
            original,
            copy,
            provenance: record,
        };
        result.revalidate()?;
        Ok(result)
    }
    fn revalidate(&self) -> Result<()> {
        self.provenance.revalidate()?;
        self.copy.revalidate()?;
        ensure(
            self.logical.bytes == self.copy.pin().bytes
                && self.logical.sha256 == self.copy.pin().sha256,
            "CURRENT private historical bytes changed their original complete commitment",
        )
    }
    fn comparison(&self) -> comparison::RawFile<'_> {
        comparison::RawFile {
            pin: &self.logical,
            raw: &self.copy.raw,
        }
    }
}

/// Read-only borrow from an actual fresh observation. The copy is an
/// independent immutable inode; the snapshot describes the first actual live
/// source read and is not an assertion that its name remains installed.
pub(in crate::cold_original_data) struct ObservedPublicationSource<'a> {
    pub(in crate::cold_original_data) logical: &'a FilePin,
    pub(in crate::cold_original_data) snapshot: &'a Snapshot,
    pub(in crate::cold_original_data) file: &'a File,
    pub(in crate::cold_original_data) copy: &'a FilePin,
}
impl ArchivedSource {
    fn borrowed(&self) -> ObservedPublicationSource<'_> {
        ObservedPublicationSource {
            logical: &self.logical,
            snapshot: &self.original,
            file: &self.copy.seal.file,
            copy: self.copy.pin(),
        }
    }
}

struct ComparedSources {
    owner_start: Option<ArchivedSource>,
    publication: Vec<ArchivedSource>,
}
impl ComparedSources {
    fn capture(
        sources: &WorkingRecoverySources,
        retirement: &WorkingBootRetirement,
        records: &Records,
        observed: &[u8],
        unchanged: bool,
    ) -> Result<Self> {
        retirement.require_owner(sources.owner())?;
        let owner_value =
            &retirement.evidence()["runtime_evidence"]["files"]["OWNER-START.json"]["pin"];
        let owner_start = if owner_value.is_null() {
            None
        } else {
            let pin: FilePin = serde_json::from_value(owner_value.clone())?;
            ensure(
                pin.path
                    == sources
                        .configuration()
                        .runtime_evidence_directory()
                        .join("OWNER-START.json"),
                "actual retired owner record escaped its fixed candidate directory",
            )?;
            Some(ArchivedSource::capture(
                records,
                "OWNER-START",
                &pin,
                1024 * 1024,
                sources,
            )?)
        };
        let mut publication = Vec::new();
        if !unchanged {
            let object: Value = serde_json::from_slice(observed)?;
            let release: FilePin =
                serde_json::from_value(object["native_application_leaf_release"].clone())?;
            fixed_content_pin(&release, "releases", 65536)?;
            let release = ArchivedSource::capture(records, "RELEASE", &release, 65536, sources)?;
            let manifest: Value = serde_json::from_slice(&release.copy.raw)?;
            let copy: FilePin = serde_json::from_value(manifest["before_current_copy"].clone())?;
            let catalog: FilePin = serde_json::from_value(manifest["catalog"].clone())?;
            let selection: FilePin = serde_json::from_value(manifest["selection"].clone())?;
            fixed_content_pin(&copy, "current-preimages", layout::CURRENT_LIMIT)?;
            fixed_content_pin(&catalog, "catalogs", 65536)?;
            ensure(
                selection.path == Path::new(SELECTION)
                    && selection.bytes == 4769
                    && selection.sha256
                        == "7c959f52ee12bd849ddddec1ce8f4a184ee414d01bde2a51fb05f031d0f5b285",
                "CURRENT comparison selection is not the fixed compiled source",
            )?;
            publication.push(release);
            publication.push(ArchivedSource::capture(
                records,
                "PREIMAGE-COPY",
                &copy,
                layout::CURRENT_LIMIT,
                sources,
            )?);
            publication.push(ArchivedSource::capture(
                records, "CATALOG", &catalog, 65536, sources,
            )?);
            publication.push(ArchivedSource::capture(
                records,
                "SELECTION",
                &selection,
                1024 * 1024,
                sources,
            )?);
        }
        let value = Self {
            owner_start,
            publication,
        };
        value.revalidate()?;
        retirement.require_owner(sources.owner())?;
        Ok(value)
    }
    fn classify(
        &self,
        sources: &WorkingRecoverySources,
        retirement: &WorkingBootRetirement,
        inputs: &Inputs,
        observed: &[u8],
        initial: &Snapshot,
    ) -> Result<comparison::Comparison> {
        self.revalidate()?;
        let binding = comparison::Binding {
            candidate_id: sources.candidate(),
            first_once_candidate: sources.first_once(),
            intent_sha256: &sources.configuration().intent_sha256,
            return_configuration: inputs.configuration.comparison(),
            candidate_boot_id: retirement.candidate_boot_id(),
            owner_start: self.owner_start.as_ref().map(ArchivedSource::comparison),
        };
        let before = comparison::Current {
            raw: &inputs.original_body.raw,
            f9: sources.configuration().current_publication.nodes[2].f9,
        };
        let after = comparison::Current {
            raw: observed,
            f9: metadata::f9(&initial.identity)?,
        };
        let publication = if self.publication.is_empty() {
            None
        } else {
            ensure(
                self.publication.len() == 4,
                "CURRENT source publication requires exactly four held objects",
            )?;
            Some(comparison::Sources {
                release: self.publication[0].comparison(),
                preimage_copy: self.publication[1].comparison(),
                catalog: self.publication[2].comparison(),
                selection: self.publication[3].comparison(),
            })
        };
        let result = comparison::classify(&binding, &before, &after, publication.as_ref())?;
        self.revalidate()?;
        Ok(result)
    }
    fn revalidate(&self) -> Result<()> {
        for input in self.owner_start.iter().chain(&self.publication) {
            input.revalidate()?;
        }
        Ok(())
    }
}
fn fixed_content_pin(pin: &FilePin, kind: &str, limit: u64) -> Result<()> {
    ensure(
        matches!(kind, "releases" | "current-preimages" | "catalogs")
            && fs::valid_digest(&pin.sha256)
            && pin.bytes > 0
            && pin.bytes <= limit
            && pin.path
                == Path::new(RELEASE_ROOT)
                    .join(kind)
                    .join(format!("{}.json", pin.sha256)),
        "CURRENT comparison cannot open a caller-selected publication path",
    )
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct State {
    targets: Vec<Snapshot>,
    private: Option<Snapshot>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema: String,
    candidate_id: String,
    normal_sources: FilePin,
    return_configuration: FilePin,
    metadata_preimage: FilePin,
    label_plan: FilePin,
    layout_result: FilePin,
    original_body: FilePin,
    observed_body: FilePin,
    comparison: Value,
    candidate_boot_id: Option<String>,
    owner_start: Option<FilePin>,
    publication_sources: Vec<FilePin>,
    state: State,
    neighbors: Vec<Neighbor>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Step {
    schema: String,
    intent: FilePin,
    index: usize,
    before: State,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Applied {
    schema: String,
    intent: FilePin,
    index: usize,
    before: State,
    after: State,
    operation: String,
    target_metadata_durability: Value,
}

fn copy_bytes(records: &Records, name: &str, raw: &[u8]) -> Result<Input> {
    ensure(
        !raw.is_empty() && raw.len() as u64 <= layout::CURRENT_LIMIT,
        "CURRENT retained body must fit its original fixed whole-file bound",
    )?;
    let expected = body_pin(&records.path.join(name), raw);
    if records.exists(name)? {
        return Input::open(&expected, layout::CURRENT_LIMIT);
    }
    let pending = format!("{name}.pending");
    records.preserve_interrupted(&pending)?;
    let mut file = File::from(rustix::fs::openat(
        &records.held,
        pending.as_str(),
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o400),
    )?);
    file.write_all(raw)?;
    file.sync_all()?;
    records.held.sync_all()?;
    rustix::fs::renameat_with(
        &records.held,
        pending.as_str(),
        &records.held,
        name,
        RenameFlags::NOREPLACE,
    )?;
    records.held.sync_all()?;
    let input = Input::open(&expected, layout::CURRENT_LIMIT)?;
    ensure(
        input.seal.identity == fs::stat(&file)?,
        "retained CURRENT body was substituted during publication",
    )?;
    Ok(input)
}
fn private_file(records: &Records) -> Result<File> {
    Ok(File::from(rustix::fs::openat(
        &records.held,
        EXCHANGE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOATIME,
        Mode::empty(),
    )?))
}
fn private_snapshot(records: &Records, file: &File) -> Result<Snapshot> {
    records.revalidate()?;
    let current = snapshot(file)?;
    let name = private_file(records)?;
    ensure(
        snapshot(&name)? == current
            && snapshot(file)? == current
            && current.identity.dev == records.identity.dev
            && current.identity.nlink == 1
            && current.identity.mode == 0o100600
            && current.identity.uid == 1000
            && current.identity.gid == 1000,
        "CURRENT private exchange lost its same-filesystem protected ordinary inode",
    )?;
    Ok(current)
}
fn replacement_matches(original: &Snapshot, actual: &Snapshot) -> bool {
    actual.identity.dev == original.identity.dev
        && actual.identity.ino != original.identity.ino
        && actual.identity.mode == original.identity.mode
        && actual.identity.uid == original.identity.uid
        && actual.identity.gid == original.identity.gid
        && actual.identity.nlink == 1
        && actual.identity.size == original.identity.size
        && actual.identity.mtime_sec == original.identity.mtime_sec
        && actual.identity.mtime_nsec == original.identity.mtime_nsec
        && actual.attributes == original.attributes
}
fn prepare_replacement(
    records: &Records,
    original: &Snapshot,
    body: &Input,
) -> Result<(File, Snapshot)> {
    if records.exists("REPLACEMENT.json")? {
        let input = Input::at(&records.path.join("REPLACEMENT.json"), INPUT_LIMIT)?;
        let value: Value = input.json()?;
        let expected: Snapshot = serde_json::from_value(value["snapshot"].clone())?;
        let file = private_file(records)?;
        ensure(
            value["schema"] == "droidloom.working-current-restoration-copy.v1"
                && value["source"] == serde_json::to_value(body.pin())?
                && replacement_matches(original, &expected)
                && private_snapshot(records, &file)? == expected
                && read_body(&file, &expected, layout::CURRENT_LIMIT)? == body.raw,
            "CURRENT prepared restoration copy changed",
        )?;
        return Ok((file, expected));
    }
    // An unpublished private copy has never been a live CURRENT target. Keep
    // it as evidence instead of overwriting it or guessing an interrupted write.
    if records.exists(EXCHANGE)? {
        let file = private_file(records)?;
        let before = snapshot(&file)?;
        ensure(
            before.identity.dev == records.identity.dev
                && before.identity.nlink == 1
                && before.identity.mode == 0o100600
                && matches!(
                    (before.identity.uid, before.identity.gid),
                    (0, 0) | (1000, 1000)
                )
                && before.identity.size <= layout::CURRENT_LIMIT
                && !before.attributes.contains_key("security.capability"),
            "unpublished CURRENT private copy has foreign custody",
        )?;
        let raw = read_body(&file, &before, layout::CURRENT_LIMIT)?;
        let mut count = 0;
        for row in rustix::fs::Dir::read_from(&records.held)? {
            if row?
                .file_name()
                .to_bytes()
                .starts_with(b"UNPUBLISHED-CURRENT-")
            {
                count += 1;
            }
        }
        ensure(
            count < 16,
            "too many interrupted CURRENT restoration copies",
        )?;
        let name = format!(
            "UNPUBLISHED-CURRENT-{}-{}",
            before.identity.ino,
            fs::digest(&raw)
        );
        rustix::fs::renameat_with(
            &records.held,
            EXCHANGE,
            &records.held,
            name.as_str(),
            RenameFlags::NOREPLACE,
        )?;
        records.held.sync_all()?;
        ensure(
            same_ctime(&before, &snapshot(&file)?),
            "private interrupted copy changed beyond its owned rename",
        )?;
    }
    let mut file = File::from(rustix::fs::openat(
        &records.held,
        EXCHANGE,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?);
    ensure(
        fs::stat(&file)?.dev == original.identity.dev,
        "CURRENT restoration copy is not on its original filesystem",
    )?;
    file.write_all(&body.raw)?;
    rustix::fs::fchown(
        &file,
        Some(rustix::process::Uid::from_raw(original.identity.uid)),
        Some(rustix::process::Gid::from_raw(original.identity.gid)),
    )?;
    rustix::fs::fchmod(&file, Mode::from_raw_mode(original.identity.mode & 0o7777))?;
    let initial = attributes(&file)?;
    for name in initial
        .keys()
        .filter(|name| !original.attributes.contains_key(*name))
    {
        set(&file, name, None)?;
    }
    for (name, value) in &original.attributes {
        if initial.get(name) != Some(value) {
            set(&file, name, Some(value))?;
        }
    }
    let mut times = rustix::fs::Timestamps {
        last_access: Default::default(),
        last_modification: Default::default(),
    };
    times.last_access.tv_sec = original.identity.mtime_sec as _;
    times.last_access.tv_nsec = original.identity.mtime_nsec as _;
    times.last_modification = times.last_access;
    rustix::fs::futimens(&file, &times)?;
    file.sync_all()?;
    records.held.sync_all()?;
    let done = snapshot(&file)?;
    ensure(
        replacement_matches(original, &done)
            && read_body(&file, &done, layout::CURRENT_LIMIT)? == body.raw,
        "actual restoration copy did not reproduce all original recoverable metadata and bytes",
    )?;
    records.sync_target(&file, &done)?;
    records.publish("REPLACEMENT.json",&json!({"schema":"droidloom.working-current-restoration-copy.v1",
        "source":body.pin(),"snapshot":done,"original_inode_recreated":false,"original_ctime_recreated":false}))?;
    let readonly = private_file(records)?;
    ensure(
        snapshot(&readonly)? == done,
        "restoration copy changed on read-only reopen",
    )?;
    drop(file);
    Ok((readonly, done))
}

fn observed_initial(inputs: &Inputs, actual: &[Snapshot], successor: bool) -> Result<()> {
    ensure(
        actual.len() == 5,
        "CURRENT inverse initial object set is incomplete",
    )?;
    for index in 0..5 {
        let expected = &inputs.post_label[index];
        let current = &actual[index];
        match index {
            1 if successor => ensure(
                directory_evolution(expected, current),
                "CURRENT parent changed ownership, generation, mode, links or attributes",
            )?,
            2 if successor => ensure(
                current.identity.dev == expected.identity.dev
                    && current.identity.ino != expected.identity.ino
                    && current.identity.mode == 0o100600
                    && current.identity.uid == 1000
                    && current.identity.gid == 1000
                    && current.identity.nlink == 1
                    && current.identity.size > 0
                    && current.identity.size < layout::CURRENT_LIMIT
                    && current.attributes == expected.attributes,
                "CURRENT successor has foreign metadata or labels",
            )?,
            _ => ensure(
                current == expected,
                "CURRENT original object changed outside its proved publication",
            )?,
        }
    }
    Ok(())
}

struct Core {
    records: Records,
    files: Five,
    private: Option<File>,
    intent: Intent,
    intent_input: Input,
    observed: Input,
    completed_inputs: Vec<Input>,
    actual: State,
}
impl Core {
    fn state(&self) -> Result<State> {
        let targets = self.files.snapshots()?;
        let private = self
            .private
            .as_ref()
            .map(|f| private_snapshot(&self.records, f))
            .transpose()?;
        Ok(State { targets, private })
    }
    fn object_custody(&self) -> Result<()> {
        self.records.revalidate()?;
        self.intent_input.revalidate()?;
        self.observed.revalidate()?;
        for input in &self.completed_inputs {
            input.revalidate()?;
        }
        let targets = self.files.object_snapshots()?;
        let private = self
            .private
            .as_ref()
            .map(|f| private_snapshot(&self.records, f))
            .transpose()?;
        ensure(
            State { targets, private } == self.actual
                && self.files.neighbors()? == self.intent.neighbors,
            "CURRENT return held descriptions, exact names or unrelated directory entries changed",
        )?;
        Ok(())
    }
    fn custody(&self) -> Result<()> {
        self.files.ancestors()?;
        self.object_custody()?;
        self.files.ancestors()
    }
    fn body_contents(&self, inputs: &Inputs) -> Result<()> {
        let current = read_body(
            &self.files.files[2],
            &self.actual.targets[2],
            layout::CURRENT_LIMIT,
        )?;
        if let (Some(file), Some(private)) = (&self.private, &self.actual.private) {
            let raw = read_body(file, private, layout::CURRENT_LIMIT)?;
            if same_inode(&self.actual.targets[2], &self.intent.state.targets[2]) {
                ensure(
                    current == self.observed.raw && raw == inputs.original_body.raw,
                    "CURRENT inverse before exchange changed a complete held body",
                )?;
            } else {
                ensure(
                    current == inputs.original_body.raw && raw == self.observed.raw,
                    "CURRENT inverse after exchange changed original or preserved successor bytes",
                )?;
            }
        } else {
            ensure(
                current == inputs.original_body.raw && current == self.observed.raw,
                "unchanged CURRENT no longer contains its complete original bytes",
            )?;
        }
        Ok(())
    }
    fn body_custody(&self, inputs: &Inputs) -> Result<()> {
        self.body_contents(inputs)?;
        self.custody()
    }
    fn wanted(index: usize, before: &State, original: &[Snapshot]) -> Result<State> {
        ensure(
            index < STEPS && before.targets.len() == 5 && original.len() == 5,
            "CURRENT inverse step outside its closed sequence",
        )?;
        let mut out = before.clone();
        match index {
            0 => {
                let acl = original[1]
                    .attributes
                    .get(layout::ACCESS_XATTR)
                    .ok_or("original CURRENT directory ACL is missing")?;
                ensure(
                    acl == &layout::ACCESS.to_vec() || acl == &layout::BEFORE_ACCESS.to_vec(),
                    "CURRENT inverse cannot install an unreviewed directory ACL",
                )?;
                out.targets[1]
                    .attributes
                    .insert(layout::ACCESS_XATTR.into(), acl.clone());
                // fsetxattr changes the mode's group mask to the ACL mask.
                out.targets[1].identity.mode = (before.targets[1].identity.mode & !0o0777)
                    | (if acl == &layout::ACCESS.to_vec() {
                        0o770
                    } else {
                        0o750
                    });
            }
            1 => {
                if let Some(private) = &before.private {
                    out.targets[2] = private.clone();
                    out.private = Some(before.targets[2].clone());
                }
            }
            2..=6 => {
                let target = [2, 3, 4, 1, 0][index - 2];
                if let Some(label) = original[target].attributes.get(LABEL) {
                    out.targets[target]
                        .attributes
                        .insert(LABEL.into(), label.clone());
                } else {
                    out.targets[target].attributes.remove(LABEL);
                }
            }
            7 => out.targets[1].identity.mode = original[1].identity.mode,
            8 => out.targets[0].identity.mode = original[0].identity.mode,
            _ => unreachable!(),
        }
        Ok(out)
    }
    fn transition(
        index: usize,
        before: &State,
        after: &State,
        original: &[Snapshot],
    ) -> Result<()> {
        let wanted = Self::wanted(index, before, original)?;
        if wanted == *before {
            return ensure(
                after == before,
                "a CURRENT no-op cannot adopt an unexplained metadata change",
            );
        }
        ensure(
            after.targets.len() == 5 && after.private.is_some() == wanted.private.is_some(),
            "CURRENT inverse transition changed its descriptor roster",
        )?;
        for target in 0..5 {
            let expected = &wanted.targets[target];
            let actual = &after.targets[target];
            let ok = if index == 1 && before.private.is_some() {
                match target {
                    1 => directory_evolution(expected, actual),
                    2 => same_ctime(expected, actual),
                    _ => expected == actual,
                }
            } else {
                let mutable = match index {
                    0 | 7 => Some(1),
                    2..=6 => Some([2, 3, 4, 1, 0][index - 2]),
                    8 => Some(0),
                    _ => None,
                };
                if mutable == Some(target) {
                    same_ctime(expected, actual)
                } else {
                    expected == actual
                }
            };
            ensure(
                ok,
                "CURRENT inverse syscall changed an unrelated complete inode field or attribute",
            )?;
        }
        match (&wanted.private, &after.private) {
            (None, None) => {}
            (Some(a), Some(b)) => ensure(
                if index == 1 { same_ctime(a, b) } else { a == b },
                "CURRENT inverse private successor changed outside its sole exchange",
            )?,
            _ => return Err("CURRENT inverse private descriptor appeared or vanished".into()),
        }
        Ok(())
    }
    fn apply(&mut self, index: usize, before: &State, original: &[Snapshot]) -> Result<()> {
        let wanted = Self::wanted(index, before, original)?;
        if wanted == *before {
            return Ok(());
        }
        match index {
            0 => set(
                &self.files.files[1],
                layout::ACCESS_XATTR,
                wanted.targets[1]
                    .attributes
                    .get(layout::ACCESS_XATTR)
                    .map(Vec::as_slice),
            )?,
            1 => {
                let private = self
                    .private
                    .as_mut()
                    .ok_or("CURRENT exchange has no actual private file")?;
                ensure(
                    private_snapshot(&self.records, private)?
                        == before.private.clone().ok_or("CURRENT missing copy")?,
                    "CURRENT copy changed immediately before its sole exchange",
                )?;
                rustix::fs::renameat_with(
                    &self.records.held,
                    EXCHANGE,
                    &self.files.files[1],
                    self.files.names.leaf(2)?,
                    RenameFlags::EXCHANGE,
                )?;
                // Keep the same actual descriptions; only their names switch.
                std::mem::swap(&mut self.files.files[2], private);
                self.files.files[1].sync_all()?;
                self.records.held.sync_all()?;
            }
            2..=6 => {
                let target = [2, 3, 4, 1, 0][index - 2];
                set(
                    &self.files.files[target],
                    LABEL,
                    wanted.targets[target]
                        .attributes
                        .get(LABEL)
                        .map(Vec::as_slice),
                )?;
            }
            7 | 8 => {
                let target = if index == 7 { 1 } else { 0 };
                rustix::fs::fchmod(
                    &self.files.files[target],
                    Mode::from_raw_mode(wanted.targets[target].identity.mode & 0o7777),
                )?;
            }
            _ => return Err("CURRENT inverse operation outside its fixed sequence".into()),
        }
        Ok(())
    }
    fn reconcile_exchange_names(&mut self, before: &State) -> Result<()> {
        let Some(private) = self.private.as_mut() else {
            return Ok(());
        };
        let current_name = open_named(&self.files.names.paths[2], false)?;
        let private_name = private_file(&self.records)?;
        let current = snapshot(&current_name)?;
        let saved = snapshot(&private_name)?;
        let held_current = snapshot(&self.files.files[2])?;
        let held_private = snapshot(private)?;
        if current == held_current && saved == held_private {
            return Ok(());
        }
        ensure(
            current == held_private
                && saved == held_current
                && same_ctime(&before.targets[2], &saved)
                && before
                    .private
                    .as_ref()
                    .is_some_and(|s| same_ctime(s, &current)),
            "uncertain CURRENT exchange names are outside its two actual held descriptions",
        )?;
        // This is a read-only reassociation of the original live descriptions,
        // never a new inode accepted from a path or a replay of renameat2.
        std::mem::swap(&mut self.files.files[2], private);
        Ok(())
    }
    fn finish(&self, inputs: &Inputs) -> Result<()> {
        self.body_custody(inputs)?;
        for index in 0..5 {
            let before = &inputs.metadata.before[index];
            let after = &self.actual.targets[index];
            let valid = match index {
                1 => directory_evolution(before, after),
                2 if self.intent.state.private.is_some() => replacement_matches(before, after),
                _ => same_ctime(before, after),
            };
            ensure(
                valid,
                "CURRENT inverse has not restored every recoverable original attribute and ownership field",
            )?;
        }
        Ok(())
    }
}

fn fences(data: &WorkingReturnData, window: &WorkingReturnQuiescence) -> Result<()> {
    window.require_sources(data.sources())?;
    data.revalidate_custody()?;
    data.retirement().require_owner(data.sources().owner())?;
    data.returned_label_history()?.require_data(data, window)?;
    window.verify_window_custody()
}

/// Read-only observation of the five live CURRENT objects and their complete
/// publication. Capture writes only immutable evidence/private copies in the
/// excluded candidate work directory; it never changes a CURRENT object.
/// The same five descriptions and two locks are consumed by the later inverse.
pub(crate) struct WorkingCurrentReturnObservation {
    sources: Rc<WorkingRecoverySources>,
    retirement: Rc<WorkingBootRetirement>,
    inputs: Inputs,
    compared: ComparedSources,
    core: Core,
    prefix: usize,
    before_pending: State,
    kind: comparison::Kind,
}

/// Constructed only by the fresh live factory below. Holds both CURRENT lock
/// OFDs and all five actual objects until the caller's complete inverse ends.
pub(crate) struct WorkingCurrentReturned {
    sources: Rc<WorkingRecoverySources>,
    retirement: Rc<WorkingBootRetirement>,
    inputs: Inputs,
    compared: ComparedSources,
    core: Core,
    report: Input,
}

impl WorkingCurrentReturnObservation {
    pub(crate) fn capture(data: &WorkingReturnData) -> Result<Self> {
        data.revalidate_custody()?;
        data.retirement().require_owner(data.sources().owner())?;
        let sources = data.sources().clone();
        let retirement = data.retirement().clone();
        let inputs = Inputs::open(&sources)?;
        let files = Five::open(Names::fixed())?;
        let actual = files.snapshots()?;
        let directory = sources.work().join(JOURNAL);
        files::private_dir(&directory)?;
        let records = Records::open(&directory)?;
        ensure(
            records.identity.dev == actual[0].identity.dev,
            "CURRENT return journal must be on the actual original ext4 mount",
        )?;
        let (intent, intent_input, observed, private, compared) = if records
            .exists("INTENT.json")?
        {
            let input = Input::at(&directory.join("INTENT.json"), 32 * 1024 * 1024)?;
            let intent: Intent = input.json()?;
            ensure(
                intent.state.targets.len() == 5
                    && intent.observed_body.path == directory.join(OBSERVED),
                "CURRENT inverse intent changed the fixed object or private body roster",
            )?;
            let observed = Input::open(&intent.observed_body, layout::CURRENT_LIMIT)?;
            let unchanged = intent.state.private.is_none();
            let compared = ComparedSources::capture(
                &sources,
                &retirement,
                &records,
                &observed.raw,
                unchanged,
            )?;
            let private = if unchanged {
                None
            } else {
                Some(private_file(&records)?)
            };
            (intent, input, observed, private, compared)
        } else {
            let raw = read_body(&files.files[2], &actual[2], layout::CURRENT_LIMIT)?;
            let unchanged = actual[2] == inputs.post_label[2] && raw == inputs.original_body.raw;
            observed_initial(&inputs, &actual, !unchanged)?;
            let compared =
                ComparedSources::capture(&sources, &retirement, &records, &raw, unchanged)?;
            let comparison = compared.classify(&sources, &retirement, &inputs, &raw, &actual[2])?;
            ensure(
                (comparison.kind == comparison::Kind::Unchanged) == unchanged,
                "actual CURRENT comparison disagrees with original inode custody",
            )?;
            let observed = copy_bytes(&records, OBSERVED, &raw)?;
            let (private, prepared) = if unchanged {
                (None, None)
            } else {
                let (file, prepared) = prepare_replacement(
                    &records,
                    &inputs.metadata.before[2],
                    &inputs.original_body,
                )?;
                ensure(
                    actual.iter().all(|v| !same_inode(v, &prepared)),
                    "CURRENT restoration copy aliases an admitted target",
                )?;
                (Some(file), Some(prepared))
            };
            let intent = Intent {
                schema: "droidloom.working-current-return-intent.v1".into(),
                candidate_id: sources.candidate().into(),
                normal_sources: sources.normal_sources().source_pin().clone(),
                return_configuration: inputs.configuration.pin().clone(),
                metadata_preimage: inputs.metadata_input.pin().clone(),
                label_plan: inputs.label_input.pin().clone(),
                layout_result: inputs.layout_input.pin().clone(),
                original_body: inputs.original_body.pin().clone(),
                observed_body: observed.pin().clone(),
                comparison: comparison.report,
                candidate_boot_id: retirement.candidate_boot_id().map(str::to_owned),
                owner_start: compared.owner_start.as_ref().map(|v| v.logical.clone()),
                publication_sources: compared
                    .publication
                    .iter()
                    .map(|v| v.logical.clone())
                    .collect(),
                state: State {
                    targets: actual.clone(),
                    private: prepared,
                },
                neighbors: files.neighbors()?,
            };
            data.revalidate_custody()?;
            inputs.revalidate()?;
            compared.revalidate()?;
            ensure(
                files.snapshots()? == actual,
                "CURRENT changed before durable return intent",
            )?;
            let pin = records.publish("INTENT.json", &intent)?;
            let input = Input::open(&pin, 32 * 1024 * 1024)?;
            (intent, input, observed, private, compared)
        };
        ensure(
            intent.schema == "droidloom.working-current-return-intent.v1"
                && intent.candidate_id == sources.candidate()
                && pin_eq(
                    &intent.normal_sources,
                    sources.normal_sources().source_pin(),
                )
                && pin_eq(&intent.return_configuration, inputs.configuration.pin())
                && pin_eq(&intent.metadata_preimage, inputs.metadata_input.pin())
                && pin_eq(&intent.label_plan, inputs.label_input.pin())
                && pin_eq(&intent.layout_result, inputs.layout_input.pin())
                && pin_eq(&intent.original_body, inputs.original_body.pin())
                && intent.candidate_boot_id.as_deref() == retirement.candidate_boot_id()
                && serde_json::to_value(&intent.owner_start)?
                    == serde_json::to_value(compared.owner_start.as_ref().map(|v| &v.logical))?
                && serde_json::to_value(&intent.publication_sources)?
                    == serde_json::to_value(
                        compared
                            .publication
                            .iter()
                            .map(|v| &v.logical)
                            .collect::<Vec<_>>(),
                    )?,
            "CURRENT inverse intent is not this fresh source-bound recovery",
        )?;
        observed_initial(
            &inputs,
            &intent.state.targets,
            intent.state.private.is_some(),
        )?;
        let observed_comparison = compared.classify(
            &sources,
            &retirement,
            &inputs,
            &observed.raw,
            &intent.state.targets[2],
        )?;
        ensure(
            observed_comparison.report == intent.comparison
                && (observed_comparison.kind == comparison::Kind::ExactOwnedSuccessor)
                    == intent.state.private.is_some(),
            "CURRENT original comparison no longer follows from the complete normal sources",
        )?;
        if let Some(prepared) = &intent.state.private {
            ensure(
                replacement_matches(&inputs.metadata.before[2], prepared)
                    && intent
                        .state
                        .targets
                        .iter()
                        .all(|v| !same_inode(v, prepared)),
                "CURRENT inverse copy does not preserve the fixed original recoverable metadata",
            )?;
        }
        let mut core = Core {
            records,
            files,
            private,
            actual: intent.state.clone(),
            intent,
            intent_input,
            observed,
            completed_inputs: Vec::new(),
        };
        let mut prefix = 0;
        for index in 0..STEPS {
            let name = format!("STEP-{index}-APPLIED.json");
            if !core.records.exists(&name)? {
                break;
            }
            let before_input = Input::at(
                &directory.join(format!("STEP-{index}-INTENT.json")),
                32 * 1024 * 1024,
            )?;
            let before: Step = before_input.json()?;
            let applied_input = Input::at(&directory.join(name), 32 * 1024 * 1024)?;
            let applied: Applied = applied_input.json()?;
            ensure(
                before.schema == "droidloom.working-current-return-step.v1"
                    && pin_eq(&before.intent, core.intent_input.pin())
                    && before.index == index
                    && before.before == core.actual
                    && applied.schema == "droidloom.working-current-return-applied.v1"
                    && pin_eq(&applied.intent, core.intent_input.pin())
                    && applied.index == index
                    && applied.before == core.actual
                    && applied.operation == operation(index)
                    && applied.target_metadata_durability["operation"] == "syncfs"
                    && applied.target_metadata_durability["filesystem_dev"]
                        == core.records.identity.dev,
                "CURRENT recovery journal is not its exact contiguous source-bound prefix",
            )?;
            Core::transition(index, &core.actual, &applied.after, &inputs.metadata.before)?;
            core.actual = applied.after;
            core.completed_inputs.extend([before_input, applied_input]);
            prefix = index + 1;
        }
        ensure(
            !core.records.exists("RESTORED.json")? || prefix == STEPS,
            "CURRENT completion cannot precede all actual durable inverse steps",
        )?;
        for index in prefix + 1..STEPS {
            ensure(
                !core.records.exists(&format!("STEP-{index}-INTENT.json"))?
                    && !core.records.exists(&format!("STEP-{index}-APPLIED.json"))?,
                "CURRENT recovery has an effect outside its single pending step",
            )?;
        }
        let before_pending = core.actual.clone();
        let observed = core.state()?;
        if observed != before_pending {
            ensure(
                prefix < STEPS && core.records.exists(&format!("STEP-{prefix}-INTENT.json"))?,
                "CURRENT changed without the one next durable inverse intent",
            )?;
            let pending = Input::at(
                &directory.join(format!("STEP-{prefix}-INTENT.json")),
                32 * 1024 * 1024,
            )?;
            let pending_value: Step = pending.json()?;
            ensure(
                pending_value.schema == "droidloom.working-current-return-step.v1"
                    && pin_eq(&pending_value.intent, core.intent_input.pin())
                    && pending_value.index == prefix
                    && pending_value.before == before_pending,
                "CURRENT pending read-only reconciliation is not its exact next step",
            )?;
            Core::transition(prefix, &before_pending, &observed, &inputs.metadata.before)?;
            core.completed_inputs.push(pending);
        }
        core.actual = observed;
        core.custody()?;
        core.body_custody(&inputs)?;
        let kind = observed_comparison.kind;
        let result = Self {
            sources,
            retirement,
            inputs,
            compared,
            core,
            prefix,
            before_pending,
            kind,
        };
        result.require_data(data)?;
        Ok(result)
    }
    pub(crate) fn require_data(&self, data: &WorkingReturnData) -> Result<()> {
        ensure(
            Rc::ptr_eq(&self.sources, data.sources())
                && Rc::ptr_eq(&self.retirement, data.retirement()),
            "CURRENT observation cannot transfer to another fresh original owner",
        )?;
        data.revalidate_custody()?;
        self.revalidate_custody()
    }
    /// The publication-delta proof calls this during root label adoption.
    /// It intentionally avoids owner/PID1/fullroot old-F9 recursion: only the
    /// immutable normal/private sources and five excluded CURRENT objects are
    /// rechecked here. require_data performs the independent live factory gate.
    pub(crate) fn revalidate_custody(&self) -> Result<()> {
        self.sources.revalidate_normal_source_custody()?;
        self.inputs.revalidate()?;
        self.compared.revalidate()?;
        self.core.custody()?;
        self.core.body_custody(&self.inputs)
    }
    pub(crate) fn publication_kind(&self) -> comparison::Kind {
        self.kind
    }
    pub(crate) fn label_sensitive_paths(&self) -> BTreeSet<PathBuf> {
        ANCESTORS.iter().map(PathBuf::from).collect()
    }
    pub(crate) fn accept_label_restoration_custody(
        &mut self,
        proof: &WorkingReturnedLabelRestoration,
    ) -> Result<()> {
        // The target xattr has already changed. Rechecking the old ancestry
        // attribute checkpoint first would create an adoption cycle. All five
        // excluded objects, private sources and other ancestors remain strict.
        proof.require_owner(self.sources.owner())?;
        ensure(
            proof.candidate_id() == self.sources.candidate()
                && proof.source_plan().path
                    == self.sources.work().join("working-labels/LABEL-PLAN.json"),
            "CURRENT ancestor proof belongs to another actual source-owned return plan",
        )?;
        self.sources.revalidate_normal_source_custody()?;
        self.inputs.revalidate()?;
        self.compared.revalidate()?;
        self.core.object_custody()?;
        self.core.body_contents(&self.inputs)?;
        let update = self.core.files.prepare_ancestor_restoration(proof)?;
        self.core.object_custody()?;
        self.core.body_contents(&self.inputs)?;
        proof.revalidate()?;
        if let Some((index, after)) = update {
            self.core.files.ancestors[index].1 = after;
        }
        proof.revalidate()?;
        self.revalidate_custody()
    }
    /// These borrowed bytes are the boot-bound pre-publication comparisons.
    /// An unchanged CURRENT does not assert that its three publication
    /// directories remained unchanged: their separate inventory proof also
    /// consumes the actual OWNER-START captured by this fresh observation.
    pub(crate) fn publication_binding(&self) -> Result<comparison::Binding<'_>> {
        self.revalidate_custody()?;
        Ok(comparison::Binding {
            candidate_id: self.sources.candidate(),
            first_once_candidate: self.sources.first_once(),
            intent_sha256: &self.sources.configuration().intent_sha256,
            return_configuration: self.inputs.configuration.comparison(),
            candidate_boot_id: self.retirement.candidate_boot_id(),
            owner_start: self
                .compared
                .owner_start
                .as_ref()
                .map(ArchivedSource::comparison),
        })
    }
    pub(crate) fn original_current(&self) -> Result<comparison::Current<'_>> {
        self.revalidate_custody()?;
        Ok(comparison::Current {
            raw: &self.inputs.original_body.raw,
            f9: self.sources.configuration().current_publication.nodes[2].f9,
        })
    }
    pub(in crate::cold_original_data) fn publication_sources(
        &self,
    ) -> Result<Option<[ObservedPublicationSource<'_>; 4]>> {
        self.revalidate_custody()?;
        if self.kind == comparison::Kind::Unchanged {
            ensure(
                self.compared.publication.is_empty(),
                "unchanged CURRENT acquired foreign publication sources",
            )?;
            return Ok(None);
        }
        ensure(
            self.compared.publication.len() == 4,
            "exact CURRENT publication has an incomplete source roster",
        )?;
        Ok(Some([
            self.compared.publication[0].borrowed(),
            self.compared.publication[1].borrowed(),
            self.compared.publication[2].borrowed(),
            self.compared.publication[3].borrowed(),
        ]))
    }
    pub(crate) fn classification(&self) -> &Value {
        &self.core.intent.comparison
    }
    pub(crate) fn restore(
        self,
        data: &WorkingReturnData,
        window: &WorkingReturnQuiescence,
    ) -> Result<WorkingCurrentReturned> {
        WorkingCurrentReturned::restore_observed(self, data, window)
    }
}

impl WorkingCurrentReturned {
    pub(crate) fn restore(
        data: &WorkingReturnData,
        window: &WorkingReturnQuiescence,
    ) -> Result<Self> {
        WorkingCurrentReturnObservation::capture(data)?.restore(data, window)
    }
    pub(crate) fn restore_observed(
        observation: WorkingCurrentReturnObservation,
        data: &WorkingReturnData,
        window: &WorkingReturnQuiescence,
    ) -> Result<Self> {
        observation.require_data(data)?;
        fences(data, window)?;
        let WorkingCurrentReturnObservation {
            sources,
            retirement,
            inputs,
            compared,
            mut core,
            prefix,
            before_pending,
            kind: _,
        } = observation;
        let directory = core.records.path.clone();
        // The actual observed state was checked above. The immutable previous
        // checkpoint is used solely to recognize the one pending syscall;
        // no old description, identity or deadline is substituted for live ones.
        core.actual = before_pending;
        for index in prefix..STEPS {
            fences(data, window)?;
            inputs.revalidate()?;
            compared.revalidate()?;
            let before = core.actual.clone();
            let name = format!("STEP-{index}-INTENT.json");
            let input = if core.records.exists(&name)? {
                let input = Input::at(&directory.join(&name), 32 * 1024 * 1024)?;
                let step: Step = input.json()?;
                ensure(
                    step.schema == "droidloom.working-current-return-step.v1"
                        && pin_eq(&step.intent, core.intent_input.pin())
                        && step.index == index
                        && step.before == before,
                    "CURRENT pending operation is not the next exact source-owned step",
                )?;
                input
            } else {
                core.custody()?;
                core.body_custody(&inputs)?;
                let pin = core.records.publish(
                    &name,
                    &Step {
                        schema: "droidloom.working-current-return-step.v1".into(),
                        intent: core.intent_input.pin().clone(),
                        index,
                        before: before.clone(),
                    },
                )?;
                Input::open(&pin, 32 * 1024 * 1024)?
            };
            let observed = core.state()?;
            ensure(
                core.files.neighbors()? == core.intent.neighbors,
                "CURRENT unrelated neighbor changed before reconciliation",
            )?;
            if observed == before {
                core.custody()?;
                core.body_custody(&inputs)?;
                fences(data, window)?;
                // Exactly one attempted syscall. On an error, observe actual
                // state and persist it; this invocation never retries it.
                if let Err(error) = core.apply(index, &before, &inputs.metadata.before) {
                    let name_reconciliation = if index == 1 {
                        core.reconcile_exchange_names(&before)
                    } else {
                        Ok(())
                    };
                    let observed = core.state();
                    let report = json!({"schema":"droidloom.working-current-return-uncertain.v1",
                        "intent":core.intent_input.pin(),"index":index,"error":error.to_string(),
                        "actual":observed.as_ref().ok(),"observation_error":observed.as_ref().err().map(ToString::to_string),
                        "name_reconciliation_error":name_reconciliation.err().map(|e|e.to_string()),
                        "mutation_retried":false});
                    let uncertain = core
                        .records
                        .path
                        .join(format!("STEP-{index}-UNCERTAIN.json"));
                    if !core
                        .records
                        .exists(uncertain.file_name().unwrap().to_str().unwrap())?
                    {
                        let _ = core
                            .records
                            .publish(uncertain.file_name().unwrap().to_str().unwrap(), &report);
                    }
                    return Err(error);
                }
            } else {
                // A fresh factory may recognize the one real interrupted
                // effect. No serialized success flag substitutes for readback.
                Core::transition(index, &before, &observed, &inputs.metadata.before)?;
            }
            let after = core.state()?;
            Core::transition(index, &before, &after, &inputs.metadata.before)?;
            core.actual = after;
            core.custody()?;
            core.body_custody(&inputs)?;
            fences(data, window)?;
            let durable = core
                .records
                .sync_target(&core.files.files[0], &core.actual.targets[0])?;
            core.custody()?;
            let applied = Applied {
                schema: "droidloom.working-current-return-applied.v1".into(),
                intent: core.intent_input.pin().clone(),
                index,
                before,
                after: core.actual.clone(),
                operation: operation(index).into(),
                target_metadata_durability: durable,
            };
            let pin = core
                .records
                .publish(&format!("STEP-{index}-APPLIED.json"), &applied)?;
            core.completed_inputs
                .extend([input, Input::open(&pin, 32 * 1024 * 1024)?]);
        }
        core.finish(&inputs)?;
        fences(data, window)?;
        let report = if core.records.exists("RESTORED.json")? {
            let input = Input::at(&directory.join("RESTORED.json"), 32 * 1024 * 1024)?;
            let value: Value = input.json()?;
            ensure(
                value["schema"] == "droidloom.working-current-returned.v1"
                    && value["intent"] == serde_json::to_value(core.intent_input.pin())?
                    && value["actual_after"] == serde_json::to_value(&core.actual)?
                    && value["original_body"] == serde_json::to_value(inputs.original_body.pin())?
                    && value["source_classification"] == core.intent.comparison,
                "CURRENT completed inverse record differs from actual held result",
            )?;
            input
        } else {
            let pin=core.records.publish("RESTORED.json",&json!({
                "schema":"droidloom.working-current-returned.v1","candidate_id":sources.candidate(),
                "intent":core.intent_input.pin(),"normal_sources":sources.normal_sources().source_pin(),
                "actual_original_owner":sources.owner().evidence(),"actual_boot_retirement":retirement.report_pin(),
                "actual_data_retirement":data.report(),"fullroot_returned":data.returned_label_history()?.report(),
                "source_classification":core.intent.comparison,"actual_before":core.intent.state,
                "actual_after":core.actual,"original_body":inputs.original_body.pin(),
                "retained_observed_body":core.observed.pin(),"unrelated_members_preserved":core.intent.neighbors,
                "fixed_objects_held":5,"current_lock_ofds_held":2,"all_original_attributes_restored":true,
                "old_current_inode_resurrected":false,"historical_ctime_restored":false,
                "cas_successor_preserved":core.private.is_some(),"runtime_authority_reconstructed":false,
                "application_business_accepted":false,"production_ready":false}))?;
            Input::open(&pin, 32 * 1024 * 1024)?
        };
        let value = Self {
            sources,
            retirement,
            inputs,
            compared,
            core,
            report,
        };
        value.require_data(data)?;
        window.verify_window_custody()?;
        Ok(value)
    }
    pub(crate) fn require_data(&self, data: &WorkingReturnData) -> Result<()> {
        ensure(
            Rc::ptr_eq(&self.sources, data.sources())
                && Rc::ptr_eq(&self.retirement, data.retirement()),
            "CURRENT inverse proof cannot transfer to another fresh owner or backing factory",
        )?;
        data.revalidate_custody()?;
        self.revalidate()
    }
    pub(crate) fn revalidate(&self) -> Result<()> {
        self.sources.revalidate_custody()?;
        self.retirement.require_owner(self.sources.owner())?;
        self.inputs.revalidate()?;
        self.compared.revalidate()?;
        self.core.finish(&self.inputs)?;
        self.report.revalidate()
    }
    pub(crate) fn report(&self) -> &FilePin {
        self.report.pin()
    }
}
fn operation(index: usize) -> &'static str {
    [
        "restore-directory-access-acl",
        "exchange-proved-current-successor",
        "restore-current-label",
        "restore-first-lock-label",
        "restore-second-lock-label",
        "restore-final-directory-label",
        "restore-work-directory-label",
        "restore-final-directory-mode",
        "restore-work-directory-mode",
    ][index]
}

#[cfg(test)]
mod tests {
    use super::super::super::PersistentHandle;
    use super::*;

    fn sample(index: u64, directory: bool) -> Snapshot {
        Snapshot {
            identity: Identity {
                dev: 31,
                ino: 100 + index,
                mode: if directory { 0o041770 } else { 0o100600 },
                uid: if directory || index >= 3 { 0 } else { 1000 },
                gid: if directory || index >= 3 { 0 } else { 1000 },
                nlink: if directory { 2 } else { 1 },
                size: if directory { 4096 } else { 11 },
                mtime_sec: 100,
                mtime_nsec: 7,
                ctime_sec: 101,
                ctime_nsec: 8,
            },
            handle: PersistentHandle {
                handle_type: 1,
                bytes: vec![index as u8; 8],
            },
            attributes: if directory {
                BTreeMap::from([(layout::ACCESS_XATTR.into(), layout::ACCESS.to_vec())])
            } else {
                BTreeMap::new()
            },
        }
    }
    fn states() -> (State, Vec<Snapshot>) {
        let mut target = (0..5).map(|i| sample(i, i < 2)).collect::<Vec<_>>();
        target[0].identity.mode = 0o040755;
        target[0].identity.uid = 1000;
        target[0].identity.gid = 1000;
        target[0].attributes.clear();
        target[3].identity.size = 0;
        target[4].identity.size = 0;
        let mut original = target.clone();
        original[0].identity.mode = 0o040775;
        original[1].identity.mode = 0o040750;
        original[1]
            .attributes
            .insert(layout::ACCESS_XATTR.into(), layout::BEFORE_ACCESS.to_vec());
        (
            State {
                targets: target,
                private: None,
            },
            original,
        )
    }

    #[test]
    fn current_inverse_ancestor_label_acceptance_is_closed_and_supports_removal() {
        assert_eq!(ANCESTORS, ["/", "/home", "/home/alex"]);
        for path in ANCESTORS {
            let mut before = sample(30, true);
            before.identity.mode = 0o040755;
            before.identity.uid = if path == "/home/alex" { 1000 } else { 0 };
            before.identity.gid = before.identity.uid;
            before.attributes = BTreeMap::from([
                (LABEL.into(), b"u:object_r:working:s0\0".to_vec()),
                ("user.retained".into(), vec![0, 1, 255]),
            ]);
            ancestor_label_transition(Path::new(path), &before, &before).unwrap();
            for label in [None, Some(b"u:object_r:original:s0\0".to_vec())] {
                let mut after = before.clone();
                after.identity.ctime_nsec += 1;
                if let Some(label) = label {
                    after.attributes.insert(LABEL.into(), label);
                } else {
                    after.attributes.remove(LABEL);
                }
                ancestor_label_transition(Path::new(path), &before, &after).unwrap();
                assert_eq!(
                    after.attributes["user.retained"],
                    before.attributes["user.retained"]
                );
            }
        }
    }

    #[test]
    fn current_inverse_ancestor_label_rejects_foreign_inode_fields_attributes_and_noop_ctime() {
        let mut before = sample(30, true);
        before
            .attributes
            .insert(LABEL.into(), b"u:object_r:working:s0\0".to_vec());
        let mut restored = before.clone();
        restored.attributes.remove(LABEL);
        restored.identity.ctime_nsec += 1;
        for mutation in 0..13 {
            let mut changed = restored.clone();
            match mutation {
                0 => changed.identity.dev += 1,
                1 => changed.identity.ino += 1,
                2 => changed.identity.mode ^= 0o020,
                3 => changed.identity.uid += 1,
                4 => changed.identity.gid += 1,
                5 => changed.identity.nlink += 1,
                6 => changed.identity.size += 1,
                7 => changed.identity.mtime_sec += 1,
                8 => changed.identity.mtime_nsec += 1,
                9 => changed.handle.bytes[0] ^= 1,
                10 => changed.handle.handle_type += 1,
                11 => {
                    changed
                        .attributes
                        .insert("security.capability".into(), vec![1]);
                }
                12 => {
                    changed.attributes.remove(layout::ACCESS_XATTR);
                }
                _ => unreachable!(),
            }
            assert!(
                ancestor_label_transition(Path::new("/"), &before, &changed).is_err(),
                "mutation {mutation}"
            );
        }
        for path in ["/home/alex/work", "/home/qq", "/etc"] {
            assert!(ancestor_label_transition(Path::new(path), &before, &restored).is_err());
        }
        let mut no_effect = before.clone();
        no_effect.identity.ctime_nsec += 1;
        assert!(ancestor_label_transition(Path::new("/"), &before, &no_effect).is_err());
        let mut file = before.clone();
        file.identity.mode = 0o100600;
        assert!(ancestor_label_transition(Path::new("/"), &file, &file).is_err());
    }

    #[test]
    fn current_inverse_revokes_named_write_before_removing_sticky() {
        let (before, original) = states();
        let acl = Core::wanted(0, &before, &original).unwrap();
        assert_eq!(acl.targets[1].identity.mode, 0o041750);
        assert_eq!(
            acl.targets[1].attributes[layout::ACCESS_XATTR],
            layout::BEFORE_ACCESS
        );
        Core::transition(0, &before, &acl, &original).unwrap();
        let final_mode = Core::wanted(7, &acl, &original).unwrap();
        assert_eq!(final_mode.targets[1].identity.mode, 0o040750);
        assert_eq!(
            final_mode.targets[1].attributes[layout::ACCESS_XATTR],
            layout::BEFORE_ACCESS
        );
        let mut foreign = original.clone();
        foreign[1]
            .attributes
            .insert(layout::ACCESS_XATTR.into(), vec![0; 44]);
        assert!(Core::wanted(0, &before, &foreign).is_err());
    }

    #[test]
    fn current_inverse_label_effect_rejects_every_unrelated_metadata_change() {
        let (mut before, original) = states();
        before.targets[3]
            .attributes
            .insert(LABEL.into(), b"owned label\0".to_vec());
        let after = Core::wanted(3, &before, &original).unwrap();
        let mut ctime = after.clone();
        ctime.targets[3].identity.ctime_sec += 1;
        Core::transition(3, &before, &ctime, &original).unwrap();
        for mutation in 0..12 {
            let mut changed = after.clone();
            let target = &mut changed.targets[3];
            match mutation {
                0 => target.identity.dev += 1,
                1 => target.identity.ino += 1,
                2 => target.identity.mode ^= 0o020,
                3 => target.identity.uid += 1,
                4 => target.identity.gid += 1,
                5 => target.identity.nlink += 1,
                6 => target.identity.size += 1,
                7 => target.identity.mtime_nsec += 1,
                8 => target.handle.bytes[0] ^= 1,
                9 => {
                    target.attributes.insert("user.foreign".into(), vec![1]);
                }
                10 => changed.targets[4].identity.ctime_nsec += 1,
                11 => changed.targets[1].identity.mtime_sec += 1,
                _ => unreachable!(),
            }
            assert!(
                Core::transition(3, &before, &changed, &original).is_err(),
                "mutation {mutation}"
            );
        }
    }

    #[test]
    fn current_inverse_exchange_has_only_two_inodes_and_exact_parent_evolution() {
        let (mut before, original) = states();
        let mut copy = original[2].clone();
        copy.identity.ino = 500;
        copy.handle.bytes = vec![50; 8];
        before.private = Some(copy.clone());
        let mut after = Core::wanted(1, &before, &original).unwrap();
        after.targets[1].identity.size += 4096;
        after.targets[1].identity.mtime_sec += 1;
        after.targets[1].identity.ctime_sec += 1;
        after.targets[2].identity.ctime_nsec += 1;
        after.private.as_mut().unwrap().identity.ctime_nsec += 1;
        Core::transition(1, &before, &after, &original).unwrap();
        for mutation in 0..7 {
            let mut changed = after.clone();
            match mutation {
                0 => changed.targets[1].identity.uid += 1,
                1 => changed.targets[1].identity.mode ^= 0o020,
                2 => changed.targets[1].identity.nlink += 1,
                3 => changed.targets[2].identity.ino += 1,
                4 => changed.private.as_mut().unwrap().identity.size += 1,
                5 => {
                    changed.targets[1]
                        .attributes
                        .insert("user.foreign".into(), vec![1]);
                }
                6 => changed.targets[0].identity.ctime_nsec += 1,
                _ => unreachable!(),
            }
            assert!(
                Core::transition(1, &before, &changed, &original).is_err(),
                "mutation {mutation}"
            );
        }
        assert!(replacement_matches(&original[2], &copy));
        assert!(!replacement_matches(&original[2], &original[2]));
    }

    #[test]
    fn current_inverse_restoration_copy_never_claims_old_inode_or_ctime() {
        let (_, original) = states();
        let mut copy = original[2].clone();
        copy.identity.ino += 900;
        copy.handle.bytes = vec![70; 8];
        copy.identity.ctime_sec += 300;
        assert!(replacement_matches(&original[2], &copy));
        for mutation in 0..9 {
            let mut changed = copy.clone();
            match mutation {
                0 => changed.identity.dev += 1,
                1 => changed.identity.mode |= 0o040,
                2 => changed.identity.uid = 0,
                3 => changed.identity.gid = 0,
                4 => changed.identity.nlink = 2,
                5 => changed.identity.size += 1,
                6 => changed.identity.mtime_sec += 1,
                7 => changed.identity.mtime_nsec += 1,
                8 => {
                    changed
                        .attributes
                        .insert("security.capability".into(), vec![1]);
                }
                _ => unreachable!(),
            }
            assert!(!replacement_matches(&original[2], &changed));
        }
    }

    #[test]
    fn current_inverse_content_sources_cannot_choose_another_path_or_size() {
        let pin = FilePin {
            path: format!("{RELEASE_ROOT}/releases/{}.json", "a".repeat(64)).into(),
            bytes: 65536,
            sha256: "a".repeat(64),
        };
        fixed_content_pin(&pin, "releases", 65536).unwrap();
        let mut wrong = pin.clone();
        wrong.path = "/etc/shadow".into();
        assert!(fixed_content_pin(&wrong, "releases", 65536).is_err());
        wrong = pin.clone();
        wrong.bytes += 1;
        assert!(fixed_content_pin(&wrong, "releases", 65536).is_err());
        wrong = pin.clone();
        wrong.sha256 = "b".repeat(64);
        assert!(fixed_content_pin(&wrong, "releases", 65536).is_err());
        assert!(fixed_content_pin(&pin, "../releases", 65536).is_err());
        assert!(fixed_content_pin(&pin, "catalogs", 65536).is_err());
    }

    #[test]
    fn current_inverse_closed_step_sequence_has_no_body_or_lock_replacement_write() {
        let (before, original) = states();
        let mut state = before.clone();
        for index in 0..STEPS {
            let after = Core::wanted(index, &state, &original).unwrap();
            Core::transition(index, &state, &after, &original).unwrap();
            for lock in [3, 4] {
                assert!(same_inode(&before.targets[lock], &after.targets[lock]));
                assert_eq!(
                    before.targets[lock].identity.size,
                    after.targets[lock].identity.size
                );
            }
            assert!(same_inode(&before.targets[2], &after.targets[2]));
            state = after;
        }
        assert!(state.targets.iter().zip(&original).all(|(a, b)| a == b));
        assert!(Core::wanted(STEPS, &before, &original).is_err());
        let unchanged_label = Core::wanted(2, &before, &original).unwrap();
        assert_eq!(unchanged_label, before);
        let mut foreign_ctime = before.clone();
        foreign_ctime.targets[2].identity.ctime_nsec += 1;
        assert!(Core::transition(2, &before, &foreign_ctime, &original).is_err());
    }

    fn owned_file(path: &Path, raw: &[u8], uid: u32, mode: u32) -> File {
        let mut file = File::from(
            rustix::fs::open(
                path,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(mode),
            )
            .unwrap(),
        );
        file.write_all(raw).unwrap();
        rustix::fs::fchown(
            &file,
            Some(rustix::process::Uid::from_raw(uid)),
            Some(rustix::process::Gid::from_raw(uid)),
        )
        .unwrap();
        rustix::fs::fchmod(&file, Mode::from_raw_mode(mode)).unwrap();
        file.sync_all().unwrap();
        file
    }

    // This tests real flock, ACL, ext4 generation, renameat2 exchange, full
    // bodies and fresh reopen. It does not fabricate a live original-kernel
    // owner, supply runtime acceptance, or touch the fixed production paths.
    #[test]
    #[ignore = "requires a newly created root-private ext4 test directory"]
    fn current_inverse_actual_private_ext4_exchange_and_fresh_readback() {
        assert_eq!(rustix::process::geteuid().as_raw(), 0);
        let root = PathBuf::from(
            std::env::var_os("DROIDLOOM_TEST_CURRENT_RETURN_ROOT").expect("private root"),
        );
        assert!(root.starts_with("/var/lib/droidloom-qualification"));
        let admitted = fs::Tree::open(&fs::absolute_string(&root).unwrap(), 0).unwrap();
        assert_eq!(fs::stat(&admitted.root).unwrap().mode & 0o7777, 0o700);
        assert_eq!(
            rustix::fs::fstatfs(&admitted.root).unwrap().f_type as u64,
            0xef53
        );
        let temp = tempfile::Builder::new()
            .prefix("current-inverse-")
            .tempdir_in(&root)
            .unwrap();
        let private_parent = File::open(temp.path()).unwrap();
        rustix::fs::fchmod(&private_parent, Mode::from_raw_mode(0o700)).unwrap();
        assert_eq!(fs::stat(&private_parent).unwrap().mode & 0o7777, 0o700);
        let work = temp.path().join("work");
        std::fs::create_dir(&work).unwrap();
        let wf = File::open(&work).unwrap();
        rustix::fs::fchown(
            &wf,
            Some(rustix::process::Uid::from_raw(1000)),
            Some(rustix::process::Gid::from_raw(1000)),
        )
        .unwrap();
        rustix::fs::fchmod(&wf, Mode::from_raw_mode(0o775)).unwrap();
        let directory = work.join("final");
        std::fs::create_dir(&directory).unwrap();
        let df = File::open(&directory).unwrap();
        rustix::fs::fchmod(&df, Mode::from_raw_mode(0o750)).unwrap();
        set(&df, layout::ACCESS_XATTR, Some(&layout::BEFORE_ACCESS)).unwrap();
        let paths = vec![
            work.clone(),
            directory.clone(),
            directory.join("CURRENT.json"),
            directory.join("first.lock"),
            directory.join("second.lock"),
        ];
        let original_raw = b"{\"original\":true}\n";
        let current = owned_file(&paths[2], original_raw, 1000, 0o600);
        set(&current, "user.original.binary", Some(&[0, 1, 255, 0])).unwrap();
        drop(current);
        drop(owned_file(&paths[3], b"", 0, 0o600));
        drop(owned_file(&paths[4], b"", 0, 0o600));
        drop(owned_file(
            &directory.join("unrelated"),
            b"untouched",
            0,
            0o600,
        ));
        let mut files = Five::open(Names {
            paths: paths.clone(),
            ancestry: Vec::new(),
        })
        .unwrap();
        let original = files.snapshots().unwrap();
        let neighbors = files.neighbors().unwrap();
        for lock in [3, 4] {
            let different = open_named(&paths[lock], false).unwrap();
            assert_eq!(
                rustix::fs::flock(&different, FlockOperation::NonBlockingLockExclusive)
                    .unwrap_err(),
                rustix::io::Errno::WOULDBLOCK
            );
        }
        rustix::fs::fchmod(&files.files[0], Mode::from_raw_mode(0o755)).unwrap();
        rustix::fs::fchmod(&files.files[1], Mode::from_raw_mode(0o1750)).unwrap();
        set(&files.files[1], layout::ACCESS_XATTR, Some(&layout::ACCESS)).unwrap();
        let successor_raw = b"{\"original\":true,\"owned_successor\":true}\n";
        let successor_path = directory.join("pending-owned-successor");
        let successor = owned_file(&successor_path, successor_raw, 1000, 0o600);
        set(&successor, "user.original.binary", Some(&[0, 1, 255, 0])).unwrap();
        std::fs::rename(&successor_path, &paths[2]).unwrap();
        files.files[2] = open_named(&paths[2], false).unwrap();
        drop(successor);
        let initial = files.snapshots().unwrap();
        assert_ne!(initial[2].identity.ino, original[2].identity.ino);
        let journal = temp.path().join("journal");
        files::private_dir(&journal).unwrap();
        let records = Records::open(&journal).unwrap();
        let original_body = copy_bytes(&records, "ORIGINAL.json", original_raw).unwrap();
        let observed = copy_bytes(&records, OBSERVED, successor_raw).unwrap();
        let (private, prepared) =
            prepare_replacement(&records, &original[2], &original_body).unwrap();
        let state = State {
            targets: initial,
            private: Some(prepared),
        };
        let dummy = original_body.pin().clone();
        let intent = Intent {
            schema: "private-syscall-test-only".into(),
            candidate_id: "a".repeat(64),
            normal_sources: dummy.clone(),
            return_configuration: dummy.clone(),
            metadata_preimage: dummy.clone(),
            label_plan: dummy.clone(),
            layout_result: dummy.clone(),
            original_body: dummy,
            observed_body: observed.pin().clone(),
            comparison: json!({"private_syscall_test":true}),
            candidate_boot_id: None,
            owner_start: None,
            publication_sources: Vec::new(),
            state: state.clone(),
            neighbors,
        };
        let pin = records.publish("INTENT.json", &intent).unwrap();
        let intent_input = Input::open(&pin, 32 * 1024 * 1024).unwrap();
        let mut core = Core {
            records,
            files,
            private: Some(private),
            intent,
            intent_input,
            observed,
            completed_inputs: Vec::new(),
            actual: state,
        };
        core.custody().unwrap();
        for index in 0..STEPS {
            let before = core.actual.clone();
            core.apply(index, &before, &original).unwrap();
            let actual = core.state().unwrap();
            Core::transition(index, &before, &actual, &original).unwrap();
            if index == 1 {
                assert_ne!(actual.targets[2].identity.ino, original[2].identity.ino);
                assert_eq!(
                    actual.private.as_ref().unwrap().identity.ino,
                    core.intent.state.targets[2].identity.ino
                );
                assert_eq!(
                    read_body(
                        &core.files.files[2],
                        &actual.targets[2],
                        layout::CURRENT_LIMIT
                    )
                    .unwrap(),
                    original_raw
                );
                assert_eq!(
                    read_body(
                        core.private.as_ref().unwrap(),
                        actual.private.as_ref().unwrap(),
                        layout::CURRENT_LIMIT
                    )
                    .unwrap(),
                    successor_raw
                );
                // The actual new handles are sufficient for a read-only
                // interrupted exchange reconciliation; no rename is repeated.
                core.reconcile_exchange_names(&before).unwrap();
            }
            core.actual = actual;
            core.custody().unwrap();
            core.records
                .sync_target(&core.files.files[0], &core.actual.targets[0])
                .unwrap();
        }
        assert!(replacement_matches(&original[2], &core.actual.targets[2]));
        for index in [0, 3, 4] {
            assert!(same_ctime(&original[index], &core.actual.targets[index]));
        }
        assert!(directory_evolution(&original[1], &core.actual.targets[1]));
        let final_state = core.actual.clone();
        let neighbors = core.intent.neighbors.clone();
        drop(core); // Release both real lock descriptions before fresh opens.
        let fresh = Five::open(Names {
            paths: paths.clone(),
            ancestry: Vec::new(),
        })
        .unwrap();
        let records = Records::open(&journal).unwrap();
        let preserved = private_file(&records).unwrap();
        assert_eq!(fresh.snapshots().unwrap(), final_state.targets);
        assert_eq!(
            Some(private_snapshot(&records, &preserved).unwrap()),
            final_state.private
        );
        assert_eq!(fresh.neighbors().unwrap(), neighbors);
        assert_eq!(
            read_body(
                &fresh.files[2],
                &final_state.targets[2],
                layout::CURRENT_LIMIT
            )
            .unwrap(),
            original_raw
        );
        // A same-byte replacement is rejected by the old held description.
        let impostor = directory.join("same-bytes-different-inode");
        drop(owned_file(&impostor, original_raw, 1000, 0o600));
        std::fs::rename(&impostor, &paths[2]).unwrap();
        assert!(fresh.snapshots().is_err());
        assert_eq!(
            read_body(
                &preserved,
                final_state.private.as_ref().unwrap(),
                layout::CURRENT_LIMIT
            )
            .unwrap(),
            successor_raw
        );
    }
}
