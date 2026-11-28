//! The fixed CURRENT DAC/ACL transaction. Only the actual original cold owner
//! can prepare it. Complete preimages precede every target mutation; an error
//! reconciles only the one attempted step before restoring that owned prefix.
//! Serialized plans are comparisons and never construct a mutation owner.
use super::super::{OriginalLabelSources, PlanSeal, Snapshot, plan, snapshot};
use super::Records;
use crate::{
    Result,
    boot_files::{self as files, FilePin},
    cold_original_qualification::{PreparedWorkingCopyObservation, WorkingCurrentColdOwner},
    cold_working_recovery::contract::current_publication as publication,
    ensure, fs,
};
use rustix::fs::{Mode, XattrFlags};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::File,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::Arc,
};
#[path = "../../../packaging/ubuntu/production/native_current_layout.rs"]
mod layout;

pub(super) const SCHEMA: &str = "droidloom.normal-working-current-metadata-preimage.v1";
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub(super) schema: String,
    pub(super) candidate_id: String,
    pub(super) work: PathBuf,
    pub(super) normal_sources: FilePin,
    pub(super) current_body: FilePin,
    // Fixed publication::PATHS order, before either DAC or SELinux changes.
    pub(super) before: Vec<Snapshot>,
}
pub(super) fn same_pin(a: &FilePin, b: &FilePin) -> bool {
    a.path == b.path && a.bytes == b.bytes && a.sha256 == b.sha256
}
pub(super) fn work_for(candidate: &str) -> Result<PathBuf> {
    ensure(
        fs::valid_digest(candidate),
        "complete CURRENT candidate required",
    )?;
    Ok(Path::new("/var/lib/droidloom-qualification")
        .join(format!("working-qualification-{candidate}")))
}
pub(super) fn f9(s: &crate::model::Identity) -> Result<[u64; 9]> {
    let ns = |s: i64, n: i64| u64::try_from(i128::from(s) * 1_000_000_000 + i128::from(n));
    Ok([
        s.dev,
        s.ino,
        u64::from(s.mode),
        u64::from(s.uid),
        u64::from(s.gid),
        s.nlink,
        s.size,
        ns(s.mtime_sec, s.mtime_nsec)?,
        ns(s.ctime_sec, s.ctime_nsec)?,
    ])
}
pub(super) fn same_except_ctime(a: &Snapshot, b: &Snapshot) -> bool {
    let mut actual = b.clone();
    actual.identity.ctime_sec = a.identity.ctime_sec;
    actual.identity.ctime_nsec = a.identity.ctime_nsec;
    actual == *a
}
pub(super) fn named(index: usize, file: &File) -> Result<Snapshot> {
    ensure(index < 5, "CURRENT metadata ordinal outside fixed set")?;
    let actual = snapshot(file)?;
    let name = File::from(rustix::fs::openat2(
        rustix::fs::CWD,
        publication::PATHS[index],
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW,
        Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
    )?);
    ensure(
        snapshot(&name)? == actual && snapshot(file)? == actual,
        "CURRENT original name, held generation or complete metadata changed",
    )?;
    Ok(actual)
}
pub(super) fn validate_plan(p: &Plan) -> Result<()> {
    ensure(
        p.schema == SCHEMA
            && p.work == work_for(&p.candidate_id)?
            && p.before.len() == 5
            && p.normal_sources
                .path
                .file_name()
                .is_some_and(|n| n == "ORIGINAL-LABEL-SOURCES.json")
            && p.current_body.path == p.work.join("CURRENT-COLD-PREIMAGE.json")
            && p.current_body.bytes > 0
            && p.current_body.bytes <= layout::CURRENT_LIMIT
            && fs::valid_digest(&p.current_body.sha256),
        "CURRENT metadata preimage source differs",
    )?;
    let mut identities = std::collections::BTreeSet::new();
    for (i, s) in p.before.iter().enumerate() {
        let id = &s.identity;
        ensure(
            id.dev == p.before[0].identity.dev && identities.insert((id.dev, id.ino)),
            "CURRENT metadata preimage duplicated a target or crossed filesystems",
        )?;
        ensure(
            !s.attributes.contains_key(layout::DEFAULT_XATTR),
            "CURRENT default ACL is forbidden",
        )?;
        match i {
            0 => ensure(
                id.uid == 1000
                    && id.gid == 1000
                    && id.nlink >= 2
                    && matches!(id.mode, 0o040755 | 0o040775)
                    && !s.attributes.contains_key(layout::ACCESS_XATTR),
                "fixed work preimage differs",
            )?,
            1 => ensure(
                id.nlink >= 2
                    && layout::admitted_preimage(
                        id.mode,
                        id.uid,
                        id.gid,
                        s.attributes
                            .get(layout::ACCESS_XATTR)
                            .map_or(&[], Vec::as_slice),
                        true,
                    ),
                "fixed root CURRENT ACL preimage differs",
            )?,
            2 => ensure(
                id.mode == 0o100600
                    && id.uid == 1000
                    && id.gid == 1000
                    && id.nlink == 1
                    && id.size == p.current_body.bytes
                    && !s.attributes.contains_key(layout::ACCESS_XATTR),
                "fixed complete CURRENT body preimage differs",
            )?,
            3 | 4 => ensure(
                f9(id)?[..8] == layout::LOCKS[i - 3].1[..8]
                    && !s.attributes.contains_key(layout::ACCESS_XATTR),
                "fixed original lock identity/body differs",
            )?,
            _ => unreachable!(),
        }
    }
    Ok(())
}
// The pure expected state never changes inode, generation, ownership, nlink,
// size, mtime or any unrelated xattr. A real syscall supplies its new ctime.
pub(super) fn expected(p: &Plan, phase: usize) -> Result<Vec<Snapshot>> {
    validate_plan(p)?;
    ensure(
        phase <= 3,
        "CURRENT metadata phase outside fixed three operations",
    )?;
    let mut out = p.before.clone();
    if phase >= 1 {
        out[0].identity.mode = 0o040755;
    }
    if phase >= 2 {
        out[1].identity.mode |= 0o1000;
    }
    if phase >= 3 {
        out[1].identity.mode = 0o041770;
        out[1]
            .attributes
            .insert(layout::ACCESS_XATTR.into(), layout::ACCESS.to_vec());
    }
    Ok(out)
}
fn body(file: &File, pin: &FilePin) -> Result<()> {
    let id = fs::stat(file)?;
    ensure(
        id.size == pin.bytes && pin.bytes > 0 && pin.bytes <= layout::CURRENT_LIMIT,
        "CURRENT metadata whole-body length changed",
    )?;
    let mut bytes = vec![0; pin.bytes as usize];
    file.read_exact_at(&mut bytes, 0)?;
    ensure(
        fs::digest(&bytes) == pin.sha256
            && file.read_at(&mut [0; 1], pin.bytes)? == 0
            && fs::stat(file)? == id,
        "CURRENT metadata original full bytes changed",
    )
}
fn source_owner(
    owner: &PreparedWorkingCopyObservation,
    sources: &OriginalLabelSources,
    p: &Plan,
) -> Result<()> {
    owner.guard()?;
    sources.revalidate_custody()?;
    validate_plan(p)?;
    ensure(
        owner.work() == p.work && same_pin(sources.source_pin(), &p.normal_sources),
        "CURRENT metadata operation lost its real prepared owner or normal source",
    )
}
fn source_restore_owner(
    owner: &WorkingCurrentColdOwner<'_>,
    sources: &OriginalLabelSources,
    p: &Plan,
) -> Result<()> {
    owner.guard()?;
    sources.revalidate_custody()?;
    validate_plan(p)?;
    ensure(
        owner.work() == p.work && same_pin(sources.source_pin(), &p.normal_sources),
        "CURRENT metadata inverse lost its actual original pair owner or normal source",
    )
}

/// Internal syscall boundary shared by the forward and inverse journals. It
/// accepts only the fixed work-mode or sticky named-uid1000 ACL transitions.
/// The public factories still require the actual original owner, source seals,
/// fixed paths and a durable intent before reaching this function.
fn admitted_change(before: &Snapshot, wanted: &Snapshot) -> bool {
    let mut identity = wanted.identity.clone();
    identity.mode = before.identity.mode;
    identity.ctime_sec = before.identity.ctime_sec;
    identity.ctime_nsec = before.identity.ctime_nsec;
    if identity != before.identity
        || before.handle != wanted.handle
        || before.identity.mode & 0o170000 != 0o040000
        || wanted.identity.mode & 0o170000 != 0o040000
        || before.attributes.contains_key(layout::DEFAULT_XATTR)
        || wanted.attributes.contains_key(layout::DEFAULT_XATTR)
    {
        return false;
    }
    let a = before.attributes.get(layout::ACCESS_XATTR);
    let b = wanted.attributes.get(layout::ACCESS_XATTR);
    if a == b && before.attributes == wanted.attributes {
        let old = &before.identity;
        let new = &wanted.identity;
        return (old.uid == 1000
            && old.gid == 1000
            && a.is_none()
            && matches!(old.mode, 0o040755 | 0o040775)
            && matches!(new.mode, 0o040755 | 0o040775))
            || (old.uid == 0
                && old.gid == 0
                && layout::admitted_preimage(
                    old.mode,
                    old.uid,
                    old.gid,
                    a.map_or(&[], Vec::as_slice),
                    true,
                )
                && layout::admitted_preimage(
                    new.mode,
                    new.uid,
                    new.gid,
                    b.map_or(&[], Vec::as_slice),
                    true,
                )
                && (old.mode ^ new.mode) & !0o1000 == 0);
    }
    let mut attrs = before.attributes.clone();
    if let Some(value) = b {
        attrs.insert(layout::ACCESS_XATTR.into(), value.clone());
    } else {
        return false;
    }
    attrs == wanted.attributes
        && before.identity.uid == 0
        && before.identity.gid == 0
        && before.identity.mode & 0o1000 != 0
        && wanted.identity.mode & 0o1000 != 0
        && layout::admitted_preimage(
            before.identity.mode,
            0,
            0,
            a.map_or(&[], Vec::as_slice),
            true,
        )
        && layout::admitted_preimage(
            wanted.identity.mode,
            0,
            0,
            b.map_or(&[], Vec::as_slice),
            true,
        )
        && (before.identity.mode ^ wanted.identity.mode) & !0o070 == 0
}
fn write_change(file: &File, before: &Snapshot, wanted: &Snapshot) -> Result<Snapshot> {
    ensure(
        admitted_change(before, wanted),
        "CURRENT metadata syscall is outside its fixed mode/ACL transitions",
    )?;
    ensure(
        snapshot(file)? == *before,
        "CURRENT metadata syscall lost its actual held preimage",
    )?;
    if before.attributes != wanted.attributes {
        rustix::fs::fsetxattr(
            file,
            layout::ACCESS_XATTR,
            wanted
                .attributes
                .get(layout::ACCESS_XATTR)
                .ok_or("fixed ACL absent")?,
            XattrFlags::REPLACE,
        )?;
    } else if before.identity.mode != wanted.identity.mode {
        rustix::fs::fchmod(file, Mode::from_raw_mode(wanted.identity.mode & 0o7777))?;
    }
    file.sync_all()?;
    let after = snapshot(file)?;
    ensure(
        same_except_ctime(wanted, &after),
        "CURRENT metadata syscall changed unrelated inode state",
    )?;
    Ok(after)
}
pub(crate) struct WorkingCurrentMetadataDerivation {
    index: usize,
    candidate: String,
    plan: Arc<PlanSeal>,
    file: File,
    before: Snapshot,
    after: Snapshot,
    applied: Arc<PlanSeal>,
}
impl WorkingCurrentMetadataDerivation {
    pub(crate) fn index(&self) -> usize {
        self.index
    }
    pub(crate) fn candidate_id(&self) -> &str {
        &self.candidate
    }
    pub(crate) fn source_plan(&self) -> &FilePin {
        &self.plan.pin
    }
    pub(crate) fn before_identity(&self) -> &crate::model::Identity {
        &self.before.identity
    }
    pub(crate) fn after_identity(&self) -> &crate::model::Identity {
        &self.after.identity
    }
    pub(crate) fn before_attributes(&self) -> std::collections::BTreeMap<String, String> {
        self.before
            .attributes
            .iter()
            .map(|(k, v)| (k.clone(), hex::encode(v)))
            .collect()
    }
    pub(crate) fn after_attributes(&self) -> std::collections::BTreeMap<String, String> {
        self.after
            .attributes
            .iter()
            .map(|(k, v)| (k.clone(), hex::encode(v)))
            .collect()
    }
    pub(crate) fn revalidate(&self) -> Result<()> {
        self.plan.full_readback()?;
        self.applied.full_readback()?;
        ensure(
            named(self.index, &self.file)? == self.after,
            "CURRENT metadata effect changed",
        )
    }
}
/// Reconciles only a record whose exact bytes this still-live factory already
/// chose. An interrupted publication never permits replacement or a new value.
pub(super) fn publish_exact(
    records: &Records,
    name: &str,
    value: &impl Serialize,
) -> Result<FilePin> {
    let bytes = serde_json::to_vec(value)?;
    if records.exists(name)? {
        let (file, _, actual) = records.read(name)?;
        ensure(
            actual == bytes,
            "CURRENT inverse journal differs from its same-factory exact record",
        )?;
        file.sync_all()?;
        records.held.sync_all()?;
        return Ok(FilePin {
            path: records.path.join(name),
            bytes: bytes.len() as u64,
            sha256: fs::digest(&bytes),
        });
    }
    records.publish(name, value)
}
fn owned_effect(before: &Snapshot, wanted: &Snapshot, actual: &Snapshot, attempted: bool) -> bool {
    actual == before || (attempted && before != wanted && same_except_ctime(wanted, actual))
}
struct RestoreStep {
    stage: usize,
    index: usize,
    before: Snapshot,
    wanted: Snapshot,
    intent: Arc<PlanSeal>,
    attempts: usize,
    records: Vec<Arc<PlanSeal>>,
    applied_value: Option<Value>,
}
struct RestoreState {
    observed: Vec<Snapshot>,
    intent: Option<Arc<PlanSeal>>,
    completed: usize,
    pending: Option<RestoreStep>,
}
pub(crate) struct WorkingCurrentMetadata {
    pub(super) plan: Plan,
    pub(super) seal: Arc<PlanSeal>,
    targets: Vec<File>,
    records: Records,
    body_guard: Arc<PlanSeal>,
    actual: Vec<Snapshot>,
    attempted: usize,
    completed: usize,
    applied: Vec<Arc<PlanSeal>>,
    restored: Option<Arc<PlanSeal>>,
    restoration: Option<RestoreState>,
}
impl WorkingCurrentMetadata {
    pub(crate) fn prepare(
        owner: &PreparedWorkingCopyObservation,
        sources: &OriginalLabelSources,
        candidate: &str,
        current_body: &FilePin,
        targets: [&File; 5],
    ) -> Result<Self> {
        owner.guard()?;
        sources.revalidate()?;
        ensure(
            owner.work() == work_for(candidate)?,
            "CURRENT metadata work differs from the live owner",
        )?;
        let initial = targets
            .iter()
            .enumerate()
            .map(|(i, f)| named(i, f))
            .collect::<Result<Vec<_>>>()?;
        body(targets[2], current_body)?;
        for file in &targets[3..] {
            ensure(
                file.read_at(&mut [0; 1], 0)? == 0,
                "CURRENT lock body is not empty",
            )?;
        }
        let p = Plan {
            schema: SCHEMA.into(),
            candidate_id: candidate.into(),
            work: owner.work().into(),
            normal_sources: sources.source_pin().clone(),
            current_body: current_body.clone(),
            before: initial.clone(),
        };
        validate_plan(&p)?;
        let directory = p.work.join("CURRENT-METADATA");
        files::private_dir(&directory)?;
        let pin = plan::save(&directory.join("PREIMAGE.json"), &p)?;
        let value = Self {
            plan: p,
            seal: Arc::new(PlanSeal::open(&pin)?),
            targets: targets
                .iter()
                .map(|f| f.try_clone().map_err(Into::into))
                .collect::<Result<_>>()?,
            records: Records::open(&directory)?,
            body_guard: Arc::new(PlanSeal::open(current_body)?),
            actual: initial,
            attempted: 0,
            completed: 0,
            applied: Vec::new(),
            restored: None,
            restoration: None,
        };
        value.guard_prelabel()?;
        source_owner(owner, sources, &value.plan)?;
        Ok(value)
    }
    pub(crate) fn source_plan(&self) -> &FilePin {
        &self.seal.pin
    }
    pub(crate) fn restored_state(
        &self,
        index: usize,
    ) -> Result<(
        crate::model::Identity,
        std::collections::BTreeMap<String, String>,
    )> {
        ensure(
            index < 5 && self.restored.is_some(),
            "CURRENT actual metadata inverse is incomplete",
        )?;
        self.guard_prelabel()?;
        let actual = &self.actual[index];
        ensure(
            same_except_ctime(&self.plan.before[index], actual),
            "CURRENT inverse lost the original generation or recoverable metadata",
        )?;
        Ok((
            actual.identity.clone(),
            actual
                .attributes
                .iter()
                .map(|(k, v)| (k.clone(), hex::encode(v)))
                .collect(),
        ))
    }
    pub(crate) fn revalidate_custody(&self) -> Result<()> {
        validate_plan(&self.plan)?;
        self.seal.full_readback()?;
        self.records.revalidate()?;
        self.body_guard.full_readback()?;
        for p in &self.applied {
            p.full_readback()?;
        }
        if let Some(p) = &self.restored {
            p.full_readback()?;
        }
        if let Some(state) = &self.restoration {
            if let Some(intent) = &state.intent {
                intent.full_readback()?;
            }
            if let Some(step) = &state.pending {
                step.intent.full_readback()?;
                for record in &step.records {
                    record.full_readback()?;
                }
            }
        }
        Ok(())
    }
    fn guard_prelabel(&self) -> Result<()> {
        self.revalidate_custody()?;
        ensure(
            self.targets.len() == 5 && self.actual.len() == 5,
            "CURRENT metadata custody is incomplete",
        )?;
        for (i, f) in self.targets.iter().enumerate() {
            ensure(
                named(i, f)? == self.actual[i],
                "CURRENT metadata target changed outside the owned syscall",
            )?;
        }
        body(&self.targets[2], &self.plan.current_body)
    }
    pub(crate) fn apply_step(
        &mut self,
        owner: &PreparedWorkingCopyObservation,
        sources: &OriginalLabelSources,
        step: usize,
    ) -> Result<WorkingCurrentMetadataDerivation> {
        source_owner(owner, sources, &self.plan)?;
        self.guard_prelabel()?;
        ensure(
            step < 3 && self.completed == step && self.attempted == step && self.restored.is_none(),
            "CURRENT metadata steps require their exact one-attempt prefix",
        )?;
        let index = if step == 0 { 0 } else { 1 };
        let before = self.actual[index].clone();
        let wanted = expected(&self.plan, step + 1)?;
        self.records.publish(&format!("STEP-{step}-INTENT.json"),&json!({
            "schema":"droidloom.normal-working-current-metadata-step.v1","preimage":self.seal.pin,
            "step":step,"index":index,"path":publication::PATHS[index],"before":before,
            "desired_mode":wanted[index].identity.mode,"desired_attributes":wanted[index].attributes}))?;
        self.attempted = step + 1;
        ensure(
            named(index, &self.targets[index])? == before,
            "CURRENT metadata changed after durable step intent",
        )?;
        let file = &self.targets[index];
        let after = write_change(file, &before, &wanted[index])?;
        ensure(
            named(index, file)? == after,
            "CURRENT metadata syscall changed its exact target name",
        )?;
        let durability = self.records.sync_target(file, &after)?;
        let applied=self.records.publish(&format!("STEP-{step}-APPLIED.json"),&json!({
            "schema":"droidloom.normal-working-current-metadata-applied.v1","preimage":self.seal.pin,
            "step":step,"index":index,"before":before,"after":after,"target_metadata_durability":durability}))?;
        let guard = Arc::new(PlanSeal::open(&applied)?);
        let effect = WorkingCurrentMetadataDerivation {
            index,
            candidate: self.plan.candidate_id.clone(),
            plan: self.seal.clone(),
            file: file.try_clone()?,
            before,
            after: after.clone(),
            applied: guard.clone(),
        };
        self.actual[index] = after;
        self.completed = step + 1;
        self.applied.push(guard);
        self.guard_prelabel()?;
        source_owner(owner, sources, &self.plan)?;
        effect.revalidate()?;
        Ok(effect)
    }
    pub(crate) fn restoration_started(&self) -> bool {
        self.restoration.is_some()
    }
    /// Read-only custody of this factory's exact unfinished inverse. Only its
    /// single attempted target may be either the held before or desired state.
    pub(crate) fn inverse_current(&self) -> Result<Vec<Snapshot>> {
        self.revalidate_custody()?;
        let now = self
            .targets
            .iter()
            .enumerate()
            .map(|(i, f)| named(i, f))
            .collect::<Result<Vec<_>>>()?;
        if let Some(state) = &self.restoration {
            for (i, current) in now.iter().enumerate() {
                if let Some(step) = state.pending.as_ref().filter(|s| s.index == i) {
                    ensure(
                        owned_effect(&step.before, &step.wanted, current, step.attempts > 0),
                        "CURRENT inverse pending target is outside the actual syscall intent",
                    )?;
                } else {
                    ensure(
                        current == &self.actual[i],
                        "unrelated CURRENT inverse target changed",
                    )?;
                }
            }
        } else {
            ensure(
                self.attempted >= self.completed && self.attempted <= self.completed + 1,
                "CURRENT forward state is not a single outstanding syscall",
            )?;
            let pending = (self.attempted > self.completed).then_some(if self.completed == 0 {
                0
            } else {
                1
            });
            let desired = expected(&self.plan, self.attempted)?;
            for (i, current) in now.iter().enumerate() {
                if pending == Some(i) {
                    let mut wanted = desired[i].clone();
                    wanted.identity.ctime_sec = self.actual[i].identity.ctime_sec;
                    wanted.identity.ctime_nsec = self.actual[i].identity.ctime_nsec;
                    ensure(
                        owned_effect(&self.actual[i], &wanted, current, true),
                        "CURRENT forward pending target is outside the actual syscall intent",
                    )?;
                } else {
                    ensure(
                        current == &self.actual[i],
                        "unrelated CURRENT forward target changed",
                    )?;
                }
            }
        }
        body(&self.targets[2], &self.plan.current_body)?;
        Ok(now)
    }
    pub(crate) fn inverse_states(
        &self,
    ) -> Result<
        Vec<(
            crate::model::Identity,
            std::collections::BTreeMap<String, String>,
        )>,
    > {
        Ok(self
            .inverse_current()?
            .into_iter()
            .map(|s| {
                (
                    s.identity,
                    s.attributes
                        .into_iter()
                        .map(|(k, v)| (k, hex::encode(v)))
                        .collect(),
                )
            })
            .collect())
    }
    /// Used only by this still-live original owner. A fresh recovery has its
    /// separate factory and must classify runtime CAS before any mutation.
    pub(crate) fn restore_owned(
        &mut self,
        owner: &WorkingCurrentColdOwner<'_>,
        sources: &OriginalLabelSources,
        labels: Option<&super::current_labels::WorkingCurrentLabelRollback>,
    ) -> Result<FilePin> {
        source_restore_owner(owner, sources, &self.plan)?;
        self.revalidate_custody()?;
        if let Some(done) = &self.restored {
            self.guard_prelabel()?;
            return Ok(done.pin.clone());
        }
        if self.restoration.is_none() {
            if let Some(labels) = labels {
                ensure(
                    self.completed == 3,
                    "labels cannot precede all three metadata steps",
                )?;
                self.actual = labels.require_metadata_preimage(
                    &self.plan.candidate_id,
                    &self.plan.normal_sources,
                    &self.actual,
                    &self.targets,
                )?;
            } else {
                self.actual = self.inverse_current()?;
            }
            self.guard_prelabel()?;
            self.restoration = Some(RestoreState {
                observed: self.actual.clone(),
                intent: None,
                completed: 0,
                pending: None,
            });
        }
        if self.restoration.as_ref().unwrap().intent.is_none() {
            let pin = publish_exact(
                &self.records,
                "RESTORE-INTENT.json",
                &json!({
                "schema":"droidloom.normal-working-current-metadata-restore-intent.v1",
                "preimage":self.seal.pin,"actual_before":self.restoration.as_ref().unwrap().observed,
                "completed":self.completed,"attempted":self.attempted}),
            )?;
            self.restoration.as_mut().unwrap().intent = Some(Arc::new(PlanSeal::open(&pin)?));
        }
        // Only three fixed inverse operations. A returned syscall whose readback
        // is exactly unchanged can get one separately durable no-effect retry;
        // an observed desired state is synced and recorded without another write.
        while self
            .restoration
            .as_ref()
            .ok_or("CURRENT inverse state absent")?
            .completed
            < 3
        {
            source_restore_owner(owner, sources, &self.plan)?;
            self.inverse_current()?;
            if self.restoration.as_ref().unwrap().pending.is_none() {
                self.guard_prelabel()?;
                let stage = self.restoration.as_ref().unwrap().completed;
                let index = if stage == 2 { 0 } else { 1 };
                let before = self.actual[index].clone();
                let mut wanted = before.clone();
                if stage == 0 {
                    wanted.attributes.insert(
                        layout::ACCESS_XATTR.into(),
                        self.plan.before[1]
                            .attributes
                            .get(layout::ACCESS_XATTR)
                            .ok_or("original fixed CURRENT ACL absent")?
                            .clone(),
                    );
                    wanted.identity.mode = (before.identity.mode & !0o070)
                        | (self.plan.before[1].identity.mode & 0o070);
                } else {
                    wanted.identity.mode = self.plan.before[index].identity.mode;
                }
                ensure(
                    admitted_change(&before, &wanted),
                    "CURRENT inverse step exceeds its fixed metadata operation",
                )?;
                let pin = publish_exact(
                    &self.records,
                    &format!("RESTORE-{stage}-INTENT.json"),
                    &json!({
                    "schema":"droidloom.normal-working-current-metadata-restore-step.v1",
                    "preimage":self.seal.pin,"stage":stage,"index":index,"before":before,"desired":wanted}),
                )?;
                self.restoration.as_mut().unwrap().pending = Some(RestoreStep {
                    stage,
                    index,
                    before,
                    wanted,
                    intent: Arc::new(PlanSeal::open(&pin)?),
                    attempts: 0,
                    records: Vec::new(),
                    applied_value: None,
                });
            }
            let current = self.inverse_current()?;
            let step = self.restoration.as_mut().unwrap().pending.as_mut().unwrap();
            if current[step.index] == step.before && step.before != step.wanted {
                ensure(
                    step.attempts < 2,
                    "CURRENT inverse no-effect retry budget exhausted",
                )?;
                if step.attempts > 0 {
                    let pin = publish_exact(
                        &self.records,
                        &format!("RESTORE-{}-NO-EFFECT-{}.json", step.stage, step.attempts),
                        &json!({
                        "schema":"droidloom.normal-working-current-inverse-no-effect.v1","preimage":self.seal.pin,
                        "step_intent":step.intent.pin,"previous_attempts":step.attempts,"actual":current[step.index],
                        "next_operation":"same-fixed-inverse-once"}),
                    )?;
                    step.records.push(Arc::new(PlanSeal::open(&pin)?));
                }
                step.attempts += 1;
                write_change(&self.targets[step.index], &step.before, &step.wanted)?;
            }
            let now = named(step.index, &self.targets[step.index])?;
            ensure(
                (step.before == step.wanted && now == step.before)
                    || (step.attempts > 0 && same_except_ctime(&step.wanted, &now)),
                "CURRENT inverse has no proved desired state",
            )?;
            if let Some(value) = &step.applied_value {
                ensure(
                    serde_json::from_value::<Snapshot>(value["after"].clone())? == now,
                    "CURRENT applied publication retry changed its actual target",
                )?;
            } else {
                let durability = self.records.sync_target(&self.targets[step.index], &now)?;
                step.applied_value = Some(json!({
                    "schema":"droidloom.normal-working-current-metadata-restored-step.v1",
                    "preimage":self.seal.pin,"stage":step.stage,"before":step.before,"after":now,
                    "attempts":step.attempts,"target_metadata_durability":durability}));
            }
            let record = publish_exact(
                &self.records,
                &format!("RESTORE-{}-APPLIED.json", step.stage),
                step.applied_value.as_ref().unwrap(),
            )?;
            let guard = Arc::new(PlanSeal::open(&record)?);
            self.actual[step.index] = now;
            self.applied.push(guard);
            let state = self.restoration.as_mut().unwrap();
            state.completed += 1;
            state.pending = None;
            self.guard_prelabel()?;
        }
        ensure(
            self.actual
                .iter()
                .zip(&self.plan.before)
                .all(|(a, b)| same_except_ctime(b, a)),
            "CURRENT inverse did not retain original permissions, complete attrs and inode generations",
        )?;
        body(&self.targets[2], &self.plan.current_body)?;
        let pin = publish_exact(
            &self.records,
            "RESTORED.json",
            &json!({
            "schema":"droidloom.normal-working-current-metadata-restored.v1","preimage":self.seal.pin,
            "observed_before":self.restoration.as_ref().unwrap().observed,"actual_after":self.actual,
            "original_bytes_preserved":true,"original_lock_inodes_preserved":true,"historical_ctime_restored":false,
            "actual_current_body":self.plan.current_body,"production_ready":false}),
        )?;
        self.restored = Some(Arc::new(PlanSeal::open(&pin)?));
        self.guard_prelabel()?;
        source_restore_owner(owner, sources, &self.plan)?;
        Ok(pin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn sample(mode: u32, uid: u32, gid: u32, ino: u64) -> Snapshot {
        serde_json::from_value(json!({
            "identity":{"dev":66306,"ino":ino,"mode":mode,"uid":uid,"gid":gid,
                "nlink":if mode&0o170000==0o040000 {2}else{1},"size":0,
                "mtime_sec":1700000000,"mtime_nsec":1,"ctime_sec":1700000000,"ctime_nsec":2},
            "handle":{"handle_type":1,"bytes":[1,2,3,4,5,6,7,8]},"attributes":{}
        }))
        .unwrap()
    }
    fn plan_fixture() -> Plan {
        let candidate = "a".repeat(64);
        let work = work_for(&candidate).unwrap();
        let mut before = vec![
            sample(0o040775, 1000, 1000, 1),
            sample(0o040750, 0, 0, 2),
            sample(0o100600, 1000, 1000, 3),
        ];
        before[1]
            .attributes
            .insert(layout::ACCESS_XATTR.into(), layout::BEFORE_ACCESS.to_vec());
        before[2].identity.size = 2;
        for (_, f) in layout::LOCKS {
            let mut lock = sample(f[2] as u32, f[3] as u32, f[4] as u32, f[1]);
            lock.identity.dev = f[0];
            lock.identity.nlink = f[5];
            lock.identity.size = f[6];
            lock.identity.mtime_sec = (f[7] / 1_000_000_000) as i64;
            lock.identity.mtime_nsec = (f[7] % 1_000_000_000) as i64;
            lock.identity.ctime_sec = (f[8] / 1_000_000_000) as i64;
            lock.identity.ctime_nsec = (f[8] % 1_000_000_000) as i64;
            before.push(lock);
        }
        Plan {
            schema: SCHEMA.into(),
            candidate_id: candidate,
            normal_sources: FilePin {
                path: work.join("ORIGINAL-LABEL-SOURCES.json"),
                bytes: 1,
                sha256: "b".repeat(64),
            },
            current_body: FilePin {
                path: work.join("CURRENT-COLD-PREIMAGE.json"),
                bytes: 2,
                sha256: fs::digest(b"{}"),
            },
            work,
            before,
        }
    }
    #[test]
    fn current_metadata_inverse_requires_the_actual_attempted_outcome() {
        let before = sample(0o041770, 0, 0, 22);
        let mut wanted = before.clone();
        wanted.identity.mode = 0o041750;
        let mut after = wanted.clone();
        after.identity.ctime_nsec += 1;
        assert!(owned_effect(&before, &wanted, &before, false));
        assert!(!owned_effect(&before, &wanted, &after, false));
        assert!(owned_effect(&before, &wanted, &after, true));
        let mut foreign = before.clone();
        foreign.identity.ctime_nsec += 1;
        assert!(!owned_effect(&before, &wanted, &foreign, true));
    }
    #[test]
    fn current_metadata_inverse_noop_cannot_refresh_ctime_or_other_metadata() {
        let before = sample(0o040755, 1000, 1000, 21);
        let mut changed = before.clone();
        changed.identity.ctime_nsec += 1;
        assert!(!owned_effect(&before, &before, &changed, true));
        let mut wanted = before.clone();
        wanted.identity.mode = 0o040775;
        let mut after = wanted.clone();
        after.identity.ctime_nsec += 2;
        for field in 0..4 {
            let mut foreign = after.clone();
            match field {
                0 => foreign.identity.mtime_nsec += 1,
                1 => foreign.identity.nlink += 1,
                2 => foreign.handle.bytes[0] ^= 1,
                _ => {
                    foreign.attributes.insert("user.foreign".into(), vec![1]);
                }
            }
            assert!(!owned_effect(&before, &wanted, &foreign, true));
        }
    }
    #[test]
    fn current_metadata_orders_sticky_before_named_write_and_preserves_other_objects() {
        let p = plan_fixture();
        validate_plan(&p).unwrap();
        let a = expected(&p, 1).unwrap();
        let b = expected(&p, 2).unwrap();
        let c = expected(&p, 3).unwrap();
        assert_eq!(a[0].identity.mode, 0o040755);
        assert_eq!(a[1], p.before[1]);
        assert_eq!(b[1].identity.mode, 0o041750);
        assert_eq!(b[1].attributes, p.before[1].attributes);
        assert_eq!(c[1].identity.mode, 0o041770);
        for row in [&a, &b, &c] {
            assert_eq!(&row[2..], &p.before[2..]);
        }
        assert!(admitted_change(&p.before[0], &a[0]));
        assert!(admitted_change(&a[1], &b[1]));
        assert!(admitted_change(&b[1], &c[1]));
        assert!(!admitted_change(&a[1], &c[1]));
        assert!(expected(&p, 4).is_err());
    }
    #[test]
    fn current_metadata_rejects_unrelated_attrs_mode_owner_and_generation_changes() {
        let p = plan_fixture();
        let b = expected(&p, 2).unwrap();
        let c = expected(&p, 3).unwrap();
        let mut changed = c[1].clone();
        changed.attributes.insert("user.unowned".into(), vec![1]);
        assert!(!admitted_change(&b[1], &changed));
        changed = c[1].clone();
        changed.identity.mode |= 0o007;
        assert!(!admitted_change(&b[1], &changed));
        changed = c[1].clone();
        changed.identity.uid = 1000;
        assert!(!admitted_change(&b[1], &changed));
        changed = c[1].clone();
        changed.handle.bytes[0] ^= 1;
        assert!(!admitted_change(&b[1], &changed));
        changed = c[1].clone();
        changed.identity.mtime_nsec += 1;
        assert!(!admitted_change(&b[1], &changed));
        changed = c[1].clone();
        changed
            .attributes
            .insert(layout::DEFAULT_XATTR.into(), layout::ACCESS.to_vec());
        assert!(!admitted_change(&b[1], &changed));
    }
    #[test]
    fn current_metadata_restored_ctime_is_an_actual_new_observation() {
        let p = plan_fixture();
        let mut now = p.before[3].clone();
        now.identity.ctime_sec += 100;
        assert!(same_except_ctime(&p.before[3], &now));
        now.identity.mtime_nsec += 1;
        assert!(!same_except_ctime(&p.before[3], &now));
        now = p.before[3].clone();
        now.identity.nlink += 1;
        assert!(!same_except_ctime(&p.before[3], &now));
        now = p.before[3].clone();
        now.attributes
            .insert("security.selinux".into(), b"changed".to_vec());
        assert!(!same_except_ctime(&p.before[3], &now));
    }
    #[test]
    fn current_metadata_new_lock_ctime_does_not_forge_a_new_lock_identity() {
        let mut p = plan_fixture();
        p.before[3].identity.ctime_sec += 100;
        validate_plan(&p).unwrap();
        p.before[3].identity.ino += 1;
        assert!(validate_plan(&p).is_err());
        let mut p = plan_fixture();
        p.before[4].identity.size = 1;
        assert!(validate_plan(&p).is_err());
        let mut p = plan_fixture();
        p.before[0].identity.dev += 1;
        assert!(validate_plan(&p).is_err());
        let mut p = plan_fixture();
        p.before[1]
            .attributes
            .insert(layout::DEFAULT_XATTR.into(), layout::ACCESS.to_vec());
        assert!(validate_plan(&p).is_err());
    }
    #[test]
    fn current_metadata_preserves_complete_unrelated_xattrs_across_both_directions() {
        let p = plan_fixture();
        let mut b = expected(&p, 2).unwrap()[1].clone();
        let mut c = expected(&p, 3).unwrap()[1].clone();
        let attrs = BTreeMap::from([
            ("user.fixed".into(), vec![0, 1, 255]),
            ("security.selinux".into(), b"original-context\0".to_vec()),
        ]);
        b.attributes.extend(attrs.clone());
        c.attributes.extend(attrs);
        assert!(admitted_change(&b, &c));
        assert!(admitted_change(&c, &b));
        c.attributes.remove("security.selinux");
        assert!(!admitted_change(&b, &c));
    }

    #[test]
    #[ignore = "requires root on private ext4 fixture; never opens any live CURRENT object"]
    fn actual_current_metadata_forward_and_inverse_keep_body_lock_ofds_and_full_attributes()
    -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        ensure(
            rustix::process::geteuid().as_raw() == 0,
            "private fixture requires root",
        )?;
        let base = tempfile::Builder::new()
            .prefix("p4-current-metadata-")
            .tempdir_in("/var/lib/droidloom-qualification")?;
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700))?;
        let work_path = base.path().join("work");
        std::fs::create_dir(&work_path)?;
        let work = File::open(&work_path)?;
        rustix::fs::fchown(
            &work,
            Some(rustix::process::Uid::from_raw(1000)),
            Some(rustix::process::Gid::from_raw(1000)),
        )?;
        rustix::fs::fchmod(&work, Mode::from_raw_mode(0o775))?;
        let dir_path = work_path.join("fixed-current-fixture");
        std::fs::create_dir(&dir_path)?;
        let dir = File::open(&dir_path)?;
        rustix::fs::fchmod(&dir, Mode::from_raw_mode(0o750))?;
        rustix::fs::fsetxattr(
            &dir,
            layout::ACCESS_XATTR,
            &layout::BEFORE_ACCESS,
            XattrFlags::CREATE,
        )?;
        rustix::fs::fsetxattr(
            &dir,
            "user.retained",
            b"complete\0fixture",
            XattrFlags::CREATE,
        )?;
        let current_path = dir_path.join("current.json");
        std::fs::write(&current_path, b"protected-fixture-body")?;
        let current = File::open(&current_path)?;
        rustix::fs::fchmod(&current, Mode::from_raw_mode(0o600))?;
        let mut locks = Vec::new();
        for i in 0..2 {
            let p = dir_path.join(format!("lock-{i}"));
            std::fs::write(&p, b"")?;
            let f = File::open(&p)?;
            rustix::fs::fchmod(&f, Mode::from_raw_mode(0o600))?;
            rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
            locks.push((f, p));
        }
        let original_work = snapshot(&work)?;
        let original_dir = snapshot(&dir)?;
        let original_body = snapshot(&current)?;
        let original_locks = locks
            .iter()
            .map(|(f, _)| snapshot(f))
            .collect::<Result<Vec<_>>>()?;
        let journal = base.path().join("journal");
        files::private_dir(&journal)?;
        let records = Records::open(&journal)?;
        records.publish(
            "PREIMAGE.json",
            &json!({"work":original_work,"directory":original_dir,
            "current":original_body,"locks":original_locks}),
        )?;
        let mut actual_work = original_work.clone();
        let mut actual_dir = original_dir.clone();
        for step in 0..6 {
            let (file, before) = if step == 0 || step == 5 {
                (&work, &actual_work)
            } else {
                (&dir, &actual_dir)
            };
            let mut desired = before.clone();
            match step {
                0 => desired.identity.mode = 0o040755,
                1 => desired.identity.mode = 0o041750,
                2 => {
                    desired.identity.mode = 0o041770;
                    desired
                        .attributes
                        .insert(layout::ACCESS_XATTR.into(), layout::ACCESS.to_vec());
                }
                3 => {
                    desired.identity.mode = 0o041750;
                    desired
                        .attributes
                        .insert(layout::ACCESS_XATTR.into(), layout::BEFORE_ACCESS.to_vec());
                }
                4 => desired.identity.mode = 0o040750,
                5 => desired.identity.mode = 0o040775,
                _ => unreachable!(),
            }
            let mut foreign = desired.clone();
            foreign.attributes.insert("user.foreign".into(), vec![7]);
            assert!(write_change(file, before, &foreign).is_err());
            assert_eq!(snapshot(file)?, *before);
            records.publish(
                &format!("{step}-INTENT.json"),
                &json!({"before":before,"desired":desired}),
            )?;
            let after = write_change(file, before, &desired)?;
            let durable = records.sync_target(file, &after)?;
            let completed = json!({"after":after,"syncfs":durable});
            let name = format!("{step}-APPLIED.json");
            // Reproduce an effect whose journal acknowledgement was lost: the
            // same held target is already changed. Reconcile its actual result,
            // then accept only the exact durable record without a second write.
            assert!(owned_effect(before, &desired, &snapshot(file)?, true));
            let applied = publish_exact(&records, &name, &completed)?;
            let actual_after = snapshot(file)?;
            assert!(same_pin(
                &publish_exact(&records, &name, &completed)?,
                &applied
            ));
            assert!(publish_exact(&records, &name, &json!({"forged":true})).is_err());
            assert_eq!(snapshot(file)?, actual_after);
            if step == 0 || step == 5 {
                actual_work = after;
            } else {
                actual_dir = after;
            }
            assert_eq!(snapshot(&current)?, original_body);
            assert_eq!(std::fs::read(&current_path)?, b"protected-fixture-body");
            for (i, (held, path)) in locks.iter().enumerate() {
                assert_eq!(snapshot(held)?, original_locks[i]);
                let named = File::open(path)?;
                assert_eq!(snapshot(&named)?, original_locks[i]);
                assert_eq!(
                    rustix::fs::flock(&named, rustix::fs::FlockOperation::NonBlockingLockExclusive)
                        .unwrap_err(),
                    rustix::io::Errno::WOULDBLOCK
                );
            }
        }
        assert!(same_except_ctime(&original_work, &actual_work));
        assert!(same_except_ctime(&original_dir, &actual_dir));
        records.publish(
            "RESTORED.json",
            &json!({"actual_work":actual_work,"actual_directory":actual_dir,
            "historical_ctime_restored":false,"original_body_and_lock_ofds_preserved":true}),
        )?;
        println!(
            "actual private ext4: six normal mode/ACL transitions, durable intents/APPLIED/syncfs, complete xattrs, body and two OFD locks retained; no live five-object factory invoked"
        );
        Ok(())
    }
}
