//! Five fixed persistent CURRENT labels, produced only by the actual cold
//! PreparedWorkingCopyObservation and its normal OriginalLabelSources.
//! Reuses the unchanged durable single-inode PREIMAGE/APPLIED/syncfs core.
//! No original-root exclusion is changed and no image OFD is touched.
use super::super::{
    LabelDerivation, OriginalLabelSources, PlanSeal, Snapshot, plan, scope, snapshot,
};
use super::{DurableAttempt, Records};
use crate::{
    Result,
    boot_files::{self as files, FilePin},
    cold_original_qualification::{PreparedWorkingCopyObservation, WorkingCurrentColdOwner},
    cold_working_recovery::contract::current_publication as contract,
    ensure, fs,
    model::Identity,
};
use rustix::fs::{Mode, OFlags, ResolveFlags};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::File,
    path::{Path, PathBuf},
    sync::Arc,
};

fn same_pin(a: &FilePin, b: &FilePin) -> bool {
    a.path == b.path && a.bytes == b.bytes && a.sha256 == b.sha256
}
const SCHEMA: &str = "droidloom.normal-working-current-label-plan.v1";
fn work_for(candidate: &str) -> Result<PathBuf> {
    ensure(
        fs::valid_digest(candidate),
        "CURRENT migration requires the actual complete new candidate",
    )?;
    Ok(Path::new("/var/lib/droidloom-qualification")
        .join(format!("working-qualification-{candidate}")))
}
fn full_f9(s: &Identity) -> Result<[u64; 9]> {
    let ns = |seconds: i64, nanos: i64| {
        u64::try_from(i128::from(seconds) * 1_000_000_000 + i128::from(nanos))
    };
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
fn node(index: usize, value: &Snapshot) -> Result<contract::Node> {
    ensure(
        index < contract::PATHS.len(),
        "CURRENT label ordinal outside its fixed source objects",
    )?;
    Ok(contract::Node {
        path: contract::PATHS[index].into(),
        f9: full_f9(&value.identity)?,
        attributes: value
            .attributes
            .iter()
            .map(|(k, v)| (k.clone(), contract::encode(v)))
            .collect(),
    })
}
fn named(index: usize, held: &File) -> Result<Snapshot> {
    ensure(
        index < contract::PATHS.len(),
        "fixed CURRENT target ordinal required",
    )?;
    let current = snapshot(held)?;
    let by_name = File::from(rustix::fs::openat2(
        rustix::fs::CWD,
        contract::PATHS[index],
        OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?);
    ensure(
        snapshot(&by_name)? == current && snapshot(held)? == current,
        "fixed CURRENT label target name, original inode generation or complete metadata changed",
    )?;
    Ok(current)
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    pub(super) ordinal: usize,
    pub(super) path: PathBuf,
    pub(super) before: Snapshot,
    pub(super) desired: Vec<u8>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub(super) schema: String,
    pub(super) candidate_id: String,
    pub(super) work: PathBuf,
    pub(super) normal_sources: FilePin,
    pub(super) normal_lookup: FilePin,
    pub(super) targets: Vec<Target>,
    pub(super) current_body: FilePin,
}
pub(super) fn verify_targets(plan: &Plan) -> Result<()> {
    ensure(
        plan.schema == SCHEMA
            && plan.work == work_for(&plan.candidate_id)?
            && plan.targets.len() == contract::PATHS.len()
            && plan.current_body.path == plan.work.join("CURRENT-COLD-PREIMAGE.json")
            && plan.current_body.bytes > 0
            && plan.current_body.bytes <= 2 * 1024 * 1024
            && fs::valid_digest(&plan.current_body.sha256)
            && plan.normal_lookup.path
                == plan.work.join("CURRENT-LABELS/NORMAL-CONTEXT-LOOKUPS.json")
            && plan
                .normal_sources
                .path
                .file_name()
                .is_some_and(|n| n == "ORIGINAL-LABEL-SOURCES.json"),
        "CURRENT migration plan differs from its exact owned workspace and whole-body preimage",
    )?;
    let mut identities = std::collections::BTreeSet::new();
    for (index, target) in plan.targets.iter().enumerate() {
        ensure(
            target.ordinal == index
                && target.path == Path::new(contract::PATHS[index])
                && target.before.identity.dev == plan.targets[0].before.identity.dev
                && identities.insert((target.before.identity.dev, target.before.identity.ino)),
            "CURRENT migration plan duplicated or redirected a fixed inode",
        )?;
        let text = target
            .desired
            .strip_suffix(&[0])
            .ok_or("normal CURRENT context lacks its terminal NUL")?;
        let text = std::str::from_utf8(text)?;
        ensure(
            contract::label_bytes(index, text)? == target.desired,
            "CURRENT migration label differs from normal closed role",
        )?;
        let mut comparison = node(index, &target.before)?;
        comparison.attributes.insert(
            contract::ATTRIBUTE.into(),
            contract::encode(&target.desired),
        );
        comparison.validate(index)?;
        if index == 2 {
            ensure(
                plan.current_body.bytes == target.before.identity.size,
                "CURRENT immutable body copy is not its actual full pre-label size",
            )?;
        }
    }
    Ok(())
}

fn no_boot_intent(work: &Path) -> Result<()> {
    ensure(
        matches!(std::fs::symlink_metadata(work.join("BOOT-INTENT.json")),
        Err(e)if e.kind()==std::io::ErrorKind::NotFound),
        "prepared CURRENT label recovery cannot enter an already published Working boot",
    )?;
    Ok(())
}
fn verify_attempt(
    attempt: &DurableAttempt,
    plan: &Plan,
    source: &FilePin,
    index: usize,
) -> Result<()> {
    attempt.validate_intent()?;
    ensure(
        index < 5
            && attempt.preimage.candidate_id == plan.candidate_id
            && same_pin(&attempt.preimage.source_plan, source)
            && attempt.preimage.ordinal == index as u32
            && attempt.preimage.logical_path == plan.targets[index].path
            && attempt.preimage.before == plan.targets[index].before
            && attempt.preimage.desired == plan.targets[index].desired
            && attempt.preimage.attribute == contract::ATTRIBUTE
            && !attempt.restored_intent()?,
        "CURRENT reopened PREIMAGE is not the exact original candidate, PLAN, ordinal and initial snapshot",
    )
}
/// Existing APPLIED records form a prefix. Only its immediate successor can
/// contain a changed inode without APPLIED: the original producer completes
/// each durable step before it can start the next target.
fn resume_prefix(rows: &[(bool, bool)]) -> Result<(usize, Option<usize>)> {
    ensure(
        rows.len() == 5,
        "CURRENT recovery requires exactly all five durable preimages",
    )?;
    let prefix = rows.iter().take_while(|(recorded, _)| *recorded).count();
    ensure(
        rows[prefix..].iter().all(|(recorded, _)| !*recorded),
        "CURRENT durable APPLIED records are not the original fixed-order prefix",
    )?;
    let changed = rows
        .iter()
        .enumerate()
        .filter(|(_, row)| !row.0 && row.1)
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    ensure(
        changed.len() <= 1 && changed.first().is_none_or(|index| *index == prefix),
        "CURRENT uncommitted inode change is outside the single original syscall/APPLIED window",
    )?;
    Ok((prefix, changed.first().copied()))
}

/// Opaque actual transition. This is not Deserialize or Clone; only a completed
/// durable application below constructs it. The original CurrentLayout retains
/// its own same lock OFDs while this result holds one descriptor alias to the
/// exact inode for readback. No image backing descriptor is cloned or opened.
pub(crate) struct WorkingCurrentLabelDerivation {
    index: usize,
    candidate_id: String,
    plan: Arc<PlanSeal>,
    preimage: FilePin,
    applied: FilePin,
    core: LabelDerivation,
}
impl WorkingCurrentLabelDerivation {
    pub(crate) fn index(&self) -> usize {
        self.index
    }
    pub(crate) fn candidate_id(&self) -> &str {
        &self.candidate_id
    }
    pub(crate) fn before_identity(&self) -> &Identity {
        &self.core.before.identity
    }
    pub(crate) fn after_identity(&self) -> &Identity {
        &self.core.after.identity
    }
    pub(crate) fn before_attributes(&self) -> BTreeMap<String, String> {
        self.core
            .before
            .attributes
            .iter()
            .map(|(k, v)| (k.clone(), contract::encode(v)))
            .collect()
    }
    pub(crate) fn after_attributes(&self) -> BTreeMap<String, String> {
        self.core
            .after
            .attributes
            .iter()
            .map(|(k, v)| (k.clone(), contract::encode(v)))
            .collect()
    }
    pub(crate) fn source_plan(&self) -> &FilePin {
        &self.plan.pin
    }
    pub(crate) fn revalidate(&self) -> Result<()> {
        self.plan.revalidate()?;
        self.core.revalidate()?;
        ensure(
            named(self.index, &self.core.file)? == self.core.after,
            "CURRENT actual label effect lost its named original generation",
        )?;
        let raw = super::super::super::root_pin(&self.applied, 32 * 1024 * 1024)?;
        let result: Value = serde_json::from_slice(&raw)?;
        ensure(
            result["schema"] == "droidloom.original-label-applied.v1"
                && result["preimage"] == serde_json::to_value(&self.preimage)?
                && result["before"] == serde_json::to_value(&self.core.before)?
                && result["after"] == serde_json::to_value(&self.core.after)?
                && result["target_metadata_durability"]["operation"] == "syncfs"
                && result["target_metadata_durability"]["filesystem_dev"]
                    == self.core.after.identity.dev,
            "CURRENT actual step lacks the complete durable application record",
        )?;
        node(self.index, &self.core.after)?.validate(self.index)?;
        self.core.revalidate()
    }
}

/// Retains every target recovery descriptor even when a step returns Err.
/// Its only mutating factory requires the real prepared cold owner, the actual
/// normal matcher/source custody and the exact same named five inode handles.
pub(crate) struct WorkingCurrentLabelMigration {
    plan: Plan,
    seal: Arc<PlanSeal>,
    attempts: Vec<DurableAttempt>,
    body_guard: Arc<PlanSeal>,
    lookup_guards: Vec<Arc<PlanSeal>>,
    completed: Vec<Option<FilePin>>,
    completed_guards: Vec<Option<Arc<PlanSeal>>>,
    result: Option<Arc<PlanSeal>>,
}

/// Actual pre-BOOT inverse, never a serialized permission to refresh F9.
/// It retains the same target descriptions and the real durable RESTORED rows.
pub(crate) struct WorkingCurrentLabelRollback {
    candidate: String,
    normal_sources: FilePin,
    seal: Arc<PlanSeal>,
    result: Arc<PlanSeal>,
    targets: Vec<File>,
    before: Vec<Snapshot>,
    after: Vec<Snapshot>,
}
impl WorkingCurrentLabelRollback {
    pub(super) fn require_metadata_preimage(
        &self,
        candidate: &str,
        sources: &FilePin,
        before: &[Snapshot],
        targets: &[File],
    ) -> Result<Vec<Snapshot>> {
        self.seal.full_readback()?;
        self.result.full_readback()?;
        ensure(
            candidate == self.candidate
                && same_pin(sources, &self.normal_sources)
                && before == self.before
                && targets.len() == 5
                && self.targets.len() == 5,
            "CURRENT label inverse is not this original metadata transaction",
        )?;
        for i in 0..5 {
            ensure(
                super::current_metadata::same_except_ctime(&self.before[i], &self.after[i])
                    && named(i, &self.targets[i])? == self.after[i]
                    && named(i, &targets[i])? == self.after[i],
                "CURRENT label inverse lost an actual original inode, attrs or held description",
            )?;
        }
        Ok(self.after.clone())
    }
    pub(crate) fn revalidate_custody(&self) -> Result<()> {
        self.seal.full_readback()?;
        self.result.full_readback()
    }
    pub(crate) fn report(&self) -> &FilePin {
        &self.result.pin
    }
}
impl WorkingCurrentLabelMigration {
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
            "CURRENT migration candidate is not its actual prepared owner workspace",
        )?;
        ensure(
            current_body.path == owner.work().join("CURRENT-COLD-PREIMAGE.json"),
            "CURRENT body must be the source-owned private preimage copy",
        )?;
        let body = super::super::super::root_pin(current_body, 2 * 1024 * 1024)?;
        let initial = targets
            .iter()
            .enumerate()
            .map(|(i, f)| named(i, f))
            .collect::<Result<Vec<_>>>()?;
        ensure(
            body.len() as u64 == initial[2].identity.size,
            "CURRENT full private preimage size differs",
        )?;
        let mut actual = vec![0u8; initial[2].identity.size as usize];
        use std::os::unix::fs::FileExt;
        targets[2].read_exact_at(&mut actual, 0)?;
        ensure(
            actual == body && snapshot(targets[2])? == initial[2],
            "CURRENT full body changed before its label plan",
        )?;
        let directory = owner.work().join("CURRENT-LABELS");
        files::private_dir(&directory)?;
        let entries = initial
            .iter()
            .enumerate()
            .map(|(i, s)| {
                Ok(scope::Entry {
                    path: contract::PATHS[i].into(),
                    snapshot: s.clone(),
                    matcher_type: scope::matcher_type(s.identity.mode)?.into(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let (desired, lookup) = sources.lookup_entries(&entries, &directory)?;
        ensure(
            desired.len() == 5,
            "normal CURRENT matcher returned an incomplete fixed target set",
        )?;
        let source_plan = Plan {
            schema: SCHEMA.into(),
            candidate_id: candidate.into(),
            work: owner.work().into(),
            normal_sources: sources.source_pin().clone(),
            normal_lookup: lookup,
            current_body: current_body.clone(),
            targets: initial
                .into_iter()
                .zip(desired)
                .enumerate()
                .map(|(i, (before, desired))| Target {
                    ordinal: i,
                    path: contract::PATHS[i].into(),
                    before,
                    desired,
                })
                .collect(),
        };
        verify_targets(&source_plan)?;
        let source = plan::save(&directory.join("PLAN.json"), &source_plan)?;
        let seal = Arc::new(PlanSeal::open(&source)?);
        let mut attempts = Vec::new();
        for (index, file) in targets.iter().enumerate() {
            owner.guard()?;
            sources.revalidate_custody()?;
            seal.full_readback()?;
            ensure(
                named(index, file)? == source_plan.targets[index].before,
                "CURRENT target changed while all durable preimages were prepared",
            )?;
            let record_dir = directory.join(format!("{index:06}"));
            files::private_dir(&record_dir)?;
            let records = Records::open(&record_dir)?;
            records.verify_unpublished_preimage()?;
            attempts.push(DurableAttempt::prepare(
                records,
                file.try_clone()?,
                candidate,
                &source,
                index as u32,
                Path::new(contract::PATHS[index]),
                &source_plan.targets[index].desired,
                contract::ATTRIBUTE,
            )?);
        }
        let body_guard = Arc::new(PlanSeal::open(current_body)?);
        let lookup_guards = vec![Arc::new(PlanSeal::open(&source_plan.normal_lookup)?)];
        let value = Self {
            plan: source_plan,
            seal,
            attempts,
            body_guard,
            lookup_guards,
            completed: vec![None; 5],
            completed_guards: vec![None; 5],
            result: None,
        };
        value.revalidate()?;
        sources.revalidate()?;
        owner.guard()?;
        Ok(value)
    }

    /// Resume only the actual pre-BOOT normal preparation. Every initial
    /// snapshot comes from the existing immutable PLAN and original PREIMAGE;
    /// current metadata is used only for classification against those sources.
    /// The supplied original metadata descriptors stay owned by CurrentLayout.
    pub(crate) fn reopen_prepared(
        owner: &PreparedWorkingCopyObservation,
        sources: &OriginalLabelSources,
        candidate: &str,
        current_body: &FilePin,
        targets: [&File; 5],
    ) -> Result<(Self, Vec<WorkingCurrentLabelDerivation>)> {
        owner.guard()?;
        sources.revalidate()?;
        ensure(
            owner.work() == work_for(candidate)?
                && current_body.path == owner.work().join("CURRENT-COLD-PREIMAGE.json"),
            "CURRENT pre-BOOT recovery lacks the actual prepared owner and original body path",
        )?;
        no_boot_intent(owner.work())?;
        let directory = owner.work().join("CURRENT-LABELS");
        fs::Tree::open("/", 0)?.dir(&fs::absolute_string(&directory)?)?;
        let source = files::pin_file(&directory.join("PLAN.json"))?;
        let seal = Arc::new(PlanSeal::open(&source)?);
        let raw = super::super::super::root_pin(&source, 4 * 1024 * 1024)?;
        let source_plan: Plan = serde_json::from_slice(&raw)?;
        verify_targets(&source_plan)?;
        ensure(
            source_plan.candidate_id == candidate
                && source_plan.work == owner.work()
                && same_pin(&source_plan.normal_sources, sources.source_pin())
                && same_pin(&source_plan.current_body, current_body),
            "CURRENT pre-BOOT recovery cannot replace the original PLAN or its exact normal sources",
        )?;
        let body_guard = Arc::new(PlanSeal::open(current_body)?);
        let old_lookup = Arc::new(PlanSeal::open(&source_plan.normal_lookup)?);
        body_guard.full_readback()?;
        old_lookup.full_readback()?;
        let body = super::super::super::root_pin(current_body, 2 * 1024 * 1024)?;
        let now = targets
            .iter()
            .enumerate()
            .map(|(i, f)| named(i, f))
            .collect::<Result<Vec<_>>>()?;
        ensure(
            now[2].identity.dev == source_plan.targets[2].before.identity.dev
                && now[2].identity.ino == source_plan.targets[2].before.identity.ino
                && now[2].handle == source_plan.targets[2].before.handle
                && now[2].identity.size == body.len() as u64,
            "CURRENT pre-BOOT recovery cannot adopt a runtime CAS successor",
        )?;
        use std::os::unix::fs::FileExt;
        let mut current = vec![0u8; body.len()];
        targets[2].read_exact_at(&mut current, 0)?;
        ensure(
            current == body && named(2, targets[2])? == now[2],
            "CURRENT pre-BOOT recovery lost its exact whole original body",
        )?;
        let mut slots: Vec<Option<DurableAttempt>> = Vec::with_capacity(5);
        let mut empty_records: Vec<Option<Records>> = Vec::with_capacity(5);
        for index in 0..5 {
            let path = directory.join(format!("{index:06}"));
            let records = match std::fs::symlink_metadata(&path) {
                Ok(_) => Some(Records::open(&path)?),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            };
            match records {
                Some(records) if records.exists("PREIMAGE.json")? => {
                    let preimage = files::pin_file(&path.join("PREIMAGE.json"))?;
                    let attempt = DurableAttempt::load_unclassified(
                        records,
                        &preimage,
                        targets[index].try_clone()?,
                    )?;
                    verify_attempt(&attempt, &source_plan, &source, index)?;
                    let (current, _) = attempt.classify(false)?;
                    ensure(
                        current == now[index] && named(index, targets[index])? == current,
                        "CURRENT recovery target changed while its actual PREIMAGE was loaded",
                    )?;
                    slots.push(Some(attempt));
                    empty_records.push(None);
                }
                missing => {
                    if let Some(records) = &missing {
                        records.verify_unpublished_preimage()?;
                    }
                    ensure(
                        now[index] == source_plan.targets[index].before,
                        "CURRENT target changed before its original durable PREIMAGE existed",
                    )?;
                    slots.push(None);
                    empty_records.push(missing);
                }
            }
        }
        // The first producer does not write any target before all five
        // preimages exist. If creation was interrupted, completing that set is
        // permitted only when EVERY target is still its exact initial snapshot
        // and no prior application/uncertain record exists.
        if slots.iter().any(Option::is_none) {
            ensure(
                now.iter()
                    .zip(&source_plan.targets)
                    .all(|(actual, t)| *actual == t.before),
                "CURRENT incomplete preimage set cannot coexist with a target mutation",
            )?;
            for attempt in slots.iter().flatten() {
                ensure(
                    !attempt.records.exists("APPLIED.json")?
                        && !attempt.records.exists("UNCERTAIN.json")?
                        && !attempt.records.exists("RESTORE-INTENT.json")?,
                    "CURRENT incomplete preimage set already contains a mutation or restoration record",
                )?;
            }
            for index in 0..5 {
                if slots[index].is_some() {
                    continue;
                }
                owner.guard()?;
                sources.revalidate_custody()?;
                seal.full_readback()?;
                no_boot_intent(owner.work())?;
                for (i, file) in targets.iter().enumerate() {
                    ensure(
                        named(i, file)? == source_plan.targets[i].before,
                        "CURRENT initial snapshot changed before its missing original PREIMAGE was completed",
                    )?;
                }
                let records = match empty_records[index].take() {
                    Some(records) => records,
                    None => {
                        let path = directory.join(format!("{index:06}"));
                        files::private_dir(&path)?;
                        Records::open(&path)?
                    }
                };
                records.verify_unpublished_preimage()?;
                let attempt = DurableAttempt::prepare(
                    records,
                    targets[index].try_clone()?,
                    candidate,
                    &source,
                    index as u32,
                    Path::new(contract::PATHS[index]),
                    &source_plan.targets[index].desired,
                    contract::ATTRIBUTE,
                )?;
                verify_attempt(&attempt, &source_plan, &source, index)?;
                ensure(
                    attempt.preimage.before == source_plan.targets[index].before,
                    "CURRENT completed PREIMAGE recaptured a different initial inode",
                )?;
                slots[index] = Some(attempt);
            }
        }
        let attempts = slots
            .into_iter()
            .map(|a| a.ok_or_else(|| "CURRENT original five PREIMAGE set is incomplete".into()))
            .collect::<Result<Vec<_>>>()?;
        // Re-run only the unchanged normal readonly matcher against the OLD
        // plan's fixed paths/types. This does not derive an initial snapshot
        // from current state and does not replace the original lookup record.
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let verification = directory.join(format!("REOPEN-VERIFY-{}-{stamp}", std::process::id()));
        files::private_dir(&verification)?;
        let entries = source_plan
            .targets
            .iter()
            .map(|target| {
                Ok(scope::Entry {
                    path: target.path.clone(),
                    snapshot: target.before.clone(),
                    matcher_type: scope::matcher_type(target.before.identity.mode)?.into(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let (desired, fresh_lookup) = sources.lookup_entries(&entries, &verification)?;
        ensure(
            desired.len() == 5
                && desired
                    .iter()
                    .zip(&source_plan.targets)
                    .all(|(a, t)| *a == t.desired),
            "CURRENT resumed labels disagree with the same actual complete normal matcher source",
        )?;
        let lookup_guards = vec![old_lookup, Arc::new(PlanSeal::open(&fresh_lookup)?)];
        let mut completed = vec![None; 5];
        let mut completed_guards = vec![None; 5];
        let mut classification = Vec::with_capacity(5);
        for (index, attempt) in attempts.iter().enumerate() {
            verify_attempt(attempt, &source_plan, &source, index)?;
            let (current, changed) = attempt.classify(false)?;
            ensure(
                named(index, &attempt.recovery)? == current,
                "CURRENT recovery lost its original target name/generation",
            )?;
            let recorded = attempt.records.exists("APPLIED.json")?;
            if recorded {
                let core = attempt.readback_uncommitted()?;
                let pin = attempt
                    .application_record(&core)?
                    .ok_or("CURRENT actual APPLIED disappeared")?;
                completed_guards[index] = Some(Arc::new(PlanSeal::open(&pin)?));
                completed[index] = Some(pin);
            }
            classification.push((recorded, changed));
        }
        let (_, pending) = resume_prefix(&classification)?;
        // All five source records and original names are now verified. The one
        // interrupted target syscall may already have produced its exact
        // desired label. Complete syncfs/APPLIED via the SAME original core;
        // do not issue another label write or claim the earlier writer returned.
        if let Some(index) = pending {
            owner.guard()?;
            sources.revalidate_custody()?;
            seal.full_readback()?;
            no_boot_intent(owner.work())?;
            let core = attempts[index].readback_uncommitted()?;
            let mut actual = DurableAttempt::complete_applications(
                &[&attempts[index]],
                std::slice::from_ref(&core),
            )?;
            let pin = actual
                .pop()
                .ok_or("CURRENT actual interrupted APPLIED completion absent")?;
            completed_guards[index] = Some(Arc::new(PlanSeal::open(&pin)?));
            completed[index] = Some(pin);
        }
        let mut value = Self {
            plan: source_plan,
            seal,
            attempts,
            body_guard,
            lookup_guards,
            completed,
            completed_guards,
            result: None,
        };
        value.revalidate()?;
        let result_path = directory.join("RESULT.json");
        match std::fs::symlink_metadata(&result_path) {
            Ok(_) => {
                ensure(
                    value.completed.iter().all(Option::is_some),
                    "CURRENT completed migration record precedes an actual target application",
                )?;
                let pin = files::pin_file(&result_path)?;
                let saved = Arc::new(PlanSeal::open(&pin)?);
                let raw = super::super::super::root_pin(&pin, 4 * 1024 * 1024)?;
                ensure(
                    serde_json::from_slice::<Value>(&raw)? == value.result_value()?,
                    "CURRENT existing final migration result differs from every actual original step",
                )?;
                value.result = Some(saved);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let effects = value.completed_derivations()?;
        let evidence = plan::save(
            &verification.join("SOURCE-READBACK.json"),
            &json!({
            "schema":"droidloom.normal-working-current-label-reopen.v1",
            "candidate_id":candidate,"source_plan":value.seal.pin,
            "original_lookup":value.plan.normal_lookup,
            "actual_readonly_lookup":fresh_lookup,"all_five_original_preimages_validated":true,
            "completed_prefix":value.completed_count()?,"interrupted_applied_completed":pending,
            "existing_complete_result":value.result.as_ref().map(|p|&p.pin),
            "target_label_syscalls_issued":0,"private_image_descriptors_touched":false,
            "previous_writer_return_value_invented":false,"production_ready":false}),
        )?;
        value
            .lookup_guards
            .push(Arc::new(PlanSeal::open(&evidence)?));
        value.revalidate()?;
        sources.revalidate()?;
        owner.guard()?;
        no_boot_intent(owner.work())?;
        Ok((value, effects))
    }
    pub(crate) fn completed_count(&self) -> Result<usize> {
        self.revalidate()?;
        let prefix = self.completed.iter().take_while(|p| p.is_some()).count();
        ensure(
            self.completed[prefix..].iter().all(Option::is_none),
            "CURRENT actual completion stopped outside its fixed prefix",
        )?;
        Ok(prefix)
    }
    fn completed_derivations(&self) -> Result<Vec<WorkingCurrentLabelDerivation>> {
        self.revalidate()?;
        self.completed
            .iter()
            .enumerate()
            .filter_map(|(i, p)| p.as_ref().map(|p| (i, p)))
            .map(|(index, pin)| {
                let attempt = &self.attempts[index];
                let core = attempt.readback_uncommitted()?;
                let effect = WorkingCurrentLabelDerivation {
                    index,
                    candidate_id: self.plan.candidate_id.clone(),
                    plan: self.seal.clone(),
                    preimage: attempt.pin.clone(),
                    applied: pin.clone(),
                    core,
                };
                effect.revalidate()?;
                Ok(effect)
            })
            .collect()
    }
    fn result_value(&self) -> Result<Value> {
        ensure(
            self.completed.iter().all(Option::is_some),
            "CURRENT final source projection requires all actual complete applications",
        )?;
        let mut rows = Vec::new();
        for (index, attempt) in self.attempts.iter().enumerate() {
            let after = named(index, &attempt.recovery)?;
            node(index, &after)?.validate(index)?;
            rows.push(json!({"index":index,"path":contract::PATHS[index],
                "preimage":attempt.pin,"applied":self.completed[index],
                "before":attempt.preimage.before,"after":after,
                "post":node(index,&after)?,"same_inode_and_generation":true,
                "only_label_and_ctime_changed":true}));
        }
        Ok(
            json!({"schema":"droidloom.normal-working-current-labels.v1",
            "candidate_id":self.plan.candidate_id,"source_plan":self.seal.pin,
            "normal_sources":self.plan.normal_sources,"normal_lookup":self.plan.normal_lookup,
            "current_cold_preimage":self.plan.current_body,"targets":rows,
            "persistent_normal_layout":true,"original_root_scope_changed":false,
            "private_image_descriptors_touched":false,"runtime_relabel_authorized":false,
            "production_ready":false}),
        )
    }

    fn owner(
        &self,
        owner: &PreparedWorkingCopyObservation,
        sources: &OriginalLabelSources,
    ) -> Result<()> {
        owner.guard()?;
        sources.revalidate_custody()?;
        ensure(
            owner.work() == self.plan.work
                && same_pin(sources.source_pin(), &self.plan.normal_sources),
            "CURRENT label operation lost its actual prepared owner or normal source",
        )?;
        verify_targets(&self.plan)?;
        self.seal.full_readback()
    }
    pub(crate) fn source_plan(&self) -> &FilePin {
        &self.seal.pin
    }
    pub(crate) fn revalidate(&self) -> Result<()> {
        verify_targets(&self.plan)?;
        self.seal.full_readback()?;
        self.body_guard.full_readback()?;
        ensure(
            same_pin(&self.body_guard.pin, &self.plan.current_body)
                && !self.lookup_guards.is_empty()
                && same_pin(&self.lookup_guards[0].pin, &self.plan.normal_lookup),
            "CURRENT original body and normal lookup source guards differ",
        )?;
        for lookup in &self.lookup_guards {
            lookup.full_readback()?;
        }
        ensure(
            self.attempts.len() == 5
                && self.completed.len() == 5
                && self.completed_guards.len() == 5,
            "CURRENT label recovery custody is incomplete",
        )?;
        for (index, attempt) in self.attempts.iter().enumerate() {
            attempt.validate_intent()?;
            ensure(
                attempt.preimage.candidate_id == self.plan.candidate_id
                    && same_pin(&attempt.preimage.source_plan, &self.seal.pin)
                    && attempt.preimage.ordinal == index as u32
                    && attempt.preimage.logical_path == self.plan.targets[index].path
                    && attempt.preimage.before == self.plan.targets[index].before
                    && attempt.preimage.desired == self.plan.targets[index].desired
                    && attempt.preimage.attribute == contract::ATTRIBUTE
                    && !attempt.restored_intent()?,
                "CURRENT durable preimage is outside this exact migration plan",
            )?;
            match &self.completed[index] {
                Some(pin) => {
                    self.completed_guards[index]
                        .as_ref()
                        .ok_or("CURRENT actual APPLIED guard absent")?
                        .full_readback()?;
                    let core = attempt.readback_uncommitted()?;
                    ensure(
                        attempt
                            .application_record(&core)?
                            .is_some_and(|actual| same_pin(&actual, pin))
                            && named(index, &attempt.recovery)? == core.after,
                        "CURRENT completed step lost its actual full application and named inode",
                    )?;
                }
                None => ensure(
                    named(index, &attempt.recovery)? == attempt.preimage.before,
                    "CURRENT unpublished step changed before its actual syscall",
                )?,
            }
        }
        if let Some(result) = &self.result {
            result.full_readback()?;
        }
        Ok(())
    }
    pub(crate) fn revalidate_custody(&self) -> Result<()> {
        self.seal.revalidate()?;
        self.body_guard.revalidate()?;
        for lookup in &self.lookup_guards {
            lookup.revalidate()?;
        }
        ensure(
            self.attempts.len() == 5
                && self.completed.iter().all(Option::is_some)
                && self.result.is_some(),
            "CURRENT persistent layout requires all completed fixed targets",
        )?;
        for (index, attempt) in self.attempts.iter().enumerate() {
            attempt.records.revalidate()?;
            let identity = fs::identity(&rustix::fs::statat(
                &attempt.records.held,
                "PREIMAGE.json",
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )?);
            ensure(
                identity == attempt.intent_identity && fs::stat(&attempt.intent)? == identity,
                "CURRENT retained PREIMAGE metadata changed during the cold custody window",
            )?;
            let applied = self.completed[index]
                .as_ref()
                .ok_or("CURRENT completed application missing")?;
            let held = self.completed_guards[index]
                .as_ref()
                .ok_or("CURRENT actual APPLIED guard absent")?;
            ensure(
                same_pin(&held.pin, applied),
                "CURRENT APPLIED guard belongs to another record",
            )?;
            held.revalidate()?;
        }
        self.result
            .as_ref()
            .ok_or("CURRENT completed source result absent")?
            .revalidate()
    }
    pub(crate) fn apply_step(
        &mut self,
        owner: &PreparedWorkingCopyObservation,
        sources: &OriginalLabelSources,
        index: usize,
    ) -> Result<WorkingCurrentLabelDerivation> {
        self.owner(owner, sources)?;
        ensure(
            index < 5
                && self.result.is_none()
                && self.completed[..index].iter().all(Option::is_some)
                && self.completed[index..].iter().all(Option::is_none),
            "CURRENT label steps must retain their original fixed order",
        )?;
        self.revalidate()?;
        let attempt = &self.attempts[index];
        ensure(
            named(index, &attempt.recovery)? == attempt.preimage.before,
            "CURRENT target changed before its normal label syscall",
        )?;
        let core = attempt.apply_uncommitted()?;
        let mut pins =
            DurableAttempt::complete_applications(&[attempt], std::slice::from_ref(&core))?;
        let applied = pins
            .pop()
            .ok_or("CURRENT actual durable application absent")?;
        let effect = WorkingCurrentLabelDerivation {
            index,
            candidate_id: self.plan.candidate_id.clone(),
            plan: self.seal.clone(),
            preimage: attempt.pin.clone(),
            applied: applied.clone(),
            core,
        };
        effect.revalidate()?;
        self.completed_guards[index] = Some(Arc::new(PlanSeal::open(&applied)?));
        self.completed[index] = Some(applied);
        // Only normal owner/source guards are valid here: CurrentLayout must
        // consume the opaque effect before checking its old target snapshot.
        self.owner(owner, sources)?;
        effect.revalidate()?;
        Ok(effect)
    }
    pub(crate) fn complete(
        &mut self,
        owner: &PreparedWorkingCopyObservation,
        sources: &OriginalLabelSources,
    ) -> Result<FilePin> {
        self.owner(owner, sources)?;
        self.revalidate()?;
        ensure(
            self.completed.iter().all(Option::is_some),
            "CURRENT migration cannot publish an incomplete result",
        )?;
        if let Some(result) = &self.result {
            result.full_readback()?;
            sources.revalidate()?;
            self.revalidate()?;
            owner.guard()?;
            return Ok(result.pin.clone());
        }
        let result = plan::save(
            &self.plan.work.join("CURRENT-LABELS/RESULT.json"),
            &self.result_value()?,
        )?;
        self.result = Some(Arc::new(PlanSeal::open(&result)?));
        sources.revalidate()?;
        self.revalidate()?;
        owner.guard()?;
        Ok(result)
    }
    pub(crate) fn nodes(&self) -> Result<Vec<contract::Node>> {
        ensure(
            self.result.is_some(),
            "CURRENT post metadata requires actual completed migration",
        )?;
        self.revalidate()?;
        self.attempts
            .iter()
            .enumerate()
            .map(|(i, a)| node(i, &named(i, &a.recovery)?))
            .collect()
    }
    /// Reconcile and undo only the still-live normal producer's own original
    /// five attempts. This does not accept a runtime CAS successor or crossboot.
    pub(crate) fn restore_owned(
        &mut self,
        owner: &WorkingCurrentColdOwner<'_>,
        sources: &OriginalLabelSources,
    ) -> Result<WorkingCurrentLabelRollback> {
        self.restore_owner(owner, sources)?;
        self.seal.full_readback()?;
        self.body_guard.full_readback()?;
        for lookup in &self.lookup_guards {
            lookup.full_readback()?;
        }
        ensure(
            self.attempts.len() == 5,
            "CURRENT label inverse requires all original recovery handles",
        )?;
        // Every target must still be the fixed original inode/generation. The
        // unchanged core admits only the initial or this plan's desired label,
        // including one actual syscall whose APPLIED write failed.
        for (i, attempt) in self.attempts.iter().enumerate() {
            attempt.validate_intent()?;
            ensure(
                attempt.preimage.before == self.plan.targets[i].before
                    && attempt.preimage.desired == self.plan.targets[i].desired
                    && same_pin(&attempt.preimage.source_plan, &self.seal.pin),
                "CURRENT label inverse source differs",
            )?;
            let (actual, _) = attempt.classify(attempt.restored_intent()?)?;
            ensure(
                named(i, &attempt.recovery)? == actual,
                "CURRENT inverse target name changed",
            )?;
        }
        let mut after: Vec<Option<Snapshot>> = vec![None; 5];
        let mut records = Vec::new();
        for i in (0..5).rev() {
            self.restore_owner(owner, sources)?;
            let attempt = &self.attempts[i];
            let actual = attempt.restore()?;
            ensure(
                named(i, &attempt.recovery)? == actual,
                "CURRENT label inverse lost its exact original name",
            )?;
            let pin = files::pin_file(&attempt.records.path.join("RESTORED.json"))?;
            records.push(json!({"index":i,"restored":pin,"actual_after":actual}));
            after[i] = Some(actual);
        }
        let after = after
            .into_iter()
            .map(|a| a.ok_or_else(|| "CURRENT inverse omitted a target".into()))
            .collect::<Result<Vec<_>>>()?;
        let result = super::current_metadata::publish_exact(
            &Records::open(&self.plan.work.join("CURRENT-LABELS"))?,
            "ROLLED-BACK.json",
            &json!({
            "schema":"droidloom.normal-working-current-labels-rolled-back.v1",
            "candidate_id":self.plan.candidate_id,"source_plan":self.seal.pin,
            "normal_sources":self.plan.normal_sources,"actual_reverse_order":records,
            "historical_ctime_restored":false,"runtime_cas_accepted":false,"production_ready":false}),
        )?;
        let proof = WorkingCurrentLabelRollback {
            candidate: self.plan.candidate_id.clone(),
            normal_sources: self.plan.normal_sources.clone(),
            seal: self.seal.clone(),
            result: Arc::new(PlanSeal::open(&result)?),
            targets: self
                .attempts
                .iter()
                .map(|a| a.recovery.try_clone().map_err(Into::into))
                .collect::<Result<_>>()?,
            before: self.plan.targets.iter().map(|t| t.before.clone()).collect(),
            after,
        };
        self.restore_owner(owner, sources)?;
        Ok(proof)
    }
    pub(crate) fn inverse_current(&self) -> Result<Vec<Snapshot>> {
        self.seal.full_readback()?;
        self.body_guard.full_readback()?;
        for lookup in &self.lookup_guards {
            lookup.full_readback()?;
        }
        for record in self.completed_guards.iter().flatten() {
            record.full_readback()?;
        }
        if let Some(record) = &self.result {
            record.full_readback()?;
        }
        ensure(
            self.attempts.len() == 5,
            "CURRENT inverse omitted a fixed held target",
        )?;
        self.attempts
            .iter()
            .enumerate()
            .map(|(i, attempt)| {
                attempt.validate_intent()?;
                ensure(
                    attempt.preimage.before == self.plan.targets[i].before
                        && attempt.preimage.desired == self.plan.targets[i].desired
                        && same_pin(&attempt.preimage.source_plan, &self.seal.pin),
                    "CURRENT label inverse observation has another actual source",
                )?;
                let (actual, _) = attempt.classify(attempt.restored_intent()?)?;
                ensure(
                    named(i, &attempt.recovery)? == actual,
                    "CURRENT label inverse name changed",
                )?;
                Ok(actual)
            })
            .collect()
    }
    pub(crate) fn inverse_states(&self) -> Result<Vec<(Identity, BTreeMap<String, String>)>> {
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
    fn restore_owner(
        &self,
        owner: &WorkingCurrentColdOwner<'_>,
        sources: &OriginalLabelSources,
    ) -> Result<()> {
        owner.guard()?;
        sources.revalidate_custody()?;
        ensure(
            owner.work() == self.plan.work
                && same_pin(sources.source_pin(), &self.plan.normal_sources),
            "CURRENT label inverse lost its actual original pair owner or normal source",
        )
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    #[test]
    fn current_resume_requires_all_five_original_targets() {
        assert!(resume_prefix(&[]).is_err());
        assert!(resume_prefix(&[(false, false); 4]).is_err());
        assert!(resume_prefix(&[(false, false); 6]).is_err());
    }
    #[test]
    fn current_resume_accepts_only_the_one_actual_syscall_window() {
        assert_eq!(
            resume_prefix(&[
                (true, true),
                (true, false),
                (false, true),
                (false, false),
                (false, false)
            ])
            .unwrap(),
            (2, Some(2))
        );
        assert!(
            resume_prefix(&[
                (true, true),
                (false, false),
                (false, true),
                (false, false),
                (false, false)
            ])
            .is_err()
        );
        assert!(
            resume_prefix(&[
                (true, true),
                (false, true),
                (false, true),
                (false, false),
                (false, false)
            ])
            .is_err()
        );
    }
    #[test]
    fn current_resume_rejects_a_completed_record_after_an_uncompleted_predecessor() {
        assert!(
            resume_prefix(&[
                (true, false),
                (false, false),
                (true, false),
                (false, false),
                (false, false)
            ])
            .is_err()
        );
        assert!(
            resume_prefix(&[
                (false, true),
                (true, true),
                (false, false),
                (false, false),
                (false, false)
            ])
            .is_err()
        );
    }
    #[test]
    fn current_resume_preserves_noop_and_already_completed_prefixes() {
        assert_eq!(resume_prefix(&[(false, false); 5]).unwrap(), (0, None));
        assert_eq!(resume_prefix(&[(true, false); 5]).unwrap(), (5, None));
        assert_eq!(
            resume_prefix(&[
                (true, false),
                (true, true),
                (false, false),
                (false, false),
                (false, false)
            ])
            .unwrap(),
            (2, None)
        );
    }
}
