//! Normal cold preparation of the one fixed CURRENT publication directory.
//! Only WorkingQualificationMaterials, after its real original-owner admission,
//! calls this writer. Runtime clients compare the layout and cannot mutate it.
use super::super::configurations::attrs as all_attributes;
use super::{PreparedWorkingCopyObservation, SealedInput};
use crate::cold_original_qualification::WorkingCurrentColdOwner;
use crate::{
    Result,
    boot_files::{self as files, FilePin},
    cold_original_data::labels::{
        OriginalLabelSources, WorkingCurrentLabelDerivation, WorkingCurrentLabelMigration,
        WorkingCurrentLabelRollback, WorkingCurrentMetadata, WorkingCurrentMetadataDerivation,
        WorkingLabelBatch,
    },
    cold_working_recovery::contract::current_publication as publication,
    ensure, fs,
    model::Identity,
};
use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags, XattrFlags};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs::File, os::unix::fs::FileExt, path::Path};
#[allow(dead_code)]
#[path = "../../../packaging/ubuntu/production/native_current_layout.rs"]
mod layout;
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);
const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);
fn open_dir(parent: Option<&File>, name: &str) -> Result<File> {
    Ok(File::from(match parent {
        Some(parent) => rustix::fs::openat(parent, name, DIR_FLAGS, Mode::empty())?,
        None => rustix::fs::open(name, DIR_FLAGS, Mode::empty())?,
    }))
}
fn f9(s: &Identity) -> Result<[u64; 9]> {
    fn ns(s: i64, n: i64) -> Result<u64> {
        Ok(u64::try_from(
            i128::from(s) * 1_000_000_000 + i128::from(n),
        )?)
    }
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
fn same_directory(a: &Identity, b: &Identity) -> bool {
    (a.dev, a.ino, a.mode, a.uid, a.gid, a.nlink) == (b.dev, b.ino, b.mode, b.uid, b.gid, b.nlink)
}
fn same_except_mode_time(a: &Identity, b: &Identity) -> bool {
    (
        a.dev,
        a.ino,
        a.uid,
        a.gid,
        a.nlink,
        a.size,
        a.mtime_sec,
        a.mtime_nsec,
    ) == (
        b.dev,
        b.ino,
        b.uid,
        b.gid,
        b.nlink,
        b.size,
        b.mtime_sec,
        b.mtime_nsec,
    )
}
fn acl(attrs: &BTreeMap<String, String>, name: &str) -> Result<Option<Vec<u8>>> {
    attrs
        .get(name)
        .map(hex::decode)
        .transpose()
        .map_err(Into::into)
}
fn exact_final(file: &File) -> Result<()> {
    let before = fs::stat(file)?;
    let attrs = all_attributes(file)?;
    let access = acl(&attrs, layout::ACCESS_XATTR)?.ok_or("CURRENT access ACL absent")?;
    ensure(
        layout::working_directory(
            before.mode,
            before.uid,
            before.gid,
            &access,
            !attrs.contains_key(layout::DEFAULT_XATTR),
        ) && fs::stat(file)? == before,
        "exact normal CURRENT directory layout changed",
    )
}
fn protect_work(file: &File) -> Result<()> {
    let before = fs::stat(file)?;
    let attrs = all_attributes(file)?;
    ensure(
        before.uid == 1000
            && before.gid == 1000
            && matches!(before.mode, 0o040755 | 0o040775)
            && !attrs.contains_key(layout::ACCESS_XATTR)
            && !attrs.contains_key(layout::DEFAULT_XATTR),
        "fixed work directory preimage differs",
    )?;
    if before.mode == 0o040775 {
        rustix::fs::fchmod(file, Mode::from_raw_mode(layout::WORK_MODE))?;
        file.sync_all()?;
    }
    let after = fs::stat(file)?;
    ensure(
        same_except_mode_time(&before, &after)
            && after.mode == 0o040755
            && all_attributes(file)? == attrs,
        "work directory metadata migration differs",
    )
}
fn protect_lock_names(file: &File) -> Result<()> {
    let before = fs::stat(file)?;
    let attrs = all_attributes(file)?;
    let access = acl(&attrs, layout::ACCESS_XATTR)?.ok_or("original CURRENT ACL absent")?;
    ensure(
        layout::admitted_preimage(
            before.mode,
            before.uid,
            before.gid,
            &access,
            !attrs.contains_key(layout::DEFAULT_XATTR),
        ),
        "fixed CURRENT preimage owner/mode/ACL differs",
    )?;
    if before.mode == 0o040750 {
        // Sticky is installed while uid1000 still has read/search only.
        rustix::fs::fchmod(file, Mode::from_raw_mode(0o1750))?;
        file.sync_all()?;
    }
    let after = fs::stat(file)?;
    ensure(
        same_except_mode_time(&before, &after)
            && matches!(after.mode, 0o041750 | 0o041770)
            && all_attributes(file)? == attrs,
        "CURRENT sticky preparation differs",
    )
}
fn allow_fixed_publisher(file: &File) -> Result<()> {
    let before = fs::stat(file)?;
    let mut expected = all_attributes(file)?;
    let access = acl(&expected, layout::ACCESS_XATTR)?.ok_or("original CURRENT ACL absent")?;
    ensure(
        layout::admitted_preimage(
            before.mode,
            before.uid,
            before.gid,
            &access,
            !expected.contains_key(layout::DEFAULT_XATTR),
        ) && before.mode & 0o1000 != 0,
        "CURRENT lock names must already be sticky protected",
    )?;
    if before.mode == 0o041750 {
        rustix::fs::fsetxattr(
            file,
            layout::ACCESS_XATTR,
            &layout::ACCESS,
            XattrFlags::REPLACE,
        )?;
        file.sync_all()?;
    }
    expected.insert(layout::ACCESS_XATTR.to_owned(), hex::encode(layout::ACCESS));
    let after = fs::stat(file)?;
    ensure(
        same_except_mode_time(&before, &after) && all_attributes(file)? == expected,
        "CURRENT ACL migration changed other metadata",
    )?;
    exact_final(file)
}
struct Directory {
    file: File,
    identity: Identity,
    attrs: BTreeMap<String, String>,
}
impl Directory {
    fn capture(parent: Option<&File>, name: &str) -> Result<Self> {
        let file = open_dir(parent, name)?;
        let identity = fs::stat(&file)?;
        let attrs = all_attributes(&file)?;
        ensure(
            fs::stat(&file)? == identity,
            "directory changed while admitted",
        )?;
        Ok(Self {
            file,
            identity,
            attrs,
        })
    }
    fn refresh(&mut self, mode: u32, attrs: BTreeMap<String, String>) -> Result<()> {
        let after = fs::stat(&self.file)?;
        ensure(
            same_except_mode_time(&self.identity, &after)
                && after.mode == mode
                && all_attributes(&self.file)? == attrs,
            "normal directory update lost original inode",
        )?;
        self.identity = after;
        self.attrs = attrs;
        Ok(())
    }
}
struct CurrentLock {
    file: File,
    identity: Identity,
    attrs: BTreeMap<String, String>,
}
pub(super) struct CurrentPublicationLayout {
    directories: Vec<Directory>,
    locks: Vec<CurrentLock>,
    current: File,
    current_identity: Identity,
    current_body: Vec<u8>,
    current_sha256: String,
    current_attributes: BTreeMap<String, String>,
    cold_preimage: Option<SealedInput>,
    label_migration: Option<WorkingCurrentLabelMigration>,
    metadata: Option<WorkingCurrentMetadata>,
    restored: Option<SealedInput>,
    restoring: bool,
    label_inverse: Option<WorkingCurrentLabelRollback>,
    label_result: Option<SealedInput>,
    publication: Option<publication::Publication>,
    intent: Option<SealedInput>,
    result: Option<SealedInput>,
}
impl CurrentPublicationLayout {
    fn accept_metadata(
        &mut self,
        candidate: &str,
        effect: &WorkingCurrentMetadataDerivation,
    ) -> Result<()> {
        effect.revalidate()?;
        ensure(
            effect.candidate_id() == candidate
                && effect.index() < 2
                && serde_json::to_value(effect.source_plan())?
                    == serde_json::to_value(
                        self.metadata
                            .as_ref()
                            .ok_or("CURRENT metadata source absent")?
                            .source_plan(),
                    )?,
            "CURRENT metadata effect belongs to another actual transaction",
        )?;
        let row = &mut self.directories[effect.index() + 3];
        let before = effect.before_identity();
        let after = effect.after_identity();
        let attrs = effect.after_attributes();
        ensure(
            row.identity == *before
                && row.attrs == effect.before_attributes()
                && same_except_mode_time(before, after)
                && fs::stat(&row.file)? == *after
                && all_attributes(&row.file)? == attrs
                && fs::stat(&row.file)? == *after,
            "CURRENT metadata proof did not preserve this original held inode",
        )?;
        row.identity = after.clone();
        row.attrs = attrs;
        self.guard_files()?;
        effect.revalidate()
    }
    pub(super) fn restore_prepared(
        &mut self,
        owner: &PreparedWorkingCopyObservation,
        sources: &OriginalLabelSources,
    ) -> Result<FilePin> {
        let actual = owner.current_metadata_owner(None)?;
        self.restore_owned(&actual, sources)
    }
    pub(super) fn restore_owned(
        &mut self,
        owner: &WorkingCurrentColdOwner<'_>,
        sources: &OriginalLabelSources,
    ) -> Result<FilePin> {
        owner.guard()?;
        sources.revalidate_custody()?;
        if let Some(restored) = &self.restored {
            self.guard_files()?;
            restored.revalidate()?;
            return Ok(restored.pin().clone());
        }
        self.restoring = true;
        let outcome = self.restore_inner(owner, sources);
        // Even an APPLIED/fsync/aggregate-record error keeps a precise actual
        // checkpoint of only this factory's one attempted syscall. This permits
        // the reverse dispatcher to re-enter its actual original pair owner;
        // no ordinary forward/publication gate accepts a restoring layout.
        let reconciled = self.reconcile_inverse_custody();
        match (outcome, reconciled) {
            (Ok(pin), Ok(())) => Ok(pin),
            (Err(error), Ok(())) => Err(error),
            (result, Err(error)) => Err(format!(
                "CURRENT inverse custody unresolved: {error}; outcome: {result:?}"
            )
            .into()),
        }
    }
    fn restore_inner(
        &mut self,
        owner: &WorkingCurrentColdOwner<'_>,
        sources: &OriginalLabelSources,
    ) -> Result<FilePin> {
        if self.label_inverse.is_none() {
            if let Some(labels) = &mut self.label_migration {
                self.label_inverse = Some(labels.restore_owned(owner, sources)?);
            }
        }
        let metadata_inverse = if let Some(metadata) = &mut self.metadata {
            Some(metadata.restore_owned(owner, sources, self.label_inverse.as_ref())?)
        } else {
            None
        };
        self.reconcile_inverse_custody()?;
        self.guard_files()?;
        owner.guard()?;
        sources.revalidate_custody()?;
        let value = json!({
            "schema":"droidloom.normal-current-layout-restored.v1","intent":self.intent.as_ref().map(|p|p.pin()),
            "normal_sources":sources.source_pin(),"actual_label_inverse":self.label_inverse.as_ref().map(|p|p.report()),
            "actual_metadata_inverse":metadata_inverse,"actual_after":self.comparison()?,
            "current_original_bytes_retained":true,"original_lock_inodes_retained":true,
            "historical_ctime_restored":false,"production_ready":false});
        let path = owner.work().join("CURRENT-LAYOUT-RESTORED.json");
        let record = match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => super::save(&path, &value)?,
            Err(e) => return Err(e.into()),
            Ok(_) => {
                let mut bytes = serde_json::to_vec_pretty(&value)?;
                bytes.push(b'\n');
                let pin = FilePin {
                    path: path.clone(),
                    bytes: bytes.len() as u64,
                    sha256: fs::digest(&bytes),
                };
                let actual = SealedInput::open(&pin)?;
                actual.revalidate()?;
                let held = File::from(rustix::fs::openat2(
                    rustix::fs::CWD,
                    &path,
                    FILE_FLAGS,
                    Mode::empty(),
                    rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
                )?);
                held.sync_all()?;
                File::open(owner.work())?.sync_all()?;
                actual.revalidate()?;
                pin
            }
        };
        self.restored = Some(SealedInput::open(&record)?);
        self.guard_files()?;
        Ok(record)
    }
    fn inverse_states(&self) -> Result<Option<Vec<(Identity, BTreeMap<String, String>)>>> {
        ensure(
            self.restoring,
            "CURRENT inverse observation has no actual started factory",
        )?;
        if let Some(proof) = &self.label_inverse {
            proof.revalidate_custody()?;
        }
        if let Some(metadata) = self.metadata.as_ref().filter(|m| m.restoration_started()) {
            return Ok(Some(metadata.inverse_states()?));
        }
        if let Some(labels) = &self.label_migration {
            return Ok(Some(labels.inverse_states()?));
        }
        self.metadata
            .as_ref()
            .map(WorkingCurrentMetadata::inverse_states)
            .transpose()
    }
    fn reconcile_inverse_custody(&mut self) -> Result<()> {
        if let Some(states) = self.inverse_states()? {
            ensure(
                states.len() == 5,
                "CURRENT inverse observation omitted an original target",
            )?;
            for (i, (identity, attrs)) in states.into_iter().enumerate() {
                let (file, prior, prior_attrs) = match i {
                    0 | 1 => {
                        let row = &mut self.directories[i + 3];
                        (&row.file, &mut row.identity, &mut row.attrs)
                    }
                    2 => (
                        &self.current,
                        &mut self.current_identity,
                        &mut self.current_attributes,
                    ),
                    3 | 4 => {
                        let row = &mut self.locks[i - 3];
                        (&row.file, &mut row.identity, &mut row.attrs)
                    }
                    _ => unreachable!(),
                };
                ensure(
                    (identity.dev, identity.ino) == (prior.dev, prior.ino)
                        && fs::stat(file)? == identity
                        && all_attributes(file)? == attrs
                        && fs::stat(file)? == identity,
                    "CURRENT inverse observation is not this continuously held original inode",
                )?;
                *prior = identity;
                *prior_attrs = attrs;
            }
        }
        self.guard_files()
    }
    fn restoration_custody(&self) -> Result<()> {
        self.guard_files()?;
        if let Some(states) = self.inverse_states()? {
            for (i, (identity, attrs)) in states.iter().enumerate() {
                let (actual, actual_attrs) = match i {
                    0 | 1 => (
                        &self.directories[i + 3].identity,
                        &self.directories[i + 3].attrs,
                    ),
                    2 => (&self.current_identity, &self.current_attributes),
                    3 | 4 => (&self.locks[i - 3].identity, &self.locks[i - 3].attrs),
                    _ => unreachable!(),
                };
                ensure(
                    actual == identity && actual_attrs == attrs,
                    "CURRENT inverse held checkpoint differs",
                )?;
            }
        }
        self.intent
            .as_ref()
            .ok_or("CURRENT original layout intent absent")?
            .revalidate()?;
        self.cold_preimage
            .as_ref()
            .ok_or("CURRENT original whole-body preimage absent")?
            .revalidate()?;
        if let Some(record) = &self.restored {
            record.revalidate()?;
        }
        Ok(())
    }
    fn capture() -> Result<Self> {
        ensure(
            rustix::process::getuid().as_raw() == 0
                && rustix::process::geteuid().as_raw() == 0
                && rustix::process::getgid().as_raw() == 0
                && rustix::process::getegid().as_raw() == 0,
            "normal original root producer required",
        )?;
        let mut directories: Vec<Directory> = Vec::new();
        for (index, name) in layout::PARENTS.iter().enumerate() {
            let row = Directory::capture(directories.last().map(|r| &r.file), name)?;
            let p = &row.identity;
            ensure(
                p.mode & 0o170000 == 0o040000 && p.nlink >= 2,
                "ordinary fixed ancestor required",
            )?;
            match index {
                0 | 1 => ensure(
                    p.uid == 0 && p.gid == 0 && p.mode & 0o022 == 0,
                    "original root/home protection differs",
                )?,
                2 => ensure(
                    p.uid == 1000 && p.gid == 1000 && p.mode & 0o022 == 0,
                    "original user home protection differs",
                )?,
                3 => ensure(
                    p.uid == 1000
                        && p.gid == 1000
                        && matches!(p.mode, 0o040755 | 0o040775)
                        && !row.attrs.contains_key(layout::ACCESS_XATTR)
                        && !row.attrs.contains_key(layout::DEFAULT_XATTR),
                    "source-fixed work preimage required",
                )?,
                4 => {
                    let access =
                        acl(&row.attrs, layout::ACCESS_XATTR)?.ok_or("CURRENT ACL absent")?;
                    ensure(
                        layout::admitted_preimage(
                            p.mode,
                            p.uid,
                            p.gid,
                            &access,
                            !row.attrs.contains_key(layout::DEFAULT_XATTR),
                        ),
                        "source-fixed CURRENT preimage required",
                    )?;
                }
                _ => unreachable!(),
            }
            directories.push(row);
        }
        let directory = &directories[4].file;
        let mut locks = Vec::new();
        for (index, (_, expected)) in layout::LOCKS.iter().enumerate() {
            let file = File::from(rustix::fs::openat(
                directory,
                layout::LOCK_NAMES[index],
                FILE_FLAGS,
                Mode::empty(),
            )?);
            ensure(
                f9(&fs::stat(&file)?)?[..8] == expected[..8] && file.read_at(&mut [0; 1], 0)? == 0,
                "original source lock inode/body differs",
            )?;
            rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive)?;
            let identity = fs::stat(&file)?;
            let attrs = all_attributes(&file)?;
            ensure(
                f9(&identity)?[..8] == expected[..8] && fs::stat(&file)? == identity,
                "original CURRENT lock changed while full attributes were captured",
            )?;
            locks.push(CurrentLock {
                file,
                identity,
                attrs,
            });
        }
        let current = File::from(rustix::fs::openat(
            directory,
            layout::CURRENT_NAME,
            FILE_FLAGS,
            Mode::empty(),
        )?);
        let current_identity = fs::stat(&current)?;
        ensure(
            current_identity.mode == 0o100600
                && current_identity.uid == 1000
                && current_identity.gid == 1000
                && current_identity.nlink == 1
                && current_identity.size > 0
                && current_identity.size <= layout::CURRENT_LIMIT,
            "original CURRENT exact owner/mode/length differs",
        )?;
        let mut current_body = vec![0; current_identity.size as usize];
        current.read_exact_at(&mut current_body, 0)?;
        let current_sha256 = fs::digest(&current_body);
        let current_attributes = all_attributes(&current)?;
        ensure(
            fs::stat(&current)? == current_identity,
            "CURRENT changed while full preimage attributes were captured",
        )?;
        let value = Self {
            directories,
            locks,
            current,
            current_identity,
            current_body,
            current_sha256,
            current_attributes,
            cold_preimage: None,
            label_migration: None,
            label_result: None,
            publication: None,
            metadata: None,
            restored: None,
            restoring: false,
            label_inverse: None,
            intent: None,
            result: None,
        };
        value.guard_files()?;
        Ok(value)
    }
    fn guard_files(&self) -> Result<()> {
        self.guard_files_inner(true)
    }
    fn guard_files_inner(&self, whole_bytes: bool) -> Result<()> {
        ensure(
            self.directories.len() == 5 && self.locks.len() == 2,
            "full layout custody required",
        )?;
        for (index, row) in self.directories.iter().enumerate() {
            let named = if index == 0 {
                rustix::fs::statat(rustix::fs::CWD, "/", AtFlags::SYMLINK_NOFOLLOW)?
            } else {
                rustix::fs::statat(
                    &self.directories[index - 1].file,
                    layout::PARENTS[index],
                    AtFlags::SYMLINK_NOFOLLOW,
                )?
            };
            let actual = fs::stat(&row.file)?;
            ensure(
                actual == fs::identity(&named)
                    && (if index >= 3 {
                        actual == row.identity
                    } else {
                        same_directory(&actual, &row.identity)
                    })
                    && all_attributes(&row.file)? == row.attrs
                    && fs::stat(&row.file)? == actual,
                "original layout directory custody changed",
            )?;
        }
        let directory = &self.directories[4].file;
        for (index, lock) in self.locks.iter().enumerate() {
            let file = &lock.file;
            let expected = f9(&lock.identity)?;
            let named = fs::identity(&rustix::fs::statat(
                directory,
                layout::LOCK_NAMES[index],
                AtFlags::SYMLINK_NOFOLLOW,
            )?);
            ensure(
                f9(&fs::stat(file)?)? == expected
                    && f9(&named)? == expected
                    && file.read_at(&mut [0; 1], 0)? == 0
                    && all_attributes(file)? == lock.attrs
                    && fs::stat(file)? == lock.identity,
                "held/named original lock or its complete attributes changed",
            )?;
            // Same OFD only; no new name open and no explicit unlock.
            rustix::fs::flock(file, FlockOperation::NonBlockingLockExclusive)?;
        }
        let named = fs::identity(&rustix::fs::statat(
            directory,
            layout::CURRENT_NAME,
            AtFlags::SYMLINK_NOFOLLOW,
        )?);
        ensure(
            named == self.current_identity
                && fs::stat(&self.current)? == self.current_identity
                && all_attributes(&self.current)? == self.current_attributes
                && fs::stat(&self.current)? == self.current_identity,
            "CURRENT held/named full identity or attributes changed",
        )?;
        if whole_bytes {
            let mut bytes = vec![0; self.current_identity.size as usize];
            self.current.read_exact_at(&mut bytes, 0)?;
            ensure(
                bytes == self.current_body
                    && self.current.read_at(&mut [0; 1], bytes.len() as u64)? == 0
                    && fs::stat(&self.current)? == self.current_identity,
                "CURRENT complete original bytes changed",
            )?;
        }
        Ok(())
    }
    pub(super) fn prepare(
        owner: &PreparedWorkingCopyObservation,
        sources: &OriginalLabelSources,
        candidate: &str,
        work: &Path,
    ) -> Result<Self> {
        owner.guard()?;
        ensure(
            work == owner.work(),
            "layout preparation requires the normal owned work directory",
        )?;
        let mut value = Self::capture()?;
        owner.guard()?;
        let before = value.comparison()?;
        let intent = super::save(
            &work.join("CURRENT-LAYOUT-INTENT.json"),
            &json!({
                "schema":"droidloom.normal-current-layout-intent.v1",
                "candidate_id":candidate,"normal_sources":sources.source_pin(),
                "before":before,"work_mode":layout::WORK_MODE,"directory_mode":layout::DIRECTORY_MODE,
                "access_acl":hex::encode(layout::ACCESS),"default_acl":"absent",
                "root_lock_names_retained":true,"current_replacement_authorized":false
            }),
        )?;
        value.intent = Some(SealedInput::open(&intent)?);
        value.guard_files()?;
        sources.revalidate()?;
        let cold_path = work.join("CURRENT-COLD-PREIMAGE.json");
        files::write_new(&cold_path, &value.current_body, 0o400)?;
        File::open(&cold_path)?.sync_all()?;
        File::open(work)?.sync_all()?;
        let cold_pin = files::pin_file(&cold_path)?;
        ensure(
            cold_pin.bytes == value.current_identity.size
                && cold_pin.sha256 == value.current_sha256,
            "CURRENT cold preimage did not retain its whole original bytes",
        )?;
        value.cold_preimage = Some(SealedInput::open(&cold_pin)?);
        let mut step = "work-directory-mode";
        let result = (|| -> Result<()> {
            owner.guard()?;
            value.guard_files()?;
            let targets = [
                &value.directories[3].file,
                &value.directories[4].file,
                &value.current,
                &value.locks[0].file,
                &value.locks[1].file,
            ];
            value.metadata = Some(WorkingCurrentMetadata::prepare(
                owner, sources, candidate, &cold_pin, targets,
            )?);
            for ordinal in 0..3 {
                step = match ordinal {
                    0 => "work-directory-mode",
                    1 => "current-sticky-before-write",
                    _ => "current-exact-named-user-acl",
                };
                let actual = value
                    .metadata
                    .as_mut()
                    .ok_or("CURRENT metadata original preimage absent")?
                    .apply_step(owner, sources, ordinal)?;
                value.accept_metadata(candidate, &actual)?;
                value.guard_files()?;
            }
            step = "normal-fixed-current-label-plan";
            let targets = [
                &value.directories[3].file,
                &value.directories[4].file,
                &value.current,
                &value.locks[0].file,
                &value.locks[1].file,
            ];
            value.label_migration = Some(WorkingCurrentLabelMigration::prepare(
                owner, sources, candidate, &cold_pin, targets,
            )?);
            step = "normal-fixed-current-label-application";
            for index in 0..5 {
                value.guard_files()?;
                owner.guard()?;
                let effect = value
                    .label_migration
                    .as_mut()
                    .ok_or("CURRENT actual label migration absent")?
                    .apply_step(owner, sources, index)?;
                value.accept_publication_label(candidate, &effect)?;
                value.guard_files()?;
            }
            let label_result = value
                .label_migration
                .as_mut()
                .ok_or("CURRENT label migration absent")?
                .complete(owner, sources)?;
            value.label_result = Some(SealedInput::open(&label_result)?);
            sources.revalidate()?;
            owner.guard()?;
            value.guard_files()?;
            step = "normal-fixed-current-result-publication";
            let result = super::save(
                &work.join("CURRENT-LAYOUT-RESULT.json"),
                &json!({
                    "schema":"droidloom.normal-current-layout.v1","candidate_id":candidate,"normal_sources":sources.source_pin(),
                    "intent":intent,"after":value.comparison()?,
                    "current_cold_preimage":cold_pin,
                    "actual_metadata_preimage":value.metadata.as_ref().ok_or("CURRENT metadata source absent")?.source_plan(),
                    "actual_label_plan":value.label_migration.as_ref().ok_or("CURRENT label source absent")?.source_plan(),
                    "actual_label_result":value.label_result.as_ref().ok_or("CURRENT completed label result absent")?.pin(),
                    "post_publication_nodes":value.label_migration.as_ref().ok_or("CURRENT label source absent")?.nodes()?,
                    "persistent_normal_layout":true,"current_bytes_preserved":true,"lock_inodes_preserved":true,
                    "normal_cold_preparation_only":true,"runtime_permission_granted":false
                }),
            )?;
            value.result = Some(SealedInput::open(&result)?);
            let source_pin = |pin: &FilePin| publication::SourcePin {
                path: pin.path.clone(),
                bytes: pin.bytes,
                sha256: pin.sha256.clone(),
            };
            let projected = publication::Publication {
                schema: "droidloom.working-current-publication-comparison.v1".into(),
                candidate_id: candidate.into(),
                normal_sources: source_pin(sources.source_pin()),
                layout_result: source_pin(&result),
                private_preimage: source_pin(&cold_pin),
                nodes: value
                    .label_migration
                    .as_ref()
                    .ok_or("CURRENT label migration absent")?
                    .nodes()?,
            };
            projected.validate(candidate)?;
            value.publication = Some(projected);
            value.revalidate()?;
            Ok(())
        })();
        if let Err(error) = result {
            let restored = value.restore_prepared(owner, sources);
            let recovery = match &restored {
                Ok(pin) => json!({"record":pin}),
                Err(e) => json!({"error":e.to_string()}),
            };
            let record = super::save(
                &work.join("CURRENT-LAYOUT-FAILED.json"),
                &json!({
                "schema":"droidloom.normal-current-layout-failure.v1","intent":intent,
                "stage":step,"error":error.to_string(),"actual_inverse":recovery,
                "historical_ctime_restored":false,"private_images_written":false,"production_ready":false}),
            );
            return Err(format!(
                "CURRENT preparation failed: {error}; actual inverse: {}; failure record: {}",
                restored
                    .as_ref()
                    .map(|p| p.path.display().to_string())
                    .unwrap_or_else(|e| e.to_string()),
                record
                    .map(|p| p.path.display().to_string())
                    .unwrap_or_else(|e| e.to_string())
            )
            .into());
        }
        Ok(value)
    }
    fn comparison(&self) -> Result<Value> {
        let locks=self.locks.iter().enumerate().map(|(i,l)|Ok(json!({
            "path":layout::LOCKS[i].0,"identity":l.identity,"full_f9":f9(&l.identity)?,"xattrs":l.attrs
        }))).collect::<Result<Vec<_>>>()?;
        Ok(
            json!({"directory":layout::DIRECTORY,"current":layout::CURRENT,
               "directories":self.directories.iter().enumerate().map(|(i,r)|json!({
                   "component":layout::PARENTS[i],"identity":r.identity,"xattrs":r.attrs
               })).collect::<Vec<_>>(),
               "locks":layout::LOCKS,"actual_locks":locks,"current_identity":self.current_identity,
               "current_full_f9":f9(&self.current_identity)?,
               "current_attributes":self.current_attributes,"current_sha256":self.current_sha256}),
        )
    }
    fn accept_publication_label(
        &mut self,
        candidate: &str,
        effect: &WorkingCurrentLabelDerivation,
    ) -> Result<()> {
        effect.revalidate()?;
        ensure(
            effect.candidate_id() == candidate
                && serde_json::to_value(effect.source_plan())?
                    == serde_json::to_value(
                        self.label_migration
                            .as_ref()
                            .ok_or("CURRENT actual label migration absent")?
                            .source_plan(),
                    )?,
            "CURRENT label effect belongs to another normal source migration",
        )?;
        let before = effect.before_identity();
        let after = effect.after_identity();
        let mut comparable = after.clone();
        comparable.ctime_sec = before.ctime_sec;
        comparable.ctime_nsec = before.ctime_nsec;
        ensure(
            comparable == *before,
            "CURRENT label effect changed a non-ctime inode field",
        )?;
        let previous = effect.before_attributes();
        let next = effect.after_attributes();
        let mut only_label = previous.clone();
        only_label.insert(
            publication::ATTRIBUTE.into(),
            next.get(publication::ATTRIBUTE)
                .ok_or("CURRENT actual label result lacks SELinux bytes")?
                .clone(),
        );
        ensure(
            only_label == next,
            "CURRENT actual label result changed another attribute",
        )?;
        let (file, identity, attributes) = match effect.index() {
            0 | 1 => {
                let row = &mut self.directories[effect.index() + 3];
                (&row.file, &mut row.identity, &mut row.attrs)
            }
            2 => (
                &self.current,
                &mut self.current_identity,
                &mut self.current_attributes,
            ),
            3 | 4 => {
                let row = &mut self.locks[effect.index() - 3];
                (&row.file, &mut row.identity, &mut row.attrs)
            }
            _ => {
                return Err("CURRENT actual label effect is outside its five fixed objects".into());
            }
        };
        ensure(
            *identity == *before
                && *attributes == previous
                && fs::stat(file)? == *after
                && all_attributes(file)? == next
                && fs::stat(file)? == *after,
            "CURRENT label derivation is not this continuously held original inode",
        )?;
        // Advance only after the original PREIMAGE, actual syncfs/APPLIED and
        // complete same-inode readback. An Err keeps every original handle.
        *identity = after.clone();
        *attributes = next;
        self.guard_files()?;
        effect.revalidate()
    }
    pub(super) fn publication(&self) -> Result<publication::Publication> {
        self.revalidate()?;
        ensure(
            !self.restoring && self.restored.is_none(),
            "restoring CURRENT cannot supply a new boot publication",
        )?;
        self.publication
            .clone()
            .ok_or_else(|| "CURRENT actual normal publication projection absent".into())
    }
    pub(super) fn accept_ancestor_labels(&mut self, batch: &WorkingLabelBatch) -> Result<()> {
        let publication = self
            .publication
            .as_ref()
            .ok_or("CURRENT normal publication absent")?;
        ensure(
            batch.candidate_id() == publication.candidate_id,
            "CURRENT ancestor batch is another candidate",
        )?;
        // Each actual proof validates its own source seal. Adopt all three
        // affected ancestors before the whole layout fence, so stale F9 of a
        // second target cannot create an adoption cycle.
        for actual in batch.records() {
            for (index, path) in ["/", "/home", "/home/alex"].iter().enumerate() {
                if actual.paths().iter().any(|p| p == Path::new(path)) {
                    ensure(
                        actual.paths().len() == 1,
                        "CURRENT ancestors require singleton label targets",
                    )?;
                    let row = &mut self.directories[index];
                    let after = actual.require_held_transition(
                        Path::new(path),
                        &row.file,
                        &row.identity,
                    )?;
                    let next = all_attributes(&row.file)?;
                    let mut expected = row.attrs.clone();
                    match next.get("security.selinux") {
                        Some(label) => {
                            expected.insert("security.selinux".into(), label.clone());
                        }
                        None => {
                            expected.remove("security.selinux");
                        }
                    }
                    ensure(
                        expected == next && fs::stat(&row.file)? == after,
                        "CURRENT ancestor label changed unrelated xattrs",
                    )?;
                    row.identity = after;
                    row.attrs = next;
                }
            }
        }
        self.revalidate()
    }

    pub(super) fn report(&self) -> &FilePin {
        self.result.as_ref().expect("prepared layout result").pin()
    }
    pub(super) fn revalidate_custody(&self) -> Result<()> {
        self.guard_files_inner(false)?;
        if self.restoring {
            return self.restoration_custody();
        }
        if let Some(restored) = &self.restored {
            restored.revalidate_custody()?;
            return Ok(());
        }
        self.metadata
            .as_ref()
            .ok_or("CURRENT metadata source absent")?
            .revalidate_custody()?;
        ensure(
            self.directories[3].identity.mode == 0o040755,
            "work protection not prepared",
        )?;
        exact_final(&self.directories[4].file)?;
        self.intent
            .as_ref()
            .ok_or("layout intent absent")?
            .revalidate_custody()?;
        self.result
            .as_ref()
            .ok_or("layout result absent")?
            .revalidate_custody()?;
        self.cold_preimage
            .as_ref()
            .ok_or("CURRENT sealed cold preimage absent")?
            .revalidate_custody()?;
        self.label_result
            .as_ref()
            .ok_or("CURRENT actual label result absent")?
            .revalidate_custody()?;
        self.label_migration
            .as_ref()
            .ok_or("CURRENT actual label migration absent")?
            .revalidate_custody()?;
        self.publication
            .as_ref()
            .ok_or("CURRENT publication comparison absent")?
            .validate(
                &self
                    .publication
                    .as_ref()
                    .ok_or("CURRENT publication comparison absent")?
                    .candidate_id,
            )?;
        Ok(())
    }
    pub(super) fn revalidate(&self) -> Result<()> {
        self.guard_files()?;
        if self.restoring {
            return self.restoration_custody();
        }
        if let Some(restored) = &self.restored {
            restored.revalidate()?;
            return Ok(());
        }
        self.metadata
            .as_ref()
            .ok_or("CURRENT metadata source absent")?
            .revalidate_custody()?;
        ensure(
            self.directories[3].identity.mode == 0o040755,
            "work protection not prepared",
        )?;
        exact_final(&self.directories[4].file)?;
        self.intent
            .as_ref()
            .ok_or("layout intent absent")?
            .revalidate()?;
        self.result
            .as_ref()
            .ok_or("layout result absent")?
            .revalidate()?;
        self.cold_preimage
            .as_ref()
            .ok_or("CURRENT sealed cold preimage absent")?
            .revalidate()?;
        self.label_result
            .as_ref()
            .ok_or("CURRENT actual label result absent")?
            .revalidate()?;
        self.label_migration
            .as_ref()
            .ok_or("CURRENT actual label migration absent")?
            .revalidate()?;
        let publication = self
            .publication
            .as_ref()
            .ok_or("CURRENT publication comparison absent")?;
        publication.validate(&publication.candidate_id)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs as stdfs, os::unix::fs::PermissionsExt, process::Command};
    fn user(uid: u32, script: &str, path: &Path) {
        assert!(matches!(uid, 1000 | 1001));
        // The qualification fixture ancestor is deliberately root-only.
        // Enter only this test's new directory before dropping credentials;
        // every tested file operation then runs as the actual unprivileged UID.
        let wrapped = format!(
            "import os,sys\nos.chdir(sys.argv[1])\nos.setgroups([])\nos.setgid({uid})\nos.setuid({uid})\nsys.argv[1]='.'\n{script}"
        );
        let output = Command::new("/usr/bin/python3")
            .args(["-I", "-B", "-c", &wrapped])
            .arg(path)
            .output()
            .unwrap();
        assert!(output.status.success(), "user {uid}: {:?}", output);
    }
    #[test]
    #[ignore = "requires isolated root scope; touches only new qualification fixture inodes"]
    fn actual_current_layout_migration_retains_root_locks_and_allows_only_own_cas() {
        assert_eq!(rustix::process::geteuid().as_raw(), 0);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::path::PathBuf::from(format!(
            "/var/lib/droidloom-qualification/p4-current-layout-fixture-{}-{stamp}",
            std::process::id()
        ));
        stdfs::create_dir(&base).unwrap();
        stdfs::set_permissions(&base, stdfs::Permissions::from_mode(0o711)).unwrap();
        let work_path = base.join("work");
        stdfs::create_dir(&work_path).unwrap();
        let work = File::open(&work_path).unwrap();
        rustix::fs::fchown(
            &work,
            Some(rustix::process::Uid::from_raw(1000)),
            Some(rustix::process::Gid::from_raw(1000)),
        )
        .unwrap();
        rustix::fs::fchmod(&work, Mode::from_raw_mode(0o775)).unwrap();
        let directory_path = work_path.join("pocket4-android-final");
        stdfs::create_dir(&directory_path).unwrap();
        let directory = File::open(&directory_path).unwrap();
        rustix::fs::fchmod(&directory, Mode::from_raw_mode(0o750)).unwrap();
        rustix::fs::fsetxattr(
            &directory,
            layout::ACCESS_XATTR,
            &layout::BEFORE_ACCESS,
            XattrFlags::CREATE,
        )
        .unwrap();
        let current_path = directory_path.join(layout::CURRENT_NAME);
        stdfs::write(&current_path, b"before-current").unwrap();
        let current = File::open(&current_path).unwrap();
        rustix::fs::fchown(
            &current,
            Some(rustix::process::Uid::from_raw(1000)),
            Some(rustix::process::Gid::from_raw(1000)),
        )
        .unwrap();
        rustix::fs::fchmod(&current, Mode::from_raw_mode(0o600)).unwrap();
        let before_current = fs::stat(&current).unwrap();
        let mut held = Vec::new();
        for name in layout::LOCK_NAMES {
            let path = directory_path.join(name);
            stdfs::write(&path, b"").unwrap();
            let file = File::open(&path).unwrap();
            rustix::fs::fchmod(&file, Mode::from_raw_mode(0o600)).unwrap();
            rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive).unwrap();
            let pin = fs::stat(&file).unwrap();
            held.push((file, pin, path));
        }
        user(
            1000,
            r#"
import os,sys,errno
p=sys.argv[1]
try: os.open(p+'/not-yet-allowed',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
except OSError as e: assert e.errno==errno.EACCES
else: raise AssertionError('old ACL unexpectedly permits write')
"#,
            &directory_path,
        );
        let before = fs::stat(&directory).unwrap();
        let attrs = all_attributes(&directory).unwrap();
        assert!(allow_fixed_publisher(&directory).is_err());
        assert_eq!(fs::stat(&directory).unwrap(), before);
        assert_eq!(all_attributes(&directory).unwrap(), attrs);
        protect_work(&work).unwrap();
        protect_lock_names(&directory).unwrap();
        allow_fixed_publisher(&directory).unwrap();
        exact_final(&directory).unwrap();
        assert_eq!(fs::stat(&current).unwrap(), before_current);
        assert_eq!(stdfs::read(&current_path).unwrap(), b"before-current");
        user(
            1000,
            r#"
import os,sys,errno
p=sys.argv[1]
status=dict(l.split(':',1) for l in open('/proc/self/status') if ':' in l)
assert all(int(status[k].strip(),16)==0 for k in ('CapInh','CapPrm','CapEff','CapAmb'))
for name in ('.CONTINUATION_CURRENT.lock','.qpr1-kernel-control-8b88.lock'):
 try: os.unlink(p+'/'+name)
 except OSError as e: assert e.errno==errno.EPERM
 else: raise AssertionError('root lock name removed')
 tmp=p+'/.working-native-source-fixture.new'
 fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 os.write(fd,b'after-current');os.fsync(fd);os.close(fd)
 try: os.rename(tmp,p+'/'+name)
 except OSError as e: assert e.errno==errno.EPERM
 else: raise AssertionError('root lock name replaced')
 os.unlink(tmp)
tmp=p+'/.working-native-source-fixture.new'
fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
os.write(fd,b'after-current');os.fsync(fd);os.close(fd)
os.rename(tmp,p+'/CONTINUATION_CURRENT.json')
d=os.open(p,os.O_RDONLY|os.O_DIRECTORY);os.fsync(d);os.close(d)
assert open(p+'/CONTINUATION_CURRENT.json','rb').read()==b'after-current'
"#,
            &directory_path,
        );
        user(
            1001,
            r#"
import os,sys,errno
try: os.open(sys.argv[1]+'/CONTINUATION_CURRENT.json',os.O_RDONLY)
except OSError as e: assert e.errno==errno.EACCES
else: raise AssertionError('another user read CURRENT')
"#,
            &directory_path,
        );
        for (file, pin, path) in &held {
            assert_eq!(fs::stat(file).unwrap(), *pin);
            assert_eq!(fs::stat(&File::open(path).unwrap()).unwrap(), *pin);
            let other = File::open(path).unwrap();
            assert_eq!(
                rustix::fs::flock(&other, FlockOperation::NonBlockingLockExclusive).unwrap_err(),
                rustix::io::Errno::WOULDBLOCK
            );
        }
        assert_eq!(stdfs::read(&current_path).unwrap(), b"after-current");
        rustix::fs::fsetxattr(
            &directory,
            layout::DEFAULT_XATTR,
            &layout::ACCESS,
            XattrFlags::CREATE,
        )
        .unwrap();
        assert!(exact_final(&directory).is_err());
        println!(
            "actual root lock OFDs/F9 unchanged; old ACL denied write; sticky denied both lock unlink/replace; uid1000 own CAS/fsync succeeded; other UID and default ACL rejected"
        );
        drop(held);
        stdfs::remove_dir_all(&base).unwrap();
    }
}
