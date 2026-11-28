//! Source-owned publication of the exact admitted APK cohort. This is a cold
//! byte-copy boundary only; installation and business acceptance remain runtime
//! observations. All source and destination descriptors stay independently held.
use super::CurrentPublicMaterials;
use crate::{
    Result, boot_files::FilePin, boot_public_apks::VerifiedApkSource,
    cold_original_data::labels::WorkingLabelBatch, ensure, fs, model::Identity,
};
use rustix::fs::{Mode, OFlags, RenameFlags};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
};
const BASE: &str = "/var/lib/droidloom-public-apks";
const COHORT: &str = "4abd5c5d0a8ac89e739b2ba6dd508435a1d355b9ce975ba5ceacb50c1ee4a4a0";
const COUNT: usize = 67;

fn names(directory: &File) -> Result<Vec<String>> {
    let before = fs::stat(directory)?;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry.file_name().to_str()?;
        if name != "." && name != ".." {
            names.push(name.to_owned());
        }
        ensure(names.len() <= COUNT, "APK cohort has too many members")?;
    }
    names.sort();
    ensure(
        fs::stat(directory)? == before,
        "APK cohort changed during bounded enumeration",
    )?;
    Ok(names)
}
// The normal public APK library may already contain an older user cohort.
// Its root-owned non-writable base is an ancestor, not a private APK cohort;
// admit only the two exact maintained base modes without changing that inode.
fn base_directory(file: &File) -> Result<Identity> {
    let id = fs::stat(file)?;
    ensure(
        matches!(id.mode, 0o40700 | 0o40755)
            && id.uid == 0
            && id.gid == 0
            && fs::xattrs(file)?.is_empty(),
        "APK publication base is not a protected root directory",
    )?;
    Ok(id)
}
fn directory(file: &File) -> Result<Identity> {
    let id = fs::stat(file)?;
    ensure(
        id.mode == 0o40700 && id.uid == 0 && id.gid == 0 && fs::xattrs(file)?.is_empty(),
        "APK publication requires an actual protected root directory",
    )?;
    Ok(id)
}
fn open_directory(parent: &File, name: &str) -> Result<File> {
    Ok(File::from(rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?))
}
fn open_readonly(parent: &File, name: &str) -> Result<File> {
    Ok(File::from(rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?))
}
struct Node {
    path: PathBuf,
    file: File,
    identity: Identity,
}
impl Node {
    fn guard(&self) -> Result<()> {
        ensure(
            fs::stat(&self.file)? == self.identity && fs::xattrs(&self.file)?.is_empty(),
            "held APK publication inode or privilege attributes changed",
        )?;
        let tree = fs::Tree::open("/", 0)?;
        ensure(
            tree.identity(&fs::absolute_string(&self.path)?)? == self.identity,
            "named APK publication no longer denotes its held inode",
        )
    }
}
struct CopiedApk {
    node: Node,
    pin: FilePin,
    source: FilePin,
    source_identity: Identity,
}
pub(crate) struct PublishedApks {
    candidate: String,
    base: Node,
    cohort: Node,
    files: Vec<CopiedApk>,
    names: Vec<String>,
    created: bool,
}
fn validate_file(file: &File, source: &VerifiedApkSource<'_>) -> Result<Identity> {
    let id = fs::stat(file)?;
    let expected = source.pin();
    ensure(
        id.mode == 0o100400
            && id.uid == 0
            && id.gid == 0
            && id.nlink == 1
            && id.size == expected.bytes
            && (id.dev, id.ino) != (source.identity().dev, source.identity().ino)
            && fs::xattrs(file)?.is_empty(),
        "published APK is not an independent protected complete ordinary file",
    )?;
    ensure(
        crate::boot_public_apks::held_apk_hash(file, expected.bytes)? == expected.sha256
            && file.read_at(&mut [0], id.size)? == 0
            && fs::stat(file)? == id,
        "published APK complete readback differs from its actual source",
    )?;
    source.revalidate()?;
    Ok(id)
}
impl PublishedApks {
    pub(crate) fn publish(materials: &CurrentPublicMaterials, candidate: &str) -> Result<Self> {
        ensure(
            rustix::process::geteuid().is_root()
                && rustix::process::getegid().as_raw() == 0
                && fs::valid_digest(candidate)
                && materials.admission.selection.sha256 == COHORT
                && materials.admission.apk_file_count == COUNT,
            "APK publication requires the actual root owner and the compiled current cohort",
        )?;
        materials.revalidate()?;
        let sources = materials.actual.apk_sources()?;
        ensure(
            sources.len() == COUNT,
            "actual held APK roster differs from the current cohort",
        )?;
        let mut by_name = BTreeMap::new();
        let mut source_nodes = BTreeSet::new();
        for source in sources {
            ensure(
                fs::valid_digest(&source.pin().sha256)
                    && source_nodes.insert((source.identity().dev, source.identity().ino))
                    && by_name
                        .insert(format!("{}.apk", source.pin().sha256), source)
                        .is_none(),
                "APK cohort has duplicate content or aliased source objects",
            )?;
        }
        let library = fs::Tree::open("/", 0)?.dir("/var/lib")?;
        match rustix::fs::mkdirat(
            &library,
            "droidloom-public-apks",
            Mode::from_raw_mode(0o700),
        ) {
            Ok(()) => library.sync_all()?,
            Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
        let base_file = open_directory(&library, "droidloom-public-apks")?;
        base_directory(&base_file)?;
        let mut created = false;
        let cohort_file = match open_directory(&base_file, COHORT) {
            Ok(file) => file,
            Err(error) => {
                // Only actual ENOENT admits a new private staging directory.
                let absent =
                    rustix::fs::statat(&base_file, COHORT, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                        .is_err_and(|e| e == rustix::io::Errno::NOENT);
                ensure(
                    absent,
                    &format!("existing APK cohort cannot be opened: {error}"),
                )?;
                let staging = format!(".working-publication-{candidate}");
                rustix::fs::mkdirat(&base_file, staging.as_str(), Mode::from_raw_mode(0o700))?;
                base_file.sync_all()?;
                let temporary = open_directory(&base_file, &staging)?;
                directory(&temporary)?;
                ensure(
                    names(&temporary)?.is_empty(),
                    "new APK staging directory is not empty",
                )?;
                for (name, source) in &by_name {
                    source.revalidate()?;
                    let mut output = File::from(rustix::fs::openat(
                        &temporary,
                        name.as_str(),
                        OFlags::RDWR
                            | OFlags::CREATE
                            | OFlags::EXCL
                            | OFlags::CLOEXEC
                            | OFlags::NOFOLLOW,
                        Mode::from_raw_mode(0o400),
                    )?);
                    source.copy_to(&mut output)?;
                    let copied = validate_file(&output, source)?;
                    let named = open_readonly(&temporary, name)?;
                    ensure(
                        fs::stat(&named)? == copied,
                        "APK destination changed before durable publication",
                    )?;
                    temporary.sync_all()?;
                }
                let expected = by_name.keys().cloned().collect::<Vec<_>>();
                ensure(
                    names(&temporary)? == expected,
                    "staged APK membership differs",
                )?;
                temporary.sync_all()?;
                rustix::fs::syncfs(&temporary)?;
                rustix::fs::renameat_with(
                    &base_file,
                    staging.as_str(),
                    &base_file,
                    COHORT,
                    RenameFlags::NOREPLACE,
                )?;
                base_file.sync_all()?;
                created = true;
                let published = open_directory(&base_file, COHORT)?;
                let old = fs::stat(&temporary)?;
                let new = fs::stat(&published)?;
                ensure(
                    old == new,
                    "atomic APK publication did not retain the staged inode",
                )?;
                published
            }
        };
        directory(&cohort_file)?;
        let expected_names = by_name.keys().cloned().collect::<Vec<_>>();
        ensure(
            names(&cohort_file)? == expected_names,
            "published APK cohort is not the exact closed source roster",
        )?;
        let mut files = Vec::new();
        let mut destination_nodes = BTreeSet::new();
        for (name, source) in &by_name {
            let file = open_readonly(&cohort_file, name)?;
            let identity = validate_file(&file, source)?;
            ensure(
                !source_nodes.contains(&(identity.dev, identity.ino))
                    && destination_nodes.insert((identity.dev, identity.ino)),
                "APK publication reuses a source or another destination inode",
            )?;
            let path = Path::new(BASE).join(COHORT).join(name);
            files.push(CopiedApk {
                node: Node {
                    path: path.clone(),
                    file,
                    identity,
                },
                pin: FilePin {
                    path,
                    bytes: source.pin().bytes,
                    sha256: source.pin().sha256.clone(),
                },
                source: source.pin().clone(),
                source_identity: source.identity().clone(),
            });
        }
        cohort_file.sync_all()?;
        base_file.sync_all()?;
        let base_identity = base_directory(&base_file)?;
        let cohort_identity = directory(&cohort_file)?;
        materials.revalidate()?;
        let value = Self {
            candidate: candidate.into(),
            base: Node {
                path: PathBuf::from(BASE),
                file: base_file,
                identity: base_identity,
            },
            cohort: Node {
                path: Path::new(BASE).join(COHORT),
                file: cohort_file,
                identity: cohort_identity,
            },
            files,
            names: expected_names,
            created,
        };
        value.revalidate()?;
        Ok(value)
    }
    pub(crate) fn revalidate(&self) -> Result<()> {
        self.base.guard()?;
        self.cohort.guard()?;
        ensure(
            self.files.len() == COUNT && names(&self.cohort.file)? == self.names,
            "held published APK membership changed",
        )?;
        for file in &self.files {
            file.node.guard()?;
        }
        self.base.guard()?;
        self.cohort.guard()
    }
    pub(crate) fn accept_labels(&mut self, batch: &WorkingLabelBatch) -> Result<()> {
        for proof in batch.records() {
            ensure(
                batch.candidate_id() == self.candidate,
                "APK label proof belongs to another working candidate",
            )?;
            for node in std::iter::once(&mut self.base)
                .chain(std::iter::once(&mut self.cohort))
                .chain(self.files.iter_mut().map(|f| &mut f.node))
            {
                if proof.paths().iter().any(|path| path == &node.path) {
                    node.identity =
                        proof.require_held_transition(&node.path, &node.file, &node.identity)?;
                }
            }
        }
        self.revalidate()
    }
    pub(crate) fn report(&self) -> Value {
        json!({"schema":"droidloom.working-public-apk-publication.v1",
            "candidate_id":self.candidate,"selection_sha256":COHORT,
            "cohort_directory":self.cohort.path,"directory_identity":self.cohort.identity,
            "new_independent_copy":self.created,
            "existing_complete_cohort_revalidated":!self.created,
            "apk_file_count":self.files.len(),
            "files":self.files.iter().map(|f|json!({"source":f.source,"source_identity":f.source_identity,
                "destination":f.pin,"destination_identity":f.node.identity,
                "complete_source_and_destination_sha256_verified":true,
                "independent_inode_verified":true})).collect::<Vec<_>>(),
            "applications_installed":0,"application_business_accepted":false,
            "production_ready":false})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    fn root_fixture() -> tempfile::TempDir {
        assert!(
            rustix::process::geteuid().is_root() && rustix::process::getegid().as_raw() == 0,
            "these actual directory admission tests require the private root test runner"
        );
        tempfile::Builder::new()
            .prefix("droidloom-public-apk-base-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    fn fixture_directory(parent: &Path, name: &str, mode: u32) -> (PathBuf, File) {
        let path = parent.join(name);
        std::fs::DirBuilder::new().mode(mode).create(&path).unwrap();
        // Set exact modes only on this test's newly created private directory,
        // independent of the invoking shell's umask.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let parent = File::open(parent).unwrap();
        let file = open_directory(&parent, name).unwrap();
        (path, file)
    }

    #[test]
    #[ignore = "requires root only for new private fixture inodes; never touches /var/lib"]
    fn public_apk_existing_protected_base_admission_preserves_legacy_children() {
        let root = root_fixture();
        for mode in [0o700, 0o755] {
            let (path, base) = fixture_directory(root.path(), &format!("base-{mode:o}"), mode);
            let (legacy_path, legacy) = fixture_directory(&path, "u1000", 0o700);
            let marker = legacy_path.join("original-input");
            std::fs::write(&marker, b"retained original public material").unwrap();
            let (_, cohort) = fixture_directory(&path, COHORT, 0o700);
            let base_before = fs::stat(&base).unwrap();
            let legacy_before = fs::stat(&legacy).unwrap();
            let marker_before = fs::stat(&File::open(&marker).unwrap()).unwrap();
            assert_eq!(base_directory(&base).unwrap(), base_before);
            assert_eq!(directory(&cohort).unwrap().mode, 0o40700);
            assert_eq!(fs::stat(&base).unwrap(), base_before);
            assert_eq!(fs::stat(&legacy).unwrap(), legacy_before);
            assert_eq!(
                fs::stat(&File::open(&marker).unwrap()).unwrap(),
                marker_before
            );
            assert_eq!(
                std::fs::read(&marker).unwrap(),
                b"retained original public material"
            );
            assert_eq!(
                fs::stat(
                    &open_directory(&File::open(root.path()).unwrap(), &format!("base-{mode:o}"))
                        .unwrap()
                )
                .unwrap(),
                base_before
            );
        }
    }

    #[test]
    #[ignore = "requires root only for new private fixture inodes; never touches /var/lib"]
    fn public_apk_base_rejects_writable_special_or_other_owner_directories() {
        let root = root_fixture();
        let (path, base) = fixture_directory(root.path(), "base", 0o755);
        for mode in [0o775, 0o777, 0o702, 0o750, 0o1755, 0o2755] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                base_directory(&base).is_err(),
                "unexpected base mode {mode:o}"
            );
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        for (uid, gid) in [(1, 0), (0, 1), (1, 1)] {
            std::os::unix::fs::chown(&path, Some(uid), Some(gid)).unwrap();
            assert!(
                base_directory(&base).is_err(),
                "unexpected base owner {uid}:{gid}"
            );
        }
    }

    #[test]
    #[ignore = "requires root only for new private fixture inodes; never touches /var/lib"]
    fn public_apk_cohort_stays_private_and_directory_aliases_are_rejected() {
        let root = root_fixture();
        let (path, cohort) = fixture_directory(root.path(), "cohort", 0o700);
        assert!(directory(&cohort).is_ok());
        for mode in [0o755, 0o750, 0o770, 0o777, 0o1700, 0o2700] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                directory(&cohort).is_err(),
                "unexpected private cohort mode {mode:o}"
            );
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::chown(&path, Some(1), Some(0)).unwrap();
        assert!(directory(&cohort).is_err());
        std::os::unix::fs::symlink(&path, root.path().join("alias")).unwrap();
        assert!(open_directory(&File::open(root.path()).unwrap(), "alias").is_err());
    }
}
