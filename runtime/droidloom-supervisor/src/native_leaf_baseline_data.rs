//! Held metadata of one real package in the owner's current working filesystem.
//!
//! This module never opens an account file, copies an image, selects a caller
//! pathname, changes a namespace, or mutates an Android directory. The input
//! process identity comes only from the live normal Main factory.
use crate::control::application_probe::ApplicationInspection;
use crate::control::{
    ActualApplicationObservation, MainCustodyObservation, NativeApplicationInspector,
};
use crate::main_custody::{MainDataRole, MainMountRoot, MainNodeIdentity};
use crate::native_leaf_directory_metadata::{self as metadata, DirectoryMetadata};
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::time::Instant;

fn require(value: bool, why: &'static str) -> io::Result<()> {
    if value {
        Ok(())
    } else {
        Err(io::Error::other(why))
    }
}
fn file(raw: libc::c_long) -> io::Result<File> {
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(raw as i32) })
    }
}
fn open_at(parent: &File, name: &CStr, flags: i32) -> io::Result<File> {
    file(unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC) } as _)
}
fn identity(f: &File) -> io::Result<MainNodeIdentity> {
    Ok(MainNodeIdentity::of(&f.metadata()?))
}
fn live(f: &File) -> io::Result<()> {
    let mut p = libc::pollfd {
        fd: f.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut p, 1, 0) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    require(
        rc == 0 && p.revents == 0,
        "native leaf original framework has exited",
    )
}
fn fs_kind(f: &File, expected: libc::c_long) -> io::Result<()> {
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(f.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    require(st.f_type == expected, "native leaf held filesystem differs")
}
fn small(parent: &File, name: &CStr) -> io::Result<String> {
    let f = open_at(
        parent,
        name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )?;
    fs_kind(&f, libc::PROC_SUPER_MAGIC)?;
    let mut bytes = Vec::new();
    f.take(16385).read_to_end(&mut bytes)?;
    require(bytes.len() <= 16384, "native leaf proc field exceeds bound")?;
    String::from_utf8(bytes).map_err(io::Error::other)
}
fn birth(text: &str, expected_pid: u32, expected_ticks: u64) -> io::Result<()> {
    let (pid, tail) = text
        .split_once(" (")
        .ok_or_else(|| io::Error::other("proc PID absent"))?;
    let (_, tail) = tail
        .rsplit_once(") ")
        .ok_or_else(|| io::Error::other("proc stat malformed"))?;
    let f: Vec<_> = tail.split_ascii_whitespace().collect();
    require(
        pid.parse::<u32>().ok() == Some(expected_pid)
            && f.len() >= 20
            && !matches!(f[0], "Z" | "X" | "x")
            && f[19].parse::<u64>().ok() == Some(expected_ticks),
        "native leaf framework process generation changed",
    )
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdMapRange {
    pub inside: u32,
    pub outside: u32,
    pub count: u32,
}
pub(crate) fn id_map(text: &str) -> io::Result<Vec<IdMapRange>> {
    require(
        !text.is_empty() && text.len() <= 16384,
        "native leaf ID map is absent or oversized",
    )?;
    let mut rows = Vec::new();
    for line in text.lines() {
        let values = line
            .split_ascii_whitespace()
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        require(
            values.len() == 3 && values[2] != 0,
            "native leaf ID map row differs",
        )?;
        let row = IdMapRange {
            inside: values[0],
            outside: values[1],
            count: values[2],
        };
        for start in [row.inside, row.outside] {
            require(
                u64::from(start) + u64::from(row.count) <= (1_u64 << 32),
                "native leaf ID map overflows",
            )?;
        }
        rows.push(row);
    }
    require(
        !rows.is_empty() && rows.len() <= 340,
        "native leaf ID map count differs",
    )?;
    for (i, a) in rows.iter().enumerate() {
        for b in rows.iter().skip(i + 1) {
            for (x, y) in [(a.inside, b.inside), (a.outside, b.outside)] {
                require(
                    u64::from(x) + u64::from(a.count) <= u64::from(y)
                        || u64::from(y) + u64::from(b.count) <= u64::from(x),
                    "native leaf ID map overlaps",
                )?;
            }
        }
    }
    Ok(rows)
}
pub(crate) fn mapped(rows: &[IdMapRange], uid: u32) -> io::Result<u32> {
    let matches: Vec<_> = rows
        .iter()
        .filter(|r| uid >= r.inside && u64::from(uid) < u64::from(r.inside) + u64::from(r.count))
        .collect();
    require(
        matches.len() == 1,
        "actual package UID is not mapped exactly once",
    )?;
    matches[0]
        .outside
        .checked_add(uid - matches[0].inside)
        .ok_or_else(|| io::Error::other("mapped package UID overflow"))
}

/// Stable directory metadata. Child creation legitimately changes link count,
/// size, mtime and ctime, so those four fields do not identify the directory.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LeafDirectory {
    pub path: String,
    pub device: u64,
    pub inode: u64,
    pub mount_id: u64,
    pub mode: u32,
    pub host_uid: u32,
    pub host_gid: u32,
}
fn directory(f: &File, path: &str) -> io::Result<LeafDirectory> {
    let m = f.metadata()?;
    require(m.is_dir(), "native leaf target is not a directory")?;
    let mut st: libc::statx = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::statx(
            f.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            libc::STATX_MNT_ID,
            &mut st,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    require(
        st.stx_mask & libc::STATX_MNT_ID != 0 && st.stx_mnt_id != 0,
        "native leaf directory mount identity is unavailable",
    )?;
    Ok(LeafDirectory {
        path: path.into(),
        device: m.dev(),
        inode: m.ino(),
        mount_id: st.stx_mnt_id,
        mode: m.mode(),
        host_uid: m.uid(),
        host_gid: m.gid(),
    })
}
fn remote_directory(path: &str, value: DirectoryMetadata) -> LeafDirectory {
    LeafDirectory {
        path: path.into(),
        device: value.device,
        inode: value.inode,
        mount_id: value.mount_id,
        mode: value.mode,
        host_uid: value.host_uid,
        host_gid: value.host_gid,
    }
}
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}
fn rooted_kind(root: &File, path: &str, follow_final: bool) -> io::Result<File> {
    require(
        !path.is_empty()
            && !path.starts_with('/')
            && path
                .split('/')
                .all(|p| !p.is_empty() && p != "." && p != ".."),
        "native leaf path is not a fixed relative path",
    )?;
    let path = CString::new(path).map_err(io::Error::other)?;
    // IN_ROOT handles Android's normal absolute intermediate symlinks within
    // the held framework root. NO_MAGICLINKS and final NOFOLLOW are mandatory.
    let how = OpenHow {
        flags: (libc::O_PATH
            | libc::O_DIRECTORY
            | libc::O_CLOEXEC
            | if follow_final { 0 } else { libc::O_NOFOLLOW }) as u64,
        mode: 0,
        resolve: 0x10 | 0x02,
    };
    file(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    })
}
fn rooted(root: &File, path: &str) -> io::Result<File> {
    rooted_kind(root, path, matches!(path, "data/user/0" | "data/user_de/0"))
}
pub(crate) fn package_paths(package: &str, user: u32) -> io::Result<[String; 4]> {
    require(
        user == 0
            && package.len() <= 255
            && package.contains('.')
            && package.split('.').all(|p| {
                !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            }),
        "native leaf data currently requires one actual user-0 package",
    )?;
    Ok([
        "data/user/0".into(),
        "data/user_de/0".into(),
        format!("data/user/0/{package}"),
        format!("data/user_de/0/{package}"),
    ])
}
fn root_matches(actual: &LeafDirectory, expected: &MainMountRoot) -> io::Result<()> {
    require(
        (
            actual.device,
            actual.inode,
            actual.mount_id,
            actual.mode,
            actual.host_uid,
            actual.host_gid,
        ) == (
            expected.device,
            expected.inode,
            expected.mount_id,
            expected.mode,
            expected.uid,
            expected.gid,
        ),
        "native leaf /data is not the normal owner's current working mount",
    )
}

/// Output-only facts; deserialize is for exact comparison, not an authority.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LeafDataFacts {
    pub schema: String,
    pub package: String,
    pub user: u32,
    pub android_uid: u32,
    pub mapped_host_uid: u32,
    pub framework_root: MainNodeIdentity,
    pub user_namespace: MainNodeIdentity,
    pub uid_map: Vec<IdMapRange>,
    pub gid_map: Vec<IdMapRange>,
    pub data_root: LeafDirectory,
    /// CE parent, DE parent, actual package CE, actual package DE, in this order.
    pub directories: [LeafDirectory; 4],
}

struct HeldDirectories {
    root: File,
    data: File,
    leaves: [File; 4],
    facts: LeafDataFacts,
}
impl HeldDirectories {
    fn capture(
        root: File,
        inspector: &NativeApplicationInspector,
        main: &MainCustodyObservation,
        app: &ActualApplicationObservation,
        uid_map: Vec<IdMapRange>,
        gid_map: Vec<IdMapRange>,
        end: Instant,
    ) -> io::Result<Self> {
        let main_facts = main.facts();
        let app_facts = app.facts();
        let data_view = main_facts
            .persistent_data
            .backings
            .iter()
            .find(|v| v.role == MainDataRole::Data)
            .ok_or_else(|| io::Error::other("normal Main data role absent"))?;
        require(
            main_facts.persistent_data.original_copy_origin.is_some(),
            "native leaf requires the source-admitted original-to-working copy lineage",
        )?;
        require(
            identity(&root)? == main_facts.framework.root,
            "native leaf framework root differs",
        )?;
        let data = rooted(&root, "data")?;
        let data_root = directory(&data, "/data")?;
        root_matches(&data_root, &data_view.framework_root)?;
        let paths = package_paths(&app_facts.package, app_facts.user)?;
        let host_uid = mapped(&uid_map, app_facts.uid)?;
        let mut files = Vec::new();
        let mut values = Vec::new();
        for (index, path) in paths.iter().enumerate() {
            let f = rooted(&root, path)?;
            // The two user-0 parents have the existing local metadata contract.
            // Package CE/DE are only opened O_PATH here: s0 never stats them.
            if index < 2 {
                let actual = directory(&f, &format!("/{path}"))?;
                require(
                    actual.device == data_root.device,
                    "native leaf parent is not on the current working data filesystem",
                )?;
                values.push(actual);
            }
            files.push(f);
        }
        let named_ce = rooted(&root, &paths[2])?;
        let named_de = rooted(&root, &paths[3])?;
        let observed = inspector
            .observe_leaf_directories_until(
                main,
                app,
                &uid_map,
                &gid_map,
                [&files[2], &files[3], &named_ce, &named_de],
                end,
            )
            .map_err(io::Error::other)?;
        metadata::compare_directories(observed.directories(), data_root.device, host_uid)
            .map_err(io::Error::other)?;
        for (path, value) in paths[2..].iter().zip(&observed.directories()[..2]) {
            values.push(remote_directory(&format!("/{path}"), *value));
        }
        let result = Self {
            root,
            data,
            leaves: files
                .try_into()
                .map_err(|_| io::Error::other("directory count"))?,
            facts: LeafDataFacts {
                schema: "droidloom.native-leaf-data.v1".into(),
                package: app_facts.package.clone(),
                user: app_facts.user,
                android_uid: app_facts.uid,
                mapped_host_uid: host_uid,
                framework_root: main_facts.framework.root,
                user_namespace: main_facts.persistent_data.user_namespace,
                uid_map,
                gid_map,
                data_root,
                directories: values
                    .try_into()
                    .map_err(|_| io::Error::other("directory count"))?,
            },
        };
        result.verify_local()?;
        result.compare_packages(observed.directories())?;
        Ok(result)
    }
    fn verify_local(&self) -> io::Result<()> {
        require(
            identity(&self.root)? == self.facts.framework_root,
            "held framework root changed",
        )?;
        require(
            directory(&self.data, "/data")? == self.facts.data_root
                && directory(&rooted(&self.root, "data")?, "/data")? == self.facts.data_root,
            "held or named working /data changed",
        )?;
        for (held, old) in self.leaves[..2].iter().zip(&self.facts.directories[..2]) {
            require(
                directory(held, &old.path)? == *old
                    && directory(
                        &rooted(
                            &self.root,
                            old.path
                                .strip_prefix('/')
                                .ok_or_else(|| io::Error::other("fixed data path absent"))?,
                        )?,
                        &old.path,
                    )? == *old,
                "held or named user-0 parent directory identity changed",
            )?;
        }
        Ok(())
    }
    fn compare_packages(&self, observed: &[DirectoryMetadata; 4]) -> io::Result<()> {
        metadata::compare_directories(
            observed,
            self.facts.data_root.device,
            self.facts.mapped_host_uid,
        )
        .map_err(io::Error::other)?;
        for (old, value) in self.facts.directories[2..].iter().zip(&observed[..2]) {
            require(
                remote_directory(&old.path, *value) == *old,
                "actual helper observed changed held or named CE/DE metadata",
            )?;
        }
        Ok(())
    }
    fn verify(
        &self,
        inspector: &NativeApplicationInspector,
        main: &MainCustodyObservation,
        app: &ActualApplicationObservation,
        end: Instant,
    ) -> io::Result<()> {
        self.verify_local()?;
        let paths = package_paths(&self.facts.package, self.facts.user)?;
        let named_ce = rooted(&self.root, &paths[2])?;
        let named_de = rooted(&self.root, &paths[3])?;
        let observed = inspector
            .observe_leaf_directories_until(
                main,
                app,
                &self.facts.uid_map,
                &self.facts.gid_map,
                [&self.leaves[2], &self.leaves[3], &named_ce, &named_de],
                end,
            )
            .map_err(io::Error::other)?;
        self.compare_packages(observed.directories())?;
        self.verify_local()
    }
}

/// Private live handle. No public path constructor, Clone or Deserialize.
pub(crate) struct HeldLeafData {
    proc_root: File,
    process: File,
    process_identity: MainNodeIdentity,
    pidfd: File,
    pid: u32,
    start: u64,
    userns: File,
    directories: HeldDirectories,
    application: ApplicationInspection,
}
impl HeldLeafData {
    pub(crate) fn capture(
        inspector: &NativeApplicationInspector,
        main: &MainCustodyObservation,
        app: &ActualApplicationObservation,
        end: Instant,
    ) -> io::Result<Self> {
        inspector
            .require_observations_local(main, app, end)
            .map_err(io::Error::other)?;
        let main_facts = main.facts();
        let app_facts = app.facts();
        main_facts
            .validate(&app_facts.epoch)
            .map_err(io::Error::other)?;
        let pid = main_facts.framework.host_pid;
        let start = main_facts.framework.start_ticks;
        // The PID is derived solely from the authenticated actual Main response.
        // PIDFD and proc/root identities are checked before and after every read.
        let pidfd = file(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) })?;
        live(&pidfd)?;
        require(
            identity(&pidfd)? == main_facts.framework.pidfd,
            "native leaf PIDFD differs from the authenticated framework owner",
        )?;
        let proc_root = File::open("/proc")?;
        fs_kind(&proc_root, libc::PROC_SUPER_MAGIC)?;
        let name = CString::new(pid.to_string()).map_err(io::Error::other)?;
        let process = open_at(
            &proc_root,
            &name,
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?;
        let process_identity = identity(&process)?;
        birth(&small(&process, c"stat")?, pid, start)?;
        let root = open_at(&process, c"root", libc::O_PATH | libc::O_DIRECTORY)?;
        let userns = open_at(&process, c"ns/user", libc::O_RDONLY)?;
        fs_kind(&userns, 0x6e736673)?;
        require(
            unsafe { libc::ioctl(userns.as_raw_fd(), 0xb703 as libc::c_ulong) }
                == libc::CLONE_NEWUSER,
            "native leaf held namespace is not a user namespace",
        )?;
        require(
            identity(&userns)? == main_facts.persistent_data.user_namespace,
            "native leaf user namespace differs from the actual persistent owner",
        )?;
        let uid_map = id_map(&small(&process, c"uid_map")?)?;
        let gid_map = id_map(&small(&process, c"gid_map")?)?;
        let directories =
            HeldDirectories::capture(root, inspector, main, app, uid_map, gid_map, end)?;
        let result = Self {
            proc_root,
            process,
            process_identity,
            pidfd,
            pid,
            start,
            userns,
            directories,
            application: app_facts.clone(),
        };
        // The package metadata was observed in that one completed helper round.
        // Finish its actual process/namespace/local-directory bookend without
        // minting another round or replacing the held package descriptions.
        result.verify_process()?;
        inspector
            .require_observations_local(main, app, end)
            .map_err(io::Error::other)?;
        Ok(result)
    }
    pub(crate) fn facts(&self) -> &LeafDataFacts {
        &self.directories.facts
    }
    /// Only the four source-owned temporary package names are representable.
    /// Inspect ENOENT relative to both already held user-0 parent directories;
    /// never open a private file, enumerate user data, or follow a helper alias.
    pub(crate) fn fixture_absent(
        &self,
        inspector: &NativeApplicationInspector,
        main: &MainCustodyObservation,
        app: &ActualApplicationObservation,
        kind: crate::native_leaf_fixture_material::NativeLeafFixtureKind,
        end: Instant,
    ) -> io::Result<serde_json::Value> {
        self.verify(inspector, main, app, end)?;
        let name = CString::new(kind.package()).map_err(io::Error::other)?;
        for parent in &self.directories.leaves[..2] {
            match open_at(parent, &name, libc::O_PATH | libc::O_NOFOLLOW) {
                Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {}
                Err(error) => return Err(error),
                Ok(_) => {
                    return Err(io::Error::other(
                        "preexisting helper CE/DE entry must be preserved",
                    ));
                }
            }
        }
        self.verify(inspector, main, app, end)?;
        Ok(
            serde_json::json!({"schema":"droidloom.fixed-fixture-data-absence.v1","package":kind.package(),
            "user":0,"framework_root":self.facts().framework_root,"data_root":self.facts().data_root,
            "parents":&self.facts().directories[..2],"ce_errno":libc::ENOENT,"de_errno":libc::ENOENT,
            "private_file_bodies_read":false,"comparison_only":true}),
        )
    }
    pub(crate) fn verify(
        &self,
        inspector: &NativeApplicationInspector,
        main: &MainCustodyObservation,
        app: &ActualApplicationObservation,
        end: Instant,
    ) -> io::Result<()> {
        inspector
            .require_observations_local(main, app, end)
            .map_err(io::Error::other)?;
        require(
            app.facts() == &self.application
                && main.facts().framework.host_pid == self.pid
                && main.facts().framework.start_ticks == self.start
                && main.facts().framework.pidfd == identity(&self.pidfd)?,
            "native leaf data guard was given a different original Main/PM observation",
        )?;
        self.verify_process()?;
        self.directories.verify(inspector, main, app, end)?;
        self.verify_process()?;
        inspector
            .require_observations_local(main, app, end)
            .map_err(io::Error::other)
    }
    fn verify_process(&self) -> io::Result<()> {
        live(&self.pidfd)?;
        let name = CString::new(self.pid.to_string()).map_err(io::Error::other)?;
        require(
            identity(&self.process)? == self.process_identity
                && identity(&open_at(
                    &self.proc_root,
                    &name,
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                )?)? == self.process_identity,
            "native leaf held framework proc identity changed",
        )?;
        birth(&small(&self.process, c"stat")?, self.pid, self.start)?;
        require(
            identity(&open_at(
                &self.process,
                c"root",
                libc::O_PATH | libc::O_DIRECTORY,
            )?)? == self.facts().framework_root,
            "native leaf process root changed",
        )?;
        require(
            identity(&self.userns)? == self.facts().user_namespace
                && identity(&open_at(&self.process, c"ns/user", libc::O_RDONLY)?)?
                    == self.facts().user_namespace
                && id_map(&small(&self.process, c"uid_map")?)? == self.facts().uid_map
                && id_map(&small(&self.process, c"gid_map")?)? == self.facts().gid_map,
            "native leaf namespace or actual ID maps changed",
        )?;
        self.directories.verify_local()?;
        birth(&small(&self.process, c"stat")?, self.pid, self.start)?;
        live(&self.pidfd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn fixture() -> (tempfile::TempDir, HeldDirectories) {
        let d = tempfile::tempdir().unwrap();
        for path in [
            "data/user/0/org.example.app",
            "data/user_de/0/org.example.app",
        ] {
            fs::create_dir_all(d.path().join(path)).unwrap();
        }
        let root = File::open(d.path()).unwrap();
        let mut main = crate::main_custody::tests::sample();
        main.framework.root = identity(&root).unwrap();
        let data = directory(&File::open(d.path().join("data")).unwrap(), "/data").unwrap();
        main.persistent_data.backings[0].framework_root = MainMountRoot {
            device: data.device,
            inode: data.inode,
            mount_id: data.mount_id,
            mode: data.mode,
            uid: data.host_uid,
            gid: data.host_gid,
        };
        let app = ApplicationInspection {
            package: "org.example.app".into(),
            user: 0,
            uid: 10001,
            version_code: 1,
            epoch: main.epoch.clone(),
            apks: Vec::new(),
        };
        let uid = root.metadata().unwrap().uid();
        let gid = root.metadata().unwrap().gid();
        // Exercise the fixed path and stable-field comparison on actual private
        // fixture inodes. This test-only projection is not a live normal Main,
        // client round, or ActualLeafDirectoryMetadata constructor.
        let paths = package_paths(&app.package, app.user).unwrap();
        let leaves: [File; 4] = paths
            .iter()
            .map(|p| rooted(&root, p).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let values: [LeafDirectory; 4] = leaves
            .iter()
            .zip(&paths)
            .map(|(f, p)| directory(f, &format!("/{p}")).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let held = HeldDirectories {
            data: rooted(&root, "data").unwrap(),
            root,
            leaves,
            facts: LeafDataFacts {
                schema: "droidloom.native-leaf-data.v1".into(),
                package: app.package,
                user: 0,
                android_uid: app.uid,
                mapped_host_uid: uid,
                framework_root: main.framework.root,
                user_namespace: main.persistent_data.user_namespace,
                uid_map: id_map(&format!("10001 {uid} 1\n")).unwrap(),
                gid_map: id_map(&format!("10001 {gid} 1\n")).unwrap(),
                data_root: data,
                directories: values,
            },
        };
        verify_fixture(&held).unwrap();
        (d, held)
    }
    fn fixture_rows(held: &HeldDirectories) -> io::Result<[DirectoryMetadata; 4]> {
        let paths = package_paths(&held.facts.package, held.facts.user)?;
        let ce = rooted(&held.root, &paths[2])?;
        let de = rooted(&held.root, &paths[3])?;
        let mut rows = Vec::new();
        for f in [&held.leaves[2], &held.leaves[3], &ce, &de] {
            let v = directory(f, "test comparison")?;
            rows.push(DirectoryMetadata {
                device: v.device,
                inode: v.inode,
                mount_id: v.mount_id,
                mode: v.mode,
                host_uid: v.host_uid,
                host_gid: v.host_gid,
            });
        }
        rows.try_into()
            .map_err(|_| io::Error::other("test directory row count"))
    }
    fn verify_fixture(held: &HeldDirectories) -> io::Result<()> {
        held.verify_local()?;
        held.compare_packages(&fixture_rows(held)?)?;
        held.verify_local()
    }
    #[test]
    fn native_leaf_data_holds_current_working_directories_across_legitimate_contents() {
        let (d, held) = fixture();
        fs::create_dir(d.path().join("data/user/0/org.example.app/new-child")).unwrap();
        fs::write(
            d.path().join("data/user/0/org.example.app/new-child/file"),
            b"private fixture",
        )
        .unwrap();
        verify_fixture(&held).unwrap();
        assert_eq!(held.facts.directories.len(), 4);
        assert_ne!(
            held.facts.directories[2].inode,
            held.facts.directories[3].inode
        );
    }
    #[test]
    fn native_leaf_data_rejects_named_directory_substitution_while_holding_original() {
        let (d, held) = fixture();
        let p = d.path().join("data/user/0/org.example.app");
        fs::rename(&p, p.with_file_name("retained")).unwrap();
        fs::create_dir(&p).unwrap();
        assert!(verify_fixture(&held).is_err());
    }
    #[test]
    fn native_leaf_data_rejects_final_symlink_and_escapes_but_supports_normal_intermediate_link() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("data/user")).unwrap();
        fs::create_dir_all(d.path().join("data/data/org.example.app")).unwrap();
        symlink("/data/data", d.path().join("data/user/0")).unwrap();
        let root = File::open(d.path()).unwrap();
        let got = rooted(&root, "data/user/0/org.example.app").unwrap();
        assert_eq!(
            identity(&got).unwrap(),
            identity(&File::open(d.path().join("data/data/org.example.app")).unwrap()).unwrap()
        );
        symlink(
            "/data/data/org.example.app",
            d.path().join("data/data/another"),
        )
        .unwrap();
        assert!(rooted(&root, "data/data/another").is_err());
        assert!(rooted(&root, "../outside").is_err());
        symlink("/proc/self/fd/0", d.path().join("escape")).unwrap();
        assert!(rooted(&root, "escape").is_err());
    }
    #[test]
    fn native_leaf_data_requires_exact_uid_mapping_and_fixed_user_package_paths() {
        let rows = id_map("0 2000000 1000\n1000 1000 1\n1001 2001001 64535\n").unwrap();
        assert_eq!(mapped(&rows, 10123).unwrap(), 2010123);
        assert!(mapped(&rows, 70000).is_err());
        assert!(id_map("0 1000 10\n9 2000 10\n").is_err());
        assert!(id_map("0 1000 10\n20 1009 10\n").is_err());
        assert!(id_map("0 4294967295 2\n").is_err());
        for (p, u) in [
            ("../pkg", 0),
            ("a/evil.b", 0),
            ("a..b", 0),
            ("org.example.app", 1),
        ] {
            assert!(package_paths(p, u).is_err());
        }
    }
    #[test]
    fn native_leaf_data_rejects_foreign_root_and_changed_owner_without_image_identity_fiction() {
        let (d, held) = fixture();
        let mut altered = held.facts.data_root.clone();
        altered.inode += 1;
        let expected = MainMountRoot {
            device: altered.device,
            inode: altered.inode,
            mount_id: altered.mount_id,
            mode: altered.mode,
            uid: altered.host_uid,
            gid: altered.host_gid,
        };
        assert!(root_matches(&held.facts.data_root, &expected).is_err());
        use std::os::unix::fs::PermissionsExt;
        let p = d.path().join("data/user_de/0/org.example.app");
        let changed = fs::metadata(&p).unwrap().mode() ^ 0o001;
        fs::set_permissions(&p, fs::Permissions::from_mode(changed & 0o7777)).unwrap();
        assert!(verify_fixture(&held).is_err());
    }
    #[test]
    fn native_leaf_data_observed_pairs_cannot_refresh_original_stable_metadata() {
        let (_d, held) = fixture();
        let good = fixture_rows(&held).unwrap();
        held.compare_packages(&good).unwrap();
        for field in 0..6 {
            let mut bad = good;
            for index in [0, 2] {
                match field {
                    0 => bad[index].device += 1,
                    1 => bad[index].inode += 1,
                    2 => bad[index].mount_id += 1,
                    3 => bad[index].mode ^= 0o001,
                    4 => bad[index].host_uid += 1,
                    _ => bad[index].host_gid += 1,
                }
            }
            assert!(held.compare_packages(&bad).is_err());
        }
    }
}
