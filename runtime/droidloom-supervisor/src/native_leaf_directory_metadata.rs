//! Fixed comparison wire for a normal-factory directory metadata round.
//!
//! None of these deserializable values is an owner or a directory capability.
//! The original control peer, factory, helper PIDFD and the four actual O_PATH
//! descriptions are admitted independently. Only the client adapter can mint
//! the live observation after the same factory has really reaped its child.
use crate::control::application_probe::ApplicationInspection;
use crate::control::{ActualApplicationObservation, MainCustodyObservation};
use crate::main_custody::{MainDataRole, MainNodeIdentity, RuntimeMainCustody};
use crate::native_leaf_baseline_data::IdMapRange;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

pub(crate) const SCHEMA: &str = "droidloom.native-leaf-directory-metadata.v1";
// Distinct first byte from JSON and the existing package/APK transports.
pub(crate) const MAGIC: &[u8; 8] = b"\xD4LMD001!";
pub(crate) const CONTEXT: &str = "u:r:droidloom_native_leaf_metadata:s0:c0.c1023";
pub(crate) const APPARMOR: &str = "droidloom-instance-factory (enforce)";
pub(crate) const ROUND_LIMIT: Duration = Duration::from_secs(5);
// Leave room for the fixed authenticated factory envelope (32 KiB total).
pub(crate) const MAX_BEGIN_BYTES: usize = 24 * 1024;
pub(crate) const MAX_REPLY_BYTES: usize = 16 * 1024;
pub(crate) const DIRECTORY_FDS: [i32; 4] = [8, 9, 10, 11];

fn need(ok: bool, reason: &'static str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(reason.into()) }
}

pub(crate) fn monotonic_ns() -> Result<u64, String> {
    let mut now: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    need(
        now.tv_sec >= 0 && (0..1_000_000_000).contains(&now.tv_nsec),
        "directory metadata monotonic clock is malformed",
    )?;
    (now.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|v| v.checked_add(now.tv_nsec as u64))
        .ok_or_else(|| "directory metadata clock overflow".into())
}

pub(crate) fn deadline(ns: u64) -> Result<Instant, String> {
    let start = Instant::now();
    let left = ns
        .checked_sub(monotonic_ns()?)
        .filter(|v| *v != 0 && u128::from(*v) <= ROUND_LIMIT.as_nanos())
        .ok_or_else(|| {
            "directory metadata deadline is expired or exceeds its one round".to_owned()
        })?;
    start
        .checked_add(Duration::from_nanos(left))
        .ok_or_else(|| "directory metadata deadline overflow".into())
}

fn map_shape(rows: &[IdMapRange]) -> Result<(), String> {
    need(
        !rows.is_empty() && rows.len() <= 340,
        "directory metadata ID map count differs",
    )?;
    for (i, a) in rows.iter().enumerate() {
        need(
            a.count != 0
                && [a.inside, a.outside]
                    .into_iter()
                    .all(|start| u64::from(start) + u64::from(a.count) <= 1_u64 << 32),
            "directory metadata ID map range differs",
        )?;
        for b in &rows[i + 1..] {
            for (x, y) in [(a.inside, b.inside), (a.outside, b.outside)] {
                need(
                    u64::from(x) + u64::from(a.count) <= u64::from(y)
                        || u64::from(y) + u64::from(b.count) <= u64::from(x),
                    "directory metadata ID maps overlap",
                )?;
            }
        }
    }
    Ok(())
}

/// All paths, roles, operations and FD ordinals are fixed by source. These
/// fields only compare the caller's existing actual Main/PM and namespace
/// observations with the normal owner's independently held generation.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Begin {
    schema: String,
    nonce: [u8; 16],
    deadline_monotonic_ns: u64,
    main: RuntimeMainCustody,
    application: ApplicationInspection,
    uid_map: Vec<IdMapRange>,
    gid_map: Vec<IdMapRange>,
    host_user_namespace: MainNodeIdentity,
}

impl Begin {
    /// The adapter must first call require_observations_local on its same live
    /// inspector. Saved JSON cannot call this constructor with opaque tokens.
    pub(crate) fn from_observed(
        main: &MainCustodyObservation,
        application: &ActualApplicationObservation,
        uid_map: &[IdMapRange],
        gid_map: &[IdMapRange],
        host_user_namespace: MainNodeIdentity,
        original_end: Instant,
    ) -> Result<Self, String> {
        let started = Instant::now();
        let end = original_end.min(started + ROUND_LIMIT);
        need(
            end > started,
            "directory metadata original end already expired",
        )?;
        let mut nonce = [0; 16];
        let count =
            unsafe { libc::syscall(libc::SYS_getrandom, nonce.as_mut_ptr(), nonce.len(), 0_u32) };
        need(
            count == nonce.len() as libc::c_long && nonce != [0; 16],
            "directory metadata nonce unavailable",
        )?;
        // CLOCK_MONOTONIC is sampled before the Instant bookend. The tiny
        // sampling difference can only shorten the inherited deadline.
        let sampled_ns = monotonic_ns()?;
        let sampled = Instant::now();
        need(
            end > sampled,
            "directory metadata nonce consumed the original end",
        )?;
        let remaining = u64::try_from(end.duration_since(sampled).as_nanos())
            .map_err(|_| "directory metadata time conversion overflow".to_owned())?;
        let deadline_monotonic_ns = sampled_ns
            .checked_add(remaining)
            .ok_or_else(|| "directory metadata time overflow".to_owned())?;
        let value = Self {
            schema: SCHEMA.into(),
            nonce,
            deadline_monotonic_ns,
            main: main.facts().clone(),
            application: application.facts().clone(),
            uid_map: uid_map.to_vec(),
            gid_map: gid_map.to_vec(),
            host_user_namespace,
        };
        value.validate()?;
        Ok(value)
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        need(
            self.schema == SCHEMA && self.nonce != [0; 16],
            "directory metadata request schema/nonce differs",
        )?;
        self.main.validate(&self.application.epoch)?;
        crate::native_leaf_baseline_data::package_paths(
            &self.application.package,
            self.application.user,
        )
        .map_err(|e| e.to_string())?;
        need(
            self.main.persistent_data.original_copy_origin.is_some(),
            "directory metadata requires the actual original-to-working lineage",
        )?;
        need(
            self.host_user_namespace.device != 0 && self.host_user_namespace.inode != 0,
            "directory metadata host user namespace is absent",
        )?;
        map_shape(&self.uid_map)?;
        map_shape(&self.gid_map)?;
        self.mapped_host_uid()?;
        self.deadline()?;
        Ok(())
    }
    pub(crate) fn nonce(&self) -> [u8; 16] {
        self.nonce
    }
    pub(crate) fn main(&self) -> &RuntimeMainCustody {
        &self.main
    }
    pub(crate) fn application(&self) -> &ApplicationInspection {
        &self.application
    }
    pub(crate) fn uid_map(&self) -> &[IdMapRange] {
        &self.uid_map
    }
    pub(crate) fn gid_map(&self) -> &[IdMapRange] {
        &self.gid_map
    }
    pub(crate) fn host_user_namespace(&self) -> MainNodeIdentity {
        self.host_user_namespace
    }
    pub(crate) fn deadline_ns(&self) -> u64 {
        self.deadline_monotonic_ns
    }
    pub(crate) fn deadline(&self) -> Result<Instant, String> {
        deadline(self.deadline_monotonic_ns)
    }
    pub(crate) fn mapped_host_uid(&self) -> Result<u32, String> {
        crate::native_leaf_baseline_data::mapped(&self.uid_map, self.application.uid)
            .map_err(|e| e.to_string())
    }
    pub(crate) fn data_device(&self) -> Result<u64, String> {
        self.main
            .persistent_data
            .backings
            .iter()
            .find(|b| b.role == MainDataRole::Data)
            .map(|b| b.framework_root.device)
            .ok_or_else(|| "directory metadata data backing absent".into())
    }
    pub(crate) fn bytes(&self) -> Result<Vec<u8>, String> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        need(
            bytes.len() <= MAX_BEGIN_BYTES,
            "directory metadata begin exceeds bound",
        )?;
        Ok(bytes)
    }
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, String> {
        need(
            !bytes.is_empty() && bytes.len() <= MAX_BEGIN_BYTES,
            "directory metadata begin framing differs",
        )?;
        let value: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        value.validate()?;
        need(
            serde_json::to_vec(&value).map_err(|e| e.to_string())? == bytes,
            "directory metadata begin is not the fixed complete encoding",
        )?;
        Ok(value)
    }
}

/// Same stable six fields as the existing LeafDirectory. All IDs are observed
/// in the original host user namespace; statx retains each descriptor's mount.
/// Business activity may change nlink/size/mtime/ctime, so they are not silently
/// substituted for the original stable-directory comparison.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryMetadata {
    pub(crate) device: u64,
    pub(crate) inode: u64,
    pub(crate) mount_id: u64,
    pub(crate) mode: u32,
    pub(crate) host_uid: u32,
    pub(crate) host_gid: u32,
}
impl DirectoryMetadata {
    pub(crate) fn validate(&self, device: u64, mapped_uid: u32) -> Result<(), String> {
        need(
            self.device == device
                && self.inode != 0
                && self.mount_id != 0
                && self.mode & libc::S_IFMT == libc::S_IFDIR
                && self.mode & !0o177777 == 0
                && self.host_uid == mapped_uid,
            "directory metadata type/filesystem/actual mapped UID differs",
        )
    }
}

/// Exact order: held CE, held DE, independently reopened CE, independently
/// reopened DE. This is output/comparison only, never a new named-path grant.
pub(crate) fn compare_directories(
    rows: &[DirectoryMetadata; 4],
    device: u64,
    uid: u32,
) -> Result<(), String> {
    for row in rows {
        row.validate(device, uid)?;
    }
    need(
        rows[0] == rows[2] && rows[1] == rows[3],
        "held and independently named CE/DE metadata differ",
    )?;
    need(
        (rows[0].device, rows[0].inode) != (rows[1].device, rows[1].inode),
        "CE and DE alias one inode",
    )
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Birth {
    pub(crate) pid: u32,
    pub(crate) pidfd: MainNodeIdentity,
    pub(crate) host_user_namespace: MainNodeIdentity,
}
impl Birth {
    pub(crate) fn validate(&self, begin: &Begin) -> Result<(), String> {
        need(
            self.pid > 1
                && self.pidfd.inode != 0
                && self.host_user_namespace == begin.host_user_namespace(),
            "directory metadata child birth or host user namespace differs",
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observed {
    pub(crate) nonce: [u8; 16],
    pub(crate) sequence: u32,
    pub(crate) directories: [DirectoryMetadata; 4],
}
impl Observed {
    pub(crate) fn validate(&self, begin: &Begin) -> Result<(), String> {
        need(
            self.nonce == begin.nonce() && self.sequence == 1,
            "directory metadata reply belongs to another round/phase",
        )?;
        compare_directories(
            &self.directories,
            begin.data_device()?,
            begin.mapped_host_uid()?,
        )
    }
    pub(crate) fn digest(&self) -> Result<String, String> {
        use sha2::Digest;
        let raw = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        Ok(format!("{:x}", sha2::Sha256::digest(raw)))
    }
}

/// The first public stream reply carries exactly the private child channel and
/// that child's actual clone3 PIDFD. Complete carries no descriptors and only
/// follows an authenticated factory response with actual waitid(CLD_EXITED,0).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "phase", deny_unknown_fields)]
pub(crate) enum ServerFrame {
    Ready {
        nonce: [u8; 16],
        birth: Birth,
    },
    Complete {
        nonce: [u8; 16],
        birth: Birth,
        observed_sha256: String,
        waitid_code: i32,
        waitid_status: i32,
    },
    Rejected {
        nonce: [u8; 16],
        reason: String,
    },
}

/// One direct client-to-child request, carrying exactly the four O_PATH
/// descriptions, and one descriptor-free response. No path, UID, role, opcode
/// selector, namespace, arbitrary stat mask, or replacement end can be sent.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "phase", deny_unknown_fields)]
pub(crate) enum ChildFrame {
    Observe { nonce: [u8; 16], sequence: u32 },
    Observed { value: Observed },
    Rejected { nonce: [u8; 16] },
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rows() -> [DirectoryMetadata; 4] {
        let ce = DirectoryMetadata {
            device: 91,
            inode: 101,
            mount_id: 331,
            mode: libc::S_IFDIR | 0o700,
            host_uid: 1010017,
            host_gid: 1020000,
        };
        let de = DirectoryMetadata {
            inode: 102,
            mount_id: 332,
            ..ce
        };
        [ce, de, ce, de]
    }
    #[test]
    fn directory_metadata_uses_host_uid_and_keeps_named_mount_and_gid_bookends() {
        let good = rows();
        compare_directories(&good, 91, 1010017).unwrap();
        assert!(compare_directories(&good, 91, 10017).is_err());
        for field in 0..6 {
            let mut bad = good;
            let r = &mut bad[2];
            match field {
                0 => r.device += 1,
                1 => r.inode += 1,
                2 => r.mount_id += 1,
                3 => r.mode ^= 0o100,
                4 => r.host_uid += 1,
                _ => r.host_gid += 1,
            }
            assert!(compare_directories(&bad, 91, 1010017).is_err());
        }
        let mut alias = good;
        alias[1] = alias[0];
        alias[3] = alias[0];
        assert!(compare_directories(&alias, 91, 1010017).is_err());
    }
    #[test]
    fn directory_metadata_rejects_regular_files_and_malformed_actual_id_maps() {
        let mut bad = rows();
        bad[0].mode = libc::S_IFREG | 0o400;
        bad[2] = bad[0];
        assert!(compare_directories(&bad, 91, 1010017).is_err());
        map_shape(&[IdMapRange {
            inside: 0,
            outside: 1_000_000,
            count: 65536,
        }])
        .unwrap();
        for values in [
            vec![],
            vec![IdMapRange {
                inside: 0,
                outside: 0,
                count: 0,
            }],
            vec![IdMapRange {
                inside: u32::MAX,
                outside: 0,
                count: 2,
            }],
            vec![
                IdMapRange {
                    inside: 0,
                    outside: 100,
                    count: 10,
                },
                IdMapRange {
                    inside: 9,
                    outside: 200,
                    count: 10,
                },
            ],
            vec![
                IdMapRange {
                    inside: 0,
                    outside: 100,
                    count: 10,
                },
                IdMapRange {
                    inside: 20,
                    outside: 109,
                    count: 10,
                },
            ],
        ] {
            assert!(map_shape(&values).is_err());
        }
    }
    #[test]
    fn directory_metadata_wire_has_no_path_or_time_override() {
        let value = serde_json::to_value(ChildFrame::Observe {
            nonce: [3; 16],
            sequence: 0,
        })
        .unwrap();
        for name in ["path", "uid", "context", "deadline", "mask", "fd"] {
            let mut forged = value.clone();
            forged[name] = serde_json::json!("caller-selected");
            assert!(serde_json::from_value::<ChildFrame>(forged).is_err());
        }
        assert!(deadline(0).is_err());
        assert!(deadline(monotonic_ns().unwrap() + 6_000_000_000).is_err());
    }
}
