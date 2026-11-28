//! Fixed original CURRENT layout shared by the normal cold producer and runtime.
//! The ACL is a source constant. Receipts and caller-supplied metadata cannot
//! select another directory, UID, lock, ACL or publication mode.
pub const CURRENT: &str = "/home/alex/work/pocket4-android-final/CONTINUATION_CURRENT.json";
pub const DIRECTORY: &str = "/home/alex/work/pocket4-android-final";
pub const PARENTS: [&str; 5] = ["/", "home", "alex", "work", "pocket4-android-final"];
pub const CURRENT_NAME: &str = "CONTINUATION_CURRENT.json";
pub const LOCK_NAMES: [&str; 2] = [
    ".CONTINUATION_CURRENT.lock",
    ".qpr1-kernel-control-8b88.lock",
];
pub const CURRENT_LIMIT: u64 = 2 * 1024 * 1024;
pub const WORK_MODE: u32 = 0o755;
pub const DIRECTORY_MODE: u32 = 0o1770;
pub const ACCESS_XATTR: &str = "system.posix_acl_access";
pub const DEFAULT_XATTR: &str = "system.posix_acl_default";

// Linux POSIX ACL xattr v2, little endian: owner rwx; exactly named uid1000;
// owning group ---; mask; other ---. The group mode bits encode the ACL mask,
// not permission for the owning group. Sticky protects the original root-owned
// lock names from uid1000 while CURRENT and its successor remain uid1000-owned.
const fn access(permission: u8) -> [u8; 44] {
    [
        2, 0, 0, 0, 1, 0, 7, 0, 255, 255, 255, 255, 2, 0, permission, 0, 232, 3, 0, 0, 4, 0, 0, 0,
        255, 255, 255, 255, 16, 0, permission, 0, 255, 255, 255, 255, 32, 0, 0, 0, 255, 255, 255,
        255,
    ]
}
pub const BEFORE_ACCESS: [u8; 44] = access(5);
pub const ACCESS: [u8; 44] = access(7);
pub fn working_directory(mode: u32, uid: u32, gid: u32, acl: &[u8], default_absent: bool) -> bool {
    mode == (0o040000 | DIRECTORY_MODE) && uid == 0 && gid == 0 && acl == ACCESS && default_absent
}
pub fn admitted_preimage(mode: u32, uid: u32, gid: u32, acl: &[u8], default_absent: bool) -> bool {
    working_directory(mode, uid, gid, acl, default_absent)
        || (uid == 0
            && gid == 0
            && default_absent
            && matches!(mode, 0o040750 | 0o041750)
            && acl == BEFORE_ACCESS)
}

pub const LOCKS: [(&str, [u64; 9]); 2] = [
    (
        "/home/alex/work/pocket4-android-final/.CONTINUATION_CURRENT.lock",
        [
            66306,
            41719172,
            33152,
            0,
            0,
            1,
            0,
            1794130437217307659,
            1794130437217307659,
        ],
    ),
    (
        "/home/alex/work/pocket4-android-final/.qpr1-kernel-control-8b88.lock",
        [
            66306,
            41719533,
            33152,
            0,
            0,
            1,
            0,
            1794178693266232511,
            1794178693266232511,
        ],
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn current_layout_only_exact_sticky_named_user_acl_is_writable() {
        assert!(working_directory(0o041770, 0, 0, &ACCESS, true));
        for mode in [0o040770, 0o041777, 0o041750, 0o043770, 0o101770] {
            assert!(!working_directory(mode, 0, 0, &ACCESS, true));
        }
        for (uid, gid) in [(1000, 0), (0, 1000), (1000, 1000)] {
            assert!(!working_directory(0o041770, uid, gid, &ACCESS, true));
        }
        assert!(!working_directory(0o041770, 0, 0, &ACCESS, false));
        assert!(!working_directory(0o041770, 0, 0, &BEFORE_ACCESS, true));
        for index in 0..ACCESS.len() {
            let mut changed = ACCESS;
            changed[index] ^= 1;
            assert!(!working_directory(0o041770, 0, 0, &changed, true));
        }
        assert!(!working_directory(0o041770, 0, 0, &ACCESS[..43], true));
    }
    #[test]
    fn current_layout_preimage_rejects_other_owners_default_acl_and_extra_writers() {
        for mode in [0o040750, 0o041750] {
            assert!(admitted_preimage(mode, 0, 0, &BEFORE_ACCESS, true));
            assert!(!admitted_preimage(mode, 1000, 1000, &BEFORE_ACCESS, true));
            assert!(!admitted_preimage(mode, 0, 0, &BEFORE_ACCESS, false));
        }
        assert!(admitted_preimage(0o041770, 0, 0, &ACCESS, true));
        assert!(!admitted_preimage(0o040770, 0, 0, &ACCESS, true));
        let mut group = ACCESS;
        group[22..24].copy_from_slice(&7u16.to_le_bytes());
        assert!(!admitted_preimage(0o041770, 0, 0, &group, true));
        let mut user = ACCESS;
        user[16..20].copy_from_slice(&1001u32.to_le_bytes());
        assert!(!admitted_preimage(0o041770, 0, 0, &user, true));
    }
}
