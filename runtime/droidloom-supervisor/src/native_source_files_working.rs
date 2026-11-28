//! Working-only comparisons of the actual cold-published CURRENT objects.
//! This child reuses the original fixed fsuid worker thread. It adds no path,
//! UID, label setter or operation chosen by a caller.
use super::*;
use crate::native_working_contract::current_publication as publication;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn before_end(end: Instant) -> io::Result<()> {
    need(
        Instant::now() < end,
        "Working CURRENT metadata exhausted the original end",
    )
}
fn names(file: &File, directory: bool) -> io::Result<Vec<u8>> {
    let mut out = vec![0u8; 65536];
    let n = if directory {
        // Selected x86-64 listxattrat(dfd, pathname, flags, list, size).
        // "." follows the already retained O_PATH directory, without an
        // ordinary directory open/read or a procfd magic-link substitution.
        unsafe {
            libc::syscall(
                465,
                file.as_raw_fd(),
                c".".as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
                out.as_mut_ptr(),
                out.len(),
            )
        }
    } else {
        unsafe {
            libc::flistxattr(file.as_raw_fd(), out.as_mut_ptr().cast(), out.len()) as libc::c_long
        }
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    need(
        n as usize <= out.len(),
        "Working CURRENT xattr names overflow",
    )?;
    out.truncate(n as usize);
    need(
        out.is_empty() || out.last() == Some(&0),
        "Working CURRENT xattr names lack a terminal NUL",
    )?;
    Ok(out)
}
fn attribute_names(raw: &[u8]) -> io::Result<Vec<CString>> {
    need(
        raw.is_empty() || raw.last() == Some(&0),
        "Working CURRENT attribute list is incomplete",
    )?;
    let mut result = Vec::new();
    if raw.is_empty() {
        return Ok(result);
    }
    let mut seen = std::collections::BTreeSet::new();
    for part in raw[..raw.len() - 1].split(|b| *b == 0) {
        need(
            !part.is_empty(),
            "Working CURRENT attribute inventory has an empty interior name",
        )?;
        let name = std::str::from_utf8(part).map_err(io::Error::other)?;
        need(
            part.len() <= 255 && result.len() < 256 && seen.insert(name.to_owned()),
            "Working CURRENT attributes exceed their complete unique source roster",
        )?;
        result.push(CString::new(part).map_err(io::Error::other)?);
    }
    Ok(result)
}
fn full_attributes(
    file: &File,
    directory: bool,
    end: Instant,
) -> io::Result<BTreeMap<String, String>> {
    before_end(end)?;
    let before = if directory {
        directory_identity(file)?
    } else {
        identity(&file.metadata()?)?
    };
    let list = names(file, directory)?;
    let mut total = 0usize;
    let mut result = BTreeMap::new();
    for name in attribute_names(&list)? {
        before_end(end)?;
        let mut bytes = vec![0u8; 65536];
        let n = if directory {
            let args = XattrArgs {
                value: bytes.as_mut_ptr() as u64,
                size: bytes.len() as u32,
                flags: 0,
            };
            unsafe {
                libc::syscall(
                    464,
                    file.as_raw_fd(),
                    c".".as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                    name.as_ptr(),
                    &args,
                    std::mem::size_of::<XattrArgs>(),
                )
            }
        } else {
            unsafe {
                libc::fgetxattr(
                    file.as_raw_fd(),
                    name.as_ptr(),
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                ) as libc::c_long
            }
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        need(
            n as usize <= bytes.len(),
            "Working CURRENT attribute result overflow",
        )?;
        total = total
            .checked_add(name.as_bytes().len() + n as usize)
            .ok_or_else(|| deny("Working CURRENT attribute count overflow"))?;
        need(
            total <= 1024 * 1024,
            "Working CURRENT complete attributes exceed source bound",
        )?;
        let name = name.into_string().map_err(io::Error::other)?;
        need(
            result
                .insert(name, publication::encode(&bytes[..n as usize]))
                .is_none(),
            "Working CURRENT duplicate attribute",
        )?;
    }
    need(
        names(file, directory)? == list
            && (if directory {
                directory_identity(file)?
            } else {
                identity(&file.metadata()?)?
            }) == before,
        "Working CURRENT complete attributes changed during readback",
    )?;
    before_end(end)?;
    Ok(result)
}
fn current_attributes(file: &File, end: Instant) -> io::Result<BTreeMap<String, String>> {
    // user.* xattrs follow the same fsuid as the user-owned CURRENT body.
    // The invoking root thread never changes identity.
    worker(|| user_files(|| full_attributes(file, false, end)))
}
fn compare_node(
    node: &publication::Node,
    index: usize,
    actual: [u64; 9],
    attributes: &BTreeMap<String, String>,
    initial: bool,
) -> io::Result<()> {
    node.validate(index)?;
    let identity_equal = if index < 2 && !initial {
        actual[..6] == node.f9[..6]
    } else {
        actual == node.f9
    };
    need(
        identity_equal && attributes == &node.attributes,
        "Working CURRENT actual F9/attributes differ from the boot-bound normal publication",
    )
}
fn parent_metadata(
    parents: &Parents,
    source: &publication::Publication,
    expected: &[[u64; 9]; 2],
    end: Instant,
) -> io::Result<()> {
    need(
        parents.rows.len() == 5,
        "Working CURRENT original parent OFDs missing",
    )?;
    for (index, parent_index) in [(0usize, 3usize), (1, 4)] {
        before_end(end)?;
        let row = &parents.rows[parent_index];
        let before = identity(&row.file.metadata()?)?;
        let attributes = full_attributes(&row.file, true, end)?;
        compare_node(&source.nodes[index], index, before, &attributes, false)?;
        need(
            before == expected[index],
            "Working CURRENT parent clock changed outside its actual CAS lineage",
        )?;
        need(
            identity(&row.file.metadata()?)? == before,
            "Working CURRENT parent changed during its exact attribute comparison",
        )?;
    }
    before_end(end)
}
impl NativeSourceLock {
    pub(crate) fn open_working(
        index: usize,
        source: &publication::Publication,
        end: Instant,
    ) -> io::Result<Self> {
        before_end(end)?;
        source.validate(&source.candidate_id)?;
        let node = source.lock(index)?;
        node.validate(publication::LOCK_INDEXES[index])?;
        let lock = Self::open(index, node.f9, true)?;
        lock.working_metadata(source, end, &[source.nodes[0].f9, source.nodes[1].f9])?;
        Ok(lock)
    }
    pub(crate) fn guard_working(
        &self,
        source: &publication::Publication,
        end: Instant,
        parents: &[[u64; 9]; 2],
    ) -> io::Result<()> {
        before_end(end)?;
        need(
            self.pid == std::process::id() && self.index < publication::LOCK_INDEXES.len(),
            "Working source lock belongs to another process/index",
        )?;
        let node = source.lock(self.index)?;
        need(
            self.pin == node.f9,
            "Working source lock is not the precise post-publication inode",
        )?;
        self.guard()?;
        self.working_metadata(source, end, parents)
    }
    fn working_metadata(
        &self,
        source: &publication::Publication,
        end: Instant,
        parents: &[[u64; 9]; 2],
    ) -> io::Result<()> {
        before_end(end)?;
        need(
            self.index < publication::LOCK_INDEXES.len(),
            "Working source lock index",
        )?;
        let node = source.lock(self.index)?;
        need(
            self.pin == node.f9,
            "Working source lock is not the boot-bound post-publication inode",
        )?;
        let flags = unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GETFL) };
        need(
            flags >= 0
                && flags & libc::O_ACCMODE == libc::O_RDONLY
                && identity(&self.file.metadata()?)? == self.pin,
            "Working source lock must retain its actual read-only description",
        )?;
        let attributes = full_attributes(&self.file, false, end)?;
        compare_node(
            node,
            publication::LOCK_INDEXES[self.index],
            identity(&self.file.metadata()?)?,
            &attributes,
            true,
        )?;
        parent_metadata(&self.parents, source, parents, end)?;
        need(
            named(self.parents.last().as_raw_fd(), LOCK_NAMES[self.index])? == self.pin
                && identity(&self.file.metadata()?)? == self.pin,
            "Working source lock name changed after complete metadata comparison",
        )?;
        before_end(end)
    }
}
impl NativeCurrent {
    pub(crate) fn capture_working(
        source: &publication::Publication,
        end: Instant,
    ) -> io::Result<Self> {
        before_end(end)?;
        source.validate(&source.candidate_id)?;
        let current = Self::capture()?;
        let node = &source.nodes[2];
        compare_node(
            node,
            2,
            identity(&current.file.metadata()?)?,
            &current_attributes(&current.file, end)?,
            true,
        )?;
        need(
            current.pin == node.f9
                && current.raw.len() as u64 == source.private_preimage.bytes
                && format!("{:x}", Sha256::digest(&current.raw)) == source.private_preimage.sha256,
            "Working initial CURRENT differs from the cold original whole-body copy",
        )?;
        parent_metadata(
            &current.parents,
            source,
            &[source.nodes[0].f9, source.nodes[1].f9],
            end,
        )?;
        need(
            named(current.parents.last().as_raw_fd(), CURRENT_NAME)? == node.f9
                && identity(&current.file.metadata()?)? == node.f9,
            "Working initial CURRENT name changed after complete metadata comparison",
        )?;
        before_end(end)?;
        Ok(current)
    }
}

/// Descriptive metadata from this same process's actual successful fixed CAS.
/// It cannot be deserialized, cloned or constructed from a returned boolean.
pub(crate) struct WorkingCurrentCas<'a> {
    before: &'a NativeCurrent,
    after: [u64; 9],
    parents: [[u64; 9]; 2],
    attributes: [BTreeMap<String, String>; 2],
    end: Instant,
    after_file: File,
    after_raw: Vec<u8>,
    after_attributes: BTreeMap<String, String>,
}
fn advance_parent_clocks(
    source: &publication::Publication,
    before: [[u64; 9]; 2],
    after: [[u64; 9]; 2],
    attributes: &[BTreeMap<String, String>; 2],
) -> io::Result<[[u64; 9]; 2]> {
    need(
        before == [source.nodes[0].f9, source.nodes[1].f9],
        "Working directory CAS does not start at the boot-bound complete publication",
    )?;
    compare_node(&source.nodes[0], 0, after[0], &attributes[0], true)?;
    compare_node(&source.nodes[1], 1, after[1], &attributes[1], false)?;
    Ok(after)
}
impl WorkingCurrentCas<'_> {
    /// The old NativeCurrent is borrowed. Only after_file adds one live OFD.
    pub(crate) const fn additional_descriptor_bound() -> usize {
        1
    }
    fn guard(&self) -> io::Result<()> {
        before_end(self.end)?;
        worker(|| user_files(|| self.before.parents.guard()))?;
        need(
            self.before.pid == std::process::id()
                && self.after[0] == self.before.pin[0]
                && self.after[..2] != self.before.pin[..2],
            "Working CURRENT CAS lacks its actual same-process replacement",
        )?;
        let old = identity(&self.before.file.metadata()?)?;
        need(
            old[..5] == self.before.pin[..5]
                && old[5] == 0
                && old[6..8] == self.before.pin[6..8]
                && old[8] >= self.before.pin[8]
                && body(&self.before.file, old[6])? == self.before.raw
                && named(self.before.parents.last().as_raw_fd(), CURRENT_NAME)? == self.after,
            "Working CURRENT CAS did not retain the exact old inode and observe its actual new name",
        )?;
        need(
            identity(&self.after_file.metadata()?)? == self.after
                && body(&self.after_file, self.after[6])? == self.after_raw
                && current_attributes(&self.after_file, self.end)? == self.after_attributes
                && identity(&self.after_file.metadata()?)? == self.after,
            "Working CURRENT CAS successor lost its held complete bytes or attributes",
        )?;
        for (index, parent_index) in [(0usize, 3usize), (1, 4)] {
            let file = &self.before.parents.rows[parent_index].file;
            need(
                identity(&file.metadata()?)? == self.parents[index]
                    && full_attributes(file, true, self.end)? == self.attributes[index]
                    && identity(&file.metadata()?)? == self.parents[index],
                "Working CURRENT actual CAS directory changed after its source-owned mutation",
            )?;
        }
        worker(|| user_files(|| self.before.parents.guard()))?;
        before_end(self.end)
    }
    pub(crate) fn file_identity(&self) -> [u64; 9] {
        self.after
    }
    pub(crate) fn parent_evolution(
        &self,
        source: &publication::Publication,
        before: [[u64; 9]; 2],
        end: Instant,
    ) -> io::Result<[[u64; 9]; 2]> {
        source.validate(&source.candidate_id)?;
        need(
            end == self.end && self.before.pin == source.nodes[2].f9,
            "Working CURRENT CAS belongs to another original preimage or end",
        )?;
        self.guard()?;
        need(
            current_attributes(&self.before.file, end)? == source.nodes[2].attributes
                && self.after_attributes == source.nodes[2].attributes,
            "Working CURRENT retired preimage attributes changed during CAS",
        )?;
        let after = advance_parent_clocks(source, before, self.parents, &self.attributes)?;
        self.guard()?;
        Ok(after)
    }
}
impl NativeCurrent {
    pub(crate) fn replace_working<'a>(
        &'a self,
        after: &[u8],
        release: &str,
        end: Instant,
        renamed: &mut bool,
    ) -> io::Result<WorkingCurrentCas<'a>> {
        // The unchanged normal fsuid worker performs the one real CAS.
        // The existing caller's flag remains true after any post-rename error;
        // failed or unknown completion never produces this opaque observation.
        let result = self.replace(after, release, Some(end), renamed)?;
        need(
            *renamed,
            "Working CURRENT metadata cannot arise from an uncommitted result",
        )?;
        before_end(end)?;
        need(
            self.parents.rows.len() == 5,
            "Working CURRENT CAS lost original parent OFDs",
        )?;
        let first = &self.parents.rows[3].file;
        let last = &self.parents.rows[4].file;
        let parents = [identity(&first.metadata()?)?, identity(&last.metadata()?)?];
        let attributes = [
            full_attributes(first, true, end)?,
            full_attributes(last, true, end)?,
        ];
        let after_file = worker(|| {
            user_files(|| {
                let file = open_at(
                    self.parents.last().as_raw_fd(),
                    CURRENT_NAME,
                    libc::O_RDONLY,
                    0,
                )?;
                need(
                    identity(&file.metadata()?)? == result && body(&file, result[6])? == after,
                    "actual CAS successor readback differs",
                )?;
                Ok(file)
            })
        })?;
        let after_attributes = current_attributes(&after_file, end)?;
        let value = WorkingCurrentCas {
            before: self,
            after: result,
            parents,
            attributes,
            end,
            after_file,
            after_raw: after.to_vec(),
            after_attributes,
        };
        value.guard()?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn working_post_locks_require_the_exact_new_ctime_and_complete_attributes() {
        let source = publication::test_fixture();
        for index in publication::LOCK_INDEXES {
            let node = &source.nodes[index];
            compare_node(node, index, node.f9, &node.attributes, true).unwrap();
            for field in 0..9 {
                let mut bad = node.f9;
                bad[field] += 1;
                assert!(
                    compare_node(node, index, bad, &node.attributes, false).is_err(),
                    "{index}:{field}"
                );
            }
            let mut bad = node.attributes.clone();
            bad.insert("user.unrelated".into(), "00".into());
            assert!(compare_node(node, index, node.f9, &bad, false).is_err());
            let mut bad = node.attributes.clone();
            bad.remove(publication::ATTRIBUTE);
            assert!(compare_node(node, index, node.f9, &bad, false).is_err());
        }
    }
    #[test]
    fn working_parent_clock_changes_do_not_waive_inode_mode_owner_or_attributes() {
        let source = publication::test_fixture();
        for index in [0usize, 1] {
            let node = &source.nodes[index];
            let mut changed = node.f9;
            changed[6] += 4096;
            changed[7] += 1;
            changed[8] += 1;
            assert!(compare_node(node, index, changed, &node.attributes, true).is_err());
            compare_node(node, index, changed, &node.attributes, false).unwrap();
            for field in 0..6 {
                let mut bad = changed;
                bad[field] += 1;
                assert!(
                    compare_node(node, index, bad, &node.attributes, false).is_err(),
                    "{index}:{field}"
                );
            }
            let mut bad = node.attributes.clone();
            bad.insert("user.unrelated".into(), "00".into());
            assert!(compare_node(node, index, changed, &bad, false).is_err());
        }
    }
    #[test]
    fn working_parent_evolution_requires_the_single_exact_cold_preimage() {
        let source = publication::test_fixture();
        let before = [source.nodes[0].f9, source.nodes[1].f9];
        let mut after = before;
        after[1][6] += 4096;
        after[1][7] += 1;
        after[1][8] += 1;
        let attrs = [
            source.nodes[0].attributes.clone(),
            source.nodes[1].attributes.clone(),
        ];
        assert_eq!(
            advance_parent_clocks(&source, before, after, &attrs).unwrap(),
            after
        );
        let mut wrong_before = before;
        wrong_before[1][8] += 1;
        assert!(advance_parent_clocks(&source, wrong_before, after, &attrs).is_err());
        let mut wrong_after = after;
        wrong_after[0][8] += 1;
        assert!(advance_parent_clocks(&source, before, wrong_after, &attrs).is_err());
        assert!(advance_parent_clocks(&source, after, after, &attrs).is_err());
    }
    #[test]
    fn working_attribute_decoder_keeps_unknown_names_and_rejects_ambiguous_inventory() {
        let names = attribute_names(b"security.selinux\0user.another\0").unwrap();
        assert_eq!(names.len(), 2);
        assert_eq!(names[1].to_bytes(), b"user.another");
        assert!(attribute_names(b"security.selinux").is_err());
        assert!(attribute_names(b"security.selinux\0security.selinux\0").is_err());
        assert!(attribute_names(b"security.selinux\0\0").is_err());
        assert!(attribute_names(b"\0").is_err());
        assert!(attribute_names(&[0xff, 0]).is_err());
        assert!(attribute_names(&[b'a'; 256]).is_err());
    }
    #[test]
    fn working_current_attributes_use_the_actual_opath_inode_and_fixed_dot() {
        use std::os::unix::fs::PermissionsExt;
        let end = Instant::now() + std::time::Duration::from_secs(10);
        let suffix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "droidloom-current-opath-{}-{suffix}",
            std::process::id()
        ));
        let moved = root.with_extension("retained");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let writer = File::open(&root).unwrap();
        assert_eq!(
            unsafe {
                libc::fsetxattr(
                    writer.as_raw_fd(),
                    c"user.current-fixture".as_ptr(),
                    b"exact".as_ptr().cast(),
                    5,
                    libc::XATTR_CREATE,
                )
            },
            0
        );
        writer.sync_all().unwrap();
        // A conventional readable fd is deliberately rejected by the reader:
        // this test must exercise the exact O_PATH ABI used by runtime.
        assert!(full_attributes(&writer, true, end).is_err());
        drop(writer);
        let path = CString::new(root.as_os_str().as_encoded_bytes()).unwrap();
        let held = open_at(libc::AT_FDCWD, &path, libc::O_PATH | libc::O_DIRECTORY, 0).unwrap();
        assert_ne!(
            unsafe { libc::fcntl(held.as_raw_fd(), libc::F_GETFL) } & libc::O_PATH,
            0
        );
        assert_eq!(
            unsafe {
                libc::fgetxattr(
                    held.as_raw_fd(),
                    c"user.current-fixture".as_ptr(),
                    std::ptr::null_mut(),
                    0,
                )
            },
            -1
        );
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
        let before = directory_identity(&held).unwrap();
        let attrs = full_attributes(&held, true, end).unwrap();
        assert_eq!(
            attrs.get("user.current-fixture").map(String::as_str),
            Some("6578616374")
        );
        assert_eq!(directory_identity(&held).unwrap(), before);
        assert_eq!(
            directory_acl(&held, c"user.current-fixture")
                .unwrap()
                .unwrap(),
            b"exact"
        );
        // Replacing the external name cannot redirect "." away from held inode.
        // The normal Parents guard separately rejects this named replacement.
        std::fs::rename(&root, &moved).unwrap();
        std::fs::create_dir(&root).unwrap();
        let held_now = directory_identity(&held).unwrap();
        assert_eq!(&held_now[..2], &before[..2]);
        assert_ne!(
            &identity(&std::fs::metadata(&root).unwrap()).unwrap()[..2],
            &before[..2]
        );
        assert_eq!(full_attributes(&held, true, end).unwrap(), attrs);
        drop(held);
        std::fs::remove_dir(&root).unwrap();
        std::fs::remove_dir(&moved).unwrap();
    }
}
