//! Comparison-only normal CURRENT publication metadata for a Working boot.
//! The actual normal cold layout migration produces this projection. A decoded
//! record creates no flock, inode custody, label permission or runtime owner.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};
#[allow(dead_code)]
#[path = "native_current_layout.rs"]
mod original;

pub(crate) const PATHS: [&str; 5] = [
    "/home/alex/work",
    "/home/alex/work/pocket4-android-final",
    "/home/alex/work/pocket4-android-final/CONTINUATION_CURRENT.json",
    "/home/alex/work/pocket4-android-final/.CONTINUATION_CURRENT.lock",
    "/home/alex/work/pocket4-android-final/.qpr1-kernel-control-8b88.lock",
];
pub(crate) const LOCK_INDEXES: [usize; 2] = [3, 4];
pub(crate) const LABELS: [&str; 5] = [
    "u:object_r:p4_linux_user_home_t:s0",
    "u:object_r:p4_linux_working_current_dir_t:s0",
    "u:object_r:p4_linux_working_current_t:s0",
    "u:object_r:p4_linux_working_current_lock_t:s0",
    "u:object_r:p4_linux_working_current_lock_t:s0",
];
// The full normal matcher determines whether this one already existing search
// ancestor uses the source's generic root-directory or user-home label. No
// caller can choose any other target/type; both are read/search-only at runtime.
pub(crate) const WORK_ROOT_LABEL: &str = "u:object_r:p4_linux_rootdir_t:s0";
pub(crate) const ATTRIBUTE: &str = "security.selinux";

fn need(value: bool, why: &str) -> io::Result<()> {
    if value {
        Ok(())
    } else {
        Err(io::Error::other(why))
    }
}
fn digest(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn canonical(path: &Path) -> bool {
    path.to_str().is_some_and(|s| {
        s.starts_with('/')
            && !s.contains('\0')
            && s[1..]
                .split('/')
                .all(|v| !v.is_empty() && v != "." && v != "..")
    })
}
pub(crate) fn encode(raw: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 15) as usize] as char);
    }
    out
}
pub(crate) fn label_bytes(index: usize, text: &str) -> io::Result<Vec<u8>> {
    need(
        index < PATHS.len() && (text == LABELS[index] || (index == 0 && text == WORK_ROOT_LABEL)),
        "normal CURRENT lookup returned a label outside its fixed object role",
    )?;
    let mut raw = text.as_bytes().to_vec();
    raw.push(0);
    Ok(raw)
}
fn attributes(value: &BTreeMap<String, String>) -> io::Result<()> {
    need(
        value.len() <= 256,
        "CURRENT attributes exceed the complete bounded metadata record",
    )?;
    let mut total = 0usize;
    for (name, bytes) in value {
        need(
            !name.is_empty()
                && name.len() <= 255
                && !name.contains('\0')
                && bytes.len() % 2 == 0
                && bytes.len() <= 131072
                && bytes
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "CURRENT attributes must retain complete canonical bytes",
        )?;
        total = total
            .checked_add(name.len() + bytes.len() / 2)
            .ok_or_else(|| io::Error::other("CURRENT attribute size overflow"))?;
    }
    need(
        total <= 1024 * 1024 && !value.contains_key("security.capability"),
        "CURRENT metadata may not add a capability or exceed its byte bound",
    )
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourcePin {
    pub(crate) path: PathBuf,
    pub(crate) bytes: u64,
    pub(crate) sha256: String,
}
impl SourcePin {
    pub(crate) fn validate(&self, limit: u64) -> io::Result<()> {
        need(
            canonical(&self.path)
                && self.path.starts_with("/var/lib/droidloom-qualification")
                && self.bytes > 0
                && self.bytes <= limit
                && digest(&self.sha256),
            "CURRENT migration comparison requires an actual private normal source pin",
        )
    }
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Node {
    pub(crate) path: PathBuf,
    pub(crate) f9: [u64; 9],
    pub(crate) attributes: BTreeMap<String, String>,
}
impl Node {
    pub(crate) fn validate(&self, index: usize) -> io::Result<()> {
        need(
            index < PATHS.len()
                && self.path == Path::new(PATHS[index])
                && self.f9[0] > 0
                && self.f9[1] > 0,
            "CURRENT publication metadata is outside its five fixed original objects",
        )?;
        attributes(&self.attributes)?;
        let label = self
            .attributes
            .get(ATTRIBUTE)
            .ok_or_else(|| io::Error::other("CURRENT actual SELinux label absent"))?;
        let expected = encode(&label_bytes(index, LABELS[index])?);
        need(
            *label == expected
                || (index == 0 && *label == encode(&label_bytes(0, WORK_ROOT_LABEL)?)),
            "CURRENT actual label differs from its normal fixed source type",
        )?;
        need(
            !self.attributes.contains_key(original::DEFAULT_XATTR),
            "CURRENT layout cannot inherit an uncontrolled default ACL",
        )?;
        match index {
            0 => need(
                self.f9[2] == 0o040755
                    && self.f9[3..5] == [1000, 1000]
                    && self.f9[5] >= 2
                    && !self.attributes.contains_key(original::ACCESS_XATTR),
                "CURRENT work ancestor layout differs",
            ),
            1 => need(
                self.f9[2] == 0o041770
                    && self.f9[3..5] == [0, 0]
                    && self.f9[5] >= 2
                    && self.attributes.get(original::ACCESS_XATTR)
                        == Some(&encode(&original::ACCESS)),
                "CURRENT directory must retain its exact sticky named-user ACL",
            ),
            2 => need(
                self.f9[2..6] == [0o100600, 1000, 1000, 1]
                    && self.f9[6] > 0
                    && self.f9[6] <= original::CURRENT_LIMIT
                    && !self.attributes.contains_key(original::ACCESS_XATTR),
                "CURRENT original file layout differs",
            ),
            3 | 4 => {
                let baseline = original::LOCKS[index - 3].1;
                need(
                    self.f9[..8] == baseline[..8]
                        && !self.attributes.contains_key(original::ACCESS_XATTR),
                    "Working CURRENT lock changed another original F9 field; only its proven label ctime may differ",
                )
            }
            _ => unreachable!(),
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Publication {
    pub(crate) schema: String,
    pub(crate) candidate_id: String,
    pub(crate) normal_sources: SourcePin,
    pub(crate) layout_result: SourcePin,
    pub(crate) private_preimage: SourcePin,
    pub(crate) nodes: Vec<Node>,
}
impl Publication {
    pub(crate) fn validate(&self, expected_candidate: &str) -> io::Result<()> {
        need(
            self.schema == "droidloom.working-current-publication-comparison.v1"
                && digest(expected_candidate)
                && self.candidate_id == expected_candidate
                && self.nodes.len() == PATHS.len(),
            "CURRENT publication is not bound to the actual new Working candidate",
        )?;
        need(
            serde_json::to_vec(self).map_err(io::Error::other)?.len() <= 32 * 1024,
            "CURRENT comparison exceeds its fixed boot configuration byte budget",
        )?;
        self.normal_sources.validate(512 * 1024 * 1024)?;
        self.layout_result.validate(4 * 1024 * 1024)?;
        self.private_preimage.validate(original::CURRENT_LIMIT)?;
        need(
            self.normal_sources
                .path
                .file_name()
                .is_some_and(|n| n == "ORIGINAL-LABEL-SOURCES.json")
                && self
                    .layout_result
                    .path
                    .file_name()
                    .is_some_and(|n| n == "CURRENT-LAYOUT-RESULT.json")
                && self
                    .private_preimage
                    .path
                    .file_name()
                    .is_some_and(|n| n == "CURRENT-COLD-PREIMAGE.json")
                && self.layout_result.path.parent() == self.private_preimage.path.parent()
                && self.private_preimage.bytes == self.nodes[2].f9[6],
            "CURRENT comparison lost its distinct actual layout result and original whole-body copy",
        )?;
        for (index, node) in self.nodes.iter().enumerate() {
            node.validate(index)?;
        }
        need(
            self.nodes.iter().all(|n| n.f9[0] == self.nodes[0].f9[0])
                && self
                    .nodes
                    .iter()
                    .map(|n| (n.f9[0], n.f9[1]))
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == 5,
            "CURRENT original objects must remain distinct on the same original filesystem",
        )?;
        Ok(())
    }
    pub(crate) fn lock(&self, index: usize) -> io::Result<&Node> {
        need(
            index < LOCK_INDEXES.len(),
            "CURRENT lock index is not one of its two fixed original locks",
        )?;
        Ok(&self.nodes[LOCK_INDEXES[index]])
    }
}

#[cfg(test)]
pub(crate) fn test_fixture() -> Publication {
    tests::fixture()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pin(name: &str) -> SourcePin {
        SourcePin {
            path: Path::new("/var/lib/droidloom-qualification/fixed-fixture").join(name),
            bytes: 10,
            sha256: "c".repeat(64),
        }
    }
    fn node(index: usize) -> Node {
        let mut f9 = [
            66306,
            100 + index as u64,
            0o040755,
            1000,
            1000,
            2,
            4096,
            123456789,
            123456790,
        ];
        match index {
            1 => {
                f9[2] = 0o041770;
                f9[3] = 0;
                f9[4] = 0;
            }
            2 => {
                f9[2] = 0o100600;
                f9[5] = 1;
                f9[6] = 10;
            }
            3 | 4 => {
                f9 = original::LOCKS[index - 3].1;
                f9[8] += 1;
            }
            _ => {}
        }
        let mut attributes = BTreeMap::from([(
            ATTRIBUTE.into(),
            encode(&label_bytes(index, LABELS[index]).unwrap()),
        )]);
        if index == 1 {
            attributes.insert(original::ACCESS_XATTR.into(), encode(&original::ACCESS));
        }
        Node {
            path: PATHS[index].into(),
            f9,
            attributes,
        }
    }
    pub(crate) fn fixture() -> Publication {
        Publication {
            schema: "droidloom.working-current-publication-comparison.v1".into(),
            candidate_id: "a".repeat(64),
            normal_sources: pin("ORIGINAL-LABEL-SOURCES.json"),
            layout_result: pin("CURRENT-LAYOUT-RESULT.json"),
            private_preimage: pin("CURRENT-COLD-PREIMAGE.json"),
            nodes: (0..5).map(node).collect(),
        }
    }
    #[test]
    fn working_current_projection_is_closed_to_five_objects_and_actual_candidate() {
        let p = fixture();
        p.validate(&"a".repeat(64)).unwrap();
        assert!(p.validate(&"b".repeat(64)).is_err());
        let mut q = p.clone();
        q.nodes.swap(3, 4);
        assert!(q.validate(&"a".repeat(64)).is_err());
        let mut q = p.clone();
        q.nodes[0].path = "/home/alex/other".into();
        assert!(q.validate(&"a".repeat(64)).is_err());
        let mut q = p;
        q.nodes.push(node(0));
        assert!(q.validate(&"a".repeat(64)).is_err());
    }
    #[test]
    fn working_current_post_lock_keeps_all_eight_other_historical_fields() {
        let p = fixture();
        for index in 0..8 {
            let mut n = p.nodes[3].clone();
            n.f9[index] += 1;
            assert!(n.validate(3).is_err(), "{index}");
        }
        assert_eq!(p.lock(0).unwrap(), &p.nodes[3]);
        assert_eq!(p.lock(1).unwrap(), &p.nodes[4]);
        assert!(p.lock(2).is_err());
        let mut n = p.nodes[3].clone();
        n.attributes.insert(
            "security.selinux".into(),
            encode(b"u:object_r:unlabeled:s0\0"),
        );
        assert!(n.validate(3).is_err());
    }
    #[test]
    fn working_current_projection_rejects_extra_writers_capabilities_and_bad_attribute_encoding() {
        for (index, name, value) in [
            (0, original::ACCESS_XATTR, encode(&original::ACCESS)),
            (1, original::DEFAULT_XATTR, encode(&original::ACCESS)),
            (2, "security.capability", "00".into()),
            (3, "user.unrelated", "0G".into()),
            (4, "user.unrelated", "0".into()),
        ] {
            let mut n = node(index);
            n.attributes.insert(name.into(), value);
            assert!(n.validate(index).is_err());
        }
        let mut n = node(1);
        n.f9[2] = 0o040770;
        assert!(n.validate(1).is_err());
        let mut n = node(1);
        n.attributes.insert(
            original::ACCESS_XATTR.into(),
            encode(&original::BEFORE_ACCESS),
        );
        assert!(n.validate(1).is_err());
    }
    #[test]
    fn working_current_source_copy_cannot_be_redirected_or_detached_from_body_size() {
        for name in ["private_preimage", "layout_result", "normal_sources"] {
            let mut p = fixture();
            match name {
                "private_preimage" => {
                    p.private_preimage.path = "/tmp/CURRENT-COLD-PREIMAGE.json".into()
                }
                "layout_result" => {
                    p.layout_result.path =
                        "/var/lib/droidloom-qualification/other/CURRENT-LAYOUT-RESULT.json".into()
                }
                _ => {
                    p.normal_sources.path = "/var/lib/droidloom-qualification/../OTHER.json".into()
                }
            };
            assert!(p.validate(&"a".repeat(64)).is_err());
        }
        let mut p = fixture();
        p.private_preimage.bytes += 1;
        assert!(p.validate(&"a".repeat(64)).is_err());
        let mut p = fixture();
        p.nodes[2].f9[6] = 2 * 1024 * 1024 + 1;
        p.private_preimage.bytes = p.nodes[2].f9[6];
        assert!(p.validate(&"a".repeat(64)).is_err());
    }
    #[test]
    fn working_current_lookup_does_not_accept_arbitrary_labels_or_omit_terminal_nul() {
        assert_eq!(label_bytes(0, WORK_ROOT_LABEL).unwrap().last(), Some(&0));
        assert!(label_bytes(1, WORK_ROOT_LABEL).is_err());
        assert!(label_bytes(3, "u:object_r:p4_linux_working_current_t:s0").is_err());
        let mut n = node(3);
        n.attributes
            .insert(ATTRIBUTE.into(), encode(LABELS[3].as_bytes()));
        assert!(n.validate(3).is_err());
        assert!(label_bytes(5, LABELS[0]).is_err());
    }
}
