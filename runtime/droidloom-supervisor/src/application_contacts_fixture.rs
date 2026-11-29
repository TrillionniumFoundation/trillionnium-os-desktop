//! Read-only CP2 comparisons for one fixed local Dialer fixture.
//!
//! This wire shape is not an ownership capability. The normal client retains
//! actual Main/PM observations and its admitted peer; only the UI flow's live
//! before/create/readback/retirement chain can use it as a fixture lease.
use crate::control::application_probe::{ApplicationInspection, RuntimeEpoch};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const SCHEMA: &str = "droidloom.dialer-local-contact-snapshot.v1";
pub const NAME: &str = "Pocket4 Dialer QA 2ab09bea";
pub const NUMBER: &str = "2025550147";
/// Exact entered/stored value, distinct from the fixed phone-lookup digits.
/// The selected framework watcher stops automatic formatting on explicitly
/// entered separators. A normal exact SetText readback and exact CP2 data1
/// are still required; no synthesized normalized reply is accepted.
pub const PHONE_INPUT: &str = "(202) 555-0147";
pub const NAME_MIME: &str = "vnd.android.cursor.item/name";
pub const PHONE_MIME: &str = "vnd.android.cursor.item/phone_v2";
pub const CONTACTS: &str = "com.android.contacts";
pub const PROVIDER: &str = "com.android.providers.contacts";
pub const MAX_ROWS: usize = 256;
pub const MAX_WIRE_BYTES: usize = 2 * 1024 * 1024;
pub const CONTACTS_BYTES: u64 = 11896473;
pub const CONTACTS_SHA256: &str =
    "f91e45e89b3a302198c9269a60bb07387150c0f40def95feb873b765520ae028";
pub const PROVIDER_BYTES: u64 = 942497;
pub const PROVIDER_SHA256: &str =
    "196cf184ca743601469dc235a4c7a163ac8ca9442cfdbd033bdaf109f5a9fd14";
pub const SELECTION_SHA256: &str =
    "4abd5c5d0a8ac89e739b2ba6dd508435a1d355b9ce975ba5ceacb50c1ee4a4a0";
pub const SYSTEM_SHA256: &str = "dc781249bb4724b7a0777e5077321b84576db46f61abb4b9086b81077bfd0ab4";

fn need(ok: bool, why: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(why.into()) }
}
pub fn require_current_packages(
    contacts: &ApplicationInspection,
    provider: &ApplicationInspection,
) -> Result<(), String> {
    for (p, package, version, bytes, sha) in [
        (contacts, CONTACTS, 10734, CONTACTS_BYTES, CONTACTS_SHA256),
        (provider, PROVIDER, 37, PROVIDER_BYTES, PROVIDER_SHA256),
    ] {
        need(
            p.package == package
                && p.user == 0
                && (10000..=19999).contains(&p.uid)
                && p.version_code == version
                && p.apks.len() == 1,
            "current Contacts/Provider package, user, actual UID or complete APK set differs",
        )?;
        let a = &p.apks[0];
        need(
            a.name == "base.apk"
                && a.bytes == bytes
                && a.sha256 == sha
                && a.path.starts_with('/')
                && !a.path.contains("//")
                && !a.path.split('/').any(|x| x == "." || x == ".."),
            "current Contacts/Provider whole selected APK or actual canonical PM path differs",
        )?;
    }
    need(
        contacts.epoch == provider.epoch && contacts.uid != provider.uid,
        "current Contacts and Provider do not belong to distinct subjects in one actual Main",
    )
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawContactMetadata {
    pub(crate) raw_id: u64,
    pub(crate) contact_id: Option<u64>,
    pub(crate) deleted: bool,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Marker {
    pub(crate) data_id: u64,
    pub(crate) raw_id: u64,
    pub(crate) contact_id: u64,
    pub(crate) name: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Phone {
    pub(crate) data_id: u64,
    pub(crate) raw_id: u64,
    pub(crate) contact_id: u64,
    pub(crate) number: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Account {
    pub(crate) raw_id: u64,
    pub(crate) contact_id: u64,
    pub(crate) deleted: bool,
    /// All three actual CP2 account_name/account_type/data_set fields were null.
    /// Account strings are neither copied into this comparison nor inferred from UI.
    pub(crate) all_three_null: bool,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    pub(crate) raw: Vec<RawContactMetadata>,
    pub(crate) markers: Vec<Marker>,
    pub(crate) lookup: Vec<u64>,
    pub(crate) phones: Vec<Phone>,
    pub(crate) data_inventory: Vec<(u64, String)>,
    pub(crate) account: Option<Account>,
}
impl State {
    pub(crate) fn validate(&self) -> Result<(), String> {
        need(
            self.raw.len() <= MAX_ROWS
                && self.markers.len() <= 1
                && self.lookup.len() <= MAX_ROWS
                && self.phones.len() <= 1
                && self.data_inventory.len() <= 16,
            "complete CP2 state exceeded its finite or unique fixture bounds",
        )?;
        let mut prior = 0;
        for r in &self.raw {
            need(
                r.raw_id > prior
                    && r.raw_id <= i64::MAX as u64
                    && r.contact_id.is_none_or(|n| n > 0 && n <= i64::MAX as u64),
                "CP2 raw metadata is unsorted, duplicated or noncanonical",
            )?;
            prior = r.raw_id;
        }
        prior = 0;
        for n in &self.lookup {
            need(
                *n > prior && *n <= i64::MAX as u64,
                "fixed phone lookup contains duplicate or invalid aggregate IDs",
            )?;
            prior = *n;
        }
        let mut data_prior = 0;
        for (id, mime) in &self.data_inventory {
            need(
                *id > data_prior && *id <= i64::MAX as u64 && mime.len() <= 128 && mime.is_ascii(),
                "owned CP2 data inventory is unsorted, duplicated or outside its metadata bound",
            )?;
            data_prior = *id;
        }
        if let Some(m) = self.markers.first() {
            need(
                m.data_id > 0 && m.raw_id > 0 && m.contact_id > 0 && m.name == NAME,
                "CP2 marker is not the exact source fixture",
            )?;
            let a = self
                .account
                .as_ref()
                .ok_or("fixture account metadata was not read")?;
            need(
                a.raw_id == m.raw_id && a.contact_id == m.contact_id,
                "fixture account metadata belongs to another CP2 record",
            )?;
            for p in &self.phones {
                need(
                    p.data_id > 0
                        && p.data_id != m.data_id
                        && p.raw_id == m.raw_id
                        && p.contact_id == m.contact_id,
                    "fixture phone metadata belongs to another CP2 record",
                )?;
            }
        } else {
            need(
                self.account.is_none() && self.phones.is_empty() && self.data_inventory.is_empty(),
                "CP2 account/phone data was read without the unique actual fixture marker",
            )?;
        }
        Ok(())
    }
    fn absent(&self) -> Result<(), String> {
        self.validate()?;
        need(
            self.markers.is_empty()
                && self.lookup.is_empty()
                && self.phones.is_empty()
                && self.account.is_none(),
            "fixed fixture marker or telephone lookup already exists",
        )?;
        need(
            self.raw.len() < MAX_ROWS,
            "complete CP2 baseline has no bounded fixture slot",
        )
    }
    fn raw_map(&self) -> BTreeMap<u64, &RawContactMetadata> {
        self.raw.iter().map(|r| (r.raw_id, r)).collect()
    }
}

/// Serialize-only record comparison; this has no mutation or UI authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LocalContactIdentity {
    raw_id: u64,
    contact_id: u64,
    name_data_id: u64,
    phone_data_id: u64,
}
impl LocalContactIdentity {
    pub fn name(&self) -> &'static str {
        NAME
    }
    pub fn number(&self) -> &'static str {
        NUMBER
    }
    pub fn raw_id(&self) -> u64 {
        self.raw_id
    }
    pub fn contact_id(&self) -> u64 {
        self.contact_id
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactsFixtureFacts {
    pub(crate) schema: String,
    pub(crate) epoch: RuntimeEpoch,
    pub(crate) packages: [ApplicationInspection; 2],
    pub(crate) state: State,
    pub(crate) state_sha256: String,
    pub(crate) actual_provider_reads: usize,
    pub(crate) retired_commands: usize,
    pub(crate) receipts: Vec<Value>,
    pub(crate) comparison_only: bool,
}
impl ContactsFixtureFacts {
    pub(crate) fn from_actual(
        packages: [ApplicationInspection; 2],
        state: State,
        reads: usize,
        receipts: Vec<Value>,
    ) -> Result<Self, String> {
        let result = Self {
            schema: SCHEMA.into(),
            epoch: packages[0].epoch.clone(),
            packages,
            state_sha256: format!(
                "{:x}",
                Sha256::digest(serde_json::to_vec(&state).map_err(|e| e.to_string())?)
            ),
            state,
            actual_provider_reads: reads,
            retired_commands: receipts.len(),
            receipts,
            comparison_only: true,
        };
        result.validate()?;
        Ok(result)
    }
    fn validate(&self) -> Result<(), String> {
        require_current_packages(&self.packages[0], &self.packages[1])?;
        self.state.validate()?;
        need(
            self.schema == SCHEMA
                && self.comparison_only
                && self.epoch == self.packages[0].epoch
                && matches!(self.actual_provider_reads, 6 | 12)
                && self.retired_commands == self.receipts.len()
                && (self.actual_provider_reads..=64).contains(&self.retired_commands)
                && self.state_sha256
                    == format!(
                        "{:x}",
                        Sha256::digest(serde_json::to_vec(&self.state).map_err(|e| e.to_string())?)
                    )
                && serde_json::to_vec(self).map_err(|e| e.to_string())?.len() <= MAX_WIRE_BYTES,
            "actual CP2 comparison shape, whole-state digest, epoch or retirement bound differs",
        )
    }
    pub fn require_packages(
        &self,
        c: &ApplicationInspection,
        p: &ApplicationInspection,
    ) -> Result<(), String> {
        self.validate()?;
        need(
            self.packages[0] == *c && self.packages[1] == *p,
            "CP2 observation belongs to another actual complete PM identity",
        )
    }
    pub fn epoch(&self) -> &RuntimeEpoch {
        &self.epoch
    }
    pub fn require_fixture_absent(&self) -> Result<(), String> {
        self.validate()?;
        self.state.absent()
    }
    pub fn state_sha256(&self) -> &str {
        &self.state_sha256
    }
    pub fn created_after(&self, before: &Self) -> Result<LocalContactIdentity, String> {
        self.validate()?;
        before.require_fixture_absent()?;
        need(
            self.packages == before.packages && self.epoch == before.epoch,
            "fixture creation crossed the actual PM/Main source",
        )?;
        let m = self
            .state
            .markers
            .first()
            .ok_or("new fixture marker is absent")?;
        let p = self
            .state
            .phones
            .first()
            .ok_or("new fixture phone row is absent")?;
        let a = self
            .state
            .account
            .as_ref()
            .ok_or("new fixture account is absent")?;
        need(
            a.all_three_null
                && !a.deleted
                && p.number == PHONE_INPUT
                && self.state.lookup == [m.contact_id]
                && self
                    .state
                    .data_inventory
                    .iter()
                    .cloned()
                    .collect::<BTreeMap<_, _>>()
                    == [
                        (m.data_id, NAME_MIME.into()),
                        (p.data_id, PHONE_MIME.into()),
                    ]
                    .into_iter()
                    .collect(),
            "fixture is not the unique actual device-local phone contact",
        )?;
        let old = before.state.raw_map();
        let now = self.state.raw_map();
        need(
            now.len() == old.len() + 1
                && !old.contains_key(&m.raw_id)
                && old
                    .iter()
                    .all(|(id, r)| now.get(id).is_some_and(|v| **v == **r))
                && !old.values().any(|r| r.contact_id == Some(m.contact_id)),
            "contact creation changed/aggregated a pre-existing record or added multiple rows",
        )?;
        let raw = now.get(&m.raw_id).ok_or("new fixture raw record missing")?;
        need(
            raw.contact_id == Some(m.contact_id) && !raw.deleted,
            "new fixture raw/aggregate identity differs",
        )?;
        Ok(LocalContactIdentity {
            raw_id: m.raw_id,
            contact_id: m.contact_id,
            name_data_id: m.data_id,
            phone_data_id: p.data_id,
        })
    }
    pub fn require_owned(
        &self,
        before: &Self,
        identity: &LocalContactIdentity,
    ) -> Result<(), String> {
        need(
            self.created_after(before)? == *identity,
            "live fixture record identity changed before lookup/delete",
        )
    }
    pub fn require_deleted(
        &self,
        before: &Self,
        identity: &LocalContactIdentity,
    ) -> Result<(), String> {
        self.validate()?;
        before.require_fixture_absent()?;
        need(
            self.packages == before.packages && self.epoch == before.epoch,
            "fixture retirement crossed actual PM/Main",
        )?;
        need(
            self.state.markers.is_empty()
                && self.state.phones.is_empty()
                && self.state.account.is_none()
                && self.state.lookup.is_empty()
                && self.state.data_inventory.is_empty(),
            "fixture remains visible after normal deletion",
        )?;
        let old = before.state.raw_map();
        let now = self.state.raw_map();
        need(
            old.iter()
                .all(|(id, r)| now.get(id).is_some_and(|v| **v == **r)),
            "normal fixture deletion changed or removed an original contact",
        )?;
        let extras = now
            .iter()
            .filter(|(id, _)| !old.contains_key(id))
            .collect::<Vec<_>>();
        need(
            extras.is_empty()
                || extras.len() == 1
                    && *extras[0].0 == identity.raw_id
                    && extras[0].1.deleted
                    && extras[0]
                        .1
                        .contact_id
                        .is_none_or(|n| n == identity.contact_id),
            "normal fixture deletion left an unowned or live record",
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::application_probe::InstalledApk;
    fn package(
        package: &str,
        uid: u32,
        version_code: u64,
        bytes: u64,
        sha: &str,
    ) -> ApplicationInspection {
        ApplicationInspection {
            package: package.into(),
            user: 0,
            uid,
            version_code,
            apks: vec![InstalledApk {
                name: "base.apk".into(),
                path: format!("/data/app/{package}/base.apk"),
                bytes,
                sha256: sha.into(),
            }],
            epoch: RuntimeEpoch {
                boot_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".into(),
                cell_host_pid: 400,
                framework_host_pid: 450,
                framework_start_ticks: 30,
            },
        }
    }
    fn packages() -> [ApplicationInspection; 2] {
        [
            package(CONTACTS, 10055, 10734, CONTACTS_BYTES, CONTACTS_SHA256),
            package(PROVIDER, 10015, 37, PROVIDER_BYTES, PROVIDER_SHA256),
        ]
    }
    fn old() -> State {
        State {
            raw: vec![RawContactMetadata {
                raw_id: 7,
                contact_id: Some(9),
                deleted: false,
            }],
            markers: vec![],
            lookup: vec![],
            phones: vec![],
            data_inventory: vec![],
            account: None,
        }
    }
    fn created() -> State {
        let mut s = old();
        s.raw.push(RawContactMetadata {
            raw_id: 10,
            contact_id: Some(11),
            deleted: false,
        });
        s.markers.push(Marker {
            data_id: 12,
            raw_id: 10,
            contact_id: 11,
            name: NAME.into(),
        });
        s.phones.push(Phone {
            data_id: 13,
            raw_id: 10,
            contact_id: 11,
            number: PHONE_INPUT.into(),
        });
        s.lookup.push(11);
        s.data_inventory = vec![(12, NAME_MIME.into()), (13, PHONE_MIME.into())];
        s.account = Some(Account {
            raw_id: 10,
            contact_id: 11,
            deleted: false,
            all_three_null: true,
        });
        s
    }
    fn facts(s: State) -> ContactsFixtureFacts {
        ContactsFixtureFacts::from_actual(
            packages(),
            s.clone(),
            if s.markers.is_empty() { 6 } else { 12 },
            vec![serde_json::json!({"unit_fixture_only":true}); 12],
        )
        .unwrap()
    }
    #[test]
    fn current_complete_apk_set_rejects_old_bytes_wrong_user_and_same_version_substitution() {
        let good = packages();
        require_current_packages(&good[0], &good[1]).unwrap();
        for change in 0..6 {
            let mut bad = good.clone();
            match change {
                0 => {
                    bad[0].apks[0].sha256 =
                        "11f8be5fd46dd79ee4f7524d5d1334e21ce0f9e23892b2940a5b6091e2f349d0".into()
                }
                1 => bad[0].user = 10,
                2 => {
                    let extra = bad[0].apks[0].clone();
                    bad[0].apks.push(extra);
                }
                3 => bad[1].uid = bad[0].uid,
                4 => bad[1].apks[0].bytes -= 1,
                _ => bad[0].apks[0].path = "/data/app/../base.apk".into(),
            }
            assert!(require_current_packages(&bad[0], &bad[1]).is_err());
        }
    }
    #[test]
    fn live_fixed_fixture_preserves_all_existing_rows_and_requires_local_phone_identity() {
        let before = facts(old());
        let after = facts(created());
        let id = after.created_after(&before).unwrap();
        after.require_owned(&before, &id).unwrap();
        assert_eq!((id.name(), id.number(), id.raw_id()), (NAME, NUMBER, 10));
        for change in 0..8 {
            let mut state = created();
            match change {
                0 => state.raw[0].deleted = true,
                1 => state.raw[0].contact_id = Some(11),
                2 => state.account.as_mut().unwrap().all_three_null = false,
                3 => state.phones[0].number = "731".into(),
                4 => state.lookup = vec![9, 11],
                5 => state.raw.push(RawContactMetadata {
                    raw_id: 99,
                    contact_id: Some(100),
                    deleted: false,
                }),
                6 => {
                    state.markers[0].data_id = 14;
                    state.phones[0].data_id = 15;
                }
                // The exact actual stored input cannot be replaced with a
                // synthesized digits-only normalization.
                _ => state.phones[0].number = NUMBER.into(),
            }
            let changed = facts(state);
            assert!(changed.require_owned(&before, &id).is_err());
        }
    }
    #[test]
    fn delete_can_remove_only_live_owned_record_or_leave_its_exact_tombstone() {
        let before = facts(old());
        let id = facts(created()).created_after(&before).unwrap();
        facts(old()).require_deleted(&before, &id).unwrap();
        let mut s = old();
        s.raw.push(RawContactMetadata {
            raw_id: 10,
            contact_id: None,
            deleted: true,
        });
        facts(s.clone()).require_deleted(&before, &id).unwrap();
        s.raw[1].deleted = false;
        assert!(facts(s.clone()).require_deleted(&before, &id).is_err());
        s.raw[1].deleted = true;
        s.raw[0].contact_id = Some(888);
        assert!(facts(s).require_deleted(&before, &id).is_err());
        assert!(facts(created()).require_deleted(&before, &id).is_err());
    }
    #[test]
    fn preexisting_marker_number_or_duplicate_raw_metadata_never_becomes_owned() {
        let mut s = old();
        s.lookup.push(23);
        assert!(facts(s).require_fixture_absent().is_err());
        assert!(facts(created()).require_fixture_absent().is_err());
        let mut s = old();
        s.raw.push(s.raw[0].clone());
        assert!(s.validate().is_err());
        let mut s = created();
        s.phones[0].data_id = s.markers[0].data_id;
        assert!(s.validate().is_err());
        let mut s = created();
        s.markers[0].name = "private user name".into();
        assert!(s.validate().is_err());
    }
    #[test]
    fn wire_digest_bounds_and_epoch_are_not_authority_and_cannot_drift() {
        let mut f = facts(old());
        f.state_sha256 = "0".repeat(64);
        assert!(f.validate().is_err());
        let mut f = facts(old());
        f.comparison_only = false;
        assert!(f.validate().is_err());
        let mut f = facts(old());
        f.actual_provider_reads = 1;
        assert!(f.validate().is_err());
        let mut f = facts(old());
        f.packages[0].uid += 1;
        assert!(f.require_packages(&packages()[0], &packages()[1]).is_err());
        let mut j = serde_json::to_value(facts(old())).unwrap();
        j["unexpected"] = Value::Bool(true);
        assert!(serde_json::from_value::<ContactsFixtureFacts>(j).is_err());
    }
}
