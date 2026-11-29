//! Exact source-owned read-only CP2 snapshot; no insert/update/delete command.
use super::*;
use crate::application_contacts_fixture as fixed;
use fixed::{Account, ContactsFixtureFacts, Marker, Phone, RawContactMetadata, State};

fn canonical(text: &str) -> Result<u64> {
    require(positive_id(text), "Dialer CP2 identity is not canonical")?;
    text.parse().map_err(external)
}
fn optional_id(row: &Row, at: usize) -> Result<Option<u64>> {
    row.0
        .get(at)
        .ok_or_else(|| reject("CP2 projection is short"))?
        .as_deref()
        .map(canonical)
        .transpose()
}
fn state(probe: &mut ContactsProbe<'_, '_>) -> Result<State> {
    let mut raw = probe
        .provider(ContactsQuery::RawRows)?
        .iter()
        .map(|r| {
            require(
                matches!(field(r, 2)?, "0" | "1"),
                "CP2 raw deleted state differs",
            )?;
            Ok(RawContactMetadata {
                raw_id: canonical(id(r, 0)?)?,
                contact_id: optional_id(r, 1)?,
                deleted: field(r, 2)? == "1",
            })
        })
        .collect::<Result<Vec<_>>>()?;
    raw.sort_by_key(|r| r.raw_id);
    let markers = probe
        .provider(ContactsQuery::DialerFixtureNames)?
        .iter()
        .map(|r| {
            require(
                field(r, 3)? == fixed::NAME_MIME && field(r, 4)? == fixed::NAME,
                "fixed Dialer name predicate returned another marker",
            )?;
            Ok(Marker {
                data_id: canonical(id(r, 0)?)?,
                raw_id: canonical(id(r, 1)?)?,
                contact_id: canonical(id(r, 2)?)?,
                name: field(r, 4)?.into(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    require(markers.len() <= 1, "fixed Dialer marker is ambiguous")?;
    let mut lookup = probe
        .provider(ContactsQuery::DialerPhoneLookup)?
        .iter()
        .map(|r| canonical(id(r, 0)?))
        .collect::<Result<Vec<_>>>()?;
    lookup.sort_unstable();
    let (account, phones, mut data_inventory) = if let Some(m) = markers.first() {
        let raw_contact_id = m.raw_id.to_string();
        let rows = probe.provider(ContactsQuery::OwnedAccount {
            raw_contact_id: raw_contact_id.clone(),
        })?;
        require(
            rows.len() == 1,
            "fixture CP2 account metadata is absent/ambiguous",
        )?;
        let r = &rows[0];
        require(
            matches!(field(r, 5)?, "0" | "1"),
            "fixture account deleted flag differs",
        )?;
        let account = Account {
            raw_id: canonical(id(r, 0)?)?,
            contact_id: canonical(id(r, 1)?)?,
            all_three_null: r.0[2].is_none() && r.0[3].is_none() && r.0[4].is_none(),
            deleted: field(r, 5)? == "1",
        };
        let phones = probe
            .provider(ContactsQuery::DialerFixedPhone {
                raw_contact_id: raw_contact_id.clone(),
            })?
            .iter()
            .map(|r| {
                require(
                    field(r, 3)? == fixed::PHONE_MIME && field(r, 4)? == fixed::PHONE_INPUT,
                    "fixed CP2 phone predicate returned a non-fixture value",
                )?;
                Ok(Phone {
                    data_id: canonical(id(r, 0)?)?,
                    raw_id: canonical(id(r, 1)?)?,
                    contact_id: canonical(id(r, 2)?)?,
                    number: field(r, 4)?.into(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let inventory = probe
            .provider(ContactsQuery::DialerOwnedDataInventory { raw_contact_id })?
            .iter()
            .map(|r| Ok((canonical(id(r, 0)?)?, field(r, 1)?.to_owned())))
            .collect::<Result<Vec<_>>>()?;
        (Some(account), phones, inventory)
    } else {
        (None, Vec::new(), Vec::new())
    };
    data_inventory.sort_by_key(|r| r.0);
    let state = State {
        raw,
        markers,
        lookup,
        phones,
        account,
        data_inventory,
    };
    state.validate().map_err(external)?;
    Ok(state)
}
pub(super) fn snapshot(
    mut ready: Workflow<'_, '_>,
    contacts: &ApplicationInspection,
    provider: &ApplicationInspection,
) -> Result<ContactsFixtureFacts> {
    fixed::require_current_packages(contacts, provider).map_err(external)?;
    let deadline = Instant::now() + WORK_LIMIT;
    let framework = ready.observe_application_framework().map_err(external)?;
    let mut probe = ContactsProbe {
        ready,
        framework,
        expected: [contacts.clone(), provider.clone()],
        receipts: Vec::new(),
        deadline,
    };
    require(
        probe.epoch().map_err(external)? == contacts.epoch,
        "Dialer fixture snapshot lost its actual original framework",
    )?;
    probe.inspect_bound()?;
    let start = probe.receipts.len();
    let first = state(&mut probe)?;
    let second = state(&mut probe)?;
    require(
        first == second,
        "CP2 complete fixed snapshot changed across actual read bookends",
    )?;
    let reads = probe.receipts.len() - start;
    require(
        matches!(reads, 6 | 12),
        "fixed CP2 snapshot did not run its complete closed reads",
    )?;
    probe.inspect_bound()?;
    require(
        probe.epoch().map_err(external)? == contacts.epoch
            && Instant::now() < deadline
            && probe.receipts.iter().all(complete),
        "CP2 snapshot epoch/deadline or actual command retirement incomplete",
    )?;
    let receipts = probe
        .receipts
        .iter()
        .map(serde_json::to_value)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(external)?;
    ContactsFixtureFacts::from_actual(probe.expected, second, reads, receipts).map_err(external)
}
