//! Actual CP2 snapshots retain the same admitted native peer and both PM owners.
//! The wire comparison cannot recreate this object or grant UI mutation.
use super::*;
use crate::application_contacts_fixture::{self as fixed, ContactsFixtureFacts};

pub struct ActualContactsFixtureObservation {
    facts: ContactsFixtureFacts,
    peer: NativeInspectionPeer,
    pidfd: fs::File,
    observed_at: Instant,
}
impl ActualContactsFixtureObservation {
    pub fn facts(&self) -> &ContactsFixtureFacts {
        &self.facts
    }
    pub fn observed_at(&self) -> Instant {
        self.observed_at
    }
}
fn response(
    value: ControlResponse,
    contacts: &application_probe::ApplicationInspection,
    provider: &application_probe::ApplicationInspection,
) -> Result<ContactsFixtureFacts, ControlError> {
    if !value.ok
        || value.state != CellState::Running
        || value.host_pid != Some(contacts.epoch.cell_host_pid)
        || value.launch.is_some()
        || value.applications.is_some()
        || value.application_icon.is_some()
        || value.inspection.is_some()
        || value.image_custody.is_some()
        || value.runtime_vintf.is_some()
    {
        return Err(ControlError::Invalid(
            "actual CP2 snapshot did not complete in the original Main".into(),
        ));
    }
    let body = value.diagnostics.ok_or_else(|| {
        ControlError::Invalid("actual CP2 snapshot omitted its bounded comparison body".into())
    })?;
    if body.len() > fixed::MAX_WIRE_BYTES {
        return Err(ControlError::Invalid(
            "actual CP2 snapshot wire bound".into(),
        ));
    }
    let facts: ContactsFixtureFacts = serde_json::from_str(&body)?;
    facts
        .require_packages(contacts, provider)
        .map_err(ControlError::Invalid)?;
    Ok(facts)
}
impl NativeApplicationInspector {
    /// A closed read-only request, not a caller-selected URI/columns/predicate.
    pub fn observe_contacts_fixture_until(
        &mut self,
        main: &MainCustodyObservation,
        contacts: &ActualApplicationObservation,
        provider: &ActualApplicationObservation,
        end: Instant,
    ) -> Result<ActualContactsFixtureObservation, ControlError> {
        self.require_observations_local(main, contacts, end)?;
        self.require_observations_local(main, provider, end)?;
        fixed::require_current_packages(&contacts.facts, &provider.facts)
            .map_err(ControlError::Invalid)?;
        let request = ControlRequest::ObserveDialerContactsFixture {
            contacts: contacts.facts.clone(),
            provider: provider.facts.clone(),
        };
        if end.saturating_duration_since(Instant::now()) < progress::response_timeout(&request) {
            return Err(ControlError::Invalid(
                "original fixture window cannot fit its fixed CP2 snapshot".into(),
            ));
        }
        let facts = response(
            self.request_fixed_until(&request, Some(end))?,
            &contacts.facts,
            &provider.facts,
        )?;
        self.require_observations_local(main, contacts, end)?;
        self.require_observations_local(main, provider, end)?;
        let peer = self.observation()?;
        let pidfd = self
            .pidfd
            .try_clone()
            .map_err(|e| io_error("retain actual CP2 peer", e))?;
        live(&pidfd).map_err(|e| io_error("retain live CP2 peer", e))?;
        check_deadline(Some(end))?;
        Ok(ActualContactsFixtureObservation {
            facts,
            peer,
            pidfd,
            observed_at: Instant::now(),
        })
    }
    pub fn require_contacts_fixture_local(
        &self,
        main: &MainCustodyObservation,
        contacts: &ActualApplicationObservation,
        provider: &ActualApplicationObservation,
        observed: &ActualContactsFixtureObservation,
        end: Instant,
    ) -> Result<(), ControlError> {
        self.require_observations_local(main, contacts, end)?;
        self.require_observations_local(main, provider, end)?;
        live(&observed.pidfd).map_err(|e| io_error("recheck live CP2 peer", e))?;
        let held = observed
            .pidfd
            .metadata()
            .map_err(|e| io_error("stat held CP2 peer", e))?;
        let current = self
            .pidfd
            .metadata()
            .map_err(|e| io_error("stat current CP2 peer", e))?;
        if (held.dev(), held.ino()) != (current.dev(), current.ino())
            || observed.peer != self.observation()?
            || observed.facts.epoch() != &main.facts.epoch
        {
            return Err(ControlError::Invalid(
                "CP2 snapshot belongs to another normal owner".into(),
            ));
        }
        observed
            .facts
            .require_packages(&contacts.facts, &provider.facts)
            .map_err(ControlError::Invalid)?;
        check_deadline(Some(end))
    }
}
