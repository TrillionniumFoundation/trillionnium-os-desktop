//! Actual physical caller transport for the fixed late-born fixture lease.
//! The original peer PIDFD and source material stay held across the business
//! interval. Comparison replies never reconstruct the broker's lease.
use super::*;
use crate::native_leaf_baseline::NativeLeafBaselineObservation;
use crate::native_leaf_fixture::{FixtureAction, NativeFixtureReply, NativeFixtureRequest};
use crate::native_leaf_fixture_material::NativeLeafFixtureMaterial;
use std::fs::File;

pub(crate) struct NativeFixtureObservation {
    begin: NativeFixtureReply,
    peer: File,
    material: NativeLeafFixtureMaterial,
    retired: Option<NativeFixtureReply>,
    ime: Option<NativeFixtureReply>,
    failure: Option<String>,
    original_absence: serde_json::Value,
    data: crate::native_leaf_baseline_data::HeldLeafData,
    helper: ActualApplicationObservation,
}
impl NativeFixtureObservation {
    fn require_live(
        &self,
        inspector: &NativeApplicationInspector,
        baseline: &NativeLeafBaselineObservation<'_>,
        end: Instant,
    ) -> Result<(), ControlError> {
        if self.failure.is_some() || self.retired.is_some() {
            return Err(ControlError::Invalid(
                "fixture observation already retired or has an unresolved failure".into(),
            ));
        }
        baseline.verify_local(inspector, end)?;
        live(&self.peer).map_err(|e| io_error("fixture original broker live", e))?;
        let a = self
            .peer
            .metadata()
            .map_err(|e| io_error("fixture held broker identity", e))?;
        let b = inspector
            .pidfd
            .metadata()
            .map_err(|e| io_error("fixture current broker identity", e))?;
        if (a.dev(), a.ino()) != (b.dev(), b.ino())
            || self.begin.request().main() != baseline.main().facts()
            || self.begin.request().primary() != baseline.application()
            || (self.begin.request().route()
                != crate::native_leaf_fixture_material::NativeFixtureRoute::FcitxIme
                && baseline
                    .owned_fixture_route()?
                    .map(crate::native_leaf_fixture_material::NativeFixtureRoute::from_legacy)
                    .transpose()
                    .map_err(|e| ControlError::Invalid(e.to_string()))?
                    != Some(self.begin.request().route()))
        {
            return Err(ControlError::Invalid(
                "fixture live peer/Main/source route changed".into(),
            ));
        }
        self.material
            .guard(end)
            .map_err(|e| io_error("fixture held complete source guard", e))
    }
    pub(crate) fn begin_comparison(&self) -> Result<serde_json::Value, ControlError> {
        self.comparison(&self.begin, None)
    }
    fn comparison(
        &self,
        reply: &NativeFixtureReply,
        retirement_absence: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ControlError> {
        Ok(
            serde_json::json!({"schema":"droidloom.native-fixture-observation.v1",
            "transaction":reply.comparison().map_err(ControlError::Invalid)?,"original_absence":self.original_absence,
            "actual_data":self.data.facts(),"retirement_absence":retirement_absence,
            "comparison_only":true,"business_accepted":false}),
        )
    }
    pub(crate) fn continue_until(
        &mut self,
        inspector: &NativeApplicationInspector,
        baseline: &NativeLeafBaselineObservation<'_>,
        action: FixtureAction,
        end: Instant,
    ) -> Result<serde_json::Value, ControlError> {
        let result: Result<serde_json::Value, ControlError> = (|| {
            self.require_live(inspector, baseline, end)?;
            self.data
                .verify(inspector, baseline.main(), &self.helper, end)
                .map_err(|e| io_error("fixture actual helper CE/DE guard", e))?;
            let request = self
                .begin
                .request()
                .continuation(action, end)
                .map_err(ControlError::Invalid)?;
            let (reply, _peer) = inspector.fixture_request(baseline, &request, end)?;
            reply
                .validate(&request, Some(&self.begin))
                .map_err(ControlError::Invalid)?;
            self.require_live(inspector, baseline, end)?;
            let absent = if action == FixtureAction::Retire {
                Some(baseline.fixture_absent(
                    inspector,
                    request.kind().map_err(ControlError::Invalid)?,
                    end,
                )?)
            } else {
                self.data
                    .verify(inspector, baseline.main(), &self.helper, end)
                    .map_err(|e| io_error("fixture actual helper final CE/DE guard", e))?;
                None
            };
            let mut states = reply.ime_states().map_err(ControlError::Invalid)?;
            if let Some(state) = reply.state_value().map_err(ControlError::Invalid)? {
                states.push(state);
            }
            for state in states {
                for (name, actual) in ["ce", "de"]
                    .into_iter()
                    .zip(&self.data.facts().directories[2..])
                {
                    if state[name][0] != actual.device
                        || state[name][1] != actual.inode
                        || state[name][2] != actual.mode
                    {
                        return Err(ControlError::Invalid(
                            "provider did not read the actually held late-born CE/DE inode".into(),
                        ));
                    }
                }
            }
            let value = self.comparison(&reply, absent)?;
            if action == FixtureAction::Retire {
                self.retired = Some(reply);
            } else if action == FixtureAction::ImeExercise {
                self.ime = Some(reply);
            }
            Ok(value)
        })();
        if let Err(error) = &result {
            if self.failure.is_none() {
                self.failure = Some(error.to_string());
            }
        }
        result
    }
    pub(crate) fn require_ime_retired(
        &self,
        main: &crate::main_custody::RuntimeMainCustody,
        primary: &crate::control::application_probe::ApplicationInspection,
    ) -> Result<(), String> {
        self.require_retired()?;
        if self.begin.request().route()
            != crate::native_leaf_fixture_material::NativeFixtureRoute::FcitxIme
            || self.begin.request().main() != main
            || self.begin.request().primary() != primary
        {
            return Err("IME historical fixture belongs to another actual source subject".into());
        }
        self.ime
            .as_ref()
            .ok_or("IME actual exercise absent")?
            .ime_comparison()?
            .ok_or("IME typed actual exercise absent")?;
        Ok(())
    }
    pub(crate) fn ime_summary(&self) -> Result<serde_json::Value, String> {
        self.require_retired()?;
        let actual = self
            .ime
            .as_ref()
            .ok_or("IME actual exercise absent")?
            .ime_comparison()?
            .ok_or("IME typed exercise absent")?;
        let raw = serde_json::to_vec(&actual).map_err(|e| e.to_string())?;
        Ok(
            serde_json::json!({"schema":"droidloom.actual-ime-retired-summary.v1",
            "task":actual["task"],"object":actual["object"],"fixture_package":self.begin.helper().package,
            "fixture_uid":self.begin.helper().uid,"whole_exercise_bytes":raw.len(),
            "whole_exercise_sha256":crate::native_leaf_fixture::hash(&raw),
            "normal_fixture_retirement_completed":true,"comparison_only":true}),
        )
    }
    pub(crate) fn require_retired(&self) -> Result<(), String> {
        if let Some(error) = &self.failure {
            return Err(format!("fixture actual transaction failed: {error}"));
        }
        if self.begin.request().route()
            == crate::native_leaf_fixture_material::NativeFixtureRoute::FcitxIme
        {
            self.ime
                .as_ref()
                .ok_or("IME fixture retired without its actual exercise")?;
        }
        self.retired
            .as_ref()
            .ok_or("fixture was installed without its actual complete retirement")?;
        // The reply was validated while the actual request end was live. This
        // immutable historical fact does not renew or re-open that operation.
        Ok(())
    }
}
impl NativeApplicationInspector {
    fn fixture_request(
        &self,
        baseline: &NativeLeafBaselineObservation<'_>,
        request: &NativeFixtureRequest,
        end: Instant,
    ) -> Result<(NativeFixtureReply, File), ControlError> {
        baseline.verify_local(self, end)?;
        let stream = progress::connect(Path::new(DEFAULT_CONTROL_SOCKET))
            .map_err(|e| io_error("connect original fixed fixture owner", e))?;
        let peer = peer_credentials_checked(&stream)?;
        let fd = peer_pidfd(&stream).map_err(|e| io_error("capture actual fixture owner", e))?;
        let now = fd
            .metadata()
            .map_err(|e| io_error("stat fixture owner", e))?;
        let original = self
            .pidfd
            .metadata()
            .map_err(|e| io_error("stat original fixture owner", e))?;
        if peer.pid as u32 != self.peer_pid
            || (now.dev(), now.ino()) != (original.dev(), original.ino())
        {
            return Err(ControlError::Invalid(
                "fixture socket was replaced by another actual owner".into(),
            ));
        }
        baseline.verify_local(self, end)?;
        let result = progress::request_on_until(
            stream,
            &ControlRequest::NativeFixture {
                request: request.clone(),
            },
            end,
        );
        let after = (|| {
            live(&fd).map_err(|e| io_error("fixture broker final bookend", e))?;
            baseline.verify_local(self, end)
        })();
        let response = match (result, after) {
            (Ok(v), Ok(())) => v,
            (Err(e), Ok(())) => return Err(e),
            (Ok(_), Err(e)) => return Err(e),
            (Err(e), Err(post)) => {
                return Err(ControlError::Invalid(format!(
                    "{e}; fixture original custody postcheck also failed: {post}"
                )))
            }
        };
        if !response.ok
            || response.state != CellState::Running
            || response.host_pid != Some(baseline.main().facts().epoch.cell_host_pid)
        {
            return Err(ControlError::Invalid(format!(
                "actual fixture transaction failed; no automatic retry: {}",
                response.message
            )));
        }
        let body = response
            .diagnostics
            .ok_or_else(|| ControlError::Invalid("actual fixture comparison is absent".into()))?;
        if body.len() > request.response_limit() {
            return Err(ControlError::Invalid(
                "complete fixture reply exceeds its source bound".into(),
            ));
        }
        Ok((serde_json::from_str(&body)?, fd))
    }
    pub(crate) fn begin_native_fixture_until(
        &mut self,
        baseline: &NativeLeafBaselineObservation<'_>,
        end: Instant,
    ) -> Result<NativeFixtureObservation, ControlError> {
        baseline.verify_local(self, end)?;
        let route = baseline.owned_fixture_route()?.ok_or_else(|| {
            ControlError::Invalid("this actual business scope has no fixed fixture".into())
        })?;
        let request =
            NativeFixtureRequest::begin(baseline, route, end).map_err(ControlError::Invalid)?;
        self.begin_native_fixture_request(baseline, request, end)
    }
    pub(crate) fn begin_native_ime_fixture_until(
        &mut self,
        baseline: &NativeLeafBaselineObservation<'_>,
        end: Instant,
    ) -> Result<NativeFixtureObservation, ControlError> {
        baseline.verify_local(self, end)?;
        let request =
            NativeFixtureRequest::begin_ime(baseline, end).map_err(ControlError::Invalid)?;
        self.begin_native_fixture_request(baseline, request, end)
    }
    fn begin_native_fixture_request(
        &mut self,
        baseline: &NativeLeafBaselineObservation<'_>,
        request: NativeFixtureRequest,
        end: Instant,
    ) -> Result<NativeFixtureObservation, ControlError> {
        let material = NativeLeafFixtureMaterial::capture_before(
            request.kind().map_err(ControlError::Invalid)?,
            baseline.deadline(),
            end,
        )
        .map_err(|e| io_error("capture fixed normal fixture source", e))?;
        let original_absence =
            baseline.fixture_absent(self, request.kind().map_err(ControlError::Invalid)?, end)?;
        let (begin, peer) = self.fixture_request(baseline, &request, end)?;
        begin
            .validate(&request, None)
            .map_err(ControlError::Invalid)?;
        material
            .guard(end)
            .map_err(|e| io_error("fixture source final installation guard", e))?;
        baseline.verify_local(self, end)?;
        // Reuse the normal inspector's real PM constructor for this exact
        // source-owned newly installed helper. Its comparison reply cannot
        // manufacture the opaque token used by subsequent metadata rounds.
        let helper =
            self.inspect_observed_until(&begin.helper().package, begin.helper().user, end)?;
        if helper.facts() != begin.helper() {
            return Err(ControlError::Invalid(
                "actual helper PM observation differs from its normal fixture installation".into(),
            ));
        }
        self.require_observations_local(baseline.main(), &helper, end)?;
        let data = crate::native_leaf_baseline_data::HeldLeafData::capture(
            self,
            baseline.main(),
            &helper,
            end,
        )
        .map_err(|e| io_error("capture actual newly installed helper CE/DE", e))?;
        Ok(NativeFixtureObservation {
            begin,
            peer,
            material,
            retired: None,
            ime: None,
            failure: None,
            original_absence,
            data,
            helper,
        })
    }
}
