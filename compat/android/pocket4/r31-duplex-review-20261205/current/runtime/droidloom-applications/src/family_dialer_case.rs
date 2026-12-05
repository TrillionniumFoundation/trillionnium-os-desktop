//! One retained Dialer session after the complete common pair. The original
//! local lookup remains independent of an explicitly supplied telephone case.
//! Call/history gates require the same original MM/Phone observations, actual
//! UI return, Provider delta and complete outer Dialer data preservation.
use super::family_dialer as dialer;
use super::family_dialer_fixture as fixture;
use droidloom_supervisor::control::application_probe::ApplicationInspection;
use droidloom_supervisor::control::{
    ActualTelephoneActive, ActualTelephoneEnded, ActualTelephoneHistory, ActualTelephoneWindow,
    NativeApplicationInspector, NativeFamilyReadOnlyDataPreservation,
    NativeFamilyReadOnlyDataWindow, NativeFamilyUiEvidence, NativeTelephoneReturn,
    NativeTelephoneTrip, NativeUiPermissionPreservation, NativeUiPermissionWindow, NativeUiSession,
    NativeUiTranscript, RetainedNativeUiTranscript,
    permission_preservation_additional_window_seconds, telephone_provider_after_seconds,
    telephone_provider_retained_members_bound, telephone_provider_window_seconds,
    telephone_ui_retained_members_bound, telephone_ui_window_seconds,
};
use droidloom_supervisor::main_custody::RuntimeMainCustody;
use droidloom_supervisor::native_leaf_baseline::NativeLeafBaselineObservation;
use droidloom_supervisor::working_qualification::TelephoneCallFixture;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
const OPEN_SECONDS: u64 = NativeUiSession::open_window_seconds();
const FINISH_SECONDS: u64 = NativeUiSession::finish_window_seconds();
const OPEN_COMMANDS: u32 = 5;
const CLOSE_MIN: u32 = 3;
const CLOSE_MAX: u32 = 34;
const TELEPHONE_COMMANDS: u32 = 170;
const TELEPHONE_ACTIONS: u32 = 22;
const TELEPHONE_TASK_POLLS: usize = 14;
const TELEPHONE_POLL_CADENCE: Duration = Duration::from_secs(6);
pub(super) fn supports(package: &str) -> bool {
    dialer::supports(package)
}
pub(super) fn telephone_additional_window_seconds() -> u64 {
    telephone_ui_window_seconds() + telephone_provider_window_seconds()
}
pub(super) fn telephone_retained_members_bound() -> usize {
    telephone_ui_retained_members_bound() + telephone_provider_retained_members_bound()
}
pub(super) fn window_seconds() -> u64 {
    OPEN_SECONDS
        + FINISH_SECONDS
        + dialer::additional_window_seconds()
        + permission_preservation_additional_window_seconds()
        + fixture::window_seconds()
        + telephone_additional_window_seconds()
}
pub(super) fn retained_journal_members_bound() -> usize {
    4 * (OPEN_COMMANDS + CLOSE_MAX + dialer::max_extra_ui_commands()) as usize
        + 16
        + 2 * dialer::capture_count_bound()
        + 8
        + fixture::retained_members_bound()
        + telephone_retained_members_bound()
}
fn need(ok: bool, why: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(why.into()) }
}
fn combined_counts(local: (u32, u32), telephone: Option<(u32, u32)>) -> Result<(u32, u32), String> {
    let phone = telephone.unwrap_or((0, 0));
    need(
        local.0 <= dialer::max_extra_ui_commands()
            && local.1 <= dialer::max_extra_actions()
            && phone.0 <= TELEPHONE_COMMANDS
            && phone.1 <= TELEPHONE_ACTIONS,
        "Dialer local and telephone histories exceed their separate fixed bounds",
    )?;
    Ok((
        local
            .0
            .checked_add(phone.0)
            .ok_or("Dialer command count overflow")?,
        local
            .1
            .checked_add(phone.1)
            .ok_or("Dialer action count overflow")?,
    ))
}
fn normal_history(
    t: &NativeUiTranscript,
    local: (u32, u32),
    telephone: Option<(u32, u32)>,
) -> Result<(), String> {
    let counts = combined_counts(local, telephone)?;
    let base = t
        .operations()
        .checked_sub(counts.0)
        .ok_or("dialer actual command count underflow")?;
    need(
        (OPEN_COMMANDS + CLOSE_MIN..=OPEN_COMMANDS + CLOSE_MAX).contains(&base)
            && t.actions() == counts.1 + 1,
        "dialer needs its exact finite business sequence and one normal owned task removal",
    )
}
// These values can only be produced by the real Trip and Provider window.
// Their presence remains provisional until joined with the original outer
// Dialer guardian after all local Contacts fixture work has retired.
struct TelephoneObservation {
    // The History owns the actual UI Return and its original pixels/journal.
    // A saved comparison or copied counter cannot replace that custody.
    history: ActualTelephoneHistory,
}
impl TelephoneObservation {
    fn require_transcript(&self, t: &NativeUiTranscript) -> Result<(), String> {
        self.history
            .require_transcript(t)
            .map_err(|e| e.to_string())
    }
    fn require_subject(
        &self,
        main: &RuntimeMainCustody,
        app: &ApplicationInspection,
    ) -> Result<(), String> {
        self.history
            .require_subject(main, app)
            .map_err(|e| e.to_string())
    }
    fn comparison(&self) -> Result<Value, String> {
        Ok(json!({
            "schema":"droidloom.dialer-provisional-telephone.v1",
            "actual_provider_and_ui_history":self.history.comparison().map_err(|e|e.to_string())?,
            "outer_dialer_data_join_required":true,
            "automatic_dial_or_hangup_retry":false,
            "business_accepted":false,"comparison_only":true,
        }))
    }
}
fn failed_close(
    s: NativeUiSession<'_, '_>,
    i: &mut NativeApplicationInspector,
    error: String,
) -> String {
    match s.finish(i) {
        Ok(_) => format!("{error}; dialer failure retained; normal owned close completed"),
        Err(close) => {
            format!("{error}; dialer failure retained; normal finish also failed: {close}")
        }
    }
}

fn cancel_telephone(window: ActualTelephoneWindow, end: Instant, original: String) -> String {
    match window.cancel(end) {
        Ok(()) => format!("{original}; original telephone observation/data window retired"),
        Err(error) => format!(
            "{original}; original telephone observation/data retirement remains unproved: {error}"
        ),
    }
}

fn poll_task_transition(
    end: Instant,
    label: &'static str,
    mut poll: impl FnMut() -> Result<bool, String>,
) -> Result<(), String> {
    // The Trip independently retains the action-relative 90-second cutoff
    // and exact census counter. The case never creates a fresh phase on None.
    // Each six-second cadence is inside the existing 25-second task slot.
    for attempt in 0..TELEPHONE_TASK_POLLS {
        need(
            Instant::now() < end,
            "telephone original UI work cutoff elapsed",
        )?;
        let started = Instant::now();
        if poll()? {
            return Ok(());
        }
        if attempt + 1 == TELEPHONE_TASK_POLLS {
            break;
        }
        let next = (started + TELEPHONE_POLL_CADENCE).min(end);
        while Instant::now() < next {
            std::thread::park_timeout(next.saturating_duration_since(Instant::now()));
        }
    }
    Err(format!(
        "telephone actual {label} task transition remained incomplete"
    ))
}

struct TelephoneUiClosed {
    transcript: NativeUiTranscript,
    returned: NativeTelephoneReturn,
    window: ActualTelephoneWindow,
    active: ActualTelephoneActive,
    ended: ActualTelephoneEnded,
}

fn run_telephone_ui(
    session: NativeUiSession<'_, '_>,
    inspector: &mut NativeApplicationInspector,
    data: &NativeFamilyReadOnlyDataWindow,
    call: &TelephoneCallFixture,
    end: Instant,
) -> Result<TelephoneUiClosed, String> {
    let mut window = match session.begin_telephone_window(inspector, data, call, end) {
        Ok(value) => value,
        Err(error) => return Err(failed_close(session, inspector, error.to_string())),
    };
    let mut trip = match NativeTelephoneTrip::begin(session, inspector, window.before(), call) {
        Ok(value) => value,
        Err((session, error)) => {
            let original = failed_close(session, inspector, error);
            return Err(cancel_telephone(window, end, original));
        }
    };
    let trip_end = window.trip_deadline();
    let observed = (|| {
        trip.prepare_number(inspector, window.before())?;
        // This is the single Dial attempt. An uncertain result never reenters
        // this call or selects a new recipient, task, Main or data window.
        trip.dial(inspector, window.before())?;
        poll_task_transition(trip_end, "InCall", || {
            trip.poll_entered(inspector, window.before())
        })?;
        window.wait_active(trip_end).map_err(|e| e.to_string())
    })();
    let active = match observed {
        Ok(value) => value,
        Err(error) => {
            let original = trip.fail(inspector, error);
            return Err(cancel_telephone(window, end, original));
        }
    };
    // Keep the original non-Clone Active alive across a later UI failure.
    let observed = (|| {
        trip.capture_connected(inspector, window.before(), &active)?;
        trip.hangup(inspector, window.before(), &active)?;
        let ended = window
            .wait_ended(&active, trip_end)
            .map_err(|e| e.to_string())?;
        poll_task_transition(trip_end, "return", || {
            trip.poll_returned(inspector, window.before(), &active, &ended)
        })?;
        Ok::<_, String>(ended)
    })();
    let ended = match observed {
        Ok(value) => value,
        Err(error) => {
            let cleanup = (|| {
                if !trip.hangup_after_failure(inspector, window.before(), &active, &error)? {
                    return Ok(false);
                }
                let ended = window
                    .wait_ended(&active, trip_end)
                    .map_err(|e| e.to_string())?;
                poll_task_transition(trip_end, "failure return", || {
                    trip.poll_returned(inspector, window.before(), &active, &ended)
                })?;
                Ok::<_, String>(true)
            })();
            let cleanup = match cleanup {
                Ok(true) => "original Hangup, Ended and task return observed".to_owned(),
                Ok(false) => "original call is ineligible for a first failure Hangup".to_owned(),
                Err(cleanup) => format!("original call retirement remains unproved: {cleanup}"),
            };
            // Even a completed cleanup retains the original failure. It never
            // enters finish_return or creates telephone history/accepted gates.
            let original = trip.fail(inspector, format!("{error}; failure cleanup: {cleanup}"));
            return Err(cancel_telephone(window, end, original));
        }
    };
    let (session, returned) = match trip.finish_return(inspector, window.before(), &active, &ended)
    {
        Ok(value) => value,
        Err((trip, error)) => {
            let original = trip.fail(inspector, error);
            return Err(cancel_telephone(window, end, original));
        }
    };
    // Close only the read-only Main observer inside its unchanged 6780-second
    // lifetime, before the separately reserved normal UI and Provider tails.
    let close_end = (trip_end + Duration::from_secs(5)).min(end);
    if let Err(error) = window.close_observer(&ended, &returned, close_end) {
        let original = failed_close(session, inspector, error.to_string());
        return Err(cancel_telephone(window, end, original));
    }
    let transcript = match session.finish(inspector) {
        Ok(value) => value,
        Err(error) => return Err(cancel_telephone(window, end, error)),
    };
    if let Err(error) = returned.require_transcript(&transcript) {
        return Err(cancel_telephone(window, end, error));
    }
    Ok(TelephoneUiClosed {
        transcript,
        returned,
        window,
        active,
        ended,
    })
}
pub(super) struct DialerCaseObservation {
    history: RetainedNativeUiTranscript,
    execution: dialer::DialerExecution,
    permissions: NativeUiPermissionPreservation,
    fixture: fixture::RetiredFixture,
    lookup_interval: (Instant, Instant),
    telephone: Option<TelephoneObservation>,
}
impl DialerCaseObservation {
    pub(super) fn permissions(&self) -> &NativeUiPermissionPreservation {
        &self.permissions
    }
    pub(super) fn completed_gates(&self) -> Vec<&'static str> {
        // Only the outer complete data join may append telephone gates.
        self.execution.completed_gates()
    }
    pub(super) fn require_subject(
        &self,
        main: &RuntimeMainCustody,
        app: &ApplicationInspection,
    ) -> Result<(), String> {
        self.history.require_subject(main, app)?;
        self.permissions.require_subject(main, app)?;
        self.fixture.require_lookup_interval(
            main,
            self.lookup_interval.0,
            self.lookup_interval.1,
        )?;
        if let Some(phone) = &self.telephone {
            phone.require_subject(main, app)?;
        }
        self.guard_immutable()
    }
    fn guard_immutable(&self) -> Result<(), String> {
        self.history.guard_immutable()?;
        let t = self.history.transcript();
        dialer::require_application(t.engine().application())?;
        normal_history(
            t,
            self.execution.counts(),
            self.telephone
                .as_ref()
                .map(|phone| phone.history.ui_counts()),
        )?;
        self.permissions.require_transcript(t)?;
        self.execution.guard_immutable(t)?;
        if let Some(phone) = &self.telephone {
            phone.require_transcript(t)?;
        }
        let gates = self.completed_gates();
        need(
            gates.is_empty() || gates == vec!["dialer.ui"],
            "Dialer local UI cannot substitute the outer complete telephone data join",
        )
    }
    pub(super) fn joined_history(
        &self,
        ui: &NativeFamilyUiEvidence,
        permissions: &NativeUiPermissionPreservation,
        data: Option<&NativeFamilyReadOnlyDataPreservation>,
        completed: Option<Instant>,
    ) -> Result<(Vec<&'static str>, Value), String> {
        self.guard_immutable()?;
        let first = ui.stability().transcript();
        self.require_subject(&first.engine().facts().main, first.engine().application())?;
        permissions.require_enclosed_business(&self.permissions)?;
        let Some(phone) = &self.telephone else {
            return Ok((self.completed_gates(), self.comparison()?));
        };
        let completed =
            completed.ok_or("telephone lacks its completed original Family interval")?;
        let mut gates = self.completed_gates();
        let complete_data = match data {
            Some(data) => {
                data.require_existing_evidence(ui, permissions, completed)?;
                data.require_telephone_history(&phone.history)
                    .map_err(|e| e.to_string())?;
                // The original dialer.call contract additionally requires
                // observed two-way audio at the authorized endpoint. Active,
                // Ended, UI pixels, CallLog and routed frame counters do not
                // provide that evidence; this join proves the history gate.
                gates.push("dialer.history");
                Some(data.comparison(ui, permissions, completed)?)
            }
            None => None,
        };
        Ok((
            gates.clone(),
            json!({
                "schema":"droidloom.dialer-complete-data-joined-history.v1",
                "actual_business":self.comparison()?,
                "complete_original_dialer_data":complete_data,
                "telephone_gates_pending_complete_original_data":data.is_none(),
                "dialer_call_pending":"the original separately authorized endpoint still requires actual two-way audio verification",
                "two_way_audio_inferred_from_call_or_stream_counters":false,
                "completed_gates":gates,
                "runtime_qualified":false,"production_ready":false,"comparison_only":true,
            }),
        ))
    }
    pub(super) fn comparison(&self) -> Result<Value, String> {
        self.guard_immutable()?;
        Ok(json!({
            "schema":"droidloom.native-dialer-business-case.v1",
            "history":self.history.comparison()?,"execution":self.execution.comparison()?,
            "pm_permission_preservation":self.permissions.comparison()?,"local_contact_fixture":self.fixture.comparison()?,
            "telephone_provisional":self.telephone.as_ref().map(|phone|phone.comparison()).transpose()?,
            "source_window_seconds":window_seconds(),
            "source_maximum_retained_journal_members":retained_journal_members_bound(),
            "account_or_complete_data_acceptance_inferred":false,
            "runtime_qualified":false,"production_ready":false,"comparison_only":true,
        }))
    }
}
pub(super) fn run(
    i: &mut NativeApplicationInspector,
    b: &mut NativeLeafBaselineObservation<'_>,
    end: Instant,
    call: Option<&TelephoneCallFixture>,
    data: Option<&NativeFamilyReadOnlyDataWindow>,
) -> Result<DialerCaseObservation, String> {
    let now = Instant::now();
    let app = b.application().clone();
    let main = b.main().facts().clone();
    dialer::require_application(&app)?;
    if let Some(call) = call {
        call.validate().map_err(|e| e.to_string())?;
        need(
            call.package == app.package,
            "telephone fixture belongs to another original Dialer subject",
        )?;
        // Reject before creating the local contact or opening a UI task. An
        // explicitly selected call cannot silently fall back to a UI-only case.
        need(
            data.is_some(),
            "telephone original complete Dialer data guardian is unavailable; no call attempted",
        )?;
    }
    need(
        now < end
            && end <= b.deadline()
            && end.duration_since(now) <= Duration::from_secs(window_seconds()),
        "dialer requires its original source-bounded same-baseline window",
    )?;
    let custody = fixture::Custody::acquire(i, &main, end)?;
    let mut contacts_baseline = custody.baseline(i, end)?;
    let contacts_permission = NativeUiPermissionWindow::begin(i, &contacts_baseline, end)?;
    let contacts_end = contacts_permission.ui_deadline();
    let dialer_end = contacts_end
        .checked_sub(Duration::from_secs(fixture::retirement_seconds()))
        .filter(|t| Instant::now() < *t)
        .ok_or("Dialer cannot reserve actual Contacts retirement")?;
    let lease = match fixture::create(i, &custody, &mut contacts_baseline, dialer_end) {
        Ok(v) => v,
        Err(e) => return Err(contacts_permission.fail(e)),
    };
    let permission = match NativeUiPermissionWindow::begin(i, b, dialer_end) {
        Ok(v) => v,
        Err(e) => return Err(contacts_permission.fail(e)),
    };
    let ui_end = permission.ui_deadline();
    let session_end = match call {
        None => ui_end,
        Some(_) => ui_end
            .checked_sub(Duration::from_secs(telephone_provider_after_seconds()))
            .filter(|end| Instant::now() < *end)
            .ok_or("Dialer cannot reserve its original complete Provider After round")?,
    };
    let lookup_started = Instant::now();
    let observed = (|| {
        let mut s = NativeUiSession::open(i, b, session_end)?;
        let execution = match dialer::run(&mut s, i, &app.package, &lease, &main, ui_end) {
            Ok(v) => v,
            Err(e) => return Err(failed_close(s, i, e)),
        };
        // A selected recipient never bypasses the original local Dialer UI.
        // A partial local route completes its normal close and remains pending;
        // no Phone observer/window or Dial action is created in that branch.
        let ready_call = call.filter(|_| execution.completed_gates() == vec!["dialer.ui"]);
        let (history, telephone) = match ready_call {
            None => (s.finish(i)?.into_retained()?, None),
            Some(call) => {
                let original_data =
                    data.ok_or("telephone lost its original outer data guardian")?;
                let closed = run_telephone_ui(s, i, original_data, call, ui_end)?;
                let TelephoneUiClosed {
                    transcript,
                    returned,
                    window,
                    active,
                    ended,
                } = closed;
                let history = match transcript.into_retained() {
                    Ok(value) => value,
                    Err(error) => return Err(cancel_telephone(window, ui_end, error)),
                };
                if let Err(error) = returned.require_transcript(history.transcript()) {
                    return Err(cancel_telephone(window, ui_end, error));
                }
                // This After is intentionally before local Contacts deletion.
                // The outer Dialer guardian remains held until all fixture
                // cleanup and final permission observations have completed.
                // History receives Return by value and retains its original
                // pixels/journal through the eventual complete outer join.
                let provider = window
                    .finish(
                        i,
                        b,
                        &active,
                        &ended,
                        returned,
                        history.transcript(),
                        ui_end,
                    )
                    .map_err(|e| e.to_string())?;
                let telephone = TelephoneObservation { history: provider };
                telephone.require_subject(&main, &app)?;
                telephone.require_transcript(history.transcript())?;
                (history, Some(telephone))
            }
        };
        history.require_subject(&main, &app)?;
        normal_history(
            history.transcript(),
            execution.counts(),
            telephone.as_ref().map(|phone| phone.history.ui_counts()),
        )?;
        execution.guard_immutable(history.transcript())?;
        Ok::<_, String>((history, execution, telephone))
    })();
    let (history, execution, telephone) = match observed {
        Ok(v) => v,
        Err(e) => return Err(contacts_permission.fail(permission.fail(e))),
    };
    let lookup_finished = Instant::now();
    let permissions = match permission.finish(i, b, history.transcript()) {
        Ok(v) => v,
        Err(e) => return Err(contacts_permission.fail(e)),
    };
    let after = match fixture::retire(i, &custody, &mut contacts_baseline, &lease, contacts_end) {
        Ok(v) => v,
        Err(e) => return Err(contacts_permission.fail(e)),
    };
    let contacts_permissions = contacts_permission.finish_pair(
        i,
        &contacts_baseline,
        fixture::RetiredFixture::create_history(&lease),
        fixture::RetiredFixture::delete_history(&after),
    )?;
    drop(contacts_baseline);
    let fixture = fixture::RetiredFixture::seal(custody, lease, after, contacts_permissions)?;
    let result = DialerCaseObservation {
        history,
        execution,
        permissions,
        fixture,
        lookup_interval: (lookup_started, lookup_finished),
        telephone,
    };
    result.require_subject(&main, &app)?;
    need(
        Instant::now() < end,
        "dialer sealing exceeded its original deadline",
    )?;
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn telephone_count_allowance_cannot_replace_the_original_local_dialer_bounds() {
        assert_eq!(
            combined_counts((155, 11), Some((170, 22))).unwrap(),
            (325, 33)
        );
        assert_eq!(combined_counts((155, 11), None).unwrap(), (155, 11));
        for (local, phone) in [
            ((156, 11), (0, 0)),
            ((155, 12), (0, 0)),
            ((0, 0), (171, 22)),
            ((0, 0), (170, 23)),
        ] {
            assert!(combined_counts(local, Some(phone)).is_err());
        }
    }
    #[test]
    fn complete_dialer_session_bounds_match_normal_commands_and_all_retained_members() {
        assert_eq!(OPEN_SECONDS, 965);
        assert_eq!(FINISH_SECONDS, 1070);
        assert_eq!(dialer::additional_window_seconds(), 6450);
        assert_eq!(dialer::max_extra_ui_commands(), 155);
        assert_eq!(dialer::max_extra_actions(), 11);
        assert_eq!(fixture::window_seconds(), 15_420);
        assert_eq!(fixture::retained_members_bound(), 1_240);
        assert_eq!(telephone_ui_window_seconds(), 6_780);
        assert_eq!(telephone_provider_window_seconds(), 1_545);
        assert_eq!(telephone_provider_after_seconds(), 640);
        assert_eq!(telephone_additional_window_seconds(), 8_325);
        assert_eq!(telephone_retained_members_bound(), 696);
        assert_eq!(window_seconds(), 32_660);
        assert_eq!(retained_journal_members_bound(), 2_746);
        assert_eq!(window_seconds(),
            droidloom_supervisor::control::physical_qualification_channel::budget::DIALER_ADDITIONAL_SECONDS);
        assert!(supports("com.android.dialer"));
        assert!(!supports("com.ss.android.lark"));
    }
}
