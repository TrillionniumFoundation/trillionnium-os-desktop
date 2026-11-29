//! One separately retained local dialer session after the complete common pair.
//! Its normal close and independent PM/AppOps/account interval are mandatory;
//! neither a saved comparison nor an authenticated account is fabricated here.
use super::family_dialer as dialer;
use super::family_dialer_fixture as fixture;
use droidloom_supervisor::control::application_probe::ApplicationInspection;
use droidloom_supervisor::control::{
    NativeApplicationInspector, NativeUiPermissionPreservation, NativeUiPermissionWindow,
    NativeUiSession, NativeUiTranscript, RetainedNativeUiTranscript,
    permission_preservation_additional_window_seconds,
};
use droidloom_supervisor::main_custody::RuntimeMainCustody;
use droidloom_supervisor::native_leaf_baseline::NativeLeafBaselineObservation;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
const OPEN_SECONDS: u64 = 250 + 3 * 15 + 250 + 250 + 2 * 15 + 70;
const FINISH_SECONDS: u64 = 250 + 70 + 250 + 70 + 60;
const OPEN_COMMANDS: u32 = 5;
const CLOSE_MIN: u32 = 3;
const CLOSE_MAX: u32 = 34;
pub(super) fn supports(package: &str) -> bool {
    dialer::supports(package)
}
pub(super) fn window_seconds() -> u64 {
    OPEN_SECONDS
        + FINISH_SECONDS
        + dialer::additional_window_seconds()
        + permission_preservation_additional_window_seconds()
        + fixture::window_seconds()
}
pub(super) fn retained_journal_members_bound() -> usize {
    4 * (OPEN_COMMANDS + CLOSE_MAX + dialer::max_extra_ui_commands()) as usize
        + 16
        + 2 * dialer::capture_count_bound()
        + 8
        + fixture::retained_members_bound()
}
fn need(ok: bool, why: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(why.into()) }
}
fn normal_history(t: &NativeUiTranscript, counts: (u32, u32)) -> Result<(), String> {
    let base = t
        .operations()
        .checked_sub(counts.0)
        .ok_or("dialer actual command count underflow")?;
    need(
        counts.0 <= dialer::max_extra_ui_commands()
            && counts.1 <= dialer::max_extra_actions()
            && (OPEN_COMMANDS + CLOSE_MIN..=OPEN_COMMANDS + CLOSE_MAX).contains(&base)
            && t.actions() == counts.1 + 1,
        "dialer needs its exact finite business sequence and one normal owned task removal",
    )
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
pub(super) struct DialerCaseObservation {
    history: RetainedNativeUiTranscript,
    execution: dialer::DialerExecution,
    permissions: NativeUiPermissionPreservation,
    fixture: fixture::RetiredFixture,
    lookup_interval: (Instant, Instant),
}
impl DialerCaseObservation {
    pub(super) fn permissions(&self) -> &NativeUiPermissionPreservation {
        &self.permissions
    }
    pub(super) fn completed_gates(&self) -> Vec<&'static str> {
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
        self.guard_immutable()
    }
    fn guard_immutable(&self) -> Result<(), String> {
        self.history.guard_immutable()?;
        let t = self.history.transcript();
        dialer::require_application(t.engine().application())?;
        normal_history(t, self.execution.counts())?;
        self.permissions.require_transcript(t)?;
        self.execution.guard_immutable(t)?;
        let gates = self.completed_gates();
        need(
            gates.is_empty() || gates == vec!["dialer.ui"],
            "dialer local UI cannot substitute a call or an owned call-history record",
        )
    }
    pub(super) fn comparison(&self) -> Result<Value, String> {
        self.guard_immutable()?;
        Ok(json!({
            "schema":"droidloom.native-dialer-business-case.v1",
            "history":self.history.comparison()?,"execution":self.execution.comparison()?,
            "pm_permission_preservation":self.permissions.comparison()?,"local_contact_fixture":self.fixture.comparison()?,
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
) -> Result<DialerCaseObservation, String> {
    let now = Instant::now();
    let app = b.application().clone();
    let main = b.main().facts().clone();
    dialer::require_application(&app)?;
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
    let lookup_started = Instant::now();
    let observed = (|| {
        let mut s = NativeUiSession::open(i, b, ui_end)?;
        let execution = match dialer::run(&mut s, i, &app.package, &lease, &main, ui_end) {
            Ok(v) => v,
            Err(e) => return Err(failed_close(s, i, e)),
        };
        let history = s.finish(i)?.into_retained()?;
        history.require_subject(&main, &app)?;
        normal_history(history.transcript(), execution.counts())?;
        execution.guard_immutable(history.transcript())?;
        Ok::<_, String>((history, execution))
    })();
    let (history, execution) = match observed {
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
    fn complete_dialer_session_bounds_match_normal_commands_and_all_retained_members() {
        assert_eq!(OPEN_SECONDS, 895);
        assert_eq!(FINISH_SECONDS, 700);
        assert_eq!(dialer::additional_window_seconds(), 4850);
        assert_eq!(dialer::max_extra_ui_commands(), 155);
        assert_eq!(dialer::max_extra_actions(), 11);
        assert_eq!(fixture::window_seconds(), 12_290);
        assert_eq!(fixture::retained_members_bound(), 1_240);
        assert_eq!(window_seconds(), 19_155);
        assert_eq!(retained_journal_members_bound(), 2_050);
        assert_eq!(window_seconds(),
            droidloom_supervisor::control::physical_qualification_channel::budget::DIALER_ADDITIONAL_SECONDS);
        assert!(supports("com.android.dialer"));
        assert!(!supports("com.ss.android.lark"));
    }
}
