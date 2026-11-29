//! Two normal source-owned sessions for the independent browser.return gate.
//! The second launch is a real normal launcher open after the first owned task
//! was removed. One original PM/AppOps/account interval encloses both.
use super::browser::navigation::{self as navigation, Phase};
use super::{
    FINISH_SECONDS, NORMAL_CLOSE_MAX_COMMANDS, NORMAL_CLOSE_MIN_COMMANDS, NORMAL_OPEN_COMMANDS,
    OPEN_SECONDS, failed_close, need,
};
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

fn phase_seconds(phase: Phase) -> u64 {
    OPEN_SECONDS + FINISH_SECONDS + navigation::additional_window_seconds(phase)
}
pub(super) fn window_seconds() -> u64 {
    phase_seconds(Phase::First)
        + phase_seconds(Phase::Reopened)
        + permission_preservation_additional_window_seconds()
}
pub(super) fn retained_journal_members_bound() -> usize {
    [Phase::First, Phase::Reopened]
        .into_iter()
        .map(|p| {
            4 * (NORMAL_OPEN_COMMANDS + NORMAL_CLOSE_MAX_COMMANDS + navigation::max_commands(p))
                as usize
                + 16
                + navigation::captures(p) * 2
        })
        .sum::<usize>()
        + 8
}
fn history(t: &NativeUiTranscript, phase: Phase, observed: (u32, u32)) -> Result<(), String> {
    let base = t
        .operations()
        .checked_sub(observed.0)
        .ok_or("browser return observed operations exceed its genuine finished history")?;
    need(
        observed.0 <= navigation::max_commands(phase)
            && observed.1 <= navigation::max_actions(phase)
            && (NORMAL_OPEN_COMMANDS + NORMAL_CLOSE_MIN_COMMANDS
                ..=NORMAL_OPEN_COMMANDS + NORMAL_CLOSE_MAX_COMMANDS)
                .contains(&base)
            && t.actions() == observed.1 + 1,
        "browser return needs exactly its bounded source actions and one normal owned-task removal",
    )
}
pub(super) struct ReturnCaseObservation {
    first: RetainedNativeUiTranscript,
    reopened: RetainedNativeUiTranscript,
    navigation: navigation::First,
    returned: navigation::Reopened,
    permissions: NativeUiPermissionPreservation,
}
impl ReturnCaseObservation {
    pub fn permissions(&self) -> &NativeUiPermissionPreservation {
        &self.permissions
    }
    pub fn require_subject(
        &self,
        main: &RuntimeMainCustody,
        app: &ApplicationInspection,
    ) -> Result<(), String> {
        self.first.require_subject(main, app)?;
        self.reopened.require_subject(main, app)?;
        self.permissions.require_subject(main, app)?;
        self.guard_immutable()
    }
    pub fn guard_immutable(&self) -> Result<(), String> {
        self.first.guard_immutable()?;
        self.reopened.guard_immutable()?;
        let a = self.first.transcript();
        let z = self.reopened.transcript();
        need(
            a.journal() != z.journal(),
            "browser return reused its first UI history as a normal reopen",
        )?;
        history(a, Phase::First, self.navigation.counts())?;
        history(z, Phase::Reopened, self.returned.counts())?;
        self.navigation.guard(a)?;
        self.returned.guard(z, &self.navigation)?;
        self.permissions.require_pair(a, z)
    }
    pub fn comparison(&self) -> Result<Value, String> {
        self.guard_immutable()?;
        Ok(json!({"schema":"droidloom.native-browser-return-case.v1",
            "first":self.first.comparison()?,"reopened":self.reopened.comparison()?,
            "actual_navigation":self.navigation.comparison()?,"actual_return":self.returned.comparison()?,
            "pm_appops_account_preservation":self.permissions.comparison()?,
            "completed_business_gates":["browser.return"],
            "actual_source_apk_sha256":"ca722f43138d3d53617c6353d7f8ce296ef1898eed8a3c6ee227d74a7110c249",
            "source_resource_dump_sha256":"cb833b25ce2190ecfebed72e4ef4d102d35cf80b520eda0afbb856ff092b0fb5",
            "source_settings_xml_sha256":"70c657a6132ec78b386b6ea0cfe40174c5d4f062cc1f4ce8cdaa2151b7e2b376",
            "navigation_fixture_sha256":"5044df27625033f2eb11a28743a02f709febc2347bb071d3ac1d1cf05c0c1dcb",
            "arrival_fixture_sha256":"70af07ea5b46d2823c02016e7370bf9677f19c06afa60dd95410a1f239da3909",
            "source_window_seconds":window_seconds(),
            "source_maximum_retained_journal_members":retained_journal_members_bound(),
            "external_https_media_or_recovery_gate_inferred":false,
            "preexisting_tab_history_clear_or_preference_write":false,
            "form_submit_new_window_link_or_external_message_attempted":false,
            "comparison_only":true,"runtime_qualified":false,"production_ready":false}))
    }
}
pub(super) fn run(
    inspector: &mut NativeApplicationInspector,
    baseline: &mut NativeLeafBaselineObservation<'_>,
    original_end: Instant,
) -> Result<ReturnCaseObservation, String> {
    let started = Instant::now();
    let app = baseline.application().clone();
    let main = baseline.main().facts().clone();
    super::browser::require_application(&app)?;
    need(
        started < original_end
            && original_end <= baseline.deadline()
            && original_end.duration_since(started) <= Duration::from_secs(window_seconds()),
        "browser return requires its source-fixed original actual baseline window",
    )?;
    let permission = NativeUiPermissionWindow::begin(inspector, baseline, original_end)?;
    let ui_end = permission.ui_deadline();
    let observed = (|| {
        let first_end = ui_end
            .checked_sub(Duration::from_secs(phase_seconds(Phase::Reopened)))
            .filter(|v| Instant::now() < *v)
            .ok_or("browser return cannot reserve its complete second normal session")?;
        let work_end = first_end
            .checked_sub(Duration::from_secs(FINISH_SECONDS))
            .filter(|v| Instant::now() < *v)
            .ok_or("browser return cannot reserve its first normal close")?;
        let mut first_session = NativeUiSession::open(inspector, baseline, first_end)?;
        let navigation = match navigation::run_first(&mut first_session, inspector, work_end) {
            Ok(v) => v,
            Err(e) => return Err(failed_close(first_session, inspector, e)),
        };
        let first = first_session.finish(inspector)?.into_retained()?;
        first.require_subject(&main, &app)?;
        history(first.transcript(), Phase::First, navigation.counts())?;
        navigation.guard(first.transcript())?;
        let work_end = ui_end
            .checked_sub(Duration::from_secs(FINISH_SECONDS))
            .filter(|v| Instant::now() < *v)
            .ok_or("browser return cannot reserve its reopened normal close")?;
        let mut second_session = NativeUiSession::open(inspector, baseline, ui_end)?;
        let returned =
            match navigation::run_reopened(&mut second_session, inspector, &navigation, work_end) {
                Ok(v) => v,
                Err(e) => return Err(failed_close(second_session, inspector, e)),
            };
        let reopened = second_session.finish(inspector)?.into_retained()?;
        reopened.require_subject(&main, &app)?;
        history(reopened.transcript(), Phase::Reopened, returned.counts())?;
        returned.guard(reopened.transcript(), &navigation)?;
        Ok::<_, String>((first, reopened, navigation, returned))
    })();
    let (first, reopened, navigation, returned) = match observed {
        Ok(v) => v,
        Err(e) => return Err(permission.fail(e)),
    };
    let permissions = permission.finish_pair(
        inspector,
        baseline,
        first.transcript(),
        reopened.transcript(),
    )?;
    let result = ReturnCaseObservation {
        first,
        reopened,
        navigation,
        returned,
        permissions,
    };
    result.require_subject(&main, &app)?;
    need(
        Instant::now() < original_end,
        "browser return sealing exceeded its original deadline",
    )?;
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn browser_return_accounts_for_both_real_sessions_permission_pair_and_retained_images() {
        assert_eq!(phase_seconds(Phase::First), 12745);
        assert_eq!(phase_seconds(Phase::Reopened), 8505);
        assert_eq!(window_seconds(), 21670);
        assert_eq!(retained_journal_members_bound(), 2584);
    }
}
