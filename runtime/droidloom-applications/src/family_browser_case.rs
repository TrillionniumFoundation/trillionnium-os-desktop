//! Actual document and navigation/reopen sessions after the complete common pair.
//! The normal permission/account interval encloses the genuine finished history;
//! no comparison JSON or saved picture can substitute for its retained owners.
use super::family_browser as browser;
#[path = "family_browser_return_case.rs"]
mod return_case;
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
const NORMAL_OPEN_COMMANDS: u32 = 5;
const NORMAL_CLOSE_MIN_COMMANDS: u32 = 3;
const NORMAL_CLOSE_MAX_COMMANDS: u32 = 34;
pub(super) fn supports(package: &str) -> bool {
    browser::supports(package)
}
pub(super) fn window_seconds() -> u64 {
    document_window_seconds() + return_case::window_seconds()
}
fn document_window_seconds() -> u64 {
    OPEN_SECONDS
        + FINISH_SECONDS
        + browser::additional_window_seconds()
        + permission_preservation_additional_window_seconds()
}
pub(super) fn retained_journal_members_bound() -> usize {
    // Four records per actual native command, sixteen fixed journal records,
    // seven PNG/comparison pairs and eight normal permission interval records.
    4 * (NORMAL_OPEN_COMMANDS + NORMAL_CLOSE_MAX_COMMANDS + browser::max_extra_ui_commands())
        as usize
        + 16
        + 7 * 2
        + 8
        + return_case::retained_journal_members_bound()
}
fn need(ok: bool, why: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(why.into()) }
}
fn normal_history(t: &NativeUiTranscript, observed: (u32, u32)) -> Result<(), String> {
    let base = t
        .operations()
        .checked_sub(observed.0)
        .ok_or("browser observed commands exceed its real finished history")?;
    need(
        observed.0 <= browser::max_extra_ui_commands()
            && observed.1 <= browser::max_extra_actions()
            && (NORMAL_OPEN_COMMANDS + NORMAL_CLOSE_MIN_COMMANDS
                ..=NORMAL_OPEN_COMMANDS + NORMAL_CLOSE_MAX_COMMANDS)
                .contains(&base)
            && t.actions() == observed.1 + 1,
        "browser requires its exact bounded business commands and one normal owned task removal",
    )
}
fn failed_close(
    s: NativeUiSession<'_, '_>,
    i: &mut NativeApplicationInspector,
    first: String,
) -> String {
    match s.finish(i) {
        Ok(_) => {
            format!("{first}; first browser failure retained; normal owned task close completed")
        }
        Err(e) => {
            format!("{first}; first browser failure retained; normal finish also failed: {e}")
        }
    }
}
pub(super) struct BrowserCaseObservation {
    first: RetainedNativeUiTranscript,
    execution: browser::BrowserExecution,
    permissions: NativeUiPermissionPreservation,
    navigation: Option<return_case::ReturnCaseObservation>,
    navigation_stop: Option<String>,
}
impl BrowserCaseObservation {
    pub(super) fn completed_gates(&self) -> Vec<&'static str> {
        let mut completed = self.execution.completed_gates();
        if self.navigation.is_some() {
            completed.push("browser.return");
        }
        completed
    }
    pub(super) fn permissions(&self) -> &NativeUiPermissionPreservation {
        &self.permissions
    }
    pub(super) fn require_subject(
        &self,
        main: &RuntimeMainCustody,
        application: &ApplicationInspection,
    ) -> Result<(), String> {
        self.first.require_subject(main, application)?;
        self.permissions.require_subject(main, application)?;
        if let Some(navigation) = &self.navigation {
            navigation.require_subject(main, application)?;
        }
        self.guard_immutable()
    }
    pub(super) fn guard_immutable(&self) -> Result<(), String> {
        self.first.guard_immutable()?;
        let t = self.first.transcript();
        browser::require_application(t.engine().application())?;
        normal_history(t, self.execution.counts())?;
        self.permissions.require_transcript(t)?;
        self.execution.guard_immutable(t)?;
        need(
            self.navigation.is_some() != self.navigation_stop.is_some()
                && self
                    .navigation_stop
                    .as_ref()
                    .is_none_or(|s| !s.is_empty() && s.len() <= 4096),
            "browser return must retain either its real observation or its bounded unresolved failure",
        )?;
        if let Some(navigation) = &self.navigation {
            navigation.guard_immutable()?;
            self.permissions
                .require_continuation(navigation.permissions())?;
        }
        let complete = self.completed_gates();
        need(
            matches!(
                complete.as_slice(),
                [] | ["browser.document"]
                    | ["browser.return"]
                    | ["browser.document", "browser.return"]
            ),
            "browser document/return cannot manufacture another frozen business gate",
        )
    }
    pub(super) fn comparison(&self) -> Result<Value, String> {
        self.guard_immutable()?;
        Ok(json!({"schema":"droidloom.native-browser-case.v2",
            "first":self.first.comparison()?,"execution":self.execution.comparison()?,
            "pm_permission_preservation":self.permissions.comparison()?,
            "navigation_return":self.navigation.as_ref().map(|n|n.comparison()).transpose()?,
            "navigation_return_unresolved":self.navigation_stop,
            "completed_business_gates":self.completed_gates(),
            "source_window_seconds":window_seconds(),
            "source_maximum_retained_journal_members":retained_journal_members_bound(),
            "runtime_qualified":false,"production_ready":false,"comparison_only":true}))
    }
}
pub(super) fn run(
    inspector: &mut NativeApplicationInspector,
    baseline: &mut NativeLeafBaselineObservation<'_>,
    original_end: Instant,
) -> Result<BrowserCaseObservation, String> {
    let now = Instant::now();
    let application = baseline.application().clone();
    let main = baseline.main().facts().clone();
    browser::require_application(&application)?;
    need(
        now < original_end
            && original_end <= baseline.deadline()
            && original_end.duration_since(now) <= Duration::from_secs(window_seconds()),
        "browser needs its source-fixed original subject and complete finite baseline window",
    )?;
    let document_end = original_end
        .checked_sub(Duration::from_secs(return_case::window_seconds()))
        .filter(|v| now < *v)
        .ok_or("browser cannot reserve its full independent return observation")?;
    let permission = NativeUiPermissionWindow::begin(inspector, baseline, document_end)?;
    let ui_end = permission.ui_deadline();
    let observed = (|| {
        let business_end = ui_end
            .checked_sub(Duration::from_secs(FINISH_SECONDS))
            .filter(|v| Instant::now() < *v)
            .ok_or("browser cannot reserve its original full normal close")?;
        let mut session = NativeUiSession::open(inspector, baseline, ui_end)?;
        let execution =
            match browser::run(&mut session, inspector, &application.package, business_end) {
                Ok(value) => value,
                Err(error) => return Err(failed_close(session, inspector, error)),
            };
        let first = session.finish(inspector)?.into_retained()?;
        first.require_subject(&main, &application)?;
        normal_history(first.transcript(), execution.counts())?;
        execution.guard_immutable(first.transcript())?;
        Ok::<_, String>((first, execution))
    })();
    let (first, execution) = match observed {
        Ok(v) => v,
        Err(e) => return Err(permission.fail(e)),
    };
    let permissions = permission.finish(inspector, baseline, first.transcript())?;
    let navigation_end =
        (Instant::now() + Duration::from_secs(return_case::window_seconds())).min(original_end);
    let (navigation, navigation_stop) = match return_case::run(inspector, baseline, navigation_end)
    {
        Ok(value) => (Some(value), None),
        Err(error) => (None, Some(error.chars().take(1000).collect::<String>())),
    };
    let result = BrowserCaseObservation {
        first,
        execution,
        permissions,
        navigation,
        navigation_stop,
    };
    result.require_subject(&main, &application)?;
    need(
        Instant::now() < original_end,
        "browser final sealing exceeded its original deadline",
    )?;
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn browser_separate_document_session_keeps_common_pair_and_all_real_command_records() {
        assert_eq!(OPEN_SECONDS, 895);
        assert_eq!(FINISH_SECONDS, 700);
        assert_eq!(document_window_seconds(), 13_165);
        assert_eq!(window_seconds(), 34_835);
        assert_eq!(retained_journal_members_bound(), 4_138);
        assert_eq!(window_seconds(),
            droidloom_supervisor::control::physical_qualification_channel::budget::BROWSER_ADDITIONAL_SECONDS);
        assert!(!supports("org.mozilla.firefox_beta"));
    }
}
