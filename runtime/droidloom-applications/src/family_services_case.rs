//! One separately retained public services session after the complete common pair.
//! Its normal close and independent PM/AppOps/account interval are mandatory;
//! neither a saved comparison nor an authenticated account is fabricated here.
use super::family_services as services;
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
    services::supports(package)
}
pub(super) fn window_seconds() -> u64 {
    OPEN_SECONDS
        + FINISH_SECONDS
        + services::additional_window_seconds()
        + permission_preservation_additional_window_seconds()
}
pub(super) fn retained_journal_members_bound() -> usize {
    4 * (OPEN_COMMANDS + CLOSE_MAX + services::max_extra_ui_commands()) as usize
        + 16
        + 2 * services::capture_count_bound()
        + 8
}
fn need(ok: bool, why: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(why.into()) }
}
fn normal_history(t: &NativeUiTranscript, counts: (u32, u32)) -> Result<(), String> {
    let base = t
        .operations()
        .checked_sub(counts.0)
        .ok_or("services actual command count underflow")?;
    need(
        counts.0 <= services::max_extra_ui_commands()
            && counts.1 <= services::max_extra_actions()
            && (OPEN_COMMANDS + CLOSE_MIN..=OPEN_COMMANDS + CLOSE_MAX).contains(&base)
            && t.actions() == counts.1 + 1,
        "services needs its exact finite business sequence and one normal owned task removal",
    )
}
fn failed_close(
    s: NativeUiSession<'_, '_>,
    i: &mut NativeApplicationInspector,
    error: String,
) -> String {
    match s.finish(i) {
        Ok(_) => format!("{error}; services failure retained; normal owned close completed"),
        Err(close) => {
            format!("{error}; services failure retained; normal finish also failed: {close}")
        }
    }
}
pub(super) struct ServicesCaseObservation {
    history: RetainedNativeUiTranscript,
    execution: services::ServicesExecution,
    permissions: NativeUiPermissionPreservation,
}
impl ServicesCaseObservation {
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
        self.guard_immutable()
    }
    fn guard_immutable(&self) -> Result<(), String> {
        self.history.guard_immutable()?;
        let t = self.history.transcript();
        services::require_application(t.engine().application())?;
        normal_history(t, self.execution.counts())?;
        self.permissions.require_transcript(t)?;
        self.execution.guard_immutable(t)?;
        let gates = self.completed_gates();
        need(
            gates
                .iter()
                .all(|g| ["services.query", "services.detail"].contains(g))
                && gates
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == gates.len()
                && (!gates.contains(&"services.detail") || gates.contains(&"services.query")),
            "services public detail cannot substitute account acceptance or precede its actual query",
        )
    }
    pub(super) fn comparison(&self) -> Result<Value, String> {
        self.guard_immutable()?;
        Ok(json!({
            "schema":"droidloom.native-services-business-case.v1",
            "history":self.history.comparison()?,"execution":self.execution.comparison()?,
            "pm_permission_preservation":self.permissions.comparison()?,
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
) -> Result<ServicesCaseObservation, String> {
    let now = Instant::now();
    let app = b.application().clone();
    let main = b.main().facts().clone();
    services::require_application(&app)?;
    need(
        now < end
            && end <= b.deadline()
            && end.duration_since(now) <= Duration::from_secs(window_seconds()),
        "services requires its original source-bounded same-baseline window",
    )?;
    let permission = NativeUiPermissionWindow::begin(i, b, end)?;
    let ui_end = permission.ui_deadline();
    let observed = (|| {
        let mut s = NativeUiSession::open(i, b, ui_end)?;
        let execution = match services::run(&mut s, i, &app.package, ui_end) {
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
        Err(e) => return Err(permission.fail(e)),
    };
    let permissions = permission.finish(i, b, history.transcript())?;
    let result = ServicesCaseObservation {
        history,
        execution,
        permissions,
    };
    result.require_subject(&main, &app)?;
    need(
        Instant::now() < end,
        "services sealing exceeded its original deadline",
    )?;
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn complete_services_session_bounds_match_normal_commands_and_all_retained_members() {
        assert_eq!(OPEN_SECONDS, 895);
        assert_eq!(FINISH_SECONDS, 700);
        assert_eq!(services::additional_window_seconds(), 2910);
        assert_eq!(services::max_extra_ui_commands(), 93);
        assert_eq!(services::max_extra_actions(), 6);
        assert_eq!(window_seconds(), 4925);
        assert_eq!(retained_journal_members_bound(), 558);
        assert_eq!(window_seconds(),
            droidloom_supervisor::control::physical_qualification_channel::budget::SERVICES_ADDITIONAL_SECONDS);
        assert!(supports("com.zhubajie.client"));
        assert!(!supports("com.ss.android.lark"));
    }
}
