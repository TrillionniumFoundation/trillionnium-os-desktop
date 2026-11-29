//! A genuine normal Fcitx UI session encloses its fixed external editor case.
//! The normal action lock, Main/PM/Engine, permission/account window, task
//! lifetime and retained journals remain mandatory. No saved comparison can
//! construct this observation or complete a business gate.
use super::*;
use crate::control::application_probe::ApplicationInspection;
use crate::native_ime_contract as fixed;
use crate::native_leaf_fixture::{self as fixture, FixtureAction};

const OPEN_SECONDS: u64 = 250 + 3 * 15 + 250 + 250 + 2 * 15 + 70;
const FINISH_SECONDS: u64 = 250 + 70 + 250 + 70 + 60;
const NORMAL_OPEN_COMMANDS: u32 = 5;
const NORMAL_CLOSE_MIN_COMMANDS: u32 = 3;
const NORMAL_CLOSE_MAX_COMMANDS: u32 = 34;
const RECORDS: [&str; 3] = ["IME-BEGIN.json", "IME-EXERCISE.json", "IME-RETIRE.json"];
const RECORD_LIMIT: usize = 3 * 1024 * 1024;
type Generated = BTreeMap<String, (u64, String)>;

/// Complete source window for one real UI session, the normal create/exercise/
/// uninstall fixture and the unchanged six PM/AppOps/account observations.
pub fn native_ime_case_window_seconds() -> u64 {
    OPEN_SECONDS
        + FINISH_SECONDS
        + permission_preservation_additional_window_seconds()
        + fixture::BEGIN_LIMIT.as_secs()
        + fixture::IME_EXERCISE_SECONDS
        + fixture::RETIRE_LIMIT.as_secs()
}
/// All normal UI command records plus the exact three new fixture records.
pub fn native_ime_case_retained_journal_members_bound() -> usize {
    4 * (NORMAL_OPEN_COMMANDS + NORMAL_CLOSE_MAX_COMMANDS) as usize + 16 + 8 + RECORDS.len()
}
fn require_application(app: &ApplicationInspection) -> Result<(), String> {
    need(
        app.package == fixed::PACKAGE
            && app.user == 0
            && app.version_code == fixed::VERSION
            && app.apks.len() == 1
            && app.apks[0].name == "base.apk"
            && app.apks[0].bytes == fixed::APK_BYTES
            && app.apks[0].sha256 == fixed::APK_SHA256,
        "IME case needs the exact selected current Fcitx APK",
    )
}
fn record(
    session: &NativeUiSession<'_, '_>,
    records: &mut Generated,
    name: &'static str,
    value: &Value,
) -> Result<(), String> {
    need(
        RECORDS.contains(&name) && !records.contains_key(name),
        "IME record is not a unique source-owned member",
    )?;
    let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    need(
        !bytes.is_empty() && bytes.len() <= RECORD_LIMIT,
        "IME complete private record exceeded its fixed bound",
    )?;
    session.journal.write(name, &bytes)?;
    records.insert(
        name.into(),
        (bytes.len() as u64, format!("{:x}", Sha256::digest(bytes))),
    );
    Ok(())
}
fn normal_history(t: &NativeUiTranscript) -> Result<(), String> {
    need(
        (NORMAL_OPEN_COMMANDS + NORMAL_CLOSE_MIN_COMMANDS
            ..=NORMAL_OPEN_COMMANDS + NORMAL_CLOSE_MAX_COMMANDS)
            .contains(&t.operations())
            && t.actions() == 1,
        "IME outer UI transcript did not perform its one normal owned close",
    )
}
fn failed_close(
    session: NativeUiSession<'_, '_>,
    inspector: &mut NativeApplicationInspector,
    error: String,
) -> String {
    match session.finish(inspector) {
        Ok(_) => format!("{error}; original IME failure retained; outer owned UI closed normally"),
        Err(cleanup) => format!("{error}; outer IME UI close also failed: {cleanup}"),
    }
}

/// Only the live factory below may construct this historical observation.
/// Actual normal install, authenticated keys, callback observations, settings
/// restoration and complete package/CE/DE retirement must all have finished.
pub struct NativeImeCaseObservation {
    first: RetainedNativeUiTranscript,
    permissions: NativeUiPermissionPreservation,
    fixture: crate::control::NativeFixtureObservation,
    started: Instant,
    finished: Instant,
    execution_end: Instant,
    generated: Generated,
}
impl NativeImeCaseObservation {
    /// The source selected one latest IME; another package cannot borrow it.
    pub fn supports(package: &str) -> bool {
        package == fixed::PACKAGE
    }
    /// These gates are exposed only on a successful opaque live observation.
    pub fn completed_gates(&self) -> Vec<&'static str> {
        vec!["ime.composition", "ime.editing", "ime.lifecycle"]
    }
    /// The actual independent PM/AppOps/account interval enclosing this case.
    pub fn permissions(&self) -> &NativeUiPermissionPreservation {
        &self.permissions
    }
    /// Immutable historical subject check; it grants no new execution lease.
    pub fn require_subject(
        &self,
        main: &RuntimeMainCustody,
        application: &ApplicationInspection,
    ) -> Result<(), String> {
        self.first.require_subject(main, application)?;
        self.permissions.require_subject(main, application)?;
        self.fixture.require_ime_retired(main, application)?;
        self.guard_immutable()
    }
    /// Recheck actual held journals, source subject and normal completed order.
    pub fn guard_immutable(&self) -> Result<(), String> {
        self.first.guard_immutable()?;
        let t = self.first.transcript();
        require_application(t.engine().application())?;
        normal_history(t)?;
        self.permissions.require_transcript(t)?;
        self.fixture
            .require_ime_retired(&t.engine().facts().main, t.engine().application())?;
        need(
            t.opened_at < self.started
                && self.started < self.finished
                && self.finished < self.execution_end
                && self.execution_end <= t.original_end
                && self.finished < t.finished_at,
            "IME fixture interval is detached from its actual normally closed UI window",
        )?;
        self.first.require_ime_records(&self.generated)?;
        let actual = self.fixture.ime_summary()?;
        need(
            actual["task"]
                .as_u64()
                .is_some_and(|v| v > 0 && v != u64::from(t.task())),
            "IME external editor did not own a separate actual receiver task",
        )
    }
    /// Bounded comparison of the retained real evidence; complete records stay
    /// in the private held journal and cannot create another live observation.
    pub fn comparison(&self) -> Result<Value, String> {
        self.guard_immutable()?;
        Ok(serde_json::json!({"schema":"droidloom.native-ime-case.v1",
            "outer_ui":self.first.comparison()?,"permissions":self.permissions.comparison()?,
            "ime":self.fixture.ime_summary()?,"completed_gates":self.completed_gates(),
            "records":self.generated.iter().map(|(name,(bytes,sha256))|
                serde_json::json!({"name":name,"bytes":bytes,"sha256":sha256})).collect::<Vec<_>>(),
            "source_window_seconds":native_ime_case_window_seconds(),
            "source_maximum_retained_journal_members":native_ime_case_retained_journal_members_bound(),
            "runtime_qualified":false,"production_ready":false,"comparison_only":true}))
    }
}

/// Run the exact editor/IME case inside a genuine normal Fcitx UI session.
/// The original finite baseline and permission window are never extended.
pub fn observe_native_ime_case(
    inspector: &mut NativeApplicationInspector,
    baseline: &mut NativeLeafBaselineObservation<'_>,
    original_end: Instant,
) -> Result<NativeImeCaseObservation, String> {
    let now = Instant::now();
    require_application(baseline.application())?;
    need(
        now < original_end
            && original_end <= baseline.deadline()
            && original_end.duration_since(now)
                <= Duration::from_secs(native_ime_case_window_seconds()),
        "IME case is outside its original finite source budget",
    )?;
    let main = baseline.main().facts().clone();
    let application = baseline.application().clone();
    let permission = NativeUiPermissionWindow::begin(inspector, baseline, original_end)?;
    let ui_end = permission.ui_deadline();
    let result = (|| {
        let session = NativeUiSession::open(inspector, baseline, ui_end)?;
        let result = (|| {
            let end = session.work_end;
            session.guard(inspector, end)?;
            let started = Instant::now();
            let mut generated = Generated::new();
            let begin_end = (Instant::now() + fixture::BEGIN_LIMIT).min(end);
            let mut fixture = inspector
                .begin_native_ime_fixture_until(session.baseline, begin_end)
                .map_err(|e| e.to_string())?;
            record(
                &session,
                &mut generated,
                RECORDS[0],
                &fixture.begin_comparison().map_err(|e| e.to_string())?,
            )?;
            let exercise_end =
                (Instant::now() + Duration::from_secs(fixture::IME_EXERCISE_SECONDS)).min(
                    end.checked_sub(fixture::RETIRE_LIMIT)
                        .filter(|v| Instant::now() < *v)
                        .ok_or("IME fixture cannot reserve its original full retirement")?,
                );
            let actual = fixture
                .continue_until(
                    inspector,
                    session.baseline,
                    FixtureAction::ImeExercise,
                    exercise_end,
                )
                .map_err(|e| e.to_string())?;
            record(&session, &mut generated, RECORDS[1], &actual)?;
            let retired = fixture
                .continue_until(inspector, session.baseline, FixtureAction::Retire, end)
                .map_err(|e| e.to_string())?;
            record(&session, &mut generated, RECORDS[2], &retired)?;
            fixture.require_ime_retired(&main, &application)?;
            session.guard(inspector, end)?;
            Ok::<_, String>((fixture, started, Instant::now(), end, generated))
        })();
        let (fixture, started, finished, execution_end, generated) = match result {
            Ok(v) => v,
            Err(e) => return Err(failed_close(session, inspector, e)),
        };
        let first = session.finish(inspector)?.into_retained()?;
        normal_history(first.transcript())?;
        Ok::<_, String>((first, fixture, started, finished, execution_end, generated))
    })();
    let (first, fixture, started, finished, execution_end, generated) = match result {
        Ok(v) => v,
        Err(e) => return Err(permission.fail(e)),
    };
    let permissions = permission.finish(inspector, baseline, first.transcript())?;
    let value = NativeImeCaseObservation {
        first,
        permissions,
        fixture,
        started,
        finished,
        execution_end,
        generated,
    };
    value.require_subject(&main, &application)?;
    before(original_end)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ime_case_keeps_real_ui_permission_and_fixture_budgets_separate() {
        assert_eq!(native_ime_case_window_seconds(), 7322);
        assert_eq!(native_ime_case_retained_journal_members_bound(), 183);
        assert_eq!(
            native_ime_case_window_seconds(),
            crate::control::physical_qualification_channel::budget::IME_ADDITIONAL_SECONDS
        );
        assert!(!NativeImeCaseObservation::supports("com.example.ime"));
        assert_eq!(RECORDS.len(), 3);
    }
}
