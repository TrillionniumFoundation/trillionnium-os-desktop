//! Normal implicit HTTPS navigation inside the already owned Firefox session.
//!
//! The public enum selects reviewed fixture origins only. The original normal
//! Ready owner resolves and opens the URL and verifies complete PM bookends;
//! this wrapper additionally retains the original task, Main, peer and journal.
//! A completed invocation says nothing about Gecko pixels or a business gate.
use super::*;
use crate::control::application_probe::ApplicationInspection;
use std::os::unix::ffi::OsStrExt;

const PACKAGE: &str = "org.mozilla.firefox";
const VERSION: u64 = 2_016_197_110;
const APK_BYTES: u64 = 142_701_270;
const APK_SHA256: &str = "ca722f43138d3d53617c6353d7f8ce296ef1898eed8a3c6ee227d74a7110c249";
const ORIGIN: &str = "https://www.selenium.dev/selenium/web/";
const RESPONSE_SECONDS: u64 = 330;

/// Fixed public documents reviewed from the Selenium project's original source.
/// This is a choice of input, never an execution or acceptance token.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum NativeBrowserFixture {
    Document,
    Navigation,
    ReferenceImage,
}
impl NativeBrowserFixture {
    fn file(self) -> &'static str {
        match self {
            Self::Document => "formPage.html",
            Self::Navigation => "xhtmlTest.html",
            Self::ReferenceImage => "button.png",
        }
    }
    fn url(self, token: &str) -> Result<String, String> {
        need(
            token.len() == 32
                && token
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "browser fixture token is not the original journal-derived identity",
        )?;
        Ok(format!("{ORIGIN}{}?droidloom_owned={token}", self.file()))
    }
}

/// One implicit open RPC, plus its two actual owned-task reads. The server keeps
/// its original 300-second workflow; only the client wait includes its tail.
pub fn native_browser_open_window_seconds() -> u64 {
    RESPONSE_SECONDS + 2 * 15
}

fn selected_application(application: &ApplicationInspection) -> Result<(), String> {
    need(
        application.package == PACKAGE
            && application.user == 0
            && (10_000..20_000).contains(&application.uid)
            && application.version_code == VERSION
            && application.apks.len() == 1
            && application.apks[0].name == "base.apk"
            && application.apks[0].bytes == APK_BYTES
            && application.apks[0].sha256 == APK_SHA256,
        "browser input requires the complete current selected Firefox PM identity",
    )
}

/// No Clone, Deserialize, supplied-result constructor or public fields. Only the
/// live factory below creates this; the real finished transcript must retain it.
pub struct NativeBrowserOpen {
    fixture: NativeBrowserFixture,
    url: String,
    main: RuntimeMainCustody,
    application: ApplicationInspection,
    journal: PathBuf,
    task: u32,
    sequence: u32,
    reply: crate::control::ControlResponse,
}
impl NativeBrowserOpen {
    pub fn fixture(&self) -> NativeBrowserFixture {
        self.fixture
    }
    pub fn url(&self) -> &str {
        &self.url
    }
    pub fn activity_output(&self) -> &str {
        self.reply.launch.as_deref().unwrap_or("")
    }
    fn require_reply(&self) -> Result<(), String> {
        selected_application(&self.application)?;
        need(
            self.reply.ok
                && self.reply.state == CellState::Running
                && self.reply.host_pid == Some(self.application.epoch.cell_host_pid)
                && self.reply.inspection.as_ref() == Some(&self.application)
                && !self.activity_output().is_empty()
                && self.activity_output().len() <= 64 * 1024
                && self.main.epoch == self.application.epoch,
            "browser invocation lost its actual post-open identity or owner",
        )?;
        let token = format!("{:x}", Sha256::digest(self.journal.as_os_str().as_bytes()));
        need(
            self.url == self.fixture.url(&token[..32])?,
            "browser URL changed from its closed fixture and original owned journal",
        )
    }
    pub fn require_transcript(&self, transcript: &NativeUiTranscript) -> Result<(), String> {
        self.require_reply()?;
        need(
            transcript.journal() == self.journal
                && transcript.task() == self.task
                && self.sequence > 0
                && self.sequence < transcript.operations()
                && transcript.actions() >= 2
                && transcript.engine().application() == &self.application
                && transcript.engine().facts().main == self.main,
            "browser invocation requires its same actual finished Main/task/PM history",
        )
    }
    pub fn comparison(&self) -> Result<Value, String> {
        self.require_reply()?;
        Ok(serde_json::json!({
            "schema":"droidloom.native-browser-implicit-open.v1",
            "fixture":self.fixture,"url":self.url,"task":self.task,
            "sequence":self.sequence,"journal":self.journal,
            "activity_output":self.activity_output(),
            "application":self.application,"main":self.main,
            "normal_resolver_and_implicit_view_invoked":true,
            "explicit_browser_component_used":false,
            "android_mutation_attempted":true,"automatic_retry":false,
            "rendered_content_accepted":false,"runtime_qualified":false,
            "production_ready":false,"comparison_only":true
        }))
    }
}

impl NativeUiSession<'_, '_> {
    /// Invoke only the existing implicit browser operation on this session's
    /// original authenticated owner. The caller must separately observe the
    /// resulting normal tab, exact visible URL, document and later cleanup.
    pub fn open_browser_fixture(
        &mut self,
        inspector: &mut NativeApplicationInspector,
        fixture: NativeBrowserFixture,
    ) -> Result<NativeBrowserOpen, String> {
        selected_application(self.baseline.application())?;
        need(
            !self.poisoned
                && self.sequence <= 509
                && self.work_end.saturating_duration_since(Instant::now())
                    >= Duration::from_secs(native_browser_open_window_seconds()),
            "browser open cannot fit its original owned session or complete finite wait",
        )?;
        self.guard(inspector, self.work_end)?;
        self.owned_task(inspector, self.work_end)?;
        let token = format!(
            "{:x}",
            Sha256::digest(self.journal.path.as_os_str().as_bytes())
        );
        let url = fixture.url(&token[..32])?;
        let request = ControlRequest::OpenBrowser {
            expected: self.baseline.application().clone(),
            url: url.clone(),
        };
        let end = (Instant::now() + Duration::from_secs(RESPONSE_SECONDS)).min(self.work_end);
        self.sequence += 1;
        let sequence = self.sequence;
        self.poisoned = true;
        self.journal.json(
            &format!("{sequence:04}-BROWSER-INTENT.json"),
            &serde_json::json!({
                "fixture":fixture,"url":url,"task":self.task,
                "normal_operation":"OpenBrowser","automatic_retry":false,
                "android_mutation_attempted":false,"comparison_only":true
            }),
        )?;
        self.android_actions += 1;
        let result = (|| {
            let reply = inspector
                .request_fixed_until(&request, Some(end))
                .map_err(|e| e.to_string())?;
            self.journal
                .json(&format!("{sequence:04}-BROWSER-RESULT.json"), &reply)?;
            self.owner_reply(&reply)?;
            self.guard(inspector, end)?;
            let observation = NativeBrowserOpen {
                fixture,
                url,
                main: self.baseline.main().facts().clone(),
                application: self.baseline.application().clone(),
                journal: self.journal.path.clone(),
                task: self.task.ok_or("browser original owned task absent")?,
                sequence,
                reply,
            };
            observation.require_reply()?;
            Ok::<_, String>(observation)
        })();
        let observation = match result {
            Ok(value) => value,
            Err(error) => {
                let retained = self.journal.json(
                    &format!("{sequence:04}-BROWSER-FAILED.json"),
                    &serde_json::json!({
                        "error":error,"outcome_unknown":true,
                        "automatic_retry":false,"android_mutation_attempted":true
                    }),
                );
                return Err(format!(
                    "{error}; browser session remains poisoned; failure_record={}",
                    retained.is_ok()
                ));
            }
        };
        self.poisoned = false;
        // The normal intent may not create another task or reuse any original
        // user task. A changed task set poisons this session; no cleanup guesses.
        self.owned_task(inspector, self.work_end)?;
        self.guard(inspector, self.work_end)?;
        Ok(observation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::application_probe::{InstalledApk, RuntimeEpoch};

    #[test]
    fn browser_fixture_routes_have_one_https_origin_and_no_caller_url() {
        let token = "0123456789abcdef0123456789abcdef";
        for (fixture, file) in [
            (NativeBrowserFixture::Document, "formPage.html"),
            (NativeBrowserFixture::Navigation, "xhtmlTest.html"),
            (NativeBrowserFixture::ReferenceImage, "button.png"),
        ] {
            assert_eq!(
                fixture.url(token).unwrap(),
                format!("https://www.selenium.dev/selenium/web/{file}?droidloom_owned={token}")
            );
            for wrong in [
                "",
                "https://other.invalid/",
                "../",
                "0123456789abcdef0123456789abcdeg",
            ] {
                assert!(fixture.url(wrong).is_err());
            }
        }
        assert_eq!(native_browser_open_window_seconds(), 360);
    }

    #[test]
    fn browser_normal_open_rejects_changed_selected_version_apk_user_uid_or_split_set() {
        let original = ApplicationInspection {
            package: PACKAGE.into(),
            user: 0,
            uid: 10_123,
            version_code: VERSION,
            epoch: RuntimeEpoch {
                boot_id: "comparison-only".into(),
                cell_host_pid: 1,
                framework_host_pid: 2,
                framework_start_ticks: 3,
            },
            apks: vec![InstalledApk {
                name: "base.apk".into(),
                path: "/data/app/actual/base.apk".into(),
                bytes: APK_BYTES,
                sha256: APK_SHA256.into(),
            }],
        };
        selected_application(&original).unwrap();
        for case in 0..7 {
            let mut other = original.clone();
            match case {
                0 => other.package.push_str(".other"),
                1 => other.user = 1,
                2 => other.uid = 2_000,
                3 => other.version_code += 1,
                4 => other.apks[0].sha256 = "0".repeat(64),
                5 => other.apks[0].bytes += 1,
                _ => other.apks.push(other.apks[0].clone()),
            }
            assert!(selected_application(&other).is_err());
        }
        // These comparisons cannot construct a live open or any accepted gate.
    }
}
