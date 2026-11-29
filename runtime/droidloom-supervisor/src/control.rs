//! Local lifecycle protocol shared by `droidloomd` and `droidloomctl`.
//!
//! The daemon owns the privileged Android cell. Its public socket may be
//! connectable by local users, but Linux `SO_PEERCRED` binds every mutating
//! request to root or to the exact host UID named by the cell specification.

#![deny(unsafe_op_in_unsafe_fn)]

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[path = "container_service_pin.rs"]
mod service_pin;
use crate::CellSpec;
use crate::development::{DevelopmentCell, recover_development_cell, start_development_cell};
pub use crate::production_mac::{
    ContainerManagerMac, check_container_manager_role, check_installed_mac_platform,
};
pub use crate::production_selection::{
    ContainerLibraryMount, EarlyAndroidGeneration, PreparedContainerSelection,
    SharedKernelLauncher, complete_early_resources, run_instance_adopter, run_instance_factory,
    run_instance_launcher, verify_initramfs_release, verify_original_init_for_boot,
    verify_post_switch_board_plan,
};
pub use crate::production_service_elf::inspect_container_service_elf;
pub use service_pin::EarlyUnitReferences;

#[path = "diagnostics.rs"]
mod diagnostics;

#[path = "apk.rs"]
mod apk;

#[path = "apk_set.rs"]
mod apk_set;

#[path = "apk_payload.rs"]
pub(crate) mod apk_payload;

#[path = "control_progress.rs"]
mod progress;

#[path = "control_identity.rs"]
mod identity;
pub use crate::native_leaf_baseline::NativeLeafApkHistory;
pub use crate::production_application::apk_scope::{
    NativeLeafApkRoute, NativeLeafPreparationCase, NativeLeafPreparationMember,
    NativeLeafPreparationRole,
};
pub(crate) use identity::NativeLeafCalendarCountsObservation;
pub use identity::{
    ActualApplicationAccountObservation, ActualApplicationAppOpsObservation,
    ActualApplicationExitObservation, ActualApplicationObservation,
    ActualApplicationPermissionObservation, ActualContactsFixtureObservation,
    ActualImageApplicationObservation, ActualUserZeroPackageInventoryObservation,
    EngineMappingObservation, MainCustodyObservation, NativeApplicationInspector,
    NativeInspectionPeer, PackageHelpObservation,
};
pub(crate) use identity::{
    FinishedNativeLeafApkCustody, NativeLeafApkCopy, NativeLeafApkCustody,
    NativeLeafPackageReadKind, NativeLeafPackageReadObservation,
};

#[cfg(target_os = "linux")]
#[path = "production_package.rs"]
pub mod package;

#[cfg(target_os = "linux")]
#[path = "production_control.rs"]
mod production;
#[cfg(target_os = "linux")]
pub(crate) use production::EarlyApplicationControl;

use progress::{LOG_HINT, Reporter};

#[path = "application_probe.rs"]
pub mod application_probe;

#[path = "application_custody.rs"]
pub mod application_custody;

#[path = "application_tasks.rs"]
pub mod application_tasks;

#[path = "runtime_vintf.rs"]
pub mod runtime_vintf;

#[path = "application_command.rs"]
mod application_command;

#[path = "application_leaf_locks.rs"]
mod application_leaf_locks;
pub use crate::native_application_ui_protocol::{
    ProtocolError as NativeUiError, Reply as NativeUiReply, Selector as NativeUiSelector,
};
pub use crate::native_leaf_engine::{NativeLeafEngineEvidence, NativeLeafExecution};
pub use application_command::physical_qualification_channel;
pub use application_command::working_qualification;
pub use application_command::{
    CameraPhotoCaseObservation, CameraPhotoObservation, CameraPhotoSceneObservation,
    NativeBrowserFixture, NativeBrowserOpen, NativeFamilyUiEvidence, NativeGmsIdentityEvidence,
    NativeOwnedLeafUnit, NativeUiPermissionPreservation, NativeUiPermissionWindow, NativeUiSession,
    NativeUiStabilityEvidence, NativeUiStabilitySummary, NativeUiStabilityWindow,
    NativeUiTranscript, OwnedLeafProfile, RetainedNativeUiTranscript, RetainedScopedWindowPixels,
    ScopedWindowPixels, SettingsPermissionCaseObservation, camera_photo_case_window_seconds,
    family_ui_retained_members_bound, family_ui_window_seconds, native_browser_open_window_seconds,
    native_browser_reference_rgba, observe_native_family_ui, observe_native_gms_identity,
    permission_preservation_additional_window_seconds, run_camera_photo_case,
    run_settings_permission_case, settings_permission_case_window_seconds,
    stability_additional_window_seconds,
};
pub use application_leaf_locks::NativeApplicationSourceLocks;
pub use identity::WorkingOriginalInstallObservation;
pub use identity::{run_empty_meituan_diagnostic, run_empty_meituan_payload_birth_worker};

/// Run a finite prepared application leaf from the native applications CLI.
/// The caller validates the frozen route, source and request. This is not a
/// remotely callable generic command and performs no namespace entry.
pub fn run_prepared_application_leaf(
    command: std::process::Command,
    epoch: &application_probe::RuntimeEpoch,
    budget: std::time::Duration,
) -> Result<std::process::Output, String> {
    application_command::run_prepared_host_leaf(command, epoch, budget)
}

/// Run only the selected current-image Gallery entry with its two image
/// observations and unchanged 600-second business/120-second cleanup limits.
/// The fixed 1530-second outer bound is not available to other host leaves.
pub fn run_prepared_gallery_image_leaf(
    command: std::process::Command,
    epoch: &application_probe::RuntimeEpoch,
) -> Result<std::process::Output, String> {
    application_command::run_prepared_gallery_image_leaf(command, epoch)
}

/// Run only the selected Calendar reminder entry under its original
/// 50-percent CPU, 512-MiB memory and 690-second outer bounds.
pub fn run_prepared_calendar_reminder_leaf(
    command: std::process::Command,
    epoch: &application_probe::RuntimeEpoch,
) -> Result<std::process::Output, String> {
    application_command::run_prepared_calendar_reminder_leaf(command, epoch)
}

/// Run only the selected Settings read-only pages entry under its dedicated
/// nested group and fixed two-CPU, two-GiB, no-swap resource profile.
pub fn run_prepared_settings_pages_leaf(
    command: std::process::Command,
    epoch: &application_probe::RuntimeEpoch,
) -> Result<std::process::Output, String> {
    application_command::run_prepared_settings_pages_leaf(command, epoch)
}

#[path = "native_case_preparation.rs"]
mod native_case_preparation;
pub use native_case_preparation::{ClockPreparationKind, NativeCasePreparationStep};

/// Existing source-owned leaf profiles; no serialized command authority.
pub enum NativeLeafCommandKind {
    /// The fixed normal read-only baseline collector, never an arbitrary leaf.
    BaselineCapture,
    /// The fixed normal per-role identity or source-plan producer; no E checkpoint.
    CasePreparation {
        step: NativeCasePreparationStep,
    },
    /// Fixed preparation is distinct from business execution and carries no Engine checkpoint.
    IhgPreparation {
        mode: crate::native_ihg_preparation::IhgPreparationMode,
    },
    Standard {
        budget: std::time::Duration,
    },
    GalleryImage,
    CalendarReminder,
    SettingsPages,
}

/// Execute the same frozen host leaf with a live normal Main/data factory.
/// The fixed child receives only sealed comparison facts and a check-only
/// private endpoint; saved JSON and caller environment cannot replace it.
pub fn run_prepared_native_leaf_until(
    command: std::process::Command,
    epoch: &application_probe::RuntimeEpoch,
    kind: NativeLeafCommandKind,
    inspector: &mut NativeApplicationInspector,
    observation: &mut crate::native_leaf_baseline::NativeLeafBaselineObservation<'_>,
    until: Instant,
) -> Result<std::process::Output, String> {
    application_command::run_prepared_native_leaf_until(
        command,
        epoch,
        kind,
        inspector,
        observation,
        until,
    )
}

/// Execute a business leaf with fixed post-claim E checkpoints. The original
/// capture/preparation entry point cannot mint running-engine evidence.
pub fn run_prepared_native_leaf_observed_until(
    command: std::process::Command,
    epoch: &application_probe::RuntimeEpoch,
    kind: NativeLeafCommandKind,
    inspector: &mut NativeApplicationInspector,
    observation: &mut crate::native_leaf_baseline::NativeLeafBaselineObservation<'_>,
    until: Instant,
) -> Result<NativeLeafExecution, String> {
    application_command::run_prepared_native_leaf_observed_until(
        command,
        epoch,
        kind,
        inspector,
        observation,
        until,
    )
}

/// Default root-owned lifecycle socket.
pub const DEFAULT_CONTROL_SOCKET: &str = "/run/droidloom/control.sock";
/// Default package-installed cell specification.
pub const DEFAULT_CELL_SPEC: &str = "/etc/droidloom/cell.json";
/// Root-owned directory from which non-root users may select specifications.
pub const DEFAULT_SPEC_DIRECTORY: &str = "/etc/droidloom";
/// Default small namespace-entry executable.
pub const DEFAULT_SUPERVISOR: &str = "/usr/bin/droidloom-supervisor";

const MAX_MESSAGE_BYTES: u64 = 64 * 1024;
const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SPEC_BYTES: u64 = 1024 * 1024;
const ACCEPT_POLL: Duration = Duration::from_millis(50);
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);
const ANDROID_READY_TIMEOUT: Duration = Duration::from_secs(120);
const ANDROID_SERVICE_RETRY_INTERVAL: Duration = Duration::from_millis(100);
const MIN_DISPLAY_DPI: u32 = 72;
const MIN_ICON_SIZE: u32 = 16;
const MAX_ICON_SIZE: u32 = 512;
const MAX_APPLICATIONS: usize = 1024;
const ANDROID_PER_USER_UID_RANGE: u32 = 100_000;
const APPLICATION_CATALOG_CLASS: &str = "com.android.droidloom.catalog.ApplicationCatalog";
const APPLICATION_CATALOG_ENV: &str = "CLASSPATH=/system_ext/framework/droidloom-input-bridge.jar";

/// One control request. The externally tagged encoding is stable and easy to
/// inspect in traces without a bespoke binary parser.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlRequest {
    /// Install a standalone APK supplied as a file descriptor on this connection.
    Install {
        /// Android user identifier.
        user: u32,
    },
    /// Atomically install original split APKs carried in one bounded descriptor.
    InstallMultiple {
        /// Android user identifier.
        user: u32,
        /// Exact byte length of each untouched original APK in descriptor order.
        lengths: Vec<u64>,
    },
    /// Fixed complete publisher-signed original set on the actual working Main.
    InstallWorkingOriginals {
        request: crate::native_working_install::WorkingInstallRequest,
    },
    InstallEmptyMeituan {
        request: crate::native_empty_meituan_install::Request,
    },
    /// Start the cell if it is not already running.
    Start {
        /// Cell specification to validate and activate.
        spec: PathBuf,
    },
    /// Stop the current cell. Already-stopped is success.
    Stop,
    /// Stop and start the specified cell.
    Restart {
        /// Cell specification to validate and activate.
        spec: PathBuf,
    },
    /// Report daemon and owned-cell lifecycle; does not check Android readiness.
    Status,
    /// Take one fresh Android readiness snapshot without waiting for boot.
    Readiness,
    /// Wait for Android boot and Droidloom's input/task services to be ready.
    WaitReady,
    /// Read bounded Android logs or a crash report from the caller's cell.
    Diagnostics {
        /// Optional installed package; filters logs or selects exit history.
        package: Option<String>,
        /// Android user for package log UID lookup.
        user: u32,
        /// Maximum recent logcat entries (1 through 2000).
        lines: u32,
        /// Include the global crash buffer and recorded process exit reasons.
        crashes: bool,
    },
    /// Launch one Android package in the boot-managed cell.
    Launch {
        /// Expected boot-managed cell specification.
        spec: PathBuf,
        /// Android package name.
        package: String,
        /// Optional flattened `PACKAGE/ACTIVITY` component.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        component: Option<String>,
        /// Initial Android task extent as WIDTHxHEIGHT pixels; restarts this app.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resolution: Option<String>,
        /// Android user identifier.
        user: u32,
    },
    /// Observe dynamic PM UID/version and installed APK byte identities.
    InspectApplication {
        /// Exact package to inspect.
        package: String,
        /// Android user owning the package.
        user: u32,
    },
    /// Read only this package/user's current ActivityTaskManager task metadata.
    /// This cannot close a task or accept rendered content or business gates.
    ObserveApplicationTasks {
        /// Complete current installed identity and physical runtime generation.
        expected: application_probe::ApplicationInspection,
    },
    /// Read the fixed public VINTF/APEX/property set in the current Ready owner.
    /// Expected PID values compare that owner; they never select a process.
    ObserveRuntimeVintf {
        /// Previously observed physical generation, revalidated before and after.
        expected_epoch: application_probe::RuntimeEpoch,
    },
    /// Read current held Main/data resources; the epoch compares the actual owner.
    /// This grants neither account continuity nor application acceptance.
    ObserveRuntimeMain {
        /// Previously observed generation; never a process selector.
        expected_epoch: application_probe::RuntimeEpoch,
    },
    /// Observe the current Ready owner's Main resources without a caller epoch.
    /// The authenticated owner selects its held framework generation; no process,
    /// pathname, descriptor, success value or working-copy assertion is accepted.
    ObserveCurrentRuntimeMain {},
    /// Three fixed readonly diagnostics, admitted only from the normal prep peer.
    ObservePreparationRead {
        request: crate::native_preparation_read::PreparationReadRequest,
    },
    /// Fixed readonly package help, admitted only from the actual preparation peer.
    ObservePackageHelp {
        request: crate::native_package_help::PackageHelpRequest,
    },
    /// One source-fixed IHG helper payload, admitted only from actual preparation.
    InstallIhgHelper {
        request: crate::native_ihg_helper::IhgInstallRequest,
    },
    /// State-only instrumentation of that same actual helper and original Main.
    ObserveIhgHelperState {
        request: crate::native_ihg_helper::IhgStateRequest,
    },
    /// Fixed late-born fixture transaction from the actual physical peer.
    #[cfg(target_os = "linux")]
    NativeFixture {
        request: crate::native_leaf_fixture::NativeFixtureRequest,
    },
    /// Closed UI operation for the actual normal physical-executor peer.
    /// The request contains comparison facts and its original absolute end.
    #[cfg(target_os = "linux")]
    RunNativeUi {
        request: crate::native_application_ui_gateway::GatewayRequest,
    },
    /// Observe the engine mapped by a currently running selected user-0 package.
    /// Inputs compare the current owner; no PID, path, label or hash is accepted.
    ObserveApplicationEngine {
        package: String,
        user: u32,
        expected_epoch: application_probe::RuntimeEpoch,
    },
    /// Read complete exit history for one source-selected user-zero application.
    /// Expected epoch compares the actual owner; no PID, UID, path or command is accepted.
    ObserveApplicationExitState {
        package: String,
        expected_epoch: application_probe::RuntimeEpoch,
    },
    /// Observe complete PackageManager grants for one source-selected user-zero
    /// application, including its actual shared UID. No permission mutation.
    ObserveApplicationPermissionState {
        package: String,
        expected_epoch: application_probe::RuntimeEpoch,
    },
    /// Observe the complete scoped AppOps modes for one selected user-zero
    /// application. UID and default tables are read by the original Android owner.
    ObserveApplicationAppOpsState {
        package: String,
        expected_epoch: application_probe::RuntimeEpoch,
    },
    /// Anonymous complete registered-account/target-visibility comparison.
    /// The source-owned normal observer alone receives its private stdin key.
    ObserveApplicationAccountState {
        package: String,
        expected_epoch: application_probe::RuntimeEpoch,
    },
    /// Read the complete fixed user-0 package/UID table from the actual owner.
    /// No caller can select a package, user, command, UID, PID or query role.
    ObserveUserZeroPackageInventory {
        /// Compare the previously observed actual owner; never select one.
        expected_epoch: application_probe::RuntimeEpoch,
    },
    /// Open a reviewed HTTPS fixture via the current implicit Firefox resolver.
    OpenBrowser {
        /// Exact current package and physical Main observation to recheck.
        expected: application_probe::ApplicationInspection,
        /// Reviewed public HTTPS fixture URL.
        url: String,
    },
    /// Read the fixed Dialer fixture and metadata-only CP2 preimage twice.
    /// URI, projection, query string, phone and target user are source constants.
    ObserveDialerContactsFixture {
        contacts: application_probe::ApplicationInspection,
        provider: application_probe::ApplicationInspection,
    },
    /// Read the original Contacts fixture's empty provider baseline only.
    /// This cannot issue ContactsSearch acceptance or a mutation permit.
    InspectContactsFixture {
        /// Exact current Contacts package/APK/epoch observation.
        contacts: application_probe::ApplicationInspection,
        /// Exact ContactsProvider package/APK/epoch observation.
        provider: application_probe::ApplicationInspection,
    },
    /// List enabled Android MAIN/LAUNCHER activities.
    ListApplications {
        /// Android user identifier.
        user: u32,
    },
    /// Render one exact launcher's adaptive icon as PNG.
    ApplicationIcon {
        /// Flattened `PACKAGE/ACTIVITY` component.
        component: String,
        /// Android user identifier.
        user: u32,
        /// Square output extent in pixels.
        size: u32,
    },
    /// Persist the density of Android's single built-in display.
    SetDpi {
        /// Cell specification used when the runtime is cold.
        spec: PathBuf,
        /// Android density in dots per inch.
        dpi: u32,
    },
}

/// Coarse lifecycle state exposed to users and session integration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CellState {
    /// No cell is owned by the daemon.
    Stopped,
    /// The original init is owned, but genuine Android readiness is pending.
    Starting,
    /// The same executed owner is live and genuine Android readiness passed.
    Running,
    /// Actual owner/resource retirement is unproven; no restart is admitted.
    Quarantined,
}

/// One enabled Android launcher activity exposed to the host application menu.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidApplication {
    /// Localized Android label.
    pub name: String,
    /// Owning Android package.
    pub package: String,
    /// Exact flattened launcher component.
    pub component: String,
    /// Stable version/resource identity used to cache its rendered icon.
    pub icon_key: String,
}

/// One bounded control response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlResponse {
    /// Whether the requested operation completed successfully.
    pub ok: bool,
    /// Cell state after the operation.
    pub state: CellState,
    /// Human-readable result or error.
    pub message: String,
    /// Exact host PID owned by the daemon when running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_pid: Option<u32>,
    /// Successful task-launcher output, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<String>,
    /// Enabled MAIN/LAUNCHER activities, when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applications: Option<Vec<AndroidApplication>>,
    /// Base64-encoded PNG for one exact launcher component, when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_icon: Option<String>,
    /// Android log snapshot or crash report, when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<String>,
    /// Current package observation; never a whole-application qualification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspection: Option<application_probe::ApplicationInspection>,
    /// Readonly whole-image and actual query provenance; never a release gate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_custody: Option<application_custody::ImageApplicationCustody>,
    /// Bounded public runtime facts; neither compatibility nor app acceptance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_vintf: Option<runtime_vintf::RuntimeVintfObservation>,
}

/// Daemon filesystem and executable configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaemonConfig {
    /// Unix lifecycle socket.
    pub socket: PathBuf,
    /// Legacy development configuration, never executed by the production daemon.
    pub supervisor: PathBuf,
    /// Root-owned specification directory available to non-root clients.
    pub spec_directory: PathBuf,
}

/// Control transport or daemon failure.
#[derive(Debug, Error)]
pub enum ControlError {
    /// Filesystem, socket, or process operation failed.
    #[error("{context}: {source}")]
    Io {
        /// Operation being attempted.
        context: String,
        /// Underlying failure.
        source: io::Error,
    },
    /// JSON protocol data was malformed or incompatible.
    #[error("invalid lifecycle protocol message: {0}")]
    Protocol(#[from] serde_json::Error),
    /// A bounded local contract was violated.
    #[error("{0}")]
    Invalid(String),
}

struct ActiveCell {
    spec_path: PathBuf,
    spec: CellSpec,
    cell: DevelopmentCell,
}

struct Daemon {
    config: DaemonConfig,
    active: Option<ActiveCell>,
    last_exit: Option<String>,
    progress: Reporter,
}

impl Daemon {
    fn new(config: DaemonConfig) -> Self {
        Self {
            config,
            active: None,
            last_exit: None,
            progress: Reporter::default(),
        }
    }

    fn poll(&mut self) -> Result<(), ControlError> {
        let Some(active) = self.active.as_mut() else {
            return Ok(());
        };
        match active.cell.try_wait().map_err(development_error) {
            Ok(Some(status)) => {
                self.last_exit = Some(format!("Android cell exited with {status}"));
                self.active = None;
            }
            Ok(None) => {}
            Err(error) => {
                self.last_exit = Some(format!("Android cell teardown failed: {error}"));
                self.active = None;
                return Err(error);
            }
        }
        Ok(())
    }

    fn handle(
        &mut self,
        peer_uid: u32,
        request: ControlRequest,
        file: Option<fs::File>,
    ) -> ControlResponse {
        if let Err(error) = self.poll() {
            return self.failure(error.to_string());
        }
        let result = match request {
            ControlRequest::Install { user } => self.install(peer_uid, user, file),
            ControlRequest::InstallMultiple { user, lengths } => {
                self.install_multiple(peer_uid, user, &lengths, file)
            }
            ControlRequest::Start { spec } => self.start(peer_uid, &spec),
            ControlRequest::Stop => self.stop(peer_uid),
            ControlRequest::Restart { spec } => self.restart(peer_uid, &spec),
            ControlRequest::Status => self.status(peer_uid),
            ControlRequest::Readiness => self.readiness(peer_uid),
            ControlRequest::WaitReady => {
                self.require_active_cell(peer_uid, None).and_then(|active| {
                    wait_for_android_init(&active.spec, &self.progress)?;
                    Ok(self.success("Droidloom is running; Android is ready"))
                })
            }
            ControlRequest::Diagnostics {
                package,
                user,
                lines,
                crashes,
            } => self.diagnostics(peer_uid, package.as_deref(), user, lines, crashes),
            ControlRequest::Launch {
                spec,
                package,
                component,
                resolution,
                user,
            } => self.launch(
                peer_uid,
                &spec,
                &package,
                component.as_deref(),
                resolution.as_deref(),
                user,
            ),
            ControlRequest::InspectApplication { package, user } => {
                self.inspect_application(peer_uid, &package, user)
            }
            ControlRequest::OpenBrowser { expected, url } => {
                self.open_browser(peer_uid, &expected, &url)
            }
            #[cfg(target_os = "linux")]
            ControlRequest::RunNativeUi { .. } | ControlRequest::NativeFixture { .. } => Err(ControlError::Invalid(
                "native UI execution requires the original kernel-first Ready owner".into(),
            )),
            ControlRequest::ObserveApplicationEngine { .. } => Err(ControlError::Invalid(
                "running engine observation requires the original kernel-first Ready owner".into(),
            )),
            ControlRequest::ObserveApplicationExitState { .. } => Err(ControlError::Invalid(
                "exit-state observation requires the original kernel-first Ready owner".into(),
            )),
            ControlRequest::ObserveApplicationPermissionState { .. } => Err(ControlError::Invalid(
                "PM permission observation requires the original kernel-first Ready owner".into(),
            )),
            ControlRequest::ObserveApplicationAppOpsState { .. } => Err(ControlError::Invalid(
                "AppOps observation requires the original kernel-first Ready owner".into(),
            )),
            ControlRequest::ObservePreparationRead { .. } => Err(ControlError::Invalid(
                "preparation diagnostics require the original early Ready owner".into(),
            )),
            ControlRequest::ObservePackageHelp { .. } => Err(ControlError::Invalid(
                "package help requires the original early Ready owner and actual preparation peer".into(),
            )),
            ControlRequest::InstallEmptyMeituan { .. } | ControlRequest::InstallWorkingOriginals { .. } | ControlRequest::InstallIhgHelper { .. } | ControlRequest::ObserveIhgHelperState { .. } => Err(ControlError::Invalid(
                "fixed IHG preparation requires the original early Ready owner and actual preparation peer".into(),
            )),
            ControlRequest::ObserveApplicationAccountState { .. } => Err(ControlError::Invalid(
                "account observation requires the original kernel-first Ready owner".into(),
            )),
            ControlRequest::ObserveUserZeroPackageInventory { .. } => Err(ControlError::Invalid(
                "complete user-0 inventory requires the original kernel-first Ready owner".into(),
            )),
            ControlRequest::ObserveRuntimeMain { .. }
            | ControlRequest::ObserveCurrentRuntimeMain {} => Err(ControlError::Invalid(
                "Main resource observation requires the original kernel-first Ready owner".into(),
            )),
            ControlRequest::ObserveRuntimeVintf { .. } => Err(ControlError::Invalid(
                "fixed VINTF observation requires the original kernel-first Ready owner".into(),
            )),
            ControlRequest::ObserveApplicationTasks { .. } => Err(ControlError::Invalid(
                "fixed task observation requires the production Ready owner".into(),
            )),
            ControlRequest::ObserveDialerContactsFixture { .. }
            | ControlRequest::InspectContactsFixture { .. } => Err(ControlError::Invalid(
                "fixed Contacts provider reads require the production Ready owner".into(),
            )),
            ControlRequest::ListApplications { user } => self.list_applications(peer_uid, user),
            ControlRequest::ApplicationIcon {
                component,
                user,
                size,
            } => self.application_icon(peer_uid, &component, user, size),
            ControlRequest::SetDpi { spec, dpi } => self.set_dpi(peer_uid, &spec, dpi),
        };
        result.unwrap_or_else(|error| self.failure(error.to_string()))
    }

    fn start(&mut self, peer_uid: u32, spec_path: &Path) -> Result<ControlResponse, ControlError> {
        let spec = load_authorized_spec(peer_uid, spec_path, &self.config.spec_directory)?;
        if let Some(active) = &self.active {
            if active.spec == spec {
                return Ok(self.success(format!("cell {} is already running", spec.id())));
            }
            return Err(ControlError::Invalid(format!(
                "cell {} is already running from {}",
                active.spec.id(),
                active.spec_path.display()
            )));
        }

        recover_development_cell(&spec).map_err(development_error)?;
        let cell = start_development_cell(spec_path, &spec, &self.config.supervisor)
            .map_err(development_error)?;
        let pid = cell.host_pid();
        self.active = Some(ActiveCell {
            spec_path: spec_path.to_owned(),
            spec: spec.clone(),
            cell,
        });
        self.last_exit = None;
        Ok(ControlResponse {
            ok: true,
            state: CellState::Running,
            message: format!("started cell {}", spec.id()),
            host_pid: Some(pid),
            launch: None,
            applications: None,
            application_icon: None,
            diagnostics: None,
            inspection: None,
            image_custody: None,
            runtime_vintf: None,
        })
    }

    fn stop(&mut self, peer_uid: u32) -> Result<ControlResponse, ControlError> {
        let Some(active) = self.active.as_ref() else {
            return Ok(self.success("cell is already stopped"));
        };
        authorize_uid(peer_uid, active.spec.host_uid)?;
        let mut active = self.active.take().expect("active cell was just checked");
        active.cell.stop().map_err(development_error)?;
        self.last_exit = None;
        Ok(self.success(format!("stopped cell {}", active.spec.id())))
    }

    fn restart(
        &mut self,
        peer_uid: u32,
        spec_path: &Path,
    ) -> Result<ControlResponse, ControlError> {
        load_authorized_spec(peer_uid, spec_path, &self.config.spec_directory)?;
        if self.active.is_some() {
            self.stop(peer_uid)?;
        }
        self.start(peer_uid, spec_path)
    }

    fn status(&self, peer_uid: u32) -> Result<ControlResponse, ControlError> {
        if let Some(active) = &self.active {
            authorize_uid(peer_uid, active.spec.host_uid)?;
            Ok(self.success(format!(
                "cell {} is running from {}; Android readiness has not been checked",
                active.spec.id(),
                active.spec_path.display()
            )))
        } else {
            Ok(self.success(self.last_exit.as_deref().unwrap_or("cell is stopped")))
        }
    }

    fn readiness(&self, peer_uid: u32) -> Result<ControlResponse, ControlError> {
        if let Some(active) = &self.active {
            authorize_uid(peer_uid, active.spec.host_uid)?;
            let (_, phase) = android_boot_snapshot(&active.spec)?;
            Ok(self.success(format!(
                "cell {} is running from {}; {}",
                active.spec.id(),
                active.spec_path.display(),
                phase.map_or_else(
                    || "Android is ready".to_owned(),
                    |phase| format!("Android boot phase: {phase}")
                )
            )))
        } else {
            Ok(self.success(self.last_exit.as_deref().unwrap_or("cell is stopped")))
        }
    }

    fn launch(
        &mut self,
        peer_uid: u32,
        spec_path: &Path,
        package: &str,
        component: Option<&str>,
        resolution: Option<&str>,
        user: u32,
    ) -> Result<ControlResponse, ControlError> {
        validate_package(package)?;
        if let Some(resolution) = resolution {
            parse_launch_resolution(resolution)?;
        }
        if let Some(component) = component {
            validate_component(component)?;
            if component
                .split_once('/')
                .is_none_or(|(owner, _)| owner != package)
            {
                return Err(ControlError::Invalid(format!(
                    "launcher component {component} does not belong to package {package}"
                )));
            }
        }
        validate_android_user(user)?;
        let active = self.require_active_cell(peer_uid, Some(spec_path))?;
        let started = Instant::now();
        let init_pid = wait_for_android_init(&active.spec, &self.progress)?;
        let ready_us = started.elapsed().as_micros();
        self.progress
            .report("Android is ready. Launching the application (up to 120 seconds)...");
        let output = launch_in_cell(init_pid, package, component, resolution, user)?;
        eprintln!(
            "droidloom-launch-host-timing package={package} user={user} ready_us={ready_us} total_us={}",
            started.elapsed().as_micros(),
        );
        Ok(ControlResponse {
            ok: true,
            state: CellState::Running,
            message: format!("launched {package}"),
            host_pid: Some(active.cell.host_pid()),
            launch: Some(output),
            applications: None,
            application_icon: None,
            diagnostics: None,
            inspection: None,
            image_custody: None,
            runtime_vintf: None,
        })
    }

    fn inspect_application(
        &self,
        peer_uid: u32,
        package: &str,
        user: u32,
    ) -> Result<ControlResponse, ControlError> {
        validate_package(package)?;
        validate_android_user(user)?;
        let active = self.require_active_cell(peer_uid, None)?;
        let mut probe = LiveApplicationProbe::new(active)?;
        let observed =
            application_probe::inspect(&mut probe, package, user).map_err(ControlError::Invalid)?;
        let mut response = self.success(
            "Installed package metadata and APK bytes observed; no application acceptance granted",
        );
        response.inspection = Some(observed);
        Ok(response)
    }

    fn open_browser(
        &self,
        peer_uid: u32,
        expected: &application_probe::ApplicationInspection,
        url: &str,
    ) -> Result<ControlResponse, ControlError> {
        validate_android_user(expected.user)?;
        let active = self.require_active_cell(peer_uid, None)?;
        let mut probe = LiveApplicationProbe::new(active)?;
        let (observed, output) = application_probe::open_firefox(&mut probe, expected, url)
            .map_err(ControlError::Invalid)?;
        let mut response = self.success("Implicit Firefox HTTPS activity opened; content, media and whole-app acceptance remain pending");
        response.inspection = Some(observed);
        response.launch = Some(output);
        Ok(response)
    }

    fn list_applications(&self, peer_uid: u32, user: u32) -> Result<ControlResponse, ControlError> {
        validate_android_user(user)?;
        let active = self.require_active_cell(peer_uid, None)?;
        wait_for_android_init(&active.spec, &self.progress)?;
        self.progress
            .report("Android is ready. Reading the application list (up to 115 seconds)...");
        let framework_pid = android_system_server_pid(&active.spec)?;
        let output = run_application_catalog_in_cell(
            framework_pid,
            &["list".to_owned(), "--user".to_owned(), user.to_string()],
            "application listing",
        )?;
        let applications: Vec<AndroidApplication> =
            serde_json::from_str(&output).map_err(|error| {
                ControlError::Invalid(format!(
                    "Android application catalog returned invalid JSON: {error}"
                ))
            })?;
        validate_application_catalog(&applications)?;
        Ok(ControlResponse {
            ok: true,
            state: CellState::Running,
            message: format!("listed {} Android applications", applications.len()),
            host_pid: Some(active.cell.host_pid()),
            launch: None,
            applications: Some(applications),
            application_icon: None,
            diagnostics: None,
            inspection: None,
            image_custody: None,
            runtime_vintf: None,
        })
    }

    fn install(
        &self,
        peer_uid: u32,
        user: u32,
        file: Option<fs::File>,
    ) -> Result<ControlResponse, ControlError> {
        validate_android_user(user)?;
        let active = self.require_active_cell(peer_uid, None)?;
        let file = file.ok_or_else(|| {
            ControlError::Invalid(
                "install requires an APK file descriptor; update both droidloomctl and droidloomd"
                    .into(),
            )
        })?;
        apk::validate(&file)?;
        let pid = wait_for_android_init(&active.spec, &self.progress)?;
        self.progress
            .report("Android is ready. Installing the APK (up to 115 seconds)...");
        apk::install(pid, user, file)?;
        Ok(self.success(
            "APK installed successfully; the application catalog will refresh automatically",
        ))
    }

    fn install_multiple(
        &self,
        peer_uid: u32,
        user: u32,
        lengths: &[u64],
        file: Option<fs::File>,
    ) -> Result<ControlResponse, ControlError> {
        validate_android_user(user)?;
        let active = self.require_active_cell(peer_uid, None)?;
        let file = file.ok_or_else(|| {
            ControlError::Invalid(
                "install-multiple requires one original APK set descriptor".into(),
            )
        })?;
        apk_set::validate(&file, lengths)?;
        let pid = wait_for_android_init(&active.spec, &self.progress)?;
        self.progress.report(
            "Android is ready. Installing the complete split set atomically (up to 115 seconds)...",
        );
        apk_set::install(pid, user, file, lengths)?;
        Ok(self.success(
            "Complete original APK set installed; Android confirmed the atomic session commit",
        ))
    }

    fn application_icon(
        &self,
        peer_uid: u32,
        component: &str,
        user: u32,
        size: u32,
    ) -> Result<ControlResponse, ControlError> {
        validate_component(component)?;
        validate_android_user(user)?;
        if !(MIN_ICON_SIZE..=MAX_ICON_SIZE).contains(&size) {
            return Err(ControlError::Invalid(format!(
                "application icon size must be between {MIN_ICON_SIZE} and {MAX_ICON_SIZE} pixels"
            )));
        }
        let active = self.require_active_cell(peer_uid, None)?;
        wait_for_android_init(&active.spec, &self.progress)?;
        self.progress
            .report("Android is ready. Loading the application icon (up to 115 seconds)...");
        let framework_pid = android_system_server_pid(&active.spec)?;
        let icon = run_application_catalog_in_cell(
            framework_pid,
            &[
                "icon".to_owned(),
                "--user".to_owned(),
                user.to_string(),
                "--component".to_owned(),
                component.to_owned(),
                "--size".to_owned(),
                size.to_string(),
            ],
            "application icon rendering",
        )?;
        if icon.is_empty() || icon.len() as u64 > MAX_RESPONSE_BYTES / 2 {
            return Err(ControlError::Invalid(
                "Android application icon output has an invalid size".into(),
            ));
        }
        Ok(ControlResponse {
            ok: true,
            state: CellState::Running,
            message: format!("rendered Android application icon for {component}"),
            host_pid: Some(active.cell.host_pid()),
            launch: None,
            applications: None,
            application_icon: Some(icon),
            diagnostics: None,
            inspection: None,
            image_custody: None,
            runtime_vintf: None,
        })
    }

    fn set_dpi(
        &mut self,
        peer_uid: u32,
        spec_path: &Path,
        dpi: u32,
    ) -> Result<ControlResponse, ControlError> {
        validate_display_density(dpi)?;
        self.ensure_active_cell(peer_uid, spec_path)?;
        let active = self
            .active
            .as_ref()
            .expect("density configuration ensured an active cell");
        let init_pid = wait_for_android_init(&active.spec, &self.progress)?;
        self.progress
            .report("Android is ready. Applying display density (up to 120 seconds)...");
        set_dpi_in_cell(init_pid, dpi)?;
        Ok(ControlResponse {
            ok: true,
            state: CellState::Running,
            message: format!("set persistent Android display density to {dpi} dpi"),
            host_pid: Some(active.cell.host_pid()),
            launch: None,
            applications: None,
            application_icon: None,
            diagnostics: None,
            inspection: None,
            image_custody: None,
            runtime_vintf: None,
        })
    }

    fn ensure_active_cell(&mut self, peer_uid: u32, spec_path: &Path) -> Result<(), ControlError> {
        if self.active.is_none() {
            self.start(peer_uid, spec_path)?;
            return Ok(());
        }
        let requested = load_authorized_spec(peer_uid, spec_path, &self.config.spec_directory)?;
        if self
            .active
            .as_ref()
            .is_some_and(|active| active.spec != requested)
        {
            return Err(ControlError::Invalid(
                "the running cell does not match the requested specification".into(),
            ));
        }
        Ok(())
    }

    fn require_active_cell(
        &self,
        peer_uid: u32,
        expected_spec: Option<&Path>,
    ) -> Result<&ActiveCell, ControlError> {
        let active = self.active.as_ref().ok_or_else(|| {
            ControlError::Invalid("Droidloom's boot-managed Android cell is not running".into())
        })?;
        authorize_uid(peer_uid, active.spec.host_uid)?;
        if let Some(expected_spec) = expected_spec {
            let requested =
                load_authorized_spec(peer_uid, expected_spec, &self.config.spec_directory)?;
            if active.spec != requested {
                return Err(ControlError::Invalid(
                    "the running cell does not match the requested specification".into(),
                ));
            }
        }
        Ok(active)
    }

    fn diagnostics(
        &self,
        peer_uid: u32,
        package: Option<&str>,
        user: u32,
        lines: u32,
        crashes: bool,
    ) -> Result<ControlResponse, ControlError> {
        let active = self.require_active_cell(peer_uid, None)?;
        if let Some(package) = package {
            validate_package(package)?;
        }
        validate_android_user(user)?;
        if !(1..=2000).contains(&lines) {
            return Err(ControlError::Invalid(
                "log line count must be between 1 and 2000".into(),
            ));
        }
        // Diagnostics must remain available during a failed/incomplete boot.
        let pid = android_init_pid(&active.spec)?.ok_or_else(|| {
            ControlError::Invalid("Android init is not available for diagnostics".into())
        })?;
        let report = diagnostics::collect(pid, package, user, lines, crashes)?;
        let mut response = self.success(if crashes {
            "Android crash report"
        } else {
            "Android logs"
        });
        response.diagnostics = Some(report);
        Ok(response)
    }

    fn success(&self, message: impl Into<String>) -> ControlResponse {
        ControlResponse {
            ok: true,
            state: if self.active.is_some() {
                CellState::Running
            } else {
                CellState::Stopped
            },
            message: message.into(),
            host_pid: self.active.as_ref().map(|active| active.cell.host_pid()),
            launch: None,
            applications: None,
            application_icon: None,
            diagnostics: None,
            inspection: None,
            image_custody: None,
            runtime_vintf: None,
        }
    }

    fn failure(&self, message: impl Into<String>) -> ControlResponse {
        let mut response = self.success(message);
        response.ok = false;
        response
    }

    fn shutdown(&mut self) -> Result<(), ControlError> {
        if let Some(mut active) = self.active.take() {
            active.cell.stop().map_err(development_error)?;
        }
        Ok(())
    }
}

/// Run the lifecycle daemon until `shutdown` is set by a signal handler.
///
/// # Errors
///
/// Returns socket setup, protocol I/O, cell lifecycle, or final cleanup
/// failures.
pub fn serve(config: &DaemonConfig, shutdown: &AtomicBool) -> Result<(), ControlError> {
    #[cfg(target_os = "linux")]
    {
        production::serve(config, shutdown)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config, shutdown);
        Err(ControlError::Invalid(
            "production broker requires Linux".into(),
        ))
    }
}

// The historical implementation remains available only to its existing
// internal tests. No daemon CLI or public Start dispatch selects it.
#[allow(dead_code)]
fn serve_development(config: &DaemonConfig, shutdown: &AtomicBool) -> Result<(), ControlError> {
    let listener = bind_listener(&config.socket)?;
    listener
        .set_nonblocking(true)
        .map_err(|source| io_error("make lifecycle listener nonblocking", source))?;
    let mut daemon = Daemon::new(config.clone());
    let loop_result = run_loop(&listener, &mut daemon, shutdown);
    let shutdown_result = daemon.shutdown();
    drop(listener);
    let socket_result = remove_socket(&config.socket);
    loop_result.and(shutdown_result).and(socket_result)
}

fn run_loop(
    listener: &UnixListener,
    daemon: &mut Daemon,
    shutdown: &AtomicBool,
) -> Result<(), ControlError> {
    loop {
        if shutdown.load(Ordering::Relaxed) {
            return Ok(());
        }
        daemon.poll()?;
        match listener.accept() {
            Ok((mut stream, _)) => {
                let response = match receive_request(&mut stream) {
                    Ok((peer_uid, request, file, streaming)) => {
                        daemon.progress = Reporter::new(&stream, streaming)?;
                        daemon.handle(peer_uid, request, file)
                    }
                    Err(error) => daemon.failure(error.to_string()),
                };
                // Closing a diagnostic client must not tear down Android.
                if let Err(error) = send_response(&mut stream, &response) {
                    eprintln!("could not deliver lifecycle response: {error}");
                }
                daemon.progress = Reporter::default();
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                wait_for_client(listener)?;
            }
            Err(source) => return Err(io_error("accept lifecycle client", source)),
        }
    }
}

fn wait_for_client(listener: &UnixListener) -> Result<(), ControlError> {
    let mut descriptor = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // Keep the existing shutdown/child-health check interval, but wake
    // immediately on a connection instead of delaying launches by 0–50 ms.
    let timeout = i32::try_from(ACCEPT_POLL.as_millis()).expect("bounded accept interval");
    // SAFETY: descriptor is initialized and valid for one pollfd; listener
    // remains borrowed and owns its descriptor throughout this synchronous call.
    let result = unsafe { libc::poll(&raw mut descriptor, 1, timeout) };
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(io_error("wait for lifecycle client", error));
        }
    } else if descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
        return Err(ControlError::Invalid(
            "lifecycle listener became unavailable".into(),
        ));
    }
    Ok(())
}

/// Send one request and wait for its bounded response.
///
/// # Errors
///
/// Returns connection, I/O, size-bound, or JSON failures.
pub fn request(socket: &Path, request: &ControlRequest) -> Result<ControlResponse, ControlError> {
    progress::request(socket, request, None, None)
}

/// Send a lifecycle request, reporting boot stages and elapsed waiting time.
///
/// # Errors
/// Returns bounded transport or protocol failures. Requires a progress-capable daemon.
pub fn request_with_progress(
    socket: &Path,
    request: &ControlRequest,
    report: &mut dyn FnMut(&str),
) -> Result<ControlResponse, ControlError> {
    progress::request(socket, request, None, Some(report))
}

/// Query Android readiness on the connection owned by the current container entry.
/// The caller retains and revalidates the system manager's invocation identity.
///
/// # Errors
/// Rejects a different socket peer, an invalid main PID, or a failed transport.
pub fn container_entry_readiness(
    socket: &Path,
    main_pid: u32,
    wait: bool,
    report: &mut dyn FnMut(&str),
) -> Result<ControlResponse, ControlError> {
    let started = Instant::now();
    let stream =
        progress::connect(socket).map_err(|error| io_error("connect to container entry", error))?;
    let peer = peer_credentials(&stream)?;
    if main_pid <= 1 || u32::try_from(peer.pid).ok() != Some(main_pid) {
        return Err(ControlError::Invalid(
            "Android readiness socket belongs to a different service process".into(),
        ));
    }
    let request = if wait {
        ControlRequest::WaitReady
    } else {
        ControlRequest::Readiness
    };
    progress::request_on(stream, started, &request, None, Some(report))
}

/// Install a standalone APK opened with the calling user's permissions.
///
/// # Errors
/// Returns invalid-file, transport, or protocol failures. Android failures are
/// returned in the control response.
pub fn install_apk(socket: &Path, path: &Path, user: u32) -> Result<ControlResponse, ControlError> {
    install_apk_reporting(socket, path, user, None)
}

/// Install an APK with boot and installation progress and a bounded wait.
///
/// # Errors
/// Returns invalid-file, transport, or protocol failures.
pub fn install_apk_with_progress(
    socket: &Path,
    path: &Path,
    user: u32,
    report: &mut dyn FnMut(&str),
) -> Result<ControlResponse, ControlError> {
    install_apk_reporting(socket, path, user, Some(report))
}

fn install_apk_reporting(
    socket: &Path,
    path: &Path,
    user: u32,
    report: Option<&mut dyn FnMut(&str)>,
) -> Result<ControlResponse, ControlError> {
    validate_android_user(user)?;
    let (file, lengths) = apk_payload::prepare(&[path.to_path_buf()])?;
    debug_assert_eq!(lengths.len(), 1);
    progress::request(
        socket,
        &ControlRequest::Install { user },
        Some(&file),
        report,
    )
}

/// Install an original base APK and its required splits without repacking them.
///
/// # Errors
/// Returns invalid-file, bounded transport, or protocol failures. Installation
/// failures (including uncertain commits) remain failures in the response.
pub fn install_multiple_apks(
    socket: &Path,
    paths: &[PathBuf],
    user: u32,
) -> Result<ControlResponse, ControlError> {
    install_multiple_reporting(socket, paths, user, None)
}

/// Install original split APKs with progress and the existing bounded wait.
///
/// # Errors
/// Returns invalid-file, transport, or protocol failures.
pub fn install_multiple_apks_with_progress(
    socket: &Path,
    paths: &[PathBuf],
    user: u32,
    report: &mut dyn FnMut(&str),
) -> Result<ControlResponse, ControlError> {
    install_multiple_reporting(socket, paths, user, Some(report))
}

fn install_multiple_reporting(
    socket: &Path,
    paths: &[PathBuf],
    user: u32,
    report: Option<&mut dyn FnMut(&str)>,
) -> Result<ControlResponse, ControlError> {
    validate_android_user(user)?;
    let (file, lengths) = apk_set::prepare(paths)?;
    progress::request(
        socket,
        &ControlRequest::InstallMultiple { user, lengths },
        Some(&file),
        report,
    )
}

fn bind_listener(socket: &Path) -> Result<UnixListener, ControlError> {
    let parent = socket.parent().ok_or_else(|| {
        ControlError::Invalid("lifecycle socket must have a parent directory".into())
    })?;
    fs::create_dir_all(parent)
        .map_err(|source| io_error("create lifecycle runtime directory", source))?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o755))
        .map_err(|source| io_error("set lifecycle runtime directory mode", source))?;

    match fs::symlink_metadata(socket) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                return Err(ControlError::Invalid(format!(
                    "refusing to replace non-socket lifecycle path {}",
                    socket.display()
                )));
            }
            if UnixStream::connect(socket).is_ok() {
                return Err(ControlError::Invalid(format!(
                    "another droidloomd is listening on {}",
                    socket.display()
                )));
            }
            remove_socket(socket)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(io_error("inspect lifecycle socket", source)),
    }

    let listener =
        UnixListener::bind(socket).map_err(|source| io_error("bind lifecycle socket", source))?;
    // Authorization is enforced with unforgeable SO_PEERCRED. World-connect
    // avoids forcing a distribution-specific group or polkit policy merely to
    // let the owning interactive UID control its own cell.
    fs::set_permissions(socket, fs::Permissions::from_mode(0o666))
        .map_err(|source| io_error("set lifecycle socket mode", source))?;
    Ok(listener)
}

fn receive_request(
    stream: &mut UnixStream,
) -> Result<(u32, ControlRequest, Option<fs::File>, bool), ControlError> {
    stream
        .set_read_timeout(Some(CLIENT_TIMEOUT))
        .map_err(|source| io_error("set lifecycle request timeout", source))?;
    stream
        .set_write_timeout(Some(CLIENT_TIMEOUT))
        .map_err(|source| io_error("set lifecycle response write timeout", source))?;
    let peer_uid = peer_uid(stream)?;
    let (first, file) = apk::receive_file(stream)?;
    let mut encoded = vec![first];
    stream
        .take(MAX_MESSAGE_BYTES + 1)
        .read_to_end(&mut encoded)
        .map_err(|source| io_error("read lifecycle request", source))?;
    if encoded.len() as u64 > MAX_MESSAGE_BYTES {
        return Err(ControlError::Invalid(
            "lifecycle request is too large".into(),
        ));
    }
    let (request, streaming) = match serde_json::from_slice(&encoded)? {
        progress::IncomingRequest::Progress(envelope) => (envelope.request, true),
        progress::IncomingRequest::Legacy(request) => (request, false),
    };
    if file.is_some()
        && !matches!(
            request,
            ControlRequest::Install { .. }
                | ControlRequest::InstallMultiple { .. }
                | ControlRequest::InstallWorkingOriginals { .. }
                | ControlRequest::InstallEmptyMeituan { .. }
                | ControlRequest::InstallIhgHelper { .. }
        )
    {
        return Err(ControlError::Invalid(
            "only fixed installation requests accept one original APK descriptor".into(),
        ));
    }
    Ok((peer_uid, request, file, streaming))
}

fn send_response(stream: &mut UnixStream, response: &ControlResponse) -> Result<(), ControlError> {
    let mut encoded = serde_json::to_vec(response)?;
    encoded.push(b'\n');
    stream
        .write_all(&encoded)
        .map_err(|source| io_error("send lifecycle response", source))
}

fn peer_uid(stream: &UnixStream) -> Result<u32, ControlError> {
    Ok(peer_credentials(stream)?.uid)
}

fn peer_credentials(stream: &UnixStream) -> Result<libc::ucred, ControlError> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>())
        .expect("ucred size fits socklen_t");
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut credentials).cast(),
            std::ptr::from_mut(&mut length),
        )
    };
    if result != 0 {
        return Err(io_error(
            "read lifecycle peer credentials",
            io::Error::last_os_error(),
        ));
    }
    if length as usize != std::mem::size_of::<libc::ucred>() {
        return Err(ControlError::Invalid(
            "incomplete lifecycle peer credentials".into(),
        ));
    }
    Ok(credentials)
}

fn load_spec(path: &Path) -> Result<CellSpec, ControlError> {
    let metadata =
        fs::metadata(path).map_err(|source| io_error("stat cell specification", source))?;
    if metadata.len() > MAX_SPEC_BYTES {
        return Err(ControlError::Invalid(format!(
            "cell specification is {} bytes; maximum is {MAX_SPEC_BYTES}",
            metadata.len()
        )));
    }
    let spec: CellSpec = serde_json::from_slice(
        &fs::read(path).map_err(|source| io_error("read cell specification", source))?,
    )?;
    spec.validate()
        .map_err(|error| ControlError::Invalid(error.to_string()))?;
    Ok(spec)
}

fn load_authorized_spec(
    peer_uid: u32,
    path: &Path,
    spec_directory: &Path,
) -> Result<CellSpec, ControlError> {
    if peer_uid != 0 {
        let metadata = fs::symlink_metadata(path)
            .map_err(|source| io_error("inspect cell specification", source))?;
        let canonical = fs::canonicalize(path)
            .map_err(|source| io_error("resolve cell specification", source))?;
        let canonical_directory = fs::canonicalize(spec_directory)
            .map_err(|source| io_error("resolve trusted specification directory", source))?;
        if !metadata.file_type().is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || !canonical.starts_with(&canonical_directory)
        {
            return Err(ControlError::Invalid(format!(
                "non-root clients may use only root-owned, non-writable specifications below {}",
                spec_directory.display()
            )));
        }
    }
    let spec = load_spec(path)?;
    authorize_spec(peer_uid, &spec)?;
    Ok(spec)
}

fn authorize_spec(peer_uid: u32, spec: &CellSpec) -> Result<(), ControlError> {
    authorize_uid(peer_uid, spec.host_uid)
}

fn authorize_uid(peer_uid: u32, owner_uid: u32) -> Result<(), ControlError> {
    if peer_uid == 0 || peer_uid == owner_uid {
        Ok(())
    } else {
        Err(ControlError::Invalid(format!(
            "host UID {peer_uid} is not authorized for host UID {owner_uid}'s cell"
        )))
    }
}

fn validate_package(package: &str) -> Result<(), ControlError> {
    let valid = !package.is_empty()
        && package.len() <= 255
        && package.split('.').count() >= 2
        && package
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_'));
    if valid {
        Ok(())
    } else {
        Err(ControlError::Invalid(format!(
            "invalid Android package name {package:?}"
        )))
    }
}

fn validate_component(component: &str) -> Result<(), ControlError> {
    if component.len() <= 511
        && component
            .split_once('/')
            .is_some_and(|(package, activity)| {
                validate_package(package).is_ok()
                    && !activity.is_empty()
                    && activity.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'$')
                    })
            })
    {
        Ok(())
    } else {
        Err(ControlError::Invalid(format!(
            "invalid flattened Android component {component:?}"
        )))
    }
}

fn validate_android_user(user: u32) -> Result<(), ControlError> {
    if user <= i32::MAX as u32 / ANDROID_PER_USER_UID_RANGE {
        Ok(())
    } else {
        Err(ControlError::Invalid(format!(
            "Android user ID {user} exceeds the framework range"
        )))
    }
}

fn validate_application_catalog(applications: &[AndroidApplication]) -> Result<(), ControlError> {
    if applications.len() > MAX_APPLICATIONS {
        return Err(ControlError::Invalid(format!(
            "Android returned {} launchable activities; maximum is {MAX_APPLICATIONS}",
            applications.len()
        )));
    }
    let mut components = std::collections::BTreeSet::new();
    for application in applications {
        validate_package(&application.package)?;
        validate_component(&application.component)?;
        if application
            .component
            .split_once('/')
            .is_none_or(|(package, _)| package != application.package)
        {
            return Err(ControlError::Invalid(format!(
                "launcher component {} does not belong to package {}",
                application.component, application.package
            )));
        }
        if application.name.is_empty()
            || application.name.len() > 1024
            || application.name.contains('\0')
        {
            return Err(ControlError::Invalid(format!(
                "launcher {} has an invalid label",
                application.component
            )));
        }
        if application.icon_key.is_empty()
            || application.icon_key.len() > 128
            || !application.icon_key.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':')
            })
        {
            return Err(ControlError::Invalid(format!(
                "launcher {} has an invalid icon identity",
                application.component
            )));
        }
        if !components.insert(&application.component) {
            return Err(ControlError::Invalid(format!(
                "Android returned duplicate launcher {}",
                application.component
            )));
        }
    }
    Ok(())
}

fn wait_for_android_init(spec: &CellSpec, progress: &Reporter) -> Result<u32, ControlError> {
    wait_for_boot(
        ANDROID_READY_TIMEOUT,
        Duration::from_millis(100),
        || android_boot_snapshot(spec),
        |message| progress.report(message),
    )
}

fn wait_for_boot(
    timeout: Duration,
    interval: Duration,
    mut observe: impl FnMut() -> Result<(Option<u32>, Option<String>), ControlError>,
    mut report: impl FnMut(&str),
) -> Result<u32, ControlError> {
    let deadline = Instant::now() + timeout;
    let mut last_phase = String::new();
    report(&format!(
        "Waiting for Android to complete boot (up to {} seconds)...",
        timeout.as_secs()
    ));
    while Instant::now() < deadline {
        let (pid, phase) = observe()?;
        let Some(phase) = phase else {
            return pid.ok_or_else(|| {
                ControlError::Invalid(
                    "Android readiness probe did not return its init process".into(),
                )
            });
        };
        if phase != last_phase {
            report(&format!("Android boot phase: {phase}."));
            last_phase = phase;
        }
        thread::sleep(interval.min(deadline.saturating_duration_since(Instant::now())));
    }
    Err(ControlError::Invalid(format!(
        "Android looks stuck: it did not become ready within {} seconds.\nLast boot phase: {last_phase}. First boot can take longer while Android initializes its data.\n{LOG_HINT}\nUse `droidloomctl wait` to check readiness again without restarting Android.",
        timeout.as_secs()
    )))
}

fn android_boot_snapshot(spec: &CellSpec) -> Result<(Option<u32>, Option<String>), ControlError> {
    let Some(pid) = android_init_pid(spec)? else {
        return Ok((None, Some("waiting for Android init".into())));
    };
    let launcher = PathBuf::from(format!(
        "/proc/{pid}/root/system_ext/bin/droidloom-task-launcher"
    ));
    let task_control = PathBuf::from(format!(
        "/proc/{pid}/root/dev/socket/droidloom-task-control"
    ));
    let control_ready =
        fs::symlink_metadata(task_control).is_ok_and(|metadata| metadata.file_type().is_socket());
    let properties = android_properties(pid)?;
    Ok((
        Some(pid),
        properties.map_or_else(
            || Some("waiting for Android's property service to respond".into()),
            |properties| android_boot_phase(&properties, launcher.is_file(), control_ready),
        ),
    ))
}

struct LiveApplicationProbe<'a> {
    active: &'a ActiveCell,
    initial: application_probe::RuntimeEpoch,
    target: application_command::NamespaceTarget,
    deadline: Instant,
}

impl<'a> LiveApplicationProbe<'a> {
    fn new(active: &'a ActiveCell) -> Result<Self, ControlError> {
        let (_, phase) = android_boot_snapshot(&active.spec)?;
        if let Some(phase) = phase {
            return Err(ControlError::Invalid(format!(
                "Application runtime precondition failed: {phase}"
            )));
        }
        let initial = application_runtime_epoch(active)?;
        let target = application_command::NamespaceTarget::capture(
            initial.cell_host_pid,
            initial.framework_host_pid,
            initial.framework_start_ticks,
        )
        .map_err(|e| io_error("bind application namespace identities", e))?;
        Ok(Self {
            active,
            initial,
            target,
            deadline: Instant::now() + Duration::from_secs(90),
        })
    }
}

impl application_probe::AndroidProbe for LiveApplicationProbe<'_> {
    fn epoch(&mut self) -> Result<application_probe::RuntimeEpoch, String> {
        if Instant::now() >= self.deadline {
            return Err("Application observation deadline exceeded".into());
        }
        self.target.validate().map_err(|e| e.to_string())?;
        let now = application_runtime_epoch(self.active).map_err(|e| e.to_string())?;
        if now != self.initial {
            return Err("Application runtime framework generation changed".into());
        }
        if Instant::now() >= self.deadline {
            return Err("Application observation deadline exceeded during epoch check".into());
        }
        Ok(now)
    }

    fn command(&mut self, args: &[String]) -> Result<String, String> {
        self.epoch()?;
        let command_deadline = self.deadline.min(Instant::now() + Duration::from_secs(20));
        let output = self.target.execute(args, command_deadline)?;
        self.epoch()?;
        if !output.status.success() {
            return Err(format!(
                "Application command failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
                    .chars()
                    .take(512)
                    .collect::<String>()
            ));
        }
        String::from_utf8(output.stdout)
            .map(|s| s.trim().to_owned())
            .map_err(|_| "Application command returned non-UTF-8 data".into())
    }
}

fn application_runtime_epoch(
    active: &ActiveCell,
) -> Result<application_probe::RuntimeEpoch, ControlError> {
    let mut framework = Vec::new();
    for pid in android_namespace_pids(&active.spec)? {
        let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(io_error(
                    "read application framework process identity",
                    error,
                ));
            }
        };
        let Some((prefix, tail)) = stat.rsplit_once(") ") else {
            continue;
        };
        if !prefix.ends_with("(system_server") {
            continue;
        }
        let start = tail
            .split_whitespace()
            .nth(19)
            .ok_or_else(|| ControlError::Invalid("system_server stat lacks start time".into()))?
            .parse::<u64>()
            .map_err(|_| ControlError::Invalid("system_server start time is invalid".into()))?;
        framework.push((pid, start));
    }
    if framework.len() != 1 {
        return Err(ControlError::Invalid(
            "Application observation requires exactly one live system_server".into(),
        ));
    }
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|e| io_error("read application host boot identity", e))?;
    Ok(application_probe::RuntimeEpoch {
        boot_id: boot_id.trim().into(),
        cell_host_pid: active.cell.host_pid(),
        framework_host_pid: framework[0].0,
        framework_start_ticks: framework[0].1,
    })
}

fn android_properties(init_pid: u32) -> Result<Option<Vec<u8>>, ControlError> {
    let pid = init_pid.to_string();
    let output = droidloom_cpu_placement::command("timeout")
        .args(["--kill-after=1s", "5s", "nsenter"])
        .args([
            "--target",
            &pid,
            "--mount",
            "--uts",
            "--ipc",
            "--net",
            "--pid",
            "--cgroup",
            "--root",
            "--wd",
            "--",
            "/system/bin/getprop",
        ])
        .output()
        .map_err(|source| io_error("read Android readiness properties", source))?;
    Ok(output.status.success().then_some(output.stdout))
}

fn android_boot_phase(properties: &[u8], launcher: bool, task_control: bool) -> Option<String> {
    let properties = String::from_utf8_lossy(properties);
    let property = |name: &str| {
        let prefix = format!("[{name}]: [");
        properties
            .lines()
            .find_map(|line| line.strip_prefix(&prefix)?.strip_suffix(']'))
    };
    // Show observed service states, not invented percentages or framework phases.
    let service = |name| {
        property(name)
            .filter(|value| matches!(*value, "running" | "stopped" | "restarting" | "stopping"))
            .unwrap_or("not reported")
    };
    if property("sys.boot_completed") != Some("1") {
        Some(format!(
            "waiting for Android to complete boot (Android runtime: {}; boot animation: {})",
            service("init.svc.zygote"),
            service("init.svc.bootanim")
        ))
    } else if property("init.svc.droidloom-input-bridge") != Some("running") {
        Some(format!(
            "Android boot completed; waiting for Droidloom input service ({})",
            service("init.svc.droidloom-input-bridge")
        ))
    } else if !launcher {
        Some("Android boot completed; waiting for Droidloom task launcher".into())
    } else if !task_control {
        Some("Android boot completed; waiting for Droidloom task control".into())
    } else {
        None
    }
}

fn android_init_pid(spec: &CellSpec) -> Result<Option<u32>, ControlError> {
    for pid in android_namespace_pids(spec)? {
        let status = match fs::read_to_string(format!("/proc/{pid}/status")) {
            Ok(status) => status,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => return Err(io_error("read cell process namespace IDs", source)),
        };
        let is_init = status
            .lines()
            .find_map(|line| line.strip_prefix("NSpid:"))
            .and_then(|ids| ids.split_whitespace().last())
            == Some("1");
        if is_init {
            return Ok(Some(pid));
        }
    }
    Ok(None)
}

fn android_system_server_pid(spec: &CellSpec) -> Result<u32, ControlError> {
    for pid in android_namespace_pids(spec)? {
        let name = match fs::read_to_string(format!("/proc/{pid}/comm")) {
            Ok(name) => name,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => return Err(io_error("read Android process name", source)),
        };
        if name.trim() == "system_server" {
            return Ok(pid);
        }
    }
    Err(ControlError::Invalid(
        "Android system_server is not available for application catalog access".into(),
    ))
}

fn android_namespace_pids(spec: &CellSpec) -> Result<Vec<u32>, ControlError> {
    let namespace = format!("droidloom-u{}", spec.host_uid);
    let output = droidloom_cpu_placement::command("timeout")
        .args(["--kill-after=1s", "5s", "ip", "netns", "pids", &namespace])
        .output()
        .map_err(|source| io_error("list exact cell namespace processes", source))?;
    if !output.status.success() {
        return Ok(Vec::new());
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .filter_map(|pid| pid.parse::<u32>().ok())
        .collect())
}

/// Validate a launch extent in Android pixels, with no shell metacharacters.
///
/// # Errors
/// Rejects malformed, zero, or oversized dimensions.
pub fn parse_launch_resolution(value: &str) -> Result<String, ControlError> {
    let valid = value.split_once('x').is_some_and(|(width, height)| {
        [width, height].iter().all(|dimension| {
            !dimension.is_empty()
                && dimension.len() <= 5
                && dimension.bytes().all(|byte| byte.is_ascii_digit())
                && dimension
                    .parse::<u32>()
                    .is_ok_and(|size| (1..=16_384).contains(&size))
        })
    });
    if !valid {
        return Err(ControlError::Invalid(
            "resolution must be WIDTHxHEIGHT with each dimension in 1..=16384".into(),
        ));
    }
    Ok(value.to_owned())
}

fn launch_in_cell(
    init_pid: u32,
    package: &str,
    component: Option<&str>,
    resolution: Option<&str>,
    user: u32,
) -> Result<String, ControlError> {
    let mut arguments = vec!["--user".to_owned(), user.to_string()];
    if let Some(component) = component {
        arguments.extend(["--component".to_owned(), component.to_owned()]);
    }
    if let Some(resolution) = resolution {
        arguments.extend(["--resolution".to_owned(), resolution.to_owned()]);
    }
    arguments.push(package.to_owned());
    run_task_launcher_in_cell(init_pid, &arguments, "task launch")
}

fn set_dpi_in_cell(init_pid: u32, dpi: u32) -> Result<(), ControlError> {
    let output = run_task_launcher_in_cell(
        init_pid,
        &["--set-density".to_owned(), dpi.to_string()],
        "display density configuration",
    )?;
    if output != format!("dpi={dpi}") {
        return Err(ControlError::Invalid(format!(
            "Android density configuration returned unexpected output: {output}"
        )));
    }
    Ok(())
}

fn run_task_launcher_in_cell(
    init_pid: u32,
    arguments: &[String],
    operation: &str,
) -> Result<String, ControlError> {
    let pid = init_pid.to_string();
    let mut command = droidloom_cpu_placement::command("nsenter");
    command
        .args([
            "--target",
            &pid,
            "--mount",
            "--uts",
            "--ipc",
            "--net",
            "--pid",
            "--cgroup",
            "--root",
            "--wd",
            "--",
            "/system_ext/bin/droidloom-task-launcher",
        ])
        .args(arguments);
    let deadline = Instant::now() + ANDROID_READY_TIMEOUT;
    loop {
        // Each retry shares the original deadline. A blocked Binder call in
        // the launcher must not hold every subsequent lifecycle request forever.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(android_operation_timeout(operation));
        }
        let mut bounded = droidloom_cpu_placement::command("timeout");
        bounded
            .args([
                "--kill-after=5s",
                &format!("{:.3}s", remaining.as_secs_f64().max(0.001)),
                "nsenter",
            ])
            .args(command.get_args());
        let output = bounded
            .output()
            .map_err(|source| io_error("execute Android task launcher", source))?;
        // Preserve per-stage evidence in the daemon journal; stdout remains
        // the stable task-binding response consumed by droidloomctl.
        let stderr = String::from_utf8_lossy(&output.stderr);
        for line in stderr
            .lines()
            .filter(|line| line.starts_with("droidloom-launch-timing "))
        {
            eprintln!("{line}");
        }
        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned());
        }
        if matches!(output.status.code(), Some(124 | 137)) {
            return Err(android_operation_timeout(operation));
        }
        if !android_services_are_booting(&stderr) {
            return Err(ControlError::Invalid(format!(
                "Android {operation} failed ({}): {}",
                output.status,
                stderr.trim()
            )));
        }
        thread::sleep(ANDROID_SERVICE_RETRY_INTERVAL);
    }
}

fn run_application_catalog_in_cell(
    framework_pid: u32,
    arguments: &[String],
    operation: &str,
) -> Result<String, ControlError> {
    let pid = framework_pid.to_string();
    // A failed Android boot must not leave catalog requests holding the
    // lifecycle lock indefinitely and prevent the updater from rolling back.
    let output = droidloom_cpu_placement::command("timeout")
        .args(["--kill-after=5s", "110s", "nsenter"])
        .args([
            "--target",
            &pid,
            "--mount",
            "--uts",
            "--ipc",
            "--net",
            "--pid",
            "--cgroup",
            "--root",
            "--wd",
            "--env",
            "--",
            "/system/bin/env",
            APPLICATION_CATALOG_ENV,
            "/system/bin/app_process",
            "/system/bin",
            APPLICATION_CATALOG_CLASS,
        ])
        .args(arguments)
        .output()
        .map_err(|source| io_error("execute Android application catalog", source))?;
    if !output.status.success() {
        if matches!(output.status.code(), Some(124 | 137)) {
            return Err(android_operation_timeout(operation));
        }
        return Err(ControlError::Invalid(format!(
            "Android {operation} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let stdout = String::from_utf8(output.stdout).map_err(|error| {
        ControlError::Invalid(format!(
            "Android {operation} returned non-UTF-8 output: {error}"
        ))
    })?;
    Ok(stdout.trim().to_owned())
}

fn android_operation_timeout(operation: &str) -> ControlError {
    ControlError::Invalid(format!(
        "Android looks stuck: {operation} did not finish before its deadline.\n{LOG_HINT}"
    ))
}

fn validate_display_density(dpi: u32) -> Result<(), ControlError> {
    if dpi < MIN_DISPLAY_DPI || dpi > i32::MAX as u32 {
        return Err(ControlError::Invalid(format!(
            "display density must be between {MIN_DISPLAY_DPI} and {} dpi",
            i32::MAX
        )));
    }
    Ok(())
}

fn android_services_are_booting(stderr: &str) -> bool {
    stderr.contains("cmd: Can't find service:")
}

fn remove_socket(socket: &Path) -> Result<(), ControlError> {
    match fs::remove_file(socket) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(io_error("remove lifecycle socket", source)),
    }
}

fn development_error(error: impl std::fmt::Display) -> ControlError {
    ControlError::Invalid(error.to_string())
}

fn io_error(context: &str, source: io::Error) -> ControlError {
    ControlError::Io {
        context: context.into(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn install_transport_delivers_open_file_and_preserves_android_failure() {
        for use_progress in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let socket = directory.path().join("install.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let path = directory.path().join("app with spaces.apk");
            fs::write(&path, b"PK\x03\x04test payload").unwrap();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let (_, request, file, streaming) = receive_request(&mut stream).unwrap();
                assert_eq!(streaming, use_progress);
                assert_eq!(request, ControlRequest::Install { user: 10 });
                assert_eq!(apk::validate(&file.unwrap()).unwrap(), 16);
                Reporter::new(&stream, streaming)
                    .unwrap()
                    .report("Android is ready. Installing the APK...");
                send_response(
                    &mut stream,
                    &ControlResponse {
                        ok: false,
                        state: CellState::Running,
                        message: "Failure [INSTALL_FAILED_NO_MATCHING_ABIS]".into(),
                        host_pid: None,
                        launch: None,
                        applications: None,
                        application_icon: None,
                        diagnostics: None,
                        inspection: None,
                        image_custody: None,
                        runtime_vintf: None,
                    },
                )
                .unwrap();
            });
            let mut messages = Vec::new();
            let response = if use_progress {
                install_apk_with_progress(&socket, &path, 10, &mut |message| {
                    messages.push(message.to_owned());
                })
            } else {
                install_apk(&socket, &path, 10)
            }
            .unwrap();
            assert_eq!(
                messages
                    .iter()
                    .any(|message| message.contains("Installing the APK")),
                use_progress
            );
            assert!(!response.ok);
            assert!(response.message.contains("INSTALL_FAILED_NO_MATCHING_ABIS"));
            server.join().unwrap();
        }
    }

    #[test]
    fn split_transport_preserves_all_original_bytes_and_android_failure() {
        for streaming in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let socket = directory.path().join("splits.sock");
            let a = directory.path().join("base with spaces.apk");
            let b = directory.path().join("config.apk");
            fs::write(&a, b"PK\x03\x04base").unwrap();
            fs::write(&b, b"PK\x03\x04split").unwrap();
            let listener = UnixListener::bind(&socket).unwrap();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let (_, request, file, requested_streaming) = receive_request(&mut stream).unwrap();
                assert_eq!(requested_streaming, streaming);
                assert_eq!(
                    request,
                    ControlRequest::InstallMultiple {
                        user: 10,
                        lengths: vec![8, 9]
                    }
                );
                let mut file = file.unwrap();
                assert_eq!(apk_set::validate(&file, &[8, 9]).unwrap(), 17);
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes).unwrap();
                assert_eq!(bytes, b"PK\x03\x04basePK\x03\x04split");
                send_response(
                    &mut stream,
                    &ControlResponse {
                        ok: false,
                        state: CellState::Stopped,
                        message: "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE]".into(),
                        host_pid: None,
                        launch: None,
                        applications: None,
                        application_icon: None,
                        diagnostics: None,
                        inspection: None,
                        image_custody: None,
                        runtime_vintf: None,
                    },
                )
                .unwrap();
            });
            let result = if streaming {
                install_multiple_apks_with_progress(&socket, &[a, b], 10, &mut |_| {})
            } else {
                install_multiple_apks(&socket, &[a, b], 10)
            }
            .unwrap();
            assert!(!result.ok);
            assert!(
                result
                    .message
                    .contains("INSTALL_FAILED_UPDATE_INCOMPATIBLE")
            );
            server.join().unwrap();
        }
    }

    #[test]
    fn split_missing_file_fails_before_connecting() {
        let directory = tempfile::tempdir().unwrap();
        let a = directory.path().join("base.apk");
        fs::write(&a, b"PK\x03\x04base").unwrap();
        let error = install_multiple_apks(
            &directory.path().join("absent.sock"),
            &[a, directory.path().join("missing.apk")],
            0,
        )
        .unwrap_err();
        assert!(error.to_string().contains("open split APK"));
    }

    #[test]
    fn install_missing_file_fails_before_connecting() {
        let directory = tempfile::tempdir().unwrap();
        let error = install_apk(
            &directory.path().join("absent.sock"),
            &directory.path().join("absent.apk"),
            0,
        )
        .unwrap_err();
        assert!(error.to_string().contains("open APK"));
    }

    #[test]
    fn protocol_round_trip_is_explicit() {
        let request = ControlRequest::Launch {
            spec: "/etc/droidloom/cell.json".into(),
            package: "org.mozilla.firefox".into(),
            component: Some("org.mozilla.firefox/.App".into()),
            resolution: Some("2560x1440".into()),
            user: 0,
        };
        let encoded = serde_json::to_vec(&request).unwrap();
        assert_eq!(
            serde_json::from_slice::<ControlRequest>(&encoded).unwrap(),
            request
        );
    }

    #[test]
    fn launch_resolution_validation_and_old_clients() {
        assert_eq!(parse_launch_resolution("2560x1440").unwrap(), "2560x1440");
        for invalid in [
            "0x1440",
            "2560",
            "-1x1440",
            "2560x1440x2",
            "16385x1080",
            "1x+2",
            "1x2;id",
        ] {
            assert!(parse_launch_resolution(invalid).is_err(), "{invalid}");
        }
        let old = br#"{"command":"launch","spec":"/etc/droidloom/cell.json","package":"org.example.game","component":null,"user":0}"#;
        // Older clients omit the new optional field.
        let request: ControlRequest = serde_json::from_slice(old).unwrap();
        assert!(matches!(
            request,
            ControlRequest::Launch {
                resolution: None,
                ..
            }
        ));
    }

    #[test]
    fn persistent_density_protocol_round_trip_is_explicit() {
        let request = ControlRequest::SetDpi {
            spec: "/etc/droidloom/cell.json".into(),
            dpi: 175,
        };
        let encoded = serde_json::to_vec(&request).unwrap();
        assert_eq!(
            serde_json::from_slice::<ControlRequest>(&encoded).unwrap(),
            request
        );
        assert!(validate_display_density(175).is_ok());
        assert!(validate_display_density(71).is_err());
    }

    #[test]
    fn boot_complete_does_not_hide_a_failed_input_service() {
        assert!(android_boot_phase(b"[sys.boot_completed]: [1]\n", true, true).is_some());
        assert!(
            android_boot_phase(
                b"[sys.boot_completed]: [1]\n[init.svc.droidloom-input-bridge]: [restarting]\n",
                true,
                true
            )
            .unwrap()
            .contains("input service (restarting)")
        );
        assert!(
            android_boot_phase(
                b"[sys.boot_completed]: [1]\n[init.svc.droidloom-input-bridge]: [running]\n",
                true,
                true
            )
            .is_none()
        );
    }

    #[test]
    fn boot_progress_uses_observed_services_and_checks_every_readiness_gate() {
        let booting = b"[init.svc.zygote]: [restarting]\n[init.svc.bootanim]: [running]\n";
        let phase = android_boot_phase(booting, true, true).unwrap();
        assert!(phase.contains("complete boot"));
        assert!(phase.contains("Android runtime: restarting"));
        assert!(phase.contains("boot animation: running"));
        let ready = b"[sys.boot_completed]: [1]\n[init.svc.droidloom-input-bridge]: [running]\n";
        assert!(
            android_boot_phase(ready, false, true)
                .unwrap()
                .contains("task launcher")
        );
        assert!(
            android_boot_phase(ready, true, false)
                .unwrap()
                .contains("task control")
        );
        assert!(android_boot_phase(ready, true, true).is_none());
    }

    #[test]
    fn boot_wait_reports_changes_and_a_stall_has_the_last_phase_and_log_commands() {
        let mut observations = [
            (None, Some("waiting for Android init".into())),
            (
                Some(42),
                Some("waiting for Android to complete boot".into()),
            ),
            (
                Some(42),
                Some("waiting for Android to complete boot".into()),
            ),
            (Some(42), None),
        ]
        .into_iter();
        let mut messages = Vec::new();
        assert_eq!(
            wait_for_boot(
                Duration::from_secs(1),
                Duration::ZERO,
                || Ok(observations.next().unwrap()),
                |message| messages.push(message.to_owned())
            )
            .unwrap(),
            42
        );
        assert_eq!(
            messages.len(),
            3,
            "unchanged phases must not flood the terminal"
        );
        let error = wait_for_boot(
            Duration::from_millis(20),
            Duration::from_millis(1),
            || {
                Ok((
                    Some(42),
                    Some("waiting for Droidloom input service (restarting)".into()),
                ))
            },
            |_| {},
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("Android looks stuck"));
        assert!(
            error.contains("Last boot phase: waiting for Droidloom input service (restarting)")
        );
        assert!(error.contains("journalctl -b -u droidloomd.service"));
        assert!(error.contains("droidloomctl wait"));
    }
    #[test]
    fn application_catalog_protocol_round_trip_is_explicit() {
        let request = ControlRequest::ApplicationIcon {
            component: "org.mozilla.firefox/.App".into(),
            user: 0,
            size: 128,
        };
        let encoded = serde_json::to_vec(&request).unwrap();
        assert_eq!(
            serde_json::from_slice::<ControlRequest>(&encoded).unwrap(),
            request
        );
        assert!(
            validate_application_catalog(&[AndroidApplication {
                name: "Firefox".into(),
                package: "org.mozilla.firefox".into(),
                component: "org.mozilla.firefox/.App".into(),
                icon_key: "125:42:17301504".into(),
            }])
            .is_ok()
        );
    }

    #[test]
    fn package_and_component_validation_reject_shell_syntax() {
        assert!(validate_package("org.mozilla.firefox").is_ok());
        assert!(validate_package("org.mozilla.firefox;reboot").is_err());
        assert!(validate_component("org.mozilla.firefox/.App").is_ok());
        assert!(validate_component("org.mozilla.firefox/.App --user 10").is_err());
    }

    #[test]
    fn only_missing_android_services_are_treated_as_boot_progress() {
        assert!(android_services_are_booting(
            "enable built-in-display freeform tasks exited Some(20): cmd: Can't find service: window"
        ));
        assert!(!android_services_are_booting(
            "Android activity launch failed: package org.example.missing is unknown"
        ));
    }

    #[test]
    fn only_root_or_the_exact_cell_owner_is_authorized() {
        assert!(authorize_uid(0, 1000).is_ok());
        assert!(authorize_uid(1000, 1000).is_ok());
        assert!(authorize_uid(1001, 1000).is_err());
    }

    #[test]
    fn local_daemon_status_and_stopped_teardown_are_idempotent() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("control.sock");
        let config = DaemonConfig {
            socket: socket.clone(),
            supervisor: directory.path().join("unused-supervisor"),
            spec_directory: directory.path().join("unused-specifications"),
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let daemon_shutdown = Arc::clone(&shutdown);
        let thread = std::thread::spawn(move || serve(&config, &daemon_shutdown));

        let deadline = Instant::now() + Duration::from_secs(2);
        while !socket.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        if !socket.exists() {
            shutdown.store(true, Ordering::Relaxed);
            let result = thread.join().unwrap();
            if matches!(
                result,
                Err(ControlError::Io {
                    ref source,
                    ..
                }) if source.kind() == io::ErrorKind::PermissionDenied
            ) {
                // Some build sandboxes deny AF_UNIX bind entirely. The same
                // test exercises the full exchange on ordinary Linux hosts.
                return;
            }
            panic!("daemon did not publish its socket: {result:?}");
        }

        let status = request(&socket, &ControlRequest::Status).unwrap();
        assert!(status.ok);
        assert_eq!(status.state, CellState::Stopped);
        // This ordinary user-owned daemon exercises the real socket and
        // SO_PEERCRED path, but cannot reserve an identity or create a cell.
        let denied_start = request(
            &socket,
            &ControlRequest::Start {
                spec: directory.path().join("must-not-be-read.json"),
            },
        )
        .unwrap();
        assert!(!denied_start.ok);
        assert_eq!(denied_start.state, CellState::Stopped);
        assert!(denied_start.message.contains("requires the root broker"));
        assert!(!directory.path().join("unused-supervisor").exists());
        let apk_path = directory.path().join("app.apk");
        fs::write(&apk_path, b"PK\x03\x04test payload").unwrap();
        let install = install_apk(&socket, &apk_path, 0).unwrap();
        assert!(!install.ok);
        assert!(install.message.contains("not running"));
        // A cancelled report does not stop the daemon, nor start a cold cell.
        let diagnostics = ControlRequest::Diagnostics {
            package: None,
            user: 0,
            lines: 200,
            crashes: true,
        };
        let mut cancelled = UnixStream::connect(&socket).unwrap();
        cancelled
            .write_all(&serde_json::to_vec(&diagnostics).unwrap())
            .unwrap();
        cancelled.shutdown(std::net::Shutdown::Both).unwrap();
        drop(cancelled);
        let report = request(&socket, &diagnostics).unwrap();
        assert!(!report.ok);
        assert_eq!(report.state, CellState::Stopped);
        assert!(report.message.contains("not running"));
        for _ in 0..2 {
            let stopped = request(&socket, &ControlRequest::Stop).unwrap();
            assert!(stopped.ok);
            assert_eq!(stopped.state, CellState::Stopped);
        }

        shutdown.store(true, Ordering::Relaxed);
        thread.join().unwrap().unwrap();
        assert!(!socket.exists());
    }
}

// Linux x86_64 is the explicitly qualified host for the process-creation gate.
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[path = "control_status_tests.rs"]
mod status_lifecycle_tests;

pub(crate) use identity::NativeFixtureObservation;
pub(crate) use identity::PreparationReadObservation;
pub(crate) use identity::{IhgInstallObservation, IhgStateObservation};
