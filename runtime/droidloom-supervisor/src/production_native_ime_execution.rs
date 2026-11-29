//! The normal retained fixture owner executes one fixed native IME lifetime.
//! No caller supplies a key, editor text, service, receiver PID, APK or task.
//! The actual factory, Main, PM tables, signed source and original peer remain
//! the authority; every serialized member below is comparison data only.
use super::ime_control::{self as ime, CommandRead, SettingsHistory, SettingsWindow};
use super::*;
use crate::native_application_ui_gateway::{GatewayCommand, GatewayRequest};
use crate::native_ime_contract as fixed;
use crate::native_ime_receiver::{self as receiver, Snapshot};
use crate::native_leaf_fixture::{
    self as wire, FixtureStateComparison, NativeFixtureReply, NativeFixtureRequest,
};
use crate::native_leaf_fixture_material::{
    NativeLeafFixtureKind as Kind, NativeLeafFixtureMaterial,
};
use crate::package_inventory_observation::UserZeroPackageInventoryFacts;
use crate::production_selection::early_generation::EarlyApplicationAuthority;
use droidloom_task_control::{ControlRequest, ControlResponse};
use droidloom_task_launcher::effects::{
    launch_prepared, AndroidCommand, LaunchEffects, LAUNCH_LIMIT,
};
use droidloom_task_launcher::{LaunchError, LaunchRequest};
use serde_json::Value;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

pub(crate) const EXERCISE_SECONDS: u64 = wire::IME_EXERCISE_SECONDS;
// Reuse the exact normal task comparison parser; it grants no authority.
#[path = "native_application_ui_tasks.rs"]
mod tasks;
const KEY_SECONDS: u64 = 900;
const CLEANUP_SECONDS: u64 = 900;
const STEP_SECONDS: u64 = 45;
const MAX_STATE_READS: usize = 64;

struct Fence<'a, 'b> {
    owner: &'a EarlyApplicationAuthority<'b>,
    request: &'a NativeFixtureRequest,
    begin: &'a NativeFixtureReply,
    material: &'a NativeLeafFixtureMaterial,
    end: Instant,
}
impl Fence<'_, '_> {
    fn light(&self, end: Instant) -> Result<()> {
        require(
            end <= self.end
                && Instant::now() < end
                && self.owner.request_deadline() == Some(self.end),
            "IME operation left its original admitted owner/window",
        )?;
        self.owner
            .check_request_deadline()
            .map_err(observation_authority_error)?;
        self.material.guard(end).map_err(external)?;
        let main = self
            .owner
            .observe_main_custody(&self.request.main().epoch, end)
            .map_err(observation_authority_error)?;
        require(
            main == *self.request.main(),
            "IME original Main changed during its fixed effect",
        )?;
        require(
            Instant::now() < end,
            "IME owner bookend exceeded its original step end",
        )
    }
    fn full(&self, end: Instant) -> Result<()> {
        self.light(end)?;
        require(
            inspect_early_before(self.owner, self.request.primary().package.as_str(), 0, end)?
                == *self.request.primary(),
            "IME selected complete package/APK identity changed",
        )?;
        let helper = inspect_early_before(self.owner, fixed::RECEIVER_PACKAGE, 0, end)?;
        wire::helper(Kind::Ime, self.request.main(), &helper).map_err(external)?;
        require(
            helper == *self.begin.helper(),
            "IME late-born receiver was replaced",
        )?;
        let table = read_user_zero_package_inventory(self.owner, end)?;
        let table = UserZeroPackageInventoryFacts::from_actual(&table, &self.request.main().epoch)
            .map_err(external)?;
        require(
            table.same_table(self.begin.after_inventory()),
            "IME complete package/UID table changed",
        )?;
        self.light(end)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskRead {
    command: GatewayCommand,
    stdout: String,
    #[serde(deserialize_with = "crate::native_leaf_fixture::closed")]
    receipt: crate::native_package_help::ReadComparison,
}
impl TaskRead {
    fn actual(fence: &Fence<'_, '_>, command: GatewayCommand, end: Instant) -> Result<Self> {
        require(
            matches!(
                command,
                GatewayCommand::TaskList {} | GatewayCommand::TaskRemove { .. }
            ),
            "IME cleanup accepts only normal task observation/removal",
        )?;
        fence.light(end)?;
        // The admitted subject remains the actual selected Fcitx APK. The
        // receiver task number is derived inside this live fixture lease.
        let request = GatewayRequest::from_owned(
            fence.request.main(),
            fence.request.primary(),
            &command.literal_arguments().map_err(external)?,
            false,
            end,
        )
        .map_err(external)?;
        let actual = execute_native_ui(fence.owner, request, fence.end)?;
        require(
            actual.output().status.success() && actual.output().stderr.is_empty(),
            "IME normal task operation failed",
        )?;
        let value = Self {
            command,
            stdout: std::str::from_utf8(&actual.output().stdout)
                .map_err(external)?
                .to_owned(),
            receipt: serde_json::from_value(
                serde_json::to_value(actual.receipt()).map_err(external)?,
            )
            .map_err(external)?,
        };
        value.validate()?;
        fence.light(end)?;
        Ok(value)
    }
    fn validate(&self) -> Result<()> {
        require(
            matches!(
                self.command,
                GatewayCommand::TaskList {} | GatewayCommand::TaskRemove { .. }
            ),
            "IME task history escaped the fixed cleanup vocabulary",
        )?;
        let p = native_ui_execution_profile(&self.command).map_err(external)?;
        let profile = PreparationReadExecutionProfile {
            process_selinux: p.process_selinux,
            process_apparmor: p.process_apparmor,
            executable_selinux: p.executable_selinux,
            executable_bytes: p.executable_bytes,
            executable_sha256: p.executable_sha256,
            guest_uid: p.guest_uid,
        };
        self.receipt
            .validate_for(
                Some(self.stdout.as_bytes()),
                &profile,
                self.command.maximum_duration(),
            )
            .map_err(external)?;
        require(
            self.receipt.status().map_err(external)?.success(),
            "IME task history contains a failed normal command",
        )
    }
    fn tasks(&self) -> Result<tasks::Tasks> {
        require(
            matches!(self.command, GatewayCommand::TaskList {}),
            "IME task inventory is not an actual list",
        )?;
        self.validate()?;
        tasks::Tasks::parse(self.stdout.as_bytes()).map_err(external)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchRead {
    command: LaunchCommand,
    stdout: String,
    #[serde(deserialize_with = "crate::native_leaf_fixture::closed")]
    receipt: crate::native_package_help::ReadComparison,
}
impl LaunchRead {
    fn actual(command: LaunchCommand, actual: &LaunchCommandResult) -> Result<Self> {
        require(
            actual.output.status.success() && actual.output.stderr.is_empty(),
            "IME receiver launch command failed or returned incomplete diagnostics",
        )?;
        let value = Self {
            command,
            stdout: std::str::from_utf8(&actual.output.stdout)
                .map_err(external)?
                .to_owned(),
            receipt: serde_json::from_value(
                serde_json::to_value(&actual.receipt).map_err(external)?,
            )
            .map_err(external)?,
        };
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> Result<()> {
        self.command.validate()?;
        let p = crate::production_execution_profile::query_inputs::INPUTS[0];
        let profile = PreparationReadExecutionProfile {
            process_selinux: self.command.domain().context(),
            process_apparmor: "droidloom-production-android (enforce)",
            executable_selinux: "u:object_r:droidloom_query_exec:s0",
            executable_bytes: p.bytes,
            executable_sha256: p.sha256,
            guest_uid: 2000,
        };
        self.receipt
            .validate_for(Some(self.stdout.as_bytes()), &profile, QUERY_LIMIT)
            .map_err(external)?;
        require(
            self.receipt.status().map_err(external)?.success(),
            "IME launch child did not retire successfully",
        )
    }
}
struct Launcher<'a, 'b, 'c> {
    fence: &'a Fence<'b, 'c>,
    request: LaunchRequest,
    channel: ApplicationTaskControl,
    key_end: Instant,
    launch_end: Instant,
    reads: Vec<LaunchRead>,
    starts: u32,
}
impl Launcher<'_, '_, '_> {
    fn check(&self, request: &LaunchRequest, end: Instant) -> Result<()> {
        require(
            request == &self.request && end == self.launch_end && Instant::now() < end,
            "IME normal first launch changed its request or 120-second subwindow",
        )?;
        self.fence.light(end)?;
        self.channel
            .revalidate_early(self.fence.owner, self.key_end)
    }
}
impl LaunchEffects for Launcher<'_, '_, '_> {
    fn revalidate(
        &mut self,
        request: &LaunchRequest,
        end: Instant,
    ) -> std::result::Result<(), LaunchError> {
        self.check(request, end)
            .map_err(|e| LaunchError::Control(e.to_string()))
    }
    fn android(
        &mut self,
        command: &AndroidCommand,
        end: Instant,
    ) -> std::result::Result<std::process::Output, LaunchError> {
        let out = (|| {
            self.check(&self.request, end)?;
            require(
                self.channel.commands_allowed() && self.reads.len() < 256,
                "IME launch command outside its real Hello/Register interval",
            )?;
            if matches!(command, AndroidCommand::Start { .. }) {
                require(
                    self.starts == 0,
                    "IME receiver cannot be automatically relaunched",
                )?;
                self.starts = 1;
            }
            let command = LaunchCommand::bind(command, &self.request)?;
            let actual = run_launch_command(self.fence.owner, &command, end)?;
            let row = LaunchRead::actual(command, &actual)?;
            let output = actual.output.clone();
            self.reads.push(row);
            self.check(&self.request, end)?;
            Ok(output)
        })();
        out.map_err(|e: ApplicationError| LaunchError::Control(e.to_string()))
    }
    fn exchange(
        &mut self,
        request: &ControlRequest,
        end: Instant,
    ) -> std::result::Result<ControlResponse, LaunchError> {
        let out = (|| {
            self.check(&self.request, end)?;
            let response = self.channel.exchange_ime_launch_before(
                self.fence.owner,
                request,
                end,
                self.key_end,
            )?;
            self.check(&self.request, end)?;
            Ok(response)
        })();
        out.map_err(|e: ApplicationError| LaunchError::Control(e.to_string()))
    }
    fn wait(&mut self, interval: Duration, end: Instant) -> std::result::Result<(), LaunchError> {
        let out = (|| {
            require(
                interval <= Duration::from_millis(50),
                "IME normal launch polling interval differs",
            )?;
            self.check(&self.request, end)?;
            let until = (Instant::now() + interval).min(end);
            while Instant::now() < until {
                self.fence
                    .owner
                    .progress_inherited_native(end)
                    .map_err(external)?;
                std::thread::sleep(
                    until
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(10)),
                );
            }
            self.check(&self.request, end)
        })();
        out.map_err(|e| LaunchError::Control(e.to_string()))
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    stage: u16,
    state: FixtureStateComparison,
    binding: Option<CommandRead>,
}
impl Frame {
    fn snapshot(&self, helper: &ApplicationInspection) -> Result<Snapshot> {
        let value = self.state.value(Kind::Ime, helper).map_err(external)?;
        let snapshot = Snapshot::parse(&serde_json::to_vec(&value["snapshot"]).map_err(external)?)
            .map_err(external)?;
        let finish = value["finished_elapsed_ns"]
            .as_u64()
            .ok_or_else(|| reject("IME provider finish clock absent"))?;
        require(
            snapshot
                .events
                .last()
                .is_some_and(|e| e.monotonic_ns <= finish),
            "IME callback lies after its actual provider observation",
        )?;
        if let Some(binding) = &self.binding {
            let client = binding.binding(helper.uid)?;
            require(
                client.pid == snapshot.process_id && client.uid == snapshot.uid,
                "IME receiver PID differs from the actual IMMS Binder client",
            )?;
        }
        Ok(snapshot)
    }
}
fn state(fence: &Fence<'_, '_>, end: Instant) -> Result<FixtureStateComparison> {
    fence.light(end)?;
    let actual = factory_query::run(
        fence.owner,
        &ApplicationOperation::NativeFixture {
            value: super::native_fixture::FixtureCommand::State { kind: Kind::Ime },
        },
        end,
    )?;
    let value =
        FixtureStateComparison::from_actual(&actual.output, &actual.receipt).map_err(external)?;
    value
        .value(Kind::Ime, fence.begin.helper())
        .map_err(external)?;
    fence.light(end)?;
    Ok(value)
}
fn poll_state(
    fence: &Fence<'_, '_>,
    previous: &Snapshot,
    stage: u16,
    end: Instant,
    reads: &mut usize,
    predicate: impl Fn(&Snapshot) -> std::result::Result<bool, String>,
) -> Result<FixtureStateComparison> {
    let mut last = previous.clone();
    loop {
        require(
            *reads < MAX_STATE_READS && Instant::now() < end,
            "IME actual callback did not arrive before its finite original window",
        )?;
        *reads += 1;
        let value = state(fence, end)?;
        let body = value
            .value(Kind::Ime, fence.begin.helper())
            .map_err(external)?;
        let next = Snapshot::parse(&serde_json::to_vec(&body["snapshot"]).map_err(external)?)
            .map_err(external)?;
        last.require_extension(&next).map_err(external)?;
        previous.require_extension(&next).map_err(external)?;
        if predicate(&next).map_err(external)? {
            return Ok(value);
        }
        last = next;
        fence
            .owner
            .progress_inherited_native(end)
            .map_err(external)?;
        let _ = stage; // source stage is retained by its completed Frame only.
        std::thread::sleep(
            Duration::from_millis(10).min(end.saturating_duration_since(Instant::now())),
        );
    }
}
fn close_task(
    fence: &Fence<'_, '_>,
    task: u32,
    original: &BTreeSet<u32>,
    end: Instant,
) -> Result<Vec<TaskRead>> {
    fence.full(end)?;
    let before = TaskRead::actual(fence, GatewayCommand::TaskList {}, end)?;
    let tasks = before.tasks()?;
    require(
        tasks.exact_leaf(task, fixed::RECEIVER_PACKAGE)
            && tasks.preserves_other_tasks(original, task),
        "IME cleanup lost its exact newly born freeform receiver task",
    )?;
    let removed = TaskRead::actual(fence, GatewayCommand::TaskRemove { task }, end)?;
    let mut rows = vec![before, removed];
    for _ in 0..6 {
        let after = TaskRead::actual(fence, GatewayCommand::TaskList {}, end)?;
        let tasks = after.tasks()?;
        require(
            tasks.preserves_other_tasks(original, task),
            "IME cleanup changed another pre-existing task",
        )?;
        let absent = tasks.absent(task);
        require(
            absent || tasks.shrinking_leaf(task) || tasks.exact_leaf(task, fixed::RECEIVER_PACKAGE),
            "IME task cleanup observed an unrelated replacement",
        )?;
        rows.push(after);
        if absent {
            fence.full(end)?;
            return Ok(rows);
        }
        fence
            .owner
            .progress_inherited_native(end)
            .map_err(external)?;
    }
    Err(reject(
        "IME normal task removal did not prove exact actual absence",
    ))
}

/// This comparison is emitted only after real callbacks, exact settings
/// restoration and normal task removal. It is not a live lease or app pass.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ImeExerciseComparison {
    schema: String,
    registry: CommandRead,
    settings: SettingsHistory,
    before_tasks: TaskRead,
    launch: Vec<LaunchRead>,
    launched_tasks: TaskRead,
    object: u64,
    task: u32,
    frames: Vec<Frame>,
    native_lifetime: Value,
    cleanup: Vec<TaskRead>,
    comparison_only: bool,
    production_ready: bool,
}
impl ImeExerciseComparison {
    pub(crate) fn validate(&self, helper: &ApplicationInspection) -> Result<()> {
        require(
            self.schema == "droidloom.owned-ime-exercise.v1"
                && self.comparison_only
                && !self.production_ready
                && self.object > 0
                && self.task > 0
                && self.frames.len() == 16,
            "IME complete actual exercise comparison differs",
        )?;
        self.registry.registered()?;
        self.settings.validate()?;
        let before = self.before_tasks.tasks()?;
        require(
            !before.contains_package(fixed::RECEIVER_PACKAGE),
            "IME receiver had a pre-existing task",
        )?;
        let launched = self.launched_tasks.tasks()?;
        require(
            launched.exact_leaf(self.task, fixed::RECEIVER_PACKAGE)
                && launched.preserves_other_tasks(&before.ids, self.task),
            "IME retained post-launch actual task preimage differs",
        )?;
        require(
            !self.launch.is_empty() && self.launch.len() <= 256,
            "IME normal launch history is absent or unbounded",
        )?;
        let request = LaunchRequest {
            package: fixed::RECEIVER_PACKAGE.into(),
            component: Some(fixed::RECEIVER_COMPONENT.into()),
            user: 0,
            resolution: None,
        };
        let start = LaunchCommand::bind(
            &AndroidCommand::Start {
                request: request.clone(),
            },
            &request,
        )?;
        require(
            self.launch.iter().filter(|r| r.command == start).count() == 1,
            "IME did not perform exactly one real plain receiver launch",
        )?;
        for row in &self.launch {
            row.validate()?;
        }
        let first = self.frames[0].snapshot(helper)?;
        require(
            self.frames[0].stage == 0 && self.frames[0].binding.is_some(),
            "IME first actual client binding is absent",
        )?;
        let first_client = self.frames[0]
            .binding
            .as_ref()
            .unwrap()
            .binding(helper.uid)?;
        first
            .require_initial(helper.uid, first_client.pid, self.task as i32)
            .map_err(external)?;
        let mut last = first.clone();
        for (index, step) in fixed::KeyStep::ORDER.into_iter().enumerate() {
            let frame = &self.frames[index + 1];
            require(
                frame.stage == index as u16 + 1 && frame.binding.is_some(),
                "IME fixed key callback/binding order differs",
            )?;
            first_client
                .same_client(&frame.binding.as_ref().unwrap().binding(helper.uid)?)
                .map_err(external)?;
            let next = frame.snapshot(helper)?;
            require(
                receiver::step_complete(&last, &next, step).map_err(external)?,
                "IME text equality did not prove its corresponding real InputConnection operation",
            )?;
            last = next;
        }
        let disconnected = self.frames[14].snapshot(helper)?;
        require(
            self.frames[14].stage == 14
                && self.frames[14].binding.is_none()
                && receiver::connection_closed(&last, &disconnected).map_err(external)?,
            "IME actual InputConnection lifecycle did not close",
        )?;
        let restored = self.frames[15].snapshot(helper)?;
        disconnected
            .require_extension(&restored)
            .map_err(external)?;
        require(
            self.frames[15].stage == 15
                && self.frames[15].binding.is_none()
                && restored.alive
                && restored.editors == disconnected.editors,
            "IME exact settings restoration changed the public editor fixture",
        )?;
        super::task_control::validate_ime_lifetime(
            &self.native_lifetime,
            self.object,
            u64::from(self.task),
            &first.session,
        )?;
        require(
            (3..=8).contains(&self.cleanup.len()),
            "IME cleanup lacks its complete real command history",
        )?;
        let owned = self.cleanup[0].tasks()?;
        require(
            owned.exact_leaf(self.task, fixed::RECEIVER_PACKAGE)
                && owned.preserves_other_tasks(&before.ids, self.task),
            "IME cleanup did not retain the original actual task set",
        )?;
        require(
            self.cleanup[1].command == GatewayCommand::TaskRemove { task: self.task },
            "IME cleanup removed a different task",
        )?;
        self.cleanup[1].validate()?;
        for row in &self.cleanup[2..] {
            let tasks = row.tasks()?;
            require(
                tasks.preserves_other_tasks(&before.ids, self.task),
                "IME cleanup changed an unrelated task",
            )?;
        }
        require(
            self.cleanup.last().unwrap().tasks()?.absent(self.task),
            "IME cleanup did not observe exact actual task absence",
        )
    }
    pub(crate) fn states(&self, helper: &ApplicationInspection) -> Result<Vec<Value>> {
        self.validate(helper)?;
        self.frames
            .iter()
            .map(|f| f.state.value(Kind::Ime, helper).map_err(external))
            .collect()
    }
}

pub(crate) fn execute(
    owner: &EarlyApplicationAuthority<'_>,
    request: &NativeFixtureRequest,
    begin: &NativeFixtureReply,
    material: &NativeLeafFixtureMaterial,
    end: Instant,
) -> Result<ImeExerciseComparison> {
    require(
        request.kind().map_err(external)? == Kind::Ime
            && owner.request_deadline() == Some(end)
            && end
                .checked_duration_since(Instant::now())
                .is_some_and(|v| v <= Duration::from_secs(EXERCISE_SECONDS)),
        "IME exercise requires its original bounded normal receiver lease",
    )?;
    let fence = Fence {
        owner,
        request,
        begin,
        material,
        end,
    };
    fence.full(end)?;
    let registry = ime::observe_registered(owner, end)?;
    let mut settings = SettingsWindow::capture(owner, end)?;
    let mut owned_cleanup: Option<(u32, BTreeSet<u32>)> = None;
    let result = (|| {
        settings.select(owner, end)?;
        fence.full(end)?;
        let before_tasks = TaskRead::actual(&fence, GatewayCommand::TaskList {}, end)?;
        let old_tasks = before_tasks.tasks()?;
        require(
            !old_tasks.contains_package(fixed::RECEIVER_PACKAGE),
            "IME receiver cannot reuse a pre-existing Activity",
        )?;
        let key_end = (Instant::now() + Duration::from_secs(KEY_SECONDS)).min(
            end.checked_sub(Duration::from_secs(CLEANUP_SECONDS))
                .filter(|v| Instant::now() < *v)
                .ok_or_else(|| reject("IME cannot reserve normal setting and task cleanup"))?,
        );
        let launch_end = key_end.min(Instant::now() + LAUNCH_LIMIT);
        let launch_request = LaunchRequest {
            package: fixed::RECEIVER_PACKAGE.into(),
            component: Some(fixed::RECEIVER_COMPONENT.into()),
            user: 0,
            resolution: None,
        };
        let channel = super::task_control::connect_early(owner, fixed::RECEIVER_PACKAGE, key_end)?;
        let mut launcher = Launcher {
            fence: &fence,
            request: launch_request.clone(),
            channel,
            key_end,
            launch_end,
            reads: Vec::new(),
            starts: 0,
        };
        let binding =
            launch_prepared(&mut launcher, &launch_request, launch_end).map_err(external)?;
        require(
            binding.android_display == 0 && binding.task > 0 && binding.task <= i32::MAX as u64,
            "IME normal native task binding differs",
        )?;
        launcher.channel.complete()?;
        fence.full(key_end)?;
        let task = binding.task as u32;
        let owned = TaskRead::actual(&fence, GatewayCommand::TaskList {}, key_end)?;
        let owned_table = owned.tasks()?;
        require(
            owned_table.exact_leaf(task, fixed::RECEIVER_PACKAGE)
                && owned_table.preserves_other_tasks(&old_tasks.ids, task),
            "IME normal launch changed another task or reused a prior task",
        )?;
        owned_cleanup = Some((task, old_tasks.ids.clone()));
        let client = ime::await_binding(
            owner,
            begin.helper().uid,
            (Instant::now() + Duration::from_secs(60)).min(key_end),
            end,
        )?;
        let first_state = state(&fence, key_end)?;
        let mut frames = vec![Frame {
            stage: 0,
            state: first_state,
            binding: Some(client.record()?),
        }];
        let first = frames[0].snapshot(begin.helper())?;
        first
            .require_initial(begin.helper().uid, client.pid(), task as i32)
            .map_err(external)?;
        let mut keys = super::task_control::ImeTask::begin(
            launcher.channel,
            owner,
            &first,
            begin.helper(),
            &client,
            key_end,
        )?;
        let mut previous = first.clone();
        let mut state_reads = 1;
        for (index, step) in fixed::KeyStep::ORDER.into_iter().enumerate() {
            fence.light(key_end)?;
            let before_client = ime::observe_binding(owner, begin.helper().uid, end)?;
            client.same_client(&before_client)?;
            keys.next(owner, step, key_end)?;
            let step_end = key_end.min(Instant::now() + Duration::from_secs(STEP_SECONDS));
            let read = poll_state(
                &fence,
                &previous,
                index as u16 + 1,
                step_end,
                &mut state_reads,
                |next| receiver::step_complete(&previous, next, step),
            )?;
            let after_client = ime::observe_binding(owner, begin.helper().uid, end)?;
            client.same_client(&after_client)?;
            let frame = Frame {
                stage: index as u16 + 1,
                state: read,
                binding: Some(after_client.record()?),
            };
            previous = frame.snapshot(begin.helper())?;
            frames.push(frame);
            fence.light(key_end)?;
        }
        let native_lifetime = keys.finish(owner, key_end)?;
        fence.full(end)?;
        settings.disconnect(owner, end)?;
        let closed = poll_state(
            &fence,
            &previous,
            14,
            (Instant::now() + Duration::from_secs(60)).min(end),
            &mut state_reads,
            |next| receiver::connection_closed(&previous, next),
        )?;
        let closed_frame = Frame {
            stage: 14,
            state: closed,
            binding: None,
        };
        let closed_snapshot = closed_frame.snapshot(begin.helper())?;
        frames.push(closed_frame);
        settings.restore(owner, end)?;
        fence.full(end)?;
        let restored = Frame {
            stage: 15,
            state: state(&fence, end)?,
            binding: None,
        };
        let restored_snapshot = restored.snapshot(begin.helper())?;
        closed_snapshot
            .require_extension(&restored_snapshot)
            .map_err(external)?;
        require(
            restored_snapshot.editors == closed_snapshot.editors,
            "IME restoration changed its public fixture text",
        )?;
        frames.push(restored);
        let cleanup = close_task(&fence, task, &old_tasks.ids, end)?;
        owned_cleanup = None;
        let value = ImeExerciseComparison {
            schema: "droidloom.owned-ime-exercise.v1".into(),
            registry,
            settings: settings.finish()?,
            before_tasks,
            launch: launcher.reads,
            launched_tasks: owned,
            object: binding.object,
            task,
            frames,
            native_lifetime,
            cleanup,
            comparison_only: true,
            production_ready: false,
        };
        value.validate(begin.helper())?;
        fence.full(end)?;
        Ok(value)
    })();
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            // Preserve uncertainty. Only still-live Main/source/PM custody and
            // exact known setting state authorize bounded failure restoration.
            if matches!(error, ApplicationError::RetirementUnproven) {
                return Err(error);
            }
            let mut failures = Vec::new();
            if let Err(e) = fence.full(end) {
                failures.push(e.to_string());
            } else {
                if let Err(e) = settings.abort_restore(owner, end) {
                    failures.push(e.to_string());
                }
                if let Some((task, before)) = owned_cleanup {
                    if let Err(e) = close_task(&fence, task, &before, end) {
                        failures.push(e.to_string());
                    }
                }
            }
            if failures.is_empty() {
                Err(error)
            } else {
                Err(reject(format!(
                    "{error}; bounded owned IME cleanup also failed: {}",
                    failures.join("; ")
                )))
            }
        }
    }
}
