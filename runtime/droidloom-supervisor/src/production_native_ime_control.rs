//! Closed input-method service operations for the original kernel-first owner.
//! Restoration values are comparisons captured by that owner; the private
//! worker enum is never accepted by a public control client.
use super::*;
use crate::production_selection::early_generation::EarlyApplicationAuthority;
use std::time::{Duration, Instant};

pub(super) const LIMIT: Duration = Duration::from_secs(20);
pub(super) const OUTPUT: usize = 262_144;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Setting {
    Enabled,
    Default,
    Subtype,
    ShowWithHardware,
}
impl Setting {
    pub(super) const ALL: [Self; 4] = [
        Self::Enabled,
        Self::Default,
        Self::Subtype,
        Self::ShowWithHardware,
    ];
    const fn name(self) -> &'static str {
        match self {
            Self::Enabled => "enabled_input_methods",
            Self::Default => "default_input_method",
            Self::Subtype => "selected_input_method_subtype",
            Self::ShowWithHardware => "show_ime_with_hard_keyboard",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "presence",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(super) enum SettingValue {
    Absent,
    Text(String),
}
fn component(value: &str) -> Result<()> {
    require(value.len() <= 1024, "IME component is unbounded")?;
    crate::control::validate_component(value).map_err(external)
}
fn integer(value: &str) -> bool {
    value.parse::<i32>().is_ok_and(|n| n.to_string() == value)
}
impl SettingValue {
    pub(super) fn from_output(setting: Setting, raw: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(raw)
            .map_err(external)?
            .strip_suffix('\n')
            .ok_or_else(|| reject("IME setting read has no exact complete line"))?;
        require(
            !text.contains(['\n', '\r', '\0']),
            "IME setting read is multiline or malformed",
        )?;
        let value = if text == "null" {
            Self::Absent
        } else {
            Self::Text(text.into())
        };
        value.validate(setting)?;
        Ok(value)
    }
    fn validate(&self, setting: Setting) -> Result<()> {
        let Self::Text(text) = self else {
            return Ok(());
        };
        require(
            text.len() <= 32_768 && !text.contains(['\n', '\r', '\0']),
            "IME setting is unbounded or contains control bytes",
        )?;
        // Android distinguishes a present empty setting from a missing row.
        // Retain that exact preimage; only the same live owner can restore it.
        if text.is_empty() {
            return Ok(());
        }
        match setting {
            Setting::Default => component(text),
            Setting::Subtype => require(
                integer(text),
                "IME subtype is not a canonical signed integer",
            ),
            Setting::ShowWithHardware => require(
                matches!(text.as_str(), "0" | "1"),
                "IME hardware visibility is not a boolean setting",
            ),
            Setting::Enabled => {
                require(
                    !text.is_empty(),
                    "IME enabled row must be absent or contain actual components",
                )?;
                let mut seen = std::collections::BTreeSet::new();
                for item in text.split(':') {
                    let mut fields = item.split(';');
                    let name = fields.next().unwrap_or("");
                    component(name)?;
                    require(
                        seen.insert(name) && seen.len() <= 128,
                        "IME enabled list has duplicates or exceeds its source bound",
                    )?;
                    let mut subtypes = std::collections::BTreeSet::new();
                    for subtype in fields {
                        require(
                            integer(subtype) && subtypes.insert(subtype) && subtypes.len() <= 128,
                            "IME enabled subtype list is noncanonical or repeated",
                        )?;
                    }
                }
                Ok(())
            }
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "ime", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Command {
    List {},
    ReadSetting {
        setting: Setting,
    },
    EnableSelected {},
    SelectSelected {},
    DisableSelected {},
    ShowWithHardware {},
    RestoreSetting {
        setting: Setting,
        value: SettingValue,
    },
    Binding {},
}
impl Command {
    pub(super) fn validate(&self) -> Result<()> {
        match self {
            Self::RestoreSetting { setting, value } => value.validate(*setting),
            _ => Ok(()),
        }
    }
    pub(super) fn binary(&self) -> &'static CStr {
        if matches!(self, Self::Binding {}) {
            c"dumpsys"
        } else {
            c"cmd"
        }
    }
    pub(super) fn arguments(&self) -> Result<Vec<CString>> {
        self.validate()?;
        let values: Vec<String> = match self {
            Self::List {} => [
                "/system/bin/cmd",
                "input_method",
                "ime",
                "list",
                "-a",
                "-s",
                "--user",
                "0",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            Self::Binding {} => [
                "/system/bin/dumpsys",
                "--priority",
                "CRITICAL",
                "input_method",
                "--user",
                "0",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            Self::ReadSetting { setting } => [
                "/system/bin/cmd",
                "settings",
                "--user",
                "0",
                "get",
                "secure",
                setting.name(),
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            Self::EnableSelected {} | Self::SelectSelected {} | Self::DisableSelected {} => {
                let verb = match self {
                    Self::EnableSelected {} => "enable",
                    Self::SelectSelected {} => "set",
                    _ => "disable",
                };
                [
                    "/system/bin/cmd",
                    "input_method",
                    "ime",
                    verb,
                    "--user",
                    "0",
                    crate::native_ime_contract::IME_ID,
                ]
                .into_iter()
                .map(str::to_owned)
                .collect()
            }
            Self::ShowWithHardware {} => [
                "/system/bin/cmd",
                "settings",
                "--user",
                "0",
                "put",
                "secure",
                Setting::ShowWithHardware.name(),
                "1",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            Self::RestoreSetting { setting, value } => {
                let mut v = [
                    "/system/bin/cmd",
                    "settings",
                    "--user",
                    "0",
                    if matches!(value, SettingValue::Absent) {
                        "delete"
                    } else {
                        "put"
                    },
                    "secure",
                    setting.name(),
                ]
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>();
                if let SettingValue::Text(text) = value {
                    v.push(text.clone());
                }
                v
            }
        };
        values
            .into_iter()
            .map(|v| CString::new(v).map_err(external))
            .collect()
    }
}

/// Opaque output of the actual normal factory. No deserializer, success flag
/// or external command output can create this observation.
pub(super) struct Observation {
    command: Command,
    actual: LaunchCommandResult,
}
impl Observation {
    pub(super) fn output(&self) -> &[u8] {
        &self.actual.output.stdout
    }
    pub(super) fn comparison(&self) -> Result<serde_json::Value> {
        Ok(
            serde_json::json!({"command":self.command,"stdout_bytes":self.actual.output.stdout.len(),
            "stdout_sha256":crate::native_leaf_fixture::hash(&self.actual.output.stdout),
            "stdout":std::str::from_utf8(&self.actual.output.stdout).map_err(external)?,
            "receipt":self.actual.receipt,"comparison_only":true}),
        )
    }
}
pub(super) fn run(
    owner: &EarlyApplicationAuthority<'_>,
    command: Command,
    end: Instant,
) -> Result<Observation> {
    command.validate()?;
    require(
        owner.request_deadline() == Some(end) && Instant::now() < end,
        "IME command must borrow its actual owner's original admitted deadline",
    )?;
    owner
        .check_request_deadline()
        .map_err(observation_authority_error)?;
    let result = factory_query::run(
        owner,
        &ApplicationOperation::NativeIme {
            value: command.clone(),
        },
        end,
    );
    let after = owner
        .check_request_deadline()
        .map_err(observation_authority_error);
    if matches!(&result, Err(ApplicationError::RetirementUnproven))
        || matches!(&after, Err(ApplicationError::RetirementUnproven))
    {
        return Err(ApplicationError::RetirementUnproven);
    }
    let actual = result?;
    after?;
    require(
        actual.output.status.success()
            && actual.output.stderr.is_empty()
            && actual.output.stdout.len() <= OUTPUT
            && actual.operation_deadline <= end
            && actual.receipt.cgroup_removed,
        "IME normal factory command failed or its output/retirement is incomplete",
    )?;
    Ok(Observation { command, actual })
}

/// A current client observed by the actual system service through the normal
/// factory. No decoded comparison, caller PID or receiver-provided PID can
/// construct this token.
pub(super) struct BoundClient {
    facts: crate::native_ime_binding::Binding,
    actual: Observation,
}
impl BoundClient {
    pub(super) fn record(&self) -> Result<CommandRead> {
        CommandRead::from_actual(&self.actual)
    }
    pub(super) fn pid(&self) -> u32 {
        self.facts.pid
    }
    pub(super) fn uid(&self) -> u32 {
        self.facts.uid
    }
    pub(super) fn same_client(&self, next: &Self) -> Result<()> {
        self.facts.same_client(&next.facts).map_err(external)
    }
    pub(super) fn comparison(&self) -> Result<serde_json::Value> {
        Ok(serde_json::json!({"facts":self.facts,"actual":self.actual.comparison()?}))
    }
}
pub(super) fn observe_registered(
    owner: &EarlyApplicationAuthority<'_>,
    end: Instant,
) -> Result<CommandRead> {
    let actual = run(owner, Command::List {}, end)?;
    let value = CommandRead::from_actual(&actual)?;
    value.registered()?;
    Ok(value)
}
pub(super) fn observe_binding(
    owner: &EarlyApplicationAuthority<'_>,
    uid: u32,
    end: Instant,
) -> Result<BoundClient> {
    let actual = run(owner, Command::Binding {}, end)?;
    let facts =
        crate::native_ime_binding::Binding::parse(actual.output(), uid).map_err(external)?;
    Ok(BoundClient { facts, actual })
}

/// Read-only startup polling remains inside a fixed subwindow. Every attempt
/// is a normally retired CRITICAL dump; only its actual bound client creates
/// the opaque token. No key or state-changing command is retried.
pub(super) fn await_binding(
    owner: &EarlyApplicationAuthority<'_>,
    uid: u32,
    until: Instant,
    end: Instant,
) -> Result<BoundClient> {
    require(
        until <= end,
        "IME client startup poll extended the original end",
    )?;
    for _ in 0..16 {
        require(
            Instant::now() < until,
            "IME service did not bind before its original startup subwindow",
        )?;
        let actual = run(owner, Command::Binding {}, end)?;
        require(
            Instant::now() < until,
            "IME service read exceeded its original startup subwindow",
        )?;
        if let Ok(facts) = crate::native_ime_binding::Binding::parse(actual.output(), uid) {
            return Ok(BoundClient { facts, actual });
        }
        owner.progress_inherited_native(end).map_err(external)?;
        std::thread::sleep(
            Duration::from_millis(50).min(until.saturating_duration_since(Instant::now())),
        );
    }
    Err(reject(
        "IME actual service client remained unbound in the finite startup poll",
    ))
}

/// A comparison of one actually retired private command. Decoding it never
/// creates Observation, BoundClient or SettingsWindow.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CommandRead {
    command: Command,
    stdout: String,
    #[serde(deserialize_with = "crate::native_leaf_fixture::closed")]
    receipt: crate::native_package_help::ReadComparison,
}
impl CommandRead {
    pub(super) fn binding(&self, uid: u32) -> Result<crate::native_ime_binding::Binding> {
        self.validate()?;
        require(
            matches!(self.command, Command::Binding {}),
            "IME client proof uses another service command",
        )?;
        crate::native_ime_binding::Binding::parse(self.stdout.as_bytes(), uid).map_err(external)
    }
    pub(super) fn registered(&self) -> Result<()> {
        self.validate()?;
        require(
            matches!(self.command, Command::List {}),
            "IME registry proof uses another service command",
        )?;
        let text = self.stdout.as_str();
        require(text.ends_with('\n'), "IME registry output is truncated")?;
        let mut seen = std::collections::BTreeSet::new();
        for line in text.lines() {
            component(line)?;
            require(
                seen.insert(line) && seen.len() <= 256,
                "IME registry has repeated or excessive components",
            )?;
        }
        require(
            seen.contains(crate::native_ime_contract::IME_ID),
            "the actual IMMS registry lacks the canonical selected IME ID",
        )
    }
    fn from_actual(value: &Observation) -> Result<Self> {
        let read = Self {
            command: value.command.clone(),
            stdout: std::str::from_utf8(&value.actual.output.stdout)
                .map_err(external)?
                .to_owned(),
            receipt: serde_json::from_value(
                serde_json::to_value(&value.actual.receipt).map_err(external)?,
            )
            .map_err(external)?,
        };
        read.validate()?;
        Ok(read)
    }
    pub(super) fn validate(&self) -> Result<()> {
        self.command.validate()?;
        let input = if matches!(self.command, Command::Binding {}) {
            crate::production_execution_profile::query_inputs::NATIVE_UI_INPUTS[1]
        } else {
            crate::production_execution_profile::query_inputs::INPUTS[0]
        };
        let profile = PreparationReadExecutionProfile {
            process_selinux: OperationDomain::ImeControl.context(),
            process_apparmor: "droidloom-production-android (enforce)",
            executable_selinux: "u:object_r:droidloom_query_exec:s0",
            executable_bytes: input.bytes,
            executable_sha256: input.sha256,
            guest_uid: 2000,
        };
        require(
            self.stdout.len() <= OUTPUT,
            "IME command comparison exceeds its source bound",
        )?;
        self.receipt
            .validate_for(Some(self.stdout.as_bytes()), &profile, LIMIT)
            .map_err(external)?;
        require(
            self.receipt.status().map_err(external)?.success(),
            "IME command comparison did not actually retire successfully",
        )
    }
}
fn values(
    owner: &EarlyApplicationAuthority<'_>,
    records: &mut Vec<CommandRead>,
    end: Instant,
) -> Result<[SettingValue; 4]> {
    let mut out = Vec::new();
    for setting in Setting::ALL {
        let actual = run(owner, Command::ReadSetting { setting }, end)?;
        out.push(SettingValue::from_output(setting, actual.output())?);
        records.push(CommandRead::from_actual(&actual)?);
    }
    out.try_into()
        .map_err(|_| reject("IME settings fixed source roster differs"))
}
fn methods(value: &SettingValue) -> Vec<&str> {
    match value {
        SettingValue::Absent => Vec::new(),
        SettingValue::Text(s) if s.is_empty() => Vec::new(),
        SettingValue::Text(s) => s
            .split(':')
            .map(|s| s.split(';').next().unwrap_or(""))
            .collect(),
    }
}
fn enabled_with(value: &SettingValue, enabled: bool) -> SettingValue {
    let id = crate::native_ime_contract::IME_ID;
    let raw = match value {
        SettingValue::Absent => "",
        SettingValue::Text(s) => s,
    };
    let mut rows = raw
        .split(':')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if enabled {
        if !rows.iter().any(|s| s.split(';').next() == Some(id)) {
            rows.push(id.into());
        }
    } else {
        rows.retain(|s| s.split(';').next() != Some(id));
    }
    SettingValue::Text(rows.join(":"))
}
#[derive(Clone, Copy)]
enum Change {
    Enable,
    Select,
    Show,
    Disconnect,
    Restore(Setting),
}
fn transition(
    before: &[SettingValue; 4],
    after: &[SettingValue; 4],
    original: &[SettingValue; 4],
    change: Change,
) -> Result<()> {
    let id = SettingValue::Text(crate::native_ime_contract::IME_ID.into());
    let subtype_ok = |v: &SettingValue| {
        *v == SettingValue::Text("-1".into()) || v == &before[2] || v == &original[2]
    };
    match change {
        Change::Enable => require(
            after[0] == enabled_with(&before[0], true)
                && after[3] == before[3]
                && (after[1..3] == before[1..3]
                    || (methods(&before[0]).is_empty()
                        && (before[1] == SettingValue::Absent
                            || before[1] == SettingValue::Text(String::new()))
                        && after[1] == id
                        && subtype_ok(&after[2]))),
            "IME enable changed unrelated secure settings",
        )?,
        Change::Select => require(
            after[0] == before[0]
                && after[1] == id
                && subtype_ok(&after[2])
                && after[3] == before[3],
            "IME selection did not select the actual fixed service or changed another setting",
        )?,
        Change::Show => require(
            after[..3] == before[..3] && after[3] == SettingValue::Text("1".into()),
            "IME hardware visibility changed unrelated secure settings",
        )?,
        Change::Disconnect => {
            require(
                after[0] == enabled_with(&before[0], false)
                    && after[3] == before[3]
                    && subtype_ok(&after[2]),
                "IME disable did not remove only the selected service",
            )?;
            let allowed = methods(&after[0]);
            require(
                match &after[1] {
                    SettingValue::Absent => allowed.is_empty(),
                    SettingValue::Text(s) => {
                        s.is_empty() && allowed.is_empty() || allowed.contains(&s.as_str())
                    }
                },
                "IME disable selected an unrelated replacement service",
            )?;
        }
        Change::Restore(setting) => {
            let index = Setting::ALL
                .iter()
                .position(|x| *x == setting)
                .ok_or_else(|| reject("unknown restoration key"))?;
            require(
                after[index] == original[index],
                "IME restoration failed to reproduce the exact original setting presence/value",
            )?;
            for i in 0..4 {
                if i == index {
                    continue;
                }
                let expected = after[i] == before[i];
                let indirect = setting == Setting::Enabled
                    && ((i == 1
                        && match &after[1] {
                            SettingValue::Absent => methods(&after[0]).is_empty(),
                            SettingValue::Text(s) => {
                                s.is_empty() && methods(&after[0]).is_empty()
                                    || methods(&after[0]).contains(&s.as_str())
                            }
                        })
                        || (i == 2 && subtype_ok(&after[2])));
                let subtype = setting == Setting::Default && i == 2 && subtype_ok(&after[2]);
                require(
                    expected || indirect || subtype,
                    "IME restoration observed an unrelated secure-setting change",
                )?;
            }
        }
    }
    Ok(())
}

/// The original values are captured twice from the actual factory. This is a
/// live source-owned transaction, never a saved-map or caller-value constructor.
pub(super) struct SettingsWindow {
    original: [SettingValue; 4],
    current: [SettingValue; 4],
    records: Vec<CommandRead>,
    selected: bool,
    disconnected: bool,
    restored: bool,
    failed: bool,
}
impl SettingsWindow {
    pub(super) fn capture(owner: &EarlyApplicationAuthority<'_>, end: Instant) -> Result<Self> {
        let mut records = Vec::new();
        let original = values(owner, &mut records, end)?;
        let current = values(owner, &mut records, end)?;
        require(
            original == current,
            "IME original setting preimage changed before any owned mutation",
        )?;
        Ok(Self {
            original,
            current,
            records,
            selected: false,
            disconnected: false,
            restored: false,
            failed: false,
        })
    }
    fn change(
        &mut self,
        owner: &EarlyApplicationAuthority<'_>,
        command: Command,
        kind: Change,
        end: Instant,
    ) -> Result<()> {
        require(
            !self.failed && !self.restored && self.records.len() < 96,
            "IME settings transaction is terminal or exceeds its fixed record bound",
        )?;
        // Mark uncertainty before executing a mutation; only real successful
        // retirement and the exact post-read may return this lease to live.
        self.failed = true;
        let actual = run(owner, command, end)?;
        self.records.push(CommandRead::from_actual(&actual)?);
        let after = values(owner, &mut self.records, end)?;
        transition(&self.current, &after, &self.original, kind)?;
        self.current = after;
        self.failed = false;
        Ok(())
    }
    pub(super) fn select(
        &mut self,
        owner: &EarlyApplicationAuthority<'_>,
        end: Instant,
    ) -> Result<()> {
        require(
            !self.selected && !self.disconnected,
            "IME selected service cannot be enabled twice",
        )?;
        self.change(owner, Command::EnableSelected {}, Change::Enable, end)?;
        self.change(owner, Command::SelectSelected {}, Change::Select, end)?;
        self.change(owner, Command::ShowWithHardware {}, Change::Show, end)?;
        self.selected = true;
        Ok(())
    }
    pub(super) fn disconnect(
        &mut self,
        owner: &EarlyApplicationAuthority<'_>,
        end: Instant,
    ) -> Result<()> {
        require(
            self.selected && !self.disconnected && !self.failed,
            "IME disconnect lacks its original selected service interval",
        )?;
        self.failed = true;
        let now = values(owner, &mut self.records, end)?;
        require(
            now == self.current,
            "IME setting changed outside the retained owned key interval",
        )?;
        self.failed = false;
        self.change(owner, Command::DisableSelected {}, Change::Disconnect, end)?;
        self.disconnected = true;
        Ok(())
    }
    pub(super) fn restore(
        &mut self,
        owner: &EarlyApplicationAuthority<'_>,
        end: Instant,
    ) -> Result<()> {
        require(
            self.selected && self.disconnected && !self.failed && !self.restored,
            "IME restore lacks its actual disconnect and known setting state",
        )?;
        for setting in [
            Setting::Enabled,
            Setting::Default,
            Setting::Subtype,
            Setting::ShowWithHardware,
        ] {
            let index = Setting::ALL.iter().position(|s| *s == setting).unwrap();
            self.change(
                owner,
                Command::RestoreSetting {
                    setting,
                    value: self.original[index].clone(),
                },
                Change::Restore(setting),
                end,
            )?;
        }
        require(
            self.current == self.original,
            "IME final settings differ from the complete original preimage",
        )?;
        self.restored = true;
        Ok(())
    }
    /// A failed business effect may restore only the exact still-known current
    /// values. Uncertain mutation retirement or a foreign setting prevents any
    /// further write; cleanup never clears the original operation failure.
    pub(super) fn abort_restore(
        &mut self,
        owner: &EarlyApplicationAuthority<'_>,
        end: Instant,
    ) -> Result<()> {
        require(
            !self.failed,
            "IME cleanup refuses an uncertain setting mutation",
        )?;
        if self.restored {
            return Ok(());
        }
        self.failed = true;
        let actual = values(owner, &mut self.records, end)?;
        require(
            actual == self.current,
            "IME cleanup refuses a foreign current setting preimage",
        )?;
        self.failed = false;
        for setting in Setting::ALL {
            let index = Setting::ALL.iter().position(|s| *s == setting).unwrap();
            self.change(
                owner,
                Command::RestoreSetting {
                    setting,
                    value: self.original[index].clone(),
                },
                Change::Restore(setting),
                end,
            )?;
        }
        require(
            self.current == self.original,
            "IME failure cleanup did not restore the original four settings",
        )?;
        self.restored = true;
        Ok(())
    }
    pub(super) fn finish(&self) -> Result<SettingsHistory> {
        require(
            self.selected && self.disconnected && self.restored && !self.failed,
            "IME settings lifetime has not restored all original values",
        )?;
        let history = SettingsHistory {
            original: self.original.clone(),
            records: serde_json::from_value(serde_json::to_value(&self.records).map_err(external)?)
                .map_err(external)?,
        };
        history.validate()?;
        Ok(history)
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SettingsHistory {
    original: [SettingValue; 4],
    records: Vec<CommandRead>,
}
impl SettingsHistory {
    pub(super) fn validate(&self) -> Result<()> {
        require(
            self.records.len() == 52,
            "IME complete settings/retirement history has missing or extra commands",
        )?;
        for row in &self.records {
            row.validate()?;
        }
        let mut rows = self.records.iter();
        fn read(rows: &mut std::slice::Iter<'_, CommandRead>) -> Result<[SettingValue; 4]> {
            let mut out = Vec::new();
            for setting in Setting::ALL {
                let row = rows
                    .next()
                    .ok_or_else(|| reject("IME setting history is truncated"))?;
                require(
                    row.command == Command::ReadSetting { setting },
                    "IME setting read order changed",
                )?;
                out.push(SettingValue::from_output(setting, row.stdout.as_bytes())?);
            }
            out.try_into()
                .map_err(|_| reject("IME setting count changed"))
        }
        let original = read(&mut rows)?;
        require(
            original == self.original,
            "IME saved preimage differs from actual setting reads",
        )?;
        let mut current = read(&mut rows)?;
        require(
            current == original,
            "IME actual two original snapshots differ",
        )?;
        for (command, change) in [
            (Command::EnableSelected {}, Change::Enable),
            (Command::SelectSelected {}, Change::Select),
            (Command::ShowWithHardware {}, Change::Show),
            (Command::DisableSelected {}, Change::Disconnect),
            (
                Command::RestoreSetting {
                    setting: Setting::Enabled,
                    value: original[0].clone(),
                },
                Change::Restore(Setting::Enabled),
            ),
            (
                Command::RestoreSetting {
                    setting: Setting::Default,
                    value: original[1].clone(),
                },
                Change::Restore(Setting::Default),
            ),
            (
                Command::RestoreSetting {
                    setting: Setting::Subtype,
                    value: original[2].clone(),
                },
                Change::Restore(Setting::Subtype),
            ),
            (
                Command::RestoreSetting {
                    setting: Setting::ShowWithHardware,
                    value: original[3].clone(),
                },
                Change::Restore(Setting::ShowWithHardware),
            ),
        ] {
            if matches!(change, Change::Disconnect) {
                require(
                    read(&mut rows)? == current,
                    "IME pre-disconnect setting guard differs",
                )?;
            }
            let actual = rows
                .next()
                .ok_or_else(|| reject("IME mutation retirement is absent"))?;
            require(
                actual.command == command,
                "IME source mutation/restoration sequence differs",
            )?;
            let after = read(&mut rows)?;
            transition(&current, &after, &original, change)?;
            current = after;
        }
        require(
            rows.next().is_none() && current == original,
            "IME setting history did not restore exact original values",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn argv(command: Command) -> Vec<String> {
        command
            .arguments()
            .unwrap()
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect()
    }
    #[test]
    fn ime_control_has_only_the_fixed_services_selected_component_and_four_restore_keys() {
        assert_eq!(
            argv(Command::Binding {}),
            [
                "/system/bin/dumpsys",
                "--priority",
                "CRITICAL",
                "input_method",
                "--user",
                "0"
            ]
        );
        for command in [
            Command::EnableSelected {},
            Command::SelectSelected {},
            Command::DisableSelected {},
        ] {
            let a = argv(command);
            assert_eq!(&a[..3], ["/system/bin/cmd", "input_method", "ime"]);
            assert_eq!(&a[4..], ["--user", "0", crate::native_ime_contract::IME_ID]);
        }
        for setting in Setting::ALL {
            let a = argv(Command::ReadSetting { setting });
            assert_eq!(
                &a[..6],
                [
                    "/system/bin/cmd",
                    "settings",
                    "--user",
                    "0",
                    "get",
                    "secure"
                ]
            );
            assert_eq!(a[6], setting.name());
            let a = argv(Command::RestoreSetting {
                setting,
                value: SettingValue::Absent,
            });
            assert_eq!(
                &a[..6],
                [
                    "/system/bin/cmd",
                    "settings",
                    "--user",
                    "0",
                    "delete",
                    "secure"
                ]
            );
        }
        let operation = ApplicationOperation::NativeIme {
            value: Command::Binding {},
        };
        assert_eq!(operation.domain(), OperationDomain::ImeControl);
        assert_eq!(operation.domain().guest_uid(), 2000);
        assert_eq!(operation.domain().context(), "u:r:droidloom_ime_control:s0");
        assert!(
            !operation.uses_app_process()
                && !operation.needs_content_jar()
                && !operation.needs_am_jar()
        );
        assert_eq!(operation.execution_limit(), LIMIT);
        assert_eq!(operation.descriptor_count(), 15);
        assert_eq!(operation.output_limit(), OUTPUT);
    }
    #[test]
    fn ime_control_restoration_cannot_select_foreign_settings_user_service_path_or_argv() {
        for raw in [
            r#"{"ime":"binding","service":"activity"}"#,
            r#"{"ime":"enable_selected","component":"foreign.com.example/.Ime"}"#,
            r#"{"ime":"read_setting","setting":"android_id"}"#,
            r#"{"ime":"read_setting","setting":"default","user":1}"#,
            r#"{"ime":"restore_setting","setting":"default","value":{"presence":"text","value":"com.example/.Ime"},"argv":["sh"]}"#,
        ] {
            assert!(serde_json::from_str::<Command>(raw).is_err());
        }
        for (setting, value) in [
            (Setting::Default, "com.example/.Ime\nforeign"),
            (Setting::Default, "../app/.Ime"),
            (Setting::Enabled, "com.example/.Ime:com.example/.Ime"),
            (Setting::Enabled, "com.example/.Ime;1;1"),
            (Setting::Enabled, "com.example/.Ime;01"),
            (Setting::Subtype, "+1"),
            (Setting::ShowWithHardware, "true"),
        ] {
            assert!(Command::RestoreSetting {
                setting,
                value: SettingValue::Text(value.into())
            }
            .validate()
            .is_err());
        }
        assert_eq!(
            SettingValue::from_output(Setting::Default, b"null\n").unwrap(),
            SettingValue::Absent
        );
        for setting in Setting::ALL {
            let empty = SettingValue::from_output(setting, b"\n").unwrap();
            assert_eq!(empty, SettingValue::Text(String::new()));
            let args = argv(Command::RestoreSetting {
                setting,
                value: empty,
            });
            assert_eq!(args[4], "put");
            assert_eq!(args.last().unwrap(), "");
            assert_ne!(
                SettingValue::from_output(setting, b"null\n").unwrap(),
                SettingValue::Text(String::new())
            );
        }
        assert!(SettingValue::from_output(Setting::Default, b"null").is_err());
        assert!(SettingValue::from_output(Setting::Default, b"null\nnull\n").is_err());
        assert!(SettingValue::from_output(Setting::Default, b"com.example/.Ime\n").is_ok());
    }

    fn text(s: &str) -> SettingValue {
        SettingValue::Text(s.into())
    }
    #[test]
    fn ime_settings_transitions_preserve_all_foreign_methods_and_exact_absent_empty_values() {
        let prior = [
            text("com.example/.Old;1;2"),
            text("com.example/.Old"),
            text("1"),
            SettingValue::Absent,
        ];
        let mut enabled = prior.clone();
        enabled[0] = enabled_with(&prior[0], true);
        transition(&prior, &enabled, &prior, Change::Enable).unwrap();
        assert!(
            matches!(&enabled[0],SettingValue::Text(v) if v.starts_with("com.example/.Old;1;2:"))
        );
        for key in 1..4 {
            let mut other = enabled.clone();
            other[key] = text("foreign");
            assert!(transition(&prior, &other, &prior, Change::Enable).is_err());
        }
        let mut selected = enabled.clone();
        selected[1] = text(crate::native_ime_contract::IME_ID);
        selected[2] = text("-1");
        transition(&enabled, &selected, &prior, Change::Select).unwrap();
        let mut shown = selected.clone();
        shown[3] = text("1");
        transition(&selected, &shown, &prior, Change::Show).unwrap();
        let mut detached = shown.clone();
        detached[0] = enabled_with(&shown[0], false);
        detached[1] = prior[1].clone();
        transition(&shown, &detached, &prior, Change::Disconnect).unwrap();
        let mut foreign = detached.clone();
        foreign[1] = text("com.foreign/.Ime");
        assert!(transition(&shown, &foreign, &prior, Change::Disconnect).is_err());
        foreign = detached.clone();
        foreign[0] = SettingValue::Absent;
        assert!(transition(&shown, &foreign, &prior, Change::Disconnect).is_err());
        let mut current = detached;
        for setting in Setting::ALL {
            let index = Setting::ALL.iter().position(|s| *s == setting).unwrap();
            let mut restored = current.clone();
            restored[index] = prior[index].clone();
            transition(&current, &restored, &prior, Change::Restore(setting)).unwrap();
            current = restored;
        }
        assert_eq!(current, prior);
        let mut empty = current.clone();
        empty[3] = text("");
        assert!(transition(
            &current,
            &empty,
            &prior,
            Change::Restore(Setting::ShowWithHardware)
        )
        .is_err());
    }
    #[test]
    fn ime_enable_empty_original_roster_allows_only_android_selecting_the_new_fixed_service() {
        let original = [
            SettingValue::Absent,
            SettingValue::Absent,
            SettingValue::Absent,
            text(""),
        ];
        let mut after = original.clone();
        after[0] = enabled_with(&original[0], true);
        after[1] = text(crate::native_ime_contract::IME_ID);
        after[2] = text("-1");
        transition(&original, &after, &original, Change::Enable).unwrap();
        after[1] = text("com.foreign/.Ime");
        assert!(transition(&original, &after, &original, Change::Enable).is_err());
    }
}
