//! One source-defined Dialer / InCall / history trip. A real Main Before,
//! Active and Ended window is required separately; UI text, a timer, saved
//! JSON and frame counters cannot create those observations or qualify audio.
use super::call_tasks::OriginalCallTasks;
use super::media::{NativeTelephonePixels, RetainedNativeTelephonePixels};
use super::*;
use crate::control::application_probe::ApplicationInspection;
use crate::control::{
    ActualTelephoneActive, ActualTelephoneBefore, ActualTelephoneEnded, ActualTelephoneWindow,
};
use crate::working_qualification::TelephoneCallFixture;

const PACKAGE: &str = "com.android.dialer";
const REQUESTS: u32 = 34;
const CAPTURES: u32 = 4;
const EXTRA_TASK_READS: u32 = 40;
const COMMANDS: u32 = 3 * REQUESTS + 7 * CAPTURES + EXTRA_TASK_READS;
const ACTIONS: u32 = 22;
const POLLS: u32 = 14;
const PHASE_SECONDS: u64 = 90;
const TABS: [&str; 4] = [
    "speed_dial_tab",
    "call_log_tab",
    "contacts_tab",
    "voicemail_tab",
];
const DIGIT_KEYS: [&str; 10] = [
    "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
];

pub const fn telephone_ui_window_seconds() -> u64 {
    // These bounds include the observer's 36 original five-second RPCs and
    // both original ninety-second wait phases, including its final Close.
    REQUESTS as u64 * NativeUiSession::request_window_seconds()
        + CAPTURES as u64 * NativeUiSession::capture_window_seconds()
        + EXTRA_TASK_READS as u64 * (15 + 2 * NativeUiSession::metadata_check_seconds())
        + 36 * 5
        + 2 * PHASE_SECONDS
}
pub const fn telephone_ui_retained_members_bound() -> usize {
    4 * COMMANDS as usize + 2 * CAPTURES as usize + 8
}
pub const fn telephone_ui_command_bound() -> u32 {
    COMMANDS
}
pub const fn telephone_ui_action_bound() -> u32 {
    ACTIONS
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Bounds([u32; 4]);
impl Bounds {
    fn parse(value: &Value) -> Result<Self, String> {
        let a = value
            .as_array()
            .filter(|v| v.len() == 4)
            .ok_or("telephone control has no complete bounds")?;
        let mut out = [0; 4];
        for (slot, value) in out.iter_mut().zip(a) {
            *slot = value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or("telephone control has invalid bounds")?;
        }
        need(
            out[0] < out[2] && out[1] < out[3] && out[2] <= 8192 && out[3] <= 8192,
            "telephone control is empty or outside the fixed display bound",
        )?;
        Ok(Self(out))
    }
    fn contains(self, other: Self) -> bool {
        self.0[0] <= other.0[0]
            && self.0[1] <= other.0[1]
            && self.0[2] >= other.0[2]
            && self.0[3] >= other.0[3]
    }
}
fn source_id(node: &Value, id: &str) -> bool {
    node["resource-id"]
        .as_str()
        .and_then(|s| s.strip_prefix("com.android.dialer:id/"))
        == Some(id)
}
fn usable(node: &Value) -> bool {
    node["package"] == PACKAGE
        && node["visible"] == true
        && node["enabled"] == true
        && node["password"] == false
        && node["source"] == "native_accessibility"
        && Bounds::parse(&node["bounds_array"]).is_ok()
}
fn nodes(body: &Value) -> Result<&[Value], String> {
    let c = &body["window_context"];
    let window = c["selected_window"]["window_id"]
        .as_i64()
        .ok_or("telephone actual selected window is absent")?;
    let ns = body["nodes"]
        .as_array()
        .filter(|n| !n.is_empty() && n.len() <= 2000)
        .ok_or("telephone complete native nodes are absent or oversized")?;
    need(
        body["ok"] == true
            && c["root"]["package"] == PACKAGE
            && c["selected_window"]["root"]["package"] == PACKAGE
            && c["snapshot_complete"] == true
            && c["truncated"] == false
            && c["selected_window"]["focused"] == true
            && c["selected_window"]["display_id"] == 0
            && c["null_child_count"] == 0
            && c["visible_count"].as_u64() == Some(ns.len() as u64)
            && ns.iter().all(|n| n["window_id"].as_i64() == Some(window)),
        "telephone requires one complete focused original-package native tree",
    )?;
    Bounds::parse(&c["selected_window"]["bounds"])?;
    Ok(ns)
}
fn unique(body: &Value, id: &str) -> Result<Value, String> {
    let rows = nodes(body)?
        .iter()
        .filter(|n| usable(n) && source_id(n, id))
        .collect::<Vec<_>>();
    need(
        rows.len() == 1,
        "telephone source control is absent or ambiguous",
    )?;
    let node = rows[0];
    need(
        Bounds::parse(&body["window_context"]["selected_window"]["bounds"])?
            .contains(Bounds::parse(&node["bounds_array"])?),
        "telephone control escapes the actual selected window",
    )?;
    Ok(node.clone())
}
fn no_editor(body: &Value) -> Result<(), String> {
    need(
        !nodes(body)?
            .iter()
            .any(|n| n["visible"] == true && n["editable"] == true),
        "telephone must preserve an existing editor instead of replacing its content",
    )
}
fn selected_tab(body: &Value) -> Result<&'static str, String> {
    let ns = nodes(body)?;
    let tabs = TABS
        .iter()
        .filter(|id| {
            ns.iter()
                .filter(|n| usable(n) && source_id(n, id) && n["selected"] == true)
                .count()
                == 1
        })
        .copied()
        .collect::<Vec<_>>();
    need(
        tabs.len() == 1,
        "telephone original Dialer tab is ambiguous",
    )?;
    Ok(tabs[0])
}
#[derive(Debug, PartialEq, Eq)]
struct RestoredPreferences {
    last_tab: i32,
    has_active_voicemail_provider: bool,
    window: i64,
    bar: Bounds,
    tabs: Vec<(u8, Bounds, bool)>,
}
fn tab_preferences(body: &Value) -> Result<RestoredPreferences, String> {
    // Actual BottomNavBar.TabIndex and its equal-weight horizontal XML layout.
    // A missing VM node is meaningful only with the complete native tree and
    // every visible tab covering the whole source-defined navigation bar.
    let ns = nodes(body)?;
    let bar_node = unique(body, "bottom_nav_bar")?;
    let bar = Bounds::parse(&bar_node["bounds_array"])?;
    let window = bar_node["window_id"]
        .as_i64()
        .ok_or("telephone navigation window absent")?;
    let selected = selected_tab(body)?;
    let last_tab = TABS
        .iter()
        .position(|id| *id == selected)
        .and_then(|i| i32::try_from(i).ok())
        .ok_or("telephone source tab index absent")?;
    let mut tabs = Vec::new();
    for (index, id) in TABS.iter().enumerate() {
        let found = ns.iter().filter(|n| source_id(n, id)).collect::<Vec<_>>();
        if index == 3 && found.is_empty() {
            continue;
        }
        need(
            found.len() == 1,
            "telephone navigation source tab absent or duplicated",
        )?;
        let node = found[0];
        let bounds = Bounds::parse(&node["bounds_array"])?;
        let is_selected = node["selected"]
            .as_bool()
            .ok_or("telephone navigation selection absent")?;
        need(
            usable(node)
                && node["window_id"].as_i64() == Some(window)
                && bar.contains(bounds)
                && is_selected == (*id == selected),
            "telephone navigation source tab escaped its original bar",
        )?;
        tabs.push((index as u8, bounds, is_selected));
    }
    need(
        matches!(tabs.len(), 3 | 4),
        "telephone navigation complete tab census differs",
    )?;
    let has_active_voicemail_provider = tabs.iter().any(|(index, _, _)| *index == 3);
    let mut geometry = tabs
        .iter()
        .map(|(_, bounds, _)| *bounds)
        .collect::<Vec<_>>();
    geometry.sort_by_key(|bounds| bounds.0[0]);
    need(
        geometry
            .first()
            .is_some_and(|b| b.0[0].abs_diff(bar.0[0]) <= 2)
            && geometry
                .last()
                .is_some_and(|b| b.0[2].abs_diff(bar.0[2]) <= 2)
            && geometry
                .windows(2)
                .all(|pair| pair[0].0[2].abs_diff(pair[1].0[0]) <= 2)
            && geometry.iter().all(|bounds| {
                (bounds.0[2] - bounds.0[0]).abs_diff(geometry[0].0[2] - geometry[0].0[0]) <= 2
            }),
        "telephone navigation is clipped or does not cover its complete equal-weight bar",
    )?;
    Ok(RestoredPreferences {
        last_tab,
        has_active_voicemail_provider,
        window,
        bar,
        tabs,
    })
}
fn empty_digits(node: &Value) -> bool {
    match (
        node["value"].as_str(),
        node["text"].as_str(),
        node["showing-hint"].as_bool(),
    ) {
        (Some(""), Some(text), Some(true)) => {
            text.is_empty() || node["hint"].as_str() == Some(text)
        }
        (Some(""), Some(""), Some(false)) => true,
        _ => false,
    }
}
fn normalized_number(text: &str) -> Option<String> {
    // Only presentation separators produced by telephone formatters. Do not
    // drop arbitrary Unicode, service codes, pauses, extensions or URI syntax.
    if text.is_empty() || text.len() > 96 {
        return None;
    }
    let mut value = String::new();
    for c in text.chars() {
        match c {
            '+' | '0'..='9' => value.push(c),
            ' ' | '-' | '(' | ')' | '\u{00a0}' | '\u{202f}' | '\u{200e}' | '\u{200f}' => {}
            _ => return None,
        }
    }
    Some(value)
}
fn require_number(body: &Value, expected: &str) -> Result<Value, String> {
    let node = unique(body, "digits")?;
    need(
        node["editable"] == true
            && node["showing-hint"] == false
            && node["class"]
                .as_str()
                .is_some_and(|v| v.ends_with("DigitsEditText"))
            && node["value"]
                .as_str()
                .and_then(normalized_number)
                .as_deref()
                == Some(expected)
            && node["text"].as_str().and_then(normalized_number).as_deref() == Some(expected),
        "telephone real digits do not equal the one original E164 fixture",
    )?;
    Ok(node)
}
fn click_reply(reply: &wire::Reply, original: &Value) -> Result<(), String> {
    let body = reply.body();
    need(
        body["ok"] == true
            && body["performed"] == "click"
            && original["clickable"] == true
            && original["editable"] == false
            && [
                "resource-id",
                "text",
                "content-desc",
                "window_id",
                "bounds_array",
            ]
            .iter()
            .all(|k| body["target"][*k] == original[*k])
            && body["actual_target"]["resource-id"] == original["resource-id"]
            && Bounds::parse(&body["actual_target"]["bounds_array"])?
                == Bounds::parse(&original["bounds_array"])?,
        "telephone actual click escaped its unique source control",
    )
}

struct RenderedCrop {
    role: &'static str,
    sha256: String,
    contrast: u8,
    edges: usize,
}
struct HistoryRow {
    display: String,
    bounds: Bounds,
    window: i64,
    crop: RenderedCrop,
}
impl HistoryRow {
    fn matches_node(&self, node: &Value) -> bool {
        usable(node)
            && source_id(node, "name")
            && node["text"].as_str() == Some(self.display.as_str())
            && Bounds::parse(&node["bounds_array"]).is_ok_and(|b| b == self.bounds)
            && node["window_id"].as_i64() == Some(self.window)
    }
}
fn rendered(
    role: &'static str,
    body: &Value,
    node: &Value,
    actual: [u32; 4],
    width: u32,
    height: u32,
    rgb: &[u8],
) -> Result<RenderedCrop, String> {
    let window = Bounds::parse(&body["window_context"]["selected_window"]["bounds"])?;
    let area = Bounds::parse(&node["bounds_array"])?;
    need(
        window.0 == actual
            && window.contains(area)
            && width == actual[2] - actual[0]
            && height == actual[3] - actual[1]
            && rgb.len() == width as usize * height as usize * 3,
        "telephone rendered control differs from its actual retained window",
    )?;
    let w = (area.0[2] - area.0[0]) as usize;
    let h = (area.0[3] - area.0[1]) as usize;
    need(
        w >= 12 && h >= 8 && w.checked_mul(h).is_some_and(|n| n <= 1024 * 1024),
        "telephone text crop is outside its fixed dimensions",
    )?;
    let mut digest = Sha256::new();
    let (mut low, mut high, mut edges) = (255u8, 0u8, 0usize);
    let (mut columns, mut rows) = (BTreeSet::new(), BTreeSet::new());
    for y in 0..h {
        let start = 3
            * ((y + (area.0[1] - actual[1]) as usize) * width as usize
                + (area.0[0] - actual[0]) as usize);
        let row = &rgb[start..start + w * 3];
        digest.update(row);
        for x in 0..w {
            let pixel = &row[3 * x..3 * x + 3];
            for c in pixel {
                low = low.min(*c);
                high = high.max(*c);
            }
            if x > 0
                && pixel
                    .iter()
                    .zip(&row[3 * (x - 1)..3 * x])
                    .map(|(a, b)| u32::from(a.abs_diff(*b)))
                    .sum::<u32>()
                    >= 72
            {
                edges += 1;
                columns.insert(x);
                rows.insert(y);
            }
        }
    }
    need(
        high - low >= 48 && edges >= 24 && columns.len() >= 6 && rows.len() >= 3,
        "telephone actual text region is blank or lacks rendered variation",
    )?;
    Ok(RenderedCrop {
        role,
        sha256: format!("{:x}", digest.finalize()),
        contrast: high - low,
        edges,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Original,
    InCall,
    Dial,
    Hangup,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Armed,
    Prepared,
    DialAttempted,
    Connected,
    Captured,
    HangupAttempted,
    Returned,
}

fn failure_hangup_unattempted(
    stage: Stage,
    calls: &OriginalCallTasks,
    hangup_at: Option<Instant>,
) -> bool {
    stage == Stage::Captured && calls.admitted() && hangup_at.is_none()
}

pub struct NativeTelephoneTrip<'a, 'b> {
    session: NativeUiSession<'a, 'b>,
    calls: OriginalCallTasks,
    fixture: TelephoneCallFixture,
    nonce: [u8; 16],
    original_tab: &'static str,
    initial: Value,
    started: Instant,
    end: Instant,
    command_start: u32,
    action_start: u32,
    requests: u32,
    captures: u32,
    extra_reads: u32,
    entered_polls: u32,
    returned_polls: u32,
    stage: Stage,
    dial_at: Option<Instant>,
    hangup_at: Option<Instant>,
    returned_at: Option<Instant>,
    prepared: Option<RetainedScopedWindowPixels>,
    connected: Option<RetainedNativeTelephonePixels>,
    history: Option<RetainedScopedWindowPixels>,
    restored: Option<RetainedScopedWindowPixels>,
    restored_preferences: Option<RestoredPreferences>,
    crops: Vec<RenderedCrop>,
    history_rows: Vec<HistoryRow>,
}

impl NativeUiSession<'_, '_> {
    /// The only baseline access stays within its original live UI owner. The
    /// temporary ticket refers to the already held outer Dialer guardian.
    pub fn begin_telephone_window(
        &self,
        inspector: &mut NativeApplicationInspector,
        data: &NativeFamilyReadOnlyDataWindow,
        fixture: &TelephoneCallFixture,
        end: Instant,
    ) -> Result<ActualTelephoneWindow, String> {
        need(
            self.baseline.application().package == PACKAGE
                && self.end <= end
                && end <= self.baseline.deadline()
                && !self.poisoned
                && !self.cleanup_started,
            "telephone window requires the original live Dialer session",
        )?;
        self.guard(inspector, self.work_end)?;
        let ticket = data
            .telephone_ticket(self.baseline, fixture)
            .map_err(|e| e.to_string())?;
        inspector
            .begin_telephone_call_until(self.baseline, &ticket, fixture, end, self.work_end)
            .map_err(|e| e.to_string())
    }
}

impl<'a, 'b> NativeTelephoneTrip<'a, 'b> {
    pub fn begin(
        mut session: NativeUiSession<'a, 'b>,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
        fixture: &TelephoneCallFixture,
    ) -> Result<Self, (NativeUiSession<'a, 'b>, String)> {
        let command_start = session.sequence;
        let action_start = session.android_actions;
        let result = (|| {
            fixture.validate().map_err(|e| e.to_string())?;
            let end = original.trip_deadline().min(session.work_end);
            original
                .require_original(session.baseline, fixture, end)
                .map_err(|e| e.to_string())?;
            need(
                session.baseline.application().package == PACKAGE
                    && !session.poisoned
                    && !session.cleanup_started
                    && session.messaging.is_none(),
                "telephone trip must start in its unchanged live Dialer session",
            )?;
            let actual = session.stacks(inspector, end)?;
            let task = session
                .task
                .ok_or("telephone original Dialer task is absent")?;
            let calls = OriginalCallTasks::arm(actual, task)?;
            let initial = session
                .ui_until(inspector, wire::Operation::Dump, end)?
                .body()
                .clone();
            let original_tab = selected_tab(&initial)?;
            need(
                matches!(original_tab, "contacts_tab" | "speed_dial_tab"),
                "telephone trip starts only on the restored original local Dialer tab",
            )?;
            no_editor(&initial)?;
            let nonce = original.comparison_nonce();
            need(
                nonce != [0; 16],
                "telephone original comparison nonce is empty",
            )?;
            Ok::<_, String>((calls, initial, original_tab, nonce, end))
        })();
        match result {
            Ok((calls, initial, original_tab, nonce, end)) => Ok(Self {
                session,
                calls,
                fixture: fixture.clone(),
                nonce,
                original_tab,
                initial,
                started: Instant::now(),
                end,
                command_start,
                action_start,
                requests: 1,
                captures: 0,
                extra_reads: 1,
                entered_polls: 0,
                returned_polls: 0,
                stage: Stage::Armed,
                dial_at: None,
                hangup_at: None,
                returned_at: None,
                prepared: None,
                connected: None,
                history: None,
                restored: None,
                crops: Vec::new(),
                restored_preferences: None,
                history_rows: Vec::new(),
            }),
            Err(error) => Err((session, error)),
        }
    }
    fn guard(
        &self,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
    ) -> Result<(), String> {
        before(self.end)?;
        need(
            original.comparison_nonce() == self.nonce
                && self.end <= original.trip_deadline()
                && self.requests <= REQUESTS
                && self.captures <= CAPTURES
                && self.extra_reads <= EXTRA_TASK_READS
                && self
                    .session
                    .sequence
                    .checked_sub(self.command_start)
                    .is_some_and(|n| n <= COMMANDS)
                && self
                    .session
                    .android_actions
                    .checked_sub(self.action_start)
                    .is_some_and(|n| n <= ACTIONS),
            "telephone window, finite command ledger or original nonce differs",
        )?;
        original
            .require_original(self.session.baseline, &self.fixture, self.end)
            .map_err(|e| e.to_string())?;
        self.session.guard(inspector, self.end)
    }
    fn extra_tasks(
        &mut self,
        inspector: &NativeApplicationInspector,
    ) -> Result<tasks::Tasks, String> {
        self.extra_tasks_until(inspector, self.end)
    }
    fn extra_tasks_until(
        &mut self,
        inspector: &NativeApplicationInspector,
        until: Instant,
    ) -> Result<tasks::Tasks, String> {
        let until = until.min(self.end);
        before(until)?;
        need(
            self.extra_reads < EXTRA_TASK_READS,
            "telephone extra task census bound exhausted",
        )?;
        self.extra_reads += 1;
        let actual = self.session.stacks(inspector, until)?;
        before(until)?;
        Ok(actual)
    }
    fn request(
        &mut self,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
        operation: wire::Operation,
        route: Route,
    ) -> Result<wire::Reply, String> {
        self.guard(inspector, original)?;
        need(
            self.requests < REQUESTS,
            "telephone original UI request bound exhausted",
        )?;
        self.requests += 1;
        let actual = self.session.stacks(inspector, self.end)?;
        match route {
            Route::Original => self.calls.require_original_census(&actual)?,
            Route::InCall => {
                self.calls.require_incall(&actual)?;
            }
            Route::Dial => {
                need(
                    self.stage == Stage::Prepared,
                    "telephone Dial can be attempted only once",
                )?;
                self.calls.mark_dial_attempted(&actual)?;
                self.dial_at = Some(Instant::now());
                self.stage = Stage::DialAttempted;
            }
            Route::Hangup => {
                need(
                    self.stage == Stage::Captured,
                    "telephone Hangup can be attempted only once",
                )?;
                self.calls.mark_hangup_attempted(&actual)?;
                self.hangup_at = Some(Instant::now());
                self.stage = Stage::HangupAttempted;
            }
        }
        let request = wire::Request::new(PACKAGE, operation).map_err(|e| e.to_string())?;
        let output = self.session.run(
            inspector,
            request.operation(),
            request.arguments().map_err(|e| e.to_string())?,
            true,
            request.mutation(),
            COMMAND_CAP,
            super::super::NativeUiOutput::Helper,
            self.end,
        )?;
        let reply = wire::Reply::parse(&request, &output)
            .inspect_err(|_| self.session.poisoned = true)
            .map_err(|e| e.to_string())?;
        let actual = self.session.stacks(inspector, self.end)?;
        match route {
            Route::Original => self.calls.require_original_census(&actual)?,
            Route::InCall => {
                self.calls.require_incall(&actual)?;
            }
            Route::Dial => {
                self.calls.observe_incall(&actual)?;
            }
            Route::Hangup => {
                if self.calls.observe_return(&actual)? {
                    self.returned_at = Some(Instant::now());
                }
            }
        }
        self.guard(inspector, original)?;
        Ok(reply)
    }
    fn dump(
        &mut self,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
        route: Route,
    ) -> Result<Value, String> {
        let value = self
            .request(inspector, original, wire::Operation::Dump, route)?
            .body()
            .clone();
        nodes(&value)?;
        Ok(value)
    }
    fn click(
        &mut self,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
        node: &Value,
        route: Route,
    ) -> Result<(), String> {
        need(
            usable(node) && node["clickable"] == true && node["editable"] == false,
            "telephone source click target is not usable",
        )?;
        let id = node["resource-id"]
            .as_str()
            .ok_or("telephone source click has no id")?;
        let selector = wire::Selector::resource_id(id).map_err(|e| e.to_string())?;
        let reply = self.request(inspector, original, wire::Operation::Click(selector), route)?;
        click_reply(&reply, node)
    }
    fn ordinary_pixels(
        &mut self,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
        role: &'static str,
        body: &Value,
        node: &Value,
    ) -> Result<RetainedScopedWindowPixels, String> {
        self.guard(inspector, original)?;
        need(
            self.captures < CAPTURES,
            "telephone capture bound exhausted",
        )?;
        self.captures += 1;
        let picture = self
            .session
            .scoped_window_pixels_until(inspector, self.end)?;
        self.crops.push(rendered(
            role,
            body,
            node,
            picture.telephone_window_bounds(),
            picture.width(),
            picture.height(),
            picture.rgb(),
        )?);
        self.guard(inspector, original)?;
        picture.into_retained()
    }
    pub fn prepare_number(
        &mut self,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
    ) -> Result<(), String> {
        self.guard(inspector, original)?;
        need(
            self.stage == Stage::Armed,
            "telephone number preparation cannot be repeated",
        )?;
        // The selected MainActivity manifest uses OldMainActivityPeer's fab
        // listener. The historical DialtactsActivity class is only an alias
        // target in this product and its different legacy id is not used.
        let button = unique(&self.initial, "fab")?;
        self.click(inspector, original, &button, Route::Original)?;
        let keypad = self.dump(inspector, original, Route::Original)?;
        let digits = unique(&keypad, "digits")?;
        need(
            digits["editable"] == true && empty_digits(&digits),
            "telephone preserves any existing digits instead of replacing them",
        )?;
        let keys = DIGIT_KEYS
            .iter()
            .map(|id| unique(&keypad, id))
            .collect::<Result<Vec<_>, _>>()?;
        need(
            keys.iter().all(|n| {
                n["clickable"] == true
                    && n["editable"] == false
                    && n["class"]
                        .as_str()
                        .is_some_and(|s| s.ends_with("DialpadKeyButton"))
            }),
            "telephone requires the selected real ten-key DialpadKeyButton controls",
        )?;
        let selector = wire::Selector::resource_id("com.android.dialer:id/digits")
            .map_err(|e| e.to_string())?;
        let found = self.request(
            inspector,
            original,
            wire::Operation::Find(selector.clone()),
            Route::Original,
        )?;
        let rows = found.body()["matches"]
            .as_array()
            .ok_or("telephone digits find has no matches")?;
        need(
            rows.len() == 1
                && usable(&rows[0])
                && rows[0]["editable"] == true
                && empty_digits(&rows[0]),
            "telephone digits changed before the original plus insertion",
        )?;
        let plus = self.request(
            inspector,
            original,
            wire::Operation::SetText {
                selector,
                value: "+".into(),
            },
            Route::Original,
        )?;
        need(
            plus.body()["performed"] == "set-text"
                && plus.body()["characters"] == 1
                && plus.body()["readback_verified"] == true,
            "telephone plus insertion lacks its exact ordinary helper readback",
        )?;
        let digits = self.fixture.recipient_e164.as_bytes()[1..].to_vec();
        for digit in digits {
            self.click(
                inspector,
                original,
                &keys[usize::from(digit - b'0')],
                Route::Original,
            )?;
        }
        let body = self.dump(inspector, original, Route::Original)?;
        let node = require_number(&body, &self.fixture.recipient_e164)?;
        self.prepared =
            Some(self.ordinary_pixels(inspector, original, "prepared-number", &body, &node)?);
        self.stage = Stage::Prepared;
        self.guard(inspector, original)
    }
    pub fn dial(
        &mut self,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
    ) -> Result<(), String> {
        self.guard(inspector, original)?;
        need(
            self.stage == Stage::Prepared && self.prepared.is_some(),
            "telephone has no actual prepared number",
        )?;
        let body = self.dump(inspector, original, Route::Original)?;
        require_number(&body, &self.fixture.recipient_e164)?;
        let button = unique(&body, "dialpad_floating_action_button")?;
        // One fresh complete Calls barrier immediately before this one effect.
        original
            .require_current_no_call(self.end)
            .map_err(|e| e.to_string())?;
        self.click(inspector, original, &button, Route::Dial)
    }
    pub fn poll_entered(
        &mut self,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
    ) -> Result<bool, String> {
        self.guard(inspector, original)?;
        need(
            matches!(self.stage, Stage::DialAttempted | Stage::Connected),
            "telephone entry poll has no Dial attempt",
        )?;
        let until =
            self.dial_at.ok_or("telephone Dial time absent")? + Duration::from_secs(PHASE_SECONDS);
        before(until.min(self.end))?;
        if self.calls.admitted() {
            self.stage = Stage::Connected;
            return Ok(true);
        }
        need(
            self.entered_polls < POLLS,
            "telephone original InCall entry poll count exhausted",
        )?;
        self.entered_polls += 1;
        let actual = self.extra_tasks_until(inspector, until)?;
        if self.calls.observe_incall(&actual)?.is_some() {
            self.stage = Stage::Connected;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    pub fn capture_connected(
        &mut self,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
        active: &ActualTelephoneActive,
    ) -> Result<(), String> {
        self.guard(inspector, original)?;
        active
            .require_before(original, self.end)
            .map_err(|e| e.to_string())?;
        need(
            self.stage == Stage::Connected && self.connected.is_none(),
            "telephone connected picture cannot be repeated",
        )?;
        let body = self.dump(inspector, original, Route::InCall)?;
        let title = unique(&body, "contactgrid_contact_name")?;
        let timer = unique(&body, "contactgrid_bottom_timer")?;
        unique(&body, "incall_end_call")?;
        need(
            title["text"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 160)
                && timer["class"]
                    .as_str()
                    .is_some_and(|s| s.ends_with("Chronometer")),
            "telephone selected InCall title/timer is absent",
        )?;
        need(
            self.captures < CAPTURES,
            "telephone capture bound exhausted",
        )?;
        self.captures += 1;
        let picture: NativeTelephonePixels =
            self.session
                .telephone_pixels(inspector, &self.calls, self.nonce, self.end)?;
        self.crops.push(rendered(
            "connected-title",
            &body,
            &title,
            picture.telephone_window_bounds(),
            picture.width(),
            picture.height(),
            picture.rgb(),
        )?);
        let after = self.dump(inspector, original, Route::InCall)?;
        let title_after = unique(&after, "contactgrid_contact_name")?;
        need(
            ["text", "window_id", "bounds_array"]
                .iter()
                .all(|k| title[*k] == title_after[*k]),
            "telephone actual InCall title changed around its retained pixels",
        )?;
        active
            .require_before(original, self.end)
            .map_err(|e| e.to_string())?;
        self.connected = Some(picture.into_retained()?);
        self.stage = Stage::Captured;
        self.guard(inspector, original)
    }
    pub fn hangup(
        &mut self,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
        active: &ActualTelephoneActive,
    ) -> Result<(), String> {
        self.guard(inspector, original)?;
        active
            .require_before(original, self.end)
            .map_err(|e| e.to_string())?;
        need(
            self.stage == Stage::Captured && self.connected.is_some(),
            "telephone Hangup requires its actual connected observation",
        )?;
        let body = self.dump(inspector, original, Route::InCall)?;
        let button = unique(&body, "incall_end_call")?;
        self.click(inspector, original, &button, Route::Hangup)
    }
    /// A failed case may send its first Hangup only from the retained Captured
    /// call. This does not retry an attempted effect or produce a success token.
    pub fn hangup_after_failure(
        &mut self,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
        active: &ActualTelephoneActive,
        first_error: &str,
    ) -> Result<bool, String> {
        if !failure_hangup_unattempted(self.stage, &self.calls, self.hangup_at)
            || self.connected.is_none()
            || self.dial_at.is_none()
            || self.returned_at.is_some()
            || self.session.poisoned
            || self.session.cleanup_started
        {
            return Ok(false);
        }
        self.guard(inspector, original)?;
        active
            .require_before(original, self.end)
            .map_err(|e| e.to_string())?;
        // Journal::json uses the held directory, O_EXCL and file/directory
        // sync. Preserve the first failure before any cleanup effect; a prior
        // intent or failed write prevents another cleanup attempt.
        self.session.journal.json(
            "TELEPHONE-FAILURE-CLEANUP-INTENT.json",
            &serde_json::json!({
                "first_error": first_error,
                "original_captured_call": true,
                "hangup_already_attempted": false,
                "original_deadline_unchanged": true,
                "automatic_retry": false,
                "call_audio_history_accepted": false,
            }),
        )?;
        // Reuse the original live guards and a fresh full InCall tree. The
        // existing request marks HangupAttempted before dispatching the click.
        self.hangup(inspector, original, active)?;
        Ok(true)
    }
    pub fn poll_returned(
        &mut self,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
        active: &ActualTelephoneActive,
        ended: &ActualTelephoneEnded,
    ) -> Result<bool, String> {
        self.guard(inspector, original)?;
        active
            .require_before(original, self.end)
            .map_err(|e| e.to_string())?;
        ended
            .require_active(active, self.end)
            .map_err(|e| e.to_string())?;
        need(
            matches!(self.stage, Stage::HangupAttempted | Stage::Returned),
            "telephone return poll has no Hangup attempt",
        )?;
        let until = self.hangup_at.ok_or("telephone Hangup time absent")?
            + Duration::from_secs(PHASE_SECONDS);
        before(until.min(self.end))?;
        if self.calls.returned() {
            self.stage = Stage::Returned;
            return Ok(true);
        }
        need(
            self.returned_polls < POLLS,
            "telephone original return poll count exhausted",
        )?;
        self.returned_polls += 1;
        let actual = self.extra_tasks_until(inspector, until)?;
        if self.calls.observe_return(&actual)? {
            self.returned_at = Some(Instant::now());
            self.stage = Stage::Returned;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    fn finish_ui(
        &mut self,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
        active: &ActualTelephoneActive,
        ended: &ActualTelephoneEnded,
    ) -> Result<(), String> {
        self.guard(inspector, original)?;
        active
            .require_before(original, self.end)
            .map_err(|e| e.to_string())?;
        ended
            .require_active(active, self.end)
            .map_err(|e| e.to_string())?;
        need(
            self.stage == Stage::Returned,
            "telephone actual InCall retirement is incomplete",
        )?;
        let body = self.dump(inspector, original, Route::Original)?;
        no_editor(&body)?;
        let history = unique(&body, "call_log_tab")?;
        self.click(inspector, original, &history, Route::Original)?;
        let body = self.dump(inspector, original, Route::Original)?;
        need(
            selected_tab(&body)? == "call_log_tab",
            "telephone actual history tab was not selected",
        )?;
        let candidates = nodes(&body)?
            .iter()
            .filter(|n| usable(n) && source_id(n, "name"))
            .cloned()
            .collect::<Vec<_>>();
        need(
            !candidates.is_empty() && candidates.len() <= 64 && self.history_rows.is_empty(),
            "telephone actual history lacks a bounded complete visible row census",
        )?;
        need(
            self.captures < CAPTURES,
            "telephone capture bound exhausted",
        )?;
        self.captures += 1;
        let picture = self
            .session
            .scoped_window_pixels_until(inspector, self.end)?;
        for node in &candidates {
            let display = node["text"]
                .as_str()
                .filter(|s| {
                    !s.trim().is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control)
                })
                .ok_or("telephone actual history label is absent or outside its bound")?;
            let crop = rendered(
                "history-row",
                &body,
                node,
                picture.telephone_window_bounds(),
                picture.width(),
                picture.height(),
                picture.rgb(),
            )?;
            self.history_rows.push(HistoryRow {
                display: display.into(),
                bounds: Bounds::parse(&node["bounds_array"])?,
                window: node["window_id"]
                    .as_i64()
                    .ok_or("telephone actual history window absent")?,
                crop,
            });
        }
        self.history = Some(picture.into_retained()?);
        let after = self.dump(inspector, original, Route::Original)?;
        let after_rows = nodes(&after)?
            .iter()
            .filter(|n| usable(n) && source_id(n, "name"))
            .collect::<Vec<_>>();
        need(
            selected_tab(&after)? == "call_log_tab"
                && after_rows.len() == self.history_rows.len()
                && self
                    .history_rows
                    .iter()
                    .all(|row| after_rows.iter().filter(|n| row.matches_node(n)).count() == 1),
            "telephone actual complete visible history rows changed across their retained pixels",
        )?;
        let restore = unique(&after, self.original_tab)?;
        self.click(inspector, original, &restore, Route::Original)?;
        let body = self.dump(inspector, original, Route::Original)?;
        need(
            selected_tab(&body)? == self.original_tab,
            "telephone original tab did not return",
        )?;
        no_editor(&body)?;
        let label = unique(&body, self.original_tab)?;
        let preferences = tab_preferences(&body)?;
        self.restored =
            Some(self.ordinary_pixels(inspector, original, "restored-tab", &body, &label)?);
        let after = self.dump(inspector, original, Route::Original)?;
        need(
            selected_tab(&after)? == self.original_tab,
            "telephone original tab changed around final pixels",
        )?;
        no_editor(&after)?;
        need(
            tab_preferences(&after)? == preferences,
            "telephone source navigation preferences changed across retained return pixels",
        )?;
        self.restored_preferences = Some(preferences);
        let actual = self.extra_tasks(inspector)?;
        self.calls.require_returned(&actual)?;
        self.guard(inspector, original)
    }
    pub fn finish_return(
        mut self,
        inspector: &NativeApplicationInspector,
        original: &ActualTelephoneBefore,
        active: &ActualTelephoneActive,
        ended: &ActualTelephoneEnded,
    ) -> Result<(NativeUiSession<'a, 'b>, NativeTelephoneReturn), (Self, String)> {
        if let Err(error) = self.finish_ui(inspector, original, active, ended) {
            return Err((self, error));
        }
        let result = (|| {
            let actual = self.extra_tasks(inspector)?;
            let call_task = self.calls.require_returned(&actual)?;
            let counts = (
                self.session.sequence - self.command_start,
                self.session.android_actions - self.action_start,
            );
            need(
                self.captures == CAPTURES
                    && self.crops.len() == 3
                    && !self.history_rows.is_empty()
                    && self.history_rows.len() <= 64
                    && counts.0 <= COMMANDS
                    && counts.1 <= ACTIONS,
                "telephone complete finite retained UI history differs",
            )?;
            need(
                self.prepared.is_some()
                    && self.connected.is_some()
                    && self.history.is_some()
                    && self.restored.is_some(),
                "telephone retained image history is incomplete",
            )?;
            need(
                self.restored_preferences.is_some(),
                "telephone actual restored preference observation absent",
            )?;
            let dial = self.dial_at.ok_or("telephone Dial timestamp absent")?;
            let hangup = self.hangup_at.ok_or("telephone Hangup timestamp absent")?;
            let returned = self
                .returned_at
                .ok_or("telephone task return timestamp absent")?;
            need(
                self.started <= dial
                    && dial < hangup
                    && hangup <= returned
                    && returned <= Instant::now(),
                "telephone actual event ordering differs",
            )?;
            Ok::<_, String>((call_task, counts, dial, hangup, returned))
        })();
        let (call_task, counts, dial, hangup, returned_at) = match result {
            Ok(v) => v,
            Err(error) => return Err((self, error)),
        };
        // All fallible work above precedes moving any original retained owner.
        let (
            Some(prepared),
            Some(connected),
            Some(history),
            Some(restored),
            Some(restored_preferences),
        ) = (
            self.prepared.take(),
            self.connected.take(),
            self.history.take(),
            self.restored.take(),
            self.restored_preferences.take(),
        )
        else {
            return Err((self, "telephone original retained owner absent".into()));
        };
        let returned = NativeTelephoneReturn {
            application: self.session.baseline.application().clone(),
            main: self.session.baseline.main().facts().clone(),
            task: self.calls.dialer(),
            call_task,
            nonce: self.nonce,
            journal: self.session.journal.identity,
            path: self.session.journal.path.clone(),
            opened_at: self.session.opened_at,
            original_end: self.session.end,
            started: self.started,
            dial_at: dial,
            hangup_at: hangup,
            returned_at,
            finished_at: Instant::now(),
            counts,
            commands_after: self.session.sequence,
            prepared,
            connected,
            history,
            restored,
            crops: self.crops,
            history_rows: self.history_rows,
            restored_preferences,
        };
        Ok((self.session, returned))
    }
    /// Preserve the original error and original session. Only a known initial
    /// or completely returned task census may use the existing normal close.
    /// Unknown Dial/Hangup effects are never replayed or relabeled as retired.
    pub fn fail(mut self, inspector: &mut NativeApplicationInspector, error: String) -> String {
        let saved = self.session.journal.json("TELEPHONE-FAILURE.json", &serde_json::json!({
            "error":error,"dial_attempted":self.dial_at.is_some(),"hangup_attempted":self.hangup_at.is_some(),
            "original_call_task_returned":self.calls.returned(),"automatic_retry":false,
            "call_audio_history_accepted":false}));
        if saved.is_ok() && !self.session.poisoned && self.calls.can_finish_normal() {
            let checked = self
                .session
                .stacks(inspector, self.session.end)
                .and_then(|actual| self.calls.require_original_census(&actual));
            if checked.is_ok() {
                return match self.session.finish(inspector) {
                    Ok(_) => format!(
                        "{error}; telephone original error retained; normal owned task close completed"
                    ),
                    Err(close) => format!(
                        "{error}; telephone original error retained; normal close also failed: {close}"
                    ),
                };
            }
        }
        format!(
            "{error}; telephone original effect/retirement remains unresolved; no Dial or Hangup replay; failure_record={}; history={}",
            saved.is_ok(),
            self.session.journal.path.display()
        )
    }
}

/// A completed real UI trip. Only this module can construct it. This token
/// proves UI and task return; a separate real Provider/MM/data join is required
/// for a call/history gate, and this type deliberately asserts no duplex audio.
pub struct NativeTelephoneReturn {
    application: ApplicationInspection,
    main: RuntimeMainCustody,
    task: u32,
    call_task: u32,
    nonce: [u8; 16],
    journal: [u64; 5],
    path: PathBuf,
    opened_at: Instant,
    original_end: Instant,
    started: Instant,
    dial_at: Instant,
    hangup_at: Instant,
    returned_at: Instant,
    finished_at: Instant,
    counts: (u32, u32),
    commands_after: u32,
    prepared: RetainedScopedWindowPixels,
    connected: RetainedNativeTelephonePixels,
    history: RetainedScopedWindowPixels,
    restored: RetainedScopedWindowPixels,
    restored_preferences: RestoredPreferences,
    crops: Vec<RenderedCrop>,
    history_rows: Vec<HistoryRow>,
}
impl NativeTelephoneReturn {
    pub fn counts(&self) -> (u32, u32) {
        self.counts
    }
    pub fn comparison_nonce(&self) -> [u8; 16] {
        self.nonce
    }
    pub fn dial_attempted_at(&self) -> Instant {
        self.dial_at
    }
    pub fn hangup_attempted_at(&self) -> Instant {
        self.hangup_at
    }
    pub fn returned_at(&self) -> Instant {
        self.returned_at
    }
    pub fn ui_finished_at(&self) -> Instant {
        self.finished_at
    }
    /// Exact source-defined values observed around the retained original-tab
    /// picture. Only this actual UI return can supply the narrow data join.
    pub fn restored_preferences(&self) -> Result<(i32, bool), String> {
        self.restored.verify_retained()?;
        need(
            matches!(self.restored_preferences.last_tab, 0 | 2),
            "telephone completed return did not restore its original local tab",
        )?;
        Ok((
            self.restored_preferences.last_tab,
            self.restored_preferences.has_active_voicemail_provider,
        ))
    }
    /// Compare the original Provider's one newly observed row with these actual
    /// rendered labels. Arguments are comparison data, never a history owner.
    /// Only the sealed Provider/MM/data consumer can turn this join into a gate.
    pub fn require_history_display(
        &self,
        original_e164: &str,
        cached_name: Option<&str>,
        cached_formatted_number: Option<&str>,
    ) -> Result<(), String> {
        self.history.verify_retained()?;
        need(
            normalized_number(original_e164).as_deref() == Some(original_e164)
                && original_e164.starts_with('+')
                && (8..=16).contains(&original_e164.len())
                && original_e164.as_bytes()[1..].iter().all(u8::is_ascii_digit),
            "telephone history comparison lacks the original bounded E164",
        )?;
        for value in [cached_name, cached_formatted_number].into_iter().flatten() {
            need(
                !value.trim().is_empty()
                    && value.len() <= 4096
                    && !value.chars().any(char::is_control),
                "telephone actual cached display comparison is malformed",
            )?;
        }
        let matches = self
            .history_rows
            .iter()
            .filter(|row| {
                normalized_number(&row.display).as_deref() == Some(original_e164)
                    || cached_name.is_some_and(|name| row.display == name)
                    || cached_formatted_number.is_some_and(|number| {
                        normalized_number(number).is_some_and(|expected| {
                            normalized_number(&row.display).as_deref() == Some(expected.as_str())
                        })
                    })
            })
            .count();
        need(
            matches == 1,
            "telephone original Provider row has no unique actually rendered history label",
        )
    }
    pub fn require_subject(
        &self,
        main: &RuntimeMainCustody,
        app: &ApplicationInspection,
    ) -> Result<(), String> {
        need(
            &self.main == main
                && &self.application == app
                && self.application.package == PACKAGE
                && self.nonce != [0; 16]
                && self.task != self.call_task,
            "telephone completed UI belongs to another original Main/app/task",
        )?;
        self.prepared.verify_retained()?;
        self.connected.verify_retained()?;
        self.history.verify_retained()?;
        self.restored.verify_retained()
    }
    pub fn require_transcript(&self, transcript: &NativeUiTranscript) -> Result<(), String> {
        self.require_subject(
            &transcript.engine().facts().main,
            transcript.engine().application(),
        )?;
        need(
            self.task == transcript.task()
                && self.path == transcript.path
                && self.journal == transcript.journal_custody.identity
                && self.opened_at == transcript.opened_at
                && self.original_end == transcript.original_end
                && self.opened_at <= self.started
                && self.started <= self.dial_at
                && self.dial_at < self.hangup_at
                && self.hangup_at <= self.returned_at
                && self.returned_at <= self.finished_at
                && self.finished_at <= transcript.finished_at
                && transcript.finished_at < self.original_end
                && self.commands_after < transcript.operations()
                && self.counts.0 <= COMMANDS
                && self.counts.1 <= ACTIONS,
            "telephone UI lacks its own later normal completed transcript",
        )?;
        self.prepared.require_transcript(transcript)?;
        self.history.require_transcript(transcript)?;
        self.restored.require_transcript(transcript)?;
        self.connected.require_return(self, transcript)
    }
    pub(super) fn require_pixel_subject(
        &self,
        app: &ApplicationInspection,
        main: &RuntimeMainCustody,
        original_task: u32,
        call_task: u32,
        nonce: [u8; 16],
        journal: &[u64; 5],
        path: &Path,
        opened_at: Instant,
        observed_at: Instant,
        original_end: Instant,
        transcript: &NativeUiTranscript,
    ) -> Result<(), String> {
        // No call back to require_transcript: that method validates all pictures
        // and would recurse. Check this picture's exact retained subject here.
        need(
            app == &self.application
                && main == &self.main
                && original_task == self.task
                && call_task == self.call_task
                && nonce == self.nonce
                && journal == &self.journal
                && path == self.path
                && opened_at == self.opened_at
                && original_end == self.original_end
                && self.dial_at <= observed_at
                && observed_at < self.hangup_at
                && transcript.task == self.task
                && transcript.path == self.path
                && transcript.journal_custody.identity == self.journal
                && transcript.engine().application() == app
                && &transcript.engine().facts().main == main
                && self.finished_at <= transcript.finished_at,
            "telephone retained InCall picture differs from its actual completed original trip",
        )
    }
    pub fn comparison(&self) -> Result<Value, String> {
        self.require_subject(&self.main, &self.application)?;
        Ok(
            serde_json::json!({"schema":"droidloom.native-telephone-ui-return.v1",
            "original_task":self.task,"actual_incall_task":self.call_task,"window_nonce":self.nonce,
            "operations":self.counts.0,"actions":self.counts.1,"actual_tasks_returned":true,
            "prepared":self.prepared.comparison()?,"connected":self.connected.comparison()?,
            "history":self.history.comparison()?,"restored":self.restored.comparison()?,
            "restored_preferences":{"last_tab":self.restored_preferences.last_tab,
                "has_active_voicemail_provider":self.restored_preferences.has_active_voicemail_provider,
                "window":self.restored_preferences.window,"bar_bounds":self.restored_preferences.bar.0},
            "rendered_regions":self.crops.iter().map(|c|serde_json::json!({"role":c.role,
                "sha256":c.sha256,"contrast":c.contrast,"edges":c.edges})).collect::<Vec<_>>(),
            "history_visible_rows":self.history_rows.iter().map(|row|serde_json::json!({
                "display_sha256":format!("{:x}",Sha256::digest(row.display.as_bytes())),
                "bounds":row.bounds.0,"window":row.window,"pixels_sha256":row.crop.sha256,
                "contrast":row.crop.contrast,"edges":row.crop.edges})).collect::<Vec<_>>(),
            "duplex_audio_accepted":false,"provider_history_inferred":false,"runtime_qualified":false,
            "production_ready":false,"comparison_only":true}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn navigation(vm: bool) -> Value {
        let count = if vm { 4 } else { 3 };
        let width = 120 / count;
        let mut rows = vec![serde_json::json!({
            "package":PACKAGE,"visible":true,"enabled":true,"password":false,
            "source":"native_accessibility","resource-id":"com.android.dialer:id/bottom_nav_bar",
            "window_id":17,"bounds_array":[0,180,120,200],"selected":false
        })];
        for (index, id) in TABS.iter().take(count).enumerate() {
            rows.push(serde_json::json!({
                "package":PACKAGE,"visible":true,"enabled":true,"password":false,
                "source":"native_accessibility","resource-id":format!("com.android.dialer:id/{id}"),
                "window_id":17,"bounds_array":[index*width,180,(index+1)*width,200],
                "selected":index==2
            }));
        }
        serde_json::json!({"ok":true,"window_context":{
            "root":{"package":PACKAGE},"snapshot_complete":true,"truncated":false,
            "null_child_count":0,"visible_count":rows.len(),
            "selected_window":{"root":{"package":PACKAGE},"window_id":17,
                "focused":true,"display_id":0,"bounds":[0,0,120,200]}},"nodes":rows})
    }
    #[test]
    fn telephone_failure_hangup_keeps_original_unattempted_task_after_control_failure() {
        // Exercise the real task parser/ledger and UI control resolver. These
        // facts cannot construct an Active token or authorize an actual call.
        let original = concat!(
            "RootTask id=3 displayId=0 userId=0\n",
            " configuration={ mWindowingMode=fullscreen }\n",
            " taskId=3: com.android.launcher3/.Main userId=0 visible=true\n",
            "RootTask id=7 displayId=0 userId=0\n",
            " configuration={ mWindowingMode=freeform }\n",
            " taskId=7: com.android.dialer/.DialtactsActivity userId=0 visible=true\n",
        );
        let incall = original.to_owned()
            + concat!(
                "RootTask id=11 displayId=0 userId=0\n",
                " configuration={ mWindowingMode=fullscreen }\n",
                " taskId=11: com.android.dialer/com.android.incallui.InCallActivity userId=0 visible=true\n",
            );
        let before = tasks::Tasks::parse(original.as_bytes()).unwrap();
        let during = tasks::Tasks::parse(incall.as_bytes()).unwrap();
        let button = serde_json::json!({
            "package":PACKAGE,"visible":true,"enabled":true,"password":false,
            "source":"native_accessibility","resource-id":"com.android.dialer:id/incall_end_call",
            "window_id":17,"bounds_array":[0,0,20,20],"clickable":true,"editable":false,
        });
        let missing = navigation(false);
        let mut fresh = missing.clone();
        fresh["nodes"].as_array_mut().unwrap().push(button.clone());
        fresh["window_context"]["visible_count"] =
            serde_json::json!(fresh["nodes"].as_array().unwrap().len());
        let mut ambiguous = fresh.clone();
        ambiguous["nodes"].as_array_mut().unwrap().push(button);
        ambiguous["window_context"]["visible_count"] =
            serde_json::json!(ambiguous["nodes"].as_array().unwrap().len());
        for failed_snapshot in [missing, ambiguous] {
            let mut calls =
                OriginalCallTasks::arm(tasks::Tasks::parse(original.as_bytes()).unwrap(), 7)
                    .unwrap();
            assert!(!failure_hangup_unattempted(Stage::Captured, &calls, None));
            calls.mark_dial_attempted(&before).unwrap();
            assert_eq!(calls.observe_incall(&during).unwrap(), Some(11));
            assert!(unique(&failed_snapshot, "incall_end_call").is_err());
            assert_eq!(calls.require_incall(&during).unwrap(), 11);
            assert!(!failure_hangup_unattempted(Stage::Connected, &calls, None));
            assert!(failure_hangup_unattempted(Stage::Captured, &calls, None));
            assert!(!failure_hangup_unattempted(
                Stage::Captured,
                &calls,
                Some(Instant::now())
            ));
            assert!(unique(&fresh, "incall_end_call").is_ok());
            // An uncertain actual effect would leave this existing ledger
            // marked. Neither a stale Captured enum nor a fresh UI re-arms it.
            calls.mark_hangup_attempted(&during).unwrap();
            assert!(!failure_hangup_unattempted(Stage::Captured, &calls, None));
            assert!(!failure_hangup_unattempted(
                Stage::HangupAttempted,
                &calls,
                None
            ));
            assert!(calls.mark_hangup_attempted(&during).is_err());
            assert!(!calls.can_finish_normal());
            assert!(!calls.observe_return(&during).unwrap());
            assert!(calls.observe_return(&before).unwrap());
            assert!(!failure_hangup_unattempted(Stage::Returned, &calls, None));
        }
    }
    #[test]
    fn telephone_preferences_reject_clipped_missing_and_ambiguous_navigation() {
        for vm in [false, true] {
            let actual = tab_preferences(&navigation(vm)).unwrap();
            assert_eq!(actual.last_tab, 2);
            assert_eq!(actual.has_active_voicemail_provider, vm);
        }
        // A fourth tab outside the visible capture cannot be relabeled as
        // the source-defined GONE state: the three remaining cells leave a gap.
        let mut clipped = navigation(true);
        clipped["nodes"].as_array_mut().unwrap().pop();
        clipped["window_context"]["visible_count"] = serde_json::json!(4);
        assert!(tab_preferences(&clipped).is_err());
        let mut missing = navigation(false);
        missing["nodes"].as_array_mut().unwrap().remove(2);
        missing["window_context"]["visible_count"] = serde_json::json!(3);
        assert!(tab_preferences(&missing).is_err());
        let mut duplicate = navigation(false);
        let row = duplicate["nodes"][1].clone();
        duplicate["nodes"].as_array_mut().unwrap().push(row);
        duplicate["window_context"]["visible_count"] = serde_json::json!(5);
        assert!(tab_preferences(&duplicate).is_err());
        let mut selected = navigation(false);
        selected["nodes"][1]["selected"] = serde_json::json!(true);
        assert!(tab_preferences(&selected).is_err());
        let mut incomplete = navigation(false);
        incomplete["window_context"]["truncated"] = serde_json::json!(true);
        assert!(tab_preferences(&incomplete).is_err());
    }
    #[test]
    fn telephone_number_readback_rejects_service_codes_extensions_and_foreign_text() {
        assert_eq!(
            normalized_number("+1 (202) 555-0123").as_deref(),
            Some("+12025550123")
        );
        for value in [
            "*21*+12025550123#",
            "+12025550123,7",
            "+12025550123;7",
            "tel:+12025550123",
            "+12025550123 ext 7",
            "+١٢٠٢٥٥٥٠١٢٣",
            "caller +12025550123",
            "+12025550123\n",
        ] {
            assert!(normalized_number(value).is_none(), "{value}");
        }
    }
    #[test]
    fn telephone_rendered_region_rejects_blank_replaced_bounds_and_outside_pixels() {
        let body =
            serde_json::json!({"window_context":{"selected_window":{"bounds":[10,20,50,40]}}});
        let node = serde_json::json!({"bounds_array":[12,22,48,38]});
        let blank = vec![0; 40 * 20 * 3];
        assert!(rendered("sample", &body, &node, [10, 20, 50, 40], 40, 20, &blank).is_err());
        let rgb = (0..40 * 20 * 3)
            .map(|n| if (n / 3) % 2 == 0 { 0 } else { 255 })
            .collect::<Vec<_>>();
        assert!(rendered("sample", &body, &node, [10, 20, 50, 40], 40, 20, &rgb).is_ok());
        assert!(rendered("sample", &body, &node, [0, 0, 40, 20], 40, 20, &rgb).is_err());
        let outside = serde_json::json!({"bounds_array":[9,22,48,38]});
        assert!(rendered("sample", &body, &outside, [10, 20, 50, 40], 40, 20, &rgb).is_err());
    }
}
