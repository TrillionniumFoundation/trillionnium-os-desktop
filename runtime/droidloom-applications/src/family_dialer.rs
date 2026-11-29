//! Original signed Dialer: fixed number editing and contact lookup through
//! one actual same-Main native UI owner. No phone, contact row, voice, message,
//! account or arbitrary selector action exists in this finite consumer.
//! Missing current contact/permission/controls retain an explicit partial result.
use droidloom_supervisor::control::application_probe::ApplicationInspection;
use droidloom_supervisor::control::{
    NativeApplicationInspector, NativeUiReply, NativeUiSelector, NativeUiSession,
    NativeUiTranscript, RetainedScopedWindowPixels,
};
use droidloom_supervisor::main_custody::RuntimeMainCustody;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

const PACKAGE: &str = "com.android.dialer";
const QUERY: &str = droidloom_supervisor::application_contacts_fixture::NAME;
const NUMBER: &str = "731";
const EDITED_NUMBER: &str = "739";
const APK_BYTES: u64 = 11_693_449;
const APK_SHA256: &str = "672ac9afb8cc4a2a9003245c58e1632114f03eca5240703a0011c9c52a594455";
const SIGNER_SHA256: &str = "28bbfe4a7b97e74681dc55c2fbb6ccb8d6c74963733f6af6ae74d8c3a6e879fd";
const SELECTION_SHA256: &str = "4abd5c5d0a8ac89e739b2ba6dd508435a1d355b9ce975ba5ceacb50c1ee4a4a0";
// Whole selected original APK and actual SDK resource/DEX readbacks. These
// source pins are not a saved UI observation or a live Contacts fixture lease.
const SOURCE_READBACKS: [&str; 4] = [
    "bfe7fd679b9e2fd9ff0b8745c0c3497201d02702c1c52c8acfb8cbb9d5756a52",
    "473521de1b2f4e06f8f35b401516098ccb92eac0e0c0f209050343d200ed54dd",
    "790d494b4494c2ad0643e55612c872bdfa267decbc45cf5c19e31608b8d582d9",
    "f99dc040beacf6ed1dedd09af8bdd4761b901f38cf472bc95aab3656a6114387",
];
const REQUESTS: usize = 40;
const CAPTURES: usize = 5;
const ACTIONS: u32 = 11;
const REPLY_BYTES: usize = 64 * 1024 * 1024;
const UI_GATE: &str = "dialer.ui";
pub(super) fn supports(package: &str) -> bool {
    package == PACKAGE
}
pub(super) fn additional_window_seconds() -> u64 {
    REQUESTS as u64 * (15 + 70 + 15) + CAPTURES as u64 * (2 * 15 + 2 * 15 + 2 * 15 + 20 + 60)
}
pub(super) fn max_extra_ui_commands() -> u32 {
    REQUESTS as u32 * 3 + CAPTURES as u32 * 7
}
pub(super) fn max_extra_actions() -> u32 {
    ACTIONS
}
pub(super) fn capture_count_bound() -> usize {
    CAPTURES
}
fn need(ok: bool, why: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(why.into()) }
}
fn before(end: Instant) -> Result<(), String> {
    need(Instant::now() < end, "dialer original deadline exhausted")
}
fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}
fn digest(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}
pub(super) fn require_application(a: &ApplicationInspection) -> Result<(), String> {
    need(
        a.package == PACKAGE
            && a.user == 0
            && (10_000..20_000).contains(&a.uid)
            && a.version_code == 2_900_000
            && a.apks.len() == 1,
        "dialer requires the exact selected user-zero original package/version/whole APK roster",
    )?;
    let apk = &a.apks[0];
    need(
        apk.name == "base.apk" && apk.bytes == APK_BYTES && apk.sha256 == APK_SHA256,
        "dialer complete live PM APK bytes differ from the original signed source",
    )
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
struct Rect([i64; 4]);
impl Rect {
    fn parse(v: &Value) -> Result<Self, String> {
        let a = v
            .as_array()
            .filter(|a| a.len() == 4)
            .ok_or("dialer rectangle absent")?;
        let n = a
            .iter()
            .map(Value::as_i64)
            .collect::<Option<Vec<_>>>()
            .ok_or("dialer noninteger rectangle")?;
        need(
            n.iter().all(|n| (0..=8192).contains(n)) && n[2] > n[0] && n[3] > n[1],
            "dialer rectangle bound",
        )?;
        Ok(Self([n[0], n[1], n[2], n[3]]))
    }
    fn contains(self, r: Self) -> bool {
        self.0[0] <= r.0[0] && self.0[1] <= r.0[1] && self.0[2] >= r.0[2] && self.0[3] >= r.0[3]
    }
    fn overlaps(self, r: Self) -> bool {
        self.0[0] < r.0[2] && r.0[0] < self.0[2] && self.0[1] < r.0[3] && r.0[1] < self.0[3]
    }
}
fn nodes(body: &Value) -> Result<&[Value], String> {
    let c = &body["window_context"];
    need(
        body["ok"] == true
            && c["root"]["package"] == PACKAGE
            && c["selected_window"]["root"]["package"] == PACKAGE
            && c["snapshot_complete"] == true
            && c["truncated"] == false
            && c["selected_window"]["focused"] == true
            && c["selected_window"]["display_id"] == 0,
        "dialer requires a complete focused native tree of the exact original package",
    )?;
    let ns = body["nodes"]
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= 2000)
        .ok_or("dialer actual nodes absent or oversized")?;
    let window = c["selected_window"]["window_id"]
        .as_i64()
        .ok_or("dialer selected window identity absent")?;
    need(
        c["null_child_count"] == 0
            && c["visible_count"].as_u64() == Some(ns.len() as u64)
            && ns.iter().all(|n| n["window_id"].as_i64() == Some(window)),
        "dialer snapshot has missing children or foreign-window nodes",
    )?;
    Ok(ns.as_slice())
}
fn usable(n: &Value) -> bool {
    n["package"] == PACKAGE
        && n["visible"] == true
        && n["enabled"] == true
        && n["password"] == false
        && n["source"] == "native_accessibility"
        && Rect::parse(&n["bounds_array"]).is_ok()
}
fn source_id(n: &Value, ids: &[&str]) -> bool {
    text(n, "resource-id")
        .strip_prefix(PACKAGE)
        .and_then(|v| v.strip_prefix(":id/"))
        .is_some_and(|v| ids.contains(&v))
}
fn unique<'a>(ns: &'a [Value], ids: &[&str]) -> Option<&'a Value> {
    let mut values = ns.iter().filter(|n| usable(n) && source_id(n, ids));
    let one = values.next()?;
    if values.next().is_some() {
        None
    } else {
        Some(one)
    }
}
fn empty_input(n: &Value) -> bool {
    let (Some(showing), Some(value), Some(actual)) = (
        n["showing-hint"].as_bool(),
        n["value"].as_str(),
        n["text"].as_str(),
    ) else {
        return false;
    };
    if showing {
        n["hint"]
            .as_str()
            .is_some_and(|hint| value.is_empty() && (actual.is_empty() || actual == hint))
    } else {
        value.is_empty() && actual.is_empty()
    }
}

fn input_is(n: &Value, value: &str) -> bool {
    if value.is_empty() {
        empty_input(n)
    } else {
        n["showing-hint"] == false && n["value"] == value && n["text"] == value
    }
}
fn ordinary_label(v: &str) -> bool {
    !v.trim().is_empty() && v.chars().count() <= 160 && !v.chars().any(char::is_control)
}
const TABS: [&str; 4] = [
    "speed_dial_tab",
    "call_log_tab",
    "contacts_tab",
    "voicemail_tab",
];
fn selected_tab(body: &Value) -> Result<Option<&'static str>, String> {
    let ns = nodes(body)?;
    let selected = TABS
        .iter()
        .filter(|id| unique(ns, &[id]).is_some_and(|n| n["selected"] == true))
        .copied()
        .collect::<Vec<_>>();
    Ok(if selected.len() == 1 {
        Some(selected[0])
    } else {
        None
    })
}
fn no_editor(body: &Value) -> Result<bool, String> {
    Ok(!nodes(body)?
        .iter()
        .any(|n| n["visible"] == true && n["editable"] == true))
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct ContactRow {
    name: String,
    name_bounds: Rect,
}
fn contacts(body: &Value) -> Result<Option<Vec<ContactRow>>, String> {
    if selected_tab(body)? != Some("contacts_tab") || !no_editor(body)? {
        return Ok(None);
    }
    let ns = nodes(body)?;
    let Some(list) =
        unique(ns, &["recycler_view"]).and_then(|n| Rect::parse(&n["bounds_array"]).ok())
    else {
        return Ok(None);
    };
    let mut rows = Vec::new();
    for n in ns
        .iter()
        .filter(|n| usable(n) && source_id(n, &["contact_name"]))
    {
        let r = Rect::parse(&n["bounds_array"])?;
        if !list.contains(r) || !ordinary_label(text(n, "text")) {
            return Ok(None);
        }
        rows.push(ContactRow {
            name: text(n, "text").into(),
            name_bounds: r,
        });
    }
    if rows.len() > 128 {
        return Err("dialer visible Contacts row bound exceeded".into());
    }
    rows.sort_by_key(|r| (r.name_bounds.0[1], r.name_bounds.0[0]));
    Ok(Some(rows))
}
fn contact_names(rows: &[ContactRow]) -> Vec<&str> {
    rows.iter().map(|r| r.name.as_str()).collect()
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct LookupRow {
    name: String,
    number_label: String,
    name_bounds: Rect,
    number_bounds: Rect,
    header_bounds: Rect,
}
fn lookup(body: &Value, chosen: &str) -> Result<Option<LookupRow>, String> {
    if chosen != QUERY {
        return Ok(None);
    }
    let ns = nodes(body)?;
    if !unique(ns, &["search_view"])
        .is_some_and(|n| role_matches(n, Role::SearchInput) && input_is(n, QUERY))
    {
        return Ok(None);
    }
    let Some(list) =
        unique(ns, &["recycler_view"]).and_then(|n| Rect::parse(&n["bounds_array"]).ok())
    else {
        return Ok(None);
    };
    let mut headers = ns
        .iter()
        .filter(|n| usable(n) && source_id(n, &["header"]))
        .collect::<Vec<_>>();
    headers.sort_by_key(|n| Rect::parse(&n["bounds_array"]).unwrap().0[1]);
    let Some(header) = headers.first() else {
        return Ok(None);
    };
    // These three literal translations are read from original all_contacts
    // 0x7f110051. SearchAdapter's HeaderViewHolder uses id/header. A directory
    // section or a suggestion is not accepted as the local CP2 segment.
    let local = |n: &Value| ["All contacts", "所有联系人", "所有聯絡人"].contains(&text(n, "text"));
    if !local(header) || headers.iter().filter(|n| local(n)).count() != 1 {
        return Ok(None);
    }
    let hr = Rect::parse(&header["bounds_array"])?;
    if !list.contains(hr) {
        return Ok(None);
    }
    let bottom = if let Some(n) = headers.get(1) {
        Rect::parse(&n["bounds_array"])?.0[1]
    } else {
        list.0[3]
    };
    let names = ns
        .iter()
        .filter(|n| usable(n) && source_id(n, &["primary"]) && text(n, "text") == chosen)
        .filter(|n| {
            Rect::parse(&n["bounds_array"])
                .is_ok_and(|r| list.contains(r) && r.0[1] >= hr.0[3] && r.0[3] <= bottom)
        })
        .collect::<Vec<_>>();
    if names.len() != 1 {
        return Ok(None);
    }
    let primary = names[0];
    let pr = Rect::parse(&primary["bounds_array"])?;
    // Match primary and secondary in the smallest complete source row, not
    // arbitrary text anywhere on the screen or a separate remote result.
    let mut cards = ns
        .iter()
        .filter(|n| usable(n) && text(n, "class") == "android.widget.RelativeLayout")
        .filter_map(|n| Rect::parse(&n["bounds_array"]).ok())
        .filter(|r| list.contains(*r) && r.contains(pr) && r.0[1] >= hr.0[3] && r.0[3] <= bottom)
        .collect::<Vec<_>>();
    cards.sort_by_key(|r| (r.0[2] - r.0[0]) * (r.0[3] - r.0[1]));
    cards.dedup();
    let Some(card) = cards.first() else {
        return Ok(None);
    };
    if ns
        .iter()
        .filter(|n| {
            usable(n)
                && source_id(n, &["primary"])
                && Rect::parse(&n["bounds_array"]).is_ok_and(|r| card.contains(r))
        })
        .count()
        != 1
    {
        return Ok(None);
    }
    let numbers = ns
        .iter()
        .filter(|n| {
            usable(n)
                && source_id(n, &["secondary"])
                && Rect::parse(&n["bounds_array"])
                    .is_ok_and(|r| card.contains(r) && r.0[1] >= pr.0[3])
        })
        .collect::<Vec<_>>();
    if numbers.len() != 1
        || !ordinary_label(text(numbers[0], "text"))
        || text(numbers[0], "text")
            .chars()
            .filter(char::is_ascii_digit)
            .collect::<String>()
            != droidloom_supervisor::application_contacts_fixture::NUMBER
    {
        return Ok(None);
    }
    let nr = Rect::parse(&numbers[0]["bounds_array"])?;
    Ok(Some(LookupRow {
        name: chosen.to_owned(),
        number_label: text(numbers[0], "text").into(),
        name_bounds: pr,
        number_bounds: nr,
        header_bounds: hr,
    }))
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
enum Role {
    Contacts,
    RestoreSpeedDial,
    SearchEntry,
    SearchInput,
    SearchBack,
    Keypad,
    Digits,
    DialpadBack,
}
fn role_matches(n: &Value, role: Role) -> bool {
    if !usable(n) {
        return false;
    }
    match role {
        Role::SearchInput => {
            source_id(n, &["search_view"])
                && n["editable"] == true
                && text(n, "class").ends_with("EditText")
        }
        Role::Digits => {
            source_id(n, &["digits"])
                && n["editable"] == true
                && text(n, "class").ends_with("DigitsEditText")
        }
        other => {
            n["editable"] == false
                && n["clickable"] == true
                && source_id(
                    n,
                    match other {
                        Role::Contacts => &["contacts_tab"],
                        Role::RestoreSpeedDial => &["speed_dial_tab"],
                        Role::SearchEntry => &["search_view_container"],
                        Role::SearchBack => &["search_back_button"],
                        Role::Keypad => &["fab"],
                        Role::DialpadBack => &["dialpad_back"],
                        _ => &[],
                    },
                )
        }
    }
}
fn role_context(body: &Value, n: &Value, role: Role) -> Result<bool, String> {
    let ns = nodes(body)?;
    let r = Rect::parse(&n["bounds_array"])?;
    if !Rect::parse(&body["window_context"]["selected_window"]["bounds"])?.contains(r) {
        return Ok(false);
    }
    let unique_role = ns.iter().filter(|v| role_matches(v, role)).count() == 1;
    if !unique_role {
        return Ok(false);
    }
    Ok(match role {
        Role::Contacts => {
            no_editor(body)?
                && selected_tab(body)?
                    .is_some_and(|t| ["contacts_tab", "speed_dial_tab"].contains(&t))
        }
        Role::RestoreSpeedDial => no_editor(body)? && selected_tab(body)? == Some("contacts_tab"),
        Role::SearchEntry => {
            no_editor(body)?
                && selected_tab(body)? == Some("contacts_tab")
                && unique(ns, &["search_box_start_search"])
                    .is_some_and(|v| Rect::parse(&v["bounds_array"]).is_ok_and(|t| r.contains(t)))
        }
        Role::Keypad => no_editor(body)? && selected_tab(body)? == Some("contacts_tab"),
        Role::SearchInput | Role::SearchBack => {
            unique(ns, &["search_view"]).is_some_and(|v| role_matches(v, Role::SearchInput))
                && unique(ns, &["search_back_button"])
                    .is_some_and(|v| role_matches(v, Role::SearchBack))
                && !ns.iter().any(|v| {
                    v["visible"] == true && v["editable"] == true && !source_id(v, &["search_view"])
                })
        }
        Role::Digits | Role::DialpadBack => {
            unique(ns,&["digits"]).is_some_and(|v|role_matches(v,Role::Digits))
            &&unique(ns,&["dialpad_back"]).is_some_and(|v|role_matches(v,Role::DialpadBack))
            // Dialpad filtering may expose the same search field. Only its
            // source-defined digits may be written in this route.
            &&!ns.iter().any(|v|v["visible"]==true&&v["editable"]==true&&!source_id(v,&["digits","search_view"]))
        }
    })
}
fn allowed_write(role: Role, node: &Value, value: &str) -> bool {
    match role {
        Role::SearchInput => {
            (input_is(node, "") && value == QUERY) || (input_is(node, QUERY) && value.is_empty())
        }
        Role::Digits => {
            (input_is(node, "") && value == NUMBER)
                || (input_is(node, NUMBER) && (value == EDITED_NUMBER || value.is_empty()))
                || (input_is(node, EDITED_NUMBER) && value.is_empty())
        }
        _ => false,
    }
}
#[derive(Clone, Debug, Serialize)]
struct TextPixels {
    sha256: String,
    contrast: u8,
    edges: usize,
}
fn text_pixels(
    rgb: &[u8],
    width: usize,
    height: usize,
    w: Rect,
    r: Rect,
) -> Result<TextPixels, String> {
    need(
        w.contains(r)
            && width == (w.0[2] - w.0[0]) as usize
            && height == (w.0[3] - w.0[1]) as usize
            && rgb.len() == width * height * 3,
        "dialer text crop differs from its actual window",
    )?;
    let rw = (r.0[2] - r.0[0]) as usize;
    let rh = (r.0[3] - r.0[1]) as usize;
    need(
        rw >= 12 && rh >= 8 && rw.checked_mul(rh).is_some_and(|n| n <= 1024 * 1024),
        "dialer text crop exceeds fixed dimensions",
    )?;
    let mut raw = Vec::with_capacity(rw * rh * 3);
    let mut low = 255u8;
    let mut high = 0u8;
    let mut edges = 0;
    let mut columns = std::collections::BTreeSet::new();
    let mut rows = std::collections::BTreeSet::new();
    for y in 0..rh {
        let off = 3 * ((y + (r.0[1] - w.0[1]) as usize) * width + (r.0[0] - w.0[0]) as usize);
        let row = &rgb[off..off + 3 * rw];
        raw.extend_from_slice(row);
        for x in 0..rw {
            let px = &row[3 * x..3 * x + 3];
            low = low.min(*px.iter().min().unwrap());
            high = high.max(*px.iter().max().unwrap());
            if x > 0
                && px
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
        "dialer title/author region is blank or lacks actual rendered variation",
    )?;
    Ok(TextPixels {
        sha256: digest(&raw),
        contrast: high - low,
        edges,
    })
}

struct Target {
    selector: NativeUiSelector,
    node: Value,
    dump: usize,
    role: Role,
}
fn target(trace: &Trace, dump: usize, role: Role) -> Result<Option<Target>, String> {
    let body = trace.body(dump)?;
    let ns = nodes(body)?;
    let candidates = ns
        .iter()
        .filter(|n| role_matches(n, role))
        .collect::<Vec<_>>();
    if candidates.len() != 1 {
        return Ok(None);
    }
    let n = candidates[0];
    if !role_context(body, n, role)? {
        return Ok(None);
    }
    let id = text(n, "resource-id");
    if id.is_empty() || ns.iter().filter(|v| text(v, "resource-id") == id).count() != 1 {
        return Ok(None);
    }
    Ok(Some(Target {
        selector: NativeUiSelector::resource_id(id)
            .map_err(|e| e.to_string())?
            .enabled(),
        node: n.clone(),
        dump,
        role,
    }))
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
enum Operation {
    Dump,
    Click,
    SetText,
}
struct Step {
    operation: Operation,
    reply: NativeUiReply,
    target: Option<(usize, Role, Value)>,
    written: Option<&'static str>,
}
struct Frame {
    before: usize,
    after: usize,
    pixels: RetainedScopedWindowPixels,
    text_pixels: BTreeMap<Rect, TextPixels>,
}
struct Trace {
    steps: Vec<Step>,
    frames: Vec<Frame>,
}
fn actual_action(
    reply: &Value,
    node: &Value,
    role: Role,
    written: Option<&str>,
) -> Result<(), String> {
    need(reply["ok"] == true, "dialer actual action failed")?;
    if let Some(value) = written {
        need(
            allowed_write(role, node, value)
                && reply["performed"] == "set-text"
                && reply["characters"].as_u64() == Some(value.chars().count() as u64)
                && reply["readback_verified"] == true,
            "dialer text action escaped its exact owned value transition",
        )
    } else {
        need(
            !matches!(role, Role::Digits | Role::SearchInput)
                && node["clickable"] == true
                && reply["performed"] == "click"
                && [
                    "resource-id",
                    "text",
                    "content-desc",
                    "window_id",
                    "bounds_array",
                ]
                .iter()
                .all(|k| reply["target"][*k] == node[*k])
                && Rect::parse(&reply["actual_target"]["bounds_array"])?
                    == Rect::parse(&node["bounds_array"])?,
            "dialer actual click escaped the unique observed source control",
        )
    }
}
impl Trace {
    fn new() -> Self {
        Self {
            steps: Vec::new(),
            frames: Vec::new(),
        }
    }
    fn requests(&self) -> usize {
        self.steps
            .iter()
            .map(|s| {
                if s.operation == Operation::SetText {
                    2
                } else {
                    1
                }
            })
            .sum()
    }
    fn actions(&self) -> u32 {
        self.steps
            .iter()
            .filter(|s| s.operation != Operation::Dump)
            .count() as u32
    }
    fn counts(&self) -> (u32, u32) {
        (
            self.requests() as u32 * 3 + self.frames.len() as u32 * 7,
            self.actions(),
        )
    }
    fn reserve(&self, n: usize, action: bool, end: Instant) -> Result<(), String> {
        before(end)?;
        need(
            self.requests() + n <= REQUESTS && self.actions() + u32::from(action) <= ACTIONS,
            "dialer source request/action bound exhausted",
        )
    }
    fn body(&self, index: usize) -> Result<&Value, String> {
        self.steps
            .get(index)
            .map(|s| s.reply.body())
            .ok_or("dialer retained reply index absent".into())
    }
    fn dump(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        end: Instant,
    ) -> Result<usize, String> {
        self.reserve(1, false, end)?;
        let reply = s.dump(i)?;
        let index = self.steps.len();
        self.steps.push(Step {
            operation: Operation::Dump,
            reply,
            target: None,
            written: None,
        });
        self.guard_step(index)?;
        Ok(index)
    }
    fn click(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        t: Target,
        end: Instant,
    ) -> Result<usize, String> {
        self.reserve(1, true, end)?;
        let reply = s.click(i, t.selector)?;
        let index = self.steps.len();
        self.steps.push(Step {
            operation: Operation::Click,
            reply,
            target: Some((t.dump, t.role, t.node)),
            written: None,
        });
        self.guard_step(index)?;
        Ok(index)
    }

    fn write(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        t: Target,
        value: &'static str,
        end: Instant,
    ) -> Result<usize, String> {
        need(
            allowed_write(t.role, &t.node, value),
            "dialer refuses unknown or pre-existing input",
        )?;
        self.reserve(2, true, end)?;
        let reply = s.set_text(i, t.selector, value)?;
        let index = self.steps.len();
        self.steps.push(Step {
            operation: Operation::SetText,
            reply,
            target: Some((t.dump, t.role, t.node)),
            written: Some(value),
        });
        self.guard_step(index)?;
        Ok(index)
    }

    fn guard_step(&self, index: usize) -> Result<(), String> {
        let step = self.steps.get(index).ok_or("dialer step absent")?;
        need(
            step.reply.body()["ok"] == true,
            "dialer actual reply failed",
        )?;
        need(
            self.steps
                .iter()
                .map(|s| s.reply.body().to_string().len())
                .sum::<usize>()
                <= REPLY_BYTES,
            "dialer retained reply bound exhausted",
        )?;
        if let Some((origin, role, node)) = &step.target {
            need(
                *origin < index
                    && self.steps[*origin].operation == Operation::Dump
                    && nodes(self.body(*origin)?)?.iter().any(|v| v == node)
                    && role_matches(node, *role)
                    && role_context(self.body(*origin)?, node, *role)?,
                "dialer action is detached from its exact observed source role",
            )?;
            need(
                (step.operation == Operation::SetText) == step.written.is_some(),
                "dialer action/write envelope differs",
            )?;
            actual_action(step.reply.body(), node, *role, step.written)?;
        } else {
            need(
                step.operation == Operation::Dump && step.written.is_none(),
                "dialer action has no actual observed target",
            )?;
            nodes(step.reply.body())?;
        }
        Ok(())
    }
    fn frame(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        end: Instant,
    ) -> Result<usize, String> {
        need(
            self.frames.len() < CAPTURES,
            "dialer capture bound exceeded",
        )?;
        self.reserve(2, false, end)?;
        let a = self.dump(s, i, end)?;
        let pixels = s.scoped_window_pixels(i)?;
        let z = self.dump(s, i, end)?;
        let before_body = self.body(a)?;
        let after_body = self.body(z)?;
        let ns = nodes(before_body)?;
        nodes(after_body)?;
        let w = Rect::parse(&before_body["window_context"]["selected_window"]["bounds"])?;
        need(
            before_body["window_context"]["selected_window"]["window_id"]
                == after_body["window_context"]["selected_window"]["window_id"]
                && before_body["window_context"]["selected_window"]["bounds"]
                    == after_body["window_context"]["selected_window"]["bounds"],
            "dialer native window changed across actual scoped pixels",
        )?;
        let cmp = pixels.comparison()?;
        let b = &cmp["window"]["bounds"];
        need(
            w == Rect([
                b["left"].as_i64().ok_or("pixel left")?,
                b["top"].as_i64().ok_or("pixel top")?,
                b["right"].as_i64().ok_or("pixel right")?,
                b["bottom"].as_i64().ok_or("pixel bottom")?,
            ]),
            "dialer UI and decoded pixel bounds differ",
        )?;
        let mut text_regions = BTreeMap::new();
        for n in ns.iter().filter(|n| {
            usable(n)
                && source_id(
                    n,
                    &[
                        "contact_name",
                        "primary",
                        "secondary",
                        "digits",
                        "search_view",
                        "header",
                    ],
                )
        }) {
            let r = Rect::parse(&n["bounds_array"])?;
            if nodes(after_body)?.iter().any(|z| {
                usable(z)
                    && z["resource-id"] == n["resource-id"]
                    && z["text"] == n["text"]
                    && Rect::parse(&z["bounds_array"]) == Ok(r)
            }) {
                if let Ok(p) = text_pixels(
                    pixels.rgb(),
                    pixels.width() as usize,
                    pixels.height() as usize,
                    w,
                    r,
                ) {
                    text_regions.insert(r, p);
                }
            }
        }
        need(
            text_regions.len() <= 128,
            "dialer text region bound exceeded",
        )?;
        let index = self.frames.len();
        self.frames.push(Frame {
            before: a,
            after: z,
            pixels: pixels.into_retained()?,
            text_pixels: text_regions,
        });
        Ok(index)
    }
    fn guard(&self, t: &NativeUiTranscript) -> Result<(), String> {
        need(
            self.requests() <= REQUESTS
                && self.actions() <= ACTIONS
                && self.frames.len() <= CAPTURES
                && self
                    .steps
                    .iter()
                    .map(|s| s.reply.body().to_string().len())
                    .sum::<usize>()
                    <= REPLY_BYTES,
            "dialer retained sequence exceeds fixed source resources",
        )?;
        for index in 0..self.steps.len() {
            self.guard_step(index)?;
        }
        for f in &self.frames {
            need(
                f.before < f.after
                    && self.steps[f.before].operation == Operation::Dump
                    && self.steps[f.after].operation == Operation::Dump,
                "dialer capture lost native tree bookends",
            )?;
            f.pixels.require_transcript(t)?;
        }
        Ok(())
    }
}

fn text_present(frame: &Frame, rect: Rect) -> bool {
    frame.text_pixels.contains_key(&rect)
}
fn contacts_frame(trace: &Trace, index: usize) -> Result<Option<Vec<ContactRow>>, String> {
    let f = trace
        .frames
        .get(index)
        .ok_or("dialer Contacts frame absent")?;
    let a = contacts(trace.body(f.before)?)?;
    let z = contacts(trace.body(f.after)?)?;
    Ok(a.zip(z).filter(|(a, z)| a == z).map(|(a, _)| a))
}
fn lookup_frame(trace: &Trace, index: usize, chosen: &str) -> Result<Option<LookupRow>, String> {
    let f = trace
        .frames
        .get(index)
        .ok_or("dialer lookup frame absent")?;
    let a = lookup(trace.body(f.before)?, chosen)?;
    let z = lookup(trace.body(f.after)?, chosen)?;
    Ok(a.zip(z)
        .filter(|(a, z)| {
            a == z
                && [a.name_bounds, a.number_bounds, a.header_bounds]
                    .iter()
                    .all(|r| text_present(f, *r))
        })
        .map(|(a, _)| a))
}
fn number_frame(trace: &Trace, index: usize, value: &str) -> Result<bool, String> {
    let f = trace
        .frames
        .get(index)
        .ok_or("dialer number frame absent")?;
    let mut observed = None;
    for at in [f.before, f.after] {
        let b = trace.body(at)?;
        let ns = nodes(b)?;
        let Some(n) =
            unique(ns, &["digits"]).filter(|n| role_matches(n, Role::Digits) && input_is(n, value))
        else {
            return Ok(false);
        };
        if !role_context(b, n, Role::Digits)? {
            return Ok(false);
        }
        let r = Rect::parse(&n["bounds_array"])?;
        if !text_present(f, r) || observed.is_some_and(|old| old != r) {
            return Ok(false);
        }
        observed = Some(r);
    }
    Ok(true)
}
#[derive(Clone, Debug)]
struct NumbersFlow {
    keypad: usize,
    typed: usize,
    first: usize,
    edited: usize,
    second: usize,
    cleared: usize,
    clear_readback: usize,
    back: usize,
    returned: usize,
}
#[derive(Clone, Debug)]
struct LookupFlow {
    opened: usize,
    typed: usize,
    frame: usize,
    cleared: usize,
    clear_readback: usize,
    back: usize,
    returned: usize,
    chosen: String,
}
#[derive(PartialEq)]
struct Sealed {
    main: RuntimeMainCustody,
    application: ApplicationInspection,
    task: u32,
    journal: PathBuf,
}
pub(super) struct DialerExecution {
    trace: Trace,
    original_tab: Option<&'static str>,
    initial_contacts: Option<usize>,
    numbers: Option<NumbersFlow>,
    lookup: Option<LookupFlow>,
    restored: Option<usize>,
    pending_input: Option<(Role, &'static str)>,
    stop: &'static str,
    original_end: Instant,
    sealed: OnceCell<Sealed>,
}
impl DialerExecution {
    fn write(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        t: Target,
        value: &'static str,
    ) -> Result<usize, String> {
        let role = t.role;
        let at = self.trace.write(s, i, t, value, self.original_end)?;
        self.pending_input = if value.is_empty() {
            None
        } else {
            Some((role, value))
        };
        Ok(at)
    }
    // This is only cleanup of our acknowledged fixed text. Unknown action
    // results poison NativeUiSession and are never repeated, including cleanup.
    fn clear_owned(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
    ) -> Result<(), String> {
        let Some((role, value)) = self.pending_input else {
            return Ok(());
        };
        let d = self.trace.dump(s, i, self.original_end)?;
        let t =
            target(&self.trace, d, role)?.ok_or("dialer owned input disappeared before cleanup")?;
        need(
            input_is(&t.node, value),
            "dialer cleanup refuses input changed by another actor",
        )?;
        self.write(s, i, t, "")?;
        let after = self.trace.dump(s, i, self.original_end)?;
        need(
            target(&self.trace, after, role)?.is_some_and(|t| input_is(&t.node, "")),
            "dialer exact owned text cleanup lacks actual empty readback",
        )
    }
    fn stop(&mut self, why: &'static str) {
        self.stop = why;
    }
}
fn execute(
    e: &mut DialerExecution,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
) -> Result<(), String> {
    let end = e.original_end;
    let mut current = e.trace.dump(s, i, end)?;
    let original = selected_tab(e.trace.body(current)?)?;
    if !matches!(original, Some("contacts_tab" | "speed_dial_tab"))
        || !no_editor(e.trace.body(current)?)?
    {
        e.stop("pre_existing_editor_or_unsupported_start_route_preserved");
        return Ok(());
    }
    e.original_tab = original;
    if original != Some("contacts_tab") {
        let Some(t) = target(&e.trace, current, Role::Contacts)? else {
            e.stop("actual_contacts_tab_unavailable");
            return Ok(());
        };
        e.trace.click(s, i, t, end)?;
        current = e.trace.dump(s, i, end)?;
    }
    if contacts(e.trace.body(current)?)?.is_none() {
        e.stop("actual_contacts_list_or_permission_unavailable");
        return Ok(());
    }
    let initial = e.trace.frame(s, i, end)?;
    let Some(rows) = contacts_frame(&e.trace, initial)? else {
        e.stop("contacts_list_changed_across_scoped_pixels");
        return Ok(());
    };
    e.initial_contacts = Some(initial);
    current = e.trace.frames[initial].after;

    let Some(key) = target(&e.trace, current, Role::Keypad)? else {
        e.stop("source_keypad_entry_unavailable");
        return Ok(());
    };
    let keypad = e.trace.click(s, i, key, end)?;
    current = e.trace.dump(s, i, end)?;
    let Some(digits) = target(&e.trace, current, Role::Digits)? else {
        e.stop("actual_number_editor_unavailable");
        return Ok(());
    };
    if !empty_input(&digits.node) {
        e.stop("existing_number_preserved");
        return Ok(());
    }
    let typed = e.write(s, i, digits, NUMBER)?;
    let first = e.trace.frame(s, i, end)?;
    if !number_frame(&e.trace, first, NUMBER)? {
        e.stop("actual_first_number_pixels_or_readback_unverified");
        return Ok(());
    }
    let input = target(&e.trace, e.trace.frames[first].after, Role::Digits)?
        .ok_or("dialer first number editor lost")?;
    let edited = e.write(s, i, input, EDITED_NUMBER)?;
    let second = e.trace.frame(s, i, end)?;
    if !number_frame(&e.trace, second, EDITED_NUMBER)? {
        e.stop("actual_edited_number_pixels_or_readback_unverified");
        return Ok(());
    }
    let input = target(&e.trace, e.trace.frames[second].after, Role::Digits)?
        .ok_or("dialer edited number editor lost")?;
    let cleared = e.write(s, i, input, "")?;
    let clear_readback = e.trace.dump(s, i, end)?;
    if !target(&e.trace, clear_readback, Role::Digits)?.is_some_and(|t| input_is(&t.node, "")) {
        e.stop("number_clear_readback_unverified");
        return Ok(());
    }
    let Some(back) = target(&e.trace, clear_readback, Role::DialpadBack)? else {
        e.stop("source_dialpad_back_unavailable");
        return Ok(());
    };
    let back = e.trace.click(s, i, back, end)?;
    let returned = e.trace.frame(s, i, end)?;
    let Some(returned_rows) = contacts_frame(&e.trace, returned)? else {
        e.stop("actual_contacts_return_unverified");
        return Ok(());
    };
    if contact_names(&rows) != contact_names(&returned_rows) {
        e.stop("visible_contacts_changed_after_number_route");
        return Ok(());
    }
    e.numbers = Some(NumbersFlow {
        keypad,
        typed,
        first,
        edited,
        second,
        cleared,
        clear_readback,
        back,
        returned,
    });
    current = e.trace.frames[returned].after;
    let chosen = QUERY.to_owned();
    if let Some(entry) = target(&e.trace, current, Role::SearchEntry)? {
        let opened = e.trace.click(s, i, entry, end)?;
        current = e.trace.dump(s, i, end)?;
        let Some(input) = target(&e.trace, current, Role::SearchInput)? else {
            e.stop("source_contact_search_editor_unavailable");
            return Ok(());
        };
        if !empty_input(&input.node) {
            e.stop("pre_existing_contact_query_preserved");
            return Ok(());
        }
        let typed = e.write(s, i, input, QUERY)?;
        let mut ready = false;
        for _ in 0..3 {
            current = e.trace.dump(s, i, end)?;
            if lookup(e.trace.body(current)?, &chosen)?.is_some() {
                ready = true;
                break;
            }
        }
        let found = if ready {
            let frame = e.trace.frame(s, i, end)?;
            if lookup_frame(&e.trace, frame, &chosen)?.is_some() {
                Some(frame)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(frame) = found {
            let input = target(&e.trace, e.trace.frames[frame].after, Role::SearchInput)?
                .ok_or("dialer owned lookup input lost")?;
            let cleared = e.write(s, i, input, "")?;
            let clear_readback = e.trace.dump(s, i, end)?;
            if !target(&e.trace, clear_readback, Role::SearchInput)?
                .is_some_and(|t| input_is(&t.node, ""))
            {
                e.stop("search_clear_readback_unverified");
                return Ok(());
            }
            let Some(back) = target(&e.trace, clear_readback, Role::SearchBack)? else {
                e.stop("source_search_back_unavailable");
                return Ok(());
            };
            let back = e.trace.click(s, i, back, end)?;
            let returned = e.trace.dump(s, i, end)?;
            if contacts(e.trace.body(returned)?)?
                .is_some_and(|r| contact_names(&r) == contact_names(&rows))
            {
                e.lookup = Some(LookupFlow {
                    opened,
                    typed,
                    frame,
                    cleared,
                    clear_readback,
                    back,
                    returned,
                    chosen,
                });
                current = returned;
                e.stop("number_edit_lookup_and_both_native_returns_observed");
            } else {
                e.stop("visible_contacts_not_restored_after_lookup");
                return Ok(());
            }
        } else {
            e.stop("matching_local_contact_and_rendered_result_unavailable");
            return Ok(());
        }
    } else {
        e.stop("source_contact_search_entry_unavailable")
    }
    if original == Some("speed_dial_tab") {
        let Some(t) = target(&e.trace, current, Role::RestoreSpeedDial)? else {
            e.stop("original_tab_restore_control_unavailable");
            return Ok(());
        };
        e.trace.click(s, i, t, end)?;
        current = e.trace.dump(s, i, end)?;
    }
    if selected_tab(e.trace.body(current)?)? == original && no_editor(e.trace.body(current)?)? {
        e.restored = Some(current)
    } else {
        e.stop("original_visible_route_not_restored")
    }
    Ok(())
}
pub(super) fn run(
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    package: &str,
    lease: &super::family_dialer_fixture::LiveContactLease,
    main: &RuntimeMainCustody,
    end: Instant,
) -> Result<DialerExecution, String> {
    need(supports(package), "dialer factory package differs")?;
    before(end)?;
    lease.require_for_dialer(main, end)?;
    need(
        lease.name() == QUERY
            && lease.number() == droidloom_supervisor::application_contacts_fixture::NUMBER,
        "dialer fixed lease subject changed",
    )?;
    let mut e = DialerExecution {
        trace: Trace::new(),
        original_tab: None,
        initial_contacts: None,
        numbers: None,
        lookup: None,
        restored: None,
        pending_input: None,
        stop: "not_started",
        original_end: end,
        sealed: OnceCell::new(),
    };
    execute(&mut e, s, i)?;
    e.clear_owned(s, i)?;
    before(end)?;
    Ok(e)
}
fn click_role(trace: &Trace, at: usize, role: Role) -> bool {
    trace.steps.get(at).is_some_and(|s| {
        s.operation == Operation::Click && s.target.as_ref().is_some_and(|t| t.1 == role)
    })
}
fn write_role(trace: &Trace, at: usize, role: Role, value: &str) -> bool {
    trace.steps.get(at).is_some_and(|s| {
        s.operation == Operation::SetText
            && s.written == Some(value)
            && s.target.as_ref().is_some_and(|t| t.1 == role)
    })
}
fn ordered(indices: &[usize]) -> bool {
    indices.windows(2).all(|p| p[0] < p[1])
}
impl DialerExecution {
    pub(super) fn counts(&self) -> (u32, u32) {
        self.trace.counts()
    }
    pub(super) fn guard_immutable(&self, t: &NativeUiTranscript) -> Result<(), String> {
        require_application(t.engine().application())?;
        self.trace.guard(t)?;
        need(
            self.pending_input.is_none(),
            "dialer retained input is not restored",
        )?;
        if let Some(n) = &self.numbers {
            let initial = self
                .initial_contacts
                .ok_or("dialer initial Contacts capture absent")?;
            let rows =
                contacts_frame(&self.trace, initial)?.ok_or("dialer Contacts source changed")?;
            let returned =
                contacts_frame(&self.trace, n.returned)?.ok_or("dialer number return changed")?;
            let a = &self.trace.frames[n.first];
            let z = &self.trace.frames[n.second];
            let ret = &self.trace.frames[n.returned];
            need(
                ordered(&[
                    self.trace.frames[initial].after,
                    n.keypad,
                    n.typed,
                    a.before,
                    a.after,
                    n.edited,
                    z.before,
                    z.after,
                    n.cleared,
                    n.clear_readback,
                    n.back,
                    ret.before,
                    ret.after,
                ]) && click_role(&self.trace, n.keypad, Role::Keypad)
                    && click_role(&self.trace, n.back, Role::DialpadBack)
                    && write_role(&self.trace, n.typed, Role::Digits, NUMBER)
                    && write_role(&self.trace, n.edited, Role::Digits, EDITED_NUMBER)
                    && write_role(&self.trace, n.cleared, Role::Digits, "")
                    && number_frame(&self.trace, n.first, NUMBER)?
                    && number_frame(&self.trace, n.second, EDITED_NUMBER)?
                    && target(&self.trace, n.clear_readback, Role::Digits)?
                        .is_some_and(|v| input_is(&v.node, ""))
                    && contact_names(&rows) == contact_names(&returned),
                "dialer number/edit/clear/return lost actual source ownership",
            )?;
        }
        if let Some(q) = &self.lookup {
            let n = self
                .numbers
                .as_ref()
                .ok_or("dialer lookup cannot substitute missing number route")?;
            let initial = self
                .initial_contacts
                .ok_or("dialer original Contacts observation absent")?;
            let rows = contacts_frame(&self.trace, initial)?
                .ok_or("dialer initial Contacts observation invalid")?;
            let frame = &self.trace.frames[q.frame];
            need(
                q.chosen == QUERY
                    && ordered(&[
                        self.trace.frames[n.returned].after,
                        q.opened,
                        q.typed,
                        frame.before,
                        frame.after,
                        q.cleared,
                        q.clear_readback,
                        q.back,
                        q.returned,
                    ])
                    && click_role(&self.trace, q.opened, Role::SearchEntry)
                    && click_role(&self.trace, q.back, Role::SearchBack)
                    && write_role(&self.trace, q.typed, Role::SearchInput, QUERY)
                    && write_role(&self.trace, q.cleared, Role::SearchInput, "")
                    && lookup_frame(&self.trace, q.frame, &q.chosen)?.is_some()
                    && target(&self.trace, q.clear_readback, Role::SearchInput)?
                        .is_some_and(|v| input_is(&v.node, ""))
                    && contacts(self.trace.body(q.returned)?)?
                        .is_some_and(|r| contact_names(&r) == contact_names(&rows)),
                "dialer lookup lost its original local name, exact public query, rendered row or source return",
            )?;
        }
        if let Some(last) = self.restored {
            need(
                self.numbers
                    .as_ref()
                    .is_some_and(|n| self.trace.frames[n.returned].after <= last)
                    && self.lookup.as_ref().is_none_or(|q| q.returned <= last)
                    && selected_tab(self.trace.body(last)?)? == self.original_tab
                    && no_editor(self.trace.body(last)?)?,
                "dialer final route differs from actual original visible route",
            )?;
        }
        let now = Sealed {
            main: t.engine().facts().main.clone(),
            application: t.engine().application().clone(),
            task: t.task(),
            journal: t.journal().into(),
        };
        if let Some(old) = self.sealed.get() {
            need(*old == now, "dialer finished owner changed")?
        } else {
            before(self.original_end)?;
            self.sealed.set(now).map_err(|_| "dialer sealed twice")?
        }
        Ok(())
    }
    pub(super) fn completed_gates(&self) -> Vec<&'static str> {
        if self.sealed.get().is_some()
            && self.numbers.is_some()
            && self.lookup.is_some()
            && self.restored.is_some()
        {
            vec![UI_GATE]
        } else {
            Vec::new()
        }
    }
    pub(super) fn comparison(&self) -> Result<Value, String> {
        let found = self
            .lookup
            .as_ref()
            .map(|q| lookup_frame(&self.trace, q.frame, &q.chosen))
            .transpose()?
            .flatten();
        Ok(
            json!({"schema":"droidloom.dialer-actual-local-ui.v1","package":PACKAGE,
            "source_selection_sha256":SELECTION_SHA256,"source_original_apk_sha256":APK_SHA256,
            "source_signer_sha256":SIGNER_SHA256,"source_static_readback_sha256":SOURCE_READBACKS,
            "fixed_public_query":QUERY,"number_edit_values":[NUMBER,EDITED_NUMBER,""],
            "actual_requests":self.trace.requests(),"actual_input_actions":self.trace.actions(),"actual_commands":self.trace.counts().0,
            "stop":self.stop,"number_route_observed":self.numbers.is_some(),"lookup_observed":self.lookup.is_some(),
            "original_visible_tab":self.original_tab,"original_visible_tab_restored":self.restored.is_some(),
            "matching_contact":found.map(|r|json!({"name_sha256":digest(r.name.as_bytes()),"number_label_sha256":digest(r.number_label.as_bytes()),
                "name_bounds":r.name_bounds,"number_bounds":r.number_bounds,"header_bounds":r.header_bounds})),
            "actual_scoped_pixels":self.trace.frames.iter().map(|f|f.pixels.comparison()).collect::<Result<Vec<_>,_>>()?,
            "completed_business_gates":self.completed_gates(),"pending_gates":["dialer.call","dialer.history"],
            "contacts_provider_record_identity_proven_by_retained_case_lease":true,"complete_private_history_preservation_proven":false,
            "personal_contact_name_sent_as_query":false,"call_contact_click_message_otp_or_account_mutation_attempted":false,
            "pre_existing_input_overwritten":false,"runtime_qualified":false,"production_ready":false,"comparison_only":true}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use droidloom_supervisor::control::application_probe::{InstalledApk, RuntimeEpoch};
    fn app() -> ApplicationInspection {
        ApplicationInspection {
            package: PACKAGE.into(),
            user: 0,
            uid: 10147,
            version_code: 2_900_000,
            epoch: RuntimeEpoch {
                boot_id: "parser-only".into(),
                cell_host_pid: 1,
                framework_host_pid: 2,
                framework_start_ticks: 3,
            },
            apks: vec![InstalledApk {
                name: "base.apk".into(),
                path: "/data/app/parser/base.apk".into(),
                bytes: APK_BYTES,
                sha256: APK_SHA256.into(),
            }],
        }
    }
    fn node(id: &str, class: &str, label: &str, bounds: [i64; 4]) -> Value {
        json!({"resource-id":format!("{PACKAGE}:id/{id}"),"class":class,"text":label,"content-desc":"",
            "package":PACKAGE,"window_id":7,"bounds_array":bounds,"source":"native_accessibility","visible":true,
            "enabled":true,"password":false,"editable":false,"clickable":false,"selected":false,"showing-hint":false,"value":""})
    }
    fn body(ns: Vec<Value>) -> Value {
        json!({"ok":true,"window_context":{"root":{"package":PACKAGE},
        "snapshot_complete":true,"truncated":false,"null_child_count":0,"visible_count":ns.len(),
        "selected_window":{"root":{"package":PACKAGE},"focused":true,"display_id":0,"window_id":7,"bounds":[0,0,1080,2400]}},
        "nodes":ns})
    }
    fn input(role: Role, value: &str) -> Value {
        let (id, class) = match role {
            Role::Digits => ("digits", "com.android.dialer.dialpadview.DigitsEditText"),
            _ => ("search_view", "android.widget.EditText"),
        };
        let mut n = node(id, class, value, [120, 100, 900, 180]);
        n["editable"] = true.into();
        n["value"] = value.into();
        n
    }
    fn button(id: &str) -> Value {
        let mut n = node(id, "android.widget.ImageButton", "", [10, 100, 100, 180]);
        n["clickable"] = true.into();
        n
    }
    fn tabs(selected: &str) -> Vec<Value> {
        TABS.iter()
            .enumerate()
            .map(|(i, id)| {
                let mut n = node(
                    id,
                    "com.android.dialer.main.impl.bottomnav.BottomNavItem",
                    "",
                    [i as i64 * 250, 2250, (i + 1) as i64 * 250, 2390],
                );
                n["clickable"] = true.into();
                n["selected"] = (selected == *id).into();
                n
            })
            .collect()
    }
    fn contact_list() -> Value {
        let mut ns = tabs("contacts_tab");
        ns.push(node(
            "recycler_view",
            "android.support.v7.widget.RecyclerView",
            "",
            [0, 200, 1080, 2200],
        ));
        ns.push(node(
            "contact_name",
            "com.android.dialer.widget.BidiTextView",
            QUERY,
            [100, 260, 900, 320],
        ));
        body(ns)
    }
    fn lookup_body() -> Value {
        body(vec![
            input(Role::SearchInput, QUERY),
            button("search_back_button"),
            node(
                "recycler_view",
                "android.support.v7.widget.RecyclerView",
                "",
                [0, 200, 1080, 2200],
            ),
            node(
                "header",
                "android.widget.TextView",
                "All contacts",
                [10, 210, 1000, 250],
            ),
            node("", "android.widget.RelativeLayout", "", [0, 260, 1080, 400]),
            node(
                "primary",
                "com.android.dialer.widget.BidiTextView",
                QUERY,
                [120, 270, 900, 320],
            ),
            node(
                "secondary",
                "com.android.dialer.widget.BidiTextView",
                "Mobile (202) 555-0147",
                [120, 330, 900, 380],
            ),
        ])
    }
    fn push(b: &mut Value, n: Value) {
        b["nodes"].as_array_mut().unwrap().push(n);
        b["window_context"]["visible_count"] = b["nodes"].as_array().unwrap().len().into();
    }
    #[test]
    fn original_whole_apk_pm_identity_is_mandatory() {
        let a = app();
        assert!(require_application(&a).is_ok());
        for what in 0..6 {
            let mut n = a.clone();
            match what {
                0 => n.user = 10,
                1 => n.version_code += 1,
                2 => n.apks[0].bytes += 1,
                3 => n.apks[0].sha256.replace_range(..1, "f"),
                4 => n.apks.push(n.apks[0].clone()),
                _ => n.package = "com.android.contacts".into(),
            }
            assert!(require_application(&n).is_err());
        }
    }
    #[test]
    fn writes_only_follow_fixed_acknowledged_owned_transitions() {
        for (role, old, new) in [
            (Role::Digits, "", NUMBER),
            (Role::Digits, NUMBER, EDITED_NUMBER),
            (Role::Digits, EDITED_NUMBER, ""),
            (Role::Digits, NUMBER, ""),
            (Role::SearchInput, "", QUERY),
            (Role::SearchInput, QUERY, ""),
        ] {
            assert!(allowed_write(role, &input(role, old), new));
        }
        for (role, old, new) in [
            (Role::Digits, "112", NUMBER),
            (Role::Digits, "", "*#06#"),
            (Role::Digits, NUMBER, "112"),
            (Role::SearchInput, "private old", QUERY),
            (Role::SearchInput, "", "Private Person"),
            (Role::SearchInput, QUERY, NUMBER),
            (Role::Keypad, "", NUMBER),
        ] {
            assert!(!allowed_write(role, &input(role, old), new));
        }
    }
    #[test]
    fn foreign_window_incomplete_snapshot_and_ambiguous_selected_tab_are_rejected() {
        let b = contact_list();
        assert_eq!(selected_tab(&b).unwrap(), Some("contacts_tab"));
        let mut n = b.clone();
        n["window_context"]["snapshot_complete"] = false.into();
        assert!(contacts(&n).is_err());
        let mut n = b.clone();
        n["nodes"][0]["window_id"] = 8.into();
        assert!(contacts(&n).is_err());
        let mut n = b.clone();
        n["nodes"][0]["selected"] = true.into();
        assert!(contacts(&n).unwrap().is_none());
        let mut n = b;
        push(&mut n, input(Role::SearchInput, "private"));
        assert!(contacts(&n).unwrap().is_none());
    }
    #[test]
    fn query_only_accepts_the_declared_public_live_fixture_name() {
        assert_eq!(
            QUERY,
            droidloom_supervisor::application_contacts_fixture::NAME
        );
        assert!(allowed_write(
            Role::SearchInput,
            &input(Role::SearchInput, ""),
            QUERY
        ));
        for private in ["a", "Alice", "中文联系人", "2025550147"] {
            assert!(!allowed_write(
                Role::SearchInput,
                &input(Role::SearchInput, ""),
                private
            ));
            assert!(lookup(&lookup_body(), private).unwrap().is_none());
        }
        // The fixed marker may be offscreen in the ordinary list; that list is
        // retained only for preservation, never used to choose a private name.
        let mut list = contact_list();
        list["nodes"][5]["text"] = "Unrelated name".into();
        assert!(contacts(&list).unwrap().is_some());
    }
    #[test]
    fn local_lookup_requires_original_name_complete_phone_row_and_exact_query() {
        assert!(lookup(&lookup_body(), QUERY).unwrap().is_some());
        for which in 0..6 {
            let mut b = lookup_body();
            match which {
                0 => {
                    b["nodes"][0]["value"] = "other".into();
                    b["nodes"][0]["text"] = "other".into()
                }
                1 => b["nodes"][5]["text"] = "Other A".into(),
                2 => b["nodes"][6]["text"] = "Loading".into(),
                3 => b["nodes"][6]["bounds_array"] = json!([120, 500, 900, 550]),
                4 => b["nodes"][3]["text"] = "Directory".into(),
                _ => b["nodes"][6]["text"] = "Mobile 2025550148".into(),
            }
            assert!(lookup(&b, QUERY).unwrap().is_none());
        }
    }
    #[test]
    fn remote_sections_duplicates_and_foreign_rows_cannot_substitute_local_lookup() {
        let mut b = lookup_body();
        push(
            &mut b,
            node(
                "header",
                "android.widget.TextView",
                "Remote directory",
                [10, 255, 1000, 259],
            ),
        );
        assert!(lookup(&b, QUERY).unwrap().is_none());
        let mut b = lookup_body();
        push(
            &mut b,
            node(
                "header",
                "android.widget.TextView",
                "All contacts",
                [10, 500, 1000, 550],
            ),
        );
        assert!(lookup(&b, QUERY).unwrap().is_none());
        let mut b = lookup_body();
        let another = b["nodes"][6].clone();
        push(&mut b, another);
        assert!(lookup(&b, QUERY).unwrap().is_none());
        let mut b = lookup_body();
        b["nodes"][5]["package"] = "other".into();
        assert!(lookup(&b, QUERY).unwrap().is_none());
    }
    #[test]
    fn only_the_source_clickable_container_is_a_search_entry() {
        let mut b = contact_list();
        let mut entry = node(
            "search_view_container",
            "com.android.dialer.main.impl.toolbar.SearchBarView",
            "",
            [0, 0, 1080, 190],
        );
        entry["clickable"] = true.into();
        push(&mut b, entry.clone());
        push(
            &mut b,
            node(
                "search_box_start_search",
                "android.widget.TextView",
                "Search contacts",
                [120, 50, 900, 150],
            ),
        );
        assert!(role_matches(&entry, Role::SearchEntry));
        assert!(role_context(&b, &entry, Role::SearchEntry).unwrap());
        let mut icon = button("search_magnifying_glass");
        assert!(!role_matches(&icon, Role::SearchEntry));
        icon["resource-id"] = format!("{PACKAGE}:id/dialpad_floating_action_button").into();
        assert!(
            [
                Role::Contacts,
                Role::RestoreSpeedDial,
                Role::SearchEntry,
                Role::SearchBack,
                Role::Keypad,
                Role::DialpadBack
            ]
            .iter()
            .all(|role| !role_matches(&icon, *role))
        );
        push(&mut b, input(Role::SearchInput, "old"));
        assert!(!role_context(&b, &entry, Role::SearchEntry).unwrap());
    }
    #[test]
    fn reply_validation_rejects_clickable_ancestor_escape_and_unknown_action() {
        let n = button("fab");
        let mut reply = json!({"ok":true,"performed":"click","target":n,"actual_target":{"bounds_array":n["bounds_array"]}});
        assert!(actual_action(&reply, &n, Role::Keypad, None).is_ok());
        reply["actual_target"]["bounds_array"] = json!([0, 0, 1080, 2400]);
        assert!(actual_action(&reply, &n, Role::Keypad, None).is_err());
        let n = input(Role::Digits, NUMBER);
        let mut reply =
            json!({"ok":true,"performed":"set-text","characters":3,"readback_verified":true});
        assert!(actual_action(&reply, &n, Role::Digits, Some(EDITED_NUMBER)).is_ok());
        reply["readback_verified"] = false.into();
        assert!(actual_action(&reply, &n, Role::Digits, Some(EDITED_NUMBER)).is_err());
    }
    #[test]
    fn number_field_empty_hint_semantics_do_not_erase_existing_text() {
        let mut n = input(Role::Digits, "");
        n["showing-hint"] = true.into();
        n["hint"] = "Number".into();
        n["text"] = "Number".into();
        assert!(empty_input(&n));
        n["value"] = "123".into();
        assert!(!empty_input(&n));
        n["value"] = "".into();
        n["text"] = "456".into();
        assert!(!empty_input(&n));
    }
    #[test]
    fn scoped_text_requires_real_pixel_variation_inside_exact_window() {
        let w = Rect([0, 0, 80, 40]);
        let rect = Rect([10, 10, 70, 30]);
        let mut rgb = vec![255u8; 80 * 40 * 3];
        assert!(text_pixels(&rgb, 80, 40, w, rect).is_err());
        for y in 12..27 {
            for x in (14..64).step_by(4) {
                let off = 3 * (y * 80 + x);
                rgb[off..off + 3].fill(0);
            }
        }
        assert!(text_pixels(&rgb, 80, 40, w, rect).is_ok());
        assert!(text_pixels(&rgb, 80, 40, w, Rect([0, 0, 81, 40])).is_err());
    }
    #[test]
    fn strict_flow_order_and_empty_execution_never_issue_a_business_gate() {
        assert!(ordered(&[1, 2, 3, 8]));
        assert!(!ordered(&[1, 2, 2, 8]));
        assert!(!ordered(&[9, 1, 2]));
        let e = DialerExecution {
            trace: Trace::new(),
            original_tab: None,
            initial_contacts: None,
            numbers: None,
            lookup: None,
            restored: None,
            pending_input: None,
            stop: "not_started",
            original_end: Instant::now(),
            sealed: OnceCell::new(),
        };
        assert!(e.completed_gates().is_empty());
        assert_eq!(e.counts(), (0, 0));
        assert_eq!(max_extra_ui_commands(), 155);
        assert_eq!(max_extra_actions(), 11);
        assert_eq!(additional_window_seconds(), 4850);
        assert_eq!(capture_count_bound(), 5);
    }
}
