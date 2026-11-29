//! A live, source-owned local Contacts fixture for one Dialer lookup.
//! The actual CP2 before/created/retired observations and both normal UI
//! histories stay held. No saved report can construct this lease; Drop never
//! performs a mutation or retries an uncertain UI result.
use droidloom_supervisor::application_contacts_fixture::{self as fixed, LocalContactIdentity};
use droidloom_supervisor::control::application_probe::ApplicationInspection;
use droidloom_supervisor::control::{
    ActualApplicationObservation, ActualContactsFixtureObservation, MainCustodyObservation,
    NativeApplicationInspector, NativeUiPermissionPreservation, NativeUiPermissionWindow,
    NativeUiReply, NativeUiSelector, NativeUiSession, NativeUiTranscript,
    RetainedNativeUiTranscript, RetainedScopedWindowPixels,
    permission_preservation_additional_window_seconds,
};
use droidloom_supervisor::main_custody::RuntimeMainCustody;
use droidloom_supervisor::native_leaf_baseline::NativeLeafBaselineObservation;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
const PACKAGE: &str = fixed::CONTACTS;
const REQUESTS: usize = 32;
const CAPTURES: usize = 2;
const ACTIONS: u32 = 8;
const REPLY_BYTES: usize = 64 * 1024 * 1024;
const SNAPSHOTS: usize = 4;
const OPEN_SECONDS: u64 = 895;
const FINISH_SECONDS: u64 = 700;
const NAME_HINT: &str = "First name";
const PHONE_HINT: &str = "Phone";
const DEVICE: &str = "Device";
const SAVING_TO: &str = "Saving to";
const DELETE_MESSAGE: &str = "Delete this contact?";
const SOURCE_READBACKS: [&str; 9] = [
    "9860d4bdd67db24a253d98ee2f4d7d02c3bff97e9fe10d6383e0eaac92e68be6",
    "9a864c02f40fb4b6827ba5b3b15d87ac8fe09285a838e952a857403c0be6db07",
    "868f9e2222f8ffa219724439f832ddab38614c9b1c69b7365d7d0113b9da9100",
    "2eef4f5ff029bd1687fc8f40155a069c4cc4fa624ba5d0ecc26107f0b02bdb27",
    "9aa7f9697f204652390fb1e59a1ab7dd713d82ba4c528c23812b82616658dfcf",
    "dbcb4ad4243b8f4a1de13697c51cd4fea92630a19e83d94f8ed3d1e556b903e6",
    "1813929e7d50d91a718dd4c04849906605d8cfbbd74eb070503a2d101b55a08e",
    "4970a5f3367e20ebb90d6d20e67e8ba772174aa2a3c0000faf43019a378ad636",
    "75cb555293a86f29ee1944a4a4e2ce098eb78bcb59a577b74981cb44864b1217",
];
fn need(ok: bool, why: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(why.into()) }
}
fn before(end: Instant) -> Result<(), String> {
    need(
        Instant::now() < end,
        "local fixture original deadline exhausted",
    )
}
fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn digest(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}
pub(super) fn window_seconds() -> u64 {
    // One actual Main, two PM subjects, two metadata-only baseline rounds,
    // four complete CP2 snapshots, two UI sessions and one permission pair.
    70 + 2 * 250
        + 2 * 15
        + SNAPSHOTS as u64 * 250
        + 2 * (OPEN_SECONDS + FINISH_SECONDS + REQUESTS as u64 * 100 + CAPTURES as u64 * 170)
        + permission_preservation_additional_window_seconds()
}
pub(super) fn retirement_seconds() -> u64 {
    OPEN_SECONDS + FINISH_SECONDS + REQUESTS as u64 * 100 + CAPTURES as u64 * 170 + 2 * 250
}
pub(super) fn retained_members_bound() -> usize {
    // Every normal command's four files, both session roots and captures,
    // all eight permission records. Opaque PIDFDs are counted in case aux.
    2 * (4 * (5 + 34 + REQUESTS * 3 + CAPTURES * 7) + 16 + 2 * CAPTURES) + 8
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
struct Rect([i64; 4]);
impl Rect {
    fn parse(v: &Value) -> Result<Self, String> {
        let a = v
            .as_array()
            .filter(|a| a.len() == 4)
            .ok_or("Contacts fixture rectangle absent")?;
        let n = a
            .iter()
            .map(Value::as_i64)
            .collect::<Option<Vec<_>>>()
            .ok_or("Contacts fixture noninteger rectangle")?;
        need(
            n.iter().all(|n| (0..=8192).contains(n)) && n[2] > n[0] && n[3] > n[1],
            "Contacts fixture rectangle bound",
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
        "Contacts fixture requires a complete focused native tree of the exact original package",
    )?;
    let ns = body["nodes"]
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= 2000)
        .ok_or("Contacts fixture actual nodes absent or oversized")?;
    let window = c["selected_window"]["window_id"]
        .as_i64()
        .ok_or("Contacts fixture selected window identity absent")?;
    need(
        c["null_child_count"] == 0
            && c["visible_count"].as_u64() == Some(ns.len() as u64)
            && ns.iter().all(|n| n["window_id"].as_i64() == Some(window)),
        "Contacts fixture snapshot has missing children or foreign-window nodes",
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
        "Contacts fixture text crop differs from its actual window",
    )?;
    let rw = (r.0[2] - r.0[0]) as usize;
    let rh = (r.0[3] - r.0[1]) as usize;
    need(
        rw >= 12 && rh >= 8 && rw.checked_mul(rh).is_some_and(|n| n <= 1024 * 1024),
        "Contacts fixture text crop exceeds fixed dimensions",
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
        "Contacts fixture text region is blank or lacks actual rendered variation",
    )?;
    Ok(TextPixels {
        sha256: digest(&raw),
        contrast: high - low,
        edges,
    })
}

fn input_is(n: &Value, v: &str) -> bool {
    if v.is_empty() {
        empty_input(n)
    } else {
        n["showing-hint"] == false && n["value"] == v && n["text"] == v
    }
}
fn fixed_phone(s: &str) -> bool {
    let mut digits = String::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            digits.push(c)
        } else if !matches!(c, ' ' | '-' | '(' | ')' | '\u{a0}') {
            return false;
        }
    }
    digits == fixed::NUMBER
}
fn editor(body: &Value) -> Result<bool, String> {
    let ns = nodes(body)?;
    let account = unique(ns, &["account_name"]);
    let saving = unique(ns, &["account_type"]);
    Ok(account.is_some_and(|n| n["text"] == DEVICE)
        && saving.is_some_and(|n| n["text"] == SAVING_TO)
        && unique(ns, &["editor_menu_save_button"]).is_some()
        && ns
            .iter()
            .filter(|n| usable(n) && n["editable"] == true && n["hint"] == NAME_HINT)
            .count()
            == 1
        && ns
            .iter()
            .filter(|n| usable(n) && n["editable"] == true && n["hint"] == PHONE_HINT)
            .count()
            == 1)
}
fn detail(body: &Value) -> Result<bool, String> {
    let ns = nodes(body)?;
    Ok(!ns.iter().any(|n| n["editable"] == true)
        && unique(ns, &["large_title"]).is_some_and(|n| n["text"] == fixed::NAME)
        && unique(ns, &["communication_card"]).is_some()
        && ns
            .iter()
            .filter(|n| usable(n) && fixed_phone(text(n, "text")))
            .count()
            == 1
        && !ns.iter().any(|n| source_id(n, &["cliv_name_textview"])))
}
fn people(body: &Value) -> Result<bool, String> {
    let ns = nodes(body)?;
    Ok(!ns.iter().any(|n| n["editable"] == true)
        && unique(ns, &["floating_action_button"]).is_some()
        && unique(ns, &["menu_search"]).is_some()
        && !ns
            .iter()
            .any(|n| source_id(n, &["large_title", "editor_menu_save_button"])))
}
fn confirmation(body: &Value) -> Result<bool, String> {
    let ns = nodes(body)?;
    Ok(ns
        .iter()
        .filter(|n| {
            usable(n) && n["resource-id"] == "android:id/message" && n["text"] == DELETE_MESSAGE
        })
        .count()
        == 1
        && ns
            .iter()
            .filter(|n| {
                usable(n) && n["resource-id"] == "android:id/button1" && n["text"] == "Delete"
            })
            .count()
            == 1)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
enum Role {
    Create,
    Name,
    Phone,
    Save,
    Search,
    Query,
    OwnRow,
    More,
    Delete,
    Confirm,
    ClearQuery,
    SearchBack,
}
fn role_matches(n: &Value, r: Role) -> bool {
    if !usable(n) {
        return false;
    }
    match r {
        Role::Name => {
            n["editable"] == true
                && n["hint"] == NAME_HINT
                && n["class"] == "android.widget.EditText"
        }
        Role::Phone => {
            n["editable"] == true
                && n["hint"] == PHONE_HINT
                && n["class"] == "android.widget.EditText"
        }
        Role::Query | Role::ClearQuery => source_id(n, &["search_view"]) && n["editable"] == true,
        Role::OwnRow => {
            source_id(n, &["cliv_name_textview"])
                && n["text"] == fixed::NAME
                && n["editable"] == false
        }
        Role::More => {
            n["content-desc"] == "More options" && n["clickable"] == true && n["editable"] == false
        }
        Role::Delete => {
            n["text"] == "Delete"
                && n["editable"] == false
                && n["resource-id"] != "android:id/button1"
        }
        Role::Confirm => {
            n["resource-id"] == "android:id/button1"
                && n["text"] == "Delete"
                && n["clickable"] == true
        }
        Role::Create => source_id(n, &["floating_action_button"]) && n["clickable"] == true,
        Role::Save => source_id(n, &["editor_menu_save_button"]) && n["clickable"] == true,
        Role::Search => source_id(n, &["menu_search"]) && n["clickable"] == true,
        Role::SearchBack => source_id(n, &["search_back_button"]) && n["clickable"] == true,
    }
}
fn role_context(b: &Value, _n: &Value, r: Role) -> Result<bool, String> {
    let ns = nodes(b)?;
    Ok(match r {
        Role::Create | Role::Search => people(b)?,
        Role::Name | Role::Phone | Role::Save => editor(b)?,
        Role::Query => unique(ns, &["search_view"]).is_some_and(|n| input_is(n, "")),
        Role::ClearQuery | Role::OwnRow => {
            unique(ns, &["search_view"]).is_some_and(|n| input_is(n, fixed::NAME))
        }
        Role::More => detail(b)?,
        Role::Delete => !ns.iter().any(|n| n["editable"] == true) && !confirmation(b)?,
        Role::Confirm => confirmation(b)?,
        Role::SearchBack => unique(ns, &["search_view"]).is_some_and(|n| input_is(n, "")),
    })
}
fn allowed_write(r: Role, n: &Value, v: &str) -> bool {
    role_matches(n, r)
        && match r {
            Role::Name => input_is(n, "") && v == fixed::NAME,
            Role::Phone => input_is(n, "") && v == fixed::PHONE_INPUT,
            Role::Query => input_is(n, "") && v == fixed::NAME,
            Role::ClearQuery => input_is(n, fixed::NAME) && v.is_empty(),
            _ => false,
        }
}
struct Target {
    selector: NativeUiSelector,
    node: Value,
    dump: usize,
    role: Role,
    actual: Value,
}
fn target(trace: &Trace, dump: usize, role: Role) -> Result<Target, String> {
    target_body(trace.body(dump)?, dump, role)
}
fn target_body(b: &Value, dump: usize, role: Role) -> Result<Target, String> {
    let ns = nodes(b)?;
    let xs = ns
        .iter()
        .filter(|n| role_matches(n, role))
        .collect::<Vec<_>>();
    need(
        xs.len() == 1,
        "exact current Contacts control absent or ambiguous",
    )?;
    let n = xs[0];
    need(role_context(b, n, role)?, "current Contacts route differs")?;
    let id = text(n, "resource-id");
    let label = text(n, "text");
    let desc = text(n, "content-desc");
    let sel =
        if !id.is_empty() && ns.iter().filter(|v| text(v, "resource-id") == id).count() == 1 {
            NativeUiSelector::resource_id(id)
        } else if !label.is_empty() && ns.iter().filter(|v| text(v, "text") == label).count() == 1 {
            NativeUiSelector::exact_text(label)
        } else if !desc.is_empty()
            && ns
                .iter()
                .filter(|v| text(v, "content-desc") == desc)
                .count()
                == 1
        {
            NativeUiSelector::description(desc)
        } else {
            return Err("Contacts fixed selector has no unique actual source binding".into());
        }
        .map_err(|e| e.to_string())?
        .enabled();
    let actual = if n["clickable"] == true || n["editable"] == true {
        n.clone()
    } else {
        need(
            matches!(role, Role::OwnRow | Role::Delete),
            "Contacts refuses an unproved clickable ancestor",
        )?;
        let r = Rect::parse(&n["bounds_array"])?;
        let mut containers = ns
            .iter()
            .filter(|v| {
                usable(v)
                    && v["clickable"] == true
                    && Rect::parse(&v["bounds_array"]).is_ok_and(|outer| outer.contains(r))
                    && match role {
                        // Actual selected APK classes do not override their
                        // framework accessibility class names. The selected
                        // framework returns ViewGroup / LinearLayout here.
                        Role::OwnRow => text(v, "class") == "android.view.ViewGroup",
                        Role::Delete => text(v, "class") == "android.widget.LinearLayout",
                        _ => false,
                    }
            })
            .collect::<Vec<_>>();
        containers.sort_by_key(|v| {
            let a = Rect::parse(&v["bounds_array"]).unwrap().0;
            (a[2] - a[0]) * (a[3] - a[1])
        });
        need(
            containers.len() == 1,
            "Contacts source row ancestor is absent or ambiguous",
        )?;
        let actual = containers[0];
        let r = Rect::parse(&actual["bounds_array"])?;
        need(
            r.0[3] - r.0[1] <= 256
                && ns
                    .iter()
                    .filter(|v| {
                        role_matches(v, role)
                            && Rect::parse(&v["bounds_array"]).is_ok_and(|b| r.contains(b))
                    })
                    .count()
                    == 1,
            "Contacts row includes another actionable record",
        )?;
        actual.clone()
    };
    Ok(Target {
        selector: sel,
        node: n.clone(),
        dump,
        role,
        actual,
    })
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
    target: Option<(usize, Role, Value, Value)>,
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
    n: &Value,
    actual: &Value,
    r: Role,
    written: Option<&str>,
) -> Result<(), String> {
    need(reply["ok"] == true, "actual Contacts action failed")?;
    if let Some(v) = written {
        need(
            allowed_write(r, n, v)
                && reply["performed"] == "set-text"
                && reply["characters"].as_u64() == Some(v.chars().count() as u64)
                && reply["readback_verified"] == true,
            "Contacts fixed text write was not acknowledged/read back",
        )
    } else {
        need(
            reply["performed"] == "click"
                && [
                    "resource-id",
                    "text",
                    "content-desc",
                    "window_id",
                    "bounds_array",
                ]
                .iter()
                .all(|k| reply["target"][*k] == n[*k])
                && ["resource-id", "class", "window_id", "bounds_array"]
                    .iter()
                    .all(|k| reply["actual_target"][*k] == actual[*k]),
            "Contacts actual clicked source/ancestor differs",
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
            "Contacts fixture source request/action bound exhausted",
        )
    }
    fn body(&self, index: usize) -> Result<&Value, String> {
        self.steps
            .get(index)
            .map(|s| s.reply.body())
            .ok_or("Contacts fixture retained reply index absent".into())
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
            target: Some((t.dump, t.role, t.node, t.actual)),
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
            "Contacts fixture refuses unknown or pre-existing input",
        )?;
        self.reserve(2, true, end)?;
        let reply = s.set_text(i, t.selector, value)?;
        let index = self.steps.len();
        self.steps.push(Step {
            operation: Operation::SetText,
            reply,
            target: Some((t.dump, t.role, t.node, t.actual)),
            written: Some(value),
        });
        self.guard_step(index)?;
        Ok(index)
    }

    fn guard_step(&self, index: usize) -> Result<(), String> {
        let step = self
            .steps
            .get(index)
            .ok_or("Contacts fixture step absent")?;
        need(
            step.reply.body()["ok"] == true,
            "Contacts fixture actual reply failed",
        )?;
        need(
            self.steps
                .iter()
                .map(|s| s.reply.body().to_string().len())
                .sum::<usize>()
                <= REPLY_BYTES,
            "Contacts fixture retained reply bound exhausted",
        )?;
        if let Some((origin, role, node, actual)) = &step.target {
            need(
                *origin < index
                    && self.steps[*origin].operation == Operation::Dump
                    && nodes(self.body(*origin)?)?.iter().any(|v| v == node)
                    && role_matches(node, *role)
                    && role_context(self.body(*origin)?, node, *role)?,
                "Contacts fixture action is detached from its exact observed source role",
            )?;
            need(
                (step.operation == Operation::SetText) == step.written.is_some(),
                "Contacts fixture action/write envelope differs",
            )?;
            actual_action(step.reply.body(), node, actual, *role, step.written)?;
        } else {
            need(
                step.operation == Operation::Dump && step.written.is_none(),
                "Contacts fixture action has no actual observed target",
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
            "Contacts fixture capture bound exceeded",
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
            "Contacts fixture native window changed across actual scoped pixels",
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
            "Contacts fixture UI and decoded pixel bounds differ",
        )?;
        let mut text_regions = BTreeMap::new();
        for n in ns.iter().filter(|n| {
            usable(n)
                && ([fixed::NAME, fixed::NUMBER, DEVICE].contains(&text(n, "text"))
                    || fixed_phone(text(n, "text")))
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
            "Contacts fixture text region bound exceeded",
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
            "Contacts fixture retained sequence exceeds fixed source resources",
        )?;
        for index in 0..self.steps.len() {
            self.guard_step(index)?;
        }
        for f in &self.frames {
            need(
                f.before < f.after
                    && self.steps[f.before].operation == Operation::Dump
                    && self.steps[f.after].operation == Operation::Dump,
                "Contacts fixture capture lost native tree bookends",
            )?;
            f.pixels.require_transcript(t)?;
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Create,
    Delete,
}
fn valid_lifecycle(phase: Phase, roles: &[Role]) -> bool {
    let expected: &[Role] = match phase {
        Phase::Create => &[Role::Create, Role::Name, Role::Phone, Role::Save],
        Phase::Delete => &[
            Role::Search,
            Role::Query,
            Role::OwnRow,
            Role::More,
            Role::Delete,
            Role::Confirm,
        ],
    };
    roles.starts_with(expected)
        && (roles.len() == expected.len()
            || phase == Phase::Delete
                && roles[expected.len()..] == [Role::ClearQuery, Role::SearchBack])
}
pub(super) struct FixtureUi {
    trace: Trace,
    phase: Phase,
    finished: bool,
}
impl FixtureUi {
    fn guard(&self, t: &NativeUiTranscript) -> Result<(), String> {
        self.trace.guard(t)?;
        need(
            self.finished && t.engine().application().package == PACKAGE,
            "Contacts fixture UI did not complete normally",
        )?;
        let operations = self.trace.counts();
        need(
            (8..=39).contains(
                &t.operations()
                    .checked_sub(operations.0)
                    .ok_or("Contacts command count underflow")?,
            ) && t.actions() == operations.1 + 1,
            "Contacts fixture lost normal open/close ownership",
        )?;
        let roles = self
            .trace
            .steps
            .iter()
            .filter_map(|s| s.target.as_ref().map(|t| t.1))
            .collect::<Vec<_>>();
        need(
            valid_lifecycle(self.phase, &roles),
            "Contacts fixture operation sequence escaped its closed lifecycle",
        )?;
        need(
            self.trace.frames.len() == 2,
            "Contacts creation/retirement lost its two actual captures",
        )?;
        Ok(())
    }
    fn comparison(&self) -> Result<Value, String> {
        Ok(
            json!({"phase":format!("{:?}",self.phase),"requests":self.trace.requests(),"actions":self.trace.actions(),
   "commands":self.trace.counts().0,"captured":self.trace.frames.iter().map(|f|f.pixels.comparison()).collect::<Result<Vec<_>,_>>()?,
   "source_readbacks":SOURCE_READBACKS,"comparison_only":true}),
        )
    }
}
fn frame_has(
    trace: &Trace,
    f: usize,
    predicate: fn(&Value) -> Result<bool, String>,
    labels: &[&str],
) -> Result<(), String> {
    let frame = &trace.frames[f];
    for at in [frame.before, frame.after] {
        let body = trace.body(at)?;
        need(predicate(body)?, "Contacts frame route changed")?;
        let ns = nodes(body)?;
        for label in labels {
            let hits = ns
                .iter()
                .filter(|n| usable(n) && text(n, "text") == *label)
                .collect::<Vec<_>>();
            need(
                hits.len() == 1
                    && frame
                        .text_pixels
                        .contains_key(&Rect::parse(&hits[0]["bounds_array"])?),
                "Contacts fixed text lacks actual stable rendered pixels",
            )?;
        }
    }
    Ok(())
}
fn perform_create(
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    end: Instant,
) -> Result<FixtureUi, String> {
    let mut tr = Trace::new();
    let d = tr.dump(s, i, end)?;
    need(
        people(tr.body(d)?)?,
        "Contacts requires its unedited ordinary local list",
    )?;
    let create_target = target(&tr, d, Role::Create)?;
    tr.click(s, i, create_target, end)?;
    let d = tr.dump(s, i, end)?;
    need(
        editor(tr.body(d)?)?,
        "Contacts local Device editor is not visible",
    )?;
    // Only these two empty fields may be changed. No account selector/default
    // setting is clicked, and neither an existing record nor draft is overwritten.
    let name = target(&tr, d, Role::Name)?;
    let phone = target(&tr, d, Role::Phone)?;
    need(
        empty_input(&name.node)
            && empty_input(&phone.node)
            && nodes(tr.body(d)?)?
                .iter()
                .filter(|n| n["editable"] == true)
                .all(|n| empty_input(n)),
        "Contacts editor already contains data",
    )?;
    tr.write(s, i, name, fixed::NAME, end)?;
    let d = tr.dump(s, i, end)?;
    let phone = target(&tr, d, Role::Phone)?;
    tr.write(s, i, phone, fixed::PHONE_INPUT, end)?;
    let f = tr.frame(s, i, end)?;
    frame_has(&tr, f, editor, &[fixed::NAME, fixed::PHONE_INPUT, DEVICE])?;
    let save = target(&tr, tr.frames[f].after, Role::Save)?;
    tr.click(s, i, save, end)?;
    let mut found = false;
    for _ in 0..3 {
        let d = tr.dump(s, i, end)?;
        if detail(tr.body(d)?)? {
            found = true;
            break;
        }
    }
    need(
        found,
        "Contacts Save did not return the fixed record detail",
    )?;
    let f = tr.frame(s, i, end)?;
    frame_has(&tr, f, detail, &[fixed::NAME])?;
    Ok(FixtureUi {
        trace: tr,
        phase: Phase::Create,
        finished: true,
    })
}
fn perform_delete(
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    end: Instant,
) -> Result<FixtureUi, String> {
    let mut tr = Trace::new();
    let d = tr.dump(s, i, end)?;
    need(
        people(tr.body(d)?)?,
        "Contacts retirement refuses an existing editor/query",
    )?;
    let t = target(&tr, d, Role::Search)?;
    tr.click(s, i, t, end)?;
    let d = tr.dump(s, i, end)?;
    let t = target(&tr, d, Role::Query)?;
    tr.write(s, i, t, fixed::NAME, end)?;
    let mut d = tr.dump(s, i, end)?;
    let mut ready = false;
    for attempt in 0..3 {
        if target(&tr, d, Role::OwnRow).is_ok() {
            ready = true;
            break;
        }
        if attempt < 2 {
            d = tr.dump(s, i, end)?;
        }
    }
    need(
        ready,
        "Contacts exact owned record is absent from normal search",
    )?;
    let f = tr.frame(s, i, end)?;
    for at in [tr.frames[f].before, tr.frames[f].after] {
        let t = target(&tr, at, Role::OwnRow)?;
        need(
            tr.frames[f]
                .text_pixels
                .contains_key(&Rect::parse(&t.node["bounds_array"])?),
            "Contacts owned row is not actually rendered",
        )?;
    }
    let t = target(&tr, tr.frames[f].after, Role::OwnRow)?;
    tr.click(s, i, t, end)?;
    let d = tr.dump(s, i, end)?;
    need(
        detail(tr.body(d)?)?,
        "Contacts selected detail is not the owned name and phone",
    )?;
    let f = tr.frame(s, i, end)?;
    frame_has(&tr, f, detail, &[fixed::NAME])?;
    let t = target(&tr, tr.frames[f].after, Role::More)?;
    tr.click(s, i, t, end)?;
    let d = tr.dump(s, i, end)?;
    let t = target(&tr, d, Role::Delete)?;
    tr.click(s, i, t, end)?;
    let d = tr.dump(s, i, end)?;
    need(
        confirmation(tr.body(d)?)?,
        "Contacts normal exact delete confirmation absent",
    )?;
    let t = target(&tr, d, Role::Confirm)?;
    tr.click(s, i, t, end)?;
    let d = tr.dump(s, i, end)?;
    if unique(nodes(tr.body(d)?)?, &["search_view"]).is_some() {
        let t = target(&tr, d, Role::ClearQuery)?;
        tr.write(s, i, t, "", end)?;
        let d = tr.dump(s, i, end)?;
        let t = target(&tr, d, Role::SearchBack)?;
        tr.click(s, i, t, end)?;
        let d = tr.dump(s, i, end)?;
        need(
            people(tr.body(d)?)?,
            "Contacts original list did not return",
        )?;
    } else {
        need(
            people(tr.body(d)?)?,
            "Contacts delete has not returned to its normal list",
        )?;
    }
    Ok(FixtureUi {
        trace: tr,
        phase: Phase::Delete,
        finished: true,
    })
}
fn closed_session(
    i: &mut NativeApplicationInspector,
    b: &mut NativeLeafBaselineObservation<'_>,
    end: Instant,
    phase: Phase,
) -> Result<(RetainedNativeUiTranscript, FixtureUi), String> {
    let mut s = NativeUiSession::open(i, b, end)?;
    let attempt = match phase {
        Phase::Create => perform_create(&mut s, i, end),
        Phase::Delete => perform_delete(&mut s, i, end),
    };
    let ui = match attempt {
        Ok(v) => v,
        Err(e) => {
            return Err(match s.finish(i) {
                Ok(_) => format!("{e}; normal fixture task closed; no mutation retry"),
                Err(close) => format!("{e}; fixture close also failed: {close}; no mutation retry"),
            });
        }
    };
    let history = s.finish(i)?.into_retained()?;
    ui.guard(history.transcript())?;
    Ok((history, ui))
}
pub(super) struct Custody {
    main: MainCustodyObservation,
    contacts: ActualApplicationObservation,
    provider: ActualApplicationObservation,
}
impl Custody {
    pub(super) fn acquire(
        i: &mut NativeApplicationInspector,
        expected: &RuntimeMainCustody,
        end: Instant,
    ) -> Result<Self, String> {
        let main = i
            .observe_current_main_until(end)
            .map_err(|e| e.to_string())?;
        need(
            main.facts() == expected,
            "Contacts fixture is not in the same original Main",
        )?;
        let contacts = i
            .inspect_observed_until(PACKAGE, 0, end)
            .map_err(|e| e.to_string())?;
        let provider = i
            .inspect_observed_until(fixed::PROVIDER, 0, end)
            .map_err(|e| e.to_string())?;
        fixed::require_current_packages(contacts.facts(), provider.facts())?;
        Ok(Self {
            main,
            contacts,
            provider,
        })
    }
    pub(super) fn baseline<'a>(
        &'a self,
        i: &NativeApplicationInspector,
        end: Instant,
    ) -> Result<NativeLeafBaselineObservation<'a>, String> {
        NativeLeafBaselineObservation::capture_from_observed(i, &self.main, &self.contacts, end)
            .map_err(|e| e.to_string())
    }
    fn snapshot(
        &self,
        i: &mut NativeApplicationInspector,
        end: Instant,
    ) -> Result<ActualContactsFixtureObservation, String> {
        i.observe_contacts_fixture_until(&self.main, &self.contacts, &self.provider, end)
            .map_err(|e| e.to_string())
    }
    fn local(
        &self,
        i: &NativeApplicationInspector,
        s: &ActualContactsFixtureObservation,
        end: Instant,
    ) -> Result<(), String> {
        i.require_contacts_fixture_local(&self.main, &self.contacts, &self.provider, s, end)
            .map_err(|e| e.to_string())
    }
}
pub(super) struct LiveContactLease {
    before: ActualContactsFixtureObservation,
    created: ActualContactsFixtureObservation,
    identity: LocalContactIdentity,
    create: RetainedNativeUiTranscript,
    create_ui: FixtureUi,
    original_end: Instant,
}
impl LiveContactLease {
    pub(super) fn require_for_dialer(
        &self,
        main: &RuntimeMainCustody,
        end: Instant,
    ) -> Result<(), String> {
        before(end)?;
        need(
            end <= self.original_end && &self.create.transcript().engine().facts().main == main,
            "Dialer lookup has no same-Main live Contacts lease",
        )?;
        self.guard()
    }
    pub(super) fn name(&self) -> &'static str {
        fixed::NAME
    }
    pub(super) fn number(&self) -> &'static str {
        fixed::NUMBER
    }
    fn guard(&self) -> Result<(), String> {
        self.create.guard_immutable()?;
        self.create_ui.guard(self.create.transcript())?;
        self.before.facts().require_fixture_absent()?;
        self.created
            .facts()
            .require_owned(self.before.facts(), &self.identity)?;
        need(
            self.before.observed_at() < self.created.observed_at(),
            "Contacts actual snapshots are out of order",
        )
    }
}
pub(super) fn create(
    i: &mut NativeApplicationInspector,
    c: &Custody,
    b: &mut NativeLeafBaselineObservation<'_>,
    end: Instant,
) -> Result<LiveContactLease, String> {
    let before = c.snapshot(i, end)?;
    before.facts().require_fixture_absent()?;
    let (create, create_ui) = closed_session(i, b, end, Phase::Create)?;
    let created = c.snapshot(i, end)?;
    c.local(i, &before, end)?;
    c.local(i, &created, end)?;
    let identity = created.facts().created_after(before.facts())?;
    let lease = LiveContactLease {
        before,
        created,
        identity,
        create,
        create_ui,
        original_end: end,
    };
    lease.guard()?;
    Ok(lease)
}
pub(super) struct RetiredFixture {
    custody: Custody,
    lease: LiveContactLease,
    before_delete: ActualContactsFixtureObservation,
    deleted: ActualContactsFixtureObservation,
    delete: RetainedNativeUiTranscript,
    delete_ui: FixtureUi,
    permissions: NativeUiPermissionPreservation,
}
pub(super) fn retire(
    i: &mut NativeApplicationInspector,
    c: &Custody,
    b: &mut NativeLeafBaselineObservation<'_>,
    lease: &LiveContactLease,
    end: Instant,
) -> Result<
    (
        ActualContactsFixtureObservation,
        ActualContactsFixtureObservation,
        RetainedNativeUiTranscript,
        FixtureUi,
    ),
    String,
> {
    lease.guard()?;
    c.local(i, &lease.before, end)?;
    c.local(i, &lease.created, end)?;
    let before_delete = c.snapshot(i, end)?;
    before_delete
        .facts()
        .require_owned(lease.before.facts(), &lease.identity)?;
    let (delete, delete_ui) = closed_session(i, b, end, Phase::Delete)?;
    let deleted = c.snapshot(i, end)?;
    deleted
        .facts()
        .require_deleted(lease.before.facts(), &lease.identity)?;
    c.local(i, &before_delete, end)?;
    c.local(i, &deleted, end)?;
    Ok((before_delete, deleted, delete, delete_ui))
}
impl RetiredFixture {
    pub(super) fn seal(
        custody: Custody,
        lease: LiveContactLease,
        after: (
            ActualContactsFixtureObservation,
            ActualContactsFixtureObservation,
            RetainedNativeUiTranscript,
            FixtureUi,
        ),
        permissions: NativeUiPermissionPreservation,
    ) -> Result<Self, String> {
        let (before_delete, deleted, delete, delete_ui) = after;
        let r = Self {
            custody,
            lease,
            before_delete,
            deleted,
            delete,
            delete_ui,
            permissions,
        };
        r.guard()?;
        Ok(r)
    }
    pub(super) fn create_history(lease: &LiveContactLease) -> &NativeUiTranscript {
        lease.create.transcript()
    }
    pub(super) fn delete_history(
        after: &(
            ActualContactsFixtureObservation,
            ActualContactsFixtureObservation,
            RetainedNativeUiTranscript,
            FixtureUi,
        ),
    ) -> &NativeUiTranscript {
        after.2.transcript()
    }
    pub(super) fn require_lookup_interval(
        &self,
        main: &RuntimeMainCustody,
        start: Instant,
        finish: Instant,
    ) -> Result<(), String> {
        self.require_subject(main)?;
        need(
            self.lease.created.observed_at() < start
                && start <= finish
                && finish < self.before_delete.observed_at()
                && finish < self.lease.original_end,
            "Dialer lookup was not enclosed by this actual live fixture lifetime",
        )
    }
    pub(super) fn require_subject(&self, main: &RuntimeMainCustody) -> Result<(), String> {
        need(
            self.custody.main.facts() == main,
            "Contacts fixture retained another Main",
        )?;
        self.guard()
    }
    fn guard(&self) -> Result<(), String> {
        self.lease.guard()?;
        self.delete.guard_immutable()?;
        self.delete_ui.guard(self.delete.transcript())?;
        self.lease
            .create
            .require_subject(self.custody.main.facts(), self.custody.contacts.facts())?;
        self.delete
            .require_subject(self.custody.main.facts(), self.custody.contacts.facts())?;
        self.permissions
            .require_pair(self.lease.create.transcript(), self.delete.transcript())?;
        self.before_delete
            .facts()
            .require_owned(self.lease.before.facts(), &self.lease.identity)?;
        self.deleted
            .facts()
            .require_deleted(self.lease.before.facts(), &self.lease.identity)?;
        need(
            self.lease.created.observed_at() < self.before_delete.observed_at()
                && self.before_delete.observed_at() < self.deleted.observed_at(),
            "Contacts retirement snapshot order changed",
        )
    }
    pub(super) fn comparison(&self) -> Result<Value, String> {
        self.guard()?;
        Ok(
            json!({"schema":"droidloom.dialer-retired-local-contact.v1","comparison_only":true,
   "actual_main":self.custody.main.facts(),"contacts":self.custody.contacts.facts(),"provider":self.custody.provider.facts(),
   "fixed_public_name":fixed::NAME,"fixed_non_dialed_number":fixed::NUMBER,"identity":self.lease.identity,
   "snapshots":[self.lease.before.facts(),self.lease.created.facts(),self.before_delete.facts(),self.deleted.facts()],
   "create_history":self.lease.create.comparison()?,"create_ui":self.lease.create_ui.comparison()?,
   "delete_history":self.delete.comparison()?,"delete_ui":self.delete_ui.comparison()?,
   "permissions":self.permissions.comparison()?,"original_raw_contact_metadata_preserved":true,
   "raw_provider_mutations":0,"calls_or_messages":0,"private_contact_content_read":false,
   "production_ready":false}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn node(id: &str, class: &str, label: &str, bounds: [i64; 4]) -> Value {
        json!({"resource-id":if id.starts_with("android:"){id.to_owned()}else{format!("{PACKAGE}:id/{id}")},
   "class":class,"text":label,"content-desc":"","hint":"","package":PACKAGE,"window_id":7,
   "bounds_array":bounds,"source":"native_accessibility","visible":true,"enabled":true,
   "password":false,"editable":false,"clickable":false,"selected":false,"showing-hint":false,"value":""})
    }
    fn button(id: &str, label: &str, bounds: [i64; 4]) -> Value {
        let mut n = node(id, "android.widget.Button", label, bounds);
        n["clickable"] = true.into();
        n
    }
    fn input(id: &str, hint: &str, value: &str, bounds: [i64; 4]) -> Value {
        let mut n = node(id, "android.widget.EditText", value, bounds);
        n["hint"] = hint.into();
        n["value"] = value.into();
        n["editable"] = true.into();
        n
    }
    fn body(ns: Vec<Value>) -> Value {
        json!({"ok":true,"window_context":{"root":{"package":PACKAGE},
  "snapshot_complete":true,"truncated":false,"null_child_count":0,"visible_count":ns.len(),
  "selected_window":{"root":{"package":PACKAGE},"focused":true,"display_id":0,"window_id":7,"bounds":[0,0,1080,2400]}},
  "nodes":ns})
    }
    fn push(b: &mut Value, n: Value) {
        b["nodes"].as_array_mut().unwrap().push(n);
        b["window_context"]["visible_count"] = b["nodes"].as_array().unwrap().len().into();
    }
    fn editor_body() -> Value {
        body(vec![
            node(
                "account_name",
                "android.widget.TextView",
                DEVICE,
                [20, 100, 600, 150],
            ),
            node(
                "account_type",
                "android.widget.TextView",
                SAVING_TO,
                [20, 160, 600, 210],
            ),
            input("12", NAME_HINT, "", [40, 300, 1000, 370]),
            input("13", PHONE_HINT, "", [40, 500, 1000, 570]),
            button("editor_menu_save_button", "Save", [800, 10, 1050, 80]),
        ])
    }
    fn detail_body() -> Value {
        body(vec![
            node(
                "large_title",
                "android.widget.TextView",
                fixed::NAME,
                [50, 100, 1000, 160],
            ),
            node(
                "communication_card",
                "android.widget.LinearLayout",
                "",
                [0, 200, 1080, 600],
            ),
            node(
                "phone",
                "android.widget.TextView",
                "(202) 555-0147",
                [100, 300, 900, 370],
            ),
        ])
    }
    #[test]
    fn editor_requires_actual_device_account_and_exact_empty_source_fields() {
        let b = editor_body();
        assert!(editor(&b).unwrap());
        for role in [Role::Name, Role::Phone, Role::Save] {
            assert!(target_body(&b, 0, role).is_ok());
        }
        for which in 0..4 {
            let mut b = b.clone();
            match which {
                0 => b["nodes"][0]["text"] = "Google".into(),
                1 => b["nodes"][1]["text"] = "Other".into(),
                2 => {
                    let n = b["nodes"][2].clone();
                    push(&mut b, n);
                }
                _ => b["nodes"][2]["hint"] = "Family name".into(),
            }
            assert!(!editor(&b).unwrap());
        }
        let mut old = input("12", NAME_HINT, "private draft", [40, 300, 1000, 370]);
        assert!(!allowed_write(Role::Name, &old, fixed::NAME));
        old["value"] = "".into();
        old["text"] = "".into();
        assert!(allowed_write(Role::Name, &old, fixed::NAME));
    }
    #[test]
    fn only_two_fixed_field_values_and_owned_query_clear_are_writable() {
        let n = input("12", NAME_HINT, "", [40, 300, 1000, 370]);
        let p = input("13", PHONE_HINT, "", [40, 500, 1000, 570]);
        assert!(allowed_write(Role::Name, &n, fixed::NAME));
        assert!(allowed_write(Role::Phone, &p, fixed::PHONE_INPUT));
        assert!(!allowed_write(Role::Phone, &p, fixed::NUMBER));
        for v in ["Alice", "112", "2025550148", ""] {
            assert!(!allowed_write(Role::Name, &n, v));
            assert!(!allowed_write(Role::Phone, &p, v));
        }
        let q = input("search_view", "", fixed::NAME, [40, 100, 1000, 180]);
        assert!(allowed_write(Role::ClearQuery, &q, ""));
        assert!(!allowed_write(Role::Query, &q, fixed::NAME));
        assert!(!allowed_write(Role::Save, &n, fixed::NAME));
    }
    #[test]
    fn detail_needs_both_the_unique_owned_name_and_full_phone() {
        let b = detail_body();
        assert!(detail(&b).unwrap());
        for which in 0..4 {
            let mut b = b.clone();
            match which {
                0 => b["nodes"][0]["text"] = "Different record".into(),
                1 => b["nodes"][2]["text"] = "2025550148".into(),
                2 => {
                    let n = b["nodes"][2].clone();
                    push(&mut b, n);
                }
                _ => push(
                    &mut b,
                    input("13", PHONE_HINT, fixed::NUMBER, [40, 700, 1000, 770]),
                ),
            }
            assert!(!detail(&b).unwrap());
        }
        assert!(!fixed_phone("+12025550147"));
        assert!(!fixed_phone("2025550147 extension 1"));
    }
    #[test]
    fn deletion_requires_the_actual_fixed_confirmation_not_another_dialog() {
        let b = body(vec![
            node(
                "android:id/message",
                "android.widget.TextView",
                DELETE_MESSAGE,
                [40, 400, 1000, 600],
            ),
            button("android:id/button1", "Delete", [700, 700, 1000, 780]),
        ]);
        assert!(confirmation(&b).unwrap());
        assert!(target_body(&b, 0, Role::Confirm).is_ok());
        for which in 0..3 {
            let mut b = b.clone();
            match which {
                0 => b["nodes"][0]["text"] = "Delete all contacts?".into(),
                1 => b["nodes"][1]["text"] = "Send".into(),
                _ => b["nodes"][1]["resource-id"] = "other:id/button1".into(),
            }
            assert!(!confirmation(&b).unwrap());
            assert!(target_body(&b, 0, Role::Confirm).is_err());
        }
    }
    #[test]
    fn only_the_unique_small_source_contact_row_ancestor_is_clickable() {
        let q = input("search_view", "", fixed::NAME, [40, 50, 1000, 150]);
        let name = node(
            "cliv_name_textview",
            "android.widget.TextView",
            fixed::NAME,
            [100, 310, 900, 370],
        );
        let mut row = node("row", "android.view.ViewGroup", "", [0, 280, 1080, 430]);
        row["clickable"] = true.into();
        let b = body(vec![q, name, row]);
        let t = target_body(&b, 2, Role::OwnRow).unwrap();
        assert_eq!(t.actual["class"], "android.view.ViewGroup");
        for which in 0..5 {
            let mut b = b.clone();
            match which {
                0 => b["nodes"][2]["class"] = "android.widget.FrameLayout".into(),
                1 => b["nodes"][2]["bounds_array"] = json!([0, 0, 1080, 2400]),
                2 => {
                    let n = b["nodes"][2].clone();
                    push(&mut b, n);
                }
                3 => b["nodes"][1]["text"] = "Other".into(),
                _ => {
                    b["nodes"][2]["class"] = "com.android.contacts.list.ContactListItemView".into()
                }
            }
            assert!(target_body(&b, 2, Role::OwnRow).is_err());
        }
    }
    #[test]
    fn action_reply_cannot_substitute_another_node_or_unknown_write() {
        let b = editor_body();
        let t = target_body(&b, 0, Role::Save).unwrap();
        let mut r = json!({"ok":true,"performed":"click","target":t.node,"actual_target":t.actual});
        assert!(actual_action(&r, &t.node, &t.actual, Role::Save, None).is_ok());
        r["actual_target"]["bounds_array"] = json!([0, 0, 1080, 2400]);
        assert!(actual_action(&r, &t.node, &t.actual, Role::Save, None).is_err());
        let t = target_body(&b, 0, Role::Name).unwrap();
        let mut r = json!({"ok":true,"performed":"set-text","characters":fixed::NAME.chars().count(),"readback_verified":true});
        assert!(actual_action(&r, &t.node, &t.actual, Role::Name, Some(fixed::NAME)).is_ok());
        r["readback_verified"] = false.into();
        assert!(actual_action(&r, &t.node, &t.actual, Role::Name, Some(fixed::NAME)).is_err());
        let phone = target_body(&b, 0, Role::Phone).unwrap();
        let mut reply = json!({"ok":true,"performed":"set-text","characters":fixed::PHONE_INPUT.len(),"readback_verified":true});
        assert!(
            actual_action(
                &reply,
                &phone.node,
                &phone.actual,
                Role::Phone,
                Some(fixed::PHONE_INPUT)
            )
            .is_ok()
        );
        reply["readback_verified"] = false.into();
        assert!(
            actual_action(
                &reply,
                &phone.node,
                &phone.actual,
                Role::Phone,
                Some(fixed::PHONE_INPUT)
            )
            .is_err()
        );
        reply["readback_verified"] = true.into();
        reply["characters"] = fixed::NUMBER.len().into();
        assert!(
            actual_action(
                &reply,
                &phone.node,
                &phone.actual,
                Role::Phone,
                Some(fixed::PHONE_INPUT)
            )
            .is_err()
        );
    }
    #[test]
    fn menu_ancestor_requires_the_actual_inherited_framework_class() {
        let label = node(
            "title",
            "android.widget.TextView",
            "Delete",
            [70, 300, 400, 360],
        );
        let mut row = node(
            "menu_row",
            "android.widget.LinearLayout",
            "",
            [30, 270, 700, 400],
        );
        row["clickable"] = true.into();
        let b = body(vec![label, row]);
        assert!(target_body(&b, 0, Role::Delete).is_ok());
        for class in [
            "androidx.appcompat.view.menu.ListMenuItemView",
            "android.widget.FrameLayout",
            "android.view.ViewGroup",
        ] {
            let mut changed = b.clone();
            changed["nodes"][1]["class"] = class.into();
            assert!(target_body(&changed, 0, Role::Delete).is_err());
        }
    }

    #[test]
    fn lifecycle_has_one_create_and_only_the_owned_normal_retirement() {
        let create = [Role::Create, Role::Name, Role::Phone, Role::Save];
        let delete = [
            Role::Search,
            Role::Query,
            Role::OwnRow,
            Role::More,
            Role::Delete,
            Role::Confirm,
        ];
        assert!(valid_lifecycle(Phase::Create, &create));
        assert!(valid_lifecycle(Phase::Delete, &delete));
        let mut d = delete.to_vec();
        d.extend([Role::ClearQuery, Role::SearchBack]);
        assert!(valid_lifecycle(Phase::Delete, &d));
        assert!(!valid_lifecycle(Phase::Create, &delete));
        assert!(!valid_lifecycle(Phase::Delete, &create));
        for end in 0..create.len() {
            assert!(!valid_lifecycle(Phase::Create, &create[..end]));
        }
        d.push(Role::Confirm);
        assert!(!valid_lifecycle(Phase::Delete, &d));
    }
    #[test]
    fn finite_fixture_budget_keeps_both_sessions_four_real_snapshots_and_all_records() {
        assert_eq!(REQUESTS, 32);
        assert_eq!(CAPTURES, 2);
        assert_eq!(ACTIONS, 8);
        assert_eq!(SNAPSHOTS, 4);
        assert_eq!(retirement_seconds(), 5635);
        assert_eq!(window_seconds(), 12_290);
        assert_eq!(retained_members_bound(), 1240);
        assert!(before(Instant::now() - Duration::from_millis(1)).is_err());
        let tr = Trace::new();
        assert_eq!(tr.counts(), (0, 0));
        assert!(
            tr.reserve(33, false, Instant::now() + Duration::from_secs(1))
                .is_err()
        );
    }
}
