//! Actual native browser replies and scoped pixels, retained in one live owner.
//! Private constructors keep comparison values outside the execution factory.
use super::pixels::{Rect, Region, need};
use super::{CAPTURES, DOCUMENT_TEXT, EDITOR_LABEL, PACKAGE, REQUESTS, UI_ACTIONS};
use droidloom_supervisor::control::{
    NativeApplicationInspector, NativeUiReply, NativeUiSelector, NativeUiSession,
    NativeUiTranscript, RetainedScopedWindowPixels,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Instant;

pub(super) fn before(end: Instant) -> Result<(), String> {
    need(
        Instant::now() < end,
        "browser original observation window expired",
    )
}
pub(super) fn text<'a>(node: &'a Value, key: &str) -> &'a str {
    node.get(key).and_then(Value::as_str).unwrap_or("")
}
pub(super) fn nodes(body: &Value) -> Result<&[Value], String> {
    let c = &body["window_context"];
    need(
        body["ok"] == true
            && c["root"]["package"] == PACKAGE
            && c["selected_window"]["root"]["package"] == PACKAGE
            && c["selected_window"]["focused"] == true
            && c["selected_window"]["display_id"] == 0
            && c["snapshot_complete"] == true
            && c["truncated"] == false
            && c["null_child_count"] == 0,
        "browser requires the actual complete focused Firefox tree",
    )?;
    body["nodes"]
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= 2000)
        .map(Vec::as_slice)
        .ok_or_else(|| "browser complete native nodes absent".into())
}
pub(super) fn usable(n: &Value) -> bool {
    n["package"] == PACKAGE
        && n["visible"] == true
        && n["enabled"] == true
        && n["password"] == false
        && n["source"] == "native_accessibility"
        && Rect::parse(&n["bounds_array"]).is_ok()
}
pub(super) fn same_node(a: &Value, b: &Value) -> bool {
    [
        "resource-id",
        "text",
        "content-desc",
        "hint",
        "showing-hint",
        "value",
        "class",
        "package",
        "window_id",
        "bounds_array",
        "visible",
        "enabled",
        "password",
        "clickable",
        "scrollable",
        "editable",
        "selected",
    ]
    .iter()
    .all(|key| a[*key] == b[*key])
}
pub(super) fn actual_input(n: &Value) -> Option<&str> {
    if !usable(n) || n["editable"] != true {
        return None;
    }
    let value = n["value"].as_str()?;
    if n["showing-hint"] == true {
        if value.is_empty() { Some("") } else { None }
    } else if n["text"].as_str() == Some(value) {
        Some(value)
    } else {
        None
    }
}
pub(super) fn document_editor(n: &Value) -> bool {
    usable(n)
        && n["editable"] == true
        && actual_input(n).is_some()
        && (text(n, "hint") == EDITOR_LABEL
            || text(n, "content-desc") == EDITOR_LABEL
            || text(n, "resource-id") == "vsearchGadget")
}
pub(super) fn reference_node(n: &Value) -> bool {
    usable(n)
        && n["editable"] == false
        && (text(n, "text") == "click me!" || text(n, "content-desc") == "click me!")
        && Rect::parse(&n["bounds_array"])
            .is_ok_and(|r| r.width() == r.height() && (25..=400).contains(&r.width()))
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(super) enum Role {
    Editor,
    Scroll,
    TabCounter,
    CloseOwnedTab,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(super) enum Operation {
    Dump,
    Click,
    SetText,
    Forward,
    Backward,
}
impl Operation {
    fn requests(self) -> u32 {
        if matches!(self, Self::SetText | Self::Forward | Self::Backward) {
            2
        } else {
            1
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Dump => "dump",
            Self::Click => "click",
            Self::SetText => "set-text",
            Self::Forward => "scroll-forward",
            Self::Backward => "scroll-backward",
        }
    }
}
pub(super) struct Target {
    selector: NativeUiSelector,
    pub node: Value,
    pub origin: usize,
    role: Role,
    container: Option<Rect>,
}
pub(super) struct Step {
    pub op: Operation,
    reply: NativeUiReply,
    pub target: Option<(usize, Role, Value, Option<Rect>)>,
    pub written: Option<String>,
}
pub(super) struct Frame {
    pub before: usize,
    pub after: usize,
    pub pixels: RetainedScopedWindowPixels,
    pub regions: BTreeMap<Rect, Region>,
    pub window: Rect,
}
pub(super) struct Trace {
    pub steps: Vec<Step>,
    pub frames: Vec<Frame>,
    retained_reply_bytes: usize,
    retained_region_bytes: usize,
}
impl Trace {
    pub fn new() -> Self {
        Self {
            steps: vec![],
            frames: vec![],
            retained_reply_bytes: 0,
            retained_region_bytes: 0,
        }
    }
    pub fn requests(&self) -> u32 {
        self.steps.iter().map(|s| s.op.requests()).sum()
    }
    pub fn actions(&self) -> u32 {
        self.steps
            .iter()
            .filter(|s| s.op != Operation::Dump)
            .count() as u32
    }
    pub fn counts(&self) -> (u32, u32) {
        (
            self.requests() * 3 + self.frames.len() as u32 * 7,
            self.actions(),
        )
    }
    fn reserve(&self, requests: u32, action: bool, end: Instant) -> Result<(), String> {
        before(end)?;
        need(
            self.requests() + requests <= REQUESTS as u32
                && self.actions() + u32::from(action) <= UI_ACTIONS,
            "browser fixed native request/action allowance exhausted",
        )
    }
    fn add(&mut self, step: Step) -> Result<usize, String> {
        self.retained_reply_bytes = self
            .retained_reply_bytes
            .checked_add(
                serde_json::to_vec(step.reply.body())
                    .map_err(|e| e.to_string())?
                    .len(),
            )
            .ok_or("browser reply memory overflow")?;
        need(
            self.retained_reply_bytes <= 64 * 1024 * 1024,
            "browser retained replies exceed source bound",
        )?;
        let index = self.steps.len();
        self.steps.push(step);
        Ok(index)
    }
    pub fn body(&self, index: usize) -> Result<&Value, String> {
        self.steps
            .get(index)
            .map(|s| s.reply.body())
            .ok_or_else(|| "browser reply index absent".into())
    }
    pub fn dump(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        end: Instant,
    ) -> Result<usize, String> {
        self.reserve(1, false, end)?;
        let reply = s.dump(i)?;
        nodes(reply.body())?;
        self.add(Step {
            op: Operation::Dump,
            reply,
            target: None,
            written: None,
        })
    }
    pub fn perform(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        target: Target,
        op: Operation,
        written: Option<&str>,
        end: Instant,
    ) -> Result<usize, String> {
        self.reserve(op.requests(), true, end)?;
        need(
            self.steps
                .get(target.origin)
                .is_some_and(|s| s.op == Operation::Dump)
                && nodes(self.body(target.origin)?)?
                    .iter()
                    .any(|n| n == &target.node),
            "browser action target is not one of its actual original observations",
        )?;
        need(
            match (target.role, op) {
                (Role::Editor, Operation::SetText) => document_editor(&target.node),
                (Role::Scroll, Operation::Forward | Operation::Backward) => {
                    target.node["scrollable"] == true
                }
                (Role::TabCounter | Role::CloseOwnedTab, Operation::Click) => true,
                _ => false,
            },
            "browser action leaves the source-owned role vocabulary",
        )?;
        let reply = match op {
            Operation::SetText => s.set_text(
                i,
                target.selector,
                written.ok_or("browser input value absent")?,
            )?,
            Operation::Click => s.click(i, target.selector)?,
            Operation::Forward => s.scroll_forward(i, target.selector)?,
            Operation::Backward => s.scroll_backward(i, target.selector)?,
            Operation::Dump => return Err("browser mutation cannot select Dump".into()),
        };
        if op != Operation::SetText {
            need(
                same_node(&target.node, &reply.body()["target"]),
                "browser acknowledged target changed from the actual selected control",
            )?;
            if op == Operation::Click {
                let actual = &reply.body()["actual_target"];
                let a = Rect::parse(&actual["bounds_array"])?;
                let n = Rect::parse(&target.node["bounds_array"])?;
                need(
                    nodes(self.body(target.origin)?)?
                        .iter()
                        .any(|v| same_node(v, actual))
                        && a.contains(n)
                        && target.container.map_or(a == n, |c| c.contains(a)),
                    "browser click climbed outside its observed control or owned tab card",
                )?;
            }
        }
        self.add(Step {
            op,
            reply,
            target: Some((target.origin, target.role, target.node, target.container)),
            written: written.map(str::to_owned),
        })
    }
    pub fn frame(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        end: Instant,
    ) -> Result<usize, String> {
        need(
            self.frames.len() < CAPTURES,
            "browser finite real-image budget exhausted",
        )?;
        self.reserve(2, false, end)?;
        let a = self.dump(s, i, end)?;
        let pixels = s.scoped_window_pixels(i)?;
        let z = self.dump(s, i, end)?;
        let first = self.body(a)?;
        let last = self.body(z)?;
        let window = Rect::parse(&first["window_context"]["selected_window"]["bounds"])?;
        need(
            first["window_context"]["selected_window"]["window_id"]
                == last["window_context"]["selected_window"]["window_id"]
                && first["window_context"]["selected_window"]["bounds"]
                    == last["window_context"]["selected_window"]["bounds"],
            "browser actual window changed across its pixel read",
        )?;
        let comparison = pixels.comparison()?;
        let b = &comparison["window"]["bounds"];
        need(
            window
                == Rect([
                    b["left"].as_i64().ok_or("browser pixel left")?,
                    b["top"].as_i64().ok_or("browser pixel top")?,
                    b["right"].as_i64().ok_or("browser pixel right")?,
                    b["bottom"].as_i64().ok_or("browser pixel bottom")?,
                ]),
            "browser decoded image and actual native window differ",
        )?;
        let mut regions = BTreeMap::new();
        for n in nodes(first)?.iter().filter(|n| {
            usable(n)
                && (document_editor(n) || reference_node(n) || text(n, "text") == DOCUMENT_TEXT)
        }) {
            let rect = Rect::parse(&n["bounds_array"])?;
            if window.contains(rect) && nodes(last)?.iter().any(|v| same_node(n, v)) {
                regions.insert(
                    rect,
                    Region::capture(
                        pixels.rgb(),
                        pixels.width() as usize,
                        pixels.height() as usize,
                        window,
                        rect,
                    )?,
                );
            }
        }
        need(
            regions.len() <= 3,
            "browser source regions are ambiguous or duplicated",
        )?;
        let retained = regions.values().map(Region::bytes).sum::<usize>();
        self.retained_region_bytes = self
            .retained_region_bytes
            .checked_add(retained)
            .ok_or("browser pixel-region memory overflow")?;
        need(
            self.retained_region_bytes <= 16 * 1024 * 1024,
            "browser retained regions exceed their original fixed memory bound",
        )?;
        let index = self.frames.len();
        self.frames.push(Frame {
            before: a,
            after: z,
            pixels: pixels.into_retained()?,
            regions,
            window,
        });
        Ok(index)
    }
    pub fn region(&self, frame: usize, node: &Value) -> Result<Option<&Region>, String> {
        let f = self.frames.get(frame).ok_or("browser image index absent")?;
        if !nodes(self.body(f.before)?)?
            .iter()
            .any(|n| same_node(n, node))
            || !nodes(self.body(f.after)?)?
                .iter()
                .any(|n| same_node(n, node))
        {
            return Ok(None);
        }
        Ok(f.regions.get(&Rect::parse(&node["bounds_array"])?))
    }
    pub fn guard(&self, t: &NativeUiTranscript) -> Result<(), String> {
        super::require_application(t.engine().application())?;
        need(
            self.requests() <= REQUESTS as u32
                && self.actions() <= UI_ACTIONS
                && self.frames.len() <= CAPTURES
                && self.retained_reply_bytes <= 64 * 1024 * 1024
                && self.retained_region_bytes <= 16 * 1024 * 1024,
            "browser retained finite limits changed",
        )?;
        for (index, step) in self.steps.iter().enumerate() {
            need(
                step.reply.body()["ok"] == true,
                "browser retained native reply failed",
            )?;
            if let Some((origin, role, node, container)) = &step.target {
                need(
                    *origin < index
                        && self.steps[*origin].op == Operation::Dump
                        && nodes(self.body(*origin)?)?.iter().any(|n| n == node)
                        && usable(node)
                        && step.reply.body()["performed"] == step.op.name(),
                    "browser action detached from its actual source-selected node",
                )?;
                if step.op == Operation::SetText {
                    need(
                        *role == Role::Editor
                            && document_editor(node)
                            && step.written.as_ref().is_some_and(|v| {
                                step.reply.body()["characters"].as_u64()
                                    == Some(v.chars().count() as u64)
                            })
                            && step.reply.body()["readback_verified"] == true,
                        "browser original native text write/readback differs",
                    )?;
                } else {
                    need(
                        same_node(node, &step.reply.body()["target"]),
                        "browser retained target differs",
                    )?;
                    if step.op == Operation::Click {
                        let actual = &step.reply.body()["actual_target"];
                        let a = Rect::parse(&actual["bounds_array"])?;
                        need(
                            nodes(self.body(*origin)?)?
                                .iter()
                                .any(|v| same_node(v, actual))
                                && a.contains(Rect::parse(&node["bounds_array"])?)
                                && container.map_or(
                                    a == Rect::parse(&node["bounds_array"]).unwrap(),
                                    |c| c.contains(a),
                                ),
                            "browser retained click target lost its source-owned boundary",
                        )?;
                    }
                }
            } else {
                need(
                    step.op == Operation::Dump,
                    "browser action lacks its original target",
                )?;
            }
        }
        let bytes = self
            .frames
            .iter()
            .map(|f| f.regions.values().map(Region::bytes).sum::<usize>())
            .sum::<usize>();
        need(
            bytes == self.retained_region_bytes,
            "browser retained region byte accounting changed",
        )?;
        for frame in &self.frames {
            frame.pixels.require_transcript(t)?;
            nodes(self.body(frame.before)?)?;
            nodes(self.body(frame.after)?)?;
            need(
                frame.before < frame.after && frame.regions.len() <= 3,
                "browser actual image bookends differ",
            )?;
            for (bounds, region) in &frame.regions {
                need(
                    *bounds == region.bounds && frame.window.contains(*bounds),
                    "browser region lost its actual window coordinates",
                )?;
                region.guard()?;
            }
        }
        Ok(())
    }
    pub fn comparison(&self) -> Result<Value, String> {
        Ok(
            json!({"actual_native_requests":self.requests(),"actual_ui_actions":self.actions(),
            "actual_ui_commands":self.counts().0,"retained_reply_bytes":self.retained_reply_bytes,
            "retained_source_region_bytes":self.retained_region_bytes,
            "actual_scoped_images":self.frames.iter().map(|f|f.pixels.comparison()).collect::<Result<Vec<_>,_>>()?,
            "full_decoded_window_rgb_retained":false,"comparison_only":true,
            "runtime_qualified":false,"production_ready":false}),
        )
    }
}
pub(super) fn choose(
    trace: &Trace,
    origin: usize,
    role: Role,
    selected: &Value,
    container: Option<Rect>,
) -> Result<Option<Target>, String> {
    let ns = nodes(trace.body(origin)?)?;
    need(
        usable(selected) && ns.iter().any(|n| n == selected),
        "browser selector was not chosen from its actual complete native tree",
    )?;
    for (field, make) in [
        (
            "resource-id",
            NativeUiSelector::resource_id as fn(&str) -> Result<NativeUiSelector, _>,
        ),
        ("text", NativeUiSelector::exact_text),
        ("content-desc", NativeUiSelector::description),
    ] {
        let value = text(selected, field);
        if !value.is_empty() && ns.iter().filter(|n| text(n, field) == value).count() == 1 {
            let mut selector = make(value).map_err(|e| e.to_string())?.enabled();
            if role == Role::Scroll {
                selector = selector.requiring_scrollable();
            }
            return Ok(Some(Target {
                selector,
                node: selected.clone(),
                origin,
                role,
                container,
            }));
        }
    }
    let selector = if role == Role::Editor
        && ns
            .iter()
            .filter(|n| usable(n) && n["editable"] == true)
            .count()
            == 1
    {
        Some(NativeUiSelector::editable().enabled())
    } else if role == Role::Scroll
        && ns
            .iter()
            .filter(|n| usable(n) && n["scrollable"] == true)
            .count()
            == 1
    {
        Some(NativeUiSelector::scrollable().enabled())
    } else {
        None
    };
    Ok(selector.map(|selector| Target {
        selector,
        node: selected.clone(),
        origin,
        role,
        container,
    }))
}
