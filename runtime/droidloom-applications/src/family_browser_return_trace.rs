//! Actual browser-return transport and scoped pixels. No public constructor,
//! deserializer, saved comparison or caller-supplied success value exists.
use super::super::pixels::{Rect, Region, need};
use super::super::trace::{before, nodes, text};
use super::controls::{self, Control, FrameKind, Role, same_node};
use super::{Phase, budget};
use droidloom_supervisor::control::{
    NativeApplicationInspector, NativeUiReply, NativeUiSelector, NativeUiSession,
    NativeUiTranscript, RetainedScopedWindowPixels,
};
use serde_json::{Value, json};
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Operation {
    Dump,
    Click,
    Scroll,
}
impl Operation {
    fn requests(self) -> u32 {
        if self == Self::Scroll { 2 } else { 1 }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Dump => "dump",
            Self::Click => "click",
            Self::Scroll => "scroll-forward",
        }
    }
}
struct Step {
    op: Operation,
    reply: NativeUiReply,
    selected: Option<(usize, Role, Value, Rect)>,
}
pub(super) struct Frame {
    pub before: usize,
    pub after: usize,
    pub kind: FrameKind,
    pixels: RetainedScopedWindowPixels,
    regions: Vec<(Value, Region)>,
    window: Rect,
}
pub(super) struct Trace {
    phase: Phase,
    steps: Vec<Step>,
    frames: Vec<Frame>,
    reply_bytes: usize,
    region_bytes: usize,
}
impl Trace {
    pub fn new(phase: Phase) -> Self {
        Self {
            phase,
            steps: vec![],
            frames: vec![],
            reply_bytes: 0,
            region_bytes: 0,
        }
    }
    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn len(&self) -> usize {
        self.steps.len()
    }
    fn requests(&self) -> u32 {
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
        let b = budget(self.phase);
        need(
            self.requests() + requests <= b.requests
                && self.actions() + u32::from(action) <= b.actions,
            "browser return source-fixed native request/action allowance exhausted",
        )
    }
    fn add(&mut self, step: Step) -> Result<usize, String> {
        self.reply_bytes = self
            .reply_bytes
            .checked_add(
                serde_json::to_vec(step.reply.body())
                    .map_err(|e| e.to_string())?
                    .len(),
            )
            .ok_or("browser return native reply byte overflow")?;
        need(
            self.reply_bytes <= 64 * 1024 * 1024,
            "browser return retained native replies exceed their bound",
        )?;
        let index = self.steps.len();
        self.steps.push(step);
        Ok(index)
    }
    pub fn body(&self, index: usize) -> Result<&Value, String> {
        self.steps
            .get(index)
            .map(|s| s.reply.body())
            .ok_or_else(|| "browser return native reply index absent".into())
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
            selected: None,
        })
    }
    pub fn perform(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        origin: usize,
        role: Role,
        end: Instant,
    ) -> Result<usize, String> {
        let op = if matches!(role, Role::Scroll(_)) {
            Operation::Scroll
        } else {
            Operation::Click
        };
        self.reserve(op.requests(), true, end)?;
        need(
            self.steps
                .get(origin)
                .is_some_and(|s| s.op == Operation::Dump),
            "browser return action must select its actual prior complete dump",
        )?;
        let selected = controls::select(self.body(origin)?, role)?;
        let selector = selector(self.body(origin)?, &selected)?;
        let reply = match op {
            Operation::Click => s.click(i, selector)?,
            Operation::Scroll => s.scroll_forward(i, selector)?,
            Operation::Dump => return Err("browser return cannot mutate with Dump".into()),
        };
        require_action(self.body(origin)?, &selected, op, reply.body())?;
        self.add(Step {
            op,
            reply,
            selected: Some((origin, role, selected.node, selected.container)),
        })
    }
    pub fn role(&self, index: usize) -> Result<Role, String> {
        self.steps
            .get(index)
            .and_then(|s| s.selected.as_ref().map(|v| v.1))
            .ok_or_else(|| "browser return action lacks its source role".into())
    }
    pub fn origin(&self, index: usize) -> Result<usize, String> {
        self.steps
            .get(index)
            .and_then(|s| s.selected.as_ref().map(|v| v.0))
            .ok_or_else(|| "browser return action lacks its actual selection origin".into())
    }
    pub fn roles(&self, start: usize, end: usize) -> Result<Vec<Role>, String> {
        need(
            start <= end && end <= self.steps.len(),
            "browser return role interval differs",
        )?;
        Ok(self.steps[start..end]
            .iter()
            .filter_map(|s| s.selected.as_ref().map(|v| v.1))
            .collect())
    }
    pub fn frame(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        kind: FrameKind,
        end: Instant,
    ) -> Result<usize, String> {
        need(
            self.frames.len() < budget(self.phase).captures,
            "browser return finite scoped-image allowance exhausted",
        )?;
        self.reserve(2, false, end)?;
        let a = self.dump(s, i, end)?;
        // Reject a missing/ambiguous source region before taking any pixels.
        let chosen = controls::frame_nodes(self.body(a)?, kind)?;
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
            "browser return native window changed across actual pixels",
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
            "browser return pixels belong to another actual native window",
        )?;
        let after = controls::frame_nodes(last, kind)?;
        need(
            chosen.len() == after.len()
                && chosen.len() <= 3
                && chosen.iter().zip(&after).all(|(a, z)| same_node(a, z)),
            "browser return actual source regions changed around the captured pixels",
        )?;
        let mut regions = Vec::new();
        for n in chosen {
            let rect = Rect::parse(&n["bounds_array"])?;
            let region = Region::capture(
                pixels.rgb(),
                pixels.width() as usize,
                pixels.height() as usize,
                window,
                rect,
            )?;
            need(
                region.visible_contrast(),
                "browser return source region has no actual visible content",
            )?;
            self.region_bytes = self
                .region_bytes
                .checked_add(region.bytes())
                .ok_or("browser return crop byte overflow")?;
            need(
                self.region_bytes <= 16 * 1024 * 1024,
                "browser return retained crop bound exhausted",
            )?;
            regions.push((n, region));
        }
        let index = self.frames.len();
        self.frames.push(Frame {
            before: a,
            after: z,
            kind,
            pixels: pixels.into_retained()?,
            regions,
            window,
        });
        Ok(index)
    }
    pub fn image(&self, index: usize) -> Result<&Frame, String> {
        self.frames
            .get(index)
            .ok_or_else(|| "browser return actual scoped frame absent".into())
    }
    pub fn region(&self, index: usize, position: usize) -> Result<&Region, String> {
        self.image(index)?
            .regions
            .get(position)
            .map(|v| &v.1)
            .ok_or_else(|| "browser return actual source crop absent".into())
    }
    pub fn guard(&self, t: &NativeUiTranscript) -> Result<(), String> {
        super::super::require_application(t.engine().application())?;
        let b = budget(self.phase);
        need(
            self.requests() <= b.requests
                && self.actions() <= b.actions
                && self.frames.len() <= b.captures
                && self.reply_bytes <= 64 * 1024 * 1024
                && self.region_bytes <= 16 * 1024 * 1024,
            "browser return original finite bounds differ",
        )?;
        let mut reply_bytes = 0usize;
        for (index, step) in self.steps.iter().enumerate() {
            need(
                step.reply.body()["ok"] == true,
                "browser return actual retained native reply failed",
            )?;
            reply_bytes = reply_bytes
                .checked_add(
                    serde_json::to_vec(step.reply.body())
                        .map_err(|e| e.to_string())?
                        .len(),
                )
                .ok_or("browser return retained reply accounting overflow")?;
            if let Some((origin, role, node, container)) = &step.selected {
                need(
                    *origin < index && self.steps[*origin].op == Operation::Dump,
                    "browser return action order lost its actual prior observation",
                )?;
                let selected = controls::select(self.body(*origin)?, *role)?;
                need(
                    same_node(node, &selected.node) && *container == selected.container,
                    "browser return retained role no longer selects the same source control",
                )?;
                require_action(self.body(*origin)?, &selected, step.op, step.reply.body())?;
            } else {
                need(
                    step.op == Operation::Dump,
                    "browser return action has no source selection",
                )?;
                nodes(step.reply.body())?;
            }
        }
        need(
            reply_bytes == self.reply_bytes,
            "browser return exact native reply accounting changed",
        )?;
        let mut region_bytes = 0usize;
        for frame in &self.frames {
            frame.pixels.require_transcript(t)?;
            need(
                frame.before < frame.after,
                "browser return image order differs",
            )?;
            let a = controls::frame_nodes(self.body(frame.before)?, frame.kind)?;
            let z = controls::frame_nodes(self.body(frame.after)?, frame.kind)?;
            need(
                a.len() == z.len() && a.len() == frame.regions.len(),
                "browser return image has a missing or extra actual source region",
            )?;
            for ((a, z), (held, region)) in a.iter().zip(&z).zip(&frame.regions) {
                need(
                    same_node(a, z)
                        && same_node(a, held)
                        && Rect::parse(&held["bounds_array"])? == region.bounds
                        && frame.window.contains(region.bounds),
                    "browser return retained pixel owner/source-region bookends differ",
                )?;
                region.guard()?;
                need(
                    region.visible_contrast(),
                    "browser return retained source crop became blank",
                )?;
                region_bytes = region_bytes
                    .checked_add(region.bytes())
                    .ok_or("browser return crop accounting overflow")?;
            }
        }
        need(
            region_bytes == self.region_bytes,
            "browser return exact retained crop accounting changed",
        )
    }
    pub fn comparison(&self) -> Result<Value, String> {
        Ok(
            json!({"phase":self.phase,"native_requests":self.requests(),"ui_actions":self.actions(),
            "ui_commands":self.counts().0,"native_reply_bytes":self.reply_bytes,"source_crop_bytes":self.region_bytes,
            "actual_scoped_images":self.frames.iter().map(|f|f.pixels.comparison()).collect::<Result<Vec<_>,_>>()?,
            "source_roles":self.roles(0,self.len())?,"full_window_rgb_retained":false,
            "comparison_only":true,"runtime_qualified":false,"production_ready":false}),
        )
    }
}
fn selector(body: &Value, c: &Control) -> Result<NativeUiSelector, String> {
    let ns = nodes(body)?;
    for (field, make) in [
        (
            "resource-id",
            NativeUiSelector::resource_id as fn(&str) -> Result<NativeUiSelector, _>,
        ),
        ("text", NativeUiSelector::exact_text),
        ("content-desc", NativeUiSelector::description),
    ] {
        let value = text(&c.node, field);
        if !value.is_empty() && ns.iter().filter(|n| text(n, field) == value).count() == 1 {
            let mut selector = make(value).map_err(|e| e.to_string())?.enabled();
            if matches!(c.role, Role::Scroll(_)) {
                selector = selector.requiring_scrollable();
            }
            return Ok(selector);
        }
    }
    if matches!(c.role, Role::Scroll(_))
        && ns
            .iter()
            .filter(|n| n["scrollable"] == true && n["enabled"] == true)
            .count()
            == 1
    {
        return Ok(NativeUiSelector::scrollable().enabled());
    }
    Err("browser return source control lacks one unique native selector".into())
}
fn require_action(body: &Value, c: &Control, op: Operation, reply: &Value) -> Result<(), String> {
    let operation_matches = if matches!(c.role, Role::Scroll(_)) {
        op == Operation::Scroll
    } else {
        op == Operation::Click
    };
    need(
        reply["ok"] == true
            && reply["performed"] == op.name()
            && same_node(&c.node, &reply["target"])
            && operation_matches,
        "browser return acknowledged action differs from its source-owned operation and target",
    )?;
    if op == Operation::Click {
        let actual = &reply["actual_target"];
        let rect = Rect::parse(&actual["bounds_array"])?;
        need(
            nodes(body)?.iter().any(|n| same_node(n, actual))
                && rect.contains(Rect::parse(&c.node["bounds_array"])?)
                && c.container.contains(rect),
            "browser return click climbed outside its observed source-owned control",
        )?;
    }
    Ok(())
}
