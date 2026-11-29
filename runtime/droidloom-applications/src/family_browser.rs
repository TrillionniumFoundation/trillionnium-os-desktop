//! Fixed public HTTPS document observations under the actual Firefox owner.
//! A normal intent, source fixture, or parsed comparison alone never supplies a
//! gate. Finished Main/PM/task histories, real pixels, exact input readbacks and
//! one proven owned-tab close are all retained by this private factory.
#[path = "family_browser_pixels.rs"]
mod pixels;
#[path = "family_browser_trace.rs"]
mod trace;
#[path = "family_browser_return.rs"]
pub(super) mod navigation;
use droidloom_supervisor::control::application_probe::ApplicationInspection;
use droidloom_supervisor::control::{
    NativeApplicationInspector, NativeBrowserFixture, NativeBrowserOpen, NativeUiSession,
    NativeUiTranscript, native_browser_open_window_seconds, native_browser_reference_rgba,
};
use pixels::{Rect, ReferenceMatch, need};
use serde_json::{Value, json};
use std::time::Instant;
use trace::{
    Operation, Role, Target, Trace, actual_input, before, choose, document_editor, nodes,
    reference_node, text, usable,
};

const PACKAGE: &str = "org.mozilla.firefox";
const VERSION: u64 = 2_016_197_110;
const APK_BYTES: u64 = 142_701_270;
const APK_SHA256: &str = "ca722f43138d3d53617c6353d7f8ce296ef1898eed8a3c6ee227d74a7110c249";
const DOCUMENT_TITLE: &str = "We Leave From Here";
const DOCUMENT_TEXT: &str = "There should be a form here:";
const EDITOR_LABEL: &str = "Hvad søger du?";
const VALUES: [&str; 2] = ["Pocket4 浏览器 café 🧪", "Pocket4 已编辑 naïve ✓"];
const REQUESTS: usize = 96;
const CAPTURES: usize = 7;
const UI_ACTIONS: u32 = 31;
const MAX_SCROLLS: usize = 8;
const HINTS: [&str; 4] = [
    "Search or enter address",
    "搜索或输入网址",
    "搜索或输入地址",
    "搜尋或輸入網址",
];
// Actual strings read from the exact selected APK's aapt2 resource output.
// Header strings independently identify the normal page in the tab tray.
const NORMAL_PATTERNS: [(&str, &str); 3] = [
    ("Non-private Tabs Open: ", ". Tap to switch tabs."),
    ("已打开 ", " 个非隐私标签页。点按即可切换标签页。"),
    ("已開啟 ", " 個非隱私分頁，點擊即可切換分頁。"),
];
const HEADER_PATTERNS: [(&str, &str); 3] = [
    ("Normal Tabs Open: ", ". Tap to switch tabs."),
    ("已打开 ", " 个普通标签页，点按可切换标签页。"),
    ("已開啟 ", " 個一般分頁，點擊即可切換分頁。"),
];

pub(super) fn supports(package: &str) -> bool {
    package == PACKAGE
}
pub(super) fn additional_window_seconds() -> u64 {
    REQUESTS as u64 * 100 + CAPTURES as u64 * 170 + native_browser_open_window_seconds()
}
pub(super) fn max_extra_ui_commands() -> u32 {
    REQUESTS as u32 * 3 + CAPTURES as u32 * 7 + 3
}
pub(super) fn max_extra_actions() -> u32 {
    UI_ACTIONS + 1
}
pub(super) fn require_application(a: &ApplicationInspection) -> Result<(), String> {
    need(
        a.package == PACKAGE
            && a.user == 0
            && (10_000..20_000).contains(&a.uid)
            && a.version_code == VERSION
            && a.apks.len() == 1
            && a.apks[0].name == "base.apk"
            && a.apks[0].bytes == APK_BYTES
            && a.apks[0].sha256 == APK_SHA256,
        "browser requires the complete exact selected Firefox version, original APK and user",
    )
}
fn parse_counter(s: &str, patterns: &[(&str, &str)]) -> Option<u32> {
    patterns.iter().find_map(|(prefix, suffix)| {
        let value = s.strip_prefix(*prefix)?.strip_suffix(*suffix)?;
        if value.is_empty()
            || value.len() > 3
            || !value.bytes().all(|b| b.is_ascii_digit())
            || (value.len() > 1 && value.starts_with('0'))
        {
            return None;
        }
        value.parse::<u32>().ok().filter(|n| *n <= 128)
    })
}
fn tray_counter(s: &str) -> Option<u32> {
    if let Some(n) = parse_counter(s, &HEADER_PATTERNS) {
        return Some(n);
    }
    for separator in ["\n", ", ", ","] {
        if let Some((a, b)) = s.split_once(separator) {
            if let Some(n) = parse_counter(a, &HEADER_PATTERNS) {
                if parse_counter(b, &NORMAL_PATTERNS) == Some(n) {
                    return Some(n);
                }
            }
        }
    }
    None
}
fn counter(body: &Value, tray: bool) -> Result<Option<(u32, Value)>, String> {
    let values: Vec<_> = nodes(body)?
        .iter()
        .filter(|n| usable(n) && n["editable"] == false)
        .filter_map(|n| {
            let count = if tray {
                if n["selected"] != true {
                    return None;
                }
                tray_counter(text(n, "content-desc"))
            } else {
                parse_counter(text(n, "content-desc"), &NORMAL_PATTERNS)
            };
            count.map(|count| (count, n.clone()))
        })
        .collect();
    Ok(if values.len() == 1 {
        values.into_iter().next()
    } else {
        None
    })
}
fn exact_url(body: &Value, url: &str) -> Result<bool, String> {
    let found: Vec<_> = nodes(body)?
        .iter()
        .filter(|n| {
            usable(n)
                && n["editable"] == false
                && (HINTS.iter().any(|hint| {
                    text(n, "content-desc") == format!("{DOCUMENT_TITLE} {url}. {hint}")
                }) || (text(n, "resource-id")
                    == "org.mozilla.firefox:id/mozac_browser_toolbar_url_view"
                    && text(n, "text") == url))
        })
        .collect();
    Ok(found.len() == 1)
}
fn one_editor(body: &Value) -> Result<Option<Value>, String> {
    let found: Vec<_> = nodes(body)?
        .iter()
        .filter(|n| document_editor(n))
        .cloned()
        .collect();
    Ok(if found.len() == 1 {
        found.into_iter().next()
    } else {
        None
    })
}
fn editor_target(t: &Trace, origin: usize, expected: &str) -> Result<Option<Target>, String> {
    let Some(node) = one_editor(t.body(origin)?)? else {
        return Ok(None);
    };
    if actual_input(&node) != Some(expected) {
        return Ok(None);
    }
    choose(t, origin, Role::Editor, &node, None)
}
fn scroller(t: &Trace, origin: usize, forward: bool) -> Result<Option<Target>, String> {
    let body = t.body(origin)?;
    let ns = nodes(body)?;
    let window = Rect::parse(&body["window_context"]["selected_window"]["bounds"])?;
    let action = if forward { 0x1000 } else { 0x2000 };
    let found: Vec<_> = ns
        .iter()
        .filter(|n| {
            usable(n)
                && n["editable"] == false
                && n["scrollable"] == true
                && n["supported_actions"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v.as_i64() == Some(action)))
                && Rect::parse(&n["bounds_array"]).is_ok_and(|r| {
                    window.contains(r)
                        && r.width() >= window.width() / 2
                        && r.height() >= window.height() / 3
                })
        })
        .collect();
    if found.len() != 1 {
        return Ok(None);
    }
    choose(t, origin, Role::Scroll, found[0], None)
}
fn counter_target(t: &Trace, origin: usize, expected: u32) -> Result<Option<Target>, String> {
    let Some((count, node)) = counter(t.body(origin)?, false)? else {
        return Ok(None);
    };
    if count != expected {
        return Ok(None);
    }
    let bounds = Rect::parse(&node["bounds_array"])?;
    let mut containers: Vec<_> = nodes(t.body(origin)?)?
        .iter()
        .filter(|n| usable(n) && n["clickable"] == true && n["editable"] == false)
        .filter_map(|n| Rect::parse(&n["bounds_array"]).ok())
        .filter(|r| r.contains(bounds) && r.width() <= 256 && r.height() <= 256)
        .collect();
    containers.sort_by_key(|r| r.area());
    containers.dedup();
    let Some(container) = containers.first().copied() else {
        return Ok(None);
    };
    if containers
        .get(1)
        .is_some_and(|r| r.area() == container.area())
    {
        return Ok(None);
    }
    choose(t, origin, Role::TabCounter, &node, Some(container))
}
fn close_label(s: &str) -> bool {
    ["Close tab ", "关闭标签页 ", "關閉分頁 "]
        .iter()
        .any(|prefix| s == format!("{prefix}{DOCUMENT_TITLE}"))
}
fn close_target(t: &Trace, origin: usize, expected: u32) -> Result<Option<Target>, String> {
    let body = t.body(origin)?;
    if counter(body, true)?.map(|v| v.0) != Some(expected) {
        return Ok(None);
    }
    let ns = nodes(body)?;
    let close: Vec<_> = ns
        .iter()
        .filter(|n| usable(n) && n["editable"] == false && close_label(text(n, "content-desc")))
        .collect();
    if close.len() != 1 {
        return Ok(None);
    }
    let child = Rect::parse(&close[0]["bounds_array"])?;
    let mut cards: Vec<_> = ns
        .iter()
        .filter(|n| {
            usable(n) && n["selected"] == true && n["clickable"] == true && n["editable"] == false
        })
        .filter_map(|n| Rect::parse(&n["bounds_array"]).ok())
        .filter(|r| r.contains(child) && r.width() > child.width() && r.height() >= child.height())
        .collect();
    cards.sort_by_key(|r| r.area());
    cards.dedup();
    let Some(card) = cards.first().copied() else {
        return Ok(None);
    };
    if cards.get(1).is_some_and(|r| r.area() == card.area()) {
        return Ok(None);
    }
    let title = ns.iter().any(|n| {
        usable(n)
            && Rect::parse(&n["bounds_array"]).is_ok_and(|r| card.contains(r))
            && text(n, "text").lines().any(|line| line == DOCUMENT_TITLE)
    });
    if !title {
        return Ok(None);
    }
    choose(t, origin, Role::CloseOwnedTab, close[0], Some(card))
}
fn document_picture(
    t: &Trace,
    frame: usize,
    url: &str,
    expected: u32,
    reference: &[u8],
) -> Result<Option<ReferenceMatch>, String> {
    let f = t
        .frames
        .get(frame)
        .ok_or("browser document image index absent")?;
    let body = t.body(f.after)?;
    if !exact_url(t.body(f.before)?, url)?
        || !exact_url(body, url)?
        || counter(body, false)?.map(|v| v.0) != Some(expected)
    {
        return Ok(None);
    }
    let ns = nodes(body)?;
    let texts: Vec<_> = ns
        .iter()
        .filter(|n| usable(n) && text(n, "text") == DOCUMENT_TEXT)
        .collect();
    let images: Vec<_> = ns.iter().filter(|n| reference_node(n)).collect();
    if texts.len() != 1 || images.len() != 1 {
        return Ok(None);
    }
    let Some(heading) = t.region(frame, texts[0])? else {
        return Ok(None);
    };
    let Some(image) = t.region(frame, images[0])? else {
        return Ok(None);
    };
    if !heading.visible_contrast()
        || heading.bounds.0[3] > image.bounds.0[1]
        || (heading.bounds.0[0] - image.bounds.0[0]).abs() > 8
    {
        return Ok(None);
    }
    match pixels::reference_match(image, reference) {
        Ok(value) => Ok(Some(value)),
        Err(_) => Ok(None),
    }
}
fn input_frame(t: &Trace, frame: usize, expected: &str) -> Result<Option<Value>, String> {
    let f = t
        .frames
        .get(frame)
        .ok_or("browser input image index absent")?;
    let Some(node) = one_editor(t.body(f.after)?)? else {
        return Ok(None);
    };
    if actual_input(&node) != Some(expected) || t.region(frame, &node)?.is_none() {
        return Ok(None);
    }
    Ok(Some(node))
}
struct EditorFlow {
    frames: [usize; 4],
    writes: [usize; 3],
    downward: Vec<usize>,
}
fn observe_editor(
    t: &mut Trace,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    mut origin: usize,
    end: Instant,
) -> Result<Option<EditorFlow>, String> {
    let mut downward = Vec::new();
    for _ in 0..MAX_SCROLLS {
        if one_editor(t.body(origin)?)?.is_some() {
            break;
        }
        let Some(target) = scroller(t, origin, true)? else {
            return Ok(None);
        };
        downward.push(t.perform(s, i, target, Operation::Forward, None, end)?);
        origin = t.dump(s, i, end)?;
    }
    let Some(node) = one_editor(t.body(origin)?)? else {
        return Ok(None);
    };
    if actual_input(&node) != Some("") {
        return Ok(None);
    }
    let first = t.frame(s, i, end)?;
    if input_frame(t, first, "")?.is_none() {
        return Ok(None);
    }
    let mut frames = vec![first];
    let mut writes = Vec::new();
    for (expected, value) in [("", VALUES[0]), (VALUES[0], VALUES[1]), (VALUES[1], "")] {
        let from = t.frames[*frames.last().unwrap()].after;
        let target = editor_target(t, from, expected)?
            .ok_or("browser owned document field changed before its one normal write")?;
        writes.push(t.perform(s, i, target, Operation::SetText, Some(value), end)?);
        let frame = t.frame(s, i, end)?;
        let node = input_frame(t, frame, value)?
            .ok_or("browser exact Unicode document readback absent")?;
        let previous = *frames.last().unwrap();
        let old =
            input_frame(t, previous, expected)?.ok_or("browser original input pixels absent")?;
        need(
            t.region(frame, &node)?
                .unwrap()
                .changed_from(t.region(previous, &old)?.unwrap())?,
            "browser input has no genuine rendered change beyond a caret",
        )?;
        frames.push(frame);
    }
    Ok(Some(EditorFlow {
        frames: [frames[0], frames[1], frames[2], frames[3]],
        writes: [writes[0], writes[1], writes[2]],
        downward,
    }))
}
fn restore_document_top(
    t: &mut Trace,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    url: &str,
    expected: u32,
    end: Instant,
) -> Result<Option<(usize, Vec<usize>)>, String> {
    let mut origin = t.dump(s, i, end)?;
    let mut upward = Vec::new();
    for _ in 0..=MAX_SCROLLS {
        let body = t.body(origin)?;
        if exact_url(body, url)?
            && counter(body, false)?.map(|v| v.0) == Some(expected)
            && nodes(body)?
                .iter()
                .any(|n| usable(n) && text(n, "text") == DOCUMENT_TEXT)
            && nodes(body)?.iter().any(|n| reference_node(n))
        {
            return Ok(Some((t.frame(s, i, end)?, upward)));
        }
        if upward.len() == MAX_SCROLLS {
            break;
        }
        let Some(target) = scroller(t, origin, false)? else {
            break;
        };
        upward.push(t.perform(s, i, target, Operation::Backward, None, end)?);
        origin = t.dump(s, i, end)?;
    }
    Ok(None)
}

struct Cleanup {
    before: usize,
    counter_click: usize,
    tray: usize,
    close: usize,
    after: usize,
}
fn close_owned_tab(
    t: &mut Trace,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    url: &str,
    original: u32,
    end: Instant,
) -> Result<Cleanup, String> {
    let origin = t.dump(s, i, end)?;
    need(
        exact_url(t.body(origin)?, url)?
            && counter(t.body(origin)?, false)?.map(|v| v.0) == Some(original + 1),
        "browser exact owned URL or normal tab count changed before cleanup",
    )?;
    let target = counter_target(t, origin, original + 1)?
        .ok_or("browser original normal tab counter is ambiguous")?;
    let counter_click = t.perform(s, i, target, Operation::Click, None, end)?;
    let mut tray = t.dump(s, i, end)?;
    let mut target = None;
    for turn in 0..4 {
        target = close_target(t, tray, original + 1)?;
        if target.is_some() {
            break;
        }
        if turn < 3 {
            tray = t.dump(s, i, end)?;
        }
    }
    let target =
        target.ok_or("browser owned tab is not the unique selected source-titled normal card")?;
    let close = t.perform(s, i, target, Operation::Click, None, end)?;
    let mut after = t.dump(s, i, end)?;
    let mut absent = false;
    for turn in 0..4 {
        let body = t.body(after)?;
        let count = counter(body, true)?.or(counter(body, false)?).map(|v| v.0);
        absent = count == Some(original)
            && !nodes(body)?
                .iter()
                .any(|n| usable(n) && close_label(text(n, "content-desc")));
        if absent {
            break;
        }
        if turn < 3 {
            after = t.dump(s, i, end)?;
        }
    }
    need(
        absent,
        "browser one tab close completion remains unknown; close is never repeated",
    )?;
    Ok(Cleanup {
        before: origin,
        counter_click,
        tray,
        close,
        after,
    })
}
struct DocumentPicture {
    frame: usize,
    reference: ReferenceMatch,
}
/// Only run() creates this value from live retained native operations.
pub(super) struct BrowserExecution {
    trace: Trace,
    initial: usize,
    before_count: Option<u32>,
    opened: Option<NativeBrowserOpen>,
    ready: Option<usize>,
    picture: Option<DocumentPicture>,
    editor: Option<EditorFlow>,
    returned: Option<(usize, Vec<usize>)>,
    cleanup: Option<Cleanup>,
    stop: &'static str,
}
impl BrowserExecution {
    pub(super) fn counts(&self) -> (u32, u32) {
        let (commands, actions) = self.trace.counts();
        let opened = u32::from(self.opened.is_some());
        (commands + 3 * opened, actions + opened)
    }
    pub(super) fn completed_gates(&self) -> Vec<&'static str> {
        if self.picture.is_some()
            && self.editor.is_some()
            && self.returned.is_some()
            && self.cleanup.is_some()
        {
            vec!["browser.document"]
        } else {
            vec![]
        }
    }
    pub(super) fn guard_immutable(&self, finished: &NativeUiTranscript) -> Result<(), String> {
        self.trace.guard(finished)?;
        need(
            self.initial == 0 && self.trace.steps[self.initial].op == Operation::Dump,
            "browser first observation is not its original normal preimage",
        )?;
        let Some(opened) = &self.opened else {
            return need(
                self.ready.is_none()
                    && self.picture.is_none()
                    && self.editor.is_none()
                    && self.returned.is_none()
                    && self.cleanup.is_none(),
                "browser no-open history cannot retain a document or cleanup claim",
            );
        };
        opened.require_transcript(finished)?;
        need(
            opened.fixture() == NativeBrowserFixture::Document,
            "browser document history borrowed another closed fixture route",
        )?;
        let count = self
            .before_count
            .ok_or("browser original normal tab count absent")?;
        let ready = self.ready.ok_or("browser actual ready document absent")?;
        need(
            count < 128
                && counter(self.trace.body(self.initial)?, false)?.map(|v| v.0) == Some(count)
                && self.initial < ready
                && exact_url(self.trace.body(ready)?, opened.url())?
                && counter(self.trace.body(ready)?, false)?.map(|v| v.0) == Some(count + 1),
            "browser one new normal tab and complete exact owned URL were not observed",
        )?;
        let reference = native_browser_reference_rgba()?;
        if let Some(picture) = &self.picture {
            need(
                ready < self.trace.frames[picture.frame].before
                    && document_picture(
                        &self.trace,
                        picture.frame,
                        opened.url(),
                        count + 1,
                        &reference,
                    )? == Some(ReferenceMatch {
                        reference_width: picture.reference.reference_width,
                        reference_height: picture.reference.reference_height,
                        displayed_width: picture.reference.displayed_width,
                        displayed_height: picture.reference.displayed_height,
                        mean_channel_error_milli: picture.reference.mean_channel_error_milli,
                        large_error_pixels: picture.reference.large_error_pixels,
                        foreground_samples: picture.reference.foreground_samples,
                        background_samples: picture.reference.background_samples,
                        crop_sha256: picture.reference.crop_sha256.clone(),
                    }),
                "browser actual reference text/layout/image proof changed",
            )?;
        }
        if let Some(flow) = &self.editor {
            need(
                self.picture.is_some() && flow.downward.len() <= MAX_SCROLLS,
                "browser typed without its rendered reference document",
            )?;
            let values = ["", VALUES[0], VALUES[1], ""];
            for n in 0..4 {
                let node = input_frame(&self.trace, flow.frames[n], values[n])?
                    .ok_or("browser original exact Unicode pixel/readback history changed")?;
                if n > 0 {
                    let before = flow.frames[n - 1];
                    let write = flow.writes[n - 1];
                    let previous = input_frame(&self.trace, before, values[n - 1])?.unwrap();
                    let step = &self.trace.steps[write];
                    let target = step
                        .target
                        .as_ref()
                        .ok_or("browser retained editor target absent")?;
                    need(
                        step.op == Operation::SetText
                            && step.written.as_deref() == Some(values[n])
                            && target.0 == self.trace.frames[before].after
                            && target.1 == Role::Editor
                            && actual_input(&target.2) == Some(values[n - 1])
                            && target.0 < write
                            && write < self.trace.frames[flow.frames[n]].before
                            && self
                                .trace
                                .region(flow.frames[n], &node)?
                                .unwrap()
                                .changed_from(self.trace.region(before, &previous)?.unwrap())?,
                        "browser Unicode type/edit/restore lost its actual ordered rendered writes",
                    )?;
                }
            }
            for step in &flow.downward {
                need(
                    self.trace.steps[*step].op == Operation::Forward,
                    "browser document downward history changed",
                )?;
            }
        }
        if let Some((frame, upward)) = &self.returned {
            need(
                upward.len() <= MAX_SCROLLS
                    && upward
                        .iter()
                        .all(|n| self.trace.steps[*n].op == Operation::Backward)
                    && document_picture(&self.trace, *frame, opened.url(), count + 1, &reference)?
                        .is_some(),
                "browser original document top was not actually restored",
            )?;
            if let Some(editor) = &self.editor {
                need(
                    self.trace.frames[editor.frames[3]].after < self.trace.frames[*frame].before,
                    "browser returned before its actual owned empty-field restoration",
                )?;
            }
        }
        let cleanup = self
            .cleanup
            .as_ref()
            .ok_or("browser opened tab lacks its actual one-tab cleanup")?;
        let t = &self.trace;
        need(
            exact_url(t.body(cleanup.before)?, opened.url())?
                && counter(t.body(cleanup.before)?, false)?.map(|v| v.0) == Some(count + 1)
                && cleanup.before < cleanup.counter_click
                && cleanup.counter_click < cleanup.tray
                && cleanup.tray < cleanup.close
                && cleanup.close < cleanup.after
                && t.steps[cleanup.counter_click].op == Operation::Click
                && t.steps[cleanup.counter_click]
                    .target
                    .as_ref()
                    .is_some_and(|v| v.0 == cleanup.before && v.1 == Role::TabCounter)
                && close_target(t, cleanup.tray, count + 1)?.is_some()
                && t.steps[cleanup.close].op == Operation::Click
                && t.steps[cleanup.close]
                    .target
                    .as_ref()
                    .is_some_and(|v| v.0 == cleanup.tray && v.1 == Role::CloseOwnedTab)
                && counter(t.body(cleanup.after)?, true)?
                    .or(counter(t.body(cleanup.after)?, false)?)
                    .map(|v| v.0)
                    == Some(count)
                && !nodes(t.body(cleanup.after)?)?
                    .iter()
                    .any(|n| usable(n) && close_label(text(n, "content-desc"))),
            "browser cleanup is not one actual selected owned-tab close with the original count",
        )?;
        if let Some((frame, _)) = &self.returned {
            need(
                self.trace.frames[*frame].after < cleanup.before,
                "browser tab was closed before the actual restored-document image",
            )?;
        }
        need(
            self.counts().0 <= max_extra_ui_commands() && self.counts().1 <= max_extra_actions(),
            "browser normal open and native history exceed their shared command budget",
        )
    }
    pub(super) fn comparison(&self) -> Result<Value, String> {
        Ok(json!({
            "schema":"droidloom.browser-actual-document-execution.v1","package":PACKAGE,
            "original_apk_sha256":APK_SHA256,
            "original_apk_resources_sha256":"1340ca4787099f193645906229ce5ffc9171cccb17b1de466351e8b1e8111a32",
            "fixture_source_sha256":"78d336d9cd11bed99c3352b50057861db559973930a1c288b37274ac37847bde",
            "reference_png_sha256":"0827a055c423abfa698dd7e0c5ecca742b831a3c95d01a089a4504886d7dd6b2",
            "normal_open":self.opened.as_ref().map(|o|o.comparison()).transpose()?,
            "actual_native_observations":self.trace.comparison()?,
            "actual_reference_match":self.picture.as_ref().map(|p|&p.reference),
            "actual_original_normal_tab_count":self.before_count,
            "actual_owned_tab_closed":self.cleanup.is_some(),
            "actual_original_empty_field_restored":self.editor.is_some(),
            "fixed_owned_unicode_values":VALUES,"stop":self.stop,
            "completed_business_gates":self.completed_gates(),
            "browser_history_preferences_and_preexisting_tabs_acceptance_inferred":false,
            "media_external_routing_return_and_recovery_acceptance_inferred":false,
            "form_submit_click_reference_image_login_or_account_change_attempted":false,
            "host_network_or_permission_state_changed":false,
            "runtime_qualified":false,"production_ready":false,"comparison_only":true
        }))
    }
}
pub(super) fn run(
    s: &mut NativeUiSession<'_, '_>,
    i: &mut NativeApplicationInspector,
    package: &str,
    end: Instant,
) -> Result<BrowserExecution, String> {
    need(supports(package), "browser source package differs")?;
    before(end)?;
    let mut trace = Trace::new();
    let initial = trace.dump(s, i, end)?;
    let initial_count = counter(trace.body(initial)?, false)?.map(|v| v.0);
    let mut result = BrowserExecution {
        trace,
        initial,
        before_count: initial_count,
        opened: None,
        ready: None,
        picture: None,
        editor: None,
        returned: None,
        cleanup: None,
        stop: "actual_normal_tab_counter_unavailable_or_outside_bound",
    };
    let Some(count) = initial_count.filter(|n| *n < 128) else {
        return Ok(result);
    };
    let opened = s.open_browser_fixture(i, NativeBrowserFixture::Document)?;
    let parsed =
        crate::runtime_plan::firefox_wait_result::firefox_activity_start(opened.activity_output())?;
    need(
        parsed.is_some(),
        "browser normal implicit open lacks its complete actual Firefox wait result",
    )?;
    let url = opened.url().to_string();
    result.opened = Some(opened);
    let mut ready = None;
    for _ in 0..8 {
        let index = result.trace.dump(s, i, end)?;
        if exact_url(result.trace.body(index)?, &url)?
            && counter(result.trace.body(index)?, false)?.map(|v| v.0) == Some(count + 1)
        {
            ready = Some(index);
            break;
        }
    }
    result.ready = Some(ready.ok_or(
        "browser normal open did not prove one new normal tab and its complete exact owned URL",
    )?);
    let reference = native_browser_reference_rgba()?;
    let first = result.trace.frame(s, i, end)?;
    if let Some(matched) = document_picture(&result.trace, first, &url, count + 1, &reference)? {
        result.picture = Some(DocumentPicture {
            frame: first,
            reference: matched,
        });
        let origin = result.trace.frames[first].after;
        result.editor = observe_editor(&mut result.trace, s, i, origin, end)?;
        result.stop = if result.editor.is_some() {
            "actual_unicode_type_edit_and_empty_restore_observed"
        } else {
            "source_owned_empty_document_editor_or_rendered_readback_unavailable"
        };
    } else {
        result.stop = "exact_visible_reference_text_layout_or_image_not_observed";
    }
    let returned = restore_document_top(&mut result.trace, s, i, &url, count + 1, end)?;
    if let Some((frame, upward)) = returned {
        if document_picture(&result.trace, frame, &url, count + 1, &reference)?.is_some() {
            result.returned = Some((frame, upward));
        }
    }
    result.cleanup = Some(close_owned_tab(&mut result.trace, s, i, &url, count, end)?);
    if !result.completed_gates().is_empty() {
        result.stop = "actual_rendered_document_unicode_edit_and_single_owned_tab_cleanup_observed";
    }
    before(end)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn node() -> Value {
        json!({"package":PACKAGE,"visible":true,"enabled":true,"password":false,
            "source":"native_accessibility","bounds_array":[10,20,210,70],
            "editable":false,"clickable":true,"selected":false,"content-desc":"",
            "text":"","hint":"","value":"","showing-hint":false,"resource-id":""})
    }
    fn tree(rows: Vec<Value>) -> Value {
        json!({"ok":true,"nodes":rows,"window_context":{"root":{"package":PACKAGE},
            "selected_window":{"root":{"package":PACKAGE},"focused":true,"display_id":0},
            "snapshot_complete":true,"truncated":false,"null_child_count":0}})
    }
    #[test]
    fn browser_normal_counter_rejects_private_synced_ambiguous_and_overflow_states() {
        for n in [0, 1, 12, 128] {
            for (prefix, suffix) in NORMAL_PATTERNS {
                assert_eq!(
                    parse_counter(&format!("{prefix}{n}{suffix}"), &NORMAL_PATTERNS),
                    Some(n)
                );
            }
        }
        for s in [
            "Private Tabs Open: 2. Tap to switch tabs.",
            "Synced Tabs Open: 2. Tap to switch tabs.",
            "Non-private Tabs Open: 129. Tap to switch tabs.",
            "Non-private Tabs Open: 02. Tap to switch tabs.",
            "Tabs Open: 2. Tap to switch tabs.",
        ] {
            assert_eq!(parse_counter(s, &NORMAL_PATTERNS), None);
        }
        let mut n = node();
        n["content-desc"] = "Non-private Tabs Open: 2. Tap to switch tabs.".into();
        assert_eq!(
            counter(&tree(vec![n.clone()]), false).unwrap().unwrap().0,
            2
        );
        assert!(counter(&tree(vec![n.clone(), n]), false).unwrap().is_none());
        assert_eq!(
            tray_counter(
                "Normal Tabs Open: 2. Tap to switch tabs., Non-private Tabs Open: 2. Tap to switch tabs."
            ),
            Some(2)
        );
        assert_eq!(
            tray_counter(
                "Normal Tabs Open: 2. Tap to switch tabs., Non-private Tabs Open: 3. Tap to switch tabs."
            ),
            None
        );
    }
    #[test]
    fn browser_url_requires_full_owned_path_and_nonce_not_host_or_visible_title_alone() {
        let url = "https://www.selenium.dev/selenium/web/formPage.html?droidloom_owned=0123456789abcdef0123456789abcdef";
        let mut n = node();
        n["content-desc"] = format!("{DOCUMENT_TITLE} {url}. {}", HINTS[0]).into();
        assert!(exact_url(&tree(vec![n.clone()]), url).unwrap());
        assert!(!exact_url(&tree(vec![n.clone(), n.clone()]), url).unwrap());
        for wrong in [
            "https://www.selenium.dev/",
            "https://other.invalid/formPage.html",
            "https://www.selenium.dev/selenium/web/formPage.html?droidloom_owned=other",
        ] {
            assert!(!exact_url(&tree(vec![n.clone()]), wrong).unwrap());
        }
        n["editable"] = true.into();
        assert!(!exact_url(&tree(vec![n]), url).unwrap());
    }
    #[test]
    fn browser_field_separates_declared_hint_empty_value_existing_text_and_password() {
        let mut n = node();
        n["editable"] = true.into();
        n["hint"] = EDITOR_LABEL.into();
        assert!(document_editor(&n));
        assert_eq!(actual_input(&n), Some(""));
        n["value"] = "existing input".into();
        n["text"] = "existing input".into();
        assert!(document_editor(&n));
        assert_ne!(actual_input(&n), Some(""));
        n["password"] = true.into();
        assert!(!document_editor(&n));
        assert_eq!(actual_input(&n), None);
        n["password"] = false.into();
        n["hint"] = "Search or enter address".into();
        assert!(!document_editor(&n));
        assert!(close_label("Close tab We Leave From Here"));
        assert!(!close_label("Close all tabs"));
        assert!(!close_label("Close tab We Leave From Here extra"));
    }
    #[test]
    fn browser_document_budget_keeps_all_commands_and_original_deadline_finite() {
        assert_eq!(additional_window_seconds(), 11_150);
        assert_eq!(max_extra_ui_commands(), 340);
        assert_eq!(max_extra_actions(), 32);
        assert!(max_extra_ui_commands() + 39 < 512);
        assert!(before(Instant::now()).is_err());
        assert!(!supports("org.mozilla.firefox_beta"));
    }
}
