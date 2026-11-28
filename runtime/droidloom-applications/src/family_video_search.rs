//! Fixed public Bilibili video search over actual owned native UI.
//! The original APK supplies every resource role below. No caller path, account
//! fixture, arbitrary selector, or comparison JSON can create this execution.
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

const PACKAGE: &str = "tv.danmaku.bili";
const QUERY: &str = "中国空间站";
const APK_BYTES: u64 = 252_981_571;
const APK_SHA256: &str = "7e42d4ac53c9df36eddf570eb610be63bb089fe4e39b16970d2df307e5f1991a";
const SIGNER_SHA256: &str = "93ba270f5521139ecafe4bb638ac5b1198bc548f62d9fd8f8580a079faf5910e";
const SELECTION_SHA256: &str = "4abd5c5d0a8ac89e739b2ba6dd508435a1d355b9ce975ba5ceacb50c1ee4a4a0";
// The query is a fixed public Unicode fixture, not a claim that a server has
// already returned results. These hashes bind whole-APK/SDK-bookended source
// resource/DEX readbacks; they confer no runtime acceptance.
const SOURCE_READBACKS: [&str; 5] = [
    "7cace0ff76c589ccbc394adf2c1d0ef2f6af3aca1f248b0c512c8c69ce4697c1",
    "ac2ba6f040adcba3b47a6fd425531c6149ef9bc0ab1f7657898cdb2e7dbc98a1",
    "03394f8b0a637f38809209f98c3ae7effe0ca7f22df80870f6d6729d4819cbd2",
    "634c4b3952803bbe108c1706f54662e7a12a5da6710b2975c1c762caa6a7c359",
    "376e00a67478e46d5c1f47fe8f2ae45d9936ee70bd419567aaa6bc946a04cd9e",
];
const REQUESTS: usize = 16;
const CAPTURES: usize = 2;
const ACTIONS: u32 = 3;
const REPLY_BYTES: usize = 64 * 1024 * 1024;
const QUERY_GATE: &str = "video.search";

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
    need(
        Instant::now() < end,
        "video_search original deadline exhausted",
    )
}
fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}
fn digest(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}
fn norm(v: &str) -> String {
    v.chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

pub(super) fn require_application(a: &ApplicationInspection) -> Result<(), String> {
    need(
        a.package == PACKAGE
            && a.user == 0
            && (10_000..20_000).contains(&a.uid)
            && a.version_code == 9_210_300
            && a.apks.len() == 1,
        "video_search requires the exact selected user-zero original package/version/whole APK roster",
    )?;
    let apk = &a.apks[0];
    need(
        apk.name == "base.apk" && apk.bytes == APK_BYTES && apk.sha256 == APK_SHA256,
        "video_search complete live PM APK bytes differ from the original signed source",
    )
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
struct Rect([i64; 4]);
impl Rect {
    fn parse(v: &Value) -> Result<Self, String> {
        let a = v
            .as_array()
            .filter(|a| a.len() == 4)
            .ok_or("video_search rectangle absent")?;
        let n = a
            .iter()
            .map(Value::as_i64)
            .collect::<Option<Vec<_>>>()
            .ok_or("video_search noninteger rectangle")?;
        need(
            n.iter().all(|n| (0..=8192).contains(n)) && n[2] > n[0] && n[3] > n[1],
            "video_search rectangle bound",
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
        "video_search requires a complete focused native tree of the exact original package",
    )?;
    let ns = body["nodes"]
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= 2000)
        .ok_or("video_search actual nodes absent or oversized")?;
    let window = c["selected_window"]["window_id"]
        .as_i64()
        .ok_or("video_search selected window identity absent")?;
    need(
        c["null_child_count"] == 0
            && c["visible_count"].as_u64() == Some(ns.len() as u64)
            && ns.iter().all(|n| n["window_id"].as_i64() == Some(window)),
        "video_search snapshot has missing children or foreign-window nodes",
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
fn actual_query(body: &Value) -> Result<bool, String> {
    Ok(unique(nodes(body)?, &["search_src_text"]).is_some_and(|n| {
        n["editable"] == true
            && n["showing-hint"] == false
            && n["value"] == QUERY
            && n["text"] == QUERY
    }))
}

fn public_text(v: &str, max: usize) -> bool {
    let v = v.trim();
    !v.is_empty()
        && v.chars().count() <= max
        && !v.chars().any(char::is_control)
        && ![
            "--",
            "加载中",
            "正在加载",
            "点击重试",
            "暂无数据",
            "Loading",
            "Retry",
        ]
        .contains(&v)
}
fn duration(v: &str) -> bool {
    let parts = v.split(':').collect::<Vec<_>>();
    if !(2..=3).contains(&parts.len())
        || parts
            .iter()
            .any(|v| v.is_empty() || v.len() > 3 || !v.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let n = parts
        .iter()
        .map(|v| v.parse::<u32>().ok())
        .collect::<Option<Vec<_>>>()
        .unwrap();
    n.iter().skip(1).all(|n| *n < 60) && n.iter().any(|n| *n > 0) && n[0] <= 999
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct VideoResult {
    title: String,
    author: String,
    duration: String,
    play_count: String,
    card: Rect,
    cover: Rect,
    title_bounds: Rect,
    author_bounds: Rect,
}
fn in_rect<'a>(ns: &'a [Value], ids: &[&str], r: Rect) -> Option<&'a Value> {
    let mut found = ns.iter().filter(|n| {
        usable(n)
            && source_id(n, ids)
            && Rect::parse(&n["bounds_array"]).is_ok_and(|b| r.contains(b))
    });
    let first = found.next()?;
    if found.next().is_some() {
        None
    } else {
        Some(first)
    }
}
fn videos(body: &Value) -> Result<Vec<VideoResult>, String> {
    let ns = nodes(body)?;
    if !actual_query(body)? {
        return Ok(Vec::new());
    }
    let Some(container) = unique(ns, &["result_container"]) else {
        return Ok(Vec::new());
    };
    let Some(recycler) = unique(ns, &["recycler_view"]) else {
        return Ok(Vec::new());
    };
    let w = Rect::parse(&body["window_context"]["selected_window"]["bounds"])?;
    let container = Rect::parse(&container["bounds_array"])?;
    let list = Rect::parse(&recycler["bounds_array"])?;
    if !w.contains(container)
        || !container.contains(list)
        || !text(recycler, "class").ends_with("RecyclerView")
    {
        return Ok(Vec::new());
    }
    // The public suggestion/history lists have different source roles. A visible
    // loading/retry control is not a populated video result, even with text.
    if ns.iter().any(|n| {
        usable(n)
            && source_id(n, &["loading", "loading_view", "retry"])
            && Rect::parse(&n["bounds_array"]).is_ok_and(|r| r.overlaps(list))
    }) {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for image in ns
        .iter()
        .filter(|n| usable(n) && source_id(n, &["cover"]) && image_node(n))
    {
        let cover = Rect::parse(&image["bounds_array"])?;
        if !list.contains(cover) {
            continue;
        }
        // Original video_new2 XML anchors title to cover top/right, play_num
        // to cover bottom/right and upuser between them. Associate the unique
        // fixed-role children in that actual cover-height band; accessibility
        // need not expose a Java layout class or a synthetic parent path.
        let card = Rect([cover.0[0], cover.0[1], list.0[2], cover.0[3]]);
        if !in_rect(ns, &["cover"], card).is_some_and(|n| n == image) {
            continue;
        }
        let (Some(title), Some(author), Some(time), Some(plays)) = (
            in_rect(ns, &["title"], card),
            in_rect(ns, &["upuser"], card),
            in_rect(ns, &["duration"], card),
            in_rect(ns, &["play_num"], card),
        ) else {
            continue;
        };
        let tr = Rect::parse(&title["bounds_array"])?;
        let ar = Rect::parse(&author["bounds_array"])?;
        let dr = Rect::parse(&time["bounds_array"])?;
        let pr = Rect::parse(&plays["bounds_array"])?;
        if !public_text(text(title, "text"), 180)
            || !norm(text(title, "text")).contains(&norm(QUERY))
            || !public_text(text(author, "text"), 96)
            || !duration(text(time, "text"))
            || !public_text(text(plays, "text"), 32)
            || !text(plays, "text").chars().any(|v| v.is_ascii_digit())
            || !cover.contains(dr)
            || tr.0[0] < cover.0[2]
            || ar.0[0] < cover.0[2]
            || tr.0[3] > ar.0[1]
            || ar.0[3] > pr.0[1]
            || pr.0[0] < cover.0[2]
            || tr.overlaps(ar)
        {
            continue;
        }
        out.push(VideoResult {
            title: text(title, "text").into(),
            author: text(author, "text").into(),
            duration: text(time, "text").into(),
            play_count: text(plays, "text").into(),
            card,
            cover,
            title_bounds: tr,
            author_bounds: ar,
        });
    }
    need(out.len() <= 16, "video search source result bound exceeded")?;
    out.sort_by_key(|v| (v.card.0[1], v.card.0[0]));
    for (i, a) in out.iter().enumerate() {
        need(
            out[i + 1..]
                .iter()
                .all(|b| !a.card.overlaps(b.card) && a.title != b.title),
            "video search duplicate or overlapping cards cannot share result authority",
        )?;
    }
    Ok(out)
}
// This is only an observed-tree digest. It neither opens a private database nor
// asserts that hidden history is empty. The executor never selects clear,
// delete, history entries, account controls, or any video result.
fn prior_search_state(body: &Value) -> Result<Value, String> {
    let ns = nodes(body)?;
    let history = unique(ns, &["historyRv"]).and_then(|n| Rect::parse(&n["bounds_array"]).ok());
    let visible = ns
        .iter()
        .filter(|n| {
            usable(n)
                && history
                    .is_some_and(|h| Rect::parse(&n["bounds_array"]).is_ok_and(|r| h.contains(r)))
        })
        .map(|n| {
            json!({"resource":n["resource-id"],"text_sha256":digest(text(n,"text").as_bytes()),
            "bounds":n["bounds_array"]})
        })
        .collect::<Vec<_>>();
    Ok(
        json!({"visible_history_container":history,"visible_members":visible,
        "complete_private_history_proven":false}),
    )
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct ImageSample {
    rgb: Vec<u8>,
    spread: u8,
    varied: usize,
    sha256: String,
}
fn sample(
    rgb: &[u8],
    width: usize,
    height: usize,
    window: Rect,
    rect: Rect,
) -> Result<ImageSample, String> {
    need(
        window.contains(rect)
            && width == (window.0[2] - window.0[0]) as usize
            && height == (window.0[3] - window.0[1]) as usize
            && rgb.len()
                == width
                    .checked_mul(height)
                    .and_then(|n| n.checked_mul(3))
                    .ok_or("video_search RGB overflow")?,
        "video_search crop is outside the actual decoded scoped pixels",
    )?;
    need(
        rect.0[2] - rect.0[0] >= 48 && rect.0[3] - rect.0[1] >= 48,
        "video_search image too small",
    )?;
    let mut out = Vec::with_capacity(768);
    for y in 0..16 {
        for x in 0..16 {
            let sx = (rect.0[0] - window.0[0]) as usize
                + (2 * x + 1) * (rect.0[2] - rect.0[0]) as usize / 32;
            let sy = (rect.0[1] - window.0[1]) as usize
                + (2 * y + 1) * (rect.0[3] - rect.0[1]) as usize / 32;
            out.extend_from_slice(&rgb[3 * (sy * width + sx)..3 * (sy * width + sx) + 3]);
        }
    }
    let low = *out.iter().min().ok_or("video_search empty crop")?;
    let high = *out.iter().max().unwrap();
    let varied = out
        .chunks_exact(3)
        .filter(|p| p.iter().any(|v| *v < 220))
        .count();
    need(
        high - low >= 48 && varied >= 20 && out.chunks_exact(3).any(|p| p.iter().any(|v| *v < 160)),
        "video_search image blank, pale or without actual image contrast",
    )?;
    Ok(ImageSample {
        sha256: digest(&out),
        rgb: out,
        spread: high - low,
        varied,
    })
}

fn image_node(n: &Value) -> bool {
    source_id(n, &["cover"]) && text(n, "class").ends_with("ImageView")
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
        "video search text crop differs from its actual window",
    )?;
    let rw = (r.0[2] - r.0[0]) as usize;
    let rh = (r.0[3] - r.0[1]) as usize;
    need(
        rw >= 12 && rh >= 8 && rw.checked_mul(rh).is_some_and(|n| n <= 1024 * 1024),
        "video search text crop exceeds fixed dimensions",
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
        "video search title/author region is blank or lacks actual rendered variation",
    )?;
    Ok(TextPixels {
        sha256: digest(&raw),
        contrast: high - low,
        edges,
    })
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
enum Role {
    Entry,
    Input,
    Submit,
}
fn role_matches(n: &Value, role: Role) -> bool {
    if !usable(n) {
        return false;
    }
    match role {
        Role::Entry => {
            n["editable"] == false && n["clickable"] == true && source_id(n, &["expand_search"])
        }
        Role::Input => {
            n["editable"] == true
                && source_id(n, &["search_src_text"])
                && (text(n, "class").ends_with("EditText")
                    || text(n, "class") == "tv.danmaku.bili.widget.SearchView$QueryText")
        }
        Role::Submit => {
            n["editable"] == false
                && n["clickable"] == true
                && source_id(n, &["action_search"])
                && ["搜索", "Search"].contains(&text(n, "text"))
        }
    }
}
fn role_context(body: &Value, n: &Value, role: Role) -> Result<bool, String> {
    let ns = nodes(body)?;
    let r = Rect::parse(&n["bounds_array"])?;
    if !Rect::parse(&body["window_context"]["selected_window"]["bounds"])?.contains(r) {
        return Ok(false);
    }
    Ok(match role {
        Role::Entry => {
            !ns.iter()
                .any(|v| v["visible"] == true && v["enabled"] == true && v["editable"] == true)
                && unique(ns, &["expand_search"]).is_some_and(|v| v == n)
                && unique(ns, &["search_text"])
                    .is_some_and(|v| Rect::parse(&v["bounds_array"]).is_ok_and(|t| r.contains(t)))
        }
        Role::Input | Role::Submit => {
            let input = unique(ns, &["search_src_text"]).filter(|v| role_matches(v, Role::Input));
            let submit = unique(ns, &["action_search"]).filter(|v| role_matches(v, Role::Submit));
            let plate =
                unique(ns, &["search_plate"]).and_then(|v| Rect::parse(&v["bounds_array"]).ok());
            let bar = unique(ns, &["search_bar_input"])
                .and_then(|v| Rect::parse(&v["bounds_array"]).ok());
            input
                .zip(submit)
                .zip(plate.zip(bar))
                .is_some_and(|((i, s), (p, b))| {
                    let ir = Rect::parse(&i["bounds_array"]).unwrap();
                    let sr = Rect::parse(&s["bounds_array"]).unwrap();
                    b.contains(p)
                        && p.contains(ir)
                        && b.0[2] <= sr.0[0]
                        && ir.0[1] < sr.0[3]
                        && sr.0[1] < ir.0[3]
                })
        }
    })
}
struct Target {
    selector: NativeUiSelector,
    node: Value,
    dump: usize,
    role: Role,
}
fn target(
    trace: &Trace,
    dump: usize,
    role: Role,
    exact: Option<&str>,
) -> Result<Option<Target>, String> {
    let body = trace.body(dump)?;
    let ns = nodes(body)?;
    let candidates = ns
        .iter()
        .filter(|n| role_matches(n, role) && exact.is_none_or(|v| text(n, "text") == v))
        .collect::<Vec<_>>();
    if candidates.len() != 1 {
        return Ok(None);
    }
    let n = candidates[0];
    if !role_context(body, n, role)? {
        return Ok(None);
    }
    for (key, make) in [
        (
            "resource-id",
            NativeUiSelector::resource_id as fn(&str) -> Result<NativeUiSelector, _>,
        ),
        ("text", NativeUiSelector::exact_text),
    ] {
        let value = text(n, key);
        if !value.is_empty() && ns.iter().filter(|x| text(x, key) == value).count() == 1 {
            return Ok(Some(Target {
                selector: make(value).map_err(|e| e.to_string())?.enabled(),
                node: n.clone(),
                dump,
                role,
            }));
        }
    }
    Ok(None)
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
    images: BTreeMap<Rect, ImageSample>,
    text_pixels: BTreeMap<Rect, TextPixels>,
}
struct Trace {
    steps: Vec<Step>,
    frames: Vec<Frame>,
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
            "video_search source request/action bound exhausted",
        )
    }
    fn body(&self, index: usize) -> Result<&Value, String> {
        self.steps
            .get(index)
            .map(|s| s.reply.body())
            .ok_or("video_search retained reply index absent".into())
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
    fn type_query(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        t: Target,
        end: Instant,
    ) -> Result<usize, String> {
        need(
            t.role == Role::Input && empty_input(&t.node),
            "video_search refuses to overwrite nonempty or unknown input",
        )?;
        self.reserve(2, true, end)?;
        let reply = s.set_text(i, t.selector, QUERY)?;
        let index = self.steps.len();
        self.steps.push(Step {
            operation: Operation::SetText,
            reply,
            target: Some((t.dump, t.role, t.node)),
            written: Some(QUERY),
        });
        self.guard_step(index)?;
        Ok(index)
    }
    fn guard_step(&self, index: usize) -> Result<(), String> {
        let step = self.steps.get(index).ok_or("video_search step absent")?;
        need(
            step.reply.body()["ok"] == true,
            "video_search actual reply failed",
        )?;
        need(
            self.steps
                .iter()
                .map(|s| s.reply.body().to_string().len())
                .sum::<usize>()
                <= REPLY_BYTES,
            "video_search retained reply bytes exhausted",
        )?;
        if let Some((origin, role, node)) = &step.target {
            need(
                *origin < index
                    && self.steps[*origin].operation == Operation::Dump
                    && nodes(self.body(*origin)?)?.iter().any(|v| v == node)
                    && role_matches(node, *role)
                    && role_context(self.body(*origin)?, node, *role)?,
                "video_search action is detached from its actual fixed-role tree",
            )?;
            if step.operation == Operation::SetText {
                need(
                    *role == Role::Input
                        && empty_input(node)
                        && step.written == Some(QUERY)
                        && step.reply.body()["performed"] == "set-text"
                        && step.reply.body()["characters"].as_u64()
                            == Some(QUERY.chars().count() as u64)
                        && step.reply.body()["readback_verified"] == true,
                    "video_search text action is not the exact empty-input fixed public query",
                )?;
            } else {
                need(
                    step.operation == Operation::Click
                        && step.written.is_none()
                        && step.reply.body()["performed"] == "click"
                        && [
                            "resource-id",
                            "text",
                            "content-desc",
                            "window_id",
                            "bounds_array",
                        ]
                        .iter()
                        .all(|k| step.reply.body()["target"][*k] == node[*k]),
                    "video_search click target or operation changed",
                )?;
                let actual = Rect::parse(&step.reply.body()["actual_target"]["bounds_array"])?;
                let selected = Rect::parse(&node["bounds_array"])?;
                need(
                    actual.contains(selected),
                    "video_search actual click lost its observed control",
                )?;
                let allowed = match role {
                    Role::Entry | Role::Submit => actual == selected && node["clickable"] == true,
                    Role::Input => false,
                };
                need(
                    allowed,
                    "video_search actual clickable ancestor escaped its source-bounded role",
                )?;
            }
        } else {
            need(
                step.operation == Operation::Dump && step.written.is_none(),
                "video_search action lacks its observed source target",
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
            "video_search capture bound exceeded",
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
            "video_search native window changed across actual scoped pixels",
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
            "video_search UI and decoded pixel bounds differ",
        )?;
        let mut images = BTreeMap::new();
        for n in ns.iter().filter(|n| usable(n) && image_node(n)) {
            let r = Rect::parse(&n["bounds_array"])?;
            if w.contains(r)
                && nodes(after_body)?
                    .iter()
                    .any(|z| usable(z) && image_node(z) && Rect::parse(&z["bounds_array"]) == Ok(r))
            {
                if let Ok(image) = sample(
                    pixels.rgb(),
                    pixels.width() as usize,
                    pixels.height() as usize,
                    w,
                    r,
                ) {
                    images.insert(r, image);
                }
            }
        }
        need(
            images.len() <= 128,
            "video_search image candidates exceed fixed bound",
        )?;
        let mut text_regions = BTreeMap::new();
        for n in ns
            .iter()
            .filter(|n| usable(n) && source_id(n, &["title", "upuser"]))
        {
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
            "video search text region bound exceeded",
        )?;
        let index = self.frames.len();
        self.frames.push(Frame {
            before: a,
            after: z,
            pixels: pixels.into_retained()?,
            images,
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
            "video_search retained sequence exceeds fixed source resources",
        )?;
        for index in 0..self.steps.len() {
            self.guard_step(index)?;
        }
        for f in &self.frames {
            need(
                f.before < f.after
                    && self.steps[f.before].operation == Operation::Dump
                    && self.steps[f.after].operation == Operation::Dump,
                "video_search capture lost native tree bookends",
            )?;
            f.pixels.require_transcript(t)?;
        }
        Ok(())
    }
}

fn rendered_rows(
    rows: &[VideoResult],
    images: &BTreeMap<Rect, ImageSample>,
    texts: &BTreeMap<Rect, TextPixels>,
) -> bool {
    rows.len() >= 2
        && rows.iter().all(|v| {
            images.contains_key(&v.cover)
                && texts.contains_key(&v.title_bounds)
                && texts.contains_key(&v.author_bounds)
        })
        && rows
            .iter()
            .filter_map(|v| images.get(&v.cover))
            .map(|p| &p.sha256)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == rows.len()
}
fn populated(trace: &Trace, index: usize) -> Result<Option<Vec<VideoResult>>, String> {
    let f = trace.frames.get(index).ok_or("video search frame absent")?;
    let a = videos(trace.body(f.before)?)?;
    let b = videos(trace.body(f.after)?)?;
    // Both actual before/after native trees must identify the same rows.
    // Different normalized cover samples reject a repeated source placeholder.
    if a != b || !rendered_rows(&a, &f.images, &f.text_pixels) {
        return Ok(None);
    }
    Ok(Some(a))
}
struct SearchFlow {
    typed: usize,
    readback: usize,
    sent: usize,
    frame: usize,
    original_input_sha256: String,
    prior_search_state: Value,
}
#[derive(PartialEq)]
struct Sealed {
    main: RuntimeMainCustody,
    application: ApplicationInspection,
    task: u32,
    journal: PathBuf,
}
pub(super) struct VideoSearchExecution {
    trace: Trace,
    search: Option<SearchFlow>,
    stop: &'static str,
    original_end: Instant,
    sealed: OnceCell<Sealed>,
}
fn execute(
    e: &mut VideoSearchExecution,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
) -> Result<(), String> {
    let end = e.original_end;
    let mut form = e.trace.dump(s, i, end)?;
    if target(&e.trace, form, Role::Input, None)?.is_none() {
        let Some(entry) = target(&e.trace, form, Role::Entry, None)? else {
            e.stop = "source_home_entry_unavailable";
            return Ok(());
        };
        e.trace.click(s, i, entry, end)?;
        // A confirmed input action is never replayed. Only complete native
        // observations may wait within these three fixed nonrenewing requests.
        for _ in 0..3 {
            form = e.trace.dump(s, i, end)?;
            if target(&e.trace, form, Role::Input, None)?.is_some() {
                break;
            }
            if nodes(e.trace.body(form)?)?
                .iter()
                .any(|v| v["editable"] == true)
            {
                e.stop = "unowned_editor_preserved";
                return Ok(());
            }
        }
    }
    let Some(input) = target(&e.trace, form, Role::Input, None)? else {
        e.stop = "source_public_form_unavailable";
        return Ok(());
    };
    if !empty_input(&input.node) {
        e.stop = "existing_nonempty_query_preserved";
        return Ok(());
    }
    let state = prior_search_state(e.trace.body(form)?)?;
    let input_sha = digest(&serde_json::to_vec(&input.node).map_err(|e| e.to_string())?);
    let typed = e.trace.type_query(s, i, input, end)?;
    let readback = e.trace.dump(s, i, end)?;
    if !actual_query(e.trace.body(readback)?)? {
        e.stop = "actual_unicode_query_differs";
        return Ok(());
    }
    let Some(submit) = target(&e.trace, readback, Role::Submit, None)? else {
        e.stop = "source_submit_unavailable";
        return Ok(());
    };
    let sent = e.trace.click(s, i, submit, end)?;
    let mut ready = false;
    for _ in 0..3 {
        let observed = e.trace.dump(s, i, end)?;
        if videos(e.trace.body(observed)?)?.len() >= 2 {
            ready = true;
            break;
        }
    }
    if !ready {
        e.stop = "matching_actual_video_results_unavailable";
        return Ok(());
    }
    for _ in 0..CAPTURES {
        let frame = e.trace.frame(s, i, end)?;
        if populated(&e.trace, frame)?.is_some() {
            e.search = Some(SearchFlow {
                typed,
                readback,
                sent,
                frame,
                original_input_sha256: input_sha,
                prior_search_state: state,
            });
            e.stop = "public_video_query_and_rendered_title_author_results_observed";
            return Ok(());
        }
    }
    e.stop = "actual_video_tree_or_decoded_regions_unverified";
    Ok(())
}
pub(super) fn run(
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    package: &str,
    end: Instant,
) -> Result<VideoSearchExecution, String> {
    need(supports(package), "video search factory package differs")?;
    before(end)?;
    let mut e = VideoSearchExecution {
        trace: Trace::new(),
        search: None,
        stop: "not_started",
        original_end: end,
        sealed: OnceCell::new(),
    };
    execute(&mut e, s, i)?;
    before(end)?;
    Ok(e)
}
impl VideoSearchExecution {
    pub(super) fn counts(&self) -> (u32, u32) {
        self.trace.counts()
    }
    pub(super) fn guard_immutable(&self, t: &NativeUiTranscript) -> Result<(), String> {
        require_application(t.engine().application())?;
        self.trace.guard(t)?;
        if let Some(q) = &self.search {
            let f = self
                .trace
                .frames
                .get(q.frame)
                .ok_or("video search frame missing")?;
            let typed = self
                .trace
                .steps
                .get(q.typed)
                .ok_or("video search action missing")?;
            let origin = typed
                .target
                .as_ref()
                .ok_or("video search original field missing")?;
            need(
                typed.operation == Operation::SetText
                    && origin.1 == Role::Input
                    && empty_input(&origin.2)
                    && typed.written == Some(QUERY)
                    && self
                        .trace
                        .steps
                        .get(q.readback)
                        .is_some_and(|s| s.operation == Operation::Dump)
                    && actual_query(self.trace.body(q.readback)?)?
                    && self.trace.steps.get(q.sent).is_some_and(|s| {
                        s.operation == Operation::Click
                            && s.target
                                .as_ref()
                                .is_some_and(|v| v.0 == q.readback && v.1 == Role::Submit)
                    })
                    && q.typed < q.readback
                    && q.readback < q.sent
                    && q.sent < f.before
                    && q.original_input_sha256
                        == digest(&serde_json::to_vec(&origin.2).map_err(|e| e.to_string())?)
                    && q.prior_search_state == prior_search_state(self.trace.body(origin.0)?)?
                    && populated(&self.trace, q.frame)?.is_some(),
                "video search lost exact input, actual submission, same-row rendered results or original state",
            )?;
        }
        let current = Sealed {
            main: t.engine().facts().main.clone(),
            application: t.engine().application().clone(),
            task: t.task(),
            journal: t.journal().into(),
        };
        if let Some(old) = self.sealed.get() {
            need(*old == current, "video search finished history changed")?;
        } else {
            before(self.original_end)?;
            self.sealed
                .set(current)
                .map_err(|_| "video search sealed twice")?;
        }
        Ok(())
    }
    pub(super) fn completed_gates(&self) -> Vec<&'static str> {
        if self.sealed.get().is_some() && self.search.is_some() {
            vec![QUERY_GATE]
        } else {
            Vec::new()
        }
    }
    pub(super) fn comparison(&self) -> Result<Value, String> {
        let results = self
            .search
            .as_ref()
            .map(|q| populated(&self.trace, q.frame))
            .transpose()?
            .flatten();
        Ok(json!({
            "schema":"droidloom.video-search-actual-guest-execution.v1","package":PACKAGE,
            "source_selection_sha256":SELECTION_SHA256,"source_original_apk_sha256":APK_SHA256,
            "source_signer_sha256":SIGNER_SHA256,"source_static_readback_sha256":SOURCE_READBACKS,
            "fixed_public_query":QUERY,"stop":self.stop,"actual_requests":self.trace.requests(),
            "actual_input_actions":self.trace.actions(),"actual_commands":self.trace.counts().0,
            "actual_scoped_pixels":self.trace.frames.iter().map(|f|f.pixels.comparison()).collect::<Result<Vec<_>,_>>()?,
            "original_input_sha256":self.search.as_ref().map(|q|&q.original_input_sha256),
            "observed_prior_search_state":self.search.as_ref().map(|q|&q.prior_search_state),
            "matching_results":results.as_ref().map(|v|v.iter().map(|r|json!({
                "title_sha256":digest(r.title.as_bytes()),"author_sha256":digest(r.author.as_bytes()),
                "duration":r.duration,"card":r.card,"cover":r.cover,
                "title_bounds":r.title_bounds,"author_bounds":r.author_bounds})).collect::<Vec<_>>()),
            "rendered_text_is_ocr_proof":false,"complete_private_history_preservation_proven":false,
            "completed_business_gates":self.completed_gates(),
            "pending_gates":["video.playback","video.controls","video.reopen"],
            "video_click_playback_account_login_messages_payments_or_otp_attempted":false,
            "existing_nonempty_input_overwritten":false,"history_clear_or_delete_attempted":false,
            "runtime_qualified":false,"production_ready":false,"comparison_only":true
        }))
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
            uid: 10148,
            version_code: 9_210_300,
            epoch: RuntimeEpoch {
                boot_id: "parser-test-only".into(),
                cell_host_pid: 10,
                framework_host_pid: 11,
                framework_start_ticks: 12,
            },
            apks: vec![InstalledApk {
                name: "base.apk".into(),
                path: "/data/app/parser-test/base.apk".into(),
                bytes: APK_BYTES,
                sha256: APK_SHA256.into(),
            }],
        }
    }
    fn node(id: &str, class: &str, label: &str, r: [i64; 4]) -> Value {
        json!({"resource-id":format!("{PACKAGE}:id/{id}"),"class":class,"text":label,"content-desc":"",
            "package":PACKAGE,"window_id":7,"bounds_array":r,"source":"native_accessibility",
            "visible":true,"enabled":true,"password":false,"editable":false,"clickable":false,
            "showing-hint":false,"value":""})
    }
    fn body(ns: Vec<Value>) -> Value {
        json!({"ok":true,"window_context":{"root":{"package":PACKAGE},
        "snapshot_complete":true,"truncated":false,"null_child_count":0,"visible_count":ns.len(),
        "selected_window":{"root":{"package":PACKAGE},"focused":true,"display_id":0,"window_id":7,
        "bounds":[0,0,1080,2400]}},"nodes":ns})
    }
    fn push(b: &mut Value, n: Value) {
        b["nodes"].as_array_mut().unwrap().push(n);
        b["window_context"]["visible_count"] = json!(b["nodes"].as_array().unwrap().len());
    }
    fn input(v: &str) -> Value {
        let mut n = node(
            "search_src_text",
            "tv.danmaku.bili.widget.SearchView$QueryText",
            v,
            [80, 20, 700, 100],
        );
        n["editable"] = true.into();
        n["value"] = v.into();
        n
    }
    fn form(v: &str) -> Value {
        let mut submit = node(
            "action_search",
            "com.bilibili.magicasakura.widgets.TintTextView",
            "搜索",
            [850, 20, 1050, 100],
        );
        submit["clickable"] = true.into();
        body(vec![
            input(v),
            submit,
            node(
                "search_plate",
                "android.widget.LinearLayout",
                "",
                [70, 10, 750, 110],
            ),
            node(
                "search_bar_input",
                "com.bilibili.magicasakura.widgets.TintLinearLayout",
                "",
                [40, 0, 800, 120],
            ),
        ])
    }
    fn list() -> Value {
        let mut b = form(QUERY);
        push(
            &mut b,
            node(
                "result_container",
                "android.widget.FrameLayout",
                "",
                [0, 180, 1080, 2200],
            ),
        );
        push(
            &mut b,
            node(
                "recycler_view",
                "androidx.recyclerview.widget.RecyclerView",
                "",
                [0, 200, 1080, 2100],
            ),
        );
        for (y, title, author, time) in [
            (220, "中国空间站 科学实验观察", "公开科普作者一", "06:31"),
            (700, "中国空间站 航天知识", "公开科普作者二", "04:20"),
        ] {
            for n in [
                node(
                    "",
                    "tv.danmaku.bili.widget.ForegroundConstraintLayout",
                    "",
                    [0, y, 1080, y + 400],
                ),
                node(
                    "cover",
                    "com.bilibili.app.comm.list.widget.image.ListPlaceHolderImageView",
                    "",
                    [20, y + 20, 460, y + 280],
                ),
                node(
                    "title",
                    "com.bilibili.magicasakura.widgets.TintFixedLineSpacingTextView",
                    title,
                    [490, y + 20, 1050, y + 110],
                ),
                node(
                    "upuser",
                    "com.bilibili.magicasakura.widgets.VectorTextView",
                    author,
                    [490, y + 120, 1000, y + 160],
                ),
                node(
                    "duration",
                    "android.widget.TextView",
                    time,
                    [340, y + 230, 440, y + 270],
                ),
                node(
                    "play_num",
                    "android.widget.TextView",
                    "1.2万",
                    [490, y + 175, 700, y + 220],
                ),
            ] {
                push(&mut b, n);
            }
        }
        b
    }
    fn change(b: &mut Value, id: &str, occurrence: usize, key: &str, v: Value) {
        let n = b["nodes"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .filter(|n| source_id(n, &[id]))
            .nth(occurrence)
            .unwrap();
        n[key] = v;
    }
    #[test]
    fn exact_live_pm_identity_requires_original_full_apk_and_user_zero() {
        require_application(&app()).unwrap();
        for mutate in 0..7 {
            let mut a = app();
            match mutate {
                0 => a.package.push_str(".other"),
                1 => a.uid = 2000,
                2 => a.user = 1,
                3 => a.version_code += 1,
                4 => a.apks[0].sha256 = "0".repeat(64),
                5 => a.apks[0].bytes += 1,
                _ => a.apks.push(a.apks[0].clone()),
            };
            assert!(require_application(&a).is_err());
        }
    }
    #[test]
    fn original_unicode_input_and_hint_are_not_overwritten_or_accepted_as_query() {
        assert!(actual_query(&form(QUERY)).unwrap());
        assert!(!empty_input(&input("已有 café 🧪")));
        let mut n = input("");
        n["showing-hint"] = true.into();
        n["hint"] = QUERY.into();
        n["text"] = QUERY.into();
        assert!(empty_input(&n));
        assert!(!actual_query(&body(vec![n.clone()])).unwrap());
        n["value"] = "existing".into();
        assert!(!empty_input(&n));
        let mut b = form(QUERY);
        change(&mut b, "search_src_text", 0, "value", "other".into());
        assert!(!actual_query(&b).unwrap());
    }
    #[test]
    fn submit_requires_exact_public_form_and_forbids_game_favorite_or_history_controls() {
        let b = form("");
        let ns = nodes(&b).unwrap();
        assert!(role_context(&b, &ns[0], Role::Input).unwrap());
        assert!(role_context(&b, &ns[1], Role::Submit).unwrap());
        for id in [
            "search_bar_input",
            "search_fake_text",
            "action_cancel",
            "delete_all",
            "search_close_btn",
            "title",
            "cover",
            "login",
        ] {
            let mut n = node(id, "android.widget.TextView", "搜索", [0, 0, 100, 100]);
            n["clickable"] = true.into();
            for r in [Role::Entry, Role::Input, Role::Submit] {
                assert!(!role_matches(&n, r), "{id}/{r:?}");
            }
        }
        let mut b = b;
        change(&mut b, "action_search", 0, "text", "登录".into());
        assert!(!role_context(&b, &b["nodes"][0], Role::Input).unwrap());
    }
    #[test]
    fn home_entry_requires_unique_clickable_source_container_without_existing_editor() {
        let mut e = node(
            "expand_search",
            "com.bilibili.magicasakura.widgets.TintLinearLayout",
            "",
            [0, 0, 900, 120],
        );
        e["clickable"] = true.into();
        let mut b = body(vec![
            e.clone(),
            node(
                "search_text",
                "tv.danmaku.bili.widget.SwitchTextView",
                "搜索",
                [100, 20, 850, 100],
            ),
        ]);
        assert!(role_context(&b, &e, Role::Entry).unwrap());
        push(&mut b, input("already present"));
        assert!(!role_context(&b, &e, Role::Entry).unwrap());
        let mut b = body(vec![e.clone(), e.clone()]);
        assert!(!role_context(&b, &e, Role::Entry).unwrap());
        b["nodes"][0]["clickable"] = false.into();
        assert!(!role_matches(&b["nodes"][0], Role::Entry));
    }
    #[test]
    fn query_requires_two_actual_video_cards_and_never_suggestion_text() {
        let mut b = list();
        assert_eq!(videos(&b).unwrap().len(), 2);
        change(
            &mut b,
            "result_container",
            0,
            "resource-id",
            format!("{PACKAGE}:id/suggestion_list").into(),
        );
        assert!(videos(&b).unwrap().is_empty());
        let mut b = list();
        change(&mut b, "title", 0, "text", "无关视频".into());
        assert_eq!(videos(&b).unwrap().len(), 1);
        let mut b = list();
        push(
            &mut b,
            node(
                "loading",
                "android.widget.ProgressBar",
                "",
                [0, 200, 1080, 500],
            ),
        );
        assert!(videos(&b).unwrap().is_empty());
    }
    #[test]
    fn author_duration_cover_and_title_cannot_be_borrowed_across_result_rows() {
        let mut b = list();
        change(
            &mut b,
            "upuser",
            0,
            "bounds_array",
            json!([490, 850, 1000, 890]),
        );
        assert_eq!(videos(&b).unwrap().len(), 0);
        let mut b = list();
        change(&mut b, "upuser", 0, "text", "".into());
        assert_eq!(videos(&b).unwrap().len(), 1);
        let mut b = list();
        change(
            &mut b,
            "duration",
            0,
            "bounds_array",
            json!([500, 450, 700, 490]),
        );
        assert_eq!(videos(&b).unwrap().len(), 1);
        let mut b = list();
        change(&mut b, "duration", 0, "text", "直播".into());
        assert_eq!(videos(&b).unwrap().len(), 1);
        let mut b = list();
        change(&mut b, "play_num", 0, "text", "--".into());
        assert_eq!(videos(&b).unwrap().len(), 1);
    }
    #[test]
    fn duplicate_source_roles_conflicting_titles_and_foreign_windows_fail_closed() {
        let mut b = list();
        let duplicate = b["nodes"][8].clone();
        push(&mut b, duplicate);
        assert_eq!(videos(&b).unwrap().len(), 1);
        let mut b = list();
        change(&mut b, "title", 1, "text", "中国空间站 科学实验观察".into());
        assert!(videos(&b).is_err());
        let mut b = list();
        b["nodes"][0]["window_id"] = 8.into();
        assert!(videos(&b).is_err());
        let mut b = list();
        b["window_context"]["snapshot_complete"] = false.into();
        assert!(videos(&b).is_err());
    }
    #[test]
    fn observed_history_is_only_readonly_comparison_and_never_complete_private_custody() {
        let mut b = form("");
        push(
            &mut b,
            node(
                "historyRv",
                "androidx.recyclerview.widget.RecyclerView",
                "",
                [0, 200, 1080, 800],
            ),
        );
        push(
            &mut b,
            node(
                "history_text",
                "android.widget.TextView",
                "existing private query",
                [10, 220, 600, 260],
            ),
        );
        let state = prior_search_state(&b).unwrap();
        assert_eq!(state["visible_members"].as_array().unwrap().len(), 2);
        assert_eq!(state["complete_private_history_proven"], false);
        assert!(!state.to_string().contains("existing private query"));
        assert!(!role_matches(&b["nodes"][5], Role::Submit));
    }
    #[test]
    fn decoded_regions_reject_blank_images_text_and_out_of_window_crops() {
        let w = Rect([0, 0, 64, 64]);
        let mut rgb = vec![0u8; 64 * 64 * 3];
        for y in 0..64 {
            for x in 0..64 {
                let at = 3 * (y * 64 + x);
                rgb[at] = (x * 4) as u8;
                rgb[at + 1] = (y * 4) as u8;
                rgb[at + 2] = 80;
            }
        }
        assert!(sample(&rgb, 64, 64, w, w).is_ok());
        assert!(sample(&vec![255; 64 * 64 * 3], 64, 64, w, w).is_err());
        assert!(text_pixels(&vec![255; 64 * 64 * 3], 64, 64, w, w).is_err());
        for y in 0..64 {
            for x in 0..64 {
                rgb[3 * (y * 64 + x)..3 * (y * 64 + x) + 3].fill(if (x / 3 + y / 3) % 2 == 0 {
                    0
                } else {
                    255
                });
            }
        }
        assert!(text_pixels(&rgb, 64, 64, w, w).is_ok());
        assert!(text_pixels(&rgb, 64, 64, w, Rect([0, 0, 65, 64])).is_err());
        assert!(sample(&rgb, 64, 63, w, w).is_err());
    }
    #[test]
    fn shared_placeholder_or_missing_rendered_author_cannot_supply_video_results() {
        let rows = videos(&list()).unwrap();
        let w = Rect([0, 0, 64, 64]);
        let mut pixels = vec![0u8; 64 * 64 * 3];
        for y in 0..64 {
            for x in 0..64 {
                let i = 3 * (y * 64 + x);
                pixels[i] = (x * 4) as u8;
                pixels[i + 1] = (y * 4) as u8;
                pixels[i + 2] = 80;
            }
        }
        let mut images = BTreeMap::new();
        let mut texts = BTreeMap::new();
        for r in &rows {
            images.insert(r.cover, sample(&pixels, 64, 64, w, w).unwrap());
            for rect in [r.title_bounds, r.author_bounds] {
                texts.insert(
                    rect,
                    TextPixels {
                        sha256: "test-comparison-only".into(),
                        contrast: 80,
                        edges: 99,
                    },
                );
            }
        }
        assert!(!rendered_rows(&rows, &images, &texts));
        pixels.chunks_exact_mut(3).for_each(|p| p[0] = 255 - p[0]);
        images.insert(rows[1].cover, sample(&pixels, 64, 64, w, w).unwrap());
        assert!(rendered_rows(&rows, &images, &texts));
        texts.remove(&rows[0].author_bounds);
        assert!(!rendered_rows(&rows, &images, &texts));
        assert!(!rendered_rows(&rows[..1], &images, &texts));
    }
    #[test]
    fn one_fixed_mutation_sequence_has_finite_source_requests_without_gate_deserialization() {
        // Initial dump + at most one opener + three form observations +
        // normal Unicode set/readback + own readback + one submit +
        // three result observations + two frame bookend pairs.
        assert_eq!(REQUESTS, 1 + 1 + 3 + 2 + 1 + 1 + 3 + 2 * CAPTURES);
        assert_eq!(ACTIONS, 3);
        assert_eq!(max_extra_ui_commands(), 62);
        assert_eq!(additional_window_seconds(), 1940);
        let t = Trace::new();
        let end = Instant::now() + std::time::Duration::from_secs(1);
        assert!(t.reserve(REQUESTS, false, end).is_ok());
        assert!(t.reserve(REQUESTS + 1, false, end).is_err());
        assert!(t.reserve(1, false, Instant::now()).is_err());
        let e = VideoSearchExecution {
            trace: t,
            search: None,
            stop: "test_only_unsealed",
            original_end: end,
            sealed: OnceCell::new(),
        };
        assert!(e.completed_gates().is_empty());
        assert_eq!(
            e.comparison().unwrap()["pending_gates"],
            json!(["video.playback", "video.controls", "video.reopen"])
        );
    }
}
