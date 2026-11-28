//! Fixed public Zhubajie service query/detail/return over actual owned native UI.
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

const PACKAGE: &str = "com.zhubajie.client";
const QUERY: &str = "LOGO设计";
const APK_BYTES: u64 = 166_873_622;
const APK_SHA256: &str = "1822af13f666fea9814a7e571d50cc7def3aad72426d2e3eaa9101dcd6eaefa0";
const SIGNER_SHA256: &str = "556246aaaf05f61c8bbb9587dfc0660e01f6c3c6813ec038d18684d3ab378bbe";
const SELECTION_SHA256: &str = "4abd5c5d0a8ac89e739b2ba6dd508435a1d355b9ce975ba5ceacb50c1ee4a4a0";
// These are held whole-APK/SDK bookended static source readbacks, not runtime
// results. classes2.dex contains the example "如：LOGO设计"; the same original
// APK's service fragment includes LOGO design category labels.
const SOURCE_READBACKS: [&str; 3] = [
    "150b65d3b1d97576240796705103e5ace5ba023d678b9c03b94535db78b2f828",
    "18333277fae3cb85a9d7b3a531b4705b17c5e436b41f391b9b736f9dbd824b1d",
    "3ddf3b2a1b1e63d723f3a45acaae6cc539daa6c2f870afee1209bc1fe7da4426",
];
const REQUESTS: usize = 24;
const CAPTURES: usize = 3;
const ACTIONS: u32 = 6;
const REPLY_BYTES: usize = 64 * 1024 * 1024;
const QUERY_GATE: &str = "services.query";
const DETAIL_GATE: &str = "services.detail";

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
    need(Instant::now() < end, "services original deadline exhausted")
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
            && a.version_code == 370
            && a.apks.len() == 1,
        "services requires the exact selected user-zero original package/version/whole APK roster",
    )?;
    let apk = &a.apks[0];
    need(
        apk.name == "base.apk" && apk.bytes == APK_BYTES && apk.sha256 == APK_SHA256,
        "services complete live PM APK bytes differ from the original signed source",
    )
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
struct Rect([i64; 4]);
impl Rect {
    fn parse(v: &Value) -> Result<Self, String> {
        let a = v
            .as_array()
            .filter(|a| a.len() == 4)
            .ok_or("services rectangle absent")?;
        let n = a
            .iter()
            .map(Value::as_i64)
            .collect::<Option<Vec<_>>>()
            .ok_or("services noninteger rectangle")?;
        need(
            n.iter().all(|n| (0..=8192).contains(n)) && n[2] > n[0] && n[3] > n[1],
            "services rectangle bound",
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
        "services requires a complete focused native tree of the exact original package",
    )?;
    let ns = body["nodes"]
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= 2000)
        .ok_or("services actual nodes absent or oversized")?;
    let window = c["selected_window"]["window_id"]
        .as_i64()
        .ok_or("services selected window identity absent")?;
    need(
        c["null_child_count"] == 0
            && c["visible_count"].as_u64() == Some(ns.len() as u64)
            && ns.iter().all(|n| n["window_id"].as_i64() == Some(window)),
        "services snapshot has missing children or foreign-window nodes",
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
    Ok(unique(nodes(body)?, &["et_search"]).is_some_and(|n| {
        n["editable"] == true
            && n["showing-hint"] == false
            && [text(n, "text"), text(n, "value")]
                .iter()
                .any(|v| *v == QUERY)
            && [text(n, "text"), text(n, "value")]
                .iter()
                .all(|v| v.is_empty() || *v == QUERY)
    }))
}
fn matching_title(v: &str) -> bool {
    let s = norm(v);
    (4..=240).contains(&v.chars().count())
        && s.contains("logo")
        && s.contains("设计")
        && !s.contains("热销榜")
        && !s.contains("搜索")
        && !s.contains("推荐关键词")
}
fn price(v: &str) -> Option<u64> {
    let s = norm(v);
    let s = s
        .strip_prefix('￥')
        .or_else(|| s.strip_prefix('¥'))
        .unwrap_or(&s);
    let s = s
        .strip_suffix("元起")
        .or_else(|| s.strip_suffix('起'))
        .or_else(|| s.strip_suffix('元'))
        .unwrap_or(s);
    if s.is_empty() || s.len() > 15 || s.bytes().any(|b| !b.is_ascii_digit() && b != b'.') {
        return None;
    }
    let p = s.split('.').collect::<Vec<_>>();
    if p.len() > 2 || p[0].is_empty() || (p.len() == 2 && (p[1].is_empty() || p[1].len() > 2)) {
        return None;
    }
    let whole = p[0].parse::<u64>().ok()?;
    let frac = if p.len() == 1 {
        0
    } else {
        p[1].parse::<u64>().ok()? * if p[1].len() == 1 { 10 } else { 1 }
    };
    whole
        .checked_mul(100)?
        .checked_add(frac)
        .filter(|v| *v > 0 && *v <= 100_000_000)
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct Service {
    title: String,
    title_bounds: Rect,
    card: Rect,
    image: Rect,
    cents: u64,
}
fn services(body: &Value) -> Result<Vec<Service>, String> {
    if !actual_query(body)? {
        return Ok(Vec::new());
    }
    let ns = nodes(body)?;
    if ns.iter().any(|n| {
        usable(n)
            && source_id(n, &["layout_empty", "tv_empty"])
            && (source_id(n, &["layout_empty"]) || text(n, "text").contains("没找到"))
    }) {
        return Ok(Vec::new());
    }
    let Some(list) = unique(ns, &["recyclerView"]) else {
        return Ok(Vec::new());
    };
    if !text(list, "class").ends_with("RecyclerView") {
        return Ok(Vec::new());
    }
    let area = Rect::parse(&list["bounds_array"])?;
    let mut out = Vec::new();
    for title in ns.iter().filter(|n| {
        usable(n) && source_id(n, &["tv_service_name"]) && matching_title(text(n, "text"))
    }) {
        let title_bounds = Rect::parse(&title["bounds_array"])?;
        let cards = ns
            .iter()
            .filter(|n| usable(n) && source_id(n, &["service_lay"]))
            .filter_map(|n| Rect::parse(&n["bounds_array"]).ok())
            .filter(|r| r.contains(title_bounds) && area.contains(*r))
            .collect::<Vec<_>>();
        if cards.len() != 1 {
            continue;
        }
        let card = cards[0];
        let inside = |n: &&Value| {
            usable(n) && Rect::parse(&n["bounds_array"]).is_ok_and(|r| card.contains(r))
        };
        let names = ns
            .iter()
            .filter(inside)
            .filter(|n| source_id(n, &["tv_service_name"]))
            .collect::<Vec<_>>();
        let images = ns
            .iter()
            .filter(inside)
            .filter(|n| source_id(n, &["img_service"]))
            .collect::<Vec<_>>();
        let prices = ns
            .iter()
            .filter(inside)
            .filter(|n| source_id(n, &["tv_service_price"]))
            .collect::<Vec<_>>();
        if names.len() != 1 || images.len() != 1 || prices.len() != 1 {
            continue;
        }
        let Some(cents) = price(text(prices[0], "text")) else {
            continue;
        };
        let image = Rect::parse(&images[0]["bounds_array"])?;
        if !image_node(images[0]) {
            continue;
        }
        out.push(Service {
            title: text(title, "text").into(),
            title_bounds,
            card,
            image,
            cents,
        });
    }
    out.sort_by_key(|v| (v.card.0[1], v.card.0[0]));
    need(out.len() <= 32, "services result-card bound exceeded")?;
    for (i, a) in out.iter().enumerate() {
        need(
            out[i + 1..]
                .iter()
                .all(|b| a.title != b.title && !a.card.overlaps(b.card)),
            "services results have duplicate titles or overlapping source cards",
        )?;
    }
    Ok(out)
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct Detail {
    title: String,
    cents: u64,
    image_candidates: Vec<Rect>,
}
fn detail(body: &Value, chosen: &Service) -> Result<Option<Detail>, String> {
    let ns = nodes(body)?;
    let Some(container) = unique(ns, &["serviceDetailContainer"]) else {
        return Ok(None);
    };
    let Some(title) = unique(ns, &["service_title"]) else {
        return Ok(None);
    };
    let Some(banner) = unique(ns, &["service_banner"]) else {
        return Ok(None);
    };
    let area = Rect::parse(&container["bounds_array"])?;
    let banner = Rect::parse(&banner["bounds_array"])?;
    if norm(text(title, "text")) != norm(&chosen.title)
        || !matching_title(text(title, "text"))
        || !area.contains(Rect::parse(&title["bounds_array"])?)
        || !area.contains(banner)
    {
        return Ok(None);
    }
    // Only visible primary price roles from the real standard-service fragment.
    // A matching recommendation or old/struck price cannot mask another main price.
    let primary = ns
        .iter()
        .filter(|n| {
            usable(n) && source_id(n, &["tvNormalPrice", "tvPromotionPrice", "festival_price"])
        })
        .filter(|n| Rect::parse(&n["bounds_array"]).is_ok_and(|r| area.contains(r)))
        .collect::<Vec<_>>();
    if primary.len() != 1 || price(text(primary[0], "text")) != Some(chosen.cents) {
        return Ok(None);
    }
    let mut image_candidates = ns
        .iter()
        .filter(|n| usable(n) && image_node(n))
        .filter_map(|n| Rect::parse(&n["bounds_array"]).ok())
        .filter(|r| banner.contains(*r) && r.0[2] - r.0[0] >= 48 && r.0[3] - r.0[1] >= 48)
        .collect::<Vec<_>>();
    image_candidates.sort();
    image_candidates.dedup();
    if image_candidates.is_empty() || image_candidates.len() > 8 {
        return Ok(None);
    }
    Ok(Some(Detail {
        title: text(title, "text").into(),
        cents: chosen.cents,
        image_candidates,
    }))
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
                    .ok_or("services RGB overflow")?,
        "services crop is outside the actual decoded scoped pixels",
    )?;
    need(
        rect.0[2] - rect.0[0] >= 48 && rect.0[3] - rect.0[1] >= 48,
        "services image too small",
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
    let low = *out.iter().min().ok_or("services empty crop")?;
    let high = *out.iter().max().unwrap();
    let varied = out
        .chunks_exact(3)
        .filter(|p| p.iter().any(|v| *v < 220))
        .count();
    need(
        high - low >= 48 && varied >= 20 && out.chunks_exact(3).any(|p| p.iter().any(|v| *v < 160)),
        "services image blank, pale or without actual image contrast",
    )?;
    Ok(ImageSample {
        sha256: digest(&out),
        rgb: out,
        spread: high - low,
        varied,
    })
}
fn image_matches(a: &ImageSample, b: &ImageSample) -> bool {
    a.rgb.len() == 768
        && b.rgb.len() == 768
        && a.spread >= 48
        && b.spread >= 48
        && a.varied >= 20
        && b.varied >= 20
        && a.rgb
            .iter()
            .zip(&b.rgb)
            .map(|(a, b)| a.abs_diff(*b) as u64)
            .sum::<u64>()
            <= 768 * 24
}
fn image_node(n: &Value) -> bool {
    ["ImageView", "SimpleDraweeView"]
        .iter()
        .any(|v| text(n, "class").ends_with(v))
        || source_id(n, &["img_service"])
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
enum Role {
    Entry,
    Input,
    Submit,
    ServicesTab,
    Service,
    Back,
}
fn role_matches(n: &Value, role: Role) -> bool {
    if !usable(n) {
        return false;
    }
    match role {
        Role::Entry => {
            n["editable"] == false
                && n["clickable"] == true
                && source_id(n, &["view_index_head_search_top", "view_index_head_search"])
        }
        Role::Input => {
            n["editable"] == true
                && source_id(n, &["et_search"])
                && text(n, "class").ends_with("EditText")
        }
        Role::Submit => {
            n["editable"] == false
                && source_id(n, &["tv_search", "tvSearch"])
                && text(n, "text") == "搜索"
        }
        Role::ServicesTab => n["editable"] == false && text(n, "text") == "服务",
        Role::Service => {
            n["editable"] == false
                && source_id(n, &["tv_service_name"])
                && matching_title(text(n, "text"))
        }
        Role::Back => n["editable"] == false && source_id(n, &["back"]) && n["clickable"] == true,
    }
}
fn role_context(body: &Value, n: &Value, role: Role) -> Result<bool, String> {
    let ns = nodes(body)?;
    let r = Rect::parse(&n["bounds_array"])?;
    if !Rect::parse(&body["window_context"]["selected_window"]["bounds"])?.contains(r) {
        return Ok(false);
    }
    Ok(match role {
        Role::Input | Role::Submit => {
            unique(ns, &["et_search"]).is_some_and(|v| role_matches(v, Role::Input))
                && ns.iter().filter(|v| role_matches(v, Role::Submit)).count() == 1
        }
        Role::Entry => {
            !ns.iter()
                .any(|v| v["visible"] == true && v["enabled"] == true && v["editable"] == true)
                && unique(
                    ns,
                    &["view_index_head_search_top", "view_index_head_search"],
                )
                .is_some_and(|v| v == n)
                && unique(
                    ns,
                    &[
                        "view_index_search_bar_text_top",
                        "view_index_search_bar_text",
                    ],
                )
                .is_some_and(|v| {
                    Rect::parse(&v["bounds_array"]).is_ok_and(|text_rect| r.contains(text_rect))
                })
        }
        Role::ServicesTab => {
            actual_query(body)?
                && unique(ns, &["tabLayout"])
                    .is_some_and(|v| Rect::parse(&v["bounds_array"]).is_ok_and(|a| a.contains(r)))
        }
        Role::Service => {
            actual_query(body)?
                && services(body)?
                    .iter()
                    .any(|v| v.title == text(n, "text") && v.title_bounds == r)
        }
        Role::Back => {
            unique(ns, &["serviceDetailContainer"]).is_some()
                && unique(ns, &["service_title"]).is_some()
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
            "services source request/action bound exhausted",
        )
    }
    fn body(&self, index: usize) -> Result<&Value, String> {
        self.steps
            .get(index)
            .map(|s| s.reply.body())
            .ok_or("services retained reply index absent".into())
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
            "services refuses to overwrite nonempty or unknown input",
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
        let step = self.steps.get(index).ok_or("services step absent")?;
        need(
            step.reply.body()["ok"] == true,
            "services actual reply failed",
        )?;
        need(
            self.steps
                .iter()
                .map(|s| s.reply.body().to_string().len())
                .sum::<usize>()
                <= REPLY_BYTES,
            "services retained reply bytes exhausted",
        )?;
        if let Some((origin, role, node)) = &step.target {
            need(
                *origin < index
                    && self.steps[*origin].operation == Operation::Dump
                    && nodes(self.body(*origin)?)?.iter().any(|v| v == node)
                    && role_matches(node, *role)
                    && role_context(self.body(*origin)?, node, *role)?,
                "services action is detached from its actual fixed-role tree",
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
                    "services text action is not the exact empty-input fixed public query",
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
                    "services click target or operation changed",
                )?;
                let actual = Rect::parse(&step.reply.body()["actual_target"]["bounds_array"])?;
                let selected = Rect::parse(&node["bounds_array"])?;
                need(
                    actual.contains(selected),
                    "services actual click lost its observed control",
                )?;
                let original = self.body(*origin)?;
                let allowed = match role {
                    Role::Entry => actual == selected && node["clickable"] == true,
                    Role::ServicesTab => {
                        unique(nodes(original)?, &["tabLayout"]).is_some_and(|v| {
                            Rect::parse(&v["bounds_array"]).is_ok_and(|a| a.contains(actual))
                        })
                    }
                    Role::Service => services(original)?
                        .iter()
                        .any(|v| v.title == text(node, "text") && v.card.contains(actual)),
                    Role::Submit | Role::Back => actual == selected,
                    Role::Input => false,
                };
                need(
                    allowed,
                    "services actual clickable ancestor escaped its source-bounded role",
                )?;
            }
        } else {
            need(
                step.operation == Operation::Dump && step.written.is_none(),
                "services action lacks its observed source target",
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
            "services capture bound exceeded",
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
            "services native window changed across actual scoped pixels",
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
            "services UI and decoded pixel bounds differ",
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
            "services image candidates exceed fixed bound",
        )?;
        let index = self.frames.len();
        self.frames.push(Frame {
            before: a,
            after: z,
            pixels: pixels.into_retained()?,
            images,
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
            "services retained sequence exceeds fixed source resources",
        )?;
        for index in 0..self.steps.len() {
            self.guard_step(index)?;
        }
        for f in &self.frames {
            need(
                f.before < f.after
                    && self.steps[f.before].operation == Operation::Dump
                    && self.steps[f.after].operation == Operation::Dump,
                "services capture lost native tree bookends",
            )?;
            f.pixels.require_transcript(t)?;
        }
        Ok(())
    }
}
fn populated(trace: &Trace, frame: usize) -> Result<Option<Vec<Service>>, String> {
    let f = trace
        .frames
        .get(frame)
        .ok_or("services result frame absent")?;
    let a = services(trace.body(f.before)?)?;
    let b = services(trace.body(f.after)?)?;
    if a.len() < 2 || a != b || a.iter().any(|s| !f.images.contains_key(&s.image)) {
        return Ok(None);
    }
    Ok(Some(a))
}
fn actual_detail(
    trace: &Trace,
    frame: usize,
    chosen: &Service,
    list_frame: usize,
) -> Result<Option<Detail>, String> {
    let f = trace
        .frames
        .get(frame)
        .ok_or("services detail frame absent")?;
    let a = detail(trace.body(f.before)?, chosen)?;
    let b = detail(trace.body(f.after)?, chosen)?;
    let Some(facts) = a.filter(|a| Some(a) == b.as_ref()) else {
        return Ok(None);
    };
    let source = trace
        .frames
        .get(list_frame)
        .ok_or("services selected image frame absent")?
        .images
        .get(&chosen.image)
        .ok_or("services selected actual image absent")?;
    let matches = facts
        .image_candidates
        .iter()
        .filter_map(|r| f.images.get(r))
        .filter(|image| image_matches(source, image))
        .count();
    if matches != 1 {
        return Ok(None);
    }
    Ok(Some(facts))
}
struct SearchFlow {
    typed: usize,
    readback: usize,
    sent: usize,
    frame: usize,
    original_input_sha256: String,
}
struct DetailFlow {
    chosen: Service,
    clicked: usize,
    frame: usize,
    facts: Detail,
    returned: Option<(usize, usize)>,
}
#[derive(PartialEq)]
struct Sealed {
    main: RuntimeMainCustody,
    application: ApplicationInspection,
    task: u32,
    journal: PathBuf,
}
pub(super) struct ServicesExecution {
    trace: Trace,
    search: Option<SearchFlow>,
    detail: Option<DetailFlow>,
    stop: &'static str,
    original_end: Instant,
    sealed: OnceCell<Sealed>,
}
fn execute(
    e: &mut ServicesExecution,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
) -> Result<(), String> {
    let end = e.original_end;
    let mut form = e.trace.dump(s, i, end)?;
    if target(&e.trace, form, Role::Input, None)?.is_none() {
        let Some(t) = target(&e.trace, form, Role::Entry, None)? else {
            e.stop = "source_home_search_entry_unavailable";
            return Ok(());
        };
        e.trace.click(s, i, t, end)?;
        form = e.trace.dump(s, i, end)?;
    }
    let Some(input) = target(&e.trace, form, Role::Input, None)? else {
        e.stop = "source_public_search_form_unavailable";
        return Ok(());
    };
    if !empty_input(&input.node) {
        e.stop = "existing_nonempty_query_preserved";
        return Ok(());
    }
    let input_sha = digest(&serde_json::to_vec(&input.node).map_err(|e| e.to_string())?);
    let typed = e.trace.type_query(s, i, input, end)?;
    let readback = e.trace.dump(s, i, end)?;
    if !actual_query(e.trace.body(readback)?)? {
        e.stop = "fixed_query_actual_readback_differs";
        return Ok(());
    }
    let Some(submit) = target(&e.trace, readback, Role::Submit, None)? else {
        e.stop = "exact_search_submit_unavailable";
        return Ok(());
    };
    let sent = e.trace.click(s, i, submit, end)?;
    let results = e.trace.dump(s, i, end)?;
    if services(e.trace.body(results)?)?.len() < 2 {
        let Some(tab) = target(&e.trace, results, Role::ServicesTab, None)? else {
            e.stop = "matching_service_results_unavailable";
            return Ok(());
        };
        e.trace.click(s, i, tab, end)?;
    }
    let list_frame = e.trace.frame(s, i, end)?;
    let Some(list) = populated(&e.trace, list_frame)? else {
        e.stop = "matching_populated_services_or_decoded_images_unverified";
        return Ok(());
    };
    e.search = Some(SearchFlow {
        typed,
        readback,
        sent,
        frame: list_frame,
        original_input_sha256: input_sha,
    });
    let chosen = list[0].clone();
    let from = e.trace.frames[list_frame].after;
    let Some(choice) = target(&e.trace, from, Role::Service, Some(&chosen.title))? else {
        e.stop = "unique_selected_service_control_unavailable";
        return Ok(());
    };
    let clicked = e.trace.click(s, i, choice, end)?;
    let detail_frame = e.trace.frame(s, i, end)?;
    let Some(facts) = actual_detail(&e.trace, detail_frame, &chosen, list_frame)? else {
        e.stop = "matching_main_service_detail_or_decoded_image_unverified";
        return Ok(());
    };
    e.detail = Some(DetailFlow {
        chosen: chosen.clone(),
        clicked,
        frame: detail_frame,
        facts,
        returned: None,
    });
    let from = e.trace.frames[detail_frame].after;
    let Some(back) = target(&e.trace, from, Role::Back, None)? else {
        e.stop = "exact_service_detail_back_unavailable";
        return Ok(());
    };
    let back = e.trace.click(s, i, back, end)?;
    let returned = e.trace.frame(s, i, end)?;
    let Some(list) = populated(&e.trace, returned)? else {
        e.stop = "normal_back_matching_query_results_unverified";
        return Ok(());
    };
    if !list
        .iter()
        .any(|v| v.title == chosen.title && v.cents == chosen.cents)
    {
        e.stop = "normal_back_selected_service_missing";
        return Ok(());
    }
    let before_image = e.trace.frames[list_frame]
        .images
        .get(&chosen.image)
        .ok_or("selected image absent")?;
    let again = list
        .iter()
        .find(|v| v.title == chosen.title && v.cents == chosen.cents)
        .unwrap();
    if !e.trace.frames[returned]
        .images
        .get(&again.image)
        .is_some_and(|v| image_matches(before_image, v))
    {
        e.stop = "normal_back_selected_service_image_changed";
        return Ok(());
    }
    e.detail.as_mut().unwrap().returned = Some((back, returned));
    e.stop = "public_query_detail_and_normal_return_observed";
    Ok(())
}
pub(super) fn run(
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    package: &str,
    end: Instant,
) -> Result<ServicesExecution, String> {
    need(supports(package), "services factory package differs")?;
    before(end)?;
    let mut e = ServicesExecution {
        trace: Trace::new(),
        search: None,
        detail: None,
        stop: "not_started",
        original_end: end,
        sealed: OnceCell::new(),
    };
    execute(&mut e, s, i)?;
    before(end)?;
    Ok(e)
}
impl ServicesExecution {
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
                .ok_or("services query frame absent")?;
            let typed = self
                .trace
                .steps
                .get(q.typed)
                .ok_or("services query action absent")?;
            let origin = typed
                .target
                .as_ref()
                .ok_or("services query original input absent")?;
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
                            && s.target.as_ref().is_some_and(|v| v.1 == Role::Submit)
                    })
                    && q.typed < q.readback
                    && q.readback < q.sent
                    && q.sent < f.before
                    && q.original_input_sha256
                        == digest(&serde_json::to_vec(&origin.2).map_err(|e| e.to_string())?)
                    && populated(&self.trace, q.frame)?.is_some(),
                "services query lost its typed input, order, actual submission or populated rendered readback",
            )?;
        }
        if let Some(d) = &self.detail {
            let q = self.search.as_ref().ok_or("services detail lacks query")?;
            let list =
                populated(&self.trace, q.frame)?.ok_or("services query no longer validates")?;
            need(
                list.first() == Some(&d.chosen)
                    && self.trace.frames[q.frame].after < d.clicked
                    && self.trace.steps.get(d.clicked).is_some_and(|s| {
                        s.operation == Operation::Click
                            && s.target.as_ref().is_some_and(|v| {
                                v.1 == Role::Service && text(&v.2, "text") == d.chosen.title
                            })
                    })
                    && d.clicked < self.trace.frames[d.frame].before
                    && actual_detail(&self.trace, d.frame, &d.chosen, q.frame)?.as_ref()
                        == Some(&d.facts),
                "services detail lost its selected source card or actual main detail",
            )?;
            if let Some((back, returned)) = d.returned {
                let list = populated(&self.trace, returned)?
                    .ok_or("services returned populated query absent")?;
                let selected = list
                    .iter()
                    .find(|v| v.title == d.chosen.title && v.cents == d.chosen.cents)
                    .ok_or("services returned selected service absent")?;
                need(
                    self.trace.frames[d.frame].after < back
                        && back < self.trace.frames[returned].before
                        && self.trace.steps.get(back).is_some_and(|s| {
                            s.operation == Operation::Click
                                && s.target.as_ref().is_some_and(|v| v.1 == Role::Back)
                        })
                        && self.trace.frames[q.frame]
                            .images
                            .get(&d.chosen.image)
                            .zip(self.trace.frames[returned].images.get(&selected.image))
                            .is_some_and(|(a, b)| image_matches(a, b)),
                    "services detail did not retain normal Back, same query and same actual image",
                )?;
            }
        }
        let current = Sealed {
            main: t.engine().facts().main.clone(),
            application: t.engine().application().clone(),
            task: t.task(),
            journal: t.journal().into(),
        };
        if let Some(previous) = self.sealed.get() {
            need(
                *previous == current,
                "services finished history binding changed",
            )?
        } else {
            before(self.original_end)?;
            self.sealed
                .set(current)
                .map_err(|_| "services history sealed twice")?;
        }
        Ok(())
    }
    pub(super) fn completed_gates(&self) -> Vec<&'static str> {
        if self.sealed.get().is_none() {
            return Vec::new();
        }
        let mut out = Vec::new();
        if self.search.is_some() {
            out.push(QUERY_GATE)
        }
        if self.detail.as_ref().is_some_and(|d| d.returned.is_some()) {
            out.push(DETAIL_GATE)
        }
        out
    }
    pub(super) fn comparison(&self) -> Result<Value, String> {
        Ok(json!({
            "schema":"droidloom.services-actual-guest-execution.v1","package":PACKAGE,
            "source_selection_sha256":SELECTION_SHA256,"source_original_apk_sha256":APK_SHA256,
            "source_signer_sha256":SIGNER_SHA256,"source_static_readback_sha256":SOURCE_READBACKS,
            "fixed_public_query":QUERY,"stop":self.stop,"actual_requests":self.trace.requests(),
            "actual_input_actions":self.trace.actions(),"actual_commands":self.trace.counts().0,
            "actual_scoped_pixels":self.trace.frames.iter().map(|f|f.pixels.comparison()).collect::<Result<Vec<_>,_>>()?,
            "original_input_sha256":self.search.as_ref().map(|q|&q.original_input_sha256),
            "selected_service":self.detail.as_ref().map(|d|json!({"title_sha256":digest(d.facts.title.as_bytes()),"cents":d.facts.cents})),
            "public_back_query_preserved":self.detail.as_ref().is_some_and(|d|d.returned.is_some()),
            "completed_business_gates":self.completed_gates(),
            "account_gate_pending":"actual_supported_authenticated_order_management_with_approved_test_data",
            "login_account_orders_messages_contacts_payments_or_otp_attempted":false,
            "existing_nonempty_input_overwritten":false,"saved_query_history_erased":false,
            "runtime_qualified":false,"production_ready":false,"comparison_only":true
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn node(id: &str, class: &str, label: &str, r: [i64; 4]) -> Value {
        json!({"resource-id":format!("{PACKAGE}:id/{id}"),"class":class,"text":label,
            "content-desc":"","package":PACKAGE,"window_id":7,"bounds_array":r,
            "source":"native_accessibility","visible":true,"enabled":true,"password":false,
            "editable":false,"clickable":false,"showing-hint":false,"value":""})
    }
    fn body(ns: Vec<Value>) -> Value {
        json!({"ok":true,"window_context":{"root":{"package":PACKAGE},
            "snapshot_complete":true,"truncated":false,"null_child_count":0,"visible_count":ns.len(),"selected_window":{
            "root":{"package":PACKAGE},"focused":true,"display_id":0,
            "window_id":7,"bounds":[0,0,1080,2400]}},"nodes":ns})
    }
    fn push_node(b: &mut Value, n: Value) {
        b["nodes"].as_array_mut().unwrap().push(n);
        b["window_context"]["visible_count"] = json!(b["nodes"].as_array().unwrap().len());
    }
    fn query() -> Value {
        let mut n = node(
            "et_search",
            "android.widget.EditText",
            QUERY,
            [20, 20, 700, 100],
        );
        n["editable"] = json!(true);
        n["value"] = json!(QUERY);
        n
    }
    fn list() -> Value {
        let mut ns = vec![
            query(),
            node(
                "recyclerView",
                "androidx.recyclerview.widget.RecyclerView",
                "",
                [0, 200, 1080, 1900],
            ),
        ];
        for (y, title, price) in [
            (220, "企业LOGO设计专业品牌标志", "500"),
            (920, "创意LOGO设计与视觉策划", "800"),
        ] {
            ns.extend([
                node(
                    "service_lay",
                    "android.widget.RelativeLayout",
                    "",
                    [10, y, 1070, y + 680],
                ),
                node(
                    "tv_service_name",
                    "com.zhubajie.utils.MediumBoldTextView",
                    title,
                    [300, y + 10, 1000, y + 90],
                ),
                node(
                    "img_service",
                    "com.qmuiteam.qmui.widget.QMUIRadiusImageView",
                    "",
                    [20, y + 10, 250, y + 260],
                ),
                node(
                    "tv_service_price",
                    "android.widget.TextView",
                    price,
                    [300, y + 280, 500, y + 330],
                ),
            ]);
        }
        body(ns)
    }
    fn detail_body(chosen: &Service) -> Value {
        let mut back = node("back", "android.widget.ImageView", "", [0, 0, 60, 80]);
        back["clickable"] = json!(true);
        body(vec![
            node(
                "serviceDetailContainer",
                "com.zhubajie.bundle_drainage.view.DrainageFrameLayout",
                "",
                [0, 0, 1080, 2400],
            ),
            node(
                "service_title",
                "android.widget.TextView",
                &chosen.title,
                [20, 1020, 1000, 1100],
            ),
            node(
                "service_banner",
                "com.bigkoo.convenientbanner.ConvenientBanner",
                "",
                [0, 150, 1080, 1000],
            ),
            node(
                "banner_image",
                "android.widget.ImageView",
                "",
                [0, 150, 1080, 1000],
            ),
            node(
                "tvNormalPrice",
                "android.widget.TextView",
                "￥500.00",
                [20, 1120, 300, 1200],
            ),
            back,
        ])
    }
    #[test]
    fn source_query_and_controls_have_no_account_or_external_action_fallback() {
        assert_eq!(QUERY, "LOGO设计");
        assert!(supports(PACKAGE));
        assert!(!supports("com.zhubajie.client.test"));
        for (id, label) in [
            ("tv_consult", "立即咨询"),
            ("tv_pub", "发布任务"),
            ("rl_contact_quite", "预约讲解"),
            ("iv_chat", "消息"),
            ("mTvShop", "去购买"),
            ("iconSoucang", "收藏"),
            ("iconFenxiang", "分享"),
        ] {
            let n = node(id, "android.widget.TextView", label, [0, 0, 100, 100]);
            for role in [
                Role::Entry,
                Role::Input,
                Role::Submit,
                Role::ServicesTab,
                Role::Service,
                Role::Back,
            ] {
                assert!(!role_matches(&n, role), "{id}/{role:?}");
            }
        }
        assert_eq!(SOURCE_READBACKS.len(), 3);
        assert_eq!(APK_BYTES, 166_873_622);
    }
    #[test]
    fn actual_query_rejects_hint_conflict_wrong_field_and_foreign_package() {
        let mut b = body(vec![query()]);
        assert!(actual_query(&b).unwrap());
        b["nodes"][0]["showing-hint"] = json!(true);
        assert!(!actual_query(&b).unwrap());
        b["nodes"][0]["showing-hint"] = json!(false);
        b["nodes"][0]["value"] = json!("other user's text");
        assert!(!actual_query(&b).unwrap());
        b["nodes"][0]["value"] = json!(QUERY);
        b["nodes"][0]["resource-id"] = json!(format!("{PACKAGE}:id/search_src_text"));
        assert!(!actual_query(&b).unwrap());
        b["nodes"][0]["resource-id"] = json!(format!("{PACKAGE}:id/et_search"));
        b["window_context"]["selected_window"]["root"]["package"] = json!("other.package");
        assert!(actual_query(&b).is_err());
    }
    #[test]
    fn input_write_requires_empty_nonpassword_source_field_and_exact_submit() {
        let mut input = query();
        input["text"] = json!("");
        input["value"] = json!("");
        let submit = node(
            "tv_search",
            "com.qmuiteam.qmui.widget.roundwidget.QMUIRoundButton",
            "搜索",
            [800, 20, 1000, 100],
        );
        let mut b = body(vec![input.clone(), submit]);
        assert!(empty_input(&input));
        assert!(role_context(&b, &input, Role::Input).unwrap());
        input["text"] = json!("private saved query");
        assert!(!empty_input(&input));
        input["text"] = json!("");
        input["password"] = json!(true);
        assert!(!role_matches(&input, Role::Input));
        b["nodes"][1]["text"] = json!("登录");
        assert!(!role_context(&b, &b["nodes"][0], Role::Input).unwrap());
        let mut h = query();
        h["text"] = json!("搜索");
        h["value"] = json!("");
        h["hint"] = json!("搜索");
        h["showing-hint"] = json!(true);
        assert!(empty_input(&h));
        h["value"] = json!("private");
        assert!(!empty_input(&h));
    }
    #[test]
    fn result_cards_require_matching_populated_source_list_without_empty_recommendations() {
        let mut b = list();
        let out = services(&b).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].cents, 50_000);
        push_node(
            &mut b,
            node(
                "tv_empty",
                "android.widget.TextView",
                "没找到相关的服务",
                [0, 100, 700, 180],
            ),
        );
        assert!(services(&b).unwrap().is_empty());
        let mut b = list();
        b["nodes"][2]["resource-id"] = json!(format!("{PACKAGE}:id/recommendation_card"));
        assert_eq!(services(&b).unwrap().len(), 1);
        b["nodes"][3]["text"] = json!("网站建设");
        assert_eq!(services(&b).unwrap().len(), 1);
    }
    #[test]
    fn cards_reject_duplicate_titles_overlaps_and_conflicting_role_members() {
        let mut b = list();
        b["nodes"][7]["text"] = b["nodes"][3]["text"].clone();
        assert!(services(&b).is_err());
        let mut b = list();
        let mut extra = b["nodes"][5].clone();
        extra["text"] = json!("999");
        push_node(&mut b, extra);
        assert_eq!(services(&b).unwrap().len(), 1);
        let mut b = list();
        b["nodes"][2]["bounds_array"] = json!([0, 100, 1080, 2000]);
        assert_eq!(services(&b).unwrap().len(), 1);
    }
    #[test]
    fn detail_requires_main_title_and_unique_primary_price_not_matching_recommendations() {
        let chosen = services(&list()).unwrap().remove(0);
        let mut b = detail_body(&chosen);
        assert!(detail(&b, &chosen).unwrap().is_some());
        b["nodes"][4]["text"] = json!("￥700");
        push_node(
            &mut b,
            node(
                "recommend_price",
                "android.widget.TextView",
                "￥500",
                [0, 1400, 300, 1450],
            ),
        );
        assert!(detail(&b, &chosen).unwrap().is_none());
        b["nodes"][4]["text"] = json!("￥500");
        push_node(
            &mut b,
            node(
                "tvPromotionPrice",
                "android.widget.TextView",
                "￥700",
                [0, 1250, 300, 1300],
            ),
        );
        assert!(detail(&b, &chosen).unwrap().is_none());
        let mut b = detail_body(&chosen);
        b["nodes"][1]["text"] = json!("另一个LOGO设计服务");
        push_node(
            &mut b,
            node(
                "recommend_title",
                "android.widget.TextView",
                &chosen.title,
                [0, 1300, 1000, 1400],
            ),
        );
        assert!(detail(&b, &chosen).unwrap().is_none());
    }
    #[test]
    fn detail_banner_and_back_are_source_owned_not_any_image_or_navigation_text() {
        let chosen = services(&list()).unwrap().remove(0);
        let mut b = detail_body(&chosen);
        let back = b["nodes"][5].clone();
        assert!(role_matches(&back, Role::Back));
        assert!(role_context(&b, &back, Role::Back).unwrap());
        b["nodes"][3]["bounds_array"] = json!([0, 1500, 1080, 2200]);
        assert!(detail(&b, &chosen).unwrap().is_none());
        let mut fake = back.clone();
        fake["resource-id"] = json!(format!("{PACKAGE}:id/order_back"));
        fake["text"] = json!("返回");
        assert!(!role_matches(&fake, Role::Back));
    }
    #[test]
    fn source_tab_and_search_entry_cannot_escape_their_actual_native_containers() {
        let entry = node(
            "view_index_search_bar_text_top",
            "android.widget.TextView",
            "搜索服务",
            [100, 20, 600, 100],
        );
        let mut container = node(
            "view_index_head_search_top",
            "android.widget.RelativeLayout",
            "",
            [0, 0, 1000, 120],
        );
        container["clickable"] = json!(true);
        let b = body(vec![entry.clone(), container.clone()]);
        assert!(role_matches(&container, Role::Entry));
        assert!(role_context(&b, &container, Role::Entry).unwrap());
        let mut b = b;
        push_node(&mut b, query());
        assert!(!role_context(&b, &container, Role::Entry).unwrap());
        let b = body(vec![entry.clone(), container.clone(), container.clone()]);
        assert!(!role_context(&b, &container, Role::Entry).unwrap());
        container["bounds_array"] = json!([0, 130, 1000, 250]);
        let b = body(vec![entry, container.clone()]);
        assert!(!role_context(&b, &container, Role::Entry).unwrap());
        container["clickable"] = json!(false);
        assert!(!role_matches(&container, Role::Entry));
        let tab = node(
            "tab_text",
            "android.widget.TextView",
            "服务",
            [0, 120, 200, 180],
        );
        let mut b = body(vec![
            query(),
            tab.clone(),
            node(
                "tabLayout",
                "com.google.android.material.tabs.TabLayout",
                "",
                [0, 110, 1080, 190],
            ),
        ]);
        assert!(role_context(&b, &tab, Role::ServicesTab).unwrap());
        b["nodes"][2]["bounds_array"] = json!([0, 500, 1080, 700]);
        assert!(!role_context(&b, &tab, Role::ServicesTab).unwrap());
    }
    #[test]
    fn decoded_pixels_reject_blank_outside_or_unrelated_images() {
        let w = Rect([0, 0, 64, 64]);
        let mut a = vec![0u8; 64 * 64 * 3];
        for y in 0..64 {
            for x in 0..64 {
                let at = 3 * (y * 64 + x);
                a[at] = (x * 4) as u8;
                a[at + 1] = (y * 4) as u8;
                a[at + 2] = 80;
            }
        }
        let one = sample(&a, 64, 64, w, w).unwrap();
        assert!(image_matches(&one, &one));
        let mut b = a.clone();
        for p in b.chunks_exact_mut(3) {
            p[0] = 255 - p[0];
            p[1] = 255 - p[1]
        }
        let two = sample(&b, 64, 64, w, w).unwrap();
        assert!(!image_matches(&one, &two));
        assert!(sample(&vec![255; 64 * 64 * 3], 64, 64, w, w).is_err());
        assert!(sample(&a, 64, 64, w, Rect([0, 0, 65, 64])).is_err());
        assert!(sample(&a, 64, 63, w, w).is_err());
    }
    #[test]
    fn fixed_price_parser_rejects_unknown_ranges_negatives_and_nonprice_text() {
        assert_eq!(price("￥500.00"), Some(50_000));
        assert_eq!(price(" 500元起 "), Some(50_000));
        for v in [
            "--",
            "咨询",
            "500-800",
            "0",
            "-5",
            "1.234",
            "500元/小时",
            "1,000",
            "9999999999999",
        ] {
            assert_eq!(price(v), None, "{v}");
        }
    }
    #[test]
    fn source_request_capture_and_action_bounds_do_not_renew_with_elapsed_time() {
        assert_eq!(max_extra_ui_commands(), 93);
        assert_eq!(additional_window_seconds(), 2910);
        let t = Trace::new();
        assert!(
            t.reserve(
                REQUESTS,
                false,
                Instant::now() + std::time::Duration::from_secs(1)
            )
            .is_ok()
        );
        assert!(
            t.reserve(
                REQUESTS + 1,
                false,
                Instant::now() + std::time::Duration::from_secs(1)
            )
            .is_err()
        );
        assert!(t.reserve(1, false, Instant::now()).is_err());
        let e = ServicesExecution {
            trace: Trace::new(),
            search: None,
            detail: None,
            stop: "test_only_unsealed",
            original_end: Instant::now(),
            sealed: OnceCell::new(),
        };
        assert!(e.completed_gates().is_empty());
    }
}
