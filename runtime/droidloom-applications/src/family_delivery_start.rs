//! Original Meituan delivery.start, within one normally owned UI session.
//! Exact APK resources only select observations. A gate additionally needs real
//! loaded merchant cards, three retained decoded frames, reversible source-only
//! scrolling, unchanged Main/PM/permissions and a normal owned close.
//! This cannot repair the older installed test-signature APK's upgrade conflict.
use droidloom_supervisor::control::application_probe::ApplicationInspection;
use droidloom_supervisor::control::{
    NativeApplicationInspector, NativeUiReply, NativeUiSelector, NativeUiSession,
    NativeUiTranscript, RetainedScopedWindowPixels,
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::Instant;

const PACKAGE: &str = "com.sankuai.meituan.takeoutnew";
const APK_BYTES: u64 = 64_632_545;
const APK_SHA256: &str = "66e5d03668d4bcd34457539fe92c1284c1f4493e4d31cdfacb250d7b71fc9733";
const VERSION_CODE: u64 = 800_870_002;
const REQUESTS: u32 = 24;
const CAPTURES: usize = 3;
const SCROLLS_EACH_WAY: usize = 3;
const REPLY_BYTES: usize = 32 * 1024 * 1024;
const HOME: &str = "com.sankuai.meituan.takeoutnew:id/wm_page_main_home";
const FEED: &str = "com.sankuai.meituan.takeoutnew:id/nested_scroll_recycler_view";
const SEARCH: &str = "com.sankuai.meituan.takeoutnew:id/homepage_search_icon";
const CARD: &str = "com.sankuai.meituan.takeoutnew:id/poi_card_general_layout";
const NAME: &str = "com.sankuai.meituan.takeoutnew:id/poi_card_general_poi_name";
const IMAGE: &str = "com.sankuai.meituan.takeoutnew:id/poi_card_general_img";
const PRICE: &str = "com.sankuai.meituan.takeoutnew:id/poi_card_general_poi_min_price_desc";
// SDK37 aapt2 6274200/0f1c0e56... read these from the whole original APK.
// r/mwf.xml (home root/feed): export 14303/923c9206...;
// r/mw5.xml (search icon): export 5956/9439ab87...;
// r/ni1.xml, r/ni3.xml and r/ni5.xml each put NAME/PRICE under CARD;
// r/na_.xml and r/naa.xml put IMAGE in that same card's included logo.
// The latter are explicitly store-card layouts: their presence elsewhere in
// this APK is insufficient. Runtime cards must be enclosed by this actual
// homepage's exact feed, with distinct nonoverlapping observed row bounds.
const RESOURCE_EXPORT_SHA256: &str =
    "8014b278732d22dc79722d7378fb42ef44b600131cc6f81ababd59e19aaf23d9";
const HOME_EXPORT_SHA256: &str = "923c92065e948944c281d461cea41904ffdbd47f64f8a3c43c318205fc4454a2";
const CARD_EXPORT_SHA256: [&str; 3] = [
    "b1b60a0b97f0d48807027774c11b2beb161569df846628511da51ce9eefe584a",
    "60bda34fce4822dc6f2b46335bb2f10e6ceb857ccd9d39a1f127ad1d440951a8",
    "6bcff35316d318dcbd08708f82b009f24201def42b9027ae46a3514cf0851613",
];

pub(super) fn supports(package: &str) -> bool {
    package == PACKAGE
}
pub(super) fn additional_window_seconds() -> u64 {
    REQUESTS as u64 * (15 + 70 + 15) + CAPTURES as u64 * (2 * 15 + 2 * 15 + 2 * 15 + 20 + 60)
}
pub(super) fn max_extra_ui_commands() -> u32 {
    REQUESTS * 3 + CAPTURES as u32 * 7
}
pub(super) fn max_extra_actions() -> u32 {
    SCROLLS_EACH_WAY as u32 * 2
}
pub(super) fn capture_count_bound() -> usize {
    CAPTURES
}
fn need(ok: bool, why: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(why.into()) }
}
fn before(end: Instant) -> Result<(), String> {
    need(Instant::now() < end, "delivery original window expired")
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn text<'a>(n: &'a Value, key: &str) -> &'a str {
    n.get(key).and_then(Value::as_str).unwrap_or("")
}
pub(super) fn require_application(a: &ApplicationInspection) -> Result<(), String> {
    need(
        a.package == PACKAGE
            && a.user == 0
            && (10_000..20_000).contains(&a.uid)
            && a.version_code == VERSION_CODE
            && a.apks.len() == 1
            && a.apks[0].name == "base.apk"
            && a.apks[0].bytes == APK_BYTES
            && a.apks[0].sha256 == APK_SHA256,
        "delivery needs the complete actual selected official PM APK; no signature-conflict substitute",
    )
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
struct Rect([i64; 4]);
impl Rect {
    fn parse(v: &Value) -> Result<Self, String> {
        let a = v
            .as_array()
            .filter(|a| a.len() == 4)
            .ok_or("delivery rectangle missing")?;
        let v = a
            .iter()
            .map(Value::as_i64)
            .collect::<Option<Vec<_>>>()
            .ok_or("delivery noninteger rectangle")?;
        need(
            v.iter().all(|v| (0..=8192).contains(v)) && v[2] > v[0] && v[3] > v[1],
            "delivery rectangle outside finite visible coordinates",
        )?;
        Ok(Self([v[0], v[1], v[2], v[3]]))
    }
    fn contains(self, r: Self) -> bool {
        self.0[0] <= r.0[0] && self.0[1] <= r.0[1] && self.0[2] >= r.0[2] && self.0[3] >= r.0[3]
    }
    fn disjoint(self, r: Self) -> bool {
        self.0[2] <= r.0[0] || r.0[2] <= self.0[0] || self.0[3] <= r.0[1] || r.0[3] <= self.0[1]
    }
    fn width(self) -> usize {
        (self.0[2] - self.0[0]) as usize
    }
    fn height(self) -> usize {
        (self.0[3] - self.0[1]) as usize
    }
}
fn nodes(body: &Value) -> Result<&[Value], String> {
    let c = &body["window_context"];
    need(
        body["ok"] == true
            && c["root"]["package"] == PACKAGE
            && c["selected_window"]["root"]["package"] == PACKAGE
            && c["selected_window"]["focused"] == true
            && c["selected_window"]["display_id"] == 0
            && c["snapshot_complete"] == true
            && c["truncated"] == false
            && c["null_child_count"] == 0
            && c["selected_window"]["window_id"]
                .as_i64()
                .is_some_and(|n| n >= 0),
        "delivery needs the complete actual focused homepage window",
    )?;
    body["nodes"]
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= 2000)
        .map(Vec::as_slice)
        .ok_or_else(|| "delivery nodes absent or unbounded".into())
}
fn visible(n: &Value) -> bool {
    n["package"] == PACKAGE && n["visible"] == true && n["source"] == "native_accessibility"
}
fn usable(n: &Value, body: &Value) -> bool {
    visible(n)
        && n["enabled"] == true
        && n["password"] == false
        && n["window_id"] == body["window_context"]["selected_window"]["window_id"]
        && Rect::parse(&n["bounds_array"]).is_ok()
}
fn same_node(a: &Value, b: &Value) -> bool {
    [
        "resource-id",
        "text",
        "content-desc",
        "class",
        "package",
        "window_id",
        "bounds_array",
        "visible",
        "enabled",
        "password",
        "editable",
        "clickable",
        "scrollable",
        "source",
    ]
    .iter()
    .all(|k| a[*k] == b[*k])
}
fn one<'a>(body: &'a Value, id: &str, within: Option<Rect>) -> Result<&'a Value, String> {
    let mut it = nodes(body)?.iter().filter(|n| {
        usable(n, body)
            && text(n, "resource-id") == id
            && within.is_none_or(|r| Rect::parse(&n["bounds_array"]).is_ok_and(|b| r.contains(b)))
    });
    let n = it
        .next()
        .ok_or_else(|| format!("delivery source control absent: {id}"))?;
    need(it.next().is_none(), "delivery source control is ambiguous")?;
    Ok(n)
}
#[derive(Clone, Debug)]
struct Home {
    window_id: i64,
    window: Rect,
    root: Rect,
    feed: Rect,
}
fn home(body: &Value) -> Result<Home, String> {
    let ns = nodes(body)?;
    need(
        !ns.iter().any(|n| {
            visible(n)
                && ([
                    "vs_empty_view",
                    "sv_empty_view",
                    "fault_tip_view_stub",
                    "wm_page_home_mask_layer",
                ]
                .iter()
                .any(|id| text(n, "resource-id") == format!("{PACKAGE}:id/{id}"))
                    || text(n, "class").contains(".skeleton."))
        }),
        "delivery empty, fault, mask or skeleton is not a usable loaded home",
    )?;
    let window = Rect::parse(&body["window_context"]["selected_window"]["bounds"])?;
    let root = Rect::parse(&one(body, HOME, None)?["bounds_array"])?;
    let feed_node = one(body, FEED, Some(root))?;
    let feed = Rect::parse(&feed_node["bounds_array"])?;
    need(
        window.contains(root)
            && root.contains(feed)
            && feed.width() >= 160
            && feed.height() >= 160
            && feed_node["scrollable"] == true
            && feed_node["editable"] == false,
        "delivery actual source homepage feed is not usable",
    )?;
    Ok(Home {
        window_id: body["window_context"]["selected_window"]["window_id"]
            .as_i64()
            .unwrap(),
        window,
        root,
        feed,
    })
}
fn search(body: &Value, h: &Home) -> Result<Value, String> {
    let n = one(body, SEARCH, Some(h.root))?;
    need(
        text(n, "content-desc") == "搜索框" && n["editable"] == false,
        "delivery original home search icon differs",
    )?;
    Ok(n.clone())
}
fn merchant_name(s: &str) -> bool {
    let s = s.trim();
    (2..=120).contains(&s.chars().count())
        && !s.chars().any(char::is_control)
        && !s.contains('…')
        && !s.contains("...")
        && ![
            "加载", "占位", "暂无", "登录", "重试", "定位", "http://", "https://",
        ]
        .iter()
        .any(|v| s.contains(v))
}
fn price_text(s: &str) -> bool {
    (1..=64).contains(&s.chars().count())
        && s.chars().any(|c| c.is_ascii_digit())
        && !s.chars().any(char::is_control)
        && !["加载", "暂无", "--"].iter().any(|v| s.contains(v))
}
#[derive(Clone, Debug)]
struct Card {
    row: Rect,
    name: Value,
    image: Value,
    price: Value,
}
fn cards(body: &Value) -> Result<Vec<Card>, String> {
    let h = home(body)?;
    let mut found = vec![];
    for row in nodes(body)?
        .iter()
        .filter(|n| usable(n, body) && text(n, "resource-id") == CARD)
    {
        let r = Rect::parse(&row["bounds_array"])?;
        if !h.feed.contains(r) || r.width() < 120 || r.height() < 64 {
            continue;
        }
        let (Ok(name), Ok(image), Ok(price)) = (
            one(body, NAME, Some(r)),
            one(body, IMAGE, Some(r)),
            one(body, PRICE, Some(r)),
        ) else {
            continue;
        };
        let nr = Rect::parse(&name["bounds_array"])?;
        let ir = Rect::parse(&image["bounds_array"])?;
        if merchant_name(text(name, "text"))
            && price_text(text(price, "text"))
            && text(image, "class").contains("Image")
            && ir.width() >= 32
            && ir.height() >= 32
            && nr.disjoint(ir)
            && name["editable"] == false
            && price["editable"] == false
        {
            found.push(Card {
                row: r,
                name: name.clone(),
                image: image.clone(),
                price: price.clone(),
            });
        }
    }
    need(found.len() <= 32, "delivery actual merchant row bound")?;
    found.sort_by_key(|c| c.row);
    Ok(found)
}
#[derive(Clone, Debug)]
struct Patch {
    rgb: Vec<u8>,
    sha256: String,
}
fn patch(
    rgb: &[u8],
    width: usize,
    height: usize,
    window: Rect,
    area: Rect,
) -> Result<Patch, String> {
    need(
        window.contains(area)
            && width == window.width()
            && height == window.height()
            && width.checked_mul(height).and_then(|n| n.checked_mul(3)) == Some(rgb.len())
            && area.width() >= 12
            && area.height() >= 10,
        "delivery crop differs from decoded scoped window",
    )?;
    let mut out = Vec::with_capacity(768);
    for y in 0..16 {
        for x in 0..16 {
            let sx = (area.0[0] - window.0[0]) as usize + (2 * x + 1) * area.width() / 32;
            let sy = (area.0[1] - window.0[1]) as usize + (2 * y + 1) * area.height() / 32;
            out.extend_from_slice(&rgb[3 * (sy * width + sx)..3 * (sy * width + sx) + 3]);
        }
    }
    let lo = *out.iter().min().ok_or("delivery crop empty")?;
    let hi = *out.iter().max().unwrap();
    need(
        hi - lo >= 48
            && out
                .chunks_exact(3)
                .filter(|p| p.iter().any(|v| *v < 220))
                .count()
                >= 8
            && out.chunks_exact(3).any(|p| p.iter().any(|v| *v < 160)),
        "delivery rendered crop is blank, pale or only a placeholder",
    )?;
    Ok(Patch {
        sha256: digest(&out),
        rgb: out,
    })
}
fn different(a: &Patch, b: &Patch) -> bool {
    a.rgb.len() == 768
        && b.rgb.len() == 768
        && a.sha256 != b.sha256
        && a.rgb
            .iter()
            .zip(&b.rgb)
            .filter(|(a, b)| a.abs_diff(**b) >= 24)
            .count()
            >= 48
}
fn restored(a: &Patch, b: &Patch) -> bool {
    a.rgb.len() == 768
        && b.rgb.len() == 768
        && a.rgb
            .iter()
            .zip(&b.rgb)
            .filter(|(a, b)| a.abs_diff(**b) >= 24)
            .count()
            <= 16
        && a.rgb
            .iter()
            .zip(&b.rgb)
            .map(|(a, b)| u64::from(a.abs_diff(*b)))
            .sum::<u64>()
            <= 768 * 6
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
enum Operation {
    Dump,
    Forward,
    Backward,
}
impl Operation {
    fn requests(self) -> u32 {
        if self == Self::Dump { 1 } else { 2 }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Dump => "dump",
            Self::Forward => "scroll-forward",
            Self::Backward => "scroll-backward",
        }
    }
}
struct Step {
    op: Operation,
    reply: NativeUiReply,
    target: Option<(usize, Value)>,
}
struct Frame {
    before: usize,
    after: usize,
    pixels: RetainedScopedWindowPixels,
    patches: BTreeMap<Rect, Patch>,
    window: Rect,
}
struct Trace {
    steps: Vec<Step>,
    frames: Vec<Frame>,
    retained_bytes: usize,
}
fn scroll_receipt(body: &Value, target: &Value, op: Operation) -> Result<(), String> {
    need(
        matches!(op, Operation::Forward | Operation::Backward)
            && body["ok"] == true
            && body["performed"] == op.name()
            && same_node(&body["target"], target),
        "delivery scroll did not acknowledge its exact observed source feed",
    )
}
impl Trace {
    fn new() -> Self {
        Self {
            steps: vec![],
            frames: vec![],
            retained_bytes: 0,
        }
    }
    fn requests(&self) -> u32 {
        self.steps.iter().map(|s| s.op.requests()).sum()
    }
    fn actions(&self) -> u32 {
        self.steps
            .iter()
            .filter(|s| s.op != Operation::Dump)
            .count() as u32
    }
    fn counts(&self) -> (u32, u32) {
        (
            self.requests() * 3 + self.frames.len() as u32 * 7,
            self.actions(),
        )
    }
    fn reserve(&self, n: u32, action: bool, end: Instant) -> Result<(), String> {
        before(end)?;
        need(
            self.requests() + n <= REQUESTS
                && self.actions() + u32::from(action) <= max_extra_actions(),
            "delivery original request or scroll bound exhausted",
        )
    }
    fn add(&mut self, s: Step) -> Result<usize, String> {
        self.retained_bytes = self
            .retained_bytes
            .checked_add(
                serde_json::to_vec(s.reply.body())
                    .map_err(|e| e.to_string())?
                    .len(),
            )
            .ok_or("delivery reply-byte overflow")?;
        need(
            self.retained_bytes <= REPLY_BYTES,
            "delivery retained reply bound",
        )?;
        let n = self.steps.len();
        self.steps.push(s);
        Ok(n)
    }
    fn body(&self, n: usize) -> Result<&Value, String> {
        self.steps
            .get(n)
            .map(|s| s.reply.body())
            .ok_or_else(|| "delivery reply index absent".into())
    }
    fn dump(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        end: Instant,
    ) -> Result<usize, String> {
        self.reserve(1, false, end)?;
        let reply = s.dump(i)?;
        home(reply.body())?;
        self.add(Step {
            op: Operation::Dump,
            reply,
            target: None,
        })
    }
    fn scroll(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        origin: usize,
        op: Operation,
        end: Instant,
    ) -> Result<usize, String> {
        self.reserve(2, true, end)?;
        need(
            origin.checked_add(1) == Some(self.steps.len())
                && self
                    .steps
                    .get(origin)
                    .is_some_and(|x| x.op == Operation::Dump),
            "delivery scroll has no immediately observed dump",
        )?;
        let body = self.body(origin)?;
        let h = home(body)?;
        let target = one(body, FEED, Some(h.root))?.clone();
        let selector = NativeUiSelector::resource_id(FEED)
            .map_err(|e| e.to_string())?
            .enabled()
            .requiring_scrollable();
        let reply = match op {
            Operation::Forward => s.scroll_forward(i, selector)?,
            Operation::Backward => s.scroll_backward(i, selector)?,
            Operation::Dump => {
                return Err("delivery only source-list scroll actions are permitted".into());
            }
        };
        // Any uncertain/failed action returns immediately. It is never retried.
        scroll_receipt(reply.body(), &target, op)?;
        self.add(Step {
            op,
            reply,
            target: Some((origin, target)),
        })
    }
    fn frame(
        &mut self,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        end: Instant,
    ) -> Result<usize, String> {
        need(
            self.frames.len() < CAPTURES,
            "delivery scoped capture bound",
        )?;
        self.reserve(2, false, end)?;
        let a = self.dump(s, i, end)?;
        let p = s.scoped_window_pixels(i)?;
        let z = self.dump(s, i, end)?;
        let b = self.body(a)?;
        let e = self.body(z)?;
        let h = home(b)?;
        let after = home(e)?;
        need(
            h.window_id == after.window_id
                && h.window == after.window
                && h.root == after.root
                && h.feed == after.feed,
            "delivery homepage changed while actual pixels were captured",
        )?;
        let cmp = p.comparison()?;
        let r = &cmp["window"]["bounds"];
        need(
            h.window
                == Rect([
                    r["left"].as_i64().ok_or("delivery pixel left")?,
                    r["top"].as_i64().ok_or("delivery pixel top")?,
                    r["right"].as_i64().ok_or("delivery pixel right")?,
                    r["bottom"].as_i64().ok_or("delivery pixel bottom")?,
                ]),
            "delivery actual scoped pixel window differs",
        )?;
        let mut patches = BTreeMap::new();
        patches.insert(
            h.feed,
            patch(
                p.rgb(),
                p.width() as usize,
                p.height() as usize,
                h.window,
                h.feed,
            )?,
        );
        for n in nodes(b)?.iter().filter(|n| usable(n, b)) {
            if ![SEARCH, NAME, IMAGE, PRICE].contains(&text(n, "resource-id")) {
                continue;
            }
            if nodes(e)?.iter().any(|v| same_node(n, v)) {
                let r = Rect::parse(&n["bounds_array"])?;
                if let Ok(v) = patch(
                    p.rgb(),
                    p.width() as usize,
                    p.height() as usize,
                    h.window,
                    r,
                ) {
                    patches.insert(r, v);
                }
            }
        }
        need(patches.len() <= 128, "delivery actual stable patch bound")?;
        let n = self.frames.len();
        self.frames.push(Frame {
            before: a,
            after: z,
            pixels: p.into_retained()?,
            patches,
            window: h.window,
        });
        Ok(n)
    }
    fn frame_body(&self, n: usize) -> Result<&Value, String> {
        self.body(
            self.frames
                .get(n)
                .ok_or("delivery frame index absent")?
                .before,
        )
    }
    fn rendered(&self, n: usize, node: &Value) -> Result<&Patch, String> {
        let f = self.frames.get(n).ok_or("delivery frame missing")?;
        need(
            nodes(self.body(f.before)?)?
                .iter()
                .any(|v| same_node(v, node))
                && nodes(self.body(f.after)?)?
                    .iter()
                    .any(|v| same_node(v, node)),
            "delivery semantic node changed around actual pixels",
        )?;
        f.patches
            .get(&Rect::parse(&node["bounds_array"])?)
            .ok_or_else(|| "delivery actual node lacks a decoded rendered patch".into())
    }
    fn guard(&self, t: &NativeUiTranscript) -> Result<(), String> {
        require_application(t.engine().application())?;
        need(
            self.requests() <= REQUESTS
                && self.frames.len() == CAPTURES
                && self.actions() <= max_extra_actions()
                && self.retained_bytes <= REPLY_BYTES,
            "delivery retained bounded sequence changed",
        )?;
        for (idx, s) in self.steps.iter().enumerate() {
            need(
                s.reply.body()["ok"] == true,
                "delivery retained request failed",
            )?;
            if let Some((origin, node)) = &s.target {
                need(
                    origin.checked_add(1) == Some(idx)
                        && self.steps[*origin].op == Operation::Dump
                        && nodes(self.body(*origin)?)?.iter().any(|v| v == node)
                        && usable(node, self.body(*origin)?)
                        && text(node, "resource-id") == FEED
                        && node["scrollable"] == true,
                    "delivery lost exact live source feed choice",
                )?;
                scroll_receipt(s.reply.body(), node, s.op)?;
            } else {
                need(
                    s.op == Operation::Dump,
                    "delivery action lacks source target",
                )?;
                home(s.reply.body())?;
            }
        }
        for f in &self.frames {
            f.pixels.require_transcript(t)?;
            need(
                f.before < f.after
                    && self.steps[f.before].op == Operation::Dump
                    && self.steps[f.after].op == Operation::Dump
                    && f.window == home(self.body(f.before)?)?.window
                    && f.patches
                        .values()
                        .all(|p| p.rgb.len() == 768 && digest(&p.rgb) == p.sha256),
                "delivery retained scoped pixel evidence changed",
            )?;
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct MerchantProof {
    title: String,
    minimum_price: String,
    row: Rect,
    title_bounds: Rect,
    image_bounds: Rect,
    price_bounds: Rect,
    title_pixels: String,
    image_pixels: String,
    price_pixels: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct HomeProof {
    window_id: i64,
    feed: Rect,
    forward_actions: Vec<usize>,
    backward_actions: Vec<usize>,
    merchants: Vec<MerchantProof>,
    initial_feed_pixels: String,
    loaded_feed_pixels: String,
    restored_feed_pixels: String,
}
fn sequence(
    first: (usize, usize),
    middle: (usize, usize),
    last: (usize, usize),
    operations: &[(usize, Operation)],
    step_count: usize,
) -> Result<(Vec<usize>, Vec<usize>), String> {
    let f: Vec<_> = operations
        .iter()
        .filter(|(_, o)| *o == Operation::Forward)
        .map(|(n, _)| *n)
        .collect();
    let b: Vec<_> = operations
        .iter()
        .filter(|(_, o)| *o == Operation::Backward)
        .map(|(n, _)| *n)
        .collect();
    need(
        first.0 == 0
            && first.0 < first.1
            && first.1 < middle.0
            && middle.0 < middle.1
            && middle.1 < last.0
            && last.0 < last.1
            && last.1 + 1 == step_count
            && (1..=SCROLLS_EACH_WAY).contains(&f.len())
            && f.len() == b.len()
            && f.iter().all(|n| first.1 < *n && *n < middle.0)
            && b.iter().all(|n| middle.1 < *n && *n < last.0)
            && operations
                .iter()
                .filter(|(_, o)| *o != Operation::Dump)
                .count()
                == f.len() + b.len(),
        "delivery needs separately captured start, changed loaded feed and ordered actual return",
    )?;
    Ok((f, b))
}
fn prove(trace: &Trace) -> Result<HomeProof, String> {
    need(
        trace.frames.len() == 3,
        "delivery requires three actual captures",
    )?;
    let a = &trace.frames[0];
    let m = &trace.frames[1];
    let z = &trace.frames[2];
    let (f, b) = sequence(
        (a.before, a.after),
        (m.before, m.after),
        (z.before, z.after),
        &trace
            .steps
            .iter()
            .enumerate()
            .map(|(n, s)| (n, s.op))
            .collect::<Vec<_>>(),
        trace.steps.len(),
    )?;
    let h = home(trace.frame_body(0)?)?;
    let mid = home(trace.frame_body(1)?)?;
    let last = home(trace.frame_body(2)?)?;
    need(
        h.window_id == mid.window_id
            && h.window_id == last.window_id
            && h.window == mid.window
            && h.window == last.window
            && h.root == mid.root
            && h.root == last.root
            && h.feed == mid.feed
            && h.feed == last.feed,
        "delivery exited, changed window or lost the same source home",
    )?;
    let sa = search(trace.frame_body(0)?, &h)?;
    let sz = search(trace.frame_body(2)?, &last)?;
    need(
        same_node(&sa, &sz),
        "delivery did not return to its original unedited home search control",
    )?;
    trace.rendered(0, &sa)?;
    trace.rendered(2, &sz)?;
    let pa = a
        .patches
        .get(&h.feed)
        .ok_or("delivery start feed pixels missing")?;
    let pm = m
        .patches
        .get(&h.feed)
        .ok_or("delivery loaded feed pixels missing")?;
    let pz = z
        .patches
        .get(&h.feed)
        .ok_or("delivery return feed pixels missing")?;
    need(
        different(pa, pm) && different(pm, pz) && restored(pa, pz),
        "delivery repeated screenshots, unchanged scroll or unrestored home cannot pass",
    )?;
    let mut merchants = vec![];
    for c in cards(trace.frame_body(1)?)? {
        let (Ok(name), Ok(image), Ok(price)) = (
            trace.rendered(1, &c.name),
            trace.rendered(1, &c.image),
            trace.rendered(1, &c.price),
        ) else {
            continue;
        };
        if merchants
            .iter()
            .any(|p: &MerchantProof| !p.row.disjoint(c.row) || p.title == text(&c.name, "text"))
        {
            continue;
        }
        if let Some(previous) = merchants.first() {
            let old = m
                .patches
                .get(&previous.image_bounds)
                .ok_or("delivery prior image missing")?;
            if !different(old, image) {
                continue;
            }
        }
        merchants.push(MerchantProof {
            title: text(&c.name, "text").into(),
            minimum_price: text(&c.price, "text").into(),
            row: c.row,
            title_bounds: Rect::parse(&c.name["bounds_array"])?,
            image_bounds: Rect::parse(&c.image["bounds_array"])?,
            price_bounds: Rect::parse(&c.price["bounds_array"])?,
            title_pixels: name.sha256.clone(),
            image_pixels: image.sha256.clone(),
            price_pixels: price.sha256.clone(),
        });
        if merchants.len() == 2 {
            break;
        }
    }
    need(
        merchants.len() == 2,
        "delivery needs two distinct actual loaded merchant rows and decoded images",
    )?;
    Ok(HomeProof {
        window_id: h.window_id,
        feed: h.feed,
        forward_actions: f,
        backward_actions: b,
        merchants,
        initial_feed_pixels: pa.sha256.clone(),
        loaded_feed_pixels: pm.sha256.clone(),
        restored_feed_pixels: pz.sha256.clone(),
    })
}
pub(super) struct DeliveryStartExecution {
    trace: Trace,
    proof: HomeProof,
}
impl DeliveryStartExecution {
    pub(super) fn counts(&self) -> (u32, u32) {
        self.trace.counts()
    }
    pub(super) fn completed_gates(&self) -> Vec<&'static str> {
        vec!["delivery.start"]
    }
    pub(super) fn guard_immutable(&self, t: &NativeUiTranscript) -> Result<(), String> {
        self.trace.guard(t)?;
        need(
            prove(&self.trace)? == self.proof,
            "delivery actual home proof changed",
        )
    }
    pub(super) fn comparison(&self) -> Result<Value, String> {
        need(
            prove(&self.trace)? == self.proof,
            "delivery comparison lost actual retained home",
        )?;
        Ok(
            json!({"schema":"droidloom.native-delivery-home-execution.v1",
            "package":PACKAGE,"version_code":VERSION_CODE,"original_apk_bytes":APK_BYTES,
            "original_apk_sha256":APK_SHA256,"source_resources_export_sha256":RESOURCE_EXPORT_SHA256,
            "source_home_export_sha256":HOME_EXPORT_SHA256,"source_card_exports_sha256":CARD_EXPORT_SHA256,
            "proof":self.proof,"commands":self.counts().0,"scroll_actions":self.counts().1,
            "captures":self.trace.frames.iter().map(|f|f.pixels.comparison()).collect::<Result<Vec<_>,_>>()?,
            "input_edited":false,"search_submitted":false,"merchant_opened":false,"order_or_account_action":false,
            "upgrade_signature_continuity_inferred":false,"uninspected_user_data_unchanged_inferred":false,
            "runtime_qualified":false,"production_ready":false,"comparison_only":true}),
        )
    }
}
pub(super) fn run(
    s: &mut NativeUiSession<'_, '_>,
    i: &mut NativeApplicationInspector,
    package: &str,
    end: Instant,
) -> Result<DeliveryStartExecution, String> {
    need(
        supports(package),
        "delivery executor is fixed to the selected official package",
    )?;
    let mut trace = Trace::new();
    trace.frame(s, i, end)?;
    search(trace.frame_body(0)?, &home(trace.frame_body(0)?)?)?;
    let mut origin = trace.frames[0].after;
    let mut forward = 0;
    // A successful scroll may expose more rows. Failed/unknown scrolls never
    // retry. The three-iteration bound only advances distinct successful actions.
    for _ in 0..SCROLLS_EACH_WAY {
        trace.scroll(s, i, origin, Operation::Forward, end)?;
        origin = trace.dump(s, i, end)?;
        forward += 1;
        if cards(trace.body(origin)?)?.len() >= 2 {
            break;
        }
    }
    need(
        cards(trace.body(origin)?)?.len() >= 2,
        "delivery loaded home merchants absent within source scroll bound",
    )?;
    trace.frame(s, i, end)?;
    origin = trace.frames[1].after;
    for _ in 0..forward {
        trace.scroll(s, i, origin, Operation::Backward, end)?;
        origin = trace.dump(s, i, end)?;
    }
    trace.frame(s, i, end)?;
    before(end)?;
    let proof = prove(&trace)?;
    Ok(DeliveryStartExecution { trace, proof })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn node(id: &str, rect: [i64; 4], label: &str, class: &str) -> Value {
        json!({"resource-id":id,"text":label,"content-desc":"","class":class,"package":PACKAGE,
            "window_id":7,"bounds_array":rect,"visible":true,"enabled":true,"password":false,
            "editable":false,"clickable":false,"scrollable":false,"source":"native_accessibility"})
    }
    fn sample() -> Value {
        let mut feed = node(
            FEED,
            [0, 100, 600, 900],
            "",
            "androidx.recyclerview.widget.RecyclerView",
        );
        feed["scrollable"] = json!(true);
        let mut icon = node(SEARCH, [20, 30, 60, 70], "", "android.widget.ImageView");
        icon["content-desc"] = json!("搜索框");
        let mut v = vec![
            node(HOME, [0, 0, 600, 900], "", "android.view.ViewGroup"),
            feed,
            icon,
        ];
        for (idx, title) in ["公开商家甲", "公开商家乙"].iter().enumerate() {
            let y = 200 + idx as i64 * 220;
            v.extend([
                node(
                    CARD,
                    [10, y, 590, y + 180],
                    "",
                    "android.widget.LinearLayout",
                ),
                node(
                    NAME,
                    [150, y + 10, 500, y + 45],
                    title,
                    "android.widget.TextView",
                ),
                node(
                    IMAGE,
                    [20, y + 10, 120, y + 110],
                    "",
                    "android.widget.ImageView",
                ),
                node(
                    PRICE,
                    [150, y + 60, 350, y + 90],
                    "起送 ¥20",
                    "android.widget.TextView",
                ),
            ]);
        }
        json!({"ok":true,"window_context":{"root":{"package":PACKAGE},"selected_window":{
            "root":{"package":PACKAGE},"focused":true,"display_id":0,"window_id":7,
            "bounds":[0,0,600,900]},"snapshot_complete":true,"truncated":false,"null_child_count":0},"nodes":v})
    }

    #[test]
    fn only_the_complete_current_official_pm_identity_can_use_these_static_controls() {
        use droidloom_supervisor::control::application_probe::{InstalledApk, RuntimeEpoch};
        let a = ApplicationInspection {
            package: PACKAGE.into(),
            user: 0,
            uid: 10147,
            version_code: VERSION_CODE,
            epoch: RuntimeEpoch {
                boot_id: "parser-only".into(),
                cell_host_pid: 10,
                framework_host_pid: 11,
                framework_start_ticks: 12,
            },
            apks: vec![InstalledApk {
                name: "base.apk".into(),
                path: "/data/app/parser-only/base.apk".into(),
                bytes: APK_BYTES,
                sha256: APK_SHA256.into(),
            }],
        };
        require_application(&a).unwrap();
        let mut bad = a.clone();
        bad.version_code = 800_830_002;
        assert!(require_application(&bad).is_err());
        let mut bad = a.clone();
        bad.apks[0].sha256 = "0".repeat(64);
        assert!(require_application(&bad).is_err());
        let mut bad = a.clone();
        bad.apks[0].bytes -= 1;
        assert!(require_application(&bad).is_err());
        let mut bad = a.clone();
        bad.apks.push(a.apks[0].clone());
        assert!(require_application(&bad).is_err());
        let mut bad = a.clone();
        bad.user = 1;
        assert!(require_application(&bad).is_err());
        let mut bad = a.clone();
        bad.uid = 1000;
        assert!(require_application(&bad).is_err());
    }
    #[test]
    fn loaded_cards_are_source_rows_inside_the_actual_home_feed() {
        let v = sample();
        assert_eq!(cards(&v).unwrap().len(), 2);
        let mut bad = v.clone();
        bad["nodes"][0]["resource-id"] = json!("other:id/home");
        assert!(home(&bad).is_err());
        let mut bad = v.clone();
        bad["nodes"][3]["bounds_array"] = json!([10, 0, 590, 80]);
        assert_eq!(cards(&bad).unwrap().len(), 1);
        let mut bad = v.clone();
        bad["nodes"][5]["bounds_array"] = json!([20, 700, 120, 800]);
        assert_eq!(cards(&bad).unwrap().len(), 1);
        let mut bad = v.clone();
        let duplicate = bad["nodes"][4].clone();
        bad["nodes"].as_array_mut().unwrap().push(duplicate);
        assert_eq!(cards(&bad).unwrap().len(), 1);
    }
    #[test]
    fn empty_skeleton_cross_window_and_password_nodes_cannot_supply_home() {
        let v = sample();
        for id in [
            "vs_empty_view",
            "sv_empty_view",
            "fault_tip_view_stub",
            "wm_page_home_mask_layer",
        ] {
            let mut bad = v.clone();
            bad["nodes"].as_array_mut().unwrap().push(node(
                &format!("{PACKAGE}:id/{id}"),
                [0, 100, 600, 900],
                "",
                "android.view.View",
            ));
            assert!(home(&bad).is_err());
        }
        let mut bad = v.clone();
        bad["nodes"][3]["class"] = json!("com.sankuai.waimai.skeleton.WMSkeleton");
        assert!(home(&bad).is_err());
        let mut bad = v.clone();
        bad["window_context"]["truncated"] = json!(true);
        assert!(home(&bad).is_err());
        let mut bad = v.clone();
        bad["nodes"][1]["window_id"] = json!(8);
        assert!(home(&bad).is_err());
        let mut bad = v.clone();
        bad["nodes"][4]["password"] = json!(true);
        assert_eq!(cards(&bad).unwrap().len(), 1);
    }
    #[test]
    fn homepage_scroll_is_unique_and_an_ack_for_another_target_or_action_fails() {
        let v = sample();
        let target = one(&v, FEED, None).unwrap();
        let mut reply = json!({"ok":true,"performed":"scroll-forward","target":target});
        scroll_receipt(&reply, target, Operation::Forward).unwrap();
        reply["target"]["resource-id"] = json!(CARD);
        assert!(scroll_receipt(&reply, target, Operation::Forward).is_err());
        reply = json!({"ok":true,"performed":"click","target":target});
        assert!(scroll_receipt(&reply, target, Operation::Forward).is_err());
        reply = json!({"ok":false,"performed":"scroll-forward","target":target});
        assert!(scroll_receipt(&reply, target, Operation::Forward).is_err());
        let mut bad = v.clone();
        bad["nodes"].as_array_mut().unwrap().push(target.clone());
        assert!(home(&bad).is_err());
    }
    #[test]
    fn merchant_and_price_placeholders_are_not_loaded_results() {
        assert!(merchant_name("公开门店（测试区域）"));
        assert!(price_text("起送 ¥0"));
        for s in ["加载中", "暂无商家", "请先登录", "定位中", "门店…", ""] {
            assert!(!merchant_name(s));
        }
        for s in ["暂无价格", "--", "起送"] {
            assert!(!price_text(s));
        }
    }
    fn patterned(invert: bool) -> Vec<u8> {
        let mut out = vec![];
        for y in 0..64 {
            for x in 0..64 {
                let q = ((x / 8 + y / 8) % 2 == 0) ^ invert;
                out.extend_from_slice(if q { &[12, 40, 70] } else { &[245, 230, 210] });
            }
        }
        out
    }
    #[test]
    fn decoded_pixel_evidence_rejects_repeated_frames_and_blank_images() {
        let r = Rect([0, 0, 64, 64]);
        let a = patch(&patterned(false), 64, 64, r, r).unwrap();
        let b = patch(&patterned(true), 64, 64, r, r).unwrap();
        assert!(different(&a, &b));
        assert!(different(&b, &a));
        assert!(restored(&a, &a));
        assert!(!different(&a, &a));
        assert!(!restored(&a, &b));
        assert!(patch(&vec![255; 64 * 64 * 3], 64, 64, r, r).is_err());
        assert!(patch(&patterned(false), 64, 64, r, Rect([0, 0, 65, 64])).is_err());
    }
    #[test]
    fn independent_frame_indices_and_bounded_actual_roundtrip_are_mandatory() {
        let ops = vec![
            (0, Operation::Dump),
            (1, Operation::Dump),
            (2, Operation::Forward),
            (3, Operation::Dump),
            (4, Operation::Dump),
            (5, Operation::Dump),
            (6, Operation::Backward),
            (7, Operation::Dump),
            (8, Operation::Dump),
            (9, Operation::Dump),
        ];
        assert_eq!(
            sequence((0, 1), (4, 5), (8, 9), &ops, 10).unwrap(),
            (vec![2], vec![6])
        );
        assert!(sequence((0, 1), (0, 1), (8, 9), &ops, 10).is_err());
        assert!(sequence((0, 1), (4, 5), (8, 9), &ops[..6], 10).is_err());
        let mut bad = ops.clone();
        bad[6].1 = Operation::Forward;
        assert!(sequence((0, 1), (4, 5), (8, 9), &bad, 10).is_err());
    }
    #[test]
    fn request_capture_and_scroll_limits_cover_the_full_three_step_search_and_return() {
        // Initial capture + three (scroll/readback + dump), loaded capture,
        // three inverse (scroll/readback + dump), final capture.
        assert_eq!(
            2 + SCROLLS_EACH_WAY as u32 * 3 + 2 + SCROLLS_EACH_WAY as u32 * 3 + 2,
            REQUESTS
        );
        assert_eq!(additional_window_seconds(), 2910);
        assert_eq!(max_extra_ui_commands(), 93);
        assert_eq!(max_extra_actions(), 6);
        assert_eq!(capture_count_bound(), 3);
        assert!(supports(PACKAGE));
        assert!(!supports("tv.danmaku.bili"));
    }
}
