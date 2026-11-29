//! Readonly, bounded preimages for Toutiao navigation. A complete native tree
//! is not itself a complete history: the actual All scope, list endpoints,
//! overlapping pages, decoded pixels and return to the original top are required.
//! No clear, bookmark, login, logout or preference-toggle operation exists here.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

// At most four actual forward/reverse pairs are shared across the three
// surfaces. A short history leaves room for a longer settings page. The
// observer always reserves and performs the reverse half before admitting
// completeness; a remaining forward endpoint is pending, never empty.
const MAX_SCROLL_PAIRS: usize = 4;
const MAX_PAGES: usize = MAX_SCROLL_PAIRS + 1;
const MAX_RECORDS: usize = 64;
const FORWARD: i64 = 0x1000;
const BACKWARD: i64 = 0x2000;
const SETTINGS_SCROLL: &str = "kc4";
const SWITCHES: &[&str] = &[
    "i7h", "kfk", "qb1", "jtc", "sm", "bfs", "iac", "aif", "es5", "bh6", "c3s", "nvn", "d8r",
    "pwa", "qdn", "omg", "k0i", "gem", "kxb", "lj0",
];
const VALUE_IDS: &[&str] = &["mmc", "w5", "lbn", "kvm"];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Page {
    History,
    Bookmarks,
    Settings,
}
const PAGES: [Page; 3] = [Page::History, Page::Bookmarks, Page::Settings];
impl Page {
    fn labels(self) -> &'static [&'static str] {
        match self {
            Self::History => &["浏览历史", "历史记录", "历史"],
            Self::Bookmarks => &["我的收藏", "收藏"],
            Self::Settings => &["设置"],
        }
    }
    fn empty_labels(self) -> &'static [&'static str] {
        match self {
            Self::History => &["暂无记录"],
            Self::Bookmarks => &["暂无收藏", "暂无收藏内容"],
            Self::Settings => &[],
        }
    }
}
fn resource(n: &Value, id: &str) -> bool {
    text(n, "resource-id") == format!("{PACKAGE}:id/{id}")
}
pub(super) fn structural(n: &Value) -> bool {
    resource(n, SETTINGS_SCROLL)
        || resource(n, "i8z")
        || resource(n, "lbo")
        || resource(n, "kvh")
        || list_class(n, Page::History)
        || SWITCHES.iter().chain(VALUE_IDS).any(|id| resource(n, id))
}
fn readonly(n: &Value) -> bool {
    n["editable"] == false && n["password"] == false
}
// A disabled but visible setting still has a real observed value. This is
// only for readonly pixel/semantic observations; choose()/perform() continue
// to require the original enabled, usable target for every input action.
pub(super) fn observed(n: &Value) -> bool {
    n["package"] == PACKAGE
        && n["visible"] == true
        && n["enabled"].is_boolean()
        && readonly(n)
        && n["source"] == "native_accessibility"
        && Rect::parse(&n["bounds_array"]).is_ok()
}
fn direction(n: &Value, action: i64) -> bool {
    n["supported_actions"]
        .as_array()
        .is_some_and(|actions| actions.iter().any(|a| a.as_i64() == Some(action)))
}
fn stable_node(a: &Value, b: &Value) -> bool {
    same_node(a, b)
        && ["checked", "selected", "scrollable", "supported_actions"]
            .iter()
            .all(|key| a[*key] == b[*key])
}
fn rendered(trace: &Trace, frame: usize, n: &Value) -> bool {
    trace.rendered(frame, n)
        && trace.frames.get(frame).is_some_and(|f| {
            trace
                .body(f.before)
                .and_then(nodes)
                .is_ok_and(|ns| ns.iter().any(|before| stable_node(before, n)))
        })
}
// Original czz.xml binds this exact switch to the public search page;
// coy.xml describes its normal semantics: enabled searches are not retained
// in search history. Neither absence nor an unchecked value grants this path.
// The source never toggles the setting or clears an existing query history.
pub(super) fn private_search_mode(trace: &Trace, frame: usize) -> Result<bool, String> {
    let f = trace
        .frames
        .get(frame)
        .ok_or("search privacy frame is absent")?;
    let ns = nodes(trace.body(f.after)?)?;
    let switches = ns
        .iter()
        .filter(|n| observed(n) && resource(n, "i8z"))
        .collect::<Vec<_>>();
    Ok(switches.len() == 1
        && private_search_switch(switches[0])
        && rendered(trace, frame, switches[0])
        && ns.iter().any(|n| {
            usable(n) && readonly(n) && label(n, &["无痕搜索模式"]) && rendered(trace, frame, n)
        }))
}
fn private_search_switch(n: &Value) -> bool {
    resource(n, "i8z")
        && readonly(n)
        && text(n, "class").ends_with("TUISwitchButton")
        && n["checked"] == true
}
pub(super) struct PrivateSearchReopen {
    origin: usize,
    entry: usize,
    input: usize,
    back: usize,
    returned: usize,
}
impl PrivateSearchReopen {
    pub(super) fn guard(&self, trace: &Trace) -> Result<(), String> {
        let entry = one_control(
            trace,
            trace.frames[self.origin].after,
            Role::SearchEntry,
            None,
        )?
        .ok_or("reopened search has no actual original feed entry")?;
        action(trace, self.entry, entry, Operation::Click)?;
        action(
            trace,
            self.back,
            back_target(trace, self.input)?,
            Operation::Click,
        )?;
        need(
            trace.frames[self.origin].after < self.entry
                && self.entry < trace.frames[self.input].before
                && trace.frames[self.input].after < self.back
                && self.back < trace.frames[self.returned].before
                && query_visible(trace.body(trace.frames[self.input].after)?, "")?
                && private_search_mode(trace, self.input)?
                && stories(trace, self.origin, None)?.len() >= 2
                && stories(trace, self.returned, None)?.len() >= 2,
            "separate reopen lacks actual unchanged private search mode and original empty query",
        )
    }
}
pub(super) fn observe_private_search_reopen(
    trace: &mut Trace,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    origin: usize,
    end: Instant,
) -> Result<Option<PrivateSearchReopen>, String> {
    let Some(entry_target) =
        one_control(trace, trace.frames[origin].after, Role::SearchEntry, None)?
    else {
        return Ok(None);
    };
    let entry = trace.perform(s, i, entry_target, Operation::Click, None, end)?;
    let input = trace.frame(s, i, end)?;
    let unchanged = query_visible(trace.body(trace.frames[input].after)?, "")?
        && private_search_mode(trace, input)?;
    // Even an unavailable private-mode comparison returns through its actual
    // normal Back control. Existing query text is never overwritten here.
    let target = back_target(trace, input)?;
    let back = trace.perform(s, i, target, Operation::Click, None, end)?;
    let returned = trace.frame(s, i, end)?;
    if !unchanged {
        return Ok(None);
    }
    let result = PrivateSearchReopen {
        origin,
        entry,
        input,
        back,
        returned,
    };
    result.guard(trace)?;
    Ok(Some(result))
}
fn unique<'a>(
    ns: &'a [Value],
    predicate: impl Fn(&Value) -> bool,
    why: &str,
) -> Result<&'a Value, String> {
    let mut it = ns.iter().filter(|n| usable(n) && predicate(n));
    let found = it.next().ok_or_else(|| why.to_owned())?;
    need(it.next().is_none(), why)?;
    Ok(found)
}
fn label(n: &Value, labels: &[&str]) -> bool {
    labels.contains(&text(n, "text")) || labels.contains(&text(n, "content-desc"))
}
fn unsafe_surface(body: &Value) -> Result<bool, String> {
    Ok(nodes(body)?.iter().filter(|n| usable(n)).any(|n| {
        let s = format!("{} {}", text(n, "text"), text(n, "content-desc"));
        [
            "正在加载",
            "加载中",
            "网络异常",
            "网络错误",
            "暂无网络",
            "请稍后重试",
            "登录后查看",
            "登录查看",
            "验证码",
            "验证身份",
        ]
        .iter()
        .any(|x| s.contains(x))
            || n["password"] == true
    }))
}
fn target(trace: &Trace, frame: usize, labels: &[&str], bottom: bool) -> Result<Target, String> {
    let f = trace
        .frames
        .get(frame)
        .ok_or("news navigation frame is absent")?;
    let ns = nodes(trace.body(f.after)?)?;
    let n = unique(
        ns,
        |n| {
            let Ok(r) = Rect::parse(&n["bounds_array"]) else {
                return false;
            };
            readonly(n)
                && label(n, labels)
                && rendered(trace, frame, n)
                && f.window.contains(r)
                && if bottom {
                    r.0[1] >= f.window.0[1] + f.window.height() * 4 / 5
                } else {
                    r.0[1] < f.window.0[1] + f.window.height() * 4 / 5
                }
        },
        "one actual source-bounded readonly navigation control is required",
    )?;
    need(
        !SWITCHES.iter().any(|id| resource(n, id))
            && !text(n, "class").contains("Switch")
            && !text(n, "class").contains("CheckBox"),
        "navigation refuses a preference toggle",
    )?;
    let nr = Rect::parse(&n["bounds_array"])?;
    let mut cards = ns
        .iter()
        .filter(|p| usable(p) && readonly(p) && p["clickable"] == true)
        .filter_map(|p| Rect::parse(&p["bounds_array"]).ok())
        .filter(|r| r.contains(nr) && f.window.contains(*r) && r.height() <= f.window.height() / 4)
        .collect::<Vec<_>>();
    cards.sort_by_key(|r| r.area());
    cards.dedup();
    let card = cards
        .first()
        .copied()
        .ok_or("readonly control has no bounded actual clickable ancestor")?;
    choose(trace, f.after, Role::Navigation, n, Some(card))?
        .ok_or("readonly navigation control has no unique normal selector".into())
}
fn my_tab(trace: &Trace, frame: usize) -> Result<Target, String> {
    target(trace, frame, &["我的"], true)
}
fn home_tab(trace: &Trace, frame: usize) -> Result<Target, String> {
    target(trace, frame, &["首页", "头条"], true)
}
fn page_entry(trace: &Trace, frame: usize, page: Page) -> Result<Target, String> {
    target(trace, frame, page.labels(), false)
}
fn selected_tab(trace: &Trace, frame: usize, labels: &[&str]) -> Result<(), String> {
    let f = trace
        .frames
        .get(frame)
        .ok_or("navigation selected tab frame absent")?;
    let ns = nodes(trace.body(f.after)?)?;
    unique(
        ns,
        |n| {
            readonly(n)
                && label(n, labels)
                && n["selected"] == true
                && rendered(trace, frame, n)
                && Rect::parse(&n["bounds_array"]).is_ok_and(|r| {
                    f.window.contains(r) && r.0[1] >= f.window.0[1] + f.window.height() * 4 / 5
                })
        },
        "actual selected bottom tab differs",
    )?;
    Ok(())
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct Mine {
    account_header_sha256: String,
}
fn mine(trace: &Trace, frame: usize) -> Result<Mine, String> {
    let f = trace.frames.get(frame).ok_or("actual My frame absent")?;
    need(
        !unsafe_surface(trace.body(f.after)?)?,
        "My page is unavailable or authentication is obscuring it",
    )?;
    selected_tab(trace, frame, &["我的"])?;
    for page in PAGES {
        page_entry(trace, frame, page)?;
    }
    let mut header = Vec::new();
    for n in nodes(trace.body(f.after)?)?
        .iter()
        .filter(|n| usable(n) && readonly(n))
    {
        let r = Rect::parse(&n["bounds_array"])?;
        if f.window.contains(r)
            && r.0[3] <= f.window.0[1] + f.window.height() / 3
            && !text(n, "text").is_empty()
            && rendered(trace, frame, n)
            && !PAGES.iter().any(|page| label(n, page.labels()))
        {
            header.push((
                text(n, "resource-id"),
                text(n, "class"),
                text(n, "text"),
                text(n, "content-desc"),
            ));
        }
    }
    header.sort();
    header.dedup();
    need(
        !header.is_empty() && header.len() <= 32,
        "My account header has no positive bounded rendered comparison",
    )?;
    Ok(Mine {
        account_header_sha256: digest(&serde_json::to_vec(&header).map_err(|e| e.to_string())?),
    })
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct Record {
    title: String,
    publisher: String,
    thumbnail_sha256: String,
}
impl Record {
    fn key(&self) -> String {
        digest(format!("{}\0{}", norm(&self.title), norm(&self.publisher)).as_bytes())
    }
    fn same_identity(&self, story: &Story) -> bool {
        same_title(&self.title, &story.title) && norm(&self.publisher) == norm(&story.publisher)
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct Facts {
    account: Mine,
    history: Vec<Record>,
    bookmarks: Vec<Record>,
    preferences: BTreeMap<String, String>,
}
fn preserved_home_policy(preferences: &BTreeMap<String, String>) -> bool {
    let observed = |id: &str| {
        preferences
            .get(&format!("{PACKAGE}:id/{id}"))
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .filter(|v| v.as_array().is_some_and(|a| a.len() == 5))
    };
    // d1i.xml binds lbn to Default page and bh6 to Back obtains new news.
    // This concrete route handles an actually stated Home/Headlines default.
    // Other values, hidden controls and inferred defaults stay pending. bh6 is
    // compared only as a retained preference: the actual toolbar Back clicks
    // do not claim to exercise an Android Back-key refresh branch.
    let Some(default_page) = observed("lbn") else {
        return false;
    };
    let Some(back_refresh) = observed("bh6") else {
        return false;
    };
    ["首页", "头条"].contains(&default_page[1].as_str().unwrap_or(""))
        && back_refresh[0]
            .as_str()
            .is_some_and(|c| c.contains("Switch"))
        && back_refresh[3].is_boolean()
}
struct Slice {
    frame: usize,
    container: Value,
    area: Rect,
    forward: bool,
    backward: bool,
    records: Vec<Record>,
    preferences: BTreeMap<String, String>,
    preference_bounds: BTreeMap<String, Rect>,
    empty: bool,
    terminal: bool,
}
fn list_class(n: &Value, page: Page) -> bool {
    let c = text(n, "class");
    if page == Page::Settings {
        resource(n, SETTINGS_SCROLL) && c.ends_with("ScrollView")
    } else {
        c.ends_with("RecyclerView")
            || c == "android.widget.ListView"
            || c == "android.widget.ScrollView"
    }
}
fn all_scope(trace: &Trace, frame: usize) -> Result<(), String> {
    let f = trace.frames.get(frame).ok_or("All-scope frame absent")?;
    let ns = nodes(trace.body(f.after)?)?;
    unique(
        ns,
        |n| {
            readonly(n)
                && text(n, "text") == "全部"
                && n["selected"] == true
                && rendered(trace, frame, n)
        },
        "history/bookmarks require an actual selected All scope",
    )?;
    need(
        !ns.iter().any(|n| {
            usable(n)
                && n["selected"] == true
                && ["文章", "视频", "问答", "小视频"].contains(&text(n, "text"))
        }),
        "a filtered private list cannot stand in for the complete All inventory",
    )
}
fn slice(trace: &Trace, frame: usize, page: Page) -> Result<Slice, String> {
    let f = trace.frames.get(frame).ok_or("private list frame absent")?;
    let body = trace.body(f.after)?;
    need(
        !unsafe_surface(body)?,
        "private list is loading, offline or login-obscured",
    )?;
    let ns = nodes(body)?;
    unique(
        ns,
        |n| {
            readonly(n)
                && label(n, page.labels())
                && rendered(trace, frame, n)
                && Rect::parse(&n["bounds_array"])
                    .is_ok_and(|r| r.0[3] <= f.window.0[1] + f.window.height() / 4)
        },
        "actual source page title is absent or ambiguous",
    )?;
    let scroll = unique(
        ns,
        |n| {
            readonly(n)
                && list_class(n, page)
                && n["scrollable"].is_boolean()
                && rendered(trace, frame, n)
                && Rect::parse(&n["bounds_array"]).is_ok_and(|r| {
                    f.window.contains(r)
                        && r.height() >= f.window.height() / 2
                        && (r.0[2] - r.0[0]) * 4 >= (f.window.0[2] - f.window.0[0]) * 3
                })
        },
        "one actual native vertical content container is required",
    )?;
    let area = Rect::parse(&scroll["bounds_array"])?;
    let mut records = Vec::new();
    let mut preferences = BTreeMap::new();
    let mut preference_bounds = BTreeMap::new();
    let mut empty = false;
    let terminal;
    if page != Page::Settings {
        all_scope(trace, frame)?;
        let rows = stories(trace, frame, None)?
            .into_iter()
            .filter(|s| Rect::parse(&s.card["bounds_array"]).is_ok_and(|r| area.contains(r)))
            .collect::<Vec<_>>();
        for row in &rows {
            let pixels = f
                .patches
                .get(&row.image)
                .ok_or("private row decoded thumbnail absent")?;
            records.push(Record {
                title: row.title.clone(),
                publisher: row.publisher.clone(),
                thumbnail_sha256: pixels.sha256.clone(),
            });
        }
        let empties = ns
            .iter()
            .filter(|n| {
                usable(n)
                    && readonly(n)
                    && page.empty_labels().contains(&text(n, "text"))
                    && rendered(trace, frame, n)
                    && Rect::parse(&n["bounds_array"]).is_ok_and(|r| area.contains(r))
            })
            .count();
        need(empties <= 1, "private empty-state identity is ambiguous")?;
        empty = empties == 1;
        need(
            !(empty && !records.is_empty()),
            "empty label conflicts with actual private records",
        )?;
        // Every meaningful title in this complete viewport must be explained by
        // a real title/publisher/image card. A partial or unsupported row blocks.
        for n in ns
            .iter()
            .filter(|n| usable(n) && readonly(n) && title(text(n, "text")))
        {
            let r = Rect::parse(&n["bounds_array"])?;
            if area.contains(r)
                && !page.empty_labels().contains(&text(n, "text"))
                && text(n, "text") != "没有更多了"
            {
                need(
                    rows.iter().any(|row| {
                        Rect::parse(&row.card["bounds_array"]).is_ok_and(|card| card.contains(r))
                    }),
                    "private inventory contains an unaccounted or partial record",
                )?;
            }
        }
        terminal = empty
            || ns.iter().any(|n| {
                usable(n)
                    && readonly(n)
                    && text(n, "text") == "没有更多了"
                    && rendered(trace, frame, n)
                    && Rect::parse(&n["bounds_array"])
                        .is_ok_and(|r| area.contains(r) && r.0[1] >= area.0[1] + area.height() / 2)
            });
        need(
            empty || !records.is_empty(),
            "no positive private rows or actual empty state",
        )?;
    } else {
        for n in ns.iter().filter(|n| observed(n)) {
            let r = Rect::parse(&n["bounds_array"])?;
            if !area.contains(r) {
                continue;
            }
            let is_switch = SWITCHES.iter().any(|id| resource(n, id));
            let is_value = VALUE_IDS.iter().any(|id| resource(n, id));
            if resource(n, "lbn") {
                let labels = ns
                    .iter()
                    .filter(|m| {
                        observed(m)
                            && resource(m, "lbo")
                            && text(m, "text") == "默认页面"
                            && rendered(trace, frame, m)
                    })
                    .collect::<Vec<_>>();
                need(
                    labels.len() == 1,
                    "actual default-page value lacks its original row label",
                )?;
                let label_bounds = Rect::parse(&labels[0]["bounds_array"])?;
                let rows = ns
                    .iter()
                    .filter(|m| {
                        observed(m)
                            && resource(m, "kvh")
                            && Rect::parse(&m["bounds_array"])
                                .is_ok_and(|row| row.contains(r) && row.contains(label_bounds))
                    })
                    .count();
                need(
                    rows == 1 && r.0[1] < label_bounds.0[3] && label_bounds.0[1] < r.0[3],
                    "actual default-page value is detached from its original visible row",
                )?;
            }
            let has_label = !text(n, "text").is_empty() || !text(n, "content-desc").is_empty();
            if text(n, "class").contains("Switch") || text(n, "class").contains("CheckBox") {
                need(
                    is_switch,
                    "actual settings expose an unreviewed preference control",
                )?;
            }
            // Original d1i.xml binds c2z only to the numeric cache-size value
            // beside d17/Clear cache. Reading an article changes cached bytes;
            // this is not a preference, and the clear control is never selected.
            if resource(n, "c2z") {
                continue;
            }
            if is_switch || is_value || has_label {
                need(
                    rendered(trace, frame, n),
                    "actual preference lacks stable decoded pixels",
                )?;
                let id = text(n, "resource-id").to_owned();
                need(
                    id.starts_with(&format!("{PACKAGE}:id/")),
                    "actual settings contain an unbound meaningful field",
                )?;
                let value = serde_json::to_string(&(
                    text(n, "class"),
                    text(n, "text"),
                    text(n, "content-desc"),
                    &n["checked"],
                    &n["selected"],
                ))
                .map_err(|e| e.to_string())?;
                need(
                    preferences.insert(id.clone(), value).is_none(),
                    "duplicate actual preference id",
                )?;
                preference_bounds.insert(id, r);
            }
        }
        terminal = ns.iter().any(|n| {
            usable(n)
                && readonly(n)
                && ["关于头条", "用户反馈", "退出登录"].contains(&text(n, "text"))
                && rendered(trace, frame, n)
                && Rect::parse(&n["bounds_array"])
                    .is_ok_and(|r| area.contains(r) && r.0[1] >= area.0[1] + area.height() / 2)
        });
    }
    need(
        records.len() <= MAX_RECORDS,
        "private record bound exceeded",
    )?;
    Ok(Slice {
        frame,
        container: scroll.clone(),
        area,
        forward: direction(scroll, FORWARD),
        backward: direction(scroll, BACKWARD),
        records,
        preferences,
        preference_bounds,
        empty,
        terminal,
    })
}
fn ordered_overlap(before: &[Record], after: &[Record]) -> Option<usize> {
    (1..=before.len().min(after.len())).rev().find(|count| {
        before[before.len() - count..] == after[..*count]
            && after[*count..]
                .iter()
                .all(|r| !before.iter().any(|p| p.key() == r.key()))
    })
}
fn scan_facts(
    slices: &[Slice],
    page: Page,
) -> Result<(Vec<Record>, BTreeMap<String, String>), String> {
    need(
        !slices.is_empty()
            && slices.len() <= MAX_PAGES
            && !slices[0].backward
            && !slices.last().unwrap().forward
            && slices.last().unwrap().terminal,
        "private inventory lacks actual top, complete bottom or positive empty state",
    )?;
    let mut records: Vec<Record> = Vec::new();
    let mut preferences = BTreeMap::new();
    for (index, view) in slices.iter().enumerate() {
        let mut overlap = 0;
        if index > 0 {
            let prior = &slices[index - 1];
            need(
                prior.forward
                    && view.backward
                    && prior.area == view.area
                    && !prior.empty
                    && !view.empty,
                "private list endpoints/geometry changed",
            )?;
            if page == Page::Settings {
                need(
                    prior.preferences.iter().any(|(k, v)| {
                        view.preferences.get(k) == Some(v)
                            && prior
                                .preference_bounds
                                .get(k)
                                .zip(view.preference_bounds.get(k))
                                .is_some_and(|(a, b)| b.0[1] + 24 < a.0[1])
                    }),
                    "preference pages lack an actual moving stable overlap",
                )?;
            } else {
                overlap = ordered_overlap(&prior.records, &view.records).ok_or(
                    "private inventory pages lack contiguous ordered suffix/prefix overlap",
                )?;
            }
        }
        need(
            view.records.len() <= MAX_RECORDS
                && view
                    .records
                    .iter()
                    .map(Record::key)
                    .collect::<BTreeSet<_>>()
                    .len()
                    == view.records.len(),
            "private viewport has an excessive or ambiguous record inventory",
        )?;
        for record in view.records.iter().skip(overlap) {
            need(
                !records.iter().any(|r| r.key() == record.key()),
                "private inventory repeated an earlier identity outside its exact overlap",
            )?;
            records.push(record.clone());
        }
        for (key, value) in &view.preferences {
            if let Some(old) = preferences.insert(key.clone(), value.clone()) {
                need(
                    old == *value,
                    "preference changed while enumerating its own actual pages",
                )?;
            }
        }
    }
    need(
        records.len() <= MAX_RECORDS,
        "complete private record bound exceeded",
    )?;
    if page == Page::Settings {
        // Presence of a complete settings traversal does not turn hidden fields
        // into defaults. At least one real preference value must be observed.
        need(
            preferences.keys().any(|key| {
                SWITCHES
                    .iter()
                    .chain(VALUE_IDS)
                    .any(|id| key == &format!("{PACKAGE}:id/{id}"))
            }),
            "complete settings traversal exposed no actual preference value",
        )?;
    }
    Ok((records, preferences))
}
fn action(trace: &Trace, step: usize, target: Target, operation: Operation) -> Result<(), String> {
    let got = trace.steps.get(step).ok_or("navigation action absent")?;
    need(
        got.op == operation
            && got.written.is_none()
            && target.origin < step
            && got
                .target
                .as_ref()
                .is_some_and(|(origin, role, node, container)| {
                    *origin == target.origin
                        && *role == target.role
                        && node == &target.node
                        && *container == target.container
                }),
        "readonly navigation action detached from its actual selected control",
    )
}
fn scroll_target(trace: &Trace, view: &Slice, forward: bool) -> Result<Target, String> {
    need(
        if forward { view.forward } else { view.backward },
        "native container does not advertise the requested direction",
    )?;
    choose(
        trace,
        trace.frames[view.frame].after,
        Role::Scroll,
        &view.container,
        None,
    )?
    .ok_or("private native list has no unique normal scroll selector".into())
}
fn back_target(trace: &Trace, frame: usize) -> Result<Target, String> {
    one_control(trace, trace.frames[frame].after, Role::Back, None)?
        .ok_or("private page lacks one actual normal Back control".into())
}
fn same_top(a: &Slice, b: &Slice) -> bool {
    a.area == b.area
        && a.backward == b.backward
        && a.forward == b.forward
        && a.records == b.records
        && a.preferences == b.preferences
        && a.preference_bounds == b.preference_bounds
        && a.empty == b.empty
        && a.terminal == b.terminal
}
struct Scan {
    page: Page,
    mine_before: usize,
    opened: usize,
    frames: Vec<usize>,
    forward: Vec<usize>,
    backward: Vec<usize>,
    restored: Vec<usize>,
    back: usize,
    mine_after: usize,
}
impl Scan {
    fn guard(
        &self,
        trace: &Trace,
        account: &Mine,
    ) -> Result<(Vec<Record>, BTreeMap<String, String>), String> {
        need(
            mine(trace, self.mine_before)? == *account && mine(trace, self.mine_after)? == *account,
            "readonly private-page visit changed the actual My/account header",
        )?;
        action(
            trace,
            self.opened,
            page_entry(trace, self.mine_before, self.page)?,
            Operation::Click,
        )?;
        let views = self
            .frames
            .iter()
            .map(|f| slice(trace, *f, self.page))
            .collect::<Result<Vec<_>, _>>()?;
        let first = views.first().ok_or("private first page absent")?;
        need(
            trace.frames[self.mine_before].after < self.opened
                && self.opened < trace.frames[first.frame].before,
            "private page entry chronology changed",
        )?;
        let rounds = views
            .len()
            .checked_sub(1)
            .ok_or("private page count is empty")?;
        need(
            rounds <= MAX_SCROLL_PAIRS
                && self.forward.len() == rounds
                && self.backward.len() == rounds
                && self.restored.len() == rounds,
            "private scan has an incomplete bounded scroll restoration",
        )?;
        for index in 0..rounds {
            let a = &views[index];
            let b = &views[index + 1];
            let step = self.forward[index];
            action(
                trace,
                step,
                scroll_target(trace, a, true)?,
                Operation::Forward,
            )?;
            need(
                trace.frames[a.frame].after < step
                    && step < trace.frames[b.frame].before
                    && a.area == b.area,
                "private forward scan chronology/geometry differs",
            )?;
            let old = trace.frames[a.frame]
                .patches
                .get(&a.area)
                .ok_or("private old pixels absent")?;
            let next = trace.frames[b.frame]
                .patches
                .get(&b.area)
                .ok_or("private next pixels absent")?;
            need(
                materially_changed(old, next),
                "private enumeration did not actually advance pixels",
            )?;
        }
        let mut current = slice(trace, views.last().unwrap().frame, self.page)?;
        for index in 0..rounds {
            let expected = &views[rounds - index - 1];
            let step = self.backward[index];
            let returned = slice(trace, self.restored[index], self.page)?;
            action(
                trace,
                step,
                scroll_target(trace, &current, false)?,
                Operation::Backward,
            )?;
            need(
                trace.frames[current.frame].after < step
                    && step < trace.frames[returned.frame].before
                    && same_top(expected, &returned),
                "private reverse scan did not restore the actual prior page",
            )?;
            let expected_pixels = trace.frames[expected.frame]
                .patches
                .get(&expected.area)
                .ok_or("private original prior-page pixels absent")?;
            let returned_pixels = trace.frames[returned.frame]
                .patches
                .get(&returned.area)
                .ok_or("private returned prior-page pixels absent")?;
            need(
                !materially_changed(expected_pixels, returned_pixels),
                "private reverse scan retained changed page pixels",
            )?;
            current = returned;
        }
        let final_frame = current.frame;
        need(
            same_top(first, &current),
            "private scan did not restore its actual original top",
        )?;
        action(
            trace,
            self.back,
            back_target(trace, final_frame)?,
            Operation::Click,
        )?;
        need(
            trace.frames[final_frame].after < self.back
                && self.back < trace.frames[self.mine_after].before,
            "private page return chronology differs",
        )?;
        scan_facts(&views, self.page)
    }
}
pub(super) struct Snapshot {
    origin: usize,
    opened_mine: usize,
    mine_frame: usize,
    scans: Vec<Scan>,
    returned_home: usize,
    home_frame: usize,
    facts: Facts,
}
impl Snapshot {
    pub(super) fn final_frame(&self) -> usize {
        self.home_frame
    }
    pub(super) fn guard(&self, trace: &Trace) -> Result<(), String> {
        need(
            stories(trace, self.origin, None)?.len() >= 2
                && stories(trace, self.home_frame, None)?.len() >= 2,
            "navigation preimage did not start and finish in a populated real feed",
        )?;
        action(
            trace,
            self.opened_mine,
            my_tab(trace, self.origin)?,
            Operation::Click,
        )?;
        let account = mine(trace, self.mine_frame)?;
        need(
            account == self.facts.account
                && self.scans.len() == PAGES.len()
                && self.scans.iter().map(|s| s.forward.len()).sum::<usize>() <= MAX_SCROLL_PAIRS
                && trace.frames[self.origin].after < self.opened_mine
                && self.opened_mine < trace.frames[self.mine_frame].before,
            "navigation preimage lacks its actual account-bound entry",
        )?;
        let mut previous = self.mine_frame;
        let mut history = None;
        let mut bookmarks = None;
        let mut preferences = None;
        for (scan, page) in self.scans.iter().zip(PAGES) {
            need(
                scan.page == page && scan.mine_before == previous,
                "private source route changed",
            )?;
            let (records, settings) = scan.guard(trace, &account)?;
            match page {
                Page::History => history = Some(records),
                Page::Bookmarks => bookmarks = Some(records),
                Page::Settings => preferences = Some(settings),
            }
            previous = scan.mine_after;
        }
        action(
            trace,
            self.returned_home,
            home_tab(trace, previous)?,
            Operation::Click,
        )?;
        selected_tab(trace, self.home_frame, &["首页", "头条"])?;
        need(
            trace.frames[previous].after < self.returned_home
                && self.returned_home < trace.frames[self.home_frame].before
                && history.as_ref() == Some(&self.facts.history)
                && bookmarks.as_ref() == Some(&self.facts.bookmarks)
                && preferences.as_ref() == Some(&self.facts.preferences),
            "complete actual preimage changed or did not return to Home",
        )
    }
    pub(super) fn preserved_by(&self, after: &Self, selected: &Story) -> bool {
        preserved(&self.facts, &after.facts, selected)
    }
    pub(super) fn comparison(&self) -> Value {
        json!({"complete_history_records":self.facts.history.len(),"complete_bookmark_records":self.facts.bookmarks.len(),
            "history_identity_sha256":digest(&self.facts.history.iter().map(Record::key).collect::<Vec<_>>().join("\0").into_bytes()),
            "bookmark_identity_sha256":digest(&self.facts.bookmarks.iter().map(Record::key).collect::<Vec<_>>().join("\0").into_bytes()),
            "actual_account_header_sha256":self.facts.account.account_header_sha256,
            "actual_visible_preference_count":self.facts.preferences.len(),
            "actual_visible_preferences_sha256":digest(&serde_json::to_vec(&self.facts.preferences).unwrap()),
            "maximum_actual_pages_per_surface":MAX_PAGES,"maximum_shared_forward_reverse_pairs":MAX_SCROLL_PAIRS,
            "actual_home_default_and_back_setting_observed":preserved_home_policy(&self.facts.preferences),
            "back_path":"actual_owned_toolbar_control","android_back_key_refresh_branch_exercised":false,
            "normal_direction_endpoints_and_positive_terminal_required":true,
            "clear_bookmark_toggle_login_logout_attempted":false,"comparison_is_authority":false})
    }
}
fn preserved(before: &Facts, after: &Facts, selected: &Story) -> bool {
    if before.account != after.account
        || before.bookmarks != after.bookmarks
        || before.preferences != after.preferences
        || !preserved_home_policy(&before.preferences)
    {
        return false;
    }
    // Reading the source-selected public article may add or move that one
    // history identity. Every other original record and its order must remain.
    let old = before
        .history
        .iter()
        .filter(|r| !r.same_identity(selected))
        .collect::<Vec<_>>();
    let new = after
        .history
        .iter()
        .filter(|r| !r.same_identity(selected))
        .collect::<Vec<_>>();
    if old != new {
        return false;
    }
    for previous in &before.history {
        if !after.history.iter().any(|r| r == previous) {
            return false;
        }
    }
    if before.history != after.history
        && !after
            .history
            .first()
            .is_some_and(|r| r.same_identity(selected))
    {
        return false;
    }
    after
        .history
        .iter()
        .filter(|r| r.same_identity(selected))
        .count()
        <= 1
        && after
            .history
            .iter()
            .all(|r| before.history.contains(r) || r.same_identity(selected))
}
pub(super) fn observe(
    trace: &mut Trace,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    origin: usize,
    end: Instant,
) -> Result<Option<Snapshot>, String> {
    need(
        stories(trace, origin, None)?.len() >= 2,
        "private preimage requires the actual loaded public feed",
    )?;
    let Ok(my) = my_tab(trace, origin) else {
        return Ok(None);
    };
    let opened_mine = trace.perform(s, i, my, Operation::Click, None, end)?;
    let mine_frame = trace.frame(s, i, end)?;
    let account = mine(trace, mine_frame)?;
    let mut scans = Vec::new();
    let mut previous = mine_frame;
    let mut history = Vec::new();
    let mut bookmarks = Vec::new();
    let mut preferences = BTreeMap::new();
    let mut remaining_scroll_pairs = MAX_SCROLL_PAIRS;
    for page in PAGES {
        let target = page_entry(trace, previous, page)?;
        let opened = trace.perform(s, i, target, Operation::Click, None, end)?;
        let first_frame = trace.frame(s, i, end)?;
        let first = slice(trace, first_frame, page)?;
        need(
            !first.backward,
            "private page did not open at its actual original top",
        )?;
        let mut frames = vec![first_frame];
        let mut forward = Vec::new();
        let mut backward = Vec::new();
        let mut restored = Vec::new();
        let mut current = slice(trace, first_frame, page)?;
        while current.forward && remaining_scroll_pairs > 0 {
            let target = scroll_target(trace, &current, true)?;
            forward.push(trace.perform(s, i, target, Operation::Forward, None, end)?);
            let next_frame = trace.frame(s, i, end)?;
            current = slice(trace, next_frame, page)?;
            frames.push(next_frame);
            remaining_scroll_pairs -= 1;
        }
        // Reverse every actual forward movement even when the finite inventory
        // bound cannot reach the true bottom. The later guard keeps that result
        // pending; it does not replace incomplete data with an empty inventory.
        for _ in 0..forward.len() {
            let target = scroll_target(trace, &current, false)?;
            backward.push(trace.perform(s, i, target, Operation::Backward, None, end)?);
            let at = trace.frame(s, i, end)?;
            current = slice(trace, at, page)?;
            restored.push(at);
        }
        let final_frame = current.frame;
        need(
            same_top(&first, &current),
            "private bounded scan failed to restore its original top",
        )?;
        let target = back_target(trace, final_frame)?;
        let back = trace.perform(s, i, target, Operation::Click, None, end)?;
        let mine_after = trace.frame(s, i, end)?;
        let scan = Scan {
            page,
            mine_before: previous,
            opened,
            frames,
            forward,
            backward,
            restored,
            back,
            mine_after,
        };
        let (records, settings) = scan.guard(trace, &account)?;
        match page {
            Page::History => history = records,
            Page::Bookmarks => bookmarks = records,
            Page::Settings => preferences = settings,
        }
        previous = mine_after;
        scans.push(scan);
    }
    let target = home_tab(trace, previous)?;
    let returned_home = trace.perform(s, i, target, Operation::Click, None, end)?;
    let home_frame = trace.frame(s, i, end)?;
    let out = Snapshot {
        origin,
        opened_mine,
        mine_frame,
        scans,
        returned_home,
        home_frame,
        facts: Facts {
            account,
            history,
            bookmarks,
            preferences,
        },
    };
    out.guard(trace)?;
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(t: &str) -> Record {
        Record {
            title: t.into(),
            publisher: "Actual source publisher".into(),
            thumbnail_sha256: digest(t.as_bytes()),
        }
    }
    fn story(t: &str) -> Story {
        Story {
            title: t.into(),
            publisher: "Actual source publisher".into(),
            title_node: json!({}),
            publisher_node: json!({}),
            card: json!({}),
            image: Rect([0, 0, 100, 100]),
        }
    }
    fn facts() -> Facts {
        Facts {
            account: Mine {
                account_header_sha256: digest(b"actual retained account"),
            },
            history: vec![
                record("Existing first record"),
                record("Existing second record"),
            ],
            bookmarks: vec![record("Existing saved item")],
            preferences: BTreeMap::from([
                ("actual-setting".into(), "original-value".into()),
                (
                    format!("{PACKAGE}:id/lbn"),
                    json!(["android.widget.TextView", "首页", "", false, false]).to_string(),
                ),
                (
                    format!("{PACKAGE}:id/bh6"),
                    json!([
                        "com.ss.android.mine.BarrierSwitchButton",
                        "",
                        "",
                        false,
                        false
                    ])
                    .to_string(),
                ),
            ]),
        }
    }
    #[test]
    fn private_state_allows_only_this_actual_article_history_addition_or_move() {
        let before = facts();
        let selected = story("Owned selected public article");
        assert!(preserved(&before, &before, &selected));
        let mut after = before.clone();
        after.history.insert(0, record(&selected.title));
        assert!(preserved(&before, &after, &selected));
        for change in 0..8 {
            let mut changed = after.clone();
            match change {
                0 => {
                    changed.history.remove(1);
                }
                1 => changed.history.swap(1, 2),
                2 => changed.history.push(record("Unowned inserted article")),
                3 => changed.bookmarks.clear(),
                4 => changed.bookmarks.push(record("Unowned saved article")),
                5 => {
                    changed
                        .preferences
                        .insert("actual-setting".into(), "changed".into());
                }
                6 => changed.account.account_header_sha256 = digest(b"other account"),
                _ => changed.history[1].thumbnail_sha256 = digest(b"different pixels"),
            }
            assert!(!preserved(&before, &changed, &selected), "case {change}");
        }
        let mut misplaced = before.clone();
        misplaced.history.push(record(&selected.title));
        assert!(!preserved(&before, &misplaced, &selected));
        let mut existing = before.clone();
        existing.history.push(record(&selected.title));
        let mut moved = existing.clone();
        let own = moved.history.pop().unwrap();
        moved.history.insert(0, own);
        assert!(preserved(&existing, &moved, &selected));
    }
    #[test]
    fn current_navigation_policy_requires_actual_default_and_back_values() {
        let original = facts();
        assert!(preserved_home_policy(&original.preferences));
        for case in 0..6 {
            let mut changed = original.preferences.clone();
            match case {
                0 => {
                    changed.remove(&format!("{PACKAGE}:id/lbn"));
                }
                1 => {
                    changed.remove(&format!("{PACKAGE}:id/bh6"));
                }
                2 => {
                    changed.insert(
                        format!("{PACKAGE}:id/lbn"),
                        json!(["android.widget.TextView", "视频", "", false, false]).to_string(),
                    );
                }
                3 => {
                    changed.insert(
                        format!("{PACKAGE}:id/bh6"),
                        json!([
                            "com.ss.android.mine.BarrierSwitchButton",
                            "",
                            "",
                            null,
                            false
                        ])
                        .to_string(),
                    );
                }
                4 => {
                    changed.insert(
                        format!("{PACKAGE}:id/bh6"),
                        json!(["android.widget.TextView", "关闭", "", false, false]).to_string(),
                    );
                }
                _ => {
                    changed.insert(
                        format!("{PACKAGE}:id/lbn"),
                        json!(["android.widget.TextView", "", "首页", false, false]).to_string(),
                    );
                }
            }
            assert!(!preserved_home_policy(&changed), "case {case}");
        }
        let mut enabled = original.preferences;
        enabled.insert(
            format!("{PACKAGE}:id/bh6"),
            json!([
                "com.ss.android.mine.BarrierSwitchButton",
                "",
                "",
                true,
                false
            ])
            .to_string(),
        );
        assert!(preserved_home_policy(&enabled));
    }
    #[test]
    fn ordered_inventory_rejects_pinned_rows_reordering_and_changed_overlaps() {
        let a = vec![record("A"), record("B"), record("C")];
        assert_eq!(ordered_overlap(&a, &[record("C"), record("D")]), Some(1));
        assert_eq!(
            ordered_overlap(&a, &[record("B"), record("C"), record("D")]),
            Some(2)
        );
        for bad in [
            vec![record("C"), record("A"), record("D")],
            vec![record("A"), record("D")],
            vec![record("B"), record("D")],
            vec![record("D")],
        ] {
            assert!(ordered_overlap(&a, &bad).is_none());
        }
        let mut changed = record("C");
        changed.thumbnail_sha256 = digest(b"other actual pixels");
        assert!(ordered_overlap(&a, &[changed, record("D")]).is_none());
    }
    #[test]
    fn source_private_search_switch_does_not_infer_state_from_label_or_absence() {
        let actual = json!({"resource-id":format!("{PACKAGE}:id/i8z"),
            "class":"com.ss.android.tui.component.selector.TUISwitchButton",
            "editable":false,"password":false,"checked":true});
        assert!(private_search_switch(&actual));
        for case in 0..6 {
            let mut changed = actual.clone();
            match case {
                0 => changed["checked"] = json!(false),
                1 => changed["checked"] = Value::Null,
                2 => changed["resource-id"] = json!("foreign:id/i8z"),
                3 => changed["class"] = json!("android.widget.TextView"),
                4 => changed["editable"] = json!(true),
                _ => changed["password"] = json!(true),
            }
            assert!(!private_search_switch(&changed), "case {case}");
        }
        assert!(!private_search_switch(&json!({"text":"无痕搜索模式"})));
        // These predicates do not construct a real frame, opaque session or gate.
    }
    fn sample(frame: usize) -> Slice {
        Slice {
            frame,
            container: json!({}),
            area: Rect([0, 100, 800, 1100]),
            forward: false,
            backward: false,
            records: vec![record("Existing first record")],
            preferences: BTreeMap::new(),
            preference_bounds: BTreeMap::new(),
            empty: false,
            terminal: true,
        }
    }
    #[test]
    fn complete_inventory_rejects_missing_endpoints_unloaded_empty_and_gapped_pages() {
        let first = sample(0);
        scan_facts(&[first], Page::History).unwrap();
        for change in 0..4 {
            let mut one = sample(0);
            match change {
                0 => one.backward = true,
                1 => one.forward = true,
                2 => one.terminal = false,
                _ => {
                    one.records = (0..65)
                        .map(|n| record(&format!("Existing record {n}")))
                        .collect()
                }
            }
            assert!(scan_facts(&[one], Page::History).is_err(), "case {change}");
        }
        let mut first = sample(0);
        first.forward = true;
        first.terminal = false;
        let mut last = sample(1);
        last.backward = true;
        last.records.push(record("Second visible record"));
        assert!(scan_facts(&[first, last], Page::History).is_ok());
        let mut first = sample(0);
        first.forward = true;
        first.terminal = false;
        let mut last = sample(1);
        last.backward = true;
        last.records = vec![record("Unmatched skipped page")];
        assert!(scan_facts(&[first, last], Page::History).is_err());
        let mut empty = sample(0);
        empty.records.clear();
        empty.empty = true;
        assert!(scan_facts(&[empty], Page::History).is_ok());
        assert!(scan_facts(&[], Page::History).is_err());
    }
    #[test]
    fn settings_overlap_must_move_inside_the_actual_scroll_surface() {
        for moved in [false, true] {
            let key = format!("{PACKAGE}:id/lbn");
            let value = json!(["android.widget.TextView", "首页", "", false, false]).to_string();
            let mut first = sample(0);
            first.records.clear();
            first.forward = true;
            first.terminal = false;
            first.preferences.insert(key.clone(), value.clone());
            first
                .preference_bounds
                .insert(key.clone(), Rect([20, 700, 400, 750]));
            let mut second = sample(1);
            second.records.clear();
            second.backward = true;
            second.preferences.insert(key.clone(), value);
            second.preference_bounds.insert(
                key,
                if moved {
                    Rect([20, 200, 400, 250])
                } else {
                    Rect([20, 700, 400, 750])
                },
            );
            assert_eq!(scan_facts(&[first, second], Page::Settings).is_ok(), moved);
        }
    }
    #[test]
    fn source_route_contains_no_private_mutation_or_external_action() {
        for page in PAGES {
            for forbidden in [
                "清空",
                "清除",
                "全部删除",
                "发送",
                "收藏时转发",
                "退出登录",
                "编辑资料",
                "发布",
                "上传log",
            ] {
                assert!(!page.labels().contains(&forbidden));
            }
        }
        let foreign =
            json!({"resource-id":"foreign.package:id/kc4","class":"android.widget.ScrollView"});
        assert!(!list_class(&foreign, Page::Settings));
        let actual =
            json!({"resource-id":format!("{PACKAGE}:id/kc4"),"class":"android.widget.ScrollView"});
        assert!(list_class(&actual, Page::Settings));
        assert!(!direction(&actual, FORWARD));
        assert_eq!(MAX_PAGES, 5);
        assert_eq!(MAX_SCROLL_PAIRS, 4);
    }
}
