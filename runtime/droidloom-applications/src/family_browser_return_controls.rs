//! Closed selectors and preference readbacks from the exact selected Firefox APK.
//! These pure comparisons never supply a native reply or a business observation.
use super::super::pixels::{Rect, need};
use super::super::trace::{nodes, text, usable};
use super::{A_HEADING, A_LINK, A_TITLE, B_GREETING, B_HEADING, B_TITLE, HINTS, PACKAGE, counter};
use serde::Serialize;
use serde_json::Value;

const MENU: [&str; 3] = ["Menu", "菜单", "選單"];
const BACK: [&str; 3] = ["Back", "后退", "上一頁"];
const FORWARD: [&str; 3] = ["Forward", "前进", "下一頁"];
const SETTINGS: [&str; 3] = ["Settings", "设置", "設定"];
const HOME: [&str; 3] = ["Homepage", "主页", "首頁"];
const TABS: [&str; 3] = ["Tabs", "标签页", "分頁"];
const UP: [&str; 3] = ["Navigate up", "转到上一层级", "向上瀏覽"];
const OPENING: [&str; 3] = ["Opening screen", "启动页", "開啟畫面"];
const LAST: [&str; 3] = ["Last tab", "最后打开的标签页", "最後開啟的分頁"];
const FOUR_HOURS: [&str; 3] = [
    "Homepage after four hours of inactivity",
    "四小时未使用则回到主页",
    "超過四個小時未使用就回到首頁",
];
const CLOSING: [&str; 3] = ["Close tabs", "关闭标签页", "自動關閉分頁"];
const NEVER: [&str; 3] = ["Never", "手动", "永不"];
const DAY: [&str; 3] = ["After one day", "1 天后", "1 天後"];
const WEEK: [&str; 3] = ["After one week", "1 周后", "1 週後"];
const MONTH: [&str; 3] = ["After one month", "1 个月后", "1 個月後"];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(super) enum Page {
    A,
    B,
}
impl Page {
    pub fn title(self) -> &'static str {
        match self {
            Self::A => A_TITLE,
            Self::B => B_TITLE,
        }
    }
    pub fn heading(self) -> &'static str {
        match self {
            Self::A => A_HEADING,
            Self::B => B_HEADING,
        }
    }
    fn second(self) -> &'static str {
        match self {
            Self::A => A_LINK,
            Self::B => B_GREETING,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(super) enum SettingsPage {
    Main,
    Homepage,
    Tabs,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(super) enum Role {
    Link,
    Menu,
    Back,
    Forward,
    Settings,
    Homepage,
    Tabs,
    Up,
    TabCounter(u32),
    CloseTab(u32),
    Scroll(SettingsPage),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(super) enum FrameKind {
    Page(Page),
    Opening,
    Closing,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(super) enum OpeningChoice {
    Homepage,
    LastTab,
    FourHours,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct Group {
    pub selected: usize,
    pub header: Value,
    pub labels: Vec<Value>,
    pub radios: Vec<Value>,
}
pub(super) struct Control {
    pub role: Role,
    pub node: Value,
    pub container: Rect,
}

pub(super) fn same_node(a: &Value, b: &Value) -> bool {
    super::super::trace::same_node(a, b)
        && ["checked", "checkable", "source"]
            .iter()
            .all(|key| a[*key] == b[*key])
}
fn read_literal(n: &Value, values: &[&str]) -> bool {
    n["package"] == PACKAGE
        && n["visible"] == true
        && n["password"] == false
        && n["source"] == "native_accessibility"
        && n["editable"] == false
        && Rect::parse(&n["bounds_array"]).is_ok()
        && (values.contains(&text(n, "text")) || values.contains(&text(n, "content-desc")))
}
fn literal(n: &Value, values: &[&str]) -> bool {
    usable(n) && read_literal(n, values)
}
fn unique<'a>(ns: &'a [Value], accepts: impl Fn(&Value) -> bool) -> Result<&'a Value, String> {
    let mut values = ns.iter().filter(|n| accepts(n));
    let first = values
        .next()
        .ok_or("browser return source control absent")?;
    need(
        values.next().is_none(),
        "browser return source control is ambiguous",
    )?;
    Ok(first)
}
fn owned_close_label(value: &str) -> bool {
    ["Close tab ", "关闭标签页 ", "關閉分頁 "]
        .iter()
        .any(|prefix| value == format!("{prefix}{A_TITLE}"))
}
pub(super) fn require_owned_absent(body: &Value, url: &str) -> Result<(), String> {
    need(
        !exact_url(body, Page::A, url)?
            && !nodes(body)?
                .iter()
                .any(|n| usable(n) && owned_close_label(text(n, "content-desc"))),
        "browser own nonce URL or owned close card remains after cleanup",
    )
}
pub(super) fn exact_url(body: &Value, page: Page, url: &str) -> Result<bool, String> {
    let ns = nodes(body)?;
    Ok(ns
        .iter()
        .filter(|n| {
            usable(n)
                && n["editable"] == false
                && (HINTS.iter().any(|hint| {
                    text(n, "content-desc") == format!("{} {url}. {hint}", page.title())
                }) || (text(n, "resource-id")
                    == "org.mozilla.firefox:id/mozac_browser_toolbar_url_view"
                    && text(n, "text") == url))
        })
        .count()
        == 1)
}
pub(super) fn page_nodes(body: &Value, page: Page) -> Result<Vec<Value>, String> {
    let ns = nodes(body)?;
    let h = unique(ns, |n| literal(n, &[page.heading()]))?;
    let second = unique(ns, |n| literal(n, &[page.second()]))?;
    if page == Page::A {
        need(
            text(second, "resource-id") == "linkId"
                || text(second, "text") == A_LINK
                || text(second, "content-desc") == A_LINK,
            "browser return link differs from the non-submit same-window fixture anchor",
        )?;
    }
    need(
        Rect::parse(&h["bounds_array"])? != Rect::parse(&second["bounds_array"])?,
        "browser return fixture regions overlap completely",
    )?;
    Ok(vec![h.clone(), second.clone()])
}
pub(super) fn require_page(
    body: &Value,
    page: Page,
    url: &str,
    expected: u32,
) -> Result<(), String> {
    need(
        exact_url(body, page, url)? && counter(body, false)?.map(|v| v.0) == Some(expected),
        "browser return requires the complete exact owned URL and unchanged normal-tab count",
    )?;
    page_nodes(body, page)?;
    Ok(())
}
pub(super) fn opening_choice(group: &Group) -> Result<OpeningChoice, String> {
    match group.selected {
        0 => Ok(OpeningChoice::Homepage),
        1 => Ok(OpeningChoice::LastTab),
        2 => Ok(OpeningChoice::FourHours),
        _ => Err("browser opening radio index differs".into()),
    }
}
fn group(body: &Value, heading: &[&str], options: &[&[&str]]) -> Result<Group, String> {
    let ns = nodes(body)?;
    let header = unique(ns, |n| read_literal(n, heading))?;
    let h = Rect::parse(&header["bounds_array"])?;
    let mut labels = Vec::new();
    let mut radios = Vec::new();
    for option in options {
        let label = unique(ns, |n| {
            literal(n, option) && Rect::parse(&n["bounds_array"]).is_ok_and(|r| r.0[1] >= h.0[3])
        })?;
        let l = Rect::parse(&label["bounds_array"])?;
        // RadioButtonPreference's actual radio widget, never a guessed default
        // or a label/summary interpreted as its selected value.
        let radio = unique(ns, |n| {
            usable(n)
                && n["editable"] == false
                && text(n, "class") == "android.widget.RadioButton"
                && n["checked"].is_boolean()
                && Rect::parse(&n["bounds_array"]).is_ok_and(|r| {
                    (r.0[1] + r.0[3] - l.0[1] - l.0[3]).abs() <= 16
                        && r.height() <= 96
                        && r.width() <= 96
                        && n["window_id"] == label["window_id"]
                })
        })?;
        labels.push(label.clone());
        radios.push(radio.clone());
    }
    need(
        radios
            .iter()
            .enumerate()
            .all(|(i, a)| radios[..i].iter().all(|b| !same_node(a, b))),
        "browser preference options share an ambiguous radio widget",
    )?;
    let selected: Vec<_> = radios
        .iter()
        .enumerate()
        .filter(|(_, n)| n["checked"] == true)
        .map(|(i, _)| i)
        .collect();
    need(
        selected.len() == 1,
        "browser preference does not expose exactly one checked native radio",
    )?;
    Ok(Group {
        selected: selected[0],
        header: header.clone(),
        labels,
        radios,
    })
}
pub(super) fn opening(body: &Value) -> Result<Group, String> {
    group(body, &OPENING, &[&HOME, &LAST, &FOUR_HOURS])
}
pub(super) fn closing(body: &Value) -> Result<Group, String> {
    group(body, &CLOSING, &[&NEVER, &DAY, &WEEK, &MONTH])
}
pub(super) fn frame_nodes(body: &Value, kind: FrameKind) -> Result<Vec<Value>, String> {
    match kind {
        FrameKind::Page(page) => page_nodes(body, page),
        FrameKind::Opening | FrameKind::Closing => {
            let g = if kind == FrameKind::Opening {
                opening(body)?
            } else {
                closing(body)?
            };
            Ok(vec![
                g.header,
                g.labels[g.selected].clone(),
                g.radios[g.selected].clone(),
            ])
        }
    }
}
fn settings_page(body: &Value, page: SettingsPage) -> Result<(), String> {
    let ns = nodes(body)?;
    let title = match page {
        SettingsPage::Main => &SETTINGS,
        SettingsPage::Homepage => &HOME,
        SettingsPage::Tabs => &TABS,
    };
    need(
        ns.iter().any(|n| literal(n, title))
            && ns.iter().any(|n| literal(n, &UP))
            && ns.iter().any(|n| {
                usable(n)
                    && n["scrollable"] == true
                    && text(n, "class") == "androidx.recyclerview.widget.RecyclerView"
            }),
        "browser readonly preference page lacks its actual title/up/list context",
    )
}
fn small_container(body: &Value, node: &Value, max_height: usize) -> Result<Rect, String> {
    let child = Rect::parse(&node["bounds_array"])?;
    let window = Rect::parse(&body["window_context"]["selected_window"]["bounds"])?;
    let mut all: Vec<_> = nodes(body)?
        .iter()
        .filter(|n| {
            usable(n)
                && n["clickable"] == true
                && n["editable"] == false
                && n["checked"] != true
                && ![
                    "android.widget.RadioButton",
                    "android.widget.CheckBox",
                    "android.widget.Switch",
                ]
                .contains(&text(n, "class"))
        })
        .filter_map(|n| Rect::parse(&n["bounds_array"]).ok())
        .filter(|r| r.contains(child) && r.height() <= max_height && window.contains(*r))
        .collect();
    all.sort_by_key(|r| r.area());
    all.dedup();
    let first = *all
        .first()
        .ok_or("browser readonly control has no bounded actual click owner")?;
    need(
        all.get(1).is_none_or(|r| r.area() != first.area()),
        "browser readonly control has ambiguous click owners",
    )?;
    Ok(first)
}
pub(super) fn select(body: &Value, role: Role) -> Result<Control, String> {
    let ns = nodes(body)?;
    let node = match role {
        Role::Link => unique(ns, |n| literal(n, &[A_LINK]) && n["clickable"] == true)?.clone(),
        Role::Menu => unique(ns, |n| literal(n, &MENU))?.clone(),
        Role::Back => unique(ns, |n| literal(n, &BACK))?.clone(),
        Role::Forward => unique(ns, |n| literal(n, &FORWARD))?.clone(),
        Role::Settings => unique(ns, |n| literal(n, &SETTINGS))?.clone(),
        Role::Homepage => {
            settings_page(body, SettingsPage::Main)?;
            unique(ns, |n| literal(n, &HOME))?.clone()
        }
        Role::Tabs => {
            settings_page(body, SettingsPage::Main)?;
            unique(ns, |n| literal(n, &TABS))?.clone()
        }
        Role::Up => unique(ns, |n| literal(n, &UP))?.clone(),
        Role::TabCounter(expected) => {
            let (count, n) = counter(body, false)?.ok_or("browser return normal counter absent")?;
            need(
                count == expected,
                "browser return counter changed before owned cleanup",
            )?;
            n
        }
        Role::CloseTab(expected) => {
            need(
                counter(body, true)?.map(|v| v.0) == Some(expected),
                "browser return cleanup requires the selected normal-tab tray",
            )?;
            unique(ns, |n| {
                usable(n)
                    && n["editable"] == false
                    && ["Close tab ", "关闭标签页 ", "關閉分頁 "]
                        .iter()
                        .any(|p| text(n, "content-desc") == format!("{p}{A_TITLE}"))
            })?
            .clone()
        }
        Role::Scroll(page) => {
            settings_page(body, page)?;
            unique(ns, |n| {
                usable(n)
                    && n["editable"] == false
                    && n["scrollable"] == true
                    && text(n, "class") == "androidx.recyclerview.widget.RecyclerView"
                    && n["supported_actions"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|v| v.as_i64() == Some(0x1000)))
            })?
            .clone()
        }
    };
    let bounds = Rect::parse(&node["bounds_array"])?;
    let container = match role {
        Role::Link | Role::Scroll(_) => bounds,
        Role::TabCounter(_) => {
            let r = small_container(body, &node, 256)?;
            need(
                r.width() <= 256,
                "browser tab-counter owner is not a bounded toolbar control",
            )?;
            r
        }
        Role::CloseTab(_) => {
            let mut cards: Vec<_> = ns
                .iter()
                .filter(|n| {
                    usable(n)
                        && n["selected"] == true
                        && n["clickable"] == true
                        && n["editable"] == false
                })
                .filter_map(|n| Rect::parse(&n["bounds_array"]).ok())
                .filter(|r| {
                    r.contains(bounds)
                        && r.width() > bounds.width()
                        && ns.iter().any(|n| {
                            usable(n)
                                && text(n, "text").lines().any(|line| line == A_TITLE)
                                && Rect::parse(&n["bounds_array"]).is_ok_and(|v| r.contains(v))
                        })
                })
                .collect();
            cards.sort_by_key(|r| r.area());
            cards.dedup();
            let card = *cards
                .first()
                .ok_or("browser unique selected owned tab card absent")?;
            need(
                cards.get(1).is_none_or(|r| r.area() != card.area()),
                "browser owned tab card is ambiguous",
            )?;
            card
        }
        _ => small_container(body, &node, 180)?,
    };
    Ok(Control {
        role,
        node,
        container,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn n(t: &str, b: [i64; 4], class: &str, checked: bool) -> Value {
        json!({"text":t,"content-desc":"","resource-id":"","hint":"","showing-hint":false,
        "class":class,"package":PACKAGE,"window_id":7,"bounds_array":b,"visible":true,
        "enabled":true,"password":false,"source":"native_accessibility","editable":false,
        "clickable":false,"scrollable":false,"selected":false,"checked":checked,
        "focused":false,"supported_actions":[],"value":null})
    }
    fn tree(ns: Vec<Value>) -> Value {
        json!({"ok":true,"window_context":{"root":{"package":PACKAGE},
            "selected_window":{"root":{"package":PACKAGE},"focused":true,"display_id":0,
                "bounds":[0,0,600,800],"window_id":7},
            "snapshot_complete":true,"truncated":false,"null_child_count":0},"nodes":ns})
    }
    fn preferences(selected: usize) -> Value {
        let mut ns = vec![n(
            "Opening screen",
            [10, 10, 300, 40],
            "android.widget.TextView",
            false,
        )];
        for (i, label) in [
            "Homepage",
            "Last tab",
            "Homepage after four hours of inactivity",
        ]
        .iter()
        .enumerate()
        {
            let y = 60 + 60 * i as i64;
            ns.push(n(
                label,
                [60, y, 500, y + 32],
                "android.widget.TextView",
                false,
            ));
            ns.push(n(
                "",
                [10, y + 4, 34, y + 28],
                "android.widget.RadioButton",
                i == selected,
            ));
        }
        tree(ns)
    }
    #[test]
    fn browser_return_settings_require_real_unique_checked_radios_not_labels_or_defaults() {
        for (index, choice) in [
            OpeningChoice::Homepage,
            OpeningChoice::LastTab,
            OpeningChoice::FourHours,
        ]
        .into_iter()
        .enumerate()
        {
            let body = preferences(index);
            assert_eq!(opening_choice(&opening(&body).unwrap()).unwrap(), choice);
            let mut absent = body.clone();
            absent["nodes"][2]["checked"] = Value::Null;
            assert!(opening(&absent).is_err());
            let mut twice = body.clone();
            twice["nodes"][2]["checked"] = json!(true);
            twice["nodes"][4]["checked"] = json!(true);
            assert!(opening(&twice).is_err());
        }
        let mut unknown = preferences(9);
        assert!(opening(&unknown).is_err());
        unknown["nodes"][2]["selected"] = json!(true);
        assert!(opening(&unknown).is_err());
        let mut shifted = preferences(1);
        shifted["nodes"][4]["bounds_array"] = json!([10, 400, 34, 424]);
        assert!(opening(&shifted).is_err());
    }
    #[test]
    fn browser_return_selectors_never_choose_form_submit_new_window_or_preferences_toggle() {
        let body = tree(vec![
            n("click me", [10, 20, 90, 45], "android.widget.Button", false),
            n(
                "Open new window",
                [10, 70, 190, 95],
                "android.widget.Button",
                false,
            ),
            n(
                "Homepage",
                [10, 120, 190, 150],
                "android.widget.RadioButton",
                true,
            ),
        ]);
        assert!(select(&body, Role::Link).is_err());
        assert!(select(&body, Role::Homepage).is_err());
        assert!(select(&body, Role::Back).is_err());
        assert!(select(&body, Role::CloseTab(1)).is_err());
        let mut a = n(
            "Last tab",
            [60, 60, 300, 92],
            "android.widget.RadioButton",
            true,
        );
        let b = a.clone();
        a["checked"] = json!(false);
        assert!(!same_node(&a, &b));
    }

    #[test]
    fn browser_return_exact_url_and_original_count_reject_other_tabs_partial_urls_or_foreign_windows()
     {
        let url = "https://www.selenium.dev/selenium/web/xhtmlTest.html?droidloom_owned=0123456789abcdef0123456789abcdef";
        let mut address = n(url, [0, 0, 600, 40], "android.widget.TextView", false);
        address["resource-id"] = json!("org.mozilla.firefox:id/mozac_browser_toolbar_url_view");
        let mut tabs = n("", [520, 40, 590, 80], "android.widget.Button", false);
        tabs["content-desc"] = json!("Non-private Tabs Open: 2. Tap to switch tabs.");
        let body = tree(vec![
            address,
            tabs,
            n(
                A_HEADING,
                [10, 200, 550, 245],
                "android.widget.TextView",
                false,
            ),
            n(A_LINK, [10, 300, 450, 330], "android.view.View", false),
        ]);
        require_page(&body, Page::A, url, 2).unwrap();
        for replacement in [
            "https://www.selenium.dev/selenium/web/xhtmlTest.html",
            "https://www.selenium.dev/selenium/web/xhtmlTest.html?droidloom_owned=ffffffffffffffffffffffffffffffff",
            "www.selenium.dev/selenium/web/xhtmlTest.html",
        ] {
            let mut other = body.clone();
            other["nodes"][0]["text"] = json!(replacement);
            assert!(require_page(&other, Page::A, url, 2).is_err());
        }
        let mut extra = body.clone();
        extra["nodes"][1]["content-desc"] = json!("Non-private Tabs Open: 3. Tap to switch tabs.");
        assert!(require_page(&extra, Page::A, url, 2).is_err());
        let mut private = body.clone();
        private["nodes"][1]["content-desc"] = json!("Private Tabs Open: 2. Tap to switch tabs.");
        assert!(require_page(&private, Page::A, url, 2).is_err());
        let mut incomplete = body.clone();
        incomplete["window_context"]["truncated"] = json!(true);
        assert!(require_page(&incomplete, Page::A, url, 2).is_err());
        let mut foreign = body.clone();
        foreign["window_context"]["root"]["package"] = json!("org.mozilla.firefox_beta");
        assert!(require_page(&foreign, Page::A, url, 2).is_err());
        let mut editable = body.clone();
        editable["nodes"][0]["editable"] = json!(true);
        assert!(require_page(&editable, Page::A, url, 2).is_err());
    }

    #[test]
    fn browser_return_restored_count_does_not_hide_wrong_tab_close_or_remaining_owned_card() {
        let url = "https://www.selenium.dev/selenium/web/xhtmlTest.html?droidloom_owned=0123456789abcdef0123456789abcdef";
        let mut address = n(url, [0, 0, 600, 40], "android.widget.TextView", false);
        address["resource-id"] = json!("org.mozilla.firefox:id/mozac_browser_toolbar_url_view");
        let mut tabs = n("", [520, 40, 590, 80], "android.widget.Button", false);
        tabs["content-desc"] = json!("Non-private Tabs Open: 1. Tap to switch tabs.");
        let body = tree(vec![address, tabs]);
        // The count has decreased, but it was another tab: the owned nonce
        // still identifies the live page and cannot be called cleaned up.
        assert_eq!(counter(&body, false).unwrap().unwrap().0, 1);
        assert!(require_owned_absent(&body, url).is_err());
        let mut departed = body.clone();
        departed["nodes"][0]["text"] = json!("https://example.org/preexisting");
        require_owned_absent(&departed, url).unwrap();
        let mut close = n("", [20, 150, 60, 190], "android.widget.Button", false);
        close["content-desc"] = json!(format!("Close tab {A_TITLE}"));
        departed["nodes"].as_array_mut().unwrap().push(close);
        assert!(require_owned_absent(&departed, url).is_err());
    }
}
