//! Actual navigation/history and normal reopen of one source-owned normal tab.
//! Only the private factory holding genuine Main/PM/task/transport/pixel owners
//! can supply browser.return. Other frozen browser gates remain independent.
#[path = "family_browser_return_controls.rs"]
mod controls;
#[path = "family_browser_return_settings.rs"]
mod settings;
#[path = "family_browser_return_trace.rs"]
mod trace;
use super::pixels::need;
use super::trace::before;
use super::{HINTS, PACKAGE, counter};
use controls::{FrameKind, OpeningChoice, Page, Role};
use droidloom_supervisor::control::{
    NativeApplicationInspector, NativeBrowserFixture, NativeBrowserOpen, NativeUiSession,
    NativeUiTranscript, native_browser_open_window_seconds,
};
use serde::Serialize;
use serde_json::{Value, json};
use settings::SettingsObservation;
use std::time::{Duration, Instant};
use trace::Trace;

const A_TITLE: &str = "XHTML Test Page";
const A_HEADING: &str = "XHTML Might Be The Future";
const A_LINK: &str = "this goes to the same place";
const B_TITLE: &str = "We Arrive Here";
const B_HEADING: &str = "List of stuff";
const B_GREETING: &str = "Success!";
const B_URL: &str = "https://www.selenium.dev/selenium/web/resultPage.html";
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(in super::super) enum Phase {
    First,
    Reopened,
}
struct Budget {
    requests: u32,
    captures: usize,
    actions: u32,
}
fn budget(phase: Phase) -> Budget {
    match phase {
        Phase::First => Budget {
            requests: 96,
            captures: 7,
            actions: 32,
        },
        Phase::Reopened => Budget {
            requests: 64,
            captures: 3,
            actions: 24,
        },
    }
}
pub(in super::super) fn additional_window_seconds(phase: Phase) -> u64 {
    let b = budget(phase);
    u64::from(b.requests) * 100
        + b.captures as u64 * 170
        + if phase == Phase::First {
            native_browser_open_window_seconds()
        } else {
            0
        }
}
pub(in super::super) fn max_commands(phase: Phase) -> u32 {
    let b = budget(phase);
    b.requests * 3 + b.captures as u32 * 7 + if phase == Phase::First { 3 } else { 0 }
}
pub(in super::super) fn max_actions(phase: Phase) -> u32 {
    budget(phase).actions + u32::from(phase == Phase::First)
}
pub(in super::super) fn captures(phase: Phase) -> usize {
    budget(phase).captures
}
struct PageObservation {
    frame: usize,
    page: Page,
}
impl PageObservation {
    fn guard(&self, t: &Trace, a_url: &str, count: u32) -> Result<(), String> {
        let f = t.image(self.frame)?;
        need(
            f.kind == FrameKind::Page(self.page),
            "browser return page image has another source role",
        )?;
        let url = if self.page == Page::A { a_url } else { B_URL };
        controls::require_page(t.body(f.before)?, self.page, url, count)?;
        controls::require_page(t.body(f.after)?, self.page, url, count)?;
        let h = t.region(self.frame, 0)?;
        let second = t.region(self.frame, 1)?;
        h.guard()?;
        second.guard()?;
        need(
            h.visible_contrast() && second.visible_contrast(),
            "browser return fixture lacks real visible heading and source content",
        )
    }
    fn same_heading(&self, t: &Trace, other: &Self, u: &Trace) -> Result<(), String> {
        let a = t.region(self.frame, 0)?;
        let b = u.region(other.frame, 0)?;
        need(
            self.page == other.page
                && a.bounds.width() == b.bounds.width()
                && a.bounds.height() == b.bounds.height()
                && a.sha256() == b.sha256(),
            "browser return/back/forward/reopen did not restore the same actual rendered source heading",
        )
    }
    fn comparison(&self, t: &Trace) -> Result<Value, String> {
        Ok(
            json!({"page":self.page,"frame":self.frame,"heading":self.page.heading(),
            "actual_heading_pixels_sha256":t.region(self.frame,0)?.sha256(),
            "actual_source_content_pixels_sha256":t.region(self.frame,1)?.sha256()}),
        )
    }
}
struct Transition {
    menu: Option<usize>,
    action: usize,
    page: PageObservation,
}
pub(in super::super) struct First {
    trace: Trace,
    initial: usize,
    before_count: u32,
    opened: NativeBrowserOpen,
    ready: usize,
    settings: SettingsObservation,
    initial_page: PageObservation,
    transitions: Vec<Transition>,
    left_at: Instant,
}
impl First {
    pub fn counts(&self) -> (u32, u32) {
        let (c, a) = self.trace.counts();
        (c + 3, a + 1)
    }
    fn final_page(&self) -> Result<&PageObservation, String> {
        self.transitions
            .last()
            .map(|v| &v.page)
            .ok_or_else(|| "browser return final owned page absent".into())
    }
    pub fn guard(&self, t: &NativeUiTranscript) -> Result<(), String> {
        need(
            self.trace.phase() == Phase::First && self.initial == 0 && self.before_count < 128,
            "browser return first history lost its source phase or original normal-tab baseline",
        )?;
        self.trace.guard(t)?;
        self.opened.require_transcript(t)?;
        need(
            self.opened.fixture() == NativeBrowserFixture::Navigation
                && crate::runtime_plan::firefox_wait_result::firefox_activity_start(
                    self.opened.activity_output(),
                )?
                .is_some()
                && counter(self.trace.body(self.initial)?, false)?.map(|v| v.0)
                    == Some(self.before_count),
            "browser return requires the actual normal navigation open and original complete counter",
        )?;
        let url = self.opened.url();
        let count = self.before_count + 1;
        controls::require_page(self.trace.body(self.ready)?, Page::A, url, count)?;
        self.settings.guard(&self.trace, url, count)?;
        need(
            self.initial < self.ready
                && self.ready < self.settings.start()
                && self.settings.end() <= self.trace.image(self.initial_page.frame)?.before,
            "browser return initial open/settings/rendered-page chronology differs",
        )?;
        self.initial_page.guard(&self.trace, url, count)?;
        need(
            self.initial_page.page == Page::A && self.transitions.len() == 4,
            "browser return requires the complete link/Back/Forward/Back route",
        )?;
        let mut previous = &self.initial_page;
        for (index, (step, (role, page))) in self
            .transitions
            .iter()
            .zip([
                (Role::Link, Page::B),
                (Role::Back, Page::A),
                (Role::Forward, Page::B),
                (Role::Back, Page::A),
            ])
            .enumerate()
        {
            let before = self.trace.image(previous.frame)?.after;
            need(
                step.page.page == page
                    && self.trace.role(step.action)? == role
                    && before < step.action
                    && step.action < self.trace.image(step.page.frame)?.before,
                "browser return navigation order or source action differs",
            )?;
            if let Some(menu) = step.menu {
                need(
                    role != Role::Link
                        && self.trace.role(menu)? == Role::Menu
                        && self.trace.origin(menu)? == before
                        && before < menu
                        && menu < step.action
                        && menu < self.trace.origin(step.action)?,
                    "browser Back/Forward lacks its actual intervening toolbar menu",
                )?;
            } else {
                need(
                    role == Role::Link && self.trace.origin(step.action)? == before,
                    "browser link navigation is detached from the actual owned source anchor",
                )?;
            }
            step.page.guard(&self.trace, url, count)?;
            if page == Page::A {
                self.initial_page
                    .same_heading(&self.trace, &step.page, &self.trace)?;
            } else if index == 2 {
                self.transitions[0]
                    .page
                    .same_heading(&self.trace, &step.page, &self.trace)?;
            }
            previous = &step.page;
        }
        need(
            self.trace.region(self.initial_page.frame, 0)?.sha256()
                != self
                    .trace
                    .region(self.transitions[0].page.frame, 0)?
                    .sha256(),
            "browser two source fixtures have no distinct actual rendered heading pixels",
        )?;
        let outside = self.trace.roles(self.settings.end(), self.trace.len())?;
        need(
            outside
                == [
                    Role::Link,
                    Role::Menu,
                    Role::Back,
                    Role::Menu,
                    Role::Forward,
                    Role::Menu,
                    Role::Back,
                ]
                && self.trace.roles(0, self.settings.start())?.is_empty()
                && self.counts().0 <= max_commands(Phase::First)
                && self.counts().1 <= max_actions(Phase::First),
            "browser return first session contains an extra or unowned mutation",
        )
    }
    pub fn comparison(&self) -> Result<Value, String> {
        Ok(
            json!({"normal_open":self.opened.comparison()?,"original_normal_tab_count":self.before_count,
            "actual_preferences":self.settings.comparison(&self.trace)?,
            "first_page":self.initial_page.comparison(&self.trace)?,
            "actual_route":self.transitions.iter().map(|v|v.page.comparison(&self.trace)).collect::<Result<Vec<_>,_>>()?,
            "actual_native_observations":self.trace.comparison()?,"comparison_only":true}),
        )
    }
}
struct Cleanup {
    before: usize,
    counter: usize,
    tray: usize,
    close: usize,
    after: usize,
}
impl Cleanup {
    fn guard(&self, t: &Trace, url: &str, original: u32) -> Result<(), String> {
        controls::require_page(t.body(self.before)?, Page::A, url, original + 1)?;
        need(
            self.before < self.counter
                && self.counter < self.tray
                && self.tray < self.close
                && self.close < self.after
                && t.origin(self.counter)? == self.before
                && t.role(self.counter)? == Role::TabCounter(original + 1)
                && t.origin(self.close)? == self.tray
                && t.role(self.close)? == Role::CloseTab(original + 1)
                && counter(t.body(self.after)?, true)?
                    .or(counter(t.body(self.after)?, false)?)
                    .map(|v| v.0)
                    == Some(original),
            "browser return cleanup is not one source-owned selected-tab close restoring the original count",
        )?;
        // A second same-titled preexisting card would have made the original
        // selected close ambiguous. The closed card must now actually be absent.
        controls::require_owned_absent(t.body(self.after)?, url)
    }
}
pub(in super::super) struct Reopened {
    trace: Trace,
    page: PageObservation,
    at: Instant,
    settings: SettingsObservation,
    cleanup: Cleanup,
}
impl Reopened {
    pub fn counts(&self) -> (u32, u32) {
        self.trace.counts()
    }
    pub fn guard(&self, t: &NativeUiTranscript, first: &First) -> Result<(), String> {
        need(
            self.trace.phase() == Phase::Reopened,
            "browser reopened source phase differs",
        )?;
        self.trace.guard(t)?;
        let url = first.opened.url();
        let count = first.before_count + 1;
        self.page.guard(&self.trace, url, count)?;
        first
            .final_page()?
            .same_heading(&first.trace, &self.page, &self.trace)?;
        require_reopen_interval(first.settings.choice(&first.trace)?, first.left_at, self.at)?;
        self.settings.guard(&self.trace, url, count)?;
        first
            .settings
            .same_values(&first.trace, &self.settings, &self.trace)?;
        need(
            self.trace.image(self.page.frame)?.after < self.settings.start()
                && self.settings.end() <= self.cleanup.before,
            "browser actual reopened page/preferences/cleanup chronology differs",
        )?;
        self.cleanup.guard(&self.trace, url, first.before_count)?;
        need(
            self.trace.roles(0, self.settings.start())?.is_empty()
                && self.trace.roles(self.settings.end(), self.trace.len())?
                    == [Role::TabCounter(count), Role::CloseTab(count)]
                && self.counts().0 <= max_commands(Phase::Reopened)
                && self.counts().1 <= max_actions(Phase::Reopened),
            "browser normal reopen contains an extra or unowned action",
        )
    }
    pub fn comparison(&self) -> Result<Value, String> {
        Ok(
            json!({"reopened_owned_page":self.page.comparison(&self.trace)?,
            "actual_preferences":self.settings.comparison(&self.trace)?,
            "actual_owned_tab_closed":true,"actual_native_observations":self.trace.comparison()?,
            "comparison_only":true}),
        )
    }
}
fn require_reopen_interval(
    choice: OpeningChoice,
    left: Instant,
    reopened: Instant,
) -> Result<(), String> {
    let gap = reopened
        .checked_duration_since(left)
        .ok_or("browser reopen observation preceded leaving its actual page")?;
    need(
        !gap.is_zero()
            && matches!(choice, OpeningChoice::LastTab | OpeningChoice::FourHours)
            && (choice != OpeningChoice::FourHours || gap < Duration::from_secs(4 * 60 * 60)),
        "browser normal reopen does not fit the actual current opening-screen policy",
    )
}
fn wait_page(
    t: &mut Trace,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    page: Page,
    url: &str,
    count: u32,
    end: Instant,
) -> Result<usize, String> {
    // Read-only completion polls; no input or normal OpenBrowser retry.
    for _ in 0..8 {
        let at = t.dump(s, i, end)?;
        if controls::require_page(t.body(at)?, page, url, count).is_ok() {
            return Ok(at);
        }
    }
    Err("browser return actual complete URL/document/tab-count observation unavailable".into())
}
fn page(
    t: &mut Trace,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    p: Page,
    a_url: &str,
    count: u32,
    end: Instant,
) -> Result<PageObservation, String> {
    let result = PageObservation {
        frame: t.frame(s, i, FrameKind::Page(p), end)?,
        page: p,
    };
    result.guard(t, a_url, count)?;
    Ok(result)
}
pub(in super::super) fn run_first(
    s: &mut NativeUiSession<'_, '_>,
    i: &mut NativeApplicationInspector,
    end: Instant,
) -> Result<First, String> {
    before(end)?;
    let mut t = Trace::new(Phase::First);
    let initial = t.dump(s, i, end)?;
    let before_count = counter(t.body(initial)?, false)?
        .map(|v| v.0)
        .filter(|v| *v < 128)
        .ok_or("browser return original normal-tab baseline absent")?;
    let opened = s.open_browser_fixture(i, NativeBrowserFixture::Navigation)?;
    need(
        crate::runtime_plan::firefox_wait_result::firefox_activity_start(opened.activity_output())?
            .is_some(),
        "browser return normal open lacks its actual Firefox wait result",
    )?;
    let url = opened.url().to_owned();
    let count = before_count + 1;
    let ready = wait_page(&mut t, s, i, Page::A, &url, count, end)?;
    let settings = settings::observe(&mut t, s, i, ready, &url, count, end)?;
    let initial_page = page(&mut t, s, i, Page::A, &url, count, end)?;
    let mut previous = initial_page.frame;
    let mut transitions = Vec::new();
    for (role, p) in [
        (Role::Link, Page::B),
        (Role::Back, Page::A),
        (Role::Forward, Page::B),
        (Role::Back, Page::A),
    ] {
        let origin = t.image(previous)?.after;
        let (menu, origin) = if role == Role::Link {
            (None, origin)
        } else {
            let menu = t.perform(s, i, origin, Role::Menu, end)?;
            (Some(menu), t.dump(s, i, end)?)
        };
        let action = t.perform(s, i, origin, role, end)?;
        wait_page(
            &mut t,
            s,
            i,
            p,
            if p == Page::A { &url } else { B_URL },
            count,
            end,
        )?;
        let observed = page(&mut t, s, i, p, &url, count, end)?;
        previous = observed.frame;
        transitions.push(Transition {
            menu,
            action,
            page: observed,
        });
    }
    before(end)?;
    Ok(First {
        trace: t,
        initial,
        before_count,
        opened,
        ready,
        settings,
        initial_page,
        transitions,
        left_at: Instant::now(),
    })
}
pub(in super::super) fn run_reopened(
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    first: &First,
    end: Instant,
) -> Result<Reopened, String> {
    before(end)?;
    let mut t = Trace::new(Phase::Reopened);
    let url = first.opened.url();
    let count = first.before_count + 1;
    wait_page(&mut t, s, i, Page::A, url, count, end)?;
    let observed = page(&mut t, s, i, Page::A, url, count, end)?;
    let at = Instant::now();
    require_reopen_interval(first.settings.choice(&first.trace)?, first.left_at, at)?;
    let origin = t.image(observed.frame)?.after;
    let settings = settings::observe(&mut t, s, i, origin, url, count, end)?;
    first.settings.same_values(&first.trace, &settings, &t)?;
    let before = t.dump(s, i, end)?;
    controls::require_page(t.body(before)?, Page::A, url, count)?;
    let counter_click = t.perform(s, i, before, Role::TabCounter(count), end)?;
    let tray = t.dump(s, i, end)?;
    let close = t.perform(s, i, tray, Role::CloseTab(count), end)?;
    let after = t.dump(s, i, end)?;
    let cleanup = Cleanup {
        before,
        counter: counter_click,
        tray,
        close,
        after,
    };
    cleanup.guard(&t, url, first.before_count)?;
    before_end(end)?;
    Ok(Reopened {
        trace: t,
        page: observed,
        at,
        settings,
        cleanup,
    })
}
fn before_end(end: Instant) -> Result<(), String> {
    before(end)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn browser_return_reopen_uses_observed_policy_and_monotonic_actual_elapsed_interval() {
        let start = Instant::now();
        require_reopen_interval(
            OpeningChoice::LastTab,
            start,
            start + Duration::from_secs(1),
        )
        .unwrap();
        require_reopen_interval(
            OpeningChoice::FourHours,
            start,
            start + Duration::from_secs(14399),
        )
        .unwrap();
        assert!(
            require_reopen_interval(
                OpeningChoice::Homepage,
                start,
                start + Duration::from_secs(1)
            )
            .is_err()
        );
        assert!(
            require_reopen_interval(
                OpeningChoice::FourHours,
                start,
                start + Duration::from_secs(14400)
            )
            .is_err()
        );
        assert!(require_reopen_interval(OpeningChoice::LastTab, start, start).is_err());
        assert!(
            require_reopen_interval(
                OpeningChoice::LastTab,
                start + Duration::from_secs(1),
                start
            )
            .is_err()
        );
    }
    #[test]
    fn browser_return_each_actual_session_stays_below_unchanged_native_command_and_journal_caps() {
        assert_eq!(max_commands(Phase::First), 340);
        assert_eq!(max_commands(Phase::Reopened), 213);
        for p in [Phase::First, Phase::Reopened] {
            let actual_max = 39 + max_commands(p);
            assert!(actual_max < 512);
            assert!(4 * actual_max as usize + 16 + captures(p) * 2 < 4096);
        }
        assert_eq!(additional_window_seconds(Phase::First), 11150);
        assert_eq!(additional_window_seconds(Phase::Reopened), 6910);
    }
}
