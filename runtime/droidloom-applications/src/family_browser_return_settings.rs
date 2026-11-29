//! Read current browser preferences through native UI; never select a radio,
//! toggle, reset button, data-clear command or stored preference file.
use super::super::pixels::need;
use super::controls::{self, FrameKind, OpeningChoice, Page, Role, SettingsPage};
use super::trace::Trace;
use droidloom_supervisor::control::{NativeApplicationInspector, NativeUiSession};
use serde_json::{Value, json};
use std::time::Instant;

pub(super) struct SettingsObservation {
    start: usize,
    end: usize,
    opening: usize,
    closing: usize,
    returned: usize,
}
impl SettingsObservation {
    pub fn choice(&self, t: &Trace) -> Result<OpeningChoice, String> {
        let f = t.image(self.opening)?;
        controls::opening_choice(&controls::opening(t.body(f.before)?)?)
    }
    pub fn start(&self) -> usize {
        self.start
    }
    pub fn end(&self) -> usize {
        self.end
    }
    pub fn guard(&self, t: &Trace, url: &str, count: u32) -> Result<(), String> {
        let opening = t.image(self.opening)?;
        let closing = t.image(self.closing)?;
        need(
            opening.kind == FrameKind::Opening
                && closing.kind == FrameKind::Closing
                && self.start <= opening.before
                && opening.after < closing.before
                && closing.after < self.returned
                && self.returned < self.end,
            "browser current preference images lost their actual sequential native bounds",
        )?;
        let a = controls::opening(t.body(opening.before)?)?;
        let z = controls::opening(t.body(opening.after)?)?;
        let c = controls::closing(t.body(closing.before)?)?;
        let d = controls::closing(t.body(closing.after)?)?;
        need(
            a == z && c == d && c.selected == 0,
            "browser return requires stable actual Opening-screen radios and Close-tabs Never",
        )?;
        need(
            matches!(
                controls::opening_choice(&a)?,
                OpeningChoice::LastTab | OpeningChoice::FourHours
            ),
            "browser homepage-always setting needs its own actual owned-tab reopen path",
        )?;
        let roles = t.roles(self.start, self.end)?;
        let navigation: Vec<_> = roles
            .into_iter()
            .filter(|r| !matches!(r, Role::Scroll(_)))
            .collect();
        need(
            navigation
                == [
                    Role::Menu,
                    Role::Settings,
                    Role::Homepage,
                    Role::Up,
                    Role::Tabs,
                    Role::Up,
                    Role::Up,
                ],
            "browser current settings observation attempted an unowned action or changed preferences",
        )?;
        controls::require_page(t.body(self.returned)?, Page::A, url, count)
    }
    pub fn same_values(&self, t: &Trace, next: &Self, n: &Trace) -> Result<(), String> {
        let opening = |t: &Trace, s: &Self| -> Result<usize, String> {
            Ok(controls::opening(t.body(t.image(s.opening)?.before)?)?.selected)
        };
        let closing = |t: &Trace, s: &Self| -> Result<usize, String> {
            Ok(controls::closing(t.body(t.image(s.closing)?.before)?)?.selected)
        };
        need(
            opening(t, self)? == opening(n, next)? && closing(t, self)? == closing(n, next)?,
            "browser current opening/tab-retention preference values changed across normal reopen",
        )
    }
    pub fn comparison(&self, t: &Trace) -> Result<Value, String> {
        Ok(
            json!({"opening_choice":self.choice(t)?,"close_tabs":"actual_checked_never",
            "opening_frame":self.opening,"closing_frame":self.closing,
            "actual_readonly_source_roles":t.roles(self.start,self.end)?,
            "radio_toggle_preference_write_or_default_inference":false,
            "comparison_only":true}),
        )
    }
}
fn click(
    t: &mut Trace,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    origin: usize,
    role: Role,
    end: Instant,
) -> Result<usize, String> {
    t.perform(s, i, origin, role, end)?;
    t.dump(s, i, end)
}
fn find_link(
    t: &mut Trace,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    mut at: usize,
    role: Role,
    end: Instant,
) -> Result<usize, String> {
    for step in 0..=8 {
        if controls::select(t.body(at)?, role).is_ok() {
            return Ok(at);
        }
        need(
            step < 8,
            "browser settings navigation control absent after its finite readonly scan",
        )?;
        t.perform(s, i, at, Role::Scroll(SettingsPage::Main), end)?;
        at = t.dump(s, i, end)?;
    }
    Err("browser settings bounded scan exhausted".into())
}
fn find_group(
    t: &mut Trace,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    mut at: usize,
    kind: FrameKind,
    end: Instant,
) -> Result<usize, String> {
    let page = if kind == FrameKind::Opening {
        SettingsPage::Homepage
    } else {
        SettingsPage::Tabs
    };
    for step in 0..=8 {
        if controls::frame_nodes(t.body(at)?, kind).is_ok() {
            return Ok(at);
        }
        need(
            step < 8,
            "browser actual preference radio group absent after its finite readonly scan",
        )?;
        t.perform(s, i, at, Role::Scroll(page), end)?;
        at = t.dump(s, i, end)?;
    }
    Err("browser preference bounded scan exhausted".into())
}
pub(super) fn observe(
    t: &mut Trace,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    origin: usize,
    url: &str,
    count: u32,
    end: Instant,
) -> Result<SettingsObservation, String> {
    controls::require_page(t.body(origin)?, Page::A, url, count)?;
    let start = t.len();
    let menu = click(t, s, i, origin, Role::Menu, end)?;
    let main = click(t, s, i, menu, Role::Settings, end)?;
    let home_link = find_link(t, s, i, main, Role::Homepage, end)?;
    let home = click(t, s, i, home_link, Role::Homepage, end)?;
    find_group(t, s, i, home, FrameKind::Opening, end)?;
    let opening = t.frame(s, i, FrameKind::Opening, end)?;
    let opening_after = t.image(opening)?.after;
    let main = click(t, s, i, opening_after, Role::Up, end)?;
    let tabs_link = find_link(t, s, i, main, Role::Tabs, end)?;
    let tabs = click(t, s, i, tabs_link, Role::Tabs, end)?;
    find_group(t, s, i, tabs, FrameKind::Closing, end)?;
    let closing = t.frame(s, i, FrameKind::Closing, end)?;
    let closing_after = t.image(closing)?.after;
    let main = click(t, s, i, closing_after, Role::Up, end)?;
    let returned = click(t, s, i, main, Role::Up, end)?;
    let result = SettingsObservation {
        start,
        end: t.len(),
        opening,
        closing,
        returned,
    };
    result.guard(t, url, count)?;
    Ok(result)
}
