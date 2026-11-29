//! One normal, explicitly declared existing conversation, with an original-empty
//! unsent draft. Only exact text owned by this execution can be cleared. No
//! recipient selection, send, post, upload, or intent exists in this executor.
use super::*;
use std::time::Duration;

const INPUT: &str = "kb_rich_text_content";
const BODY: &str = "chat_message_list_container";
const HEADER: &str = "chat_titlebar_container";
const NONCE_BYTES: usize = 16;
const PREFIXES: [&str; 2] = ["草稿原文 中文验证 αβγ ", "修订内容 第二阶段 Δ测试 "];
pub(super) const CLEANUP_SECONDS: u64 = 8 * 100 + 2 * 170;

pub(super) fn structural(n: &Value) -> bool {
    [INPUT, BODY, HEADER, "title_zone"]
        .iter()
        .any(|id| resource(n, id))
}
fn nonce_valid(value: &str) -> bool {
    value.len() == NONCE_BYTES * 2
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(super) fn allowed_text(value: &str) -> bool {
    value.is_empty()
        || PREFIXES
            .iter()
            .any(|prefix| value.strip_prefix(prefix).is_some_and(nonce_valid))
}
fn owned_text(nonce: &str, edited: bool) -> String {
    format!("{}{nonce}", PREFIXES[usize::from(edited)])
}
fn cleanup_text(value: &str, nonce: &str) -> bool {
    nonce_valid(nonce)
        && (value.is_empty()
            || value == owned_text(nonce, false)
            || value == owned_text(nonce, true))
}
fn new_nonce(session: &NativeUiSession<'_, '_>) -> Result<String, String> {
    let bytes = session.owned_comparison_nonce()?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}
fn declared<'a>(
    fixture: &'a FeishuReadonlyFixture,
) -> Result<&'a droidloom_supervisor::working_qualification::FeishuOwnedUnsentDraft, String> {
    fixture
        .owned_unsent_draft
        .as_ref()
        .ok_or("owned draft comparison is absent".into())
}
fn same_workspace(fixture: &FeishuReadonlyFixture, workspace: &WorkspaceIdentity) -> bool {
    fixture.workspace_name == workspace.tenant && fixture.account_name == workspace.account
}
fn one<'a>(
    ns: &'a [Value],
    predicate: impl Fn(&Value) -> bool,
    why: &str,
) -> Result<&'a Value, String> {
    let mut found = ns.iter().filter(|n| usable(n) && predicate(n));
    let first = found.next().ok_or_else(|| why.to_owned())?;
    need(found.next().is_none(), why)?;
    Ok(first)
}
fn readonly(n: &Value) -> bool {
    n["editable"] == false && n["checkable"] != true
}
fn editor_node<'a>(body: &'a Value, expected: &str) -> Result<&'a Value, String> {
    let ns = nodes(body)?;
    let editor = one(
        ns,
        |n| resource(n, INPUT),
        "one actual original Feishu composer is required",
    )?;
    need(
        editor["editable"] == true
            && editor["password"] == false
            && text(editor, "class").contains("EditText")
            && text(editor, "text") == expected
            && ns
                .iter()
                .filter(|n| usable(n) && n["editable"] == true)
                .count()
                == 1,
        "draft composer is nonempty, ambiguous, a password, or a different actual editor",
    )?;
    Ok(editor)
}
struct Shape<'a> {
    editor: &'a Value,
    title: &'a Value,
    marker: &'a Value,
    messages: Vec<&'a Value>,
    header: Rect,
    body: Rect,
    input: Rect,
}
fn shape<'a>(
    body: &'a Value,
    fixture: &FeishuReadonlyFixture,
    nonce: &str,
    expected: &str,
) -> Result<Shape<'a>, String> {
    let d = declared(fixture)?;
    let ns = nodes(body)?;
    need(
        !authentication_surface(body)?,
        "draft surface is authentication, not the authorized conversation",
    )?;
    let window = Rect::parse(&body["window_context"]["selected_window"]["bounds"])?;
    let header_node = one(
        ns,
        |n| readonly(n) && resource(n, HEADER),
        "one actual chat header is required",
    )?;
    let body_node = one(
        ns,
        |n| readonly(n) && resource(n, BODY),
        "one actual message list is required",
    )?;
    let editor = editor_node(body, expected)?;
    let header = Rect::parse(&header_node["bounds_array"])?;
    let messages = Rect::parse(&body_node["bounds_array"])?;
    let input = Rect::parse(&editor["bounds_array"])?;
    need(
        window.contains(header)
            && window.contains(messages)
            && window.contains(input)
            && header.height() <= window.height() / 3
            && header.0[3] <= messages.0[1]
            && messages.0[3] <= input.0[1]
            && input.height() <= window.height() / 3,
        "draft header, existing messages and composer do not form the actual separate chat regions",
    )?;
    let in_header = |n: &Value| {
        readonly(n) && Rect::parse(&n["bounds_array"]).is_ok_and(|r| header.contains(r))
    };
    let title = one(
        ns,
        |n| in_header(n) && text(n, "text") == d.conversation_title,
        "draft conversation title differs or is ambiguous",
    )?;
    let marker = one(
        ns,
        |n| in_header(n) && text(n, "text") == d.conversation_header_marker,
        "draft conversation independent header identity differs",
    )?;
    let mut message_nodes = Vec::new();
    for wanted in &d.existing_message_markers {
        let found = one(
            ns,
            |n| {
                readonly(n)
                    && text(n, "text") == wanted
                    && Rect::parse(&n["bounds_array"]).is_ok_and(|r| messages.contains(r))
            },
            "declared existing message is absent, duplicated, or outside the message list",
        )?;
        message_nodes.push(found);
    }
    need(
        !ns.iter().any(|n| {
            usable(n)
                && Rect::parse(&n["bounds_array"]).is_ok_and(|r| messages.contains(r))
                && [text(n, "text"), text(n, "content-desc")]
                    .iter()
                    .any(|value| value.contains(nonce))
        }),
        "owned unsent draft token appeared in the actual message history",
    )?;
    Ok(Shape {
        editor,
        title,
        marker,
        messages: message_nodes,
        header,
        body: messages,
        input,
    })
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct ChatView {
    header: Rect,
    body: Rect,
    input: Rect,
    body_sha256: String,
    body_pixels_sha256: String,
    editor_pixels_sha256: Option<String>,
}
fn chat(
    trace: &Trace,
    frame: usize,
    fixture: &FeishuReadonlyFixture,
    nonce: &str,
    expected: &str,
) -> Result<ChatView, String> {
    let f = trace.frames.get(frame).ok_or("draft frame is absent")?;
    let actual = shape(trace.body(f.after)?, fixture, nonce, expected)?;
    shape(trace.body(f.before)?, fixture, nonce, expected)?;
    need(
        trace.rendered(frame, actual.title)
            && trace.rendered(frame, actual.marker)
            && actual.messages.iter().all(|n| trace.rendered(frame, n))
            && (expected.is_empty() || trace.rendered(frame, actual.editor)),
        "draft identity, existing messages or composed Unicode lack their actual bracketed decoded pixels",
    )?;
    let mut messages = nodes(trace.body(f.after)?)?
        .iter()
        .filter(|n| usable(n) && readonly(n))
        .filter(|n| Rect::parse(&n["bounds_array"]).is_ok_and(|r| actual.body.contains(r)))
        .filter(|n| !text(n, "text").is_empty() || !text(n, "content-desc").is_empty())
        .map(|n| {
            (
                text(n, "resource-id"),
                text(n, "class"),
                text(n, "text"),
                text(n, "content-desc"),
            )
        })
        .collect::<Vec<_>>();
    messages.sort();
    need(
        !messages.is_empty(),
        "draft message history is not positively observed",
    )?;
    Ok(ChatView {
        header: actual.header,
        body: actual.body,
        input: actual.input,
        body_sha256: digest(&serde_json::to_vec(&messages).map_err(|e| e.to_string())?),
        body_pixels_sha256: f
            .patches
            .get(&actual.body)
            .ok_or("draft existing message list pixels are absent")?
            .sha256
            .clone(),
        editor_pixels_sha256: f.patches.get(&actual.input).map(|p| p.sha256.clone()),
    })
}
fn declared_message_image(
    trace: &Trace,
    frame: usize,
    fixture: &FeishuReadonlyFixture,
    view: &ChatView,
) -> Result<(), String> {
    let target = declared(fixture)?
        .message_rgb()
        .map_err(|error| error.to_string())?;
    let actual = trace
        .frames
        .get(frame)
        .and_then(|f| f.patches.get(&view.body))
        .ok_or("declared conversation message image was not actually captured")?;
    need(
        document::image_matches(actual, &target),
        "same-name conversation did not render the independently declared existing message image",
    )
}
fn empty_composer_matches(
    original_input: Rect,
    original: &Patch,
    input: Rect,
    actual: &Patch,
) -> bool {
    original_input == input
        && original.rgb.len() == 768
        && actual.rgb.len() == 768
        && digest(&original.rgb) == original.sha256
        && digest(&actual.rgb) == actual.sha256
        && !materially_changed(original, actual)
}
fn editor_patch(trace: &Trace, frame: usize, input: Rect) -> Result<&Patch, String> {
    trace
        .frames
        .get(frame)
        .and_then(|f| f.patches.get(&input))
        .ok_or("actual empty composer decoded pixels are absent")
        .map_err(str::to_owned)
}
fn same_messages(before: &ChatView, after: &ChatView) -> bool {
    before.header == after.header
        && before.body == after.body
        && before.input == after.input
        && before.body_sha256 == after.body_sha256
        && before.body_pixels_sha256 == after.body_pixels_sha256
}
fn editor(trace: &Trace, origin: usize, expected: &str) -> Result<Target, String> {
    let n = editor_node(trace.body(origin)?, expected)?;
    choose(trace, origin, Role::DraftInput, n, None)?
        .ok_or("draft input has no unique normal selector".into())
}
fn conversation(
    trace: &Trace,
    frame: usize,
    fixture: &FeishuReadonlyFixture,
) -> Result<Target, String> {
    let d = declared(fixture)?;
    let f = trace
        .frames
        .get(frame)
        .ok_or("draft Messages frame absent")?;
    need(
        workspace(trace, frame)?.is_some_and(|w| same_workspace(fixture, &w))
            && page_content(trace, frame, Page::Messages)?.is_some(),
        "owned draft requires the actual declared account in Messages",
    )?;
    let ns = nodes(trace.body(f.after)?)?;
    let title = one(
        ns,
        |n| readonly(n) && text(n, "text") == d.conversation_title && trace.rendered(frame, n),
        "declared existing conversation title is absent or ambiguous",
    )?;
    let marker = one(
        ns,
        |n| readonly(n) && text(n, "text") == d.conversation_row_marker && trace.rendered(frame, n),
        "declared existing conversation preview is absent or ambiguous",
    )?;
    let tr = Rect::parse(&title["bounds_array"])?;
    let mr = Rect::parse(&marker["bounds_array"])?;
    let mut cards = ns
        .iter()
        .filter(|n| usable(n) && readonly(n) && n["clickable"] == true)
        .filter_map(|n| Rect::parse(&n["bounds_array"]).ok())
        .filter(|r| {
            r.contains(tr)
                && r.contains(mr)
                && f.window.contains(*r)
                && r.height() <= f.window.height() / 4
                && r.0[1] >= f.window.0[1] + f.window.height() / 10
        })
        .collect::<Vec<_>>();
    cards.sort_by_key(|r| r.area());
    cards.dedup();
    let card = cards
        .first()
        .copied()
        .ok_or("declared title and preview do not belong to one bounded existing conversation")?;
    choose(trace, f.after, Role::Conversation, title, Some(card))?
        .ok_or("existing conversation has no unique normal selector".into())
}
fn back(
    trace: &Trace,
    origin: usize,
    fixture: &FeishuReadonlyFixture,
    nonce: &str,
) -> Result<Target, String> {
    let actual = shape(trace.body(origin)?, fixture, nonce, "")?;
    let ns = nodes(trace.body(origin)?)?;
    let n = one(
        ns,
        |n| {
            back_node(n)
                && Rect::parse(&n["bounds_array"])
                    .is_ok_and(|r| actual.header.contains(r) && r.area() * 3 < actual.header.area())
        },
        "one real normal Back button must be inside the empty-draft chat header",
    )?;
    choose(trace, origin, Role::Back, n, None)?
        .ok_or("draft Back control has no unique normal selector".into())
}
fn back_node(n: &Value) -> bool {
    let labels = ["返回", "back", "navigate up"];
    let label = norm(text(n, "text"));
    let description = norm(text(n, "content-desc"));
    readonly(n)
        && n["clickable"] == true
        && (text(n, "class").contains("Image") || text(n, "class").contains("Button"))
        && (label.is_empty() || labels.contains(&label.as_str()))
        && (labels.contains(&description.as_str())
            || (resource(n, "iv_back") && description.is_empty()))
}
fn action(
    trace: &Trace,
    index: usize,
    target: Target,
    op: Operation,
    written: Option<&str>,
) -> Result<(), String> {
    let s = trace.steps.get(index).ok_or("draft action absent")?;
    need(
        s.op == op
            && s.written.as_deref() == written
            && target.origin < index
            && s.target
                .as_ref()
                .is_some_and(|(origin, role, node, container)| {
                    *origin == target.origin
                        && *role == target.role
                        && node == &target.node
                        && *container == target.container
                }),
        "draft action detached from its exact observed source choice",
    )
}
fn home(
    trace: &Trace,
    origin: usize,
    frame: usize,
    fixture: &FeishuReadonlyFixture,
) -> Result<(), String> {
    need(
        workspace(trace, frame)?.is_some_and(|w| same_workspace(fixture, &w))
            && page_content(trace, frame, Page::Messages)?.map(|p| p.body_sha256)
                == page_content(trace, origin, Page::Messages)?.map(|p| p.body_sha256),
        "owned draft did not return to the unchanged actual Messages workspace",
    )?;
    conversation(trace, frame, fixture)?;
    Ok(())
}
pub(super) struct DraftReopen {
    origin: usize,
    opened: usize,
    empty: usize,
    returned: usize,
    home: usize,
}
pub(super) struct DraftExecution {
    fixture: FeishuReadonlyFixture,
    nonce: String,
    origin: usize,
    opened: usize,
    initial: usize,
    original: ChatView,
    empty_editor: Patch,
    writes: [usize; 4],
    frames: [usize; 4],
    views: [ChatView; 4],
    returned: usize,
    home: usize,
}
impl DraftExecution {
    pub(super) fn origin(&self) -> usize {
        self.origin
    }
    pub(super) fn final_frame(&self) -> usize {
        self.home
    }
    pub(super) fn actions(&self) -> u32 {
        6
    }
    pub(super) fn guard(&self, trace: &Trace, identity: &WorkspaceIdentity) -> Result<(), String> {
        self.fixture.validate().map_err(|e| e.to_string())?;
        need(
            same_workspace(&self.fixture, identity) && nonce_valid(&self.nonce),
            "owned draft fixture/workspace/token changed",
        )?;
        action(
            trace,
            self.opened,
            conversation(trace, self.origin, &self.fixture)?,
            Operation::Click,
            None,
        )?;
        let f = |n: usize| trace.frames.get(n).ok_or("owned draft frame absent");
        need(
            self.initial == self.origin + 1
                && self.frames
                    == [
                        self.initial + 1,
                        self.initial + 2,
                        self.initial + 3,
                        self.initial + 4,
                    ]
                && self.home == self.initial + 5
                && f(self.origin)?.after < self.opened
                && self.opened < f(self.initial)?.before,
            "owned draft frame chronology differs",
        )?;
        need(
            chat(trace, self.initial, &self.fixture, &self.nonce, "")? == self.original,
            "original empty draft evidence changed",
        )?;
        declared_message_image(trace, self.initial, &self.fixture, &self.original)?;
        let initial_empty = editor_patch(trace, self.initial, self.original.input)?;
        need(
            initial_empty.sha256 == self.empty_editor.sha256
                && initial_empty.rgb == self.empty_editor.rgb,
            "original empty composer pixels detached from the actual first frame",
        )?;
        let a = owned_text(&self.nonce, false);
        let b = owned_text(&self.nonce, true);
        let old = ["", a.as_str(), b.as_str(), a.as_str()];
        let new = [a.as_str(), b.as_str(), a.as_str(), ""];
        let mut prior = self.initial;
        for n in 0..4 {
            action(
                trace,
                self.writes[n],
                editor(trace, f(prior)?.after, old[n])?,
                Operation::SetText,
                Some(new[n]),
            )?;
            need(
                f(prior)?.after < self.writes[n]
                    && self.writes[n] < f(self.frames[n])?.before
                    && chat(trace, self.frames[n], &self.fixture, &self.nonce, new[n])?
                        == self.views[n],
                "owned draft reversible edit/readback order differs",
            )?;
            prior = self.frames[n];
        }
        need(
            empty_composer_matches(
                self.original.input,
                initial_empty,
                self.views[3].input,
                editor_patch(trace, self.frames[3], self.views[3].input)?,
            ),
            "cleared draft lacks the original empty composer geometry and rendered pixels",
        )?;
        let a_patch = f(self.frames[0])?
            .patches
            .get(&self.views[0].input)
            .ok_or("draft first Unicode pixels absent")?;
        let b_patch = f(self.frames[1])?
            .patches
            .get(&self.views[1].input)
            .ok_or("draft edited Unicode pixels absent")?;
        let restored = f(self.frames[2])?
            .patches
            .get(&self.views[2].input)
            .ok_or("draft restored Unicode pixels absent")?;
        need(
            self.views[0].input == self.views[1].input
                && self.views[0].input == self.views[2].input
                && materially_changed(a_patch, b_patch)
                && !materially_changed(a_patch, restored),
            "owned draft lacks changed rendered edit and restored original empty composer",
        )?;
        action(
            trace,
            self.returned,
            back(trace, f(prior)?.after, &self.fixture, &self.nonce)?,
            Operation::Click,
            None,
        )?;
        need(
            f(prior)?.after < self.returned && self.returned < f(self.home)?.before,
            "draft return precedes actual Back",
        )?;
        home(trace, self.origin, self.home, &self.fixture)
    }
    pub(super) fn reopen(
        &self,
        trace: &mut Trace,
        s: &mut NativeUiSession<'_, '_>,
        i: &NativeApplicationInspector,
        origin: usize,
        end: Instant,
    ) -> Result<DraftReopen, String> {
        let target = conversation(trace, origin, &self.fixture)?;
        let opened = trace.perform(s, i, target, Operation::Click, None, end)?;
        let empty = trace.frame(s, i, end)?;
        self.require_empty_reopen(trace, empty)?;
        let target = back(trace, trace.frames[empty].after, &self.fixture, &self.nonce)?;
        let returned = trace.perform(s, i, target, Operation::Click, None, end)?;
        let home_frame = trace.frame(s, i, end)?;
        home(trace, origin, home_frame, &self.fixture)?;
        let out = DraftReopen {
            origin,
            opened,
            empty,
            returned,
            home: home_frame,
        };
        self.guard_reopen(trace, &out)?;
        Ok(out)
    }
    pub(super) fn guard_reopen(&self, trace: &Trace, reopened: &DraftReopen) -> Result<(), String> {
        let f = |n: usize| {
            trace
                .frames
                .get(n)
                .ok_or("reopened owned draft frame absent")
        };
        need(
            trace.second
                && reopened.origin == 0
                && reopened.empty == 1
                && reopened.home == 2
                && trace.frames.len() == 3
                && f(reopened.origin)?.after < reopened.opened
                && reopened.opened < f(reopened.empty)?.before
                && f(reopened.empty)?.after < reopened.returned
                && reopened.returned < f(reopened.home)?.before,
            "draft reopen lacks one actual distinct complete empty-draft roundtrip",
        )?;
        action(
            trace,
            reopened.opened,
            conversation(trace, reopened.origin, &self.fixture)?,
            Operation::Click,
            None,
        )?;
        self.require_empty_reopen(trace, reopened.empty)?;
        action(
            trace,
            reopened.returned,
            back(trace, f(reopened.empty)?.after, &self.fixture, &self.nonce)?,
            Operation::Click,
            None,
        )?;
        home(trace, reopened.origin, reopened.home, &self.fixture)
    }
    fn require_empty_reopen(&self, trace: &Trace, frame: usize) -> Result<(), String> {
        let current = chat(trace, frame, &self.fixture, &self.nonce, "")?;
        need(
            same_messages(&self.original, &current)
                && empty_composer_matches(
                    self.original.input,
                    &self.empty_editor,
                    current.input,
                    editor_patch(trace, frame, current.input)?,
                ),
            "separate reopen did not retain original empty composer pixels, geometry and messages",
        )
    }
    pub(super) fn comparison(&self) -> Value {
        json!({"normal_declared_fixture_sha256":digest(&serde_json::to_vec(&self.fixture).unwrap()),
            "conversation_title_sha256":digest(declared(&self.fixture).unwrap().conversation_title.as_bytes()),
            "owned_nonce_sha256":digest(self.nonce.as_bytes()),"original_empty_draft":true,
            "rendered_unicode_edit_and_reversal":true,"original_empty_restored_before_close":true,
            "original_empty_editor_pixels_sha256":self.empty_editor.sha256,
            "final_empty_editor_geometry_and_pixels_match_original":true,
            "existing_message_body_sha256":self.original.body_sha256,"existing_message_pixels_sha256":self.original.body_pixels_sha256,
            "recipient_selected_or_send_attempted":false,"comparison_is_observation_authority":false})
    }
}

fn cleanup(
    trace: &mut Trace,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    fixture: &FeishuReadonlyFixture,
    nonce: &str,
    origin: usize,
    original_input: Rect,
    original_empty_editor: &Patch,
    end: Instant,
) -> Result<(), String> {
    // This is used only after a write was attempted from a positively observed
    // empty editor. Never erase unknown text, and never resume the failed gate.
    let at = trace.dump(s, i, end)?;
    let ns = nodes(trace.body(at)?)?;
    let n = one(
        ns,
        |n| resource(n, INPUT),
        "failed draft cleanup cannot locate its original editor",
    )?;
    let value = text(n, "text").to_owned();
    need(
        cleanup_text(&value, nonce),
        "failed draft cleanup refuses non-owned text",
    )?;
    shape(trace.body(at)?, fixture, nonce, &value)?;
    if !value.is_empty() {
        let target = editor(trace, at, &value)?;
        trace.perform(s, i, target, Operation::SetText, Some(""), end)?;
    }
    let empty = trace.frame(s, i, end)?;
    let current = chat(trace, empty, fixture, nonce, "")?;
    need(
        empty_composer_matches(
            original_input,
            original_empty_editor,
            current.input,
            editor_patch(trace, empty, current.input)?,
        ),
        "failed draft cleanup lacks original empty composer geometry and rendered pixels",
    )?;
    let target = back(trace, trace.frames[empty].after, fixture, nonce)?;
    trace.perform(s, i, target, Operation::Click, None, end)?;
    let returned = trace.frame(s, i, end)?;
    home(trace, origin, returned, fixture)
}
pub(super) fn run(
    trace: &mut Trace,
    s: &mut NativeUiSession<'_, '_>,
    i: &NativeApplicationInspector,
    fixture: &FeishuReadonlyFixture,
    identity: &WorkspaceIdentity,
    origin: usize,
    end: Instant,
) -> Result<Option<DraftExecution>, String> {
    fixture.validate().map_err(|e| e.to_string())?;
    if fixture.owned_unsent_draft.is_none() || !same_workspace(fixture, identity) {
        return Ok(None);
    }
    let work_end = end
        .checked_sub(Duration::from_secs(CLEANUP_SECONDS))
        .filter(|e| Instant::now() < *e)
        .ok_or("owned draft lacks its original reserved failure-cleanup window")?;
    let nonce = new_nonce(s)?;
    let target = conversation(trace, origin, fixture)?;
    let opened = trace.perform(s, i, target, Operation::Click, None, work_end)?;
    let initial = trace.frame(s, i, work_end)?;
    let original = chat(trace, initial, fixture, &nonce, "")?;
    declared_message_image(trace, initial, fixture, &original)?;
    // Retain the actual initial decoded empty image before any write. Missing
    // pixels cannot become positive absence or a successful visual restoration.
    let original_input = original.input;
    let original_empty_editor = editor_patch(trace, initial, original_input)?.clone();
    let a = owned_text(&nonce, false);
    let b = owned_text(&nonce, true);
    let mut attempted = false;
    let result = (|| {
        let mut writes = Vec::new();
        let mut frames = Vec::new();
        let mut views = Vec::new();
        let mut prior = initial;
        for (old, new) in [
            ("", a.as_str()),
            (a.as_str(), b.as_str()),
            (b.as_str(), a.as_str()),
            (a.as_str(), ""),
        ] {
            let target = editor(trace, trace.frames[prior].after, old)?;
            attempted = true;
            writes.push(trace.perform(s, i, target, Operation::SetText, Some(new), work_end)?);
            let frame = trace.frame(s, i, work_end)?;
            views.push(chat(trace, frame, fixture, &nonce, new)?);
            frames.push(frame);
            prior = frame;
        }
        let target = back(trace, trace.frames[prior].after, fixture, &nonce)?;
        let returned = trace.perform(s, i, target, Operation::Click, None, work_end)?;
        let home = trace.frame(s, i, work_end)?;
        let out = DraftExecution {
            fixture: fixture.clone(),
            nonce: nonce.clone(),
            origin,
            opened,
            initial,
            original,
            empty_editor: original_empty_editor.clone(),
            writes: writes.try_into().map_err(|_| "draft write count differs")?,
            frames: frames.try_into().map_err(|_| "draft frame count differs")?,
            views: views.try_into().map_err(|_| "draft view count differs")?,
            returned,
            home,
        };
        out.guard(trace, identity)?;
        Ok(out)
    })();
    match result {
        Ok(out) => Ok(Some(out)),
        Err(original) if attempted => match cleanup(
            trace,
            s,
            i,
            fixture,
            &nonce,
            origin,
            original_input,
            &original_empty_editor,
            end,
        ) {
            Ok(()) => Err(format!(
                "{original}; failed draft retained, only owned text restored empty by actual UI"
            )),
            Err(error) => Err(format!(
                "{original}; failed draft retained; scoped cleanup also failed: {error}"
            )),
        },
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn node(id: &str, value: &str, rect: [i64; 4]) -> Value {
        json!({"resource-id":format!("{PACKAGE}:id/{id}"),"text":value,"content-desc":"","class":"android.widget.EditText",
            "package":PACKAGE,"visible":true,"enabled":true,"password":false,"source":"native_accessibility","editable":true,"checkable":false,"bounds_array":rect})
    }
    fn body(ns: Vec<Value>) -> Value {
        json!({"ok":true,"window_context":{"root":{"package":PACKAGE},"selected_window":{"root":{"package":PACKAGE},"focused":true,"display_id":0,"bounds":[0,0,800,1200]},"snapshot_complete":true,"truncated":false},"nodes":ns})
    }
    #[test]
    fn empty_composer_rejects_stale_glyphs_wrong_geometry_and_missing_or_altered_pixels() {
        let area = Rect([10, 900, 790, 1000]);
        let make = |rgb: Vec<u8>| Patch {
            sha256: digest(&rgb),
            rgb,
        };
        let original = make(vec![245; 768]);
        assert!(empty_composer_matches(area, &original, area, &original));
        // A small cursor/focus decoration does not count as stale draft text.
        let mut caret = original.rgb.clone();
        caret[0..9].fill(30);
        assert!(empty_composer_matches(area, &original, area, &make(caret)));
        // A materially different glyph footprint must fail even when the live
        // accessibility node says its text has already become empty.
        let mut stale_glyphs = original.rgb.clone();
        for n in 80..160 {
            stale_glyphs[n] = 30;
        }
        assert!(!empty_composer_matches(
            area,
            &original,
            area,
            &make(stale_glyphs)
        ));
        for changed in [
            Rect([11, 900, 791, 1000]),
            Rect([10, 890, 790, 990]),
            Rect([10, 900, 790, 1020]),
        ] {
            assert!(!empty_composer_matches(area, &original, changed, &original));
        }
        assert!(!empty_composer_matches(
            area,
            &original,
            area,
            &make(vec![])
        ));
        assert!(!empty_composer_matches(
            area,
            &original,
            area,
            &make(vec![245; 767])
        ));
        let wrong_hash = Patch {
            rgb: original.rgb.clone(),
            sha256: "0".repeat(64),
        };
        assert!(!empty_composer_matches(area, &original, area, &wrong_hash));
        let trace = Trace::new(true);
        assert!(editor_patch(&trace, 0, area).is_err());
    }
    #[test]
    fn owned_draft_never_types_into_existing_text_foreign_editor_password_or_duplicate() {
        let empty = node(INPUT, "", [0, 900, 800, 1000]);
        editor_node(&body(vec![empty.clone()]), "").unwrap();
        for change in 0..8 {
            let mut n = empty.clone();
            match change {
                0 => n["text"] = json!("pre-existing private draft"),
                1 => n["resource-id"] = json!(format!("{PACKAGE}:id/chat_input_edit")),
                2 => n["resource-id"] = json!(format!("{PACKAGE}:id/search_input")),
                3 => n["package"] = json!("foreign.package"),
                4 => n["password"] = json!(true),
                5 => n["editable"] = json!(false),
                6 => n["source"] = json!("saved_report"),
                _ => n["class"] = json!("android.widget.Button"),
            }
            assert!(editor_node(&body(vec![n]), "").is_err(), "case {change}");
        }
        assert!(editor_node(&body(vec![empty.clone(), empty.clone()]), "").is_err());
        assert!(
            editor_node(
                &body(vec![empty, node("recipient", "", [0, 100, 800, 200])]),
                ""
            )
            .is_err()
        );
    }
    #[test]
    fn owned_draft_text_and_actions_have_no_send_recipient_or_caller_text_vocabulary() {
        let n = "0123456789abcdef0123456789abcdef";
        for edited in [false, true] {
            assert!(allowed_text(&owned_text(n, edited)));
        }
        assert!(allowed_text(""));
        for text in [
            "caller text",
            "发送",
            "草稿原文 中文验证 αβγ 0123",
            "草稿原文 中文验证 αβγ 0123456789abcdef0123456789abcdeF",
        ] {
            assert!(!allowed_text(text));
        }
        assert!(allowed_operation(
            Role::DraftInput,
            Operation::SetText,
            Some(&owned_text(n, false))
        ));
        assert!(!allowed_operation(Role::DraftInput, Operation::Click, None));
        assert!(!allowed_operation(
            Role::Conversation,
            Operation::SetText,
            Some("x")
        ));
        assert!(!allowed_operation(
            Role::DraftInput,
            Operation::SetText,
            Some("unowned")
        ));
    }
    #[test]
    fn cleanup_owns_one_nonce_and_never_a_similarly_named_draft() {
        let a = "0123456789abcdef0123456789abcdef";
        let b = "1123456789abcdef0123456789abcdef";
        for edited in [false, true] {
            let value = owned_text(a, edited);
            assert!(cleanup_text(&value, a));
            assert!(!cleanup_text(&value, b));
            assert!(!cleanup_text(&(value.clone() + " user edit"), a));
            assert!(nonce_valid(a));
            assert!(nonce_valid(b));
        }
        assert!(!nonce_valid(""));
        assert!(!nonce_valid(&"0".repeat(31)));
        assert!(cleanup_text("", a));
        assert!(!cleanup_text("private existing text", a));
        assert!(!cleanup_text("", ""));
        assert_eq!(CLEANUP_SECONDS, 1140);
    }
    #[test]
    fn draft_back_never_selects_send_or_recipient_controls_even_with_a_back_id() {
        let mut back = node("iv_back", "", [0, 0, 60, 60]);
        back["class"] = json!("android.widget.ImageButton");
        back["editable"] = json!(false);
        back["clickable"] = json!(true);
        assert!(back_node(&back));
        for label in ["发送", "send", "邀请", "recipient", "publish"] {
            let mut n = back.clone();
            n["text"] = json!(label);
            assert!(!back_node(&n));
            let mut n = back.clone();
            n["content-desc"] = json!(label);
            assert!(!back_node(&n));
        }
        back["resource-id"] = json!(format!("{PACKAGE}:id/ivSendExpand"));
        assert!(!back_node(&back));
    }
    fn fixture() -> FeishuReadonlyFixture {
        serde_json::from_value(json!({"schema":"droidloom.feishu-readonly-fixture.v1","workspace_name":"Test workspace","account_name":"Test account",
            "unicode_query":"只读文档 Δ42","document_title":"Readonly document","document_result_hint":"Declared owner",
            "before_body_markers":["First visible paragraph","Second visible paragraph"],"scrolled_body_markers":["Lower visible paragraph","Last visible paragraph"],
            "expected_image_rgb_hex":(0..768).map(|n|format!("{:02x}",(n%251) as u8)).collect::<String>(),
            "owned_unsent_draft":{"conversation_title":"Declared existing conversation","conversation_row_marker":"Declared original preview",
            "conversation_header_marker":"Independent original participant","expected_message_rgb_hex":(0..768).map(|n|format!("{:02x}",(n%251) as u8)).collect::<String>(),"existing_message_markers":["Existing first visible message","Existing second visible message"]}})).unwrap()
    }
    #[test]
    fn draft_shape_requires_independent_actual_identity_existing_messages_and_no_published_token() {
        let fixture = fixture();
        fixture.validate().unwrap();
        let readonly_node = |id: &str, t: &str, r: [i64; 4]| {
            let mut n = node(id, t, r);
            n["editable"] = json!(false);
            n["class"] = json!("android.widget.TextView");
            n
        };
        let ns = vec![
            readonly_node(HEADER, "", [0, 0, 800, 180]),
            readonly_node(BODY, "", [0, 180, 800, 850]),
            readonly_node(
                "title",
                "Declared existing conversation",
                [100, 20, 700, 60],
            ),
            readonly_node(
                "subtitle",
                "Independent original participant",
                [100, 70, 700, 110],
            ),
            readonly_node(
                "message1",
                "Existing first visible message",
                [50, 200, 700, 250],
            ),
            readonly_node(
                "message2",
                "Existing second visible message",
                [50, 300, 700, 350],
            ),
            node(INPUT, "", [0, 900, 800, 1000]),
        ];
        let nonce = "0123456789abcdef0123456789abcdef";
        shape(&body(ns.clone()), &fixture, nonce, "").unwrap();
        for change in 0..7 {
            let mut changed = ns.clone();
            match change {
                0 => changed[2]["text"] = json!("Same-name wrong conversation"),
                1 => changed[3]["text"] = json!("Wrong participant"),
                2 => changed[5]["text"] = json!("Different previous message"),
                3 => changed[5]["bounds_array"] = json!([50, 900, 700, 950]),
                4 => changed.push(readonly_node(
                    "posted",
                    &owned_text(nonce, false),
                    [50, 400, 700, 450],
                )),
                5 => changed[1]["bounds_array"] = json!([0, 180, 800, 1100]),
                _ => changed.push(changed[2].clone()),
            }
            assert!(
                shape(&body(changed), &fixture, nonce, "").is_err(),
                "case {change}"
            );
        }
    }
}
