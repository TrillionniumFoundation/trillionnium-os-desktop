//! Decode the dedicated receiver's real Android callback observations.
//! A decoded value is deliberately not an execution or ownership token. The
//! live owner must additionally bind the normal source APK, actual PM/Main,
//! provider process, task, fixed key delivery and original absolute deadline.
use crate::native_ime_contract as source;
use serde::{Deserialize, Serialize};

fn need(ok: bool, why: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(why.into())
    }
}
fn nonce(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Editor {
    pub(crate) text: String,
    pub(crate) selection_start: i32,
    pub(crate) selection_end: i32,
    pub(crate) composing_start: i32,
    pub(crate) composing_end: i32,
    pub(crate) focused: bool,
}
impl Editor {
    fn validate(&self) -> Result<(), String> {
        let units = self.text.encode_utf16().count();
        need(
            units <= source::MAX_UTF16 && !self.text.chars().any(|c| c == '\0'),
            "IME receiver text exceeds its fixed public fixture bound",
        )?;
        let position = |n: i32| n >= 0 && (n as usize) <= units;
        need(
            position(self.selection_start) && position(self.selection_end),
            "IME receiver selection is outside actual UTF-16 text",
        )?;
        need(
            (self.composing_start == -1 && self.composing_end == -1)
                || (position(self.composing_start)
                    && position(self.composing_end)
                    && self.composing_start < self.composing_end),
            "IME receiver composing range is not an actual nonempty span",
        )?;
        // Reject a range that splits a surrogate pair. Android uses UTF-16
        // offsets; converting the observation to Unicode scalar offsets loses
        // the identity of the original InputConnection operation.
        let mut boundaries = std::collections::BTreeSet::from([0]);
        let mut at = 0;
        for c in self.text.chars() {
            at += c.len_utf16();
            boundaries.insert(at);
        }
        need(
            [
                self.selection_start,
                self.selection_end,
                self.composing_start,
                self.composing_end,
            ]
            .into_iter()
            .filter(|v| *v >= 0)
            .all(|v| boundaries.contains(&(v as usize))),
            "IME receiver range splits a UTF-16 surrogate pair",
        )
    }
    pub(crate) fn composing(&self) -> bool {
        self.composing_start >= 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Callback {
    ConnectionCreated,
    ConnectionClosed,
    SetComposingText,
    SetComposingRegion,
    CommitText,
    FinishComposingText,
    DeleteSurroundingText,
    DeleteSurroundingTextInCodePoints,
    SetSelection,
    SendKeyEvent,
    DispatchKeyEvent,
    PerformEditorAction,
    BeginBatchEdit,
    EndBatchEdit,
    FocusChanged,
    ActivityCreated,
    ActivityResumed,
    ActivityPaused,
    ActivityDestroyed,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Arguments {
    pub(crate) text: Option<String>,
    pub(crate) a: i32,
    pub(crate) b: i32,
    pub(crate) c: i32,
    pub(crate) key: Option<KeyObservation>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyObservation {
    pub(crate) source: i32,
    pub(crate) flags: i32,
    pub(crate) device_id: i32,
    pub(crate) scan_code: i32,
    pub(crate) repeat_count: i32,
    pub(crate) down_time_ms: u64,
    pub(crate) event_time_ms: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Event {
    pub(crate) sequence: u32,
    pub(crate) monotonic_ns: u64,
    pub(crate) editor: u8,
    pub(crate) connection: u32,
    pub(crate) callback: Callback,
    pub(crate) arguments: Arguments,
    pub(crate) before: Editor,
    pub(crate) after: Editor,
    pub(crate) returned: Option<bool>,
}
impl Event {
    fn validate(&self) -> Result<(), String> {
        self.before.validate()?;
        self.after.validate()?;
        need(
            (1..=2).contains(&self.editor) && self.sequence > 0 && self.monotonic_ns > 0,
            "IME callback lacks its fixed editor and positive sequence",
        )?;
        if let Some(text) = &self.arguments.text {
            need(
                text.encode_utf16().count() <= source::MAX_UTF16 && !text.contains('\0'),
                "IME callback argument exceeds the public text bound",
            )?;
        }
        use Callback::*;
        let args = &self.arguments;
        let is_key = matches!(self.callback, SendKeyEvent | DispatchKeyEvent);
        need(
            is_key == args.key.is_some(),
            "IME KeyEvent metadata is absent or injected",
        )?;
        if let Some(key) = &args.key {
            need(
                key.repeat_count >= 0
                    && key.down_time_ms > 0
                    && key.event_time_ms >= key.down_time_ms,
                "IME KeyEvent does not have its actual bounded time/order",
            )?;
        }
        match self.callback {
            SetComposingText | CommitText => need(
                args.text.is_some() && args.b == 0 && args.c == 0,
                "IME composing/commit callback shape changed",
            )?,
            SetComposingRegion | SetSelection => need(
                args.text.is_none() && args.a >= 0 && args.b >= 0 && args.c == 0,
                "IME region callback shape changed",
            )?,
            DeleteSurroundingText | DeleteSurroundingTextInCodePoints => need(
                args.text.is_none()
                    && (0..=128).contains(&args.a)
                    && (0..=128).contains(&args.b)
                    && args.c == 0,
                "IME deletion callback shape changed",
            )?,
            SendKeyEvent | DispatchKeyEvent => need(
                args.text.is_none()
                    && (0..=1).contains(&args.a)
                    && (0..=288).contains(&args.b)
                    && args.c >= 0,
                "IME forwarded key is not a bounded real KeyEvent",
            )?,
            PerformEditorAction => need(
                args.text.is_none() && (0..=7).contains(&args.a) && args.b == 0 && args.c == 0,
                "IME editor action shape changed",
            )?,
            FocusChanged => need(
                args.text.is_none()
                    && (0..=1).contains(&args.a)
                    && args.b == 0
                    && args.c == 0
                    && self.after.focused == (args.a == 1),
                "IME focus callback shape changed",
            )?,
            _ => need(
                args.text.is_none() && args.a == 0 && args.b == 0 && args.c == 0,
                "IME zero-argument callback has an injected argument",
            )?,
        }
        let lifecycle = matches!(
            self.callback,
            ConnectionCreated
                | ConnectionClosed
                | FocusChanged
                | ActivityCreated
                | ActivityResumed
                | ActivityPaused
                | ActivityDestroyed
        );
        need(
            self.returned.is_none() == lifecycle,
            "IME callback boolean was substituted for a lifecycle observation",
        )?;
        need(
            lifecycle || self.callback == DispatchKeyEvent || self.connection > 0,
            "IME callback did not originate from a live InputConnection",
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    schema: String,
    package: String,
    pub(crate) session: String,
    pub(crate) process_id: u32,
    pub(crate) uid: u32,
    pub(crate) task_id: i32,
    pub(crate) display_id: i32,
    pub(crate) activity_generation: u32,
    pub(crate) alive: bool,
    pub(crate) overflow: bool,
    pub(crate) local_text_writes: u32,
    pub(crate) callback_failed: bool,
    pub(crate) editors: [Editor; 2],
    pub(crate) events: Vec<Event>,
}
impl Snapshot {
    pub(crate) fn parse(raw: &[u8]) -> Result<Self, String> {
        need(
            !raw.is_empty() && raw.len() <= source::MAX_REPLY_BYTES,
            "IME receiver reply is outside its finite source bound",
        )?;
        // Every object uses deny_unknown_fields and named typed members, so
        // serde also rejects duplicate known keys, not just unknown members.
        let value: Self = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> Result<(), String> {
        need(
            self.schema == source::RECEIVER_SCHEMA
                && self.package == source::RECEIVER_PACKAGE
                && nonce(&self.session)
                && self.process_id > 0
                && self.uid >= 10_000
                && self.uid < 20_000
                && self.task_id > 0
                && self.display_id == 0
                && self.activity_generation == 1
                && !self.overflow
                && self.local_text_writes == 0
                && !self.callback_failed
                && !self.events.is_empty()
                && self.events.len() <= source::MAX_EVENTS,
            "IME receiver identity, complete history, or local-write exclusion failed",
        )?;
        for editor in &self.editors {
            editor.validate()?;
        }
        need(
            self.editors.iter().filter(|e| e.focused).count() <= 1,
            "IME receiver has two focused editors",
        )?;
        let mut time = 0;
        let mut connections = std::collections::BTreeMap::new();
        let mut last_connection = 0_u32;
        for (index, event) in self.events.iter().enumerate() {
            event.validate()?;
            need(
                event.sequence as usize == index + 1 && event.monotonic_ns >= time,
                "IME callback history is truncated, reordered, or repeated",
            )?;
            time = event.monotonic_ns;
            match event.callback {
                Callback::ConnectionCreated => {
                    need(
                        last_connection.checked_add(1) == Some(event.connection)
                            && connections.insert(event.connection, event.editor).is_none(),
                        "IME connection identity was repeated, skipped or reused",
                    )?;
                    last_connection = event.connection;
                }
                Callback::ConnectionClosed => {
                    need(
                        connections.remove(&event.connection) == Some(event.editor),
                        "IME connection close has no matching actual creation",
                    )?;
                }
                Callback::FocusChanged
                | Callback::ActivityCreated
                | Callback::ActivityResumed
                | Callback::ActivityPaused
                | Callback::ActivityDestroyed
                | Callback::DispatchKeyEvent => {
                    need(
                        event.connection == 0,
                        "non-InputConnection event borrowed a connection identity",
                    )?;
                }
                _ => need(
                    connections.get(&event.connection) == Some(&event.editor),
                    "IME callback has no matching still-open actual connection",
                )?,
            }
        }
        Ok(())
    }
    /// Source consistency for the first actual observation. The live caller
    /// must supply its already-held PM and task observations; these scalar
    /// comparisons never manufacture those authorities.
    pub(crate) fn require_initial(&self, uid: u32, pid: u32, task: i32) -> Result<(), String> {
        self.validate()?;
        need(
            self.alive && self.uid == uid && self.process_id == pid && self.task_id == task,
            "IME first observation is not its actual normal installation/process/task",
        )?;
        let empty = |e: &Editor| {
            e.text.is_empty() && e.selection_start == 0 && e.selection_end == 0 && !e.composing()
        };
        need(
            self.editors.iter().all(empty),
            "IME receiver contains pre-existing text or composition",
        )?;
        let mut created = 0;
        for event in &self.events {
            need(
                empty(&event.before) && empty(&event.after),
                "IME receiver had a text effect before its first owned key",
            )?;
            use Callback::*;
            need(
                matches!(
                    event.callback,
                    ActivityCreated
                        | ActivityResumed
                        | FocusChanged
                        | ConnectionCreated
                        | ConnectionClosed
                        | SetSelection
                        | SetComposingText
                        | FinishComposingText
                        | BeginBatchEdit
                        | EndBatchEdit
                ),
                "IME receiver contains an already executed key, commit or lifecycle history",
            )?;
            need(
                event
                    .arguments
                    .text
                    .as_ref()
                    .is_none_or(|text| text.is_empty()),
                "IME receiver has a prior caller-supplied text argument",
            )?;
            if event.callback == ActivityCreated {
                created += 1;
            }
        }
        need(
            created == 1,
            "IME receiver is not one actual newly created Activity",
        )
    }

    /// Prefix comparison is only a consistency check on successive actual
    /// reads. It grants no authority to supply a replacement process or task.
    pub(crate) fn require_extension(&self, newer: &Self) -> Result<(), String> {
        self.validate()?;
        newer.validate()?;
        need(
            self.session == newer.session
                && self.process_id == newer.process_id
                && self.uid == newer.uid
                && self.task_id == newer.task_id
                && self.display_id == newer.display_id
                && self.activity_generation == newer.activity_generation
                && newer.events.starts_with(&self.events),
            "IME receiver changed process/task/session or rewrote an observed callback",
        )
    }
    pub(crate) fn suffix<'a>(&self, newer: &'a Self) -> Result<&'a [Event], String> {
        self.require_extension(newer)?;
        Ok(&newer.events[self.events.len()..])
    }
}

/// This checks actual callback semantics only. The owning live factory still
/// has to prove the corresponding fixed key, real selected Fcitx binding and
/// original task; SetText/type-text cannot produce this callback pair.
pub(crate) fn composed_then_committed(events: &[Event], editor: u8) -> bool {
    composed_commit_to(events, editor, source::PUBLIC_COMMIT)
}
fn composed_commit_to(events: &[Event], editor: u8, text: &str) -> bool {
    let mut composed: Option<(u32, Editor)> = None;
    for event in events.iter().filter(|event| event.editor == editor) {
        if matches!(
            event.callback,
            Callback::ConnectionClosed | Callback::FocusChanged
        ) || !event.after.focused
        {
            composed = None;
        }
        if event.returned != Some(true) {
            continue;
        }
        if event.callback == Callback::SetComposingText
            && event.arguments.text.as_ref().is_some_and(|s| !s.is_empty())
            && event.connection > 0
            && event.after.focused
            && event.after.composing()
        {
            composed = Some((event.connection, event.after.clone()));
            continue;
        }
        let Some((connection, previous)) = composed.take() else {
            continue;
        };
        if connection != event.connection || previous != event.before || !event.before.composing() {
            continue;
        }
        if event.callback == Callback::CommitText
            && event.arguments.text.as_deref() == Some(text)
            && event.after.text == text
            && !event.after.composing()
            && event.after.selection_start == text.encode_utf16().count() as i32
            && event.after.selection_end == text.encode_utf16().count() as i32
        {
            return true;
        }
        // The selected Fcitx service really calls setSelection immediately
        // after updating the preedit. Keep that exact observed continuity;
        // another connection, a missing span or an unexplained edit resets it.
        if matches!(
            event.callback,
            Callback::SetSelection
                | Callback::SetComposingRegion
                | Callback::BeginBatchEdit
                | Callback::EndBatchEdit
        ) && event.before.text == event.after.text
            && event.after.composing()
        {
            composed = Some((connection, event.after.clone()));
        }
    }
    false
}

/// The existing normal FixtureState owner validates the common outer envelope
/// and invokes this only for its fixed IME receiver kind. A Value remains
/// comparison material; the live installation lease is retained elsewhere.
pub(crate) fn validate_fixture_snapshot(
    value: &serde_json::Value,
    uid: u32,
    pid: u32,
) -> Result<(), String> {
    let raw = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    let snapshot = Snapshot::parse(&raw)?;
    need(
        snapshot.uid == uid && snapshot.process_id == pid,
        "IME callbacks differ from the actual provider and normal fixture UID",
    )
}

/// Compare actual callback deltas after exactly one delivered native key group.
/// False means that the corresponding Android callback has not yet arrived;
/// malformed identity/history remains an error. No key is retried.
pub(crate) fn step_complete(
    before: &Snapshot,
    after: &Snapshot,
    step: source::KeyStep,
) -> Result<bool, String> {
    let events = before.suffix(after)?;
    need(
        after.alive
            && before.alive
            && after.editors[1] == before.editors[1]
            && after.editors[0].focused,
        "IME key changed its receiver lifetime or the second editor",
    )?;
    if events.is_empty() {
        return Ok(false);
    }
    let first = &after.editors[0];
    let prior = &before.editors[0];
    let changed = |callback: Callback| {
        events.iter().any(|e| {
            e.editor == 1 && e.callback == callback && e.returned == Some(true) && e.after == *first
        })
    };
    let key_effect = |key: i32| {
        events.iter().any(|e| {
            e.editor == 1
                && matches!(
                    e.callback,
                    Callback::SendKeyEvent | Callback::DispatchKeyEvent
                )
                && e.arguments.b == key
                && e.returned == Some(true)
                && e.after == *first
                && e.before != e.after
        })
    };
    let composed = || {
        first.composing()
            && events.iter().any(|e| {
                e.editor == 1
                    && e.callback == Callback::SetComposingText
                    && e.returned == Some(true)
                    && e.arguments.text.as_ref().is_some_and(|s| !s.is_empty())
                    && e.after.composing()
                    && e.after == *first
                    && first.text != prior.text
            })
    };
    use source::KeyStep::*;
    Ok(match step {
        ComposeN | ComposeI | ComposeH | ComposeA | ComposeO | ReplacementH | ReplacementA
        | ReplacementO => composed(),
        ChooseCandidate => {
            prior.composing()
                && first.text == source::PUBLIC_COMMIT
                && !first.composing()
                && first.selection_start == 2
                && first.selection_end == 2
                && changed(Callback::CommitText)
                && composed_then_committed(&after.events, 1)
        }
        DeleteLast => {
            prior.text == source::PUBLIC_COMMIT
                && !prior.composing()
                && first.text == "你"
                && !first.composing()
                && first.selection_start == 1
                && first.selection_end == 1
                && (changed(Callback::DeleteSurroundingText)
                    || changed(Callback::DeleteSurroundingTextInCodePoints)
                    || key_effect(67))
        }
        SelectPrevious => {
            prior.text == "你"
                && first.text == "你"
                && !first.composing()
                && first.selection_start.min(first.selection_end) == 0
                && first.selection_start.max(first.selection_end) == 1
                && (changed(Callback::SetSelection) || key_effect(21))
        }
        ChooseReplacement => {
            prior.composing()
                && first.text == source::PUBLIC_REPLACEMENT
                && !first.composing()
                && first.selection_start == 1
                && first.selection_end == 1
                && changed(Callback::CommitText)
                && composed_commit_to(&after.events, 1, source::PUBLIC_REPLACEMENT)
        }
        Enter => {
            prior.text == source::PUBLIC_REPLACEMENT
                && !prior.composing()
                && first.text == format!("{}\n", source::PUBLIC_REPLACEMENT)
                && !first.composing()
                && first.selection_start == 2
                && first.selection_end == 2
                && (key_effect(66)
                    || events.iter().any(|e| {
                        e.editor == 1
                            && e.callback == Callback::CommitText
                            && e.arguments.text.as_deref() == Some("\n")
                            && e.returned == Some(true)
                            && e.after == *first
                    }))
        }
    })
}
pub(crate) fn connection_closed(before: &Snapshot, after: &Snapshot) -> Result<bool, String> {
    let suffix = before.suffix(after)?;
    need(
        before.alive && after.alive && before.editors == after.editors,
        "IME disconnect changed the public editor text, focus or receiver lifetime",
    )?;
    let connection = before
        .events
        .iter()
        .rev()
        .find(|e| {
            e.editor == 1
                && e.callback == Callback::CommitText
                && e.arguments.text.as_deref() == Some(source::PUBLIC_REPLACEMENT)
                && e.returned == Some(true)
        })
        .ok_or("IME disconnect lacks its actual replacement InputConnection")?
        .connection;
    Ok(suffix.iter().any(|e| {
        e.editor == 1 && e.connection == connection && e.callback == Callback::ConnectionClosed
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn editor(text: &str, start: i32, end: i32) -> Editor {
        Editor {
            text: text.into(),
            selection_start: text.encode_utf16().count() as i32,
            selection_end: text.encode_utf16().count() as i32,
            composing_start: start,
            composing_end: end,
            focused: true,
        }
    }
    fn event(callback: Callback, text: Option<&str>, after: Editor) -> Event {
        Event {
            sequence: 1,
            monotonic_ns: 1,
            editor: 1,
            connection: 1,
            callback,
            arguments: Arguments {
                text: text.map(str::to_owned),
                a: 1,
                b: 0,
                c: 0,
                key: None,
            },
            before: editor("", -1, -1),
            after,
            returned: Some(true),
        }
    }
    fn snapshot() -> Snapshot {
        let mut created = event(Callback::ActivityCreated, None, editor("", -1, -1));
        created.returned = None;
        created.arguments.a = 0;
        created.connection = 0;
        let mut second = editor("", -1, -1);
        second.focused = false;
        Snapshot {
            schema: source::RECEIVER_SCHEMA.into(),
            package: source::RECEIVER_PACKAGE.into(),
            session: "0123456789abcdef0123456789abcdef".into(),
            process_id: 42,
            uid: 10201,
            task_id: 17,
            display_id: 0,
            activity_generation: 1,
            alive: true,
            overflow: false,
            local_text_writes: 0,
            callback_failed: false,
            editors: [editor("", -1, -1), second],
            events: vec![created],
        }
    }
    #[test]
    fn ime_receiver_requires_actual_composing_then_commit_not_text_equality() {
        let composing = event(
            Callback::SetComposingText,
            Some("nihao"),
            editor("nihao", 0, 5),
        );
        let mut commit = event(Callback::CommitText, Some("你好"), editor("你好", -1, -1));
        commit.before = composing.after.clone();
        assert!(composed_then_committed(
            &[composing.clone(), commit.clone()],
            1
        ));
        assert!(!composed_then_committed(&[commit.clone()], 1));
        assert!(!composed_then_committed(
            &[commit.clone(), composing.clone()],
            1
        ));
        let mut rejected = composing.clone();
        rejected.returned = Some(false);
        assert!(!composed_then_committed(&[rejected, commit.clone()], 1));
        assert!(!composed_then_committed(
            &[composing.clone(), commit.clone()],
            2
        ));
        let mut changed_connection = commit.clone();
        changed_connection.connection += 1;
        assert!(!composed_then_committed(
            &[composing.clone(), changed_connection],
            1
        ));
        let mut missing_preedit = commit;
        missing_preedit.before.composing_start = -1;
        missing_preedit.before.composing_end = -1;
        assert!(!composed_then_committed(&[composing, missing_preedit], 1));
    }
    #[test]
    fn ime_receiver_keeps_actual_same_connection_selection_between_preedit_and_commit() {
        let composing = event(
            Callback::SetComposingText,
            Some("nihao"),
            editor("nihao", 0, 5),
        );
        let mut selection = event(Callback::SetSelection, None, composing.after.clone());
        selection.before = composing.after.clone();
        selection.after.selection_start = 4;
        selection.after.selection_end = 4;
        let mut commit = event(Callback::CommitText, Some("你好"), editor("你好", -1, -1));
        commit.before = selection.after.clone();
        assert!(composed_then_committed(
            &[composing.clone(), selection.clone(), commit.clone()],
            1
        ));
        selection.connection = 2;
        assert!(!composed_then_committed(
            &[composing.clone(), selection, commit.clone()],
            1
        ));
        commit.before.composing_end = 4;
        assert!(!composed_then_committed(&[composing, commit], 1));
    }
    #[test]
    fn ime_receiver_initial_binding_rejects_prior_steps_and_task_process_restart() {
        let v = snapshot();
        assert!(v.require_initial(v.uid, v.process_id, v.task_id).is_ok());
        assert!(v
            .require_initial(v.uid + 1, v.process_id, v.task_id)
            .is_err());
        assert!(v
            .require_initial(v.uid, v.process_id + 1, v.task_id)
            .is_err());
        assert!(v
            .require_initial(v.uid, v.process_id, v.task_id + 1)
            .is_err());
        let mut prior = v.clone();
        prior.editors[0] = editor("你好", -1, -1);
        assert!(prior
            .require_initial(v.uid, v.process_id, v.task_id)
            .is_err());
        let mut prior = v.clone();
        prior.events[0].callback = Callback::ActivityPaused;
        assert!(prior
            .require_initial(v.uid, v.process_id, v.task_id)
            .is_err());
        let mut prior = v.clone();
        prior.activity_generation = 2;
        assert!(prior
            .require_initial(v.uid, v.process_id, v.task_id)
            .is_err());
    }
    #[test]
    fn ime_receiver_rejects_span_aliases_and_utf16_splits() {
        for range in [(0, 0), (-1, 0), (0, -1), (1, 2), (0, 3)] {
            let value = editor("😀", range.0, range.1);
            assert!(value.validate().is_err());
        }
        assert!(editor("😀", 0, 2).validate().is_ok());
    }
    #[test]
    fn ime_receiver_rejects_duplicate_unknown_truncated_and_local_text_writes() {
        let raw = serde_json::to_string(&snapshot()).unwrap();
        assert!(Snapshot::parse(raw.as_bytes()).is_ok());
        for (key, value) in [
            ("package", "\"foreign\""),
            ("overflow", "false"),
            ("unknown", "0"),
        ] {
            let changed = format!("{{\"{key}\":{value},{}", &raw[1..]);
            assert!(Snapshot::parse(changed.as_bytes()).is_err());
        }
        let mut changed = snapshot();
        changed.local_text_writes = 1;
        assert!(changed.validate().is_err());
        changed = snapshot();
        changed.events[0].sequence = 2;
        assert!(changed.validate().is_err());
        changed = snapshot();
        changed.overflow = true;
        assert!(changed.validate().is_err());
    }
    #[test]
    fn ime_receiver_history_cannot_rebind_or_rewrite_a_prior_callback() {
        let before = snapshot();
        for which in 0..7 {
            let mut changed = before.clone();
            match which {
                0 => changed.process_id += 1,
                1 => changed.uid += 1,
                2 => changed.task_id += 1,
                3 => changed.activity_generation += 1,
                4 => changed.session = "f".repeat(32),
                5 => changed.events[0].monotonic_ns += 1,
                _ => changed.events.clear(),
            }
            assert!(before.require_extension(&changed).is_err());
        }
    }

    fn append(
        mut before: Snapshot,
        callback: Callback,
        text: Option<&str>,
        after: Editor,
        a: i32,
        b: i32,
    ) -> Snapshot {
        let mut e = event(callback, text, after.clone());
        e.before = before.editors[0].clone();
        e.sequence = before.events.len() as u32 + 1;
        e.monotonic_ns = e.sequence as u64;
        e.arguments.a = a;
        e.arguments.b = b;
        if matches!(
            callback,
            Callback::ConnectionCreated | Callback::ConnectionClosed
        ) {
            e.returned = None;
        }
        before.editors[0] = after;
        before.events.push(e);
        before.validate().unwrap();
        before
    }
    #[test]
    fn ime_receiver_thirteen_real_callback_transitions_require_their_own_effect_and_final_close() {
        let mut before = snapshot();
        before = append(
            before,
            Callback::ConnectionCreated,
            None,
            editor("", -1, -1),
            0,
            0,
        );
        let mut all = Vec::new();
        use source::KeyStep::*;
        for step in source::KeyStep::ORDER {
            let after = match step {
                ComposeN => append(
                    before.clone(),
                    Callback::SetComposingText,
                    Some("n"),
                    editor("n", 0, 1),
                    1,
                    0,
                ),
                ComposeI => append(
                    before.clone(),
                    Callback::SetComposingText,
                    Some("ni"),
                    editor("ni", 0, 2),
                    1,
                    0,
                ),
                ComposeH => append(
                    before.clone(),
                    Callback::SetComposingText,
                    Some("nih"),
                    editor("nih", 0, 3),
                    1,
                    0,
                ),
                ComposeA => append(
                    before.clone(),
                    Callback::SetComposingText,
                    Some("niha"),
                    editor("niha", 0, 4),
                    1,
                    0,
                ),
                ComposeO => append(
                    before.clone(),
                    Callback::SetComposingText,
                    Some("nihao"),
                    editor("nihao", 0, 5),
                    1,
                    0,
                ),
                ChooseCandidate => append(
                    before.clone(),
                    Callback::CommitText,
                    Some("你好"),
                    editor("你好", -1, -1),
                    1,
                    0,
                ),
                DeleteLast => append(
                    before.clone(),
                    Callback::DeleteSurroundingText,
                    None,
                    editor("你", -1, -1),
                    1,
                    0,
                ),
                SelectPrevious => {
                    let mut selected = editor("你", -1, -1);
                    selected.selection_start = 0;
                    append(before.clone(), Callback::SetSelection, None, selected, 0, 1)
                }
                ReplacementH => append(
                    before.clone(),
                    Callback::SetComposingText,
                    Some("h"),
                    editor("h", 0, 1),
                    1,
                    0,
                ),
                ReplacementA => append(
                    before.clone(),
                    Callback::SetComposingText,
                    Some("ha"),
                    editor("ha", 0, 2),
                    1,
                    0,
                ),
                ReplacementO => append(
                    before.clone(),
                    Callback::SetComposingText,
                    Some("hao"),
                    editor("hao", 0, 3),
                    1,
                    0,
                ),
                ChooseReplacement => append(
                    before.clone(),
                    Callback::CommitText,
                    Some("好"),
                    editor("好", -1, -1),
                    1,
                    0,
                ),
                Enter => append(
                    before.clone(),
                    Callback::CommitText,
                    Some("\n"),
                    editor("好\n", -1, -1),
                    1,
                    0,
                ),
            };
            assert!(step_complete(&before, &after, step).unwrap(), "{step:?}");
            assert!(!step_complete(&before, &before, step).unwrap(), "{step:?}");
            let mut false_return = after.clone();
            false_return.events.last_mut().unwrap().returned = Some(false);
            assert!(
                !step_complete(&before, &false_return, step).unwrap(),
                "{step:?}"
            );
            let mut text_only = after.clone();
            text_only.events.truncate(before.events.len());
            assert!(
                !step_complete(&before, &text_only, step).unwrap(),
                "{step:?}"
            );
            let mut changed = after.clone();
            changed.process_id += 1;
            assert!(step_complete(&before, &changed, step).is_err());
            all.push((before, after.clone(), step));
            before = after;
        }
        let after = append(
            before.clone(),
            Callback::ConnectionClosed,
            None,
            before.editors[0].clone(),
            0,
            0,
        );
        assert!(connection_closed(&before, &after).unwrap());
        assert!(!connection_closed(&before, &before).unwrap());
        let mut wrong = after.clone();
        wrong.events.last_mut().unwrap().connection = 2;
        assert!(connection_closed(&before, &wrong).is_err());
        let mut wrong = after.clone();
        wrong.editors[0].text = "changed".into();
        assert!(connection_closed(&before, &wrong).is_err());
        assert_eq!(all.len(), 13);
    }
}
