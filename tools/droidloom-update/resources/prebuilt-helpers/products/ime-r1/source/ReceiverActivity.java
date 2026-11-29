package org.droidloom.qa.ime.r1;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.os.Process;
import android.os.Looper;
import android.os.SystemClock;
import java.security.SecureRandom;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.KeyEvent;
import android.view.View;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputConnectionWrapper;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Android-required callback adapter. It forwards to the ordinary EditText
 * InputConnection and reports observations; it never emits a gate verdict,
 * injects a key, selects an IME, accepts a text payload, or reads another app. */
public final class ReceiverActivity extends Activity {
    static final String PACKAGE = "org.droidloom.qa.ime.r1";
    static final int LIMIT = 256;
    static String session;
    static ReceiverActivity current;
    static int generation;
    static int nextConnection;
    static int localTextWrites;
    static boolean overflow;
    static boolean alive;
    static boolean callbackFailed;
    static final JSONArray events = new JSONArray();
    private final ObservedEditor[] editors = new ObservedEditor[2];
    private int callbackDepth;
    private boolean creating;

    static void require(boolean condition, String reason) {
        if (!condition) throw new IllegalStateException(reason);
    }

    static boolean validSession(String value) {
        return value != null && value.matches("[0-9a-f]{32}");
    }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        Intent original = getIntent();
        require(saved == null && session == null && current == null && generation == 0
            && events.length() == 0 && original.getExtras() == null
            && original.getData() == null && original.getClipData() == null
            && original.getSelector() == null, "receiver requires its first plain normal launch");
        byte[] random = new byte[16]; new SecureRandom().nextBytes(random);
        StringBuilder identity = new StringBuilder(32);
        for (byte value : random) identity.append(String.format(java.util.Locale.ROOT, "%02x", value & 255));
        session = identity.toString();
        current = this;
        generation++;
        alive = true;
        creating = true;
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        for (int i = 0; i != 2; ++i) {
            ObservedEditor editor = new ObservedEditor(i + 1);
            editor.setId(i == 0 ? R.id.first_editor : R.id.second_editor);
            editor.setHint(i == 0 ? "Owned first input" : "Owned second input");
            editor.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
            editor.setSelection(0);
            editor.setImeOptions(EditorInfo.IME_ACTION_NONE | EditorInfo.IME_FLAG_NO_EXTRACT_UI);
            editor.setFilters(new InputFilter[] {new InputFilter.LengthFilter(128)});
            editor.setSaveEnabled(false);
            editor.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
            editors[i] = editor;
            column.addView(editor, new LinearLayout.LayoutParams(-1, -2));
        }
        button(column, R.id.show_keyboard, "Show keyboard", new Runnable() { public void run() {
            ObservedEditor target = focused();
            require(target != null, "owned editor must be focused");
            inputMethods().showSoftInput(target, 0);
        }});
        button(column, R.id.hide_keyboard, "Hide keyboard", new Runnable() { public void run() {
            ObservedEditor target = focused();
            require(target != null, "owned editor must be focused");
            inputMethods().hideSoftInputFromWindow(target.getWindowToken(), 0);
        }});
        // This opens Android's normal picker; it does not write secure settings.
        button(column, R.id.choose_keyboard, "Choose keyboard", new Runnable() {
            public void run() { inputMethods().showInputMethodPicker(); }
        });
        button(column, R.id.close_receiver, "Close receiver", new Runnable() {
            public void run() { ReceiverActivity.this.finishAndRemoveTask(); }
        });
        setContentView(column);
        editors[0].requestFocus();
        creating = false;
        lifecycle("activity_created");
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        callbackFailed = true;
        throw new IllegalStateException("a new intent cannot resume or replace this receiver observation");
    }

    private InputMethodManager inputMethods() {
        return getSystemService(InputMethodManager.class);
    }
    private ObservedEditor focused() {
        for (ObservedEditor editor : editors) if (editor != null && editor.hasFocus()) return editor;
        return null;
    }
    private void button(LinearLayout column, int id, String text, Runnable action) {
        Button value = new Button(this); value.setId(id); value.setText(text);
        // Clicking a control must not steal focus from the owned text editor.
        value.setFocusable(false); value.setOnClickListener(new View.OnClickListener() {
            public void onClick(View view) { action.run(); }
        });
        column.addView(value, new LinearLayout.LayoutParams(-1, -2));
    }
    @Override protected void onResume() { super.onResume(); lifecycle("activity_resumed"); }
    @Override protected void onPause() { lifecycle("activity_paused"); super.onPause(); }
    @Override protected void onDestroy() {
        lifecycle("activity_destroyed"); alive = false; super.onDestroy();
    }
    private void lifecycle(String kind) {
        if (editors[0] != null && !creating) {
            JSONObject state = editors[0].state();
            append(editors[0], 0, kind, null, 0, 0, 0, state, null);
        }
    }
    @Override public boolean dispatchKeyEvent(KeyEvent event) {
        ObservedEditor editor = focused();
        if (editor == null || creating) return super.dispatchKeyEvent(event);
        JSONObject before = editor.state(); callbackDepth++;
        boolean returned;
        try { returned = super.dispatchKeyEvent(event); }
        catch (RuntimeException | Error error) { callbackFailed = true; throw error; }
        finally { callbackDepth--; }
        appendKey(editor, 0, "dispatch_key_event", event, before, returned);
        return returned;
    }
    private static Object nullable(Object value) { return value == null ? JSONObject.NULL : value; }
    private static JSONObject object(Object... pairs) {
        try {
            JSONObject result = new JSONObject();
            for (int i = 0; i < pairs.length; i += 2) result.put((String)pairs[i], nullable(pairs[i + 1]));
            return result;
        } catch (JSONException error) { throw new IllegalStateException(error); }
    }
    private void append(ObservedEditor editor, int connection, String kind, String text,
            int a, int b, int c, JSONObject before, Boolean returned) {
        append(editor, connection, kind, text, a, b, c, null, before, returned);
    }
    private void appendKey(ObservedEditor editor, int connection, String kind, KeyEvent key,
            JSONObject before, Boolean returned) {
        JSONObject actual = object("source", key.getSource(), "flags", key.getFlags(),
            "device_id", key.getDeviceId(), "scan_code", key.getScanCode(),
            "repeat_count", key.getRepeatCount(), "down_time_ms", key.getDownTime(),
            "event_time_ms", key.getEventTime());
        append(editor, connection, kind, null, key.getAction(), key.getKeyCode(), key.getMetaState(),
            actual, before, returned);
    }
    private void append(ObservedEditor editor, int connection, String kind, String text,
            int a, int b, int c, JSONObject key, JSONObject before, Boolean returned) {
        require(Looper.myLooper() == Looper.getMainLooper(), "callback did not execute on the actual UI thread");
        if (events.length() >= LIMIT || (text != null && text.length() > 128)) { overflow = true; return; }
        events.put(object("sequence", events.length() + 1, "monotonic_ns", SystemClock.elapsedRealtimeNanos(),
            "editor", editor.number, "connection", connection, "callback", kind,
            "arguments", object("text", text, "a", a, "b", b, "c", c, "key", key),
            "before", before, "after", editor.state(), "returned", returned));
    }
    static String snapshot() {
        require(Looper.myLooper() == Looper.getMainLooper() && validSession(session)
            && current != null && generation == 1, "actual first receiver session absent");
        ReceiverActivity activity = current;
        require(activity.getDisplay() != null && activity.getTaskId() > 0, "actual receiver task absent");
        JSONArray states = new JSONArray();
        for (ObservedEditor editor : activity.editors) { require(editor != null, "owned editor absent"); states.put(editor.state()); }
        return object("schema", "droidloom.ime.receiver.v1", "package", PACKAGE, "session", session,
            "process_id", Process.myPid(), "uid", Process.myUid(), "task_id", activity.getTaskId(),
            "display_id", activity.getDisplay().getDisplayId(), "activity_generation", generation,
            "alive", alive, "overflow", overflow, "local_text_writes", localTextWrites,
            "callback_failed", callbackFailed,
            "editors", states, "events", events).toString();
    }

    private final class ObservedEditor extends EditText {
        final int number;
        ObservedEditor(int number) {
            super(ReceiverActivity.this); this.number = number;
            addTextChangedListener(new TextWatcher() {
                public void beforeTextChanged(CharSequence text, int start, int count, int after) {}
                public void onTextChanged(CharSequence text, int start, int before, int count) {
                    if (!creating && callbackDepth == 0) localTextWrites++;
                }
                public void afterTextChanged(Editable text) {}
            });
            setOnFocusChangeListener(new View.OnFocusChangeListener() {
                public void onFocusChange(View view, boolean focused) {
                    if (!creating) ReceiverActivity.this.append(ObservedEditor.this, 0, "focus_changed", null, focused ? 1 : 0, 0, 0, state(), null);
                }
            });
        }
        JSONObject state() {
            Editable text = getText();
            return object("text", text.toString(), "selection_start", getSelectionStart(),
                "selection_end", getSelectionEnd(), "composing_start", BaseInputConnection.getComposingSpanStart(text),
                "composing_end", BaseInputConnection.getComposingSpanEnd(text), "focused", hasFocus());
        }
        @Override public InputConnection onCreateInputConnection(EditorInfo info) {
            InputConnection target = super.onCreateInputConnection(info);
            if (target == null) return null;
            final int connection = ++nextConnection;
            ReceiverActivity.this.append(this, connection, "connection_created", null, 0, 0, 0, state(), null);
            return new ForwardingConnection(this, target, connection);
        }
    }
    private interface Forward { boolean call(); }
    private final class ForwardingConnection extends InputConnectionWrapper {
        private final ObservedEditor editor;
        private final InputConnection target;
        private final int connection;
        ForwardingConnection(ObservedEditor editor, InputConnection target, int connection) {
            super(target, false); this.editor = editor; this.target = target; this.connection = connection;
        }
        private boolean forward(String kind, CharSequence text, int a, int b, int c, Forward call) {
            JSONObject before = editor.state(); callbackDepth++;
            boolean returned;
            try { returned = call.call(); }
            catch (RuntimeException | Error error) { callbackFailed = true; throw error; }
            finally { callbackDepth--; }
            append(editor, connection, kind, text == null ? null : text.toString(), a, b, c, before, returned);
            return returned;
        }
        @Override public boolean setComposingText(CharSequence t, int p) {
            return forward("set_composing_text", t, p, 0, 0, new Forward() { public boolean call() { return target.setComposingText(t, p); } });
        }
        @Override public boolean setComposingRegion(int a, int b) {
            return forward("set_composing_region", null, a, b, 0, new Forward() { public boolean call() { return target.setComposingRegion(a, b); } });
        }
        @Override public boolean commitText(CharSequence t, int p) {
            return forward("commit_text", t, p, 0, 0, new Forward() { public boolean call() { return target.commitText(t, p); } });
        }
        @Override public boolean finishComposingText() {
            return forward("finish_composing_text", null, 0, 0, 0, new Forward() { public boolean call() { return target.finishComposingText(); } });
        }
        @Override public boolean deleteSurroundingText(int a, int b) {
            return forward("delete_surrounding_text", null, a, b, 0, new Forward() { public boolean call() { return target.deleteSurroundingText(a, b); } });
        }
        @Override public boolean deleteSurroundingTextInCodePoints(int a, int b) {
            return forward("delete_surrounding_text_in_code_points", null, a, b, 0,
                new Forward() { public boolean call() { return target.deleteSurroundingTextInCodePoints(a, b); } });
        }
        @Override public boolean setSelection(int a, int b) {
            return forward("set_selection", null, a, b, 0, new Forward() { public boolean call() { return target.setSelection(a, b); } });
        }
        @Override public boolean sendKeyEvent(KeyEvent event) {
            JSONObject before = editor.state(); callbackDepth++;
            boolean returned;
            try { returned = target.sendKeyEvent(event); }
            catch (RuntimeException | Error error) { callbackFailed = true; throw error; }
            finally { callbackDepth--; }
            appendKey(editor, connection, "send_key_event", event, before, returned);
            return returned;
        }
        @Override public boolean performEditorAction(int action) {
            return forward("perform_editor_action", null, action, 0, 0, new Forward() { public boolean call() { return target.performEditorAction(action); } });
        }
        @Override public boolean beginBatchEdit() {
            return forward("begin_batch_edit", null, 0, 0, 0, new Forward() { public boolean call() { return target.beginBatchEdit(); } });
        }
        @Override public boolean endBatchEdit() {
            return forward("end_batch_edit", null, 0, 0, 0, new Forward() { public boolean call() { return target.endBatchEdit(); } });
        }
        @Override public void closeConnection() {
            JSONObject before = editor.state(); callbackDepth++;
            try { target.closeConnection(); }
            catch (RuntimeException | Error error) { callbackFailed = true; throw error; }
            finally { callbackDepth--; }
            append(editor, connection, "connection_closed", null, 0, 0, 0, before, null);
        }
    }
}
