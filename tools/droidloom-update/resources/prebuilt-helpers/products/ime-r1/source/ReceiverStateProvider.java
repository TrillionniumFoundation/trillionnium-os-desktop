package org.droidloom.qa.ime.r1;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.Binder;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.SystemClock;
import android.os.Handler;
import android.os.Looper;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import android.util.Base64;
import java.io.FileDescriptor;
import java.io.FileNotFoundException;
import java.security.MessageDigest;
import java.util.Arrays;
import org.json.JSONArray;
import org.json.JSONObject;

/** Fixed read-only bridge to this ordinary receiver's actual UI callbacks.
 * Metadata uses the same descriptor-held CE/DE and explicit SELinux procattr
 * observations as the normal owned fixtures. No preference body is opened,
 * no Activity is started, and IPC supplies no path, text, session or key. */
public final class ReceiverStateProvider extends ContentProvider {
    private static final String SCHEMA = "droidloom.owned-fixture-state.v1";
    // Public SDK 31 omits O_DIRECTORY; this is the fixed Linux UAPI value.
    private static final int O_DIRECTORY = 0x10000;
    private static final String PACKAGE = "org.droidloom.qa.ime.r1";
    private static final String RUN = "droidloom-ime-r1";

    private static void need(boolean value) {
        if (!value) throw new SecurityException("fixed owned-state contract rejected");
    }
    private void kind() {
        need(PACKAGE.equals(getContext().getPackageName())
            && Process.myUid() >= 10000 && Process.myUid() < 20000
            && getContext().getApplicationInfo().uid == Process.myUid());
    }
    @Override public boolean onCreate() { kind(); return true; }

    /** Android call has no URI path parameter. The normal factory fixes the
     * sole authority; this provider does not claim to inspect a path. */
    @Override public Bundle call(String method, String arg, Bundle extras) {
        kind();
        need(Binder.getCallingUid() == 2000 && "state".equals(method)
            && arg == null && (extras == null || extras.isEmpty()));
        try {
            String value = Base64.encodeToString(observe().toString().getBytes("UTF-8"), Base64.NO_WRAP);
            need(value.length() <= 196608);
            Bundle result = new Bundle(); result.putString("reply", value); return result;
        } catch (SecurityException error) { throw error; }
        catch (Exception error) { throw new IllegalStateException("fixed owned-state read failed", error); }
    }
    @Override public Cursor query(Uri uri, String[] projection, String selection,
                                  String[] arguments, String sort) { throw new SecurityException("no query interface"); }
    @Override public Cursor query(Uri uri, String[] projection, Bundle args,
                                  CancellationSignal cancellation) { throw new SecurityException("no query interface"); }

    private static long[] stable(StructStat s) {
        return new long[]{s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid};
    }
    private static JSONArray numbers(long[] values) {
        JSONArray result = new JSONArray();
        for (long value : values) result.put(value);
        return result;
    }
    private static FileDescriptor directory(String path) throws Exception {
        FileDescriptor fd = Os.open(path, OsConstants.O_RDONLY | O_DIRECTORY
            | OsConstants.O_NOFOLLOW | OsConstants.O_CLOEXEC, 0);
        try {
            StructStat s = Os.fstat(fd);
            need(OsConstants.S_ISDIR(s.st_mode) && s.st_uid == Process.myUid()
                && s.st_gid == Process.myUid() && (s.st_mode & 0022) == 0
                && Arrays.equals(stable(s), stable(Os.lstat(path))));
            return fd;
        } catch (Exception error) { Os.close(fd); throw error; }
    }
    private static String sha(byte[] raw) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(raw);
        StringBuilder out = new StringBuilder();
        for (byte b : digest) out.append(String.format(java.util.Locale.ROOT, "%02x", b & 255));
        return out.toString();
    }
    private static JSONObject selinux() throws Exception {
        // Selected 6.18 procattr returns the kernel SID string including its
        // single terminating NUL. Preserve that raw shape in the comparison.
        FileDescriptor fd = Os.open("/proc/self/attr/selinux/current",
            OsConstants.O_RDONLY | OsConstants.O_NOFOLLOW | OsConstants.O_CLOEXEC, 0);
        byte[] raw = new byte[256]; int count = 0;
        try {
            while (count < raw.length) {
                int n = Os.read(fd, raw, count, raw.length - count);
                if (n == 0) break;
                need(n > 0); count += n;
            }
            need(count > 0 && Os.read(fd, new byte[1], 0, 1) == 0);
        } finally { Os.close(fd); }
        boolean nul = raw[count-1] == 0; int length = count - (nul ? 1 : 0);
        need(length > 0);
        for (int i = 0; i < length; ++i) {
            int b = raw[i] & 255;
            need((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
                || (b >= '0' && b <= '9') || b == '_' || b == ':'
                || b == ',' || b == '.' || b == '-');
        }
        return new JSONObject().put("value", new String(raw, 0, length, "US-ASCII"))
            .put("bytes", count).put("sha256", sha(Arrays.copyOf(raw, count)))
            .put("terminal_nul", nul);
    }
    private static JSONObject callbackSnapshot() throws Exception {
        AtomicReference<String> result = new AtomicReference<>();
        AtomicReference<RuntimeException> error = new AtomicReference<>();
        CountDownLatch done = new CountDownLatch(1);
        Runnable sample = new Runnable() { public void run() {
            try { result.set(ReceiverActivity.snapshot()); }
            catch (RuntimeException failure) { error.set(failure); }
            finally { done.countDown(); }
        }};
        if (Looper.myLooper() == Looper.getMainLooper()) sample.run();
        else {
            Handler handler = new Handler(Looper.getMainLooper());
            need(handler.post(sample));
            try { need(done.await(2, TimeUnit.SECONDS)); }
            catch (InterruptedException failure) { Thread.currentThread().interrupt(); throw failure; }
        }
        if (error.get() != null) throw error.get();
        need(result.get() != null && result.get().getBytes("UTF-8").length <= 131072);
        return new JSONObject(result.get());
    }
    private JSONObject observe() throws Exception {
        kind();
        int caller = Binder.getCallingUid();
        long started = SystemClock.elapsedRealtimeNanos();
        JSONObject label = selinux();
        String ce = "/data/user/0/" + PACKAGE, de = "/data/user_de/0/" + PACKAGE;
        FileDescriptor ceFd = directory(ce);
        try {
            FileDescriptor deFd = directory(de);
            try {
                long[] ceIdentity = stable(Os.fstat(ceFd)), deIdentity = stable(Os.fstat(deFd));
                need(ceIdentity[0] == deIdentity[0] && ceIdentity[1] != deIdentity[1]);
                JSONObject snapshot = callbackSnapshot();
                need(Arrays.equals(ceIdentity, stable(Os.fstat(ceFd)))
                    && Arrays.equals(ceIdentity, stable(Os.lstat(ce)))
                    && Arrays.equals(deIdentity, stable(Os.fstat(deFd)))
                    && Arrays.equals(deIdentity, stable(Os.lstat(de))));
                JSONObject afterLabel = selinux();
                need(label.toString().equals(afterLabel.toString()) && caller == Binder.getCallingUid());
                return new JSONObject().put("schema", SCHEMA).put("package", PACKAGE).put("run", RUN)
                    .put("uid", Process.myUid()).put("pid", Process.myPid()).put("caller_uid", caller)
                    .put("ce", numbers(ceIdentity)).put("de", numbers(deIdentity)).put("process_selinux", label)
                    .put("prefs", JSONObject.NULL).put("snapshot", snapshot)
                    .put("started_elapsed_ns", started).put("finished_elapsed_ns", SystemClock.elapsedRealtimeNanos())
                    .put("state_mutated", false).put("activity_started", false);
            } finally { Os.close(deFd); }
        } finally { Os.close(ceFd); }
    }
    @Override public String getType(Uri uri) { throw new SecurityException("no MIME interface"); }
    @Override public Uri insert(Uri uri, ContentValues values) { throw new SecurityException("no insert interface"); }
    @Override public int update(Uri uri, ContentValues values, String selection, String[] args) { throw new SecurityException("no update interface"); }
    @Override public int delete(Uri uri, String selection, String[] args) { throw new SecurityException("no delete interface"); }
    @Override public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException { throw new SecurityException("no file interface"); }
}
