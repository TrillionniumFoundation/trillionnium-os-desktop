//! Fixed IME fixture vocabulary. Values in this module describe source, never
//! an installed application, a task, a delivered key, or an InputConnection.

pub(crate) const PACKAGE: &str = "org.fcitx.fcitx5.android";
pub(crate) const VERSION: u64 = 114;
pub(crate) const APK_BYTES: u64 = 46_106_936;
pub(crate) const APK_SHA256: &str =
    "aaeb569fc3e9e8ec532b0ea33be39ce77b143c8add824d172f17356ddc3b9ed2";
pub(crate) const CERTIFICATE_SHA256: &str =
    "e4db1e9edff13629d07de4bbf8165fe9bd8557ab55092672da8e40dbe484ecd7";
pub(crate) const COMPONENT: &str =
    "org.fcitx.fcitx5.android/org.fcitx.fcitx5.android.input.FcitxInputMethodService";
// The selected framework InputMethodInfo.computeId uses flattenToShortString.
// IMMS keys methods by this canonical ID, distinct from the manifest class.
pub(crate) const IME_ID: &str = "org.fcitx.fcitx5.android/.input.FcitxInputMethodService";
pub(crate) const RECEIVER_PACKAGE: &str = "org.droidloom.qa.ime.r1";
pub(crate) const RECEIVER_COMPONENT: &str = "org.droidloom.qa.ime.r1/.ReceiverActivity";
pub(crate) const RECEIVER_AUTHORITY: &str = "org.droidloom.qa.ime.r1.state";
pub(crate) const RECEIVER_SCHEMA: &str = "droidloom.ime.receiver.v1";
pub(crate) const MAX_EVENTS: usize = 256;
pub(crate) const MAX_UTF16: usize = 128;
pub(crate) const MAX_REPLY_BYTES: usize = 128 * 1024;
pub(crate) const PUBLIC_COMMIT: &str = "你好";
pub(crate) const PUBLIC_REPLACEMENT: &str = "好";

// Share the exact native wire vocabulary; the client cannot drift from the
// Composer source by maintaining a second free key map.
pub(crate) use droidloom_task_control::ime_fixture::KeyStep;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ime_keys_have_one_fixed_order_balanced_edges_and_no_repeat_or_arbitrary_payload() {
        let mut held = std::collections::BTreeSet::new();
        let mut all = std::collections::BTreeSet::new();
        for step in KeyStep::ORDER {
            for edge in step.edges() {
                all.insert(edge.evdev);
                if edge.pressed {
                    assert!(held.insert(edge.evdev));
                } else {
                    assert!(held.remove(&edge.evdev));
                }
            }
            assert!(held.is_empty());
        }
        assert_eq!(all, [14, 23, 24, 28, 30, 35, 42, 49, 57, 105].into());
        assert_eq!(PUBLIC_COMMIT.encode_utf16().count(), 2);
        assert_eq!(KeyStep::ORDER.len(), 13);
    }
}
