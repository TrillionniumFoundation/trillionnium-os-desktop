//! Exact current IMMS critical-dump comparisons. The normal factory supplies
//! the bytes; this parser cannot construct a service operation or live owner.
//! Field spelling and client layout come from the selected system's actual
//! InputMethodBindingController, ImeBindingState and ClientState methods.
use crate::native_ime_contract as fixed;
use serde::{Deserialize, Serialize};

fn need(ok: bool, why: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(why.into())
    }
}
fn one<'a>(lines: &[&'a str], prefix: &str) -> Result<&'a str, String> {
    let mut values = lines.iter().filter_map(|l| l.strip_prefix(prefix));
    let value = values
        .next()
        .ok_or_else(|| format!("IME binding field missing: {prefix}"))?;
    need(values.next().is_none(), "IME binding field is duplicated")?;
    Ok(value)
}
fn number(s: &str) -> Result<u32, String> {
    let n = s
        .parse::<u32>()
        .map_err(|_| "IME binding integer is malformed")?;
    need(
        n > 0 && n <= i32::MAX as u32 && n.to_string() == s,
        "IME binding integer is not canonical",
    )?;
    Ok(n)
}
fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 16
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn client(s: &str) -> Result<(u32, u32), String> {
    let body = s
        .strip_prefix("ClientState{")
        .and_then(|s| s.strip_suffix('}'))
        .ok_or("IME client shape differs")?;
    let words = body.split(' ').collect::<Vec<_>>();
    need(
        words.len() == 4 && token(words[0]),
        "IME client token/field count differs",
    )?;
    let uid = number(
        words[1]
            .strip_prefix("mUid=")
            .ok_or("IME client UID absent")?,
    )?;
    let pid = number(
        words[2]
            .strip_prefix("mPid=")
            .ok_or("IME client PID absent")?,
    )?;
    need(
        words[3] == "mSelfReportedDisplayId=0",
        "IME receiver client is on another display",
    )?;
    Ok((uid, pid))
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub(crate) uid: u32,
    pub(crate) pid: u32,
    sequence: u32,
    client: String,
    method: String,
    session: String,
}
impl Binding {
    pub(crate) fn parse(raw: &[u8], expected_uid: u32) -> Result<Self, String> {
        need(
            !raw.is_empty() && raw.len() <= 262144 && raw.ends_with(b"\n"),
            "IME binding output is incomplete or unbounded",
        )?;
        let text = std::str::from_utf8(raw).map_err(|e| e.to_string())?;
        need(
            !text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')),
            "IME binding contains control bytes",
        )?;
        let lines = text.lines().collect::<Vec<_>>();
        need(
            lines
                .iter()
                .filter(|l| **l == "Input Method Manager Service state:")
                .count()
                == 1
                && one(&lines, "  mSystemReady=")? == "true"
                && one(&lines, "  mCurrentImeUserId=")? == "0",
            "IME system service or foreground user differs",
        )?;
        need(
            one(&lines, "  UserId=")? == "0",
            "IME binding is not the sole requested user-zero record",
        )?;
        need(
            lines
                .iter()
                .filter(|l| **l == "    mBindingController:")
                .count()
                == 1
                && one(&lines, "      mSelectedImeId=")? == fixed::IME_ID
                && one(&lines, "      mCurImeId=")? == fixed::IME_ID
                && one(&lines, "      mCurDisplayId=")? == "0"
                && one(&lines, "      mSelectedDisplayId=")? == "0"
                && one(&lines, "      mActive=")? == "true"
                && one(&lines, "    mBoundToMethod=")? == "true",
            "IME service is not actually selected, active and bound on display zero",
        )?;
        let actual_client = one(&lines, "    mCurClient=")?;
        need(
            one(&lines, "      mFocusedWindowClient=")? == actual_client,
            "IME focused window and current Binder client differ",
        )?;
        let (uid, pid) = client(actual_client)?;
        need(
            uid == expected_uid && (10000..20000).contains(&uid),
            "IME current Binder client is not the newly installed receiver UID",
        )?;
        let sequence = number(one(&lines, "      mCurSeq=")?)?;
        let method = one(&lines, "      mCurIme=")?;
        need(
            method.len() <= 256
                && method != "null"
                && method.contains('@')
                && !method.chars().any(char::is_whitespace),
            "IME actual service Binder wrapper is absent",
        )?;
        let session = one(&lines, "    mEnabledSession=")?;
        let rest = session
            .strip_prefix(&format!("SessionState{{uid={uid} pid={pid} ime="))
            .and_then(|s| s.strip_suffix(" userId=0}"))
            .ok_or("IME enabled session belongs to another actual client/user")?;
        let (ime, rest) = rest
            .split_once(" session=")
            .ok_or("IME enabled session service token absent")?;
        let (session_token, channel) = rest
            .split_once(" channel=")
            .ok_or("IME enabled session input channel absent")?;
        need(
            token(ime)
                && token(session_token)
                && !channel.is_empty()
                && channel != "null"
                && channel.len() <= 4096,
            "IME enabled session lacks actual service/session/channel identities",
        )?;
        Ok(Self {
            uid,
            pid,
            sequence,
            client: actual_client.into(),
            method: method.into(),
            session: session.into(),
        })
    }
    pub(crate) fn same_client(&self, newer: &Self) -> Result<(), String> {
        need(
            self == newer,
            "IME service binding, client process, session or sequence changed during owned keys",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn actual_shape() -> String {
        format!("Input Method Manager Service state:\n  mSystemReady=true\n  mCurrentImeUserId=0\n  UserId=0\n    mBindingController:\n      mSelectedImeId={0}\n      mCurImeId={0}\n      mCurDisplayId=0\n      mSelectedDisplayId=0\n      mActive=true\n      mCurSeq=5\n      mCurIme=com.android.internal.inputmethod.IInputMethodInvoker@abc123\n    mCurClient=ClientState{{1abc mUid=10081 mPid=1777 mSelfReportedDisplayId=0}}\n    mBoundToMethod=true\n    mImeBindingState:\n      mFocusedWindowClient=ClientState{{1abc mUid=10081 mPid=1777 mSelfReportedDisplayId=0}}\n    mEnabledSession=SessionState{{uid=10081 pid=1777 ime=ab12 session=cd34 channel=ClientState{{token}} userId=0}}\n",fixed::IME_ID)
    }
    #[test]
    fn ime_binding_requires_the_actual_selected_service_and_two_independent_client_records() {
        let raw = actual_shape();
        let value = Binding::parse(raw.as_bytes(), 10081).unwrap();
        assert_eq!((value.uid, value.pid), (10081, 1777));
        value.same_client(&value).unwrap();
        assert!(Binding::parse(raw.as_bytes(), 10082).is_err());
        for changed in [
            raw.replace("mSystemReady=true", "mSystemReady=false"),
            raw.replace("mCurrentImeUserId=0", "mCurrentImeUserId=10"),
            raw.replace("  UserId=0", "  UserId=0\n  UserId=10"),
            raw.replace("mCurDisplayId=0", "mCurDisplayId=1"),
            raw.replace("mBoundToMethod=true", "mBoundToMethod=false"),
            raw.replace(
                &format!("mCurImeId={}", fixed::IME_ID),
                "mCurImeId=foreign/.Ime",
            ),
            raw.replace("mCurSeq=5", "mCurSeq=5\n      mCurSeq=6"),
            raw.replace(
                "mFocusedWindowClient=ClientState{1abc mUid=10081 mPid=1777",
                "mFocusedWindowClient=ClientState{1abc mUid=10081 mPid=1778",
            ),
            raw.replace(
                "SessionState{uid=10081 pid=1777",
                "SessionState{uid=10081 pid=1778",
            ),
            raw.replace(
                "mCurIme=com.android.internal.inputmethod.IInputMethodInvoker@abc123",
                "mCurIme=null",
            ),
        ] {
            assert!(
                Binding::parse(changed.as_bytes(), 10081).is_err(),
                "{changed}"
            );
        }
    }
    #[test]
    fn ime_binding_comparison_cannot_accept_reused_pid_under_another_session_or_a_partial_dump() {
        let good = actual_shape();
        let old = Binding::parse(good.as_bytes(), 10081).unwrap();
        for changed in [
            good.replace("mCurSeq=5", "mCurSeq=6"),
            good.replace("session=cd34", "session=cd35"),
            good.replace("1abc", "1abd"),
        ] {
            let next = Binding::parse(changed.as_bytes(), 10081).unwrap();
            assert!(old.same_client(&next).is_err());
        }
        assert!(Binding::parse(good.trim_end().as_bytes(), 10081).is_err());
        assert!(Binding::parse(b"Permission Denial\n", 10081).is_err());
    }
}
