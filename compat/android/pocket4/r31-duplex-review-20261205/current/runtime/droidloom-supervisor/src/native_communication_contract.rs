//! Bounded comparisons for an explicitly supplied communication test endpoint.
//!
//! Parsing this file never grants permission to send, call, log in or select a
//! receiver. The normal root-held plan must bind the exact file, and a live
//! working qualification owner must retain that binding throughout execution.
//! Missing input remains a blocker. No imported message, boolean, timestamp,
//! screenshot or JSON receipt may stand in for actual delivery or reception.
use serde::{Deserialize, Serialize};
use std::io;

pub const PLAN_SCHEMA: &str = "droidloom.working-communication-fixtures.v1";
pub const WECHAT_SCHEMA: &str = "droidloom.wechat-roundtrip-fixture.v1";
pub const SMS_SCHEMA: &str = "droidloom.sms-roundtrip-fixture.v1";
pub const CALL_SCHEMA: &str = "droidloom.telephone-call-fixture.v1";
pub const MAX_PLAN_BYTES: usize = 16 * 1024;
pub const WECHAT_PACKAGE: &str = "com.tencent.mm";
pub const SMS_PACKAGE: &str = "com.android.messaging";
pub const CALL_PACKAGE: &str = "com.android.dialer";

/// Two independently visible profile fields. Neither is a credential or a UI
/// selector. Actual complete owned UI observations must resolve both fields.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WechatTestIdentity {
    pub display_name: String,
    pub wechat_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WechatRoundTripFixture {
    pub schema: String,
    pub package: String,
    pub sender: WechatTestIdentity,
    pub recipient: WechatTestIdentity,
}

/// Only a user-supplied E.164 endpoint. There is deliberately no contact name,
/// caller-provided intent, URI, body, selector or delivery acknowledgement.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SmsRoundTripFixture {
    pub schema: String,
    pub package: String,
    pub recipient_e164: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TelephoneCallFixture {
    pub schema: String,
    pub package: String,
    pub recipient_e164: String,
}

/// Separate optional scopes prevent permission for one transport from being
/// silently applied to another. The original readonly fixture stays separate.
/// Explicit null is rejected: absent legacy fields retain their original wire
/// representation and cannot create an empty execution permission.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkingCommunicationFixtures {
    pub schema: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "some_wechat"
    )]
    pub wechat: Option<WechatRoundTripFixture>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "some_sms"
    )]
    pub sms: Option<SmsRoundTripFixture>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "some_call"
    )]
    pub call: Option<TelephoneCallFixture>,
}

fn some_wechat<'de, D>(d: D) -> Result<Option<WechatRoundTripFixture>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    WechatRoundTripFixture::deserialize(d).map(Some)
}
fn some_sms<'de, D>(d: D) -> Result<Option<SmsRoundTripFixture>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    SmsRoundTripFixture::deserialize(d).map(Some)
}
fn some_call<'de, D>(d: D) -> Result<Option<TelephoneCallFixture>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    TelephoneCallFixture::deserialize(d).map(Some)
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "bounded communication test comparison differs",
    )
}
fn visible_name(s: &str) -> bool {
    (1..=128).contains(&s.chars().count())
        && s.len() <= 512
        && s.trim() == s
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
        })
        && !s.chars().all(char::is_whitespace)
}
fn wechat_id(s: &str) -> bool {
    (6..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}
fn e164(s: &str) -> bool {
    let Some(number) = s.strip_prefix('+') else {
        return false;
    };
    (7..=15).contains(&number.len())
        && number.as_bytes()[0].is_ascii_digit()
        && number.as_bytes()[0] != b'0'
        && number.bytes().all(|c| c.is_ascii_digit())
}
impl WechatTestIdentity {
    pub fn validate(&self) -> io::Result<()> {
        if !visible_name(&self.display_name) || !wechat_id(&self.wechat_id) {
            return Err(invalid());
        }
        Ok(())
    }
}
impl WechatRoundTripFixture {
    pub fn validate(&self) -> io::Result<()> {
        self.sender.validate()?;
        self.recipient.validate()?;
        if self.schema != WECHAT_SCHEMA
            || self.package != WECHAT_PACKAGE
            || self
                .sender
                .wechat_id
                .eq_ignore_ascii_case(&self.recipient.wechat_id)
        {
            return Err(invalid());
        }
        Ok(())
    }
}
impl SmsRoundTripFixture {
    pub fn validate(&self) -> io::Result<()> {
        if self.schema != SMS_SCHEMA || self.package != SMS_PACKAGE || !e164(&self.recipient_e164) {
            return Err(invalid());
        }
        Ok(())
    }
}
impl TelephoneCallFixture {
    pub fn validate(&self) -> io::Result<()> {
        if self.schema != CALL_SCHEMA || self.package != CALL_PACKAGE || !e164(&self.recipient_e164)
        {
            return Err(invalid());
        }
        Ok(())
    }
}
impl WorkingCommunicationFixtures {
    pub fn validate(&self) -> io::Result<()> {
        if self.schema != PLAN_SCHEMA
            || self.wechat.is_none() && self.sms.is_none() && self.call.is_none()
        {
            return Err(invalid());
        }
        if let Some(v) = &self.wechat {
            v.validate()?;
        }
        if let Some(v) = &self.sms {
            v.validate()?;
        }
        if let Some(v) = &self.call {
            v.validate()?;
        }
        Ok(())
    }
    pub fn from_json_bytes(raw: &[u8]) -> io::Result<Self> {
        if raw.is_empty() || raw.len() > MAX_PLAN_BYTES {
            return Err(invalid());
        }
        let value: Self = serde_json::from_slice(raw).map_err(|_| invalid())?;
        value.validate()?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn imported_authority_receipts_null_and_unscoped_empty_plan_are_rejected() {
        for raw in [
            br#"{"schema":"droidloom.working-communication-fixtures.v1","authorized":true}"#.as_slice(),
            br#"{"schema":"droidloom.working-communication-fixtures.v1","delivery_ack":{"delivered":true}}"#.as_slice(),
            br#"{"schema":"droidloom.working-communication-fixtures.v1","wechat":null}"#.as_slice(),
            br#"{"schema":"droidloom.working-communication-fixtures.v1"}"#.as_slice(),
        ] {
            assert!(WorkingCommunicationFixtures::from_json_bytes(raw).is_err());
        }
    }
    #[test]
    fn telephone_comparisons_reject_uri_commands_local_numbers_and_extensions() {
        for value in [
            "12345",
            "+012345678",
            "tel:+12025550123",
            "+12025550123;ext=1",
            "+12025550123\n",
            "+1202555012345678",
            "+１２３４５６７８",
        ] {
            assert!(!e164(value));
        }
        assert!(e164("+12025550123"));
    }
    #[test]
    fn wechat_identity_cannot_resolve_to_the_sender_or_invisible_name() {
        let sender = WechatTestIdentity {
            display_name: "Test Sender".into(),
            wechat_id: "wxid_test_sender".into(),
        };
        let fixture = WechatRoundTripFixture {
            schema: WECHAT_SCHEMA.into(),
            package: WECHAT_PACKAGE.into(),
            sender: sender.clone(),
            recipient: sender,
        };
        assert!(fixture.validate().is_err());
        assert!(!visible_name("receiver\u{202e}other"));
        assert!(!wechat_id("wxid_test;send"));
    }
}
