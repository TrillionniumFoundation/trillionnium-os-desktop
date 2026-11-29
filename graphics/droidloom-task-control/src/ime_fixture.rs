//! Closed IME receiver records on the existing kernel-owned task channel.
//!
//! Decoding is comparison only. Composer additionally requires the original
//! Native OwnerSession, a same-channel registration of the one receiver,
//! an unclaimed live object, the actual InputBridge epoch and ordered steps.
use crate::{CodecError, Reader, Writer, decode_header, encode, nonzero, required_request};

/// The sole ordinary receiver package. No request supplies a package or text.
pub const RECEIVER_PACKAGE: &str = "org.droidloom.qa.ime.r1";
/// Maximum lifetime after an actual owner binds its original absolute end.
pub const MAX_SECONDS: u64 = 900;
const BEGIN: u16 = 0x0010;
const STEP: u16 = 0x0011;
const END: u16 = 0x0012;
const BEGUN: u16 = 0x8010;
const DELIVERED: u16 = 0x8011;
const ENDED: u16 = 0x8012;

/// Comparison identity first read from the actual new receiver process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Session(pub [u8; 16]);
impl Session {
    fn validate(self) -> Result<(), CodecError> {
        if self.0.iter().any(|byte| *byte != 0) {
            Ok(())
        } else {
            Err(CodecError::InvalidValue("empty IME session"))
        }
    }
    /// Decode exactly the receiver's lowercase hexadecimal observation.
    pub fn from_hex(value: &str) -> Result<Self, CodecError> {
        if value.len() != 32 {
            return Err(CodecError::InvalidValue("IME session"));
        }
        let nibble = |byte| match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(CodecError::InvalidValue("IME session")),
        };
        let mut bytes = [0; 16];
        for (out, pair) in bytes.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
            *out = (nibble(pair[0])? << 4) | nibble(pair[1])?;
        }
        let result = Self(bytes);
        result.validate()?;
        Ok(result)
    }
}

/// One reviewed pair/group of physical key edges. No free keycode is accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum KeyStep {
    /// Chinese preedit n.
    ComposeN,
    /// Chinese preedit i.
    ComposeI,
    /// Chinese preedit h.
    ComposeH,
    /// Chinese preedit a.
    ComposeA,
    /// Chinese preedit o.
    ComposeO,
    /// Choose the actual Fcitx candidate with Space.
    ChooseCandidate,
    /// Delete the last committed character.
    DeleteLast,
    /// Select the preceding character with Shift+Left.
    SelectPrevious,
    /// Replacement preedit h.
    ReplacementH,
    /// Replacement preedit a.
    ReplacementA,
    /// Replacement preedit o.
    ReplacementO,
    /// Choose the actual replacement candidate with Space.
    ChooseReplacement,
    /// Deliver Enter to the same owned input task.
    Enter,
}
/// A source-owned physical edge, translated by the unchanged Android bridge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyEdge {
    /// Fixed Linux evdev code.
    pub evdev: u16,
    /// True for down, false for up.
    pub pressed: bool,
}
const fn down(evdev: u16) -> KeyEdge {
    KeyEdge {
        evdev,
        pressed: true,
    }
}
const fn up(evdev: u16) -> KeyEdge {
    KeyEdge {
        evdev,
        pressed: false,
    }
}
impl KeyStep {
    /// The sole allowed complete order.
    pub const ORDER: [Self; 13] = [
        Self::ComposeN,
        Self::ComposeI,
        Self::ComposeH,
        Self::ComposeA,
        Self::ComposeO,
        Self::ChooseCandidate,
        Self::DeleteLast,
        Self::SelectPrevious,
        Self::ReplacementH,
        Self::ReplacementA,
        Self::ReplacementO,
        Self::ChooseReplacement,
        Self::Enter,
    ];
    /// Fixed edge sequence; each group releases every key that it pressed.
    pub const fn edges(self) -> &'static [KeyEdge] {
        const N: &[KeyEdge] = &[down(49), up(49)];
        const I: &[KeyEdge] = &[down(23), up(23)];
        const H: &[KeyEdge] = &[down(35), up(35)];
        const A: &[KeyEdge] = &[down(30), up(30)];
        const O: &[KeyEdge] = &[down(24), up(24)];
        const SPACE: &[KeyEdge] = &[down(57), up(57)];
        const DELETE: &[KeyEdge] = &[down(14), up(14)];
        const SELECT: &[KeyEdge] = &[down(42), down(105), up(105), up(42)];
        const ENTER: &[KeyEdge] = &[down(28), up(28)];
        match self {
            Self::ComposeN => N,
            Self::ComposeI => I,
            Self::ComposeH | Self::ReplacementH => H,
            Self::ComposeA | Self::ReplacementA => A,
            Self::ComposeO | Self::ReplacementO => O,
            Self::ChooseCandidate | Self::ChooseReplacement => SPACE,
            Self::DeleteLast => DELETE,
            Self::SelectPrevious => SELECT,
            Self::Enter => ENTER,
        }
    }
    /// Index in the fixed plan, starting at zero.
    pub const fn index(self) -> u16 {
        self as u16
    }
}
impl TryFrom<u16> for KeyStep {
    type Error = CodecError;
    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::ORDER
            .get(usize::from(value))
            .copied()
            .ok_or(CodecError::InvalidValue("IME step"))
    }
}

/// Requests have no arbitrary key, text, modifier, repeat count or URI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    /// Bind the just-observed first receiver lifetime to this actual channel.
    Begin {
        request_id: u64,
        object: u64,
        task: u64,
        session: Session,
        deadline_ns: u64,
    },
    /// Deliver precisely the next source-owned key group.
    Step {
        request_id: u64,
        session: Session,
        step: KeyStep,
    },
    /// Close a completed key plan. Android callbacks still decide acceptance.
    End { request_id: u64, session: Session },
}
impl Request {
    /// Correlation identity, checked against the live owner's exact sequence.
    pub const fn request_id(&self) -> u64 {
        match self {
            Self::Begin { request_id, .. }
            | Self::Step { request_id, .. }
            | Self::End { request_id, .. } => *request_id,
        }
    }
}
/// Delivery observations do not claim Android injection or composition passed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Response {
    /// Actual channel/registry binding completed before any key edge.
    Begun {
        request_id: u64,
        object: u64,
        task: u64,
        session: Session,
    },
    /// Balanced records were sent while the original input caller stayed held.
    Delivered {
        request_id: u64,
        session: Session,
        step: KeyStep,
        first_ns: u64,
        last_ns: u64,
    },
    /// Every source-owned step was sent once and the key lease is complete.
    Ended { request_id: u64, session: Session },
}
fn write_session(w: &mut Writer, s: Session) -> Result<(), CodecError> {
    s.validate()?;
    w.bytes.extend_from_slice(&s.0);
    Ok(())
}
fn read_session(r: &mut Reader<'_>) -> Result<Session, CodecError> {
    let s = Session(r.take(16)?.try_into().map_err(|_| CodecError::Truncated)?);
    s.validate()?;
    Ok(s)
}
fn task(value: u64) -> Result<(), CodecError> {
    if value == 0 || value > i32::MAX as u64 {
        Err(CodecError::InvalidValue("IME task"))
    } else {
        Ok(())
    }
}
fn minor(record: &[u8]) -> Result<(), CodecError> {
    if record[6..8] != 1_u16.to_le_bytes() {
        Err(CodecError::InvalidValue("IME protocol minor"))
    } else {
        Ok(())
    }
}
/// Encode a closed request. Runtime authority is never inferred from it.
pub fn encode_request(request: &Request) -> Result<Vec<u8>, CodecError> {
    let mut w = Writer::default();
    let id = required_request(request.request_id())?;
    let op = match request {
        Request::Begin {
            object,
            task: t,
            session,
            deadline_ns,
            ..
        } => {
            nonzero("IME object", *object)?;
            task(*t)?;
            nonzero("IME deadline", *deadline_ns)?;
            w.u64(*object);
            w.u64(*t);
            write_session(&mut w, *session)?;
            w.u64(*deadline_ns);
            BEGIN
        }
        Request::Step { session, step, .. } => {
            write_session(&mut w, *session)?;
            w.u16(step.index());
            STEP
        }
        Request::End { session, .. } => {
            write_session(&mut w, *session)?;
            END
        }
    };
    encode(op, id, &w.bytes)
}
/// Recognize only these three opcodes; other records stay on the old decoder.
pub fn decode_request(record: &[u8]) -> Result<Option<Request>, CodecError> {
    let h = decode_header(record)?;
    if !matches!(h.opcode, BEGIN | STEP | END) {
        return Ok(None);
    }
    minor(record)?;
    let id = required_request(h.request_id)?;
    let mut r = Reader::new(h.payload);
    let v = match h.opcode {
        BEGIN => {
            let object = r.u64()?;
            let t = r.u64()?;
            nonzero("IME object", object)?;
            task(t)?;
            let session = read_session(&mut r)?;
            let deadline_ns = r.u64()?;
            nonzero("IME deadline", deadline_ns)?;
            Request::Begin {
                request_id: id,
                object,
                task: t,
                session,
                deadline_ns,
            }
        }
        STEP => Request::Step {
            request_id: id,
            session: read_session(&mut r)?,
            step: KeyStep::try_from(r.u16()?)?,
        },
        END => Request::End {
            request_id: id,
            session: read_session(&mut r)?,
        },
        _ => unreachable!(),
    };
    r.finish()?;
    Ok(Some(v))
}
/// Encode observations, never an IME gate verdict.
pub fn encode_response(response: &Response) -> Result<Vec<u8>, CodecError> {
    let mut w = Writer::default();
    let (op, id) = match response {
        Response::Begun {
            request_id,
            object,
            task: t,
            session,
        } => {
            nonzero("IME object", *object)?;
            task(*t)?;
            w.u64(*object);
            w.u64(*t);
            write_session(&mut w, *session)?;
            (BEGUN, *request_id)
        }
        Response::Delivered {
            request_id,
            session,
            step,
            first_ns,
            last_ns,
        } => {
            if *first_ns == 0 || last_ns < first_ns {
                return Err(CodecError::InvalidValue("IME delivery time"));
            }
            write_session(&mut w, *session)?;
            w.u16(step.index());
            w.u64(*first_ns);
            w.u64(*last_ns);
            (DELIVERED, *request_id)
        }
        Response::Ended {
            request_id,
            session,
        } => {
            write_session(&mut w, *session)?;
            (ENDED, *request_id)
        }
    };
    nonzero("request identity", id)?;
    encode(op, id, &w.bytes)
}
/// Decode fixed delivery fields. The caller must separately bind real peers.
pub fn decode_response(record: &[u8]) -> Result<Response, CodecError> {
    let h = decode_header(record)?;
    minor(record)?;
    let id = required_request(h.request_id)?;
    let mut r = Reader::new(h.payload);
    let v = match h.opcode {
        BEGUN => {
            let object = r.u64()?;
            let t = r.u64()?;
            nonzero("IME object", object)?;
            task(t)?;
            Response::Begun {
                request_id: id,
                object,
                task: t,
                session: read_session(&mut r)?,
            }
        }
        DELIVERED => {
            let session = read_session(&mut r)?;
            let step = KeyStep::try_from(r.u16()?)?;
            let first_ns = r.u64()?;
            let last_ns = r.u64()?;
            if first_ns == 0 || last_ns < first_ns {
                return Err(CodecError::InvalidValue("IME delivery time"));
            }
            Response::Delivered {
                request_id: id,
                session,
                step,
                first_ns,
                last_ns,
            }
        }
        ENDED => Response::Ended {
            request_id: id,
            session: read_session(&mut r)?,
        },
        other => return Err(CodecError::UnknownOpcode(other)),
    };
    r.finish()?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ime_fixed_keys_are_balanced_and_have_no_arbitrary_codes() {
        let mut all = std::collections::BTreeSet::new();
        for (index, step) in KeyStep::ORDER.into_iter().enumerate() {
            assert_eq!(KeyStep::try_from(index as u16).unwrap(), step);
            let mut held = std::collections::BTreeSet::new();
            for edge in step.edges() {
                all.insert(edge.evdev);
                assert!(if edge.pressed {
                    held.insert(edge.evdev)
                } else {
                    held.remove(&edge.evdev)
                });
            }
            assert!(held.is_empty());
        }
        assert_eq!(all, [14, 23, 24, 28, 30, 35, 42, 49, 57, 105].into());
        for bad in [13, 14, 255, u16::MAX] {
            assert!(KeyStep::try_from(bad).is_err());
        }
    }
    #[test]
    fn ime_request_roundtrip_rejects_foreign_version_trailing_data_and_unbounded_task() {
        let session = Session([9; 16]);
        let requests = [
            Request::Begin {
                request_id: 2,
                object: 7,
                task: 8,
                session,
                deadline_ns: 9,
            },
            Request::Step {
                request_id: 3,
                session,
                step: KeyStep::ComposeN,
            },
            Request::End {
                request_id: 16,
                session,
            },
        ];
        for request in requests {
            let b = encode_request(&request).unwrap();
            assert_eq!(decode_request(&b).unwrap(), Some(request));
            for n in 0..b.len() {
                assert!(decode_request(&b[..n]).is_err());
            }
            let mut bad = b.clone();
            bad.push(0);
            assert!(decode_request(&bad).is_err());
            let mut bad = b.clone();
            bad[6] = 0;
            assert!(decode_request(&bad).is_err());
            let mut bad = b;
            bad[16..24].fill(0);
            assert!(decode_request(&bad).is_err());
        }
        for t in [0, i32::MAX as u64 + 1, u64::MAX] {
            assert!(
                encode_request(&Request::Begin {
                    request_id: 2,
                    object: 7,
                    task: t,
                    session,
                    deadline_ns: 9
                })
                .is_err()
            );
        }
        assert!(Session::from_hex(&"0".repeat(32)).is_err());
        assert!(Session::from_hex(&"A".repeat(32)).is_err());
        assert!(Session::from_hex("0123456789abcdef0123456789abcdef").is_ok());
    }
    #[test]
    fn ime_delivery_records_bind_step_session_and_monotonic_window() {
        let session = Session([7; 16]);
        for response in [
            Response::Begun {
                request_id: 2,
                object: 3,
                task: 4,
                session,
            },
            Response::Delivered {
                request_id: 3,
                session,
                step: KeyStep::ComposeN,
                first_ns: 8,
                last_ns: 9,
            },
            Response::Ended {
                request_id: 16,
                session,
            },
        ] {
            let b = encode_response(&response).unwrap();
            assert_eq!(decode_response(&b).unwrap(), response);
            assert!(crate::decode_response(&b).is_err());
        }
        for (first_ns, last_ns) in [(0, 1), (2, 1)] {
            assert!(
                encode_response(&Response::Delivered {
                    request_id: 3,
                    session,
                    step: KeyStep::ComposeN,
                    first_ns,
                    last_ns
                })
                .is_err()
            );
        }
        let old = crate::encode_request(&crate::ControlRequest::Hello {
            min_major: 3,
            max_major: 3,
        })
        .unwrap();
        assert_eq!(decode_request(&old).unwrap(), None);
    }
}
