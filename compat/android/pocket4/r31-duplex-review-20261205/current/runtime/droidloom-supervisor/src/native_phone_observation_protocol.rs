//! Comparison-only wire for the original Main's existing Calls and Phone lane.
//! Decoding these records creates no modem, caller, call or audio authority.
use crate::main_custody::RuntimeMainCustody;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

#[path = "production_phone_pcm_protocol.rs"]
pub(crate) mod pcm;

pub(crate) const RPC_LIMIT: Duration = Duration::from_secs(5);
pub(crate) const MAX_RESPONSE_BYTES: usize = 131_072;
// The fixed telephone UI stage: 34 requests * 130s + 4 captures * 250s
// + 40 task polls * (15s + 2 * 5s) + 36 readonly RPCs * 5s
// + two bounded 90s waits. This is an upper bound, not a call duration.
pub(crate) const MAX_WINDOW_SECONDS: u64 = 6_780;
// Begin + Close + six Before queries + fourteen Active + fourteen Ended.
pub(crate) const MAX_REQUESTS: u64 = 36;
const MAX_REQUEST_BYTES: usize = 65_536;
const MAX_CALLS: usize = 16;
const REQUEST_SCHEMA: &str = "droidloom.phone-observer-request.v1";
const REPLY_SCHEMA: &str = "droidloom.phone-observer-reply.v1";

fn need(ok: bool, why: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(why.into()) }
}
fn closed<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned + Serialize,
{
    let raw = crate::native_application_ui_protocol::unique_json_value(d)?;
    let value: T = serde_json::from_value(raw.clone()).map_err(serde::de::Error::custom)?;
    if serde_json::to_value(&value).map_err(serde::de::Error::custom)? != raw {
        return Err(serde::de::Error::custom(
            "phone comparison contains unknown fields",
        ));
    }
    Ok(value)
}
pub(crate) fn clock_ns() -> Result<u64, String> {
    let mut value: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut value) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    need(
        value.tv_sec >= 0 && (0..1_000_000_000).contains(&value.tv_nsec),
        "phone clock shape",
    )?;
    (value.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|v| v.checked_add(value.tv_nsec as u64))
        .ok_or("phone clock overflow".into())
}
fn restore_end(absolute: u64) -> Result<Instant, String> {
    let instant = Instant::now();
    let now = clock_ns()?;
    let remaining = absolute
        .checked_sub(now)
        .filter(|v| *v > 0)
        .ok_or("phone observation original end elapsed")?;
    need(
        MAX_WINDOW_SECONDS > 0
            && remaining
                <= MAX_WINDOW_SECONDS
                    .checked_mul(1_000_000_000)
                    .ok_or("phone observation cap overflow")?,
        "phone observation exceeds the fixed Trip cap",
    )?;
    instant
        .checked_add(Duration::from_nanos(remaining))
        .ok_or("phone observation end overflow".into())
}
pub(crate) fn e164(value: &str) -> bool {
    (3..=16).contains(&value.len())
        && value.starts_with('+')
        && matches!(value.as_bytes().get(1), Some(b'1'..=b'9'))
        && value.as_bytes()[1..].iter().all(u8::is_ascii_digit)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Begin,
    Poll,
    Close,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    schema: String,
    #[serde(deserialize_with = "closed")]
    pub(crate) main: RuntimeMainCustody,
    pub(crate) nonce: [u8; 16],
    pub(crate) window_id: u64,
    pub(crate) sequence: u64,
    pub(crate) operation: Operation,
    pub(crate) number: String,
    pub(crate) window_end_ns: u64,
}
impl Request {
    pub(crate) fn begin(
        main: &RuntimeMainCustody,
        nonce: [u8; 16],
        number: &str,
        end: Instant,
    ) -> Result<Self, String> {
        // Clock first: conversion may shorten the caller's end, never renew it.
        let clock = clock_ns()?;
        let remaining = end.saturating_duration_since(Instant::now());
        need(
            !remaining.is_zero() && remaining <= Duration::from_secs(MAX_WINDOW_SECONDS),
            "phone original Trip work end differs",
        )?;
        let value = Self {
            schema: REQUEST_SCHEMA.into(),
            main: main.clone(),
            nonce,
            window_id: 0,
            sequence: 1,
            operation: Operation::Begin,
            number: number.into(),
            window_end_ns: clock
                .checked_add(u64::try_from(remaining.as_nanos()).map_err(|_| "phone end overflow")?)
                .ok_or("phone end overflow")?,
        };
        value.validate()?;
        Ok(value)
    }
    pub(crate) fn next(
        &self,
        window_id: u64,
        sequence: u64,
        operation: Operation,
    ) -> Result<Self, String> {
        need(
            window_id > 0 && sequence > self.sequence && operation != Operation::Begin,
            "phone observation cannot restart its original window",
        )?;
        let mut value = self.clone();
        value.window_id = window_id;
        value.sequence = sequence;
        value.operation = operation;
        value.validate()?;
        Ok(value)
    }
    pub(crate) fn window_end(&self) -> Result<Instant, String> {
        restore_end(self.window_end_ns)
    }
    pub(crate) fn deadline(&self) -> Result<Instant, String> {
        Ok(self.window_end()?.min(Instant::now() + RPC_LIMIT))
    }
    pub(crate) fn validate(&self) -> Result<(), String> {
        need(
            self.schema == REQUEST_SCHEMA
                && self.nonce != [0; 16]
                && (1..=MAX_REQUESTS).contains(&self.sequence)
                && e164(&self.number)
                && if self.operation == Operation::Begin {
                    self.window_id == 0 && self.sequence == 1
                } else {
                    self.window_id > 0 && self.sequence > 1
                },
            "phone request shape, number or original sequence differs",
        )?;
        self.main.validate(&self.main.epoch)?;
        need(
            serde_json::to_vec(self).map_err(|e| e.to_string())?.len() <= MAX_REQUEST_BYTES,
            "phone request bound",
        )?;
        self.window_end()?;
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Call {
    pub(crate) id: [u8; 32],
    pub(crate) direction: u32,
    pub(crate) state: u32,
    pub(crate) number: Option<String>,
    pub(crate) multiparty: Option<bool>,
}
impl Call {
    fn validate(&self) -> Result<(), String> {
        need(
            self.id != [0; 32]
                && self.direction <= 2
                && self.state <= 7
                && self
                    .number
                    .as_ref()
                    .is_none_or(|n| n.len() <= 64 && !n.chars().any(char::is_control)),
            "actual MM Call fields differ",
        )
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodeEpoch {
    pub(crate) node: u32,
    pub(crate) serial: u64,
    pub(crate) physical_node: u32,
    pub(crate) physical_serial: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AudioEpoch {
    pub(crate) server_objects: [u64; 4],
    pub(crate) nodes: [NodeEpoch; 4],
}
impl AudioEpoch {
    fn validate(&self) -> Result<(), String> {
        need(
            self.server_objects[1] > 0
                && self.server_objects[3] > 0
                && self.nodes.iter().all(|n| {
                    n.node != u32::MAX
                        && n.physical_node != u32::MAX
                        && n.serial > 0
                        && n.physical_serial > 0
                }),
            "phone physical epoch fields differ",
        )
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum AudioState {
    Running {
        gate_sequence: u64,
        user_muted: bool,
        transmit_enabled: bool,
        effective_muted: bool,
        flush_completed: bool,
        applied: bool,
        submitted_uplink_frames: u64,
    },
    Retired {
        gate_sequence: u64,
        stop_command_sequence: u64,
        frames: [u64; 4],
        stop_issued: bool,
        retired_reply_observed: bool,
        main_ack_sent: bool,
        original_eof_observed: bool,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Audio {
    pub(crate) registration_nonce: [u8; 16],
    pub(crate) epoch: AudioEpoch,
    pub(crate) status: AudioState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "some_local_pcm"
    )]
    pub(crate) local_pcm: Option<LocalPcm>,
}
/// Comparison metadata received from the original Phone host, with no raw
/// samples or constructor for business/remote/two-way acceptance.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalPcm {
    bytes: Vec<u8>,
}
fn some_local_pcm<'de, D>(d: D) -> Result<Option<LocalPcm>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    LocalPcm::deserialize(d).map(Some)
}
impl LocalPcm {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        pcm::Envelope::from_bytes(bytes).map_err(|e| e.to_string())?;
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }
    pub(crate) fn comparison(&self) -> Result<pcm::Envelope, String> {
        pcm::Envelope::from_bytes(&self.bytes).map_err(|e| e.to_string())
    }
    pub(crate) fn matches_window(&self, nonce: [u8; 16], id: u64) -> bool {
        self.comparison().is_ok_and(|v| {
            v.request.binding.window_nonce == nonce && v.request.binding.window_id == id
        })
    }
    pub(crate) fn terminal(&self) -> Result<bool, String> {
        Ok(!matches!(self.comparison()?.status, pcm::Status::Pending))
    }
}
impl Audio {
    pub(crate) fn validate(&self) -> Result<(), String> {
        need(
            self.registration_nonce != [0; 16],
            "phone observation lacks original registration",
        )?;
        self.epoch.validate()?;
        if let Some(value) = &self.local_pcm {
            let value = value.comparison()?;
            need(
                value.request.binding.registration_nonce == self.registration_nonce,
                "PCM observation belongs to another original Phone registration",
            )?;
        }
        match &self.status {
            AudioState::Running {
                gate_sequence,
                user_muted,
                transmit_enabled,
                effective_muted,
                flush_completed,
                applied,
                submitted_uplink_frames,
            } => need(
                *gate_sequence > 0
                    && *effective_muted == (*user_muted || !*transmit_enabled)
                    && *flush_completed
                    && *applied
                    && *submitted_uplink_frames > 0,
                "phone Running is not an actual completed gate",
            ),
            AudioState::Retired {
                gate_sequence,
                stop_command_sequence,
                stop_issued,
                retired_reply_observed,
                main_ack_sent,
                original_eof_observed,
                ..
            } => need(
                *gate_sequence > 0
                    && *stop_command_sequence > 0
                    && *stop_issued
                    && *retired_reply_observed
                    && *main_ack_sent
                    && *original_eof_observed,
                "phone retirement chain is incomplete",
            ),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    Pending,
    Before,
    Active,
    Ended,
    Closed,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Sample {
    pub(crate) window_id: u64,
    pub(crate) phase: Phase,
    pub(crate) observation_sequence: u64,
    pub(crate) observed_at_ns: u64,
    /// Hash of the actual retained MM ProcessFD identity, unique owner and modem.
    pub(crate) mm_owner: Option<[u8; 32]>,
    pub(crate) before_call_ids: Vec<[u8; 32]>,
    pub(crate) calls: Vec<Call>,
    pub(crate) call_id: Option<[u8; 32]>,
    pub(crate) active_observation_sequence: Option<u64>,
    pub(crate) audio: Option<Audio>,
}
impl Sample {
    pub(crate) fn validate(&self, request: &Request) -> Result<(), String> {
        need(
            self.window_id > 0
                && (request.window_id == 0 || self.window_id == request.window_id)
                && self.calls.len() <= MAX_CALLS
                && self.before_call_ids.len() <= MAX_CALLS,
            "phone response window or complete roster bound differs",
        )?;
        let mut ids = BTreeSet::new();
        for call in &self.calls {
            call.validate()?;
            need(ids.insert(call.id), "phone repeated Call id")?;
        }
        let before = self
            .before_call_ids
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        need(
            before.len() == self.before_call_ids.len() && !before.contains(&[0; 32]),
            "phone original before roster differs",
        )?;
        if let Some(audio) = &self.audio {
            audio.validate()?;
            if let Some(value) = &audio.local_pcm {
                let value = value.comparison()?;
                let binding = value.request.binding;
                need(
                    binding.window_id == self.window_id
                        && binding.window_nonce == request.nonce
                        && Some(binding.call_id) == self.call_id
                        && Some(binding.active_sequence) == self.active_observation_sequence
                        && value.request.observe_until_ns <= request.window_end_ns,
                    "PCM observation changed its original window/Call/ACTIVE/end",
                )?;
                if let pcm::Status::Complete(report) = value.status {
                    need(
                        report.interval_ns[1] <= self.observed_at_ns,
                        "PCM comparison was not complete before this original Calls sample",
                    )?;
                }
            }
        }
        if let Some(id) = self.call_id {
            need(
                id != [0; 32] && !before.contains(&id),
                "phone new Call aliases the before roster",
            )?;
        }
        if !matches!(self.phase, Phase::Pending | Phase::Closed) {
            need(
                self.observation_sequence > 0
                    && self.observed_at_ns > 0
                    && self.observed_at_ns <= clock_ns()?
                    && self.mm_owner.is_some_and(|v| v != [0; 32]),
                "phone sample lacks a completed original observation",
            )?;
        }
        match self.phase {
            Phase::Before => need(
                self.calls.is_empty()
                    && self.before_call_ids.is_empty()
                    && self.call_id.is_none()
                    && self.active_observation_sequence.is_none()
                    && self.audio.is_none(),
                "phone Before is not an actual empty current roster",
            )?,
            Phase::Active => {
                let id = self.call_id.ok_or("phone Active lacks original Call")?;
                need(
                    self.before_call_ids.is_empty()
                        && self.calls.len() == 1
                        && self.calls[0].id == id
                        && self.calls[0].direction == 2
                        && self.calls[0].state == 4
                        && self.calls[0].number.as_deref() == Some(request.number.as_str())
                        && self.calls[0].multiparty != Some(true)
                        && self
                            .active_observation_sequence
                            .is_some_and(|n| n > 0 && n <= self.observation_sequence)
                        && self.audio.as_ref().is_some_and(|a| {
                            matches!(
                                a.status,
                                AudioState::Running {
                                    transmit_enabled: true,
                                    ..
                                }
                            )
                        }),
                    "phone Active is not its unique outgoing original Call and Running epoch",
                )?;
            }
            Phase::Ended => {
                let id = self.call_id.ok_or("phone Ended lacks original Call")?;
                need(
                    self.before_call_ids.is_empty()
                        && self.calls.len() <= 1
                        && self.calls.iter().all(|c| {
                            c.id == id
                                && c.direction == 2
                                && c.state == 7
                                && c.number.as_deref() == Some(request.number.as_str())
                        })
                        && self
                            .active_observation_sequence
                            .is_some_and(|n| n > 0 && n < self.observation_sequence)
                        && self
                            .audio
                            .as_ref()
                            .is_some_and(|a| matches!(a.status, AudioState::Retired { .. })),
                    "phone Ended lacks its actual terminal Call and same retired epoch",
                )?;
            }
            Phase::Pending | Phase::Closed => {}
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reply {
    schema: String,
    pub(crate) request: Request,
    #[serde(deserialize_with = "closed")]
    pub(crate) before_main: RuntimeMainCustody,
    #[serde(deserialize_with = "closed")]
    pub(crate) after_main: RuntimeMainCustody,
    pub(crate) sample: Sample,
    business_accepted: bool,
    complete_audio_accepted: bool,
}
impl Reply {
    pub(crate) fn from_observation(
        request: Request,
        before_main: RuntimeMainCustody,
        after_main: RuntimeMainCustody,
        sample: Sample,
    ) -> Result<Self, String> {
        let reply = Self {
            schema: REPLY_SCHEMA.into(),
            request,
            before_main,
            after_main,
            sample,
            business_accepted: false,
            complete_audio_accepted: false,
        };
        reply.validate(&reply.request)?;
        Ok(reply)
    }
    pub(crate) fn validate(&self, request: &Request) -> Result<(), String> {
        request.validate()?;
        need(
            self.schema == REPLY_SCHEMA
                && self.request == *request
                && self.before_main == request.main
                && self.after_main == request.main
                && !self.business_accepted
                && !self.complete_audio_accepted,
            "phone reply is not the original request/Main or claims business authority",
        )?;
        self.sample.validate(request)?;
        need(
            serde_json::to_vec(self).map_err(|e| e.to_string())?.len() <= MAX_RESPONSE_BYTES,
            "phone complete reply bound",
        )
    }
}
