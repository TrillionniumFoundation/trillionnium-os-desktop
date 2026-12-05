//! Finite, explicitly armed content on the original four call streams.
//! This is local PCM/consumption evidence, never remote or two-way acceptance.
//! The original Main admits the fixture/unique Call before the host may arm.
use super::{
    Lane, StreamEpoch,
    buffers::{self, SourceSpan, Taken},
};
use crate::{ensure, invalid};
use sha2::{Digest, Sha256};
use std::io;
use std::time::{Duration, Instant};

pub(super) const LIMIT: Duration = Duration::from_secs(5);
pub(super) const CURSOR_CADENCE: Duration = Duration::from_millis(20);
// One second of output plus only the actual FIR context required to explain
// it. Input context is observed, not zero padding. All four total 320432 B.
const FRAMES: [usize; 4] = [
    48_000 + buffers::DOWN_TAPS - 1,
    8_000,
    8_000 + buffers::UP_TAPS - 1,
    48_000,
];
pub(crate) const PCM_OBSERVATION_BYTES: usize = 320_432;

/// Comparison binding from the already admitted original Main command.
/// Construction validates shape only; it grants neither Call nor device owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PcmObservationBinding {
    registration_nonce: [u8; 16],
    window_nonce: [u8; 16],
    window_id: u64,
    call_id: [u8; 32],
    active_sequence: u64,
    gate_sequence: u64,
}
impl PcmObservationBinding {
    pub(crate) fn new(
        registration_nonce: [u8; 16],
        window_nonce: [u8; 16],
        window_id: u64,
        call_id: [u8; 32],
        active_sequence: u64,
        gate_sequence: u64,
    ) -> io::Result<Self> {
        ensure(
            registration_nonce != [0; 16]
                && window_nonce != [0; 16]
                && window_id > 0
                && call_id != [0; 32]
                && active_sequence > 0
                && gate_sequence > 0,
            "PCM observation binding is incomplete",
        )?;
        Ok(Self {
            registration_nonce,
            window_nonce,
            window_id,
            call_id,
            active_sequence,
            gate_sequence,
        })
    }
    pub(crate) fn registration_nonce(&self) -> [u8; 16] {
        self.registration_nonce
    }
    pub(crate) fn window_nonce(&self) -> [u8; 16] {
        self.window_nonce
    }
    pub(crate) fn window_id(&self) -> u64 {
        self.window_id
    }
    pub(crate) fn call_id(&self) -> [u8; 32] {
        self.call_id
    }
    pub(crate) fn active_sequence(&self) -> u64 {
        self.active_sequence
    }
    pub(crate) fn gate_sequence(&self) -> u64 {
        self.gate_sequence
    }
}

/// Called only after the real call owner and ACTIVE gate have been checked.
/// Admission time is not an extension: an already expired original window
/// consumes its one attempt and produces only a failed observation.
pub(super) fn consume_arm(
    slot: &mut Option<PcmObservationBinding>,
    binding: PcmObservationBinding,
    until: Instant,
    now: Instant,
) -> io::Result<bool> {
    ensure(slot.is_none(), "original PCM observation cannot rearm")?;
    *slot = Some(binding);
    Ok(now >= until)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PcmObservationFailure {
    Expired,
    GateChanged,
    InvalidContent,
    InvalidCursor,
    OriginalOwnerFailed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PcmGraphClock {
    pub(super) observed_ns: u64,
    pub(super) ticks: u64,
    pub(super) rate_num: u32,
    pub(super) rate_denom: u32,
    pub(super) delay_ticks: i64,
    pub(super) buffered_frames: u64,
    pub(super) queued_frames: u64,
    // The actual pw_time.size. This is a stream/resampler frame count, not
    // proof of a device timestamp and not assumed to be graph clock.duration.
    pub(super) quantum_frames: u64,
}
impl PcmGraphClock {
    pub(super) fn validate(&self) -> io::Result<()> {
        ensure(
            self.observed_ns > 0 && self.rate_num > 0 && self.rate_denom > 0,
            "PCM original graph clock is incomplete",
        )
    }
    pub(crate) fn observed_ns(&self) -> u64 {
        self.observed_ns
    }
    pub(crate) fn ticks(&self) -> u64 {
        self.ticks
    }
    pub(crate) fn rate(&self) -> (u32, u32) {
        (self.rate_num, self.rate_denom)
    }
    pub(crate) fn delay_ticks(&self) -> i64 {
        self.delay_ticks
    }
    pub(crate) fn buffered_frames(&self) -> u64 {
        self.buffered_frames
    }
    pub(crate) fn queued_frames(&self) -> u64 {
        self.queued_frames
    }
    pub(crate) fn quantum_frames(&self) -> u64 {
        self.quantum_frames
    }
}

/// The original opposite-direction SPA_PARAM_Latency, not a guessed delay or
/// a request to change the graph. Float bit patterns are retained unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PcmLatency {
    pub(super) direction: u32,
    pub(super) min_quantum_bits: u32,
    pub(super) max_quantum_bits: u32,
    pub(super) min_rate: i32,
    pub(super) max_rate: i32,
    pub(super) min_ns: i64,
    pub(super) max_ns: i64,
}
impl PcmLatency {
    pub(super) fn validate(&self, capture: bool) -> io::Result<()> {
        let lo = f32::from_bits(self.min_quantum_bits);
        let hi = f32::from_bits(self.max_quantum_bits);
        // In the selected implementation each contribution is averaged in
        // its own units. Exclude signed offsets, subnormal underflow and the
        // integer/float overflow domains before using a conservative bound.
        ensure(
            self.direction == u32::from(capture)
                && lo.is_finite()
                && hi.is_finite()
                && 0.0 <= lo
                && lo <= hi
                && (lo == 0.0 || lo.is_normal())
                && (hi == 0.0 || hi.is_normal())
                && hi <= 268_435_456.0
                && 0 <= self.min_rate
                && self.min_rate <= self.max_rate
                && self.max_rate <= i32::MAX / 2
                && 0 <= self.min_ns
                && self.min_ns <= self.max_ns
                && self.max_ns <= i64::MAX / 2,
            "original graph latency has no finite nonnegative upper bound",
        )
    }
    fn upper_ticks(&self, clock: PcmGraphClock, capture: bool) -> io::Result<u128> {
        self.validate(capture)?;
        clock.validate()?;
        ensure(
            clock.delay_ticks >= 0
                && i128::from(self.max_ns) * i128::from(clock.rate_denom) <= i128::from(i64::MAX),
            "original graph latency arithmetic is outside its defined range",
        )?;
        // pw_stream_get_time_n(1.6.2) starts delay at zero, then adds
        // floor(float-average-quantum * duration), floor(rate-average),
        // floor(floor(ns-average) * rate.denom / (1e9 * rate.num)).
        // Every max is <= twice its nonnegative average. The factor four
        // additionally covers binary32 rounding; +3 covers the three floor
        // operations. This is an upper bound, never the average itself.
        Ok(4 * (clock.delay_ticks as u128 + 3))
    }
    pub(crate) fn direction(&self) -> u32 {
        self.direction
    }
    pub(crate) fn quantum_bits(&self) -> (u32, u32) {
        (self.min_quantum_bits, self.max_quantum_bits)
    }
    pub(crate) fn rate_range(&self) -> (i32, i32) {
        (self.min_rate, self.max_rate)
    }
    pub(crate) fn ns_range(&self) -> (i64, i64) {
        (self.min_ns, self.max_ns)
    }
}

/// Capture does not impose playback's appl_ptr >= hw_ptr relation. These
/// values come from already held capture status/hw_params, with no extra FD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CaptureHardware {
    pub(super) metadata_object: [u64; 3],
    pub(super) status_object: [u64; 3],
    pub(super) device: [u32; 2],
    pub(super) sampled_before_ns: u64,
    pub(super) sampled_after_ns: u64,
    pub(super) owner_tid: u32,
    pub(super) trigger_ns: u64,
    pub(super) hw_ptr: u64,
    pub(super) rate: u32,
    pub(super) buffer_frames: u32,
    pub(super) period_frames: u32,
}
impl CaptureHardware {
    fn successor(&self, next: &Self) -> io::Result<()> {
        ensure(
            self.metadata_object == next.metadata_object
                && self.status_object == next.status_object
                && self.device == next.device
                && self.owner_tid == next.owner_tid
                && self.trigger_ns == next.trigger_ns
                && self.rate == next.rate
                && self.buffer_frames == next.buffer_frames
                && self.period_frames == next.period_frames
                && next.sampled_before_ns >= self.sampled_after_ns
                && next.sampled_after_ns >= next.sampled_before_ns
                && next.hw_ptr >= self.hw_ptr,
            "original capture identity, trigger or hardware cursor changed",
        )?;
        let elapsed = next.sampled_after_ns - self.sampled_before_ns;
        let ceiling = (u128::from(elapsed) * u128::from(self.rate)).div_ceil(1_000_000_000)
            + 2 * u128::from(self.buffer_frames);
        ensure(
            u128::from(next.hw_ptr - self.hw_ptr) <= ceiling,
            "original capture hardware progress exceeds its interval",
        )
    }
    fn require_retained(&self, next: &Self, frames: usize, stream_rate: u32) -> io::Result<()> {
        self.successor(next)?;
        ensure(stream_rate > 0, "capture stream rate absent")?;
        let minimum = (frames as u128 * u128::from(next.rate)).div_ceil(u128::from(stream_rate));
        ensure(
            u128::from(next.hw_ptr - self.hw_ptr) >= minimum,
            "original capture hardware did not advance through the retained content",
        )
    }
}

/// Per-buffer queue-cycle times and conservative source-origin lower bounds.
/// Queue-cycle time is deliberately not described as an ADC timestamp.
pub(crate) struct PcmCaptureBoundary {
    latency: PcmLatency,
    before: CaptureHardware,
    after: CaptureHardware,
    first_buffer_ns: u64,
    last_buffer_ns: u64,
    first_origin_lower_ns: u64,
    last_origin_lower_ns: u64,
    min_origin_lower_ns: u64,
    discarded_frames: u64,
}
impl PcmCaptureBoundary {
    pub(crate) fn latency(&self) -> PcmLatency {
        self.latency
    }
    pub(crate) fn metadata_object(&self) -> [u64; 3] {
        self.before.metadata_object
    }
    pub(crate) fn status_object(&self) -> [u64; 3] {
        self.before.status_object
    }
    pub(crate) fn device(&self) -> [u32; 2] {
        self.before.device
    }
    pub(crate) fn rate(&self) -> u32 {
        self.before.rate
    }
    pub(crate) fn buffer_frames(&self) -> u32 {
        self.before.buffer_frames
    }
    pub(crate) fn period_frames(&self) -> u32 {
        self.before.period_frames
    }
    pub(crate) fn first_buffer_ns(&self) -> u64 {
        self.first_buffer_ns
    }
    pub(crate) fn last_buffer_ns(&self) -> u64 {
        self.last_buffer_ns
    }
    pub(crate) fn first_origin_lower_ns(&self) -> u64 {
        self.first_origin_lower_ns
    }
    pub(crate) fn last_origin_lower_ns(&self) -> u64 {
        self.last_origin_lower_ns
    }
    pub(crate) fn min_origin_lower_ns(&self) -> u64 {
        self.min_origin_lower_ns
    }
    pub(crate) fn discarded_frames(&self) -> u64 {
        self.discarded_frames
    }
    pub(crate) fn hardware_sampled_ns(&self) -> ((u64, u64), (u64, u64)) {
        (
            (self.before.sampled_before_ns, self.before.sampled_after_ns),
            (self.after.sampled_before_ns, self.after.sampled_after_ns),
        )
    }
    pub(crate) fn owner_tid(&self) -> u32 {
        self.before.owner_tid
    }
    pub(crate) fn trigger_ns(&self) -> u64 {
        self.before.trigger_ns
    }
    pub(crate) fn hardware_frames(&self) -> (u64, u64) {
        (self.before.hw_ptr, self.after.hw_ptr)
    }
}

/// Constructed only by the held playback metadata reader, not from a wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PcmPlaybackCursor {
    pub(super) metadata_object: [u64; 3],
    pub(super) device: [u32; 2],
    pub(super) sampled_before_ns: u64,
    pub(super) sampled_after_ns: u64,
    pub(super) owner_tid: u32,
    pub(super) trigger_ns: u64,
    pub(super) timestamp_ns: u64,
    pub(super) hw_ptr: u64,
    pub(super) appl_ptr: u64,
    pub(super) delay: u64,
    pub(super) rate: u32,
    pub(super) buffer_frames: u32,
    pub(super) period_frames: u32,
    pub(super) monotonic_raw: bool,
}
impl PcmPlaybackCursor {
    pub(super) fn successor(&self, next: &Self) -> io::Result<()> {
        ensure(
            self.metadata_object == next.metadata_object
                && self.device == next.device
                && self.owner_tid == next.owner_tid
                && self.trigger_ns == next.trigger_ns
                && self.rate == next.rate
                && self.buffer_frames == next.buffer_frames
                && self.period_frames == next.period_frames
                && self.monotonic_raw == next.monotonic_raw
                && next.sampled_before_ns >= self.sampled_after_ns
                && next.sampled_after_ns >= next.sampled_before_ns
                && next.timestamp_ns >= self.timestamp_ns
                && next.hw_ptr >= self.hw_ptr
                && next.appl_ptr >= self.appl_ptr,
            "original PCM playback identity, trigger or cursor changed",
        )?;
        let elapsed = next.sampled_after_ns - self.sampled_before_ns;
        let ceiling = (u128::from(elapsed) * u128::from(self.rate)).div_ceil(1_000_000_000)
            + u128::from(self.buffer_frames)
            + u128::from(next.buffer_frames);
        ensure(
            u128::from(next.hw_ptr - self.hw_ptr) <= ceiling,
            "PCM hardware progress exceeds its actual time interval",
        )
    }
    pub(crate) fn metadata_object(&self) -> [u64; 3] {
        self.metadata_object
    }
    pub(crate) fn device(&self) -> [u32; 2] {
        self.device
    }
    pub(crate) fn sampled_ns(&self) -> (u64, u64) {
        (self.sampled_before_ns, self.sampled_after_ns)
    }
    pub(crate) fn owner_tid(&self) -> u32 {
        self.owner_tid
    }
    pub(crate) fn trigger_ns(&self) -> u64 {
        self.trigger_ns
    }
    pub(crate) fn timestamp_ns(&self) -> u64 {
        self.timestamp_ns
    }
    pub(crate) fn hw_ptr(&self) -> u64 {
        self.hw_ptr
    }
    pub(crate) fn appl_ptr(&self) -> u64 {
        self.appl_ptr
    }
    pub(crate) fn delay_frames(&self) -> u64 {
        self.delay
    }
    pub(crate) fn rate(&self) -> u32 {
        self.rate
    }
    pub(crate) fn buffer_frames(&self) -> u32 {
        self.buffer_frames
    }
    pub(crate) fn period_frames(&self) -> u32 {
        self.period_frames
    }
    pub(crate) fn monotonic_raw(&self) -> bool {
        self.monotonic_raw
    }
}

pub(super) fn now_ns() -> io::Result<u64> {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    ensure(
        ts.tv_sec >= 0 && (0..1_000_000_000).contains(&ts.tv_nsec),
        "PCM observation monotonic clock malformed",
    )?;
    (ts.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|n| n.checked_add(ts.tv_nsec as u64))
        .ok_or_else(|| invalid("PCM monotonic clock overflow"))
}

pub(crate) struct PcmLaneObservation {
    lane: Lane,
    pcm: Vec<u8>,
    sha256: [u8; 32],
    nonzero: [u64; 2],
    energy: [u64; 2],
    peak: [u32; 2],
    first_frame: u64,
    end_frame: u64,
    source: SourceSpan,
    first_clock: PcmGraphClock,
    last_clock: PcmGraphClock,
    callbacks: u64,
}
impl PcmLaneObservation {
    pub(crate) fn lane_index(&self) -> usize {
        self.lane.index()
    }
    pub(crate) fn rate(&self) -> u32 {
        self.lane.rate()
    }
    pub(crate) fn channels(&self) -> u32 {
        self.lane.channels()
    }
    pub(crate) fn frames(&self) -> usize {
        self.pcm.len() / self.lane.width()
    }
    /// Internal comparison only. No Debug/Serialize or file/log export exists.
    pub(crate) fn pcm(&self) -> &[u8] {
        &self.pcm
    }
    pub(crate) fn sha256(&self) -> [u8; 32] {
        self.sha256
    }
    pub(crate) fn nonzero_samples(&self) -> [u64; 2] {
        self.nonzero
    }
    pub(crate) fn energy(&self) -> [u64; 2] {
        self.energy
    }
    pub(crate) fn peaks(&self) -> [u32; 2] {
        self.peak
    }
    pub(crate) fn frame_interval(&self) -> (u64, u64) {
        (self.first_frame, self.end_frame)
    }
    pub(crate) fn source_interval(&self) -> (u64, u64) {
        (self.source.first, self.source.end)
    }
    pub(crate) fn first_clock(&self) -> PcmGraphClock {
        self.first_clock
    }
    pub(crate) fn last_clock(&self) -> PcmGraphClock {
        self.last_clock
    }
    pub(crate) fn callbacks(&self) -> u64 {
        self.callbacks
    }
}
impl Drop for PcmLaneObservation {
    fn drop(&mut self) {
        std::hint::black_box(&mut self.pcm).fill(0);
    }
}

pub(crate) struct PcmObservation {
    binding: PcmObservationBinding,
    epoch: StreamEpoch,
    armed_ns: u64,
    sealed_ns: u64,
    lanes: [PcmLaneObservation; 4],
    playback_before: [PcmPlaybackCursor; 2],
    playback_after: [PcmPlaybackCursor; 2],
    clock_before: [PcmGraphClock; 2],
    clock_after: [PcmGraphClock; 2],
    presented_floor: [u64; 2],
    capture_boundary: [PcmCaptureBoundary; 2],
    playback_latency: [PcmLatency; 2],
}
impl PcmObservation {
    pub(crate) fn binding(&self) -> &PcmObservationBinding {
        &self.binding
    }
    pub(crate) fn epoch(&self) -> &StreamEpoch {
        &self.epoch
    }
    pub(crate) fn interval_ns(&self) -> (u64, u64) {
        (self.armed_ns, self.sealed_ns)
    }
    pub(crate) fn lanes(&self) -> &[PcmLaneObservation; 4] {
        &self.lanes
    }
    /// Uplink and Speaker, in that order; actual hardware frame units.
    pub(crate) fn playback_before(&self) -> &[PcmPlaybackCursor; 2] {
        &self.playback_before
    }
    pub(crate) fn playback_after(&self) -> &[PcmPlaybackCursor; 2] {
        &self.playback_after
    }
    pub(crate) fn clock_before(&self) -> &[PcmGraphClock; 2] {
        &self.clock_before
    }
    pub(crate) fn clock_after(&self) -> &[PcmGraphClock; 2] {
        &self.clock_after
    }
    pub(crate) fn presented_floor(&self) -> [u64; 2] {
        self.presented_floor
    }
    pub(crate) fn capture_boundary(&self) -> &[PcmCaptureBoundary; 2] {
        &self.capture_boundary
    }
    pub(crate) fn playback_latency(&self) -> &[PcmLatency; 2] {
        &self.playback_latency
    }
}

pub(crate) enum PcmObservationStatus {
    Pending,
    Complete(std::rc::Rc<PcmObservation>),
    Failed(PcmObservationFailure),
}

struct Accumulator {
    lane: Lane,
    body: Vec<u8>,
    first_frame: Option<u64>,
    end_frame: u64,
    source: Option<SourceSpan>,
    first_clock: Option<PcmGraphClock>,
    last_clock: Option<PcmGraphClock>,
    previous_full_frames: u64,
    callbacks: u64,
}
impl Accumulator {
    fn new(lane: Lane) -> io::Result<Self> {
        let mut body = Vec::new();
        body.try_reserve_exact(FRAMES[lane.index()] * lane.width())
            .map_err(|e| io::Error::other(format!("finite PCM allocation: {e}")))?;
        Ok(Self {
            lane,
            body,
            first_frame: None,
            end_frame: 0,
            source: None,
            first_clock: None,
            last_clock: None,
            previous_full_frames: 0,
            callbacks: 0,
        })
    }
    fn complete(&self) -> bool {
        self.body.len() == FRAMES[self.lane.index()] * self.lane.width()
    }
    fn clock(&self, clock: PcmGraphClock, capture: bool) -> io::Result<()> {
        clock.validate()?;
        if let Some(last) = self.last_clock {
            ensure(
                clock.rate_num == last.rate_num
                    && clock.rate_denom == last.rate_denom
                    && clock.observed_ns >= last.observed_ns
                    && clock.ticks >= last.ticks,
                "PCM original graph clock changed or regressed",
            )?;
            if capture {
                let ticks = u128::from(clock.ticks - last.ticks)
                    * u128::from(clock.rate_num)
                    * u128::from(self.lane.rate());
                let frames = u128::from(self.previous_full_frames) * u128::from(clock.rate_denom);
                // Graph ticks and the modem's 8 kHz stream frames are distinct
                // units. Permit only the single-frame integer resampling edge.
                ensure(
                    ticks.abs_diff(frames) <= u128::from(clock.rate_denom),
                    "actual PCM capture has a discontinuity",
                )?;
            }
        }
        Ok(())
    }
    fn append(&mut self, frame: u64, bytes: &[u8], source: SourceSpan) -> io::Result<()> {
        ensure(
            bytes.len() == self.lane.width() && source.first < source.end,
            "PCM observed frame shape or origin differs",
        )?;
        if self.first_frame.is_some() {
            ensure(
                frame == self.end_frame,
                "PCM observed frame interval is discontinuous",
            )?;
            let last = self.source.unwrap();
            ensure(
                source.first >= last.first && source.end >= last.end,
                "PCM output source interval regressed",
            )?;
            self.source = Some(SourceSpan {
                first: last.first,
                end: source.end,
            });
        } else {
            self.first_frame = Some(frame);
            self.source = Some(source);
        }
        self.end_frame = frame
            .checked_add(1)
            .ok_or_else(|| invalid("PCM ordinal overflow"))?;
        self.body.extend_from_slice(bytes);
        Ok(())
    }
    fn finish(mut self) -> io::Result<PcmLaneObservation> {
        ensure(
            self.complete() && self.callbacks > 0,
            "PCM lane is not complete",
        )?;
        let sha256: [u8; 32] = Sha256::digest(&self.body).into();
        let mut nonzero = [0u64; 2];
        let mut energy = [0u64; 2];
        let mut peak = [0u32; 2];
        for frame in self.body.chunks_exact(self.lane.width()) {
            for (channel, sample) in frame.chunks_exact(2).enumerate() {
                let v = i32::from(i16::from_le_bytes([sample[0], sample[1]]));
                nonzero[channel] += u64::from(v != 0);
                energy[channel] += (i64::from(v) * i64::from(v)) as u64;
                peak[channel] = peak[channel].max(v.unsigned_abs());
            }
        }
        let first_frame = self
            .first_frame
            .ok_or_else(|| invalid("PCM first frame absent"))?;
        let source = self.source.ok_or_else(|| invalid("PCM origin absent"))?;
        let first_clock = self
            .first_clock
            .ok_or_else(|| invalid("PCM first clock absent"))?;
        let last_clock = self
            .last_clock
            .ok_or_else(|| invalid("PCM last clock absent"))?;
        // All fallible validation precedes the move so error Drop still clears
        // the allocation which actually contains these observed samples.
        Ok(PcmLaneObservation {
            lane: self.lane,
            pcm: std::mem::take(&mut self.body),
            sha256,
            nonzero,
            energy,
            peak,
            first_frame,
            end_frame: self.end_frame,
            source,
            first_clock,
            last_clock,
            callbacks: self.callbacks,
        })
    }
}

impl Drop for Accumulator {
    fn drop(&mut self) {
        std::hint::black_box(&mut self.body).fill(0);
    }
}

#[derive(Default)]
struct CaptureTrace {
    floor: Option<u64>,
    first_buffer_ns: u64,
    last_buffer_ns: u64,
    first_origin_lower_ns: u64,
    last_origin_lower_ns: u64,
    min_origin_lower_ns: u64,
    discarded_frames: u64,
}

fn capture_origin_lower(
    lane: Lane,
    buffer_ns: u64,
    clock: PcmGraphClock,
    latency: PcmLatency,
    hardware: CaptureHardware,
    full_frames: u64,
    read_at_ns: u64,
) -> io::Result<Option<u64>> {
    ensure(
        lane.capture()
            && hardware.rate > 0
            && full_frames > 0
            && buffer_ns > 0
            && buffer_ns <= clock.observed_ns
            && clock.observed_ns <= read_at_ns,
        "original capture buffer time is invalid",
    )?;
    // A queued older buffer does not inherit the latest stream time report.
    // Until the first eligible buffer it can simply be discarded from this
    // observation; the normal call has already consumed/returned it exactly once.
    if buffer_ns != clock.observed_ns {
        return Ok(None);
    }
    let graph_ns = latency
        .upper_ticks(clock, true)?
        .checked_mul(u128::from(clock.rate_num))
        .and_then(|n| n.checked_mul(1_000_000_000))
        .ok_or_else(|| invalid("capture graph latency overflow"))?
        .div_ceil(u128::from(clock.rate_denom));
    // Entire callback, all original application/resampler backlog, and one
    // extra frame for resampler delay rounding. The hardware's full actual
    // ring capacity is an additional conservative bound, not an ADC timestamp.
    let stream_frames = u128::from(clock.queued_frames)
        + u128::from(clock.buffered_frames)
        + u128::from(full_frames)
        + 1;
    let stream_ns = (stream_frames * 1_000_000_000).div_ceil(u128::from(lane.rate()));
    let hardware_ns =
        (u128::from(hardware.buffer_frames) * 1_000_000_000).div_ceil(u128::from(hardware.rate));
    let age = graph_ns
        .checked_add(stream_ns)
        .and_then(|n| n.checked_add(hardware_ns))
        .ok_or_else(|| invalid("capture source interval overflow"))?;
    if age >= u128::from(buffer_ns) {
        return Ok(None);
    }
    Ok(Some(buffer_ns - age as u64))
}

pub(super) struct Collector {
    binding: PcmObservationBinding,
    epoch: StreamEpoch,
    armed_ns: u64,
    until: Instant,
    source_start: [u64; 2],
    capture: [CaptureTrace; 2],
    capture_hardware: [CaptureHardware; 2],
    latency: [PcmLatency; 4],
    lanes: [Accumulator; 4],
    before: [PcmPlaybackCursor; 2],
    previous: [PcmPlaybackCursor; 2],
    clock_before: [PcmGraphClock; 2],
    failure: Option<PcmObservationFailure>,
    next_cursor: Instant,
}
impl Collector {
    pub(super) fn new(
        binding: PcmObservationBinding,
        epoch: StreamEpoch,
        source_start: [u64; 2],
        before: [PcmPlaybackCursor; 2],
        clocks: [PcmGraphClock; 2],
        capture_hardware: [CaptureHardware; 2],
        latency: [PcmLatency; 4],
        until: Instant,
    ) -> io::Result<Self> {
        ensure(
            Instant::now() < until && until <= Instant::now() + LIMIT,
            "PCM original finite observation deadline differs",
        )?;
        for c in clocks {
            c.validate()?;
        }
        for lane in Lane::ALL {
            latency[lane.index()].validate(lane.capture())?;
        }
        for (i, floor) in source_start.iter().enumerate() {
            floor
                .checked_add(FRAMES[if i == 0 { 0 } else { 2 }] as u64)
                .ok_or_else(|| invalid("PCM source range overflow"))?;
        }
        let lanes = Lane::ALL
            .into_iter()
            .map(Accumulator::new)
            .collect::<io::Result<Vec<_>>>()?
            .try_into()
            .map_err(|_| invalid("PCM lane count differs"))?;
        Ok(Self {
            binding,
            epoch,
            armed_ns: now_ns()?,
            until,
            source_start,
            capture: std::array::from_fn(|_| CaptureTrace::default()),
            capture_hardware,
            latency,
            lanes,
            before,
            previous: before,
            clock_before: clocks,
            failure: None,
            next_cursor: Instant::now(),
        })
    }
    pub(super) fn binding(&self) -> &PcmObservationBinding {
        &self.binding
    }
    pub(super) fn failure(&self) -> Option<PcmObservationFailure> {
        self.failure
    }
    pub(super) fn fail(&mut self, why: PcmObservationFailure) {
        if self.failure.is_none() {
            self.failure = Some(why);
        }
        for lane in &mut self.lanes {
            std::hint::black_box(&mut lane.body).fill(0);
            lane.body.clear();
        }
    }
    pub(super) fn live(&mut self, generation: u64, muted: bool, transmit: bool) -> bool {
        if self.failure.is_some() {
            return false;
        }
        if generation != self.binding.gate_sequence || muted || !transmit {
            self.fail(PcmObservationFailure::GateChanged);
        } else if Instant::now() >= self.until {
            self.fail(PcmObservationFailure::Expired);
        }
        self.failure.is_none()
    }
    pub(super) fn recording(&self) -> bool {
        self.failure.is_none() && self.lanes.iter().any(|x| !x.complete())
    }
    pub(super) fn latency_changed(&mut self, lane: Lane, actual: Option<PcmLatency>) {
        if actual != Some(self.latency[lane.index()]) {
            self.fail(PcmObservationFailure::InvalidContent);
        }
    }
    pub(super) fn capture(
        &mut self,
        lane: Lane,
        first_frame: u64,
        bytes: &[u8],
        buffer_ns: u64,
        clock: PcmGraphClock,
    ) {
        if self.failure.is_some() || self.lanes[lane.index()].complete() || bytes.is_empty() {
            return;
        }
        if self
            .capture_checked(lane, first_frame, bytes, buffer_ns, clock)
            .is_err()
        {
            self.fail(PcmObservationFailure::InvalidContent);
        }
    }
    fn capture_checked(
        &mut self,
        lane: Lane,
        first: u64,
        bytes: &[u8],
        buffer_ns: u64,
        clock: PcmGraphClock,
    ) -> io::Result<()> {
        ensure(
            lane.capture()
                && bytes.len() <= buffers::MAX_BUFFER_BYTES
                && bytes.len() % lane.width() == 0,
            "PCM observation is not an original capture",
        )?;
        let index = if lane == Lane::Microphone { 0 } else { 1 };
        let full = (bytes.len() / lane.width()) as u64;
        let lower = capture_origin_lower(
            lane,
            buffer_ns,
            clock,
            self.latency[lane.index()],
            self.capture_hardware[index],
            full,
            now_ns()?,
        )?;
        let trace = &mut self.capture[index];
        if trace.floor.is_none() {
            ensure(
                self.source_start[index].checked_add(trace.discarded_frames) == Some(first),
                "PCM original capture skipped an unobserved buffer",
            )?;
            let Some(lower) = lower.filter(|n| *n > self.armed_ns) else {
                trace.discarded_frames = trace
                    .discarded_frames
                    .checked_add(full)
                    .ok_or_else(|| invalid("PCM discarded frame count overflow"))?;
                return Ok(());
            };
            first
                .checked_add(FRAMES[lane.index()] as u64)
                .ok_or_else(|| invalid("PCM actual fresh source interval overflow"))?;
            trace.floor = Some(first);
            trace.first_buffer_ns = buffer_ns;
            trace.first_origin_lower_ns = lower;
            trace.min_origin_lower_ns = lower;
        }
        let lower = lower
            .filter(|n| *n > self.armed_ns)
            .ok_or_else(|| invalid("PCM capture reentered an old or unknown source interval"))?;
        ensure(
            trace.last_buffer_ns == 0 || buffer_ns > trace.last_buffer_ns,
            "PCM capture queue-cycle time repeated or regressed",
        )?;
        trace.last_buffer_ns = buffer_ns;
        trace.last_origin_lower_ns = lower;
        trace.min_origin_lower_ns = trace.min_origin_lower_ns.min(lower);
        let a = &mut self.lanes[lane.index()];
        let floor = trace
            .floor
            .ok_or_else(|| invalid("PCM fresh source interval absent"))?;
        ensure(
            first == a.first_frame.map(|_| a.end_frame).unwrap_or(floor),
            "PCM capture skipped its first actual fresh interval",
        )?;
        a.clock(clock, true)?;
        let remaining = FRAMES[lane.index()] - a.body.len() / lane.width();
        for (n, frame) in bytes.chunks_exact(lane.width()).take(remaining).enumerate() {
            let at = first
                .checked_add(n as u64)
                .ok_or_else(|| invalid("PCM capture index overflow"))?;
            a.append(
                at,
                frame,
                SourceSpan {
                    first: at,
                    end: at
                        .checked_add(1)
                        .ok_or_else(|| invalid("PCM input end overflow"))?,
                },
            )?;
        }
        a.first_clock.get_or_insert(clock);
        a.last_clock = Some(clock);
        a.previous_full_frames = full;
        a.callbacks += 1;
        Ok(())
    }
    pub(super) fn output(&mut self, lane: Lane, taken: &Taken, clock: PcmGraphClock) {
        if self.failure.is_some() || self.lanes[lane.index()].complete() || taken.body.is_empty() {
            return;
        }
        if self.output_checked(lane, taken, clock).is_err() {
            self.fail(PcmObservationFailure::InvalidContent);
        }
    }
    fn output_checked(
        &mut self,
        lane: Lane,
        taken: &Taken,
        clock: PcmGraphClock,
    ) -> io::Result<()> {
        ensure(
            !lane.capture()
                && taken.generation == self.binding.gate_sequence
                && taken.body.len() <= buffers::MAX_BUFFER_BYTES
                && taken.body.len() % lane.width() == 0
                && taken.sources.len() == taken.body.len() / lane.width(),
            "PCM output lacks its original successful submission and provenance",
        )?;
        let source_lane = if lane == Lane::Uplink { 0 } else { 2 };
        let Some(floor) = self.capture[if lane == Lane::Uplink { 0 } else { 1 }].floor else {
            // The original normal queue is already returned successfully.
            // None of its bytes are observed until the actual capture cutoff.
            return Ok(());
        };
        let ceiling = floor + FRAMES[source_lane] as u64;
        let taps = if lane == Lane::Uplink {
            buffers::DOWN_TAPS
        } else {
            buffers::UP_TAPS
        } as u64;
        let a = &mut self.lanes[lane.index()];
        a.clock(clock, false)?;
        let old_len = a.body.len();
        for (n, (frame, source)) in taken
            .body
            .chunks_exact(lane.width())
            .zip(&taken.sources)
            .enumerate()
        {
            if a.complete() {
                break;
            }
            ensure(
                source.end.checked_sub(source.first) == Some(taps),
                "PCM FIR dependency width differs",
            )?;
            if source.first < floor {
                ensure(
                    a.body.is_empty(),
                    "PCM old input reentered a fresh output window",
                )?;
                continue;
            }
            ensure(
                source.end <= ceiling,
                "PCM output depends on input outside the retained actual window",
            )?;
            let at = taken
                .first_frame
                .checked_add(n as u64)
                .ok_or_else(|| invalid("PCM output index overflow"))?;
            a.append(at, frame, *source)?;
        }
        if a.body.len() != old_len {
            a.first_clock.get_or_insert(clock);
            a.last_clock = Some(clock);
            a.callbacks += 1;
        }
        Ok(())
    }
    pub(super) fn wants_cursor(&self) -> bool {
        self.failure.is_none()
            && self.lanes.iter().all(Accumulator::complete)
            && Instant::now() >= self.next_cursor
    }
    pub(super) fn presented(
        &mut self,
        cursors: [PcmPlaybackCursor; 2],
        clocks: [PcmGraphClock; 2],
        submitted: [u64; 2],
    ) -> io::Result<Option<[u64; 2]>> {
        ensure(
            self.failure.is_none() && Instant::now() < self.until,
            "PCM observation is failed or expired",
        )?;
        self.next_cursor = Instant::now() + CURSOR_CADENCE;
        let mut floors = [0; 2];
        let mut pending = false;
        for (i, lane) in [Lane::Uplink, Lane::Speaker].into_iter().enumerate() {
            self.previous[i].successor(&cursors[i])?;
            let clock = clocks[i];
            clock.validate()?;
            let old = self.clock_before[i];
            ensure(
                clock.rate_num == old.rate_num
                    && clock.rate_denom == old.rate_denom
                    && clock.observed_ns >= old.observed_ns
                    && clock.ticks >= old.ticks,
                "PCM presentation graph epoch changed",
            )?;
            match presented_floor(
                lane.rate(),
                submitted[i],
                clock,
                self.latency[lane.index()],
                cursors[i],
            )? {
                Some(floor) => floors[i] = floor,
                None => pending = true,
            }
        }
        // A pending first lane does not skip the second original cursor's
        // identity/reset check. Only a complete valid pair advances history.
        self.previous = cursors;
        if pending {
            return Ok(None);
        }
        let ready = [Lane::Uplink, Lane::Speaker]
            .into_iter()
            .enumerate()
            .all(|(i, lane)| {
                floors[i] >= self.lanes[lane.index()].end_frame
                    && cursors[i].hw_ptr > self.before[i].hw_ptr
                    && cursors[i].timestamp_ns > self.before[i].timestamp_ns
                    && clocks[i].ticks > self.clock_before[i].ticks
                    && clocks[i].observed_ns > self.clock_before[i].observed_ns
            });
        Ok(ready.then_some(floors))
    }
    pub(super) fn seal(
        self,
        after: [PcmPlaybackCursor; 2],
        clocks: [PcmGraphClock; 2],
        floors: [u64; 2],
        capture_after: [CaptureHardware; 2],
    ) -> io::Result<PcmObservation> {
        ensure(
            self.failure.is_none() && Instant::now() < self.until,
            "PCM final original window has failed",
        )?;
        let mut boundaries = Vec::new();
        for (i, lane) in [Lane::Microphone, Lane::Downlink].into_iter().enumerate() {
            self.capture_hardware[i].require_retained(
                &capture_after[i],
                FRAMES[lane.index()],
                lane.rate(),
            )?;
            let trace = &self.capture[i];
            ensure(
                trace.floor.is_some()
                    && trace.first_buffer_ns > 0
                    && trace.min_origin_lower_ns > self.armed_ns,
                "PCM source freshness was not completed",
            )?;
            boundaries.push(PcmCaptureBoundary {
                latency: self.latency[lane.index()],
                before: self.capture_hardware[i],
                after: capture_after[i],
                first_buffer_ns: trace.first_buffer_ns,
                last_buffer_ns: trace.last_buffer_ns,
                first_origin_lower_ns: trace.first_origin_lower_ns,
                last_origin_lower_ns: trace.last_origin_lower_ns,
                min_origin_lower_ns: trace.min_origin_lower_ns,
                discarded_frames: trace.discarded_frames,
            });
        }
        let capture_boundary = boundaries
            .try_into()
            .map_err(|_| invalid("PCM capture boundary count differs"))?;
        let lanes = self
            .lanes
            .into_iter()
            .map(Accumulator::finish)
            .collect::<io::Result<Vec<_>>>()?
            .try_into()
            .map_err(|_| invalid("PCM receipt lane count differs"))?;
        Ok(PcmObservation {
            binding: self.binding,
            epoch: self.epoch,
            armed_ns: self.armed_ns,
            sealed_ns: now_ns()?,
            lanes,
            playback_before: self.before,
            playback_after: after,
            clock_before: self.clock_before,
            clock_after: clocks,
            presented_floor: floors,
            capture_boundary,
            playback_latency: [self.latency[1], self.latency[3]],
        })
    }
}

fn presented_floor(
    rate: u32,
    submitted: u64,
    clock: PcmGraphClock,
    latency: PcmLatency,
    hardware: PcmPlaybackCursor,
) -> io::Result<Option<u64>> {
    ensure(
        clock.delay_ticks >= 0 && hardware.rate > 0 && clock.rate_denom > 0,
        "PCM backlog has no finite positive units",
    )?;
    let graph_delay = latency
        .upper_ticks(clock, false)?
        .checked_mul(u128::from(clock.rate_num))
        .and_then(|n| n.checked_mul(u128::from(rate)))
        .ok_or_else(|| invalid("PCM graph backlog overflow"))?
        .div_ceil(u128::from(clock.rate_denom));
    let hardware_delay =
        (u128::from(hardware.delay) * u128::from(rate)).div_ceil(u128::from(hardware.rate));
    let backlog = u128::from(clock.queued_frames)
        + u128::from(clock.buffered_frames)
        + 1
        + graph_delay
        + hardware_delay;
    if backlog > u128::from(submitted) {
        return Ok(None);
    }
    Ok(Some(submitted - backlog as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    // These are private comparison records for counterexamples, not device,
    // call, Main, fixture or remote-audio owners. No stream is constructed.
    fn latency(capture: bool) -> PcmLatency {
        PcmLatency {
            direction: u32::from(capture),
            min_quantum_bits: 0,
            max_quantum_bits: 0,
            min_rate: 0,
            max_rate: 200,
            min_ns: 0,
            max_ns: 0,
        }
    }
    fn clock() -> PcmGraphClock {
        PcmGraphClock {
            observed_ns: 100_000_000_000,
            ticks: 100,
            rate_num: 1,
            rate_denom: 48_000,
            delay_ticks: 100,
            buffered_frames: 3,
            queued_frames: 20,
            quantum_frames: 480,
        }
    }
    fn hardware() -> CaptureHardware {
        CaptureHardware {
            metadata_object: [1, 2, 3],
            status_object: [1, 4, 3],
            device: [116, 1],
            sampled_before_ns: 1,
            sampled_after_ns: 2,
            owner_tid: 31,
            trigger_ns: 7,
            hw_ptr: 100,
            rate: 48_000,
            buffer_frames: 960,
            period_frames: 240,
        }
    }
    fn cursor() -> PcmPlaybackCursor {
        PcmPlaybackCursor {
            metadata_object: [1, 5, 3],
            device: [116, 2],
            sampled_before_ns: 1,
            sampled_after_ns: 2,
            owner_tid: 31,
            trigger_ns: 7,
            timestamp_ns: 8,
            hw_ptr: 100,
            appl_ptr: 108,
            delay: 8,
            rate: 8_000,
            buffer_frames: 160,
            period_frames: 80,
            monotonic_raw: false,
        }
    }
    fn binding() -> PcmObservationBinding {
        PcmObservationBinding::new([1; 16], [2; 16], 3, [4; 32], 5, 6).unwrap()
    }
    fn collector() -> Collector {
        let node = super::super::NodeEpoch {
            node: 1,
            serial: 2,
            physical_node: 3,
            physical_serial: 4,
        };
        let epoch = StreamEpoch {
            peer: [1, 2, 3, 4],
            nodes: [node; 4],
        };
        Collector::new(
            binding(),
            epoch,
            [0; 2],
            [cursor(); 2],
            [clock(); 2],
            [hardware(); 2],
            [latency(true), latency(false), latency(true), latency(false)],
            Instant::now() + LIMIT,
        )
        .unwrap()
    }
    #[test]
    fn call_pcm_old_buffer_does_not_inherit_a_new_callback_clock() {
        let c = clock();
        let h = hardware();
        let l = latency(true);
        assert_eq!(
            capture_origin_lower(
                Lane::Microphone,
                c.observed_ns - 10_000_000,
                c,
                l,
                h,
                480,
                c.observed_ns
            )
            .unwrap(),
            None
        );
        let lower =
            capture_origin_lower(Lane::Microphone, c.observed_ns, c, l, h, 480, c.observed_ns)
                .unwrap()
                .unwrap();
        assert_eq!(lower, 99_960_916_666);
        assert!(lower < c.observed_ns - 20_000_000);
        assert!(
            capture_origin_lower(
                Lane::Microphone,
                c.observed_ns,
                c,
                l,
                h,
                480,
                c.observed_ns - 1
            )
            .is_err()
        );
    }
    #[test]
    fn call_pcm_latency_rejects_signed_nonfinite_and_overflow_domains() {
        let c = clock();
        let l = latency(true);
        assert_eq!(l.upper_ticks(c, true).unwrap(), 412);
        assert!(l.upper_ticks(c, false).is_err());
        let mut bad = l;
        bad.min_ns = -1;
        assert!(bad.upper_ticks(c, true).is_err());
        bad = l;
        bad.max_quantum_bits = f32::NAN.to_bits();
        assert!(bad.upper_ticks(c, true).is_err());
        bad = l;
        bad.max_rate = i32::MAX;
        assert!(bad.upper_ticks(c, true).is_err());
        bad = l;
        bad.max_ns = i64::MAX / 2;
        assert!(bad.upper_ticks(c, true).is_err());
        bad = l;
        bad.max_quantum_bits = f32::MIN_POSITIVE.to_bits();
        assert!(bad.upper_ticks(c, true).is_ok());
        bad = l;
        bad.max_quantum_bits = 1;
        assert!(bad.upper_ticks(c, true).is_err());
    }
    #[test]
    fn call_pcm_capture_uses_graph_ticks_and_stream_frames_in_their_real_units() {
        let mut a = Accumulator::new(Lane::Downlink).unwrap();
        a.last_clock = Some(clock());
        a.previous_full_frames = 80;
        let mut next = clock();
        next.ticks += 480;
        next.observed_ns += 10_000_000;
        assert!(a.clock(next, true).is_ok());
        next.ticks += 480;
        assert!(a.clock(next, true).is_err());
        next = clock();
        next.rate_denom = 8_000;
        assert!(a.clock(next, true).is_err());
    }
    #[test]
    fn call_pcm_fresh_output_excludes_old_fir_context_and_never_reenters_it() {
        let mut c = collector();
        c.capture[0].floor = Some(1_000);
        let taken = Taken {
            body: vec![1, 0, 2, 0, 3, 0],
            generation: 6,
            first_frame: 10,
            sources: vec![
                SourceSpan {
                    first: 999,
                    end: 1192,
                },
                SourceSpan {
                    first: 1000,
                    end: 1193,
                },
                SourceSpan {
                    first: 1006,
                    end: 1199,
                },
            ],
        };
        c.output(Lane::Uplink, &taken, clock());
        assert_eq!(c.failure(), None);
        assert_eq!(c.lanes[1].body, [2, 0, 3, 0]);
        assert_eq!(
            (c.lanes[1].first_frame, c.lanes[1].end_frame),
            (Some(11), 13)
        );
        let stale = Taken {
            body: vec![4, 0],
            generation: 6,
            first_frame: 13,
            sources: vec![SourceSpan {
                first: 999,
                end: 1192,
            }],
        };
        c.output(Lane::Uplink, &stale, clock());
        assert_eq!(c.failure(), Some(PcmObservationFailure::InvalidContent));
        assert!(c.lanes[1].body.is_empty());
        let mut changed = collector();
        changed.lanes[0].body.extend_from_slice(&[9, 0]);
        assert!(!changed.live(7, false, true));
        assert_eq!(changed.failure(), Some(PcmObservationFailure::GateChanged));
        assert!(changed.lanes.iter().all(|a| a.body.is_empty()));
    }
    #[test]
    fn call_pcm_playback_uses_a_ceiling_and_checks_the_second_cursor_when_pending() {
        assert_eq!(
            presented_floor(8_000, 1_000, clock(), latency(false), cursor()).unwrap(),
            Some(899)
        );
        assert_eq!(
            presented_floor(8_000, 10, clock(), latency(false), cursor()).unwrap(),
            None
        );
        let mut c = collector();
        let before = c.previous;
        let mut first = cursor();
        first.sampled_before_ns = 3;
        first.sampled_after_ns = 4;
        let mut second = first;
        second.metadata_object[1] += 1;
        assert!(
            c.presented([first, second], [clock(); 2], [0, 1000])
                .is_err()
        );
        assert_eq!(c.previous, before);
    }
    #[test]
    fn call_pcm_capture_same_trigger_alone_cannot_seal_new_content() {
        let before = hardware();
        let mut after = before;
        after.sampled_before_ns = 1_500_000_000;
        after.sampled_after_ns = 1_500_000_001;
        assert!(before.require_retained(&after, 48_192, 48_000).is_err());
        after.hw_ptr += 48_192;
        assert!(before.require_retained(&after, 48_192, 48_000).is_ok());
        after.trigger_ns += 1;
        assert!(before.require_retained(&after, 48_192, 48_000).is_err());
        after = before;
        after.sampled_before_ns = 1_500_000_000;
        after.sampled_after_ns = 1_500_000_001;
        after.hw_ptr += 48_143;
        assert!(before.require_retained(&after, 8_024, 8_000).is_err());
        after.hw_ptr += 1;
        assert!(before.require_retained(&after, 8_024, 8_000).is_ok());
    }
    #[test]
    fn call_pcm_expiry_after_admission_consumes_one_attempt_without_a_call_effect() {
        let until = Instant::now();
        let mut slot = None;
        let b = binding();
        assert!(consume_arm(&mut slot, b.clone(), until, until + Duration::from_nanos(1)).unwrap());
        assert_eq!(slot, Some(b.clone()));
        assert!(consume_arm(&mut slot, b, until + LIMIT, until).is_err());
        let mut c = collector();
        c.until = Instant::now();
        c.lanes[0].body.extend_from_slice(&[4, 0]);
        assert!(!c.live(6, false, true));
        assert_eq!(c.failure(), Some(PcmObservationFailure::Expired));
        assert!(c.lanes[0].body.is_empty());
    }
    #[test]
    fn call_pcm_zero_samples_are_recorded_as_zero_and_not_as_two_way_acceptance() {
        let mut a = Accumulator::new(Lane::Uplink).unwrap();
        a.body.resize(FRAMES[1] * Lane::Uplink.width(), 0);
        a.first_frame = Some(10);
        a.end_frame = 10 + FRAMES[1] as u64;
        a.source = Some(SourceSpan {
            first: 1000,
            end: 1000 + FRAMES[0] as u64,
        });
        a.first_clock = Some(clock());
        a.last_clock = Some(clock());
        a.callbacks = 1;
        let observed = a.finish().unwrap();
        assert_eq!(observed.nonzero_samples(), [0; 2]);
        assert_eq!(observed.energy(), [0; 2]);
        assert_eq!(observed.peaks(), [0; 2]);
        assert_eq!(observed.frames(), 8_000);
        assert_eq!(
            observed.sha256(),
            <[u8; 32]>::from(Sha256::digest(observed.pcm()))
        );
        assert_eq!(
            FRAMES
                .iter()
                .zip(Lane::ALL)
                .map(|(n, l)| n * l.width())
                .sum::<usize>(),
            PCM_OBSERVATION_BYTES
        );
    }
}
