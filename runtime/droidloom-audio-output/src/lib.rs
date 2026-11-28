//! Host consumption of the fixed, maintained Android DUA1 PCM protocol.
//!
//! This transport consumes an already admitted connection. It is deliberately
//! not an application, Main, namespace, route, or playback authority. The normal
//! frontend must retain those owners around it; a socket credential is not a
//! substitute. No report from this module grants a business gate.
//!
//! The selected producer permits one mutable shared block in flight. We copy
//! only that block before acknowledging it. An ACK means acceptance by the
//! backend queue, never a decoded frame, a speaker presentation, or attribution
//! to a particular application. Shutdown cancels rather than drains.
//!
//! Protocol source: the maintained 0015 PCM output patch, followed by 0016
//! cancellation lifecycle and 0017 real PCM input (output portion only).

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::time::{Duration, Instant};

mod linux;
#[cfg(feature = "pipewire-backend")]
pub mod pipewire_backend;
#[cfg(feature = "production")]
pub mod production;

/// Fixed sample rate of the maintained AIDL producer.
pub const RATE: u32 = 48_000;
/// Fixed number of interleaved output channels.
pub const CHANNELS: u32 = 2;
/// Bytes in one signed-16 little-endian stereo frame.
pub const FRAME_BYTES: usize = 4;
/// Exact shared memory length; never a caller-selectable allocation.
pub const CAPACITY: usize = 65_536;
/// Exact record length, including all reserved/format fields.
pub const RECORD_BYTES: usize = 32;
/// Maximum non-renewable time for one actual command.
pub const COMMAND_TIMEOUT: Duration = Duration::from_millis(1_500);
const MAGIC: u32 = 0x3141_5544;
const FORMAT_S16_LE: u32 = 1;
const LATENCY_UNKNOWN: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Hello = 1,
    Start = 2,
    Write = 3,
    Pause = 4,
    Flush = 5,
    Drain = 6,
    Standby = 7,
    Status = 8,
}

impl Op {
    fn parse(value: u32) -> io::Result<Self> {
        match value {
            1 => Ok(Self::Hello),
            2 => Ok(Self::Start),
            3 => Ok(Self::Write),
            4 => Ok(Self::Pause),
            5 => Ok(Self::Flush),
            6 => Ok(Self::Drain),
            7 => Ok(Self::Standby),
            8 => Ok(Self::Status),
            _ => Err(invalid("unknown fixed PCM operation")),
        }
    }
}

#[derive(Debug)]
struct Request {
    op: Op,
    sequence: u32,
    frames: u32,
}

impl Request {
    fn parse(bytes: &[u8; RECORD_BYTES], prior: u32) -> io::Result<Self> {
        let words = words(bytes);
        let op = Op::parse(words[1])?;
        ensure(
            words[0] == MAGIC
                && prior.checked_add(1) == Some(words[2])
                && words[4] == RATE
                && words[5] == CHANNELS
                && words[6] == FORMAT_S16_LE
                && words[7] == CAPACITY as u32,
            "PCM magic, sequence, format, or capacity differs",
        )?;
        ensure(
            if op == Op::Write {
                (1..=(CAPACITY / FRAME_BYTES) as u32).contains(&words[3])
            } else {
                words[3] == 0
            },
            "PCM command has invalid frame count",
        )?;
        ensure(
            (prior == 0) == (op == Op::Hello),
            "PCM HELLO must be the first and only HELLO in an epoch",
        )?;
        Ok(Self {
            op,
            sequence: words[2],
            frames: words[3],
        })
    }

    fn reply(&self, accepted: Accepted) -> [u8; RECORD_BYTES] {
        packet([
            MAGIC,
            self.op as u32,
            self.sequence,
            0,
            accepted.frames,
            accepted.latency_us.unwrap_or(LATENCY_UNKNOWN),
            1,
            0,
        ])
    }
}

/// Result of acceptance into the real output backend, not playback completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// Number of complete source frames actually accepted by the backend.
    pub frames: u32,
    /// Actual backend latency, or None when it cannot truthfully report one.
    pub latency_us: Option<u32>,
}

impl Accepted {
    fn validate(self, requested: u32) -> io::Result<Self> {
        ensure(
            self.frames <= requested && self.latency_us != Some(LATENCY_UNKNOWN),
            "backend returned impossible acceptance or reserved latency",
        )?;
        Ok(self)
    }
}

/// The sink owned by the normal host audio service.
///
/// Every operation receives the same command deadline. Implementations must
/// return an error on timeout/unknown completion; the transport never retries an
/// effect. A test sink cannot serve as evidence of a physical audio route.
pub trait OutputBackend {
    /// Create an empty, corked stream. No samples may play before START.
    fn open_corked(&mut self, until: Instant) -> io::Result<()>;
    /// Toggle only this original stream's activity without dropping queued data.
    fn set_active(&mut self, active: bool, until: Instant) -> io::Result<()>;
    /// Copy complete frames into this stream's bounded queue; partial is legal.
    fn write(&mut self, pcm: &[u8], until: Instant) -> io::Result<Accepted>;
    /// Drop pending data and leave the empty stream active (AIDL IDLE state).
    fn flush_and_activate(&mut self, until: Instant) -> io::Result<()>;
    /// Complete the actual backend drain within this deadline, or fail.
    fn drain(&mut self, until: Instant) -> io::Result<()>;
    /// Read actual latency without manufacturing a presentation position.
    fn latency_us(&mut self, until: Instant) -> io::Result<Option<u32>>;
    /// Cancel this stream's queue exactly once; never drain or replay on close.
    ///
    /// The implementation also owns RAII destruction of its original backend
    /// resources, including when cancellation fails.
    fn cancel(&mut self, until: Instant) -> io::Result<()>;
    /// Dispatch pending backend work without blocking or extending the deadline.
    fn pump(&mut self, until: Instant) -> io::Result<()> {
        deadline(until)
    }
    /// Backend event-loop FD, retained by this original backend.
    fn poll_fd(&self) -> Option<BorrowedFd<'_>> {
        None
    }
}

/// Non-authoritative state of this single connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// No HELLO accepted yet.
    AwaitingHello,
    /// Empty or prefilled stream is corked.
    Corked,
    /// Stream was activated.
    Active,
    /// Stream was paused without discarding its queue.
    Paused,
    /// A successful explicit STANDBY retired it.
    Retired,
    /// A transport, protocol, backend, or timeout failure is terminal.
    Failed,
}

/// Outcome of one nonblocking protocol poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// No complete command is available; pending backend events were dispatched.
    Idle,
    /// Exactly one successful response was sent.
    Replied,
    /// STANDBY was acknowledged and the original connection retired.
    Retired,
}

/// A single accepted output connection and its original backend.
///
/// There is no path-taking API, implicit listener, reconnect, epoch replacement,
/// or acceptance-record deserializer. The normal frontend owns peer admission
/// and single-stream retirement before creating another connection.
pub struct OutputConnection<B: OutputBackend> {
    wire: linux::Connection,
    memory: Option<linux::Memory>,
    backend: B,
    phase: Phase,
    sequence: u32,
    opened: bool,
    cancellation_attempted: bool,
}

impl<B: OutputBackend> OutputConnection<B> {
    /// Wrap an already admitted connected Unix sequenced socket.
    ///
    /// This checks its kernel transport/credentials, but the caller must retain
    /// the actual selected AHAL program, Main, namespace and PIDFD owner. This
    /// constructor does not itself mint any such authority.
    pub fn from_admitted_socket(socket: OwnedFd, backend: B) -> io::Result<Self> {
        let wire = linux::Connection::new(socket)?;
        Ok(Self {
            wire,
            memory: None,
            backend,
            phase: Phase::AwaitingHello,
            sequence: 0,
            opened: false,
            cancellation_attempted: false,
        })
    }

    /// Read the local protocol phase; not an application playback observation.
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// Wait on the original wire, peer pidfd and backend event loop together.
    /// A backend can consume queued PCM while the producer has no new command.
    /// The caller supplies the non-renewable outer ownership deadline.
    pub fn wait(&mut self, outer_until: Instant) -> io::Result<Progress> {
        if let Err(error) = self.wire.wait(self.backend.poll_fd(), outer_until) {
            self.phase = Phase::Failed;
            self.wire.shutdown();
            let _ = self.cancel_once(outer_until);
            self.memory = None;
            return Err(error);
        }
        self.progress(outer_until)
    }

    /// Poll at most 100 ms for new work on this already owned connection.
    /// Idle is not a command timeout. The normal service checks its retained
    /// Main and route before/after; a real command still has one 1500 ms limit.
    pub fn poll_for_work(&mut self) -> io::Result<Progress> {
        ensure(
            !matches!(self.phase, Phase::Retired | Phase::Failed),
            "PCM epoch is terminal",
        )?;
        if let Err(e) = self.wire.poll_once(self.backend.poll_fd()) {
            self.phase = Phase::Failed;
            self.wire.shutdown();
            let _ = self.cancel_once(Instant::now() + COMMAND_TIMEOUT);
            self.memory = None;
            return Err(e);
        }
        self.progress(Instant::now() + COMMAND_TIMEOUT)
    }

    /// Consume at most one complete request; never renew its command deadline.
    pub fn progress(&mut self, outer_until: Instant) -> io::Result<Progress> {
        ensure(
            !matches!(self.phase, Phase::Retired | Phase::Failed),
            "PCM epoch is terminal",
        )?;
        let until = outer_until.min(Instant::now() + COMMAND_TIMEOUT);
        let result = self.progress_inner(until);
        if result.is_err() {
            self.phase = Phase::Failed;
            self.wire.shutdown();
            // A backend may have accepted a prefix before losing its ACK.
            // Cancel once; neither this path nor Drop replays that effect.
            let _ = self.cancel_once(until);
            self.memory = None;
        }
        result
    }

    fn progress_inner(&mut self, until: Instant) -> io::Result<Progress> {
        deadline(until)?;
        self.wire.revalidate()?;
        if self.opened {
            self.backend.pump(until)?;
        }
        let Some(received) = self.wire.receive()? else {
            return Ok(Progress::Idle);
        };
        let request = Request::parse(&received.bytes, self.sequence)?;
        if request.op == Op::Hello {
            ensure(
                received.fds.len() == 1,
                "PCM HELLO needs exactly one descriptor",
            )?;
            let mut fds = received.fds;
            let memory = linux::Memory::new(fds.pop().unwrap(), self.wire.uid())?;
            self.memory = Some(memory);
            // Mark before calling: partial backend creation must still cancel.
            self.opened = true;
            self.backend.open_corked(until)?;
            self.phase = Phase::Corked;
        } else {
            ensure(received.fds.is_empty(), "only HELLO may carry descriptors")?;
        }
        let mut accepted = Accepted {
            frames: 0,
            latency_us: None,
        };
        match request.op {
            Op::Hello => {}
            Op::Start => {
                self.backend.set_active(true, until)?;
                self.phase = Phase::Active;
            }
            Op::Write => {
                let memory = self
                    .memory
                    .as_ref()
                    .ok_or_else(|| invalid("PCM memory missing"))?;
                let pcm = memory.snapshot(request.frames as usize * FRAME_BYTES)?;
                accepted = self.backend.write(&pcm, until)?.validate(request.frames)?;
                memory.revalidate()?;
            }
            Op::Pause => {
                self.backend.set_active(false, until)?;
                self.phase = Phase::Paused;
            }
            Op::Flush => {
                self.backend.flush_and_activate(until)?;
                self.phase = Phase::Active;
            }
            Op::Drain => {
                ensure(
                    self.phase == Phase::Active,
                    "cannot drain a corked or paused output",
                )?;
                self.backend.drain(until)?;
            }
            Op::Standby => {
                self.cancel_once(until)?;
            }
            Op::Status => {}
        }
        if request.op != Op::Write && request.op != Op::Standby {
            accepted.latency_us = self.backend.latency_us(until)?;
            accepted.validate(0)?;
        }
        deadline(until)?;
        self.wire.revalidate()?;
        self.wire.send(&request.reply(accepted), until)?;
        self.sequence = request.sequence;
        if request.op == Op::Standby {
            self.phase = Phase::Retired;
            self.memory = None;
            self.wire.shutdown();
            Ok(Progress::Retired)
        } else {
            Ok(Progress::Replied)
        }
    }

    fn cancel_once(&mut self, until: Instant) -> io::Result<()> {
        if self.opened && !self.cancellation_attempted {
            self.cancellation_attempted = true;
            self.backend.cancel(until)?;
        }
        Ok(())
    }
}

impl<B: OutputBackend> Drop for OutputConnection<B> {
    fn drop(&mut self) {
        self.wire.shutdown();
        let _ = self.cancel_once(Instant::now() + COMMAND_TIMEOUT);
        self.memory = None;
    }
}

fn words(bytes: &[u8; RECORD_BYTES]) -> [u32; 8] {
    std::array::from_fn(|i| u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap()))
}

fn packet(words: [u32; 8]) -> [u8; RECORD_BYTES] {
    let mut bytes = [0; RECORD_BYTES];
    for (i, word) in words.into_iter().enumerate() {
        bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn ensure(value: bool, message: &str) -> io::Result<()> {
    if value { Ok(()) } else { Err(invalid(message)) }
}

fn deadline(until: Instant) -> io::Result<()> {
    if Instant::now() < until {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "original PCM deadline expired",
        ))
    }
}

#[cfg(test)]
mod tests;
