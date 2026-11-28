//! Fixed PCM PipeWire backend. A graph callback is not a physical-speaker or
//! application attribution proof. The normal frontend retains the admitted
//! PipeWire peer/route and Android Main/AHAL owners around this object.
//!
//! No path, remote name, target node, format or reconnection is caller-selected.
//! The only connection input is an already connected, owned Unix stream FD.
//! Callbacks run on this owning thread (RT_PROCESS is deliberately absent).
use crate::{
    Accepted, CAPACITY, CHANNELS, FRAME_BYTES, OutputBackend, RATE, deadline, ensure, invalid,
};
use pipewire as pw;
use pw::{properties::properties, spa};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::rc::Rc;
use std::time::{Duration, Instant};

pub const NODE_NAME: &str = "droidloom-android-audio-output";

/// Counts from this backend's own queue and actual PipeWire process callbacks.
/// They are diagnostics, not an authenticated application's playback receipt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueStatistics {
    pub accepted_frames: u64,
    pub submitted_source_frames: u64,
    pub discarded_frames: u64,
    pub process_callbacks: u64,
    pub pending_frames: u32,
}

/// Actual PipeWire clock report. Its scope is the negotiated graph, not an
/// Android decoder, media item, speaker, or microphone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GraphClock {
    pub monotonic_ns: i64,
    pub ticks: u64,
    pub rate_num: u32,
    pub rate_denom: u32,
    pub delay_ticks: i64,
    pub buffered_frames: u64,
    pub queued_buffers: u32,
}

struct State {
    queue: VecDeque<u8>,
    stream_state: pw::stream::StreamState,
    format_valid: bool,
    error: Option<String>,
    drained: bool,
    closing: bool,
    done: Option<spa::utils::result::AsyncSeq>,
    stats: QueueStatistics,
}
impl State {
    fn new() -> Self {
        Self {
            queue: VecDeque::with_capacity(CAPACITY),
            stream_state: pw::stream::StreamState::Unconnected,
            format_valid: false,
            error: None,
            drained: false,
            closing: false,
            done: None,
            stats: QueueStatistics::default(),
        }
    }
    fn fail(&mut self, message: &str) {
        if self.error.is_none() {
            self.error = Some(message.chars().take(256).collect());
        }
    }
    fn add_count(&mut self, field: fn(&mut QueueStatistics) -> &mut u64, n: u64) {
        let old = *field(&mut self.stats);
        if let Some(value) = old.checked_add(n) {
            *field(&mut self.stats) = value;
        } else {
            self.fail("PipeWire diagnostic counter overflow");
        }
    }
    fn discard(&mut self) {
        let frames = (self.queue.len() / FRAME_BYTES) as u64;
        self.add_count(|s| &mut s.discarded_frames, frames);
        self.queue.clear();
    }
}

/// This retains the original kernel peer and detects its retirement. It does
/// not convert cached socket credentials into source/route authority.
struct Peer {
    socket: OwnedFd,
    pidfd: OwnedFd,
    credentials: libc::ucred,
}
impl Peer {
    fn new(socket: &OwnedFd) -> io::Result<Self> {
        ensure(
            option::<i32>(socket, libc::SO_DOMAIN)? == libc::AF_UNIX
                && option::<i32>(socket, libc::SO_TYPE)? == libc::SOCK_STREAM
                && option::<i32>(socket, libc::SO_ACCEPTCONN)? == 0,
            "PipeWire needs an admitted connected Unix stream",
        )?;
        let credentials = option::<libc::ucred>(socket, libc::SO_PEERCRED)?;
        ensure(
            credentials.pid > 0 && credentials.uid == unsafe { libc::geteuid() },
            "PipeWire peer must belong to this normal user",
        )?;
        let raw = option::<i32>(socket, 77)?; // SO_PEERPIDFD: returns a new FD.
        ensure(raw >= 0, "PipeWire peer pidfd absent")?;
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw) };
        let peer = Self {
            socket: socket.try_clone()?,
            pidfd,
            credentials,
        };
        peer.check()?;
        Ok(peer)
    }
    fn check(&self) -> io::Result<()> {
        let got = option::<libc::ucred>(&self.socket, libc::SO_PEERCRED)?;
        ensure(
            (got.pid, got.uid, got.gid)
                == (
                    self.credentials.pid,
                    self.credentials.uid,
                    self.credentials.gid,
                ),
            "original PipeWire peer credentials changed",
        )?;
        let mut fds = [
            libc::pollfd {
                fd: self.pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.socket.as_raw_fd(),
                events: libc::POLLRDHUP,
                revents: 0,
            },
        ];
        let r = unsafe { libc::poll(fds.as_mut_ptr(), 2, 0) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        ensure(
            fds[0].revents == 0
                && fds[1].revents
                    & (libc::POLLRDHUP | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)
                    == 0,
            "original PipeWire peer retired",
        )
    }
}
fn option<T: Copy>(fd: &OwnedFd, key: i32) -> io::Result<T> {
    let mut value = std::mem::MaybeUninit::<T>::uninit();
    let mut size = std::mem::size_of::<T>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            key,
            value.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    ensure(
        size as usize == std::mem::size_of::<T>(),
        "unexpected socket option length",
    )?;
    Ok(unsafe { value.assume_init() })
}
fn pw_error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("PipeWire: {e}"))
}

/// Single-threaded, bounded S16LE stereo output. Owning Rc handles retain the
/// actual context/core/loop; listeners are dropped before their observed stream.
pub struct PipeWireOutput {
    stream_listener: Option<pw::stream::StreamListener<Rc<RefCell<State>>>>,
    stream: Option<pw::stream::StreamRc>,
    core_listener: Option<pw::core::Listener>,
    core: Option<pw::core::CoreRc>,
    main_loop: pw::main_loop::MainLoopRc,
    state: Rc<RefCell<State>>,
    peer: Peer,
    opened: bool,
    retired: bool,
}
impl PipeWireOutput {
    pub fn from_admitted_fd(fd: OwnedFd) -> io::Result<Self> {
        let peer = Peer::new(&fd)?;
        pw::init();
        let main_loop = pw::main_loop::MainLoopRc::new(None).map_err(pw_error)?;
        let context = pw::context::ContextRc::new(
            &main_loop,
            Some(properties! {
                "config.name" => "droidloom-audio-client.conf",
                "application.name" => "Droidloom Android audio output",
                "application.id" => "org.droidloom.audio.output",
            }),
        )
        .map_err(pw_error)?;
        let core = context.connect_fd_rc(fd, None).map_err(pw_error)?;
        let state = Rc::new(RefCell::new(State::new()));
        let done_state = state.clone();
        let error_state = state.clone();
        let core_listener = core
            .add_listener_local()
            .done(move |id, sequence| {
                if id == pw::core::PW_ID_CORE {
                    done_state.borrow_mut().done = Some(sequence);
                }
            })
            .error(move |_, _, _, message| {
                error_state.borrow_mut().fail(message);
            })
            .register();
        let stream = pw::stream::StreamRc::new(
            core.clone(),
            NODE_NAME,
            properties! {
                *pw::keys::NODE_NAME => NODE_NAME,
                *pw::keys::MEDIA_TYPE => "Audio",
                *pw::keys::MEDIA_CATEGORY => "Playback",
                *pw::keys::MEDIA_ROLE => "Music",
                *pw::keys::AUDIO_CHANNELS => "2",
                "audio.rate" => "48000",
                "audio.format" => "S16LE",
                "audio.position" => "[ FL FR ]",
                "node.dont-reconnect" => "true",
                "node.want-driver" => "true",
                "node.latency" => "256/48000",
                "adapter.auto-port-config" => "{ mode = dsp }",
            },
        )
        .map_err(pw_error)?;
        let listener = stream
            .add_local_listener_with_user_data(state.clone())
            .state_changed(|_, shared, _, next| {
                let mut state = shared.borrow_mut();
                match &next {
                    pw::stream::StreamState::Error(message) => state.fail(message),
                    pw::stream::StreamState::Unconnected if !state.closing => {
                        state.fail("original PipeWire stream disconnected")
                    }
                    _ => {}
                }
                state.stream_state = next;
            })
            .param_changed(|_, shared, id, param| {
                if id != spa::param::ParamType::Format.as_raw() {
                    return;
                }
                let mut state = shared.borrow_mut();
                state.format_valid = false;
                let Some(param) = param else {
                    return;
                };
                let mut info = spa::param::audio::AudioInfoRaw::new();
                if info.parse(param).is_err()
                    || info.format() != spa::param::audio::AudioFormat::S16LE
                    || info.rate() != RATE
                    || info.channels() != CHANNELS
                {
                    state.fail("negotiated PipeWire PCM format differs");
                    return;
                }
                // Channel positions 3/4 are SPA_AUDIO_CHANNEL_FL/FR in the
                // bound SPA audio/raw-types.h API.
                if info.position()[0] != 3 || info.position()[1] != 4 {
                    state.fail("negotiated PipeWire channel positions differ");
                    return;
                }
                state.format_valid = true;
            })
            .process(|stream, shared| {
                let Some(mut buffer) = stream.dequeue_buffer() else {
                    return;
                };
                let requested = buffer.requested();
                let mut state = shared.borrow_mut();
                state.add_count(|s| &mut s.process_callbacks, 1);
                let data = buffer.datas_mut();
                if data.len() != 1 {
                    state.fail("unexpected PipeWire buffer planes");
                    return;
                }
                let data = &mut data[0];
                let n = if let Some(bytes) = data.data() {
                    let bound = if requested == 0 {
                        bytes.len()
                    } else {
                        usize::try_from(requested)
                            .ok()
                            .and_then(|n| n.checked_mul(FRAME_BYTES))
                            .unwrap_or(0)
                            .min(bytes.len())
                    };
                    let n = if state.closing || state.error.is_some() || !state.format_valid {
                        0
                    } else {
                        state.queue.len().min(bound) / FRAME_BYTES * FRAME_BYTES
                    };
                    for target in &mut bytes[..n] {
                        if let Some(value) = state.queue.pop_front() {
                            *target = value;
                        }
                    }
                    // No artificial tone and no silent padding are credited as
                    // source frames. An empty chunk means actual underflow.
                    n
                } else {
                    state.fail("PipeWire output buffer is not mapped");
                    0
                };
                *data.chunk_mut().offset_mut() = 0;
                *data.chunk_mut().stride_mut() = FRAME_BYTES as i32;
                *data.chunk_mut().size_mut() = n as u32;
                state.add_count(|s| &mut s.submitted_source_frames, (n / FRAME_BYTES) as u64);
            })
            .drained(|_, shared| {
                shared.borrow_mut().drained = true;
            })
            .register()
            .map_err(pw_error)?;
        Ok(Self {
            stream_listener: Some(listener),
            stream: Some(stream),
            core_listener: Some(core_listener),
            core: Some(core),
            main_loop,
            state,
            peer,
            opened: false,
            retired: false,
        })
    }
    fn check(&self, until: Instant) -> io::Result<()> {
        deadline(until)?;
        ensure(!self.retired, "PipeWire output retired")?;
        self.peer.check()?;
        if let Some(error) = self.state.borrow().error.as_ref() {
            return Err(pw_error(error));
        }
        Ok(())
    }
    fn stream(&self) -> io::Result<&pw::stream::StreamRc> {
        self.stream
            .as_ref()
            .ok_or_else(|| invalid("original PipeWire stream absent"))
    }
    fn iterate(&self, until: Instant, block: bool) -> io::Result<()> {
        self.check(until)?;
        let timeout = if block {
            pw::loop_::Timeout::Finite(
                until
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(5)),
            )
        } else {
            pw::loop_::Timeout::None
        };
        let r = self.main_loop.loop_().iterate(timeout);
        if r < 0 {
            return Err(io::Error::from_raw_os_error(-r));
        }
        self.check(until)
    }
    fn wait(&self, until: Instant, ready: impl Fn(&State) -> bool) -> io::Result<()> {
        loop {
            self.check(until)?;
            if ready(&self.state.borrow()) {
                return Ok(());
            }
            self.iterate(until, true)?;
        }
    }
    fn barrier(&self, until: Instant) -> io::Result<()> {
        self.check(until)?;
        self.state.borrow_mut().done = None;
        let core = self
            .core
            .as_ref()
            .ok_or_else(|| invalid("original PipeWire core absent"))?;
        let sequence = core.sync(0).map_err(pw_error)?;
        self.wait(until, |s| s.done == Some(sequence))
    }
    pub fn statistics(&self) -> QueueStatistics {
        let state = self.state.borrow();
        QueueStatistics {
            pending_frames: (state.queue.len() / FRAME_BYTES) as u32,
            ..state.stats
        }
    }
    pub fn graph_clock(&self, until: Instant) -> io::Result<Option<GraphClock>> {
        self.check(until)?;
        let state = self.state.borrow();
        if !state.format_valid || state.stream_state != pw::stream::StreamState::Streaming {
            return Ok(None);
        }
        let time = self.stream()?.time().map_err(pw_error)?;
        if time.now() <= 0 || time.rate().num == 0 || time.rate().denom == 0 {
            return Ok(None);
        }
        Ok(Some(GraphClock {
            monotonic_ns: time.now(),
            ticks: time.ticks(),
            rate_num: time.rate().num,
            rate_denom: time.rate().denom,
            delay_ticks: time.delay(),
            buffered_frames: time.buffered(),
            queued_buffers: time.queued_buffers(),
        }))
    }
    fn destroy(&mut self) {
        self.retired = true;
        {
            let mut state = self.state.borrow_mut();
            state.closing = true;
            state.discard();
        }
        if let Some(stream) = self.stream.as_ref() {
            let _ = stream.disconnect();
        }
        self.stream_listener.take();
        self.stream.take();
        self.core_listener.take();
        self.core.take();
    }
}
impl OutputBackend for PipeWireOutput {
    fn open_corked(&mut self, until: Instant) -> io::Result<()> {
        self.check(until)?;
        ensure(!self.opened, "PipeWire output already opened")?;
        self.opened = true;
        let mut info = spa::param::audio::AudioInfoRaw::new();
        info.set_format(spa::param::audio::AudioFormat::S16LE);
        info.set_rate(RATE);
        info.set_channels(CHANNELS);
        let mut positions = [0; spa::param::audio::MAX_CHANNELS];
        positions[0] = 3;
        positions[1] = 4;
        info.set_position(positions);
        let values = spa::pod::serialize::PodSerializer::serialize(
            std::io::Cursor::new(Vec::new()),
            &spa::pod::Value::Object(spa::pod::Object {
                type_: spa::utils::SpaTypes::ObjectParamFormat.as_raw(),
                id: spa::param::ParamType::EnumFormat.as_raw(),
                properties: info.into(),
            }),
        )
        .map_err(pw_error)?
        .0
        .into_inner();
        let mut params = [
            spa::pod::Pod::from_bytes(&values).ok_or_else(|| invalid("fixed PCM pod failed"))?
        ];
        self.stream()?
            .connect(
                spa::utils::Direction::Output,
                None,
                pw::stream::StreamFlags::AUTOCONNECT
                    | pw::stream::StreamFlags::INACTIVE
                    | pw::stream::StreamFlags::MAP_BUFFERS
                    | pw::stream::StreamFlags::DONT_RECONNECT,
                &mut params,
            )
            .map_err(pw_error)?;
        self.barrier(until)?;
        self.wait(until, |s| s.stream_state == pw::stream::StreamState::Paused)
    }
    fn set_active(&mut self, active: bool, until: Instant) -> io::Result<()> {
        self.check(until)?;
        ensure(self.opened, "PipeWire stream unopened")?;
        self.stream()?.set_active(active).map_err(pw_error)?;
        self.barrier(until)?;
        self.wait(until, |s| {
            if active {
                s.stream_state == pw::stream::StreamState::Streaming && s.format_valid
            } else {
                s.stream_state == pw::stream::StreamState::Paused
            }
        })
    }
    fn write(&mut self, pcm: &[u8], until: Instant) -> io::Result<Accepted> {
        self.check(until)?;
        ensure(self.opened, "PipeWire stream unopened")?;
        ensure(
            !pcm.is_empty() && pcm.len() <= CAPACITY && pcm.len() % FRAME_BYTES == 0,
            "invalid fixed PCM write",
        )?;
        self.iterate(until, false)?;
        let n;
        {
            let mut state = self.state.borrow_mut();
            ensure(!state.drained, "drained PipeWire stream not resumed")?;
            n = pcm.len().min(CAPACITY - state.queue.len()) / FRAME_BYTES * FRAME_BYTES;
            state.queue.extend(pcm[..n].iter().copied());
            state.add_count(|s| &mut s.accepted_frames, (n / FRAME_BYTES) as u64);
        }
        self.check(until)?;
        Ok(Accepted {
            frames: (n / FRAME_BYTES) as u32,
            latency_us: None,
        })
    }
    fn flush_and_activate(&mut self, until: Instant) -> io::Result<()> {
        self.set_active(false, until)?;
        self.state.borrow_mut().discard();
        self.stream()?.flush(false).map_err(pw_error)?;
        self.barrier(until)?;
        self.state.borrow_mut().drained = false;
        self.set_active(true, until)
    }
    fn drain(&mut self, until: Instant) -> io::Result<()> {
        self.check(until)?;
        ensure(
            self.state.borrow().stream_state == pw::stream::StreamState::Streaming,
            "cannot drain inactive PipeWire output",
        )?;
        self.wait(until, |s| s.queue.is_empty())?;
        self.state.borrow_mut().drained = false;
        self.stream()?.flush(true).map_err(pw_error)?;
        self.wait(until, |s| s.drained)?;
        self.state.borrow_mut().drained = false;
        // The fixed AIDL DRAIN leaves the stream IDLE, able to accept a new
        // burst. Explicitly un-cork the original stream, without reconnecting.
        self.set_active(true, until)
    }
    fn latency_us(&mut self, until: Instant) -> io::Result<Option<u32>> {
        self.iterate(until, false)?;
        // The Rust wrapper does not set pw_buffer.size; queued has no proven
        // unit for this path. Preserve UNKNOWN rather than invent a duration.
        Ok(None)
    }
    fn pump(&mut self, until: Instant) -> io::Result<()> {
        self.iterate(until, false)
    }
    fn poll_fd(&self) -> Option<BorrowedFd<'_>> {
        Some(self.main_loop.loop_().fd())
    }
    fn cancel(&mut self, until: Instant) -> io::Result<()> {
        if self.retired {
            return Err(invalid("PipeWire cancellation already attempted"));
        }
        let result = self.check(until);
        // Always release the original stream even on timeout/peer death.
        // No flush(true), replacement peer or retry occurs here.
        self.destroy();
        result
    }
}
impl Drop for PipeWireOutput {
    fn drop(&mut self) {
        if !self.retired {
            self.destroy();
        }
    }
}

#[cfg(test)]
mod tests;
