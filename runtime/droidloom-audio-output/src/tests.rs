use super::*;
use std::cell::RefCell;
use std::ffi::CString;
use std::fs::File;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileExt;
use std::rc::Rc;

#[derive(Default)]
struct SinkState {
    calls: Vec<&'static str>,
    copies: Vec<Vec<u8>>,
    accepted_limit: Option<u32>,
    impossible_acceptance: bool,
    fail: Option<&'static str>,
    no_latency: bool,
    shutdown_after_write: Option<RawFd>,
}

struct Sink(Rc<RefCell<SinkState>>);
impl Sink {
    fn call(&mut self, name: &'static str, until: Instant) -> io::Result<()> {
        deadline(until)?;
        let mut s = self.0.borrow_mut();
        s.calls.push(name);
        if s.fail == Some(name) {
            return Err(io::Error::other("actual injected sink failure"));
        }
        Ok(())
    }
}
impl OutputBackend for Sink {
    fn open_corked(&mut self, u: Instant) -> io::Result<()> {
        self.call("corked", u)
    }
    fn set_active(&mut self, active: bool, u: Instant) -> io::Result<()> {
        self.call(if active { "start" } else { "pause" }, u)
    }
    fn write(&mut self, bytes: &[u8], u: Instant) -> io::Result<Accepted> {
        self.call("write", u)?;
        let mut s = self.0.borrow_mut();
        let requested = (bytes.len() / FRAME_BYTES) as u32;
        let accepted = if s.impossible_acceptance {
            requested + 1
        } else {
            s.accepted_limit.unwrap_or(requested).min(requested)
        };
        s.copies
            .push(bytes[..bytes.len().min(accepted as usize * FRAME_BYTES)].to_vec());
        if let Some(fd) = s.shutdown_after_write {
            assert_eq!(unsafe { libc::shutdown(fd, libc::SHUT_RDWR) }, 0);
        }
        Ok(Accepted {
            frames: accepted,
            latency_us: if s.no_latency { None } else { Some(10_000) },
        })
    }
    fn flush_and_activate(&mut self, u: Instant) -> io::Result<()> {
        self.call("flush-active", u)
    }
    fn drain(&mut self, u: Instant) -> io::Result<()> {
        self.call("drain", u)
    }
    fn latency_us(&mut self, u: Instant) -> io::Result<Option<u32>> {
        self.call("latency", u)?;
        Ok(if self.0.borrow().no_latency {
            None
        } else {
            Some(10_000)
        })
    }
    fn cancel(&mut self, u: Instant) -> io::Result<()> {
        // Count even an expired cancellation to prove no second attempt.
        self.0.borrow_mut().calls.push("cancel");
        deadline(u)?;
        if self.0.borrow().fail == Some("cancel") {
            Err(io::Error::other("cancel failed"))
        } else {
            Ok(())
        }
    }
}

pub(super) fn pair(kind: i32) -> (OwnedFd, OwnedFd) {
    let mut fds = [-1; 2];
    assert_eq!(
        unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                kind | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        },
        0
    );
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}
pub(super) fn memory(bytes: usize, seals: i32) -> File {
    let name = CString::new("droidloom-pcm-output").unwrap();
    let fd =
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    assert!(fd >= 0);
    let f = unsafe { File::from_raw_fd(fd) };
    f.set_len(bytes as u64).unwrap();
    if seals != 0 {
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) }, 0);
    }
    f
}
pub(super) fn read_only(memory: &File) -> File {
    use std::os::unix::fs::MetadataExt;
    let read_only = File::open(format!("/proc/self/fd/{}", memory.as_raw_fd())).unwrap();
    let before = memory.metadata().unwrap();
    let after = read_only.metadata().unwrap();
    assert_eq!(
        (before.dev(), before.ino(), before.len()),
        (after.dev(), after.ino(), after.len())
    );
    assert_eq!(
        unsafe { libc::fcntl(read_only.as_raw_fd(), libc::F_GETFL) } & libc::O_ACCMODE,
        libc::O_RDONLY
    );
    read_only
}

pub(super) fn full_seals() -> i32 {
    libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL
}
pub(super) fn req(op: Op, sequence: u32, frames: u32) -> [u8; RECORD_BYTES] {
    packet([
        MAGIC,
        op as u32,
        sequence,
        frames,
        RATE,
        CHANNELS,
        FORMAT_S16_LE,
        CAPACITY as u32,
    ])
}
pub(super) fn send(socket: &OwnedFd, bytes: &[u8], fds: &[RawFd]) {
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    let mut control = [0usize; 16];
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(mem::size_of_val(fds) as u32) } as usize;
        assert!(msg.msg_controllen <= mem::size_of_val(&control));
        unsafe {
            let header = libc::CMSG_FIRSTHDR(&msg);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(mem::size_of_val(fds) as u32) as usize;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(header),
                mem::size_of_val(fds),
            );
        }
    }
    assert_eq!(
        unsafe { libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) },
        bytes.len() as isize
    );
}
pub(super) fn reply(socket: &OwnedFd) -> [u32; 8] {
    let mut b = [0u8; RECORD_BYTES + 1];
    assert_eq!(
        unsafe {
            libc::recv(
                socket.as_raw_fd(),
                b.as_mut_ptr().cast(),
                b.len(),
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            )
        },
        RECORD_BYTES as isize
    );
    words(b[..RECORD_BYTES].try_into().unwrap())
}
fn setup() -> (OwnedFd, OutputConnection<Sink>, Rc<RefCell<SinkState>>) {
    let (client, server) = pair(libc::SOCK_SEQPACKET);
    let state = Rc::new(RefCell::new(SinkState::default()));
    let receiver = OutputConnection::from_admitted_socket(server, Sink(state.clone())).unwrap();
    (client, receiver, state)
}
fn step(receiver: &mut OutputConnection<Sink>) -> io::Result<Progress> {
    receiver.progress(Instant::now() + COMMAND_TIMEOUT)
}
fn hello(client: &OwnedFd, receiver: &mut OutputConnection<Sink>, memory: &File) {
    send(
        client,
        &req(Op::Hello, 1, 0),
        &[read_only(memory).as_raw_fd()],
    );
    assert_eq!(step(receiver).unwrap(), Progress::Replied);
    assert_eq!(reply(client), [MAGIC, 1, 1, 0, 0, 10_000, 1, 0]);
}
fn command(client: &OwnedFd, receiver: &mut OutputConnection<Sink>, op: Op, seq: u32) {
    send(client, &req(op, seq, 0), &[]);
    assert_eq!(
        step(receiver).unwrap(),
        if op == Op::Standby {
            Progress::Retired
        } else {
            Progress::Replied
        }
    );
    let r = reply(client);
    assert_eq!(&r[..5], &[MAGIC, op as u32, seq, 0, 0]);
}

#[test]
fn actual_memfd_prefill_pause_partial_flush_drain_and_standby() {
    let (client, mut receiver, state) = setup();
    let mem = memory(CAPACITY, full_seals());
    let bytes = [1u8, 0, 255, 127, 0, 128, 0, 0];
    mem.write_all_at(&bytes, 0).unwrap();
    hello(&client, &mut receiver, &mem);
    assert_eq!(receiver.phase(), Phase::Corked);
    send(&client, &req(Op::Write, 2, 2), &[]);
    assert_eq!(step(&mut receiver).unwrap(), Progress::Replied);
    assert_eq!(reply(&client)[4], 2);
    assert_eq!(receiver.phase(), Phase::Corked);
    command(&client, &mut receiver, Op::Start, 3);
    command(&client, &mut receiver, Op::Pause, 4);
    state.borrow_mut().accepted_limit = Some(1);
    send(&client, &req(Op::Write, 5, 2), &[]);
    step(&mut receiver).unwrap();
    assert_eq!(reply(&client)[4], 1);
    assert_eq!(receiver.phase(), Phase::Paused);
    command(&client, &mut receiver, Op::Flush, 6);
    assert_eq!(receiver.phase(), Phase::Active);
    command(&client, &mut receiver, Op::Drain, 7);
    command(&client, &mut receiver, Op::Standby, 8);
    assert_eq!(receiver.phase(), Phase::Retired);
    assert!(step(&mut receiver).is_err());
    drop(receiver);
    let s = state.borrow();
    assert_eq!(s.copies, vec![bytes.to_vec(), bytes[..4].to_vec()]);
    assert_eq!(s.calls.iter().filter(|&&x| x == "cancel").count(), 1);
    assert_eq!(s.calls.iter().filter(|&&x| x == "drain").count(), 1);
}

#[test]
fn idle_is_no_backend_operation_and_keeps_original_epoch() {
    let (_client, mut receiver, state) = setup();
    assert_eq!(step(&mut receiver).unwrap(), Progress::Idle);
    assert!(state.borrow().calls.is_empty());
    assert_eq!(receiver.phase(), Phase::AwaitingHello);
}

#[test]
fn rejects_stream_socket_before_backend_use() {
    let (_client, server) = pair(libc::SOCK_STREAM);
    let state = Rc::new(RefCell::new(SinkState::default()));
    assert!(OutputConnection::from_admitted_socket(server, Sink(state.clone())).is_err());
    assert!(state.borrow().calls.is_empty());
}

#[test]
fn hello_requires_exactly_one_original_memfd() {
    for count in [0usize, 2] {
        let (client, mut receiver, state) = setup();
        let mem = memory(CAPACITY, full_seals());
        send(
            &client,
            &req(Op::Hello, 1, 0),
            &vec![read_only(&mem).as_raw_fd(); count],
        );
        assert!(step(&mut receiver).is_err());
        assert_eq!(receiver.phase(), Phase::Failed);
        assert!(state.borrow().calls.is_empty());
    }
}

#[test]
fn wrong_capacity_unsealed_and_write_sealed_memfd_are_rejected() {
    for (size, seals) in [
        (CAPACITY - 4, full_seals()),
        (CAPACITY + 4, full_seals()),
        (CAPACITY, 0),
        (CAPACITY, full_seals() | libc::F_SEAL_WRITE),
    ] {
        let (client, mut receiver, state) = setup();
        let mem = memory(size, seals);
        send(
            &client,
            &req(Op::Hello, 1, 0),
            &[read_only(&mem).as_raw_fd()],
        );
        assert!(step(&mut receiver).is_err());
        assert!(state.borrow().calls.is_empty());
    }
}

#[test]
fn pipe_cannot_be_substituted_for_shared_memory() {
    let (client, mut receiver, state) = setup();
    let mut fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    let (read, _write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    send(&client, &req(Op::Hello, 1, 0), &[read.as_raw_fd()]);
    assert!(step(&mut receiver).is_err());
    assert!(state.borrow().calls.is_empty());
}

#[test]
fn malformed_wire_fields_and_unknown_operations_are_terminal() {
    for (word, value) in [
        (0, 0),
        (1, 9),
        (2, 0),
        (2, 2),
        (3, 1),
        (4, 44_100),
        (5, 1),
        (6, 2),
        (7, 4096),
    ] {
        let (client, mut receiver, state) = setup();
        let mem = memory(CAPACITY, full_seals());
        let mut w = words(&req(Op::Hello, 1, 0));
        w[word] = value;
        send(&client, &packet(w), &[read_only(&mem).as_raw_fd()]);
        assert!(step(&mut receiver).is_err());
        assert_eq!(receiver.phase(), Phase::Failed);
        assert!(state.borrow().calls.is_empty());
    }
}

#[test]
fn zero_short_and_long_records_are_rejected_without_backend_effect() {
    for size in [0, RECORD_BYTES - 1, RECORD_BYTES + 1, 512] {
        let (client, mut receiver, state) = setup();
        let mut b = vec![0u8; size];
        if size >= RECORD_BYTES {
            b[..RECORD_BYTES].copy_from_slice(&req(Op::Hello, 1, 0));
        }
        send(&client, &b, &[]);
        assert!(step(&mut receiver).is_err());
        assert!(state.borrow().calls.is_empty());
    }
}

#[test]
fn truncated_ancillary_data_never_opens_a_backend() {
    let (client, mut receiver, state) = setup();
    let mem = memory(CAPACITY, full_seals());
    send(
        &client,
        &req(Op::Hello, 1, 0),
        &[read_only(&mem).as_raw_fd(); 8],
    );
    assert!(step(&mut receiver).is_err());
    assert!(state.borrow().calls.is_empty());
}

#[test]
fn repeated_hello_does_not_replace_original_memory_or_revive_stream() {
    let (client, mut receiver, state) = setup();
    let first = memory(CAPACITY, full_seals());
    let second = memory(CAPACITY, full_seals());
    hello(&client, &mut receiver, &first);
    send(
        &client,
        &req(Op::Hello, 2, 0),
        &[read_only(&second).as_raw_fd()],
    );
    assert!(step(&mut receiver).is_err());
    assert!(step(&mut receiver).is_err());
    drop(receiver);
    assert_eq!(state.borrow().calls, ["corked", "latency", "cancel"]);
}

#[test]
fn stale_or_skipped_sequence_cancels_without_replaying_write() {
    for sequence in [1, 3, u32::MAX] {
        let (client, mut receiver, state) = setup();
        let mem = memory(CAPACITY, full_seals());
        hello(&client, &mut receiver, &mem);
        send(&client, &req(Op::Write, sequence, 1), &[]);
        assert!(step(&mut receiver).is_err());
        assert!(state.borrow().copies.is_empty());
        assert_eq!(
            state
                .borrow()
                .calls
                .iter()
                .filter(|&&s| s == "cancel")
                .count(),
            1
        );
    }
}

#[test]
fn write_bounds_and_illegal_post_hello_descriptors_are_rejected() {
    for (frames, extra) in [
        (0, false),
        ((CAPACITY / FRAME_BYTES) as u32 + 1, false),
        (1, true),
    ] {
        let (client, mut receiver, state) = setup();
        let mem = memory(CAPACITY, full_seals());
        hello(&client, &mut receiver, &mem);
        let extra_memory = read_only(&mem);
        let fds = if extra {
            vec![extra_memory.as_raw_fd()]
        } else {
            vec![]
        };
        send(&client, &req(Op::Write, 2, frames), &fds);
        assert!(step(&mut receiver).is_err());
        assert!(state.borrow().copies.is_empty());
    }
}

#[test]
fn producer_can_refill_only_the_same_bounded_memory_after_ack() {
    let (client, mut receiver, state) = setup();
    let mem = memory(CAPACITY, full_seals());
    hello(&client, &mut receiver, &mem);
    for (seq, value) in [(2, 11u8), (3, 22)] {
        mem.write_all_at(&[value; 12], 0).unwrap();
        send(&client, &req(Op::Write, seq, 3), &[]);
        step(&mut receiver).unwrap();
        assert_eq!(reply(&client)[4], 3);
    }
    assert_eq!(state.borrow().copies, vec![vec![11; 12], vec![22; 12]]);
}

#[test]
fn backend_overacceptance_is_terminal_and_is_not_acknowledged() {
    let (client, mut receiver, state) = setup();
    let mem = memory(CAPACITY, full_seals());
    hello(&client, &mut receiver, &mem);
    state.borrow_mut().impossible_acceptance = true;
    send(&client, &req(Op::Write, 2, 1), &[]);
    assert!(step(&mut receiver).is_err());
    assert_eq!(receiver.phase(), Phase::Failed);
    assert_eq!(
        state
            .borrow()
            .calls
            .iter()
            .filter(|&&s| s == "write")
            .count(),
        1
    );
    assert_eq!(
        state
            .borrow()
            .calls
            .iter()
            .filter(|&&s| s == "cancel")
            .count(),
        1
    );
}

#[test]
fn backend_write_failure_cancels_once_even_when_caller_repeats_progress() {
    let (client, mut receiver, state) = setup();
    let mem = memory(CAPACITY, full_seals());
    hello(&client, &mut receiver, &mem);
    state.borrow_mut().fail = Some("write");
    send(&client, &req(Op::Write, 2, 1), &[]);
    assert!(step(&mut receiver).is_err());
    assert!(step(&mut receiver).is_err());
    drop(receiver);
    assert_eq!(
        state
            .borrow()
            .calls
            .iter()
            .filter(|&&s| s == "write")
            .count(),
        1
    );
    assert_eq!(
        state
            .borrow()
            .calls
            .iter()
            .filter(|&&s| s == "cancel")
            .count(),
        1
    );
}

#[test]
fn opened_backend_is_cancelled_when_initialization_fails() {
    let (client, mut receiver, state) = setup();
    state.borrow_mut().fail = Some("corked");
    let mem = memory(CAPACITY, full_seals());
    send(
        &client,
        &req(Op::Hello, 1, 0),
        &[read_only(&mem).as_raw_fd()],
    );
    assert!(step(&mut receiver).is_err());
    drop(receiver);
    assert_eq!(state.borrow().calls, ["corked", "cancel"]);
}

#[test]
fn disconnect_cancels_without_drain_or_epoch_replacement() {
    let (client, mut receiver, state) = setup();
    let mem = memory(CAPACITY, full_seals());
    hello(&client, &mut receiver, &mem);
    drop(client);
    assert!(step(&mut receiver).is_err());
    drop(receiver);
    assert_eq!(state.borrow().calls, ["corked", "latency", "cancel"]);
}

#[test]
fn expired_original_deadline_cannot_be_renewed_after_effect() {
    let (client, mut receiver, state) = setup();
    let mem = memory(CAPACITY, full_seals());
    hello(&client, &mut receiver, &mem);
    send(&client, &req(Op::Start, 2, 0), &[]);
    assert!(receiver.progress(Instant::now()).is_err());
    assert!(step(&mut receiver).is_err());
    drop(receiver);
    assert_eq!(state.borrow().calls, ["corked", "latency", "cancel"]);
}

#[test]
fn paused_drain_is_not_reported_as_audio_presentation() {
    let (client, mut receiver, state) = setup();
    let mem = memory(CAPACITY, full_seals());
    hello(&client, &mut receiver, &mem);
    send(&client, &req(Op::Drain, 2, 0), &[]);
    assert!(step(&mut receiver).is_err());
    assert!(!state.borrow().calls.contains(&"drain"));
}

#[test]
fn unknown_latency_is_preserved_in_wire_reply() {
    let (client, mut receiver, state) = setup();
    let mem = memory(CAPACITY, full_seals());
    hello(&client, &mut receiver, &mem);
    state.borrow_mut().no_latency = true;
    send(&client, &req(Op::Status, 2, 0), &[]);
    step(&mut receiver).unwrap();
    assert_eq!(reply(&client)[5], u32::MAX);
}

#[test]
fn cancellation_failure_is_terminal_and_not_retried_by_drop() {
    let (client, mut receiver, state) = setup();
    let mem = memory(CAPACITY, full_seals());
    hello(&client, &mut receiver, &mem);
    state.borrow_mut().fail = Some("cancel");
    send(&client, &req(Op::Standby, 2, 0), &[]);
    assert!(step(&mut receiver).is_err());
    drop(receiver);
    assert_eq!(
        state
            .borrow()
            .calls
            .iter()
            .filter(|&&s| s == "cancel")
            .count(),
        1
    );
}

#[test]
fn selected_producer_patch_bytes_remain_exact() {
    use sha2::{Digest, Sha256};
    for (bytes, digest) in [
        (
            include_bytes!("../../../android/aosp-patches/0015-droidloom-pcm-output.patch")
                .as_slice(),
            "0a53b1fdaeeaa953a0a9f119d951fa8fd32b1646f5e36bd41de104a81f4e86c5",
        ),
        (
            include_bytes!(
                "../../../android/aosp-patches/0016-droidloom-pcm-cancellation-lifecycle.patch"
            )
            .as_slice(),
            "e2d9d3f7fbd0927771dd1a42395405bfb8d9e887d8f0fbffba8fc0c0bcec3442",
        ),
        (
            include_bytes!("../../../android/aosp-patches/0017-droidloom-real-pcm-input.patch")
                .as_slice(),
            "f19650451f5a31b0b2d4d9a98260ccf72e9c2faa0657e72a8a32653e5a8fc2df",
        ),
        (
            include_bytes!(
                "../../../android/aosp-patches/0018-droidloom-output-readonly-memory.patch"
            )
            .as_slice(),
            "72cb3f0d0f213b2432609c2f996c89e7f050db44ae3134748ff8acf682eeda18",
        ),
    ] {
        assert_eq!(format!("{:x}", Sha256::digest(bytes)), digest);
    }
}

#[test]
fn loss_of_ack_after_real_copy_never_replays_the_accepted_chunk() {
    let (client, mut receiver, state) = setup();
    let mem = memory(CAPACITY, full_seals());
    mem.write_all_at(&[7; 16], 0).unwrap();
    hello(&client, &mut receiver, &mem);
    state.borrow_mut().shutdown_after_write = Some(client.as_raw_fd());
    send(&client, &req(Op::Write, 2, 4), &[]);
    assert!(step(&mut receiver).is_err());
    assert_eq!(receiver.phase(), Phase::Failed);
    assert!(step(&mut receiver).is_err());
    drop(receiver);
    assert_eq!(state.borrow().copies, vec![vec![7; 16]]);
    assert_eq!(
        state
            .borrow()
            .calls
            .iter()
            .filter(|&&s| s == "write")
            .count(),
        1
    );
    assert_eq!(
        state
            .borrow()
            .calls
            .iter()
            .filter(|&&s| s == "cancel")
            .count(),
        1
    );
}

#[test]
fn ancillary_rejection_closes_all_installed_descriptors() {
    let (client, mut receiver, _state) = setup();
    let mem = memory(CAPACITY, full_seals());
    let count = || std::fs::read_dir("/proc/self/fd").unwrap().count();
    let before = count();
    send(
        &client,
        &req(Op::Hello, 1, 0),
        &[read_only(&mem).as_raw_fd(); 8],
    );
    assert!(step(&mut receiver).is_err());
    assert_eq!(count(), before);
}

#[test]
fn actual_idle_poll_preserves_epoch_then_accepts_one_real_hello() {
    let (client, mut receiver, state) = setup();
    let started = Instant::now();
    assert_eq!(receiver.poll_for_work().unwrap(), Progress::Idle);
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(receiver.phase(), Phase::AwaitingHello);
    assert!(state.borrow().calls.is_empty());
    let mem = memory(CAPACITY, full_seals());
    send(
        &client,
        &req(Op::Hello, 1, 0),
        &[read_only(&mem).as_raw_fd()],
    );
    assert_eq!(receiver.poll_for_work().unwrap(), Progress::Replied);
    assert_eq!(&reply(&client)[..3], &[MAGIC, 1, 1]);
    send(&client, &req(Op::Standby, 2, 0), &[]);
    assert_eq!(receiver.poll_for_work().unwrap(), Progress::Retired);
    assert_eq!(&reply(&client)[..3], &[MAGIC, 7, 2]);
    assert!(receiver.poll_for_work().is_err());
    assert_eq!(
        state
            .borrow()
            .calls
            .iter()
            .filter(|&&x| x == "cancel")
            .count(),
        1
    );
}

#[test]
fn actual_idle_poll_rejects_original_peer_loss_without_replay() {
    let (client, mut receiver, state) = setup();
    let mem = memory(CAPACITY, full_seals());
    hello(&client, &mut receiver, &mem);
    drop(client);
    assert!(receiver.poll_for_work().is_err());
    assert_eq!(receiver.phase(), Phase::Failed);
    drop(receiver);
    assert_eq!(
        state
            .borrow()
            .calls
            .iter()
            .filter(|&&x| x == "cancel")
            .count(),
        1
    );
}

#[test]
fn actual_readonly_scm_keeps_producer_writes_and_rejects_writable_receiver() {
    let (client, mut receiver, state) = setup();
    let producer = memory(CAPACITY, full_seals());
    send(&client, &req(Op::Hello, 1, 0), &[producer.as_raw_fd()]);
    assert!(step(&mut receiver).is_err());
    assert_eq!(receiver.phase(), Phase::Failed);
    assert!(state.borrow().calls.is_empty());

    let (client, mut receiver, state) = setup();
    let consumer = read_only(&producer);
    assert_eq!(
        consumer
            .write_at(&[9, 9, 9, 9], 0)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EBADF)
    );
    producer.write_all_at(&[1, 2, 3, 4], 0).unwrap();
    send(&client, &req(Op::Hello, 1, 0), &[consumer.as_raw_fd()]);
    assert_eq!(step(&mut receiver).unwrap(), Progress::Replied);
    reply(&client);
    send(&client, &req(Op::Write, 2, 1), &[]);
    assert_eq!(step(&mut receiver).unwrap(), Progress::Replied);
    assert_eq!(reply(&client)[4], 1);
    producer.write_all_at(&[5, 6, 7, 8], 0).unwrap();
    assert_eq!(state.borrow().copies, [vec![1, 2, 3, 4]]);
    let mut actual = [0; 4];
    consumer.read_exact_at(&mut actual, 0).unwrap();
    assert_eq!(actual, [5, 6, 7, 8]);
}
