use super::*;
use crate::tests::{full_seals, memory, pair, read_only, reply, req, send};
use crate::{Op, OutputConnection, Progress};
use std::collections::BTreeMap;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::process::{Child, Command, Stdio};

#[test]
fn rejects_non_stream_and_retired_original_peer() {
    let (a, b) = UnixDatagram::pair().unwrap();
    assert!(PipeWireOutput::from_admitted_fd(a.into()).is_err());
    drop(b);
    let (a, b) = UnixStream::pair().unwrap();
    drop(b);
    assert!(PipeWireOutput::from_admitted_fd(a.into()).is_err());
}

struct Daemon {
    child: Child,
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn until() -> Instant {
    Instant::now() + crate::COMMAND_TIMEOUT
}
fn pump_for(output: &PipeWireOutput, duration: Duration) {
    let stop = Instant::now() + duration;
    while Instant::now() < stop {
        output.iterate(until(), true).unwrap();
    }
}
fn pcm(frames: usize, left: i16, right: i16) -> Vec<u8> {
    (0..frames)
        .flat_map(|_| left.to_le_bytes().into_iter().chain(right.to_le_bytes()))
        .collect()
}
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|v| v == needle)
}

fn protocol(
    receiver: &mut OutputConnection<PipeWireOutput>,
    producer: &OwnedFd,
    op: Op,
    sequence: &mut u32,
    frames: u32,
    fds: &[i32],
) -> [u32; 8] {
    *sequence += 1;
    send(producer, &req(op, *sequence, frames), fds);
    assert_eq!(receiver.poll_for_work().unwrap(), Progress::Replied);
    let actual = reply(producer);
    assert_eq!(actual[0], crate::MAGIC);
    assert_eq!(actual[1], op as u32);
    assert_eq!(actual[2], *sequence);
    assert_eq!(actual[3], 0);
    assert_eq!(actual[5], crate::LATENCY_UNKNOWN);
    assert_eq!(actual[6..], [1, 0]);
    actual
}

/// Actual DUA1 socket + SCM memory to PipeWire in a private software-only graph. It proves
/// transport/queue/control compatibility; it is not physical or Android audio.
#[test]
#[ignore = "requires the owned isolated PipeWire fixture and actual daemon"]
fn real_pipewire_pcm_pause_flush_drain_and_peer_loss() {
    let root = std::path::PathBuf::from(
        std::env::var_os("DROIDLOOM_AUDIO_TEST_ROOT").expect("owned private fixture root"),
    );
    assert_eq!(
        fs::read(root.join("daemon.conf")).unwrap(),
        include_bytes!("daemon.conf")
    );
    assert_eq!(
        fs::read(root.join("droidloom-audio-client.conf")).unwrap(),
        include_bytes!("client.conf")
    );
    assert_eq!(
        std::env::var_os("PIPEWIRE_CONFIG_DIR").unwrap(),
        root.as_os_str()
    );
    let log = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join("daemon.log"))
        .unwrap();
    let child = Command::new("/usr/bin/pipewire")
        .args(["-c", "daemon.conf"])
        .env("PIPEWIRE_CONFIG_DIR", &root)
        .env("PIPEWIRE_RUNTIME_DIR", &root)
        .env("XDG_RUNTIME_DIR", &root)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let mut daemon = Daemon { child };
    let socket = root.join("droidloom-pcm-test");
    let end = until();
    while !socket.exists() {
        assert!(
            Instant::now() < end,
            "private PipeWire socket did not appear"
        );
        assert!(
            daemon.child.try_wait().unwrap().is_none(),
            "private daemon exited"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let fd = UnixStream::connect(&socket).unwrap().into();
    let output = PipeWireOutput::from_admitted_fd(fd).unwrap();
    let (host, producer) = pair(libc::SOCK_SEQPACKET);
    let memory = memory(CAPACITY, full_seals());
    let mut receiver = OutputConnection::from_admitted_socket(host, output).unwrap();
    let mut sequence = 0;
    protocol(
        &mut receiver,
        &producer,
        Op::Hello,
        &mut sequence,
        0,
        &[read_only(&memory).as_raw_fd()],
    );

    let core = receiver.backend.core.as_ref().unwrap().clone();
    let registry = core.get_registry().unwrap();
    let globals = Rc::new(RefCell::new(
        BTreeMap::<u32, BTreeMap<String, String>>::new(),
    ));
    let gs = globals.clone();
    let _reg_listener = registry
        .add_listener_local()
        .global(move |g| {
            if let Some(props) = g.props {
                gs.borrow_mut().insert(
                    g.id,
                    props
                        .iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect(),
                );
            }
        })
        .register();
    let capture = pw::stream::StreamRc::new(
        core.clone(),
        "droidloom-test-capture",
        properties! {
            "node.name" => "droidloom-test-capture",
            "media.type" => "Audio",
            "media.category" => "Capture",
            "media.role" => "Music",
            "audio.channels" => "2",
            "audio.rate" => "48000",
            "adapter.auto-port-config" => "{ mode = dsp }",
            "node.want-driver" => "true",
            "node.dont-reconnect" => "true",
        },
    )
    .unwrap();
    let captured = Rc::new(RefCell::new(Vec::<u8>::new()));
    let cs = captured.clone();
    let capture_error = Rc::new(RefCell::new(None::<String>));
    let ce = capture_error.clone();
    let _capture_listener = capture
        .add_local_listener_with_user_data(())
        .state_changed(move |_, _, _, state| {
            if let pw::stream::StreamState::Error(e) = state {
                *ce.borrow_mut() = Some(e);
            }
        })
        .process(move |stream, _| {
            if let Some(mut buffer) = stream.dequeue_buffer() {
                let data = buffer.datas_mut();
                assert_eq!(data.len(), 1);
                let offset = data[0].chunk().offset() as usize;
                let size = data[0].chunk().size() as usize;
                let bytes = data[0].data().expect("mapped capture");
                assert!(offset.checked_add(size).is_some_and(|n| n <= bytes.len()));
                let mut collected = cs.borrow_mut();
                let n = size.min(524288 - collected.len());
                collected.extend_from_slice(&bytes[offset..offset + n]);
            }
        })
        .register()
        .unwrap();
    let mut info = spa::param::audio::AudioInfoRaw::new();
    info.set_format(spa::param::audio::AudioFormat::S16LE);
    info.set_rate(RATE);
    info.set_channels(CHANNELS);
    let mut pos = [0; spa::param::audio::MAX_CHANNELS];
    pos[0] = 3;
    pos[1] = 4;
    info.set_position(pos);
    let bytes = spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &spa::pod::Value::Object(spa::pod::Object {
            type_: spa::utils::SpaTypes::ObjectParamFormat.as_raw(),
            id: spa::param::ParamType::EnumFormat.as_raw(),
            properties: info.into(),
        }),
    )
    .unwrap()
    .0
    .into_inner();
    let mut params = [spa::pod::Pod::from_bytes(&bytes).unwrap()];
    capture
        .connect(
            spa::utils::Direction::Input,
            None,
            pw::stream::StreamFlags::INACTIVE
                | pw::stream::StreamFlags::MAP_BUFFERS
                | pw::stream::StreamFlags::DONT_RECONNECT,
            &mut params,
        )
        .unwrap();
    receiver.backend.barrier(until()).unwrap();
    pump_for(&receiver.backend, Duration::from_millis(30));
    let snapshot = globals.borrow().clone();
    let node = |name: &str| -> u32 {
        let values: Vec<_> = snapshot
            .iter()
            .filter(|(_, p)| p.get("node.name").is_some_and(|v| v == name))
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(values.len(), 1, "node {name}: {snapshot:?}");
        values[0]
    };
    let output_node = node(NODE_NAME);
    let sink_node = node("droidloom-test-sink");
    let input_node = node("droidloom-test-capture");
    let port = |node: u32, direction: &str, channel: &str| -> u32 {
        let values: Vec<_> = snapshot
            .iter()
            .filter(|(_, p)| {
                p.get("node.id") == Some(&node.to_string())
                    && p.get("port.direction").is_some_and(|v| v == direction)
                    && p.get("audio.channel").is_some_and(|v| v == channel)
            })
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(
            values.len(),
            1,
            "port {node}/{direction}/{channel}: {snapshot:?}"
        );
        values[0]
    };
    let mut links = Vec::new();
    for channel in ["FL", "FR"] {
        for (source, dest) in [(output_node, sink_node), (sink_node, input_node)] {
            links.push(
                core.create_object::<pw::link::Link>(
                    "link-factory",
                    &properties! {
                        "link.output.node" => source.to_string(),
                        "link.output.port" => port(source,"out",channel).to_string(),
                        "link.input.node" => dest.to_string(),
                        "link.input.port" => port(dest,"in",channel).to_string(),
                        "object.linger" => "false",
                    },
                )
                .unwrap(),
            );
        }
    }
    receiver.backend.barrier(until()).unwrap();
    capture.set_active(true).unwrap();
    let first = pcm(4096, 1234, -4321);
    memory.write_all_at(&first, 0).unwrap();
    assert_eq!(
        protocol(
            &mut receiver,
            &producer,
            Op::Write,
            &mut sequence,
            4096,
            &[]
        )[4],
        4096
    );
    memory.write_all_at(&vec![0; first.len()], 0).unwrap();
    pump_for(&receiver.backend, Duration::from_millis(40));
    assert_eq!(
        receiver.backend.statistics().submitted_source_frames,
        0,
        "corked stream consumed data"
    );
    protocol(&mut receiver, &producer, Op::Start, &mut sequence, 0, &[]);
    let end = until();
    while !contains_bytes(&captured.borrow(), &first[..4096]) {
        receiver.backend.iterate(end, true).unwrap();
        assert!(capture_error.borrow().is_none());
    }
    protocol(&mut receiver, &producer, Op::Drain, &mut sequence, 0, &[]);
    assert_eq!(receiver.backend.statistics().submitted_source_frames, 4096);
    assert_eq!(receiver.backend.statistics().pending_frames, 0);
    let clock = receiver
        .backend
        .graph_clock(until())
        .unwrap()
        .expect("actual graph clock");
    assert!(clock.monotonic_ns > 0 && clock.rate_denom > 0);
    protocol(&mut receiver, &producer, Op::Pause, &mut sequence, 0, &[]);
    let before = receiver.backend.statistics().submitted_source_frames;
    let discarded = pcm(CAPACITY / FRAME_BYTES, 2222, -3333);
    memory.write_all_at(&discarded, 0).unwrap();
    assert_eq!(
        protocol(
            &mut receiver,
            &producer,
            Op::Write,
            &mut sequence,
            (CAPACITY / FRAME_BYTES) as u32,
            &[]
        )[4],
        (CAPACITY / FRAME_BYTES) as u32
    );
    memory.write_all_at(&first, 0).unwrap();
    assert_eq!(
        protocol(
            &mut receiver,
            &producer,
            Op::Write,
            &mut sequence,
            4096,
            &[]
        )[4],
        0,
        "bounded queue overaccepted"
    );
    pump_for(&receiver.backend, Duration::from_millis(40));
    assert_eq!(
        receiver.backend.statistics().submitted_source_frames,
        before,
        "paused stream consumed queue"
    );
    protocol(&mut receiver, &producer, Op::Flush, &mut sequence, 0, &[]);
    assert_eq!(
        receiver.backend.statistics().discarded_frames,
        (CAPACITY / FRAME_BYTES) as u64
    );
    assert_eq!(receiver.backend.statistics().pending_frames, 0);
    let second = pcm(2048, 6789, -9876);
    memory.write_all_at(&second, 0).unwrap();
    assert_eq!(
        protocol(
            &mut receiver,
            &producer,
            Op::Write,
            &mut sequence,
            2048,
            &[]
        )[4],
        2048
    );
    let end = until();
    while !contains_bytes(&captured.borrow(), &second[..4096]) {
        receiver.backend.iterate(end, true).unwrap();
    }
    protocol(&mut receiver, &producer, Op::Drain, &mut sequence, 0, &[]);
    assert_eq!(receiver.backend.statistics().submitted_source_frames, 6144);
    assert!(
        !contains_bytes(&captured.borrow(), &discarded[..4096]),
        "flushed queue leaked into capture"
    );
    println!(
        "REAL_DUA1_PIPEWIRE_SOFTWARE_GRAPH source_frames={} discarded_frames={} capture_bytes={} graph_ticks={} playback_authority=false",
        receiver.backend.statistics().submitted_source_frames,
        receiver.backend.statistics().discarded_frames,
        captured.borrow().len(),
        clock.ticks
    );
    daemon.child.kill().unwrap();
    daemon.child.wait().unwrap();
    assert!(
        receiver.poll_for_work().is_err(),
        "dead original backend peer accepted"
    );
    assert_eq!(receiver.phase(), crate::Phase::Failed);
    assert!(
        receiver.poll_for_work().is_err(),
        "failed transport revived"
    );
    assert!(
        receiver.backend.pump(until()).is_err(),
        "retired backend revived"
    );
    drop(links);
}
