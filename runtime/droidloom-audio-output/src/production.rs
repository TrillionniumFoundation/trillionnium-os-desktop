//! Normal desktop audio consumer. Only the original broker grants an AHAL FD.
//! A clean STANDBY retires one epoch; no failed/unknown PCM command is replayed.
#[path = "../../droidloom-supervisor/src/production_frontend_protocol.rs"]
#[allow(dead_code)]
mod wire;
use crate::pipewire_backend::PipeWireOutput;
use crate::{OutputConnection, Progress};
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};
use wire::{Node, check, cv};

const CONTEXT: &[u8] = b"u:system_r:droidloom_audio_output:s0";
const AA: &[u8] = b"droidloom-audio-output (enforce)";
const HAL_CONTEXT: &[u8] = b"u:r:hal_audio_default:s0";
const CONTROL: &CStr = c"audio.sock";
const CONFIG_ROOT: &str = "/usr/share/droidloom/audio";
const CONFIG_NAME: &CStr = c"droidloom-audio-client.conf";
const CONFIG: &[u8] = include_bytes!("pipewire_backend/client.conf");
const CONNECT_LIMIT: Duration = Duration::from_secs(240);
const HANDSHAKE_LIMIT: Duration = Duration::from_secs(5);
const POLL_MILLIS: i32 = 100;

#[derive(Clone, PartialEq, Eq)]
struct Seal {
    node: Node,
    values: [u64; 5],
    times: [i64; 4],
}
impl Seal {
    fn of(file: &File) -> io::Result<Self> {
        let m = file.metadata()?;
        Ok(Self {
            node: Node(m.dev(), m.ino()),
            values: [
                m.mode() as u64,
                m.uid() as u64,
                m.gid() as u64,
                m.nlink(),
                m.len(),
            ],
            times: [m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()],
        })
    }
}
fn context(bytes: &[u8], wanted: &[u8]) -> bool {
    bytes
        .strip_suffix(&[0])
        .unwrap_or(bytes)
        .strip_suffix(b"\n")
        .unwrap_or(bytes.strip_suffix(&[0]).unwrap_or(bytes))
        == wanted
}
fn self_role() -> io::Result<()> {
    check(
        context(&fs::read("/proc/self/attr/selinux/current")?, CONTEXT),
        "normal audio needs its actual dedicated SELinux role",
    )?;
    check(
        context(&fs::read("/proc/self/attr/apparmor/current")?, AA),
        "normal audio needs its actual enforcing AppArmor profile",
    )?;
    let mut u = [0u32; 3];
    let mut g = [0u32; 3];
    cv(unsafe { libc::getresuid(&mut u[0], &mut u[1], &mut u[2]) })?;
    cv(unsafe { libc::getresgid(&mut g[0], &mut g[1], &mut g[2]) })?;
    check(
        u[0] != 0
            && u == [u[0]; 3]
            && g == [g[0]; 3]
            && unsafe { libc::setfsuid(u32::MAX) } as u32 == u[0]
            && unsafe { libc::setfsgid(u32::MAX) } as u32 == g[0],
        "normal audio must retain the ordinary desktop credentials",
    )?;
    let header = [0x20080522u32, 0];
    let mut caps = [0u32; 6];
    let rc = unsafe { libc::syscall(libc::SYS_capget, header.as_ptr(), caps.as_mut_ptr()) };
    check(
        rc == 0 && caps == [0; 6],
        "normal audio must have no process capabilities",
    )?;
    check(
        std::env::var_os("LD_PRELOAD").is_none()
            && std::env::var_os("LD_AUDIT").is_none()
            && std::env::var_os("LD_LIBRARY_PATH").is_none(),
        "normal audio cannot accept loader injection",
    )
}
struct Configuration {
    directory: File,
    directory_seal: Seal,
    file: File,
    seal: Seal,
}
impl Configuration {
    fn acquire() -> io::Result<Self> {
        let directory = wire::trusted_directory(CONFIG_ROOT)?;
        check(
            directory.metadata()?.mode() & 0o7777 == 0o755,
            "normal audio configuration directory mode differs",
        )?;
        let file = wire::openat(&directory, CONFIG_NAME, libc::O_RDONLY)?;
        let seal = Seal::of(&file)?;
        let m = file.metadata()?;
        check(
            m.is_file()
                && m.uid() == 0
                && m.gid() == 0
                && m.mode() & 0o7777 == 0o444
                && m.nlink() == 1
                && m.len() == CONFIG.len() as u64,
            "normal audio configuration is not the fixed package member",
        )?;
        let mut body = Vec::new();
        (&file)
            .take(CONFIG.len() as u64 + 1)
            .read_to_end(&mut body)?;
        check(
            body == CONFIG && Seal::of(&file)? == seal,
            "normal audio configuration bytes changed",
        )?;
        let mut names = fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))?
            .map(|x| x.map(|x| x.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        names.sort();
        check(
            names == [std::ffi::OsString::from(CONFIG_NAME.to_str().unwrap())],
            "normal audio configuration has extra members or drop-ins",
        )?;
        let v = Self {
            directory_seal: Seal::of(&directory)?,
            directory,
            file,
            seal,
        };
        v.revalidate()?;
        Ok(v)
    }
    fn revalidate(&self) -> io::Result<()> {
        check(
            Seal::of(&self.directory)? == self.directory_seal
                && Seal::of(&wire::trusted_directory(CONFIG_ROOT)?)? == self.directory_seal
                && Seal::of(&self.file)? == self.seal
                && Seal::of(&wire::openat(&self.directory, CONFIG_NAME, libc::O_RDONLY)?)?
                    == self.seal,
            "normal audio configuration source was replaced",
        )
    }
}
fn configure_environment() -> io::Result<()> {
    // run() is entered on the fresh single-threaded program before pw::init.
    check(
        fs::read_dir("/proc/self/task")?.count() == 1,
        "audio configuration must precede any worker threads",
    )?;
    let names = std::env::vars_os().map(|(k, _)| k).collect::<Vec<_>>();
    for name in names {
        let text = name.to_string_lossy();
        if text.starts_with("PIPEWIRE_") || text.starts_with("SPA_") {
            unsafe {
                std::env::remove_var(&name);
            }
        }
    }
    unsafe {
        std::env::set_var("PIPEWIRE_CONFIG_DIR", CONFIG_ROOT);
    }
    Ok(())
}
fn socket_connect(parent: &File, name: &CStr, kind: i32) -> io::Result<OwnedFd> {
    let fd = wire::socket_as(kind)?;
    let path = format!(
        "/proc/self/fd/{}/{}",
        parent.as_raw_fd(),
        name.to_str().unwrap()
    );
    let (address, size) = wire::address(&path)?;
    cv(unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            size,
        )
    })?;
    Ok(fd)
}
fn pause_for(channel: &OwnedFd, pidfd: &OwnedFd) -> io::Result<()> {
    let mut fds = [
        libc::pollfd {
            fd: channel.as_raw_fd(),
            events: libc::POLLIN | libc::POLLRDHUP,
            revents: 0,
        },
        libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, POLL_MILLIS) };
    if n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
        return Err(io::Error::last_os_error());
    }
    wire::live(pidfd)
}
struct MainWitness {
    pidfd: OwnedFd,
    node: Node,
    parent_node: Node,
}
impl MainWitness {
    fn from(r: &Registration) -> io::Result<Self> {
        Ok(Self {
            pidfd: r.owner.pidfd.try_clone()?,
            node: Node::of(&r.owner.pidfd)?,
            parent_node: Node::of(&r.parent)?,
        })
    }
    fn require(&self, r: &Registration) -> io::Result<()> {
        wire::live(&self.pidfd)?;
        check(
            Node::of(&r.owner.pidfd)? == self.node && Node::of(&r.parent)? == self.parent_node,
            "audio cannot rebind to another Main or listener generation",
        )
    }
}
struct Registration {
    channel: OwnedFd,
    owner: wire::Peer,
    parent: File,
    parent_node: Node,
    node: File,
    seal: Seal,
    endpoint: OwnedFd,
    hal: OwnedFd,
    hal_node: Node,
    pid: u32,
    uid: u32,
    gid: u32,
}
impl Registration {
    fn connect(original: Option<&MainWitness>) -> io::Result<Self> {
        self_role()?;
        let end = Instant::now() + CONNECT_LIMIT;
        let (channel, parent, node, seal) = loop {
            if let Some(o) = original {
                wire::live(&o.pidfd)?;
            }
            check(
                Instant::now() < end,
                "normal audio owner did not become available",
            )?;
            let attempt = (|| {
                let parent = wire::trusted_directory(wire::CONTROL_PARENT)?;
                check(
                    parent.metadata()?.mode() & 0o7777 == 0o711,
                    "audio owner directory mode differs",
                )?;
                let node = wire::socket_node(&parent, CONTROL, 0, 0, 0o666)?;
                let seal = Seal::of(&node)?;
                let channel = socket_connect(&parent, CONTROL, libc::SOCK_SEQPACKET)?;
                check(
                    Seal::of(&wire::socket_node(&parent, CONTROL, 0, 0, 0o666)?)? == seal,
                    "audio listener changed while connecting",
                )?;
                Ok::<_, io::Error>((channel, parent, node, seal))
            })();
            match attempt {
                Ok(v) => break v,
                Err(e)
                    if original.is_none()
                        && matches!(
                            e.kind(),
                            io::ErrorKind::NotFound
                                | io::ErrorKind::ConnectionRefused
                                | io::ErrorKind::WouldBlock
                        ) =>
                {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Err(e) => return Err(e),
            }
        };
        let owner = wire::Peer::acquire(&channel, wire::BROKER_CONTEXT)?;
        check(
            wire::peer_apparmor(&channel)? == b"droidloom-production-broker (enforce)",
            "normal audio owner lacks the selected enforcing broker profile",
        )?;
        check(
            owner.uid == 0 && owner.gid == 0,
            "normal audio owner is not root broker",
        )?;
        wire::exact_ids(&wire::pid_info(&owner.pidfd)?, 0, 0)?;
        if let Some(o) = original {
            wire::live(&o.pidfd)?;
            check(
                Node::of(&owner.pidfd)? == o.node && Node::of(&parent)? == o.parent_node,
                "audio listener belongs to a different original Main",
            )?;
        }
        let nonce = wire::fresh_nonce()?;
        let hello = wire::Record::control(wire::HELLO, nonce);
        let end = Instant::now() + HANDSHAKE_LIMIT;
        loop {
            owner.revalidate(&channel)?;
            match wire::send(&channel, &hello) {
                Ok(()) => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    wire::wait(&channel, libc::POLLOUT, end)?
                }
                Err(e) => return Err(e),
            }
        }
        // Waiting for a future Android stream has no pending effect. The
        // original broker and listener remain held; there is no periodic
        // reacquisition of authority or renewed deadline for a command.
        let mut grant = loop {
            owner.revalidate(&channel)?;
            wire::exact_ids(&wire::pid_info(&owner.pidfd)?, 0, 0)?;
            check(
                Seal::of(&wire::socket_node(&parent, CONTROL, 0, 0, 0o666)?)? == seal,
                "audio listener changed while waiting for AHAL",
            )?;
            if let Some(g) = wire::receive(&channel)? {
                break g;
            }
            pause_for(&channel, &owner.pidfd)?;
        };
        wire::reply(&grant, wire::GRANT, nonce)?;
        let hal = grant.fds.pop().unwrap();
        let endpoint = grant.fds.pop().unwrap();
        let r = Self {
            parent_node: Node::of(&parent)?,
            hal_node: Node::of(&hal)?,
            channel,
            owner,
            parent,
            node,
            seal,
            endpoint,
            hal,
            pid: grant.pid,
            uid: grant.uid,
            gid: grant.gid,
        };
        r.check()?;
        if let Some(o) = original {
            o.require(&r)?;
        }
        let ack = wire::Record::control(wire::ACK, nonce);
        let end = Instant::now() + HANDSHAKE_LIMIT;
        loop {
            r.check()?;
            match wire::send(&r.channel, &ack) {
                Ok(()) => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    wire::wait(&r.channel, libc::POLLOUT, end)?
                }
                Err(e) => return Err(e),
            }
        }
        Ok(r)
    }
    fn check_owner(&self) -> io::Result<()> {
        self_role()?;
        self.owner.revalidate(&self.channel)?;
        check(
            wire::peer_apparmor(&self.channel)? == b"droidloom-production-broker (enforce)",
            "original audio owner AppArmor identity changed",
        )?;
        wire::exact_ids(&wire::pid_info(&self.owner.pidfd)?, 0, 0)?;
        check(
            Node::of(&self.parent)? == self.parent_node
                && Node::of(&wire::trusted_directory(wire::CONTROL_PARENT)?)? == self.parent_node
                && Seal::of(&self.node)? == self.seal
                && Seal::of(&wire::socket_node(&self.parent, CONTROL, 0, 0, 0o666)?)? == self.seal,
            "original audio owner listener changed",
        )?;
        wire::control_live(&self.channel)
    }
    fn check(&self) -> io::Result<()> {
        self.check_owner()?;
        wire::socket_shape(&self.endpoint, false)?;
        wire::endpoint_live(&self.endpoint)?;
        let peer = wire::credentials(&self.endpoint)?;
        let info = wire::pid_info(&self.hal)?;
        wire::exact_ids(&info, self.uid, self.gid)?;
        check(
            info.pid == self.pid
                && self.pid > 1
                && (peer.pid as u32, peer.uid, peer.gid) == (self.pid, self.uid, self.gid)
                && Node::of(&self.hal)? == self.hal_node
                && Node::of(&wire::peer_pidfd(&self.endpoint)?)? == self.hal_node
                && wire::peer_security(&self.endpoint)? == HAL_CONTEXT
                && wire::peer_apparmor(&self.endpoint)? == b"unconfined",
            "granted PCM descriptors do not identify the original admitted AHAL",
        )?;
        self.owner.revalidate(&self.channel)
    }
}
impl Drop for Registration {
    fn drop(&mut self) {
        wire::shutdown(&self.endpoint);
        wire::shutdown(&self.channel);
    }
}
struct PipeWireRoute {
    parent: File,
    parent_node: Node,
    node: File,
    seal: Seal,
    socket: OwnedFd,
    peer: wire::Peer,
    uid: u32,
    gid: u32,
}
impl PipeWireRoute {
    fn connect() -> io::Result<Self> {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        check(uid != 0, "normal audio PipeWire route needs ordinary uid")?;
        let users = wire::trusted_directory("/run/user")?;
        let name = CString::new(uid.to_string()).unwrap();
        let parent = wire::openat(&users, &name, libc::O_PATH | libc::O_DIRECTORY)?;
        let m = parent.metadata()?;
        check(
            m.uid() == uid && m.gid() == gid && m.mode() == libc::S_IFDIR | 0o700,
            "normal PipeWire runtime directory is not the protected user root",
        )?;
        let node = wire::openat(&parent, c"pipewire-0", libc::O_PATH)?;
        let m = node.metadata()?;
        check(
            m.mode() & libc::S_IFMT == libc::S_IFSOCK
                && m.uid() == uid
                && m.gid() == gid
                && m.nlink() == 1
                && matches!(m.mode() & 0o7777, 0o600 | 0o660),
            "normal PipeWire socket ownership or fixed mode differs",
        )?;
        let seal = Seal::of(&node)?;
        let socket = socket_connect(&parent, c"pipewire-0", libc::SOCK_STREAM)?;
        let context = wire::peer_security(&socket)?;
        check(
            [
                b"u:system_r:p4_linux_audio_t:s0".as_slice(),
                b"u:system_r:p4_linux_user_manager_t:s0".as_slice(),
            ]
            .contains(&context.as_slice()),
            "normal PipeWire endpoint lacks its selected service role",
        )?;
        let peer = wire::Peer::acquire_as(&socket, &context, libc::SOCK_STREAM)?;
        check(
            peer.uid == uid && peer.gid == gid,
            "PipeWire endpoint belongs to another user",
        )?;
        let v = Self {
            parent_node: Node::of(&parent)?,
            parent,
            node,
            seal,
            socket,
            peer,
            uid,
            gid,
        };
        v.revalidate()?;
        Ok(v)
    }
    fn revalidate(&self) -> io::Result<()> {
        self.peer.revalidate(&self.socket)?;
        wire::exact_ids(&wire::pid_info(&self.peer.pidfd)?, self.uid, self.gid)?;
        let users = wire::trusted_directory("/run/user")?;
        let named = wire::openat(
            &users,
            &CString::new(self.uid.to_string()).unwrap(),
            libc::O_PATH | libc::O_DIRECTORY,
        )?;
        check(
            Node::of(&self.parent)? == self.parent_node
                && Node::of(&named)? == self.parent_node
                && named.metadata()?.mode() == libc::S_IFDIR | 0o700
                && named.metadata()?.uid() == self.uid
                && named.metadata()?.gid() == self.gid
                && Seal::of(&self.node)? == self.seal
                && Seal::of(&wire::openat(&self.parent, c"pipewire-0", libc::O_PATH)?)?
                    == self.seal,
            "original PipeWire route was replaced",
        )?;
        Ok(())
    }
}

/// Fixed no-argument normal service; callers cannot supply a socket or identity.
pub fn run() -> io::Result<()> {
    self_role()?;
    let configuration = Configuration::acquire()?;
    configure_environment()?;
    let mut original: Option<MainWitness> = None;
    let mut original_pipewire: Option<(OwnedFd, Node)> = None;
    loop {
        configuration.revalidate()?;
        let registration = Registration::connect(original.as_ref())?;
        if original.is_none() {
            original = Some(MainWitness::from(&registration)?);
        }
        let route = PipeWireRoute::connect()?;
        if let Some((pidfd, node)) = &original_pipewire {
            wire::live(pidfd)?;
            check(
                Node::of(&route.peer.pidfd)? == *node,
                "PipeWire owner changed between clean epochs",
            )?;
        } else {
            original_pipewire = Some((route.peer.pidfd.try_clone()?, Node::of(&route.peer.pidfd)?));
        }
        let backend = PipeWireOutput::from_admitted_fd(route.socket.try_clone()?)?;
        let mut connection =
            OutputConnection::from_admitted_socket(registration.endpoint.try_clone()?, backend)?;
        loop {
            registration.check()?;
            route.revalidate()?;
            configuration.revalidate()?;
            // Only this idle poll is renewed. A received command still uses
            // the transport's one non-renewable 1500 ms budget.
            let state = connection.poll_for_work()?;
            if state == Progress::Retired {
                wire::live(&registration.owner.pidfd)?;
                original.as_ref().unwrap().require(&registration)?;
                break;
            }
            registration.check()?;
            route.revalidate()?;
        }
        // A successful STANDBY has already cancelled the original queue and
        // sent its exact ACK. Drop all stream/route FDs before requesting a new
        // separately authenticated AHAL epoch; errors never reach this loop.
        drop(connection);
        drop(route);
        drop(registration);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normal_audio_does_not_accept_unconfined_caller_or_root_identity() {
        assert!(self_role().is_err());
    }
    #[test]
    fn exact_lsm_labels_reject_extra_records_and_internal_nuls() {
        assert!(context(CONTEXT, CONTEXT));
        assert!(context(&[CONTEXT, b"\0"].concat(), CONTEXT));
        assert!(!context(&[CONTEXT, b"\0extra"].concat(), CONTEXT));
        assert!(!context(&[CONTEXT, b"\nother"].concat(), CONTEXT));
        assert!(!context(b"unconfined", AA));
    }
}
