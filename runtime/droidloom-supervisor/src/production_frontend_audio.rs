//! The original Main owns one output-only Audio HAL channel. The broker never
//! reads PCM or relays commands: two actual descriptors reach the fixed normal
//! host receiver after original process, namespace, image and publication proof.
use super::{
    Connection, EarlyBoardResources, Listener, Presenter, ProgramPeer, Seal, image_file,
    namespace_owner, observation, procfs, start_ticks, wire,
};
use droidloom_contracts::system_ext::AudioDeclaration;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::rc::Rc;
use std::time::{Duration, Instant};
use wire::{Node, check, cv};

const HOST_CONTEXT: &[u8] = b"u:system_r:droidloom_audio_output:s0";
const HAL_CONTEXT: &[u8] = b"u:r:hal_audio_default:s0";
// Fixed normal source system/core@545d2487... filesystem config, not a host UID.
const AUDIOSERVER: u32 = 1041;
const AUDIO_GROUP: u32 = 1005;
const APEX_NAME: &CStr = c"com.android.hardware.audio.droidloom";
const APEX_VERSION: &CStr = c"com.android.hardware.audio.droidloom@1";
const APEX_FILE: &[&CStr] = &[
    c"vendor",
    c"apex",
    c"com.android.hardware.audio.droidloom.apex",
];
const SERVICE: &[&CStr] = &[
    c"bin",
    c"hw",
    c"android.hardware.audio.service-aidl.droidloom",
];
const INIT: &[&CStr] = &[c"etc", c"droidloom.audio.service.rc"];

fn mapped_ids(uid_start: u32, gid_start: u32) -> io::Result<(u32, u32)> {
    Ok((
        uid_start
            .checked_add(AUDIOSERVER)
            .ok_or_else(|| wire::invalid("audio UID overflow"))?,
        gid_start
            .checked_add(AUDIO_GROUP)
            .ok_or_else(|| wire::invalid("audio GID overflow"))?,
    ))
}

struct ImageMember {
    file: File,
    seal: Seal,
}
impl ImageMember {
    fn acquire(
        root: &File,
        parts: &[&CStr],
        executable: bool,
        bytes: u64,
        sha: &str,
    ) -> io::Result<Self> {
        let file = image_file(root, parts, executable)?;
        let seal = Seal::of(&file)?;
        check(seal.integers[4] == bytes, "audio image member size differs")?;
        let mut parent = root.try_clone()?;
        for part in &parts[..parts.len() - 1] {
            parent = wire::openat(&parent, part, libc::O_PATH | libc::O_DIRECTORY)?;
        }
        let body = wire::openat(&parent, parts[parts.len() - 1], libc::O_RDONLY)?;
        check(
            Seal::of(&body)? == seal,
            "audio original source body differs",
        )?;
        let mut hash = Sha256::new();
        let mut offset = 0;
        let mut page = [0; 65536];
        loop {
            let count = body.read_at(&mut page, offset)?;
            if count == 0 {
                break;
            }
            offset = offset
                .checked_add(count as u64)
                .filter(|n| *n <= bytes)
                .ok_or_else(|| wire::invalid("audio source grew during complete readback"))?;
            hash.update(&page[..count]);
        }
        check(
            offset == bytes
                && format!("{:x}", hash.finalize()) == sha
                && Seal::of(&body)? == seal
                && Seal::of(&file)? == seal,
            "audio source whole SHA or held inode changed",
        )?;
        Ok(Self { file, seal })
    }
    fn revalidate(&self, root: &File, parts: &[&CStr], executable: bool) -> io::Result<()> {
        let named = image_file(root, parts, executable)?;
        check(
            Seal::of(&self.file)? == self.seal && Seal::of(&named)? == self.seal,
            "audio source lost its original immutable image identity",
        )
    }
}

// Android apexd may present the fixed active name as a directory or one
// ordinary link to the same package's source-owned version 1. No link supplied
// by a request, proc magic link, alternate package or absolute escape is used.
fn fixed_activation_link(alias: &File) -> io::Result<()> {
    let mut text = [0_u8; 256];
    let size = unsafe {
        libc::readlinkat(
            alias.as_raw_fd(),
            c"".as_ptr(),
            text.as_mut_ptr().cast(),
            text.len(),
        )
    };
    if size < 0 {
        return Err(io::Error::last_os_error());
    }
    let text = &text[..size as usize];
    check(
        text == b"com.android.hardware.audio.droidloom@1"
            || text == b"/apex/com.android.hardware.audio.droidloom@1",
        "audio APEX active link is not the fixed selected package and version",
    )
}
struct Activated {
    apex: File,
    apex_node: Node,
    alias: File,
    alias_seal: Seal,
    directory: File,
    directory_seal: Seal,
    is_link: bool,
}
impl Activated {
    fn acquire(root: &File) -> io::Result<Self> {
        let apex = wire::openat(root, c"apex", libc::O_PATH | libc::O_DIRECTORY)?;
        let alias = wire::openat(&apex, APEX_NAME, libc::O_PATH)?;
        let alias_seal = Seal::of(&alias)?;
        let mode = alias.metadata()?.mode() & libc::S_IFMT;
        check(
            mode == libc::S_IFDIR || mode == libc::S_IFLNK,
            "audio active APEX is neither a directory nor its fixed ordinary link",
        )?;
        let is_link = mode == libc::S_IFLNK;
        if is_link {
            fixed_activation_link(&alias)?;
        }
        let directory = wire::openat(
            &apex,
            if is_link { APEX_VERSION } else { APEX_NAME },
            libc::O_PATH | libc::O_DIRECTORY,
        )?;
        let value = Self {
            apex_node: Node::of(&apex)?,
            directory_seal: Seal::of(&directory)?,
            apex,
            alias,
            alias_seal,
            directory,
            is_link,
        };
        value.revalidate(root)?;
        Ok(value)
    }
    fn revalidate(&self, root: &File) -> io::Result<()> {
        let apex = wire::openat(root, c"apex", libc::O_PATH | libc::O_DIRECTORY)?;
        let alias = wire::openat(&apex, APEX_NAME, libc::O_PATH)?;
        check(
            Node::of(&apex)? == self.apex_node
                && Node::of(&self.apex)? == self.apex_node
                && Seal::of(&alias)? == self.alias_seal
                && Seal::of(&self.alias)? == self.alias_seal,
            "audio active APEX name was replaced",
        )?;
        if self.is_link {
            fixed_activation_link(&alias)?;
        }
        let directory = wire::openat(
            &apex,
            if self.is_link {
                APEX_VERSION
            } else {
                APEX_NAME
            },
            libc::O_PATH | libc::O_DIRECTORY,
        )?;
        let mut v: libc::statvfs = unsafe { std::mem::zeroed() };
        cv(unsafe { libc::fstatvfs(directory.as_raw_fd(), &mut v) })?;
        check(
            v.f_flag & libc::ST_RDONLY != 0
                && Seal::of(&directory)? == self.directory_seal
                && Seal::of(&self.directory)? == self.directory_seal,
            "audio activated payload is not its original readonly directory",
        )
    }
}

struct Hal {
    socket: OwnedFd,
    peer: wire::Peer,
    proc: File,
    proc_node: Node,
    start: u64,
    root: File,
    namespaces: [File; 3],
    executable: File,
    activated: Activated,
    service: ImageMember,
    init: ImageMember,
}
impl Hal {
    fn scope(
        board: &EarlyBoardResources,
        root: &File,
        peer: &wire::Peer,
        actual: &observation::Observation,
    ) -> io::Result<()> {
        let spec = board.selection().spec();
        let (uid, gid) = mapped_ids(spec.subordinate_uids.start, spec.subordinate_gids.start)?;
        let info = wire::pid_info(&peer.pidfd)?;
        wire::exact_ids(&info, uid, gid)?;
        check(
            peer.uid == uid && peer.gid == gid && info.ppid == board.host_pid() as u32,
            "audio HAL is not the original init's mapped audioserver/audio service",
        )?;
        check(
            actual.context == HAL_CONTEXT
                && Node::of(&actual.root)? == Node::of(root)?
                && Node::of(&actual.namespaces[0])? == Node::of(board.user_namespace())?
                && Node::of(&actual.namespaces[1])? == Node::of(board.pid_namespace())?
                && Node::of(&namespace_owner(&actual.namespaces[2])?)?
                    == Node::of(board.user_namespace())?,
            "audio HAL escaped the actual selected root or original Main namespaces",
        )?;
        board.revalidate()
    }
    fn acquire(
        socket: OwnedFd,
        board: &EarlyBoardResources,
        root: &File,
        selected: &AudioDeclaration,
        observer: &Rc<RefCell<observation::Observer>>,
    ) -> io::Result<Self> {
        let peer = wire::Peer::acquire(&socket, HAL_CONTEXT)?;
        check(
            wire::peer_apparmor(&socket)? == b"unconfined",
            "normal audio HAL did not inherit the fixed Android init AppArmor identity",
        )?;
        let proc_root = wire::trusted_directory("/proc")?;
        procfs(&proc_root)?;
        let name = CString::new(peer.pid.to_string()).unwrap();
        let proc = wire::openat(&proc_root, &name, libc::O_PATH | libc::O_DIRECTORY)?;
        procfs(&proc)?;
        let actual =
            observer
                .borrow_mut()
                .sample_audio(&proc, &peer.pidfd, board.user_namespace())?;
        Self::scope(board, root, &peer, &actual)?;
        let activated = Activated::acquire(&actual.root)?;
        let service = ImageMember::acquire(
            &activated.directory,
            SERVICE,
            true,
            selected.service_bytes,
            &selected.service_sha256,
        )?;
        let init = ImageMember::acquire(
            &activated.directory,
            INIT,
            false,
            selected.init_rc_bytes,
            &selected.init_rc_sha256,
        )?;
        check(
            Seal::of(&actual.executable)? == service.seal,
            "audio peer executable is not the actual selected APEX service",
        )?;
        let value = Self {
            start: start_ticks(&proc, peer.pid)?,
            proc_node: Node::of(&proc)?,
            socket,
            peer,
            proc,
            root: actual.root,
            namespaces: actual.namespaces,
            executable: actual.executable,
            activated,
            service,
            init,
        };
        value.revalidate(board, root, observer)?;
        Ok(value)
    }
    fn revalidate(
        &self,
        board: &EarlyBoardResources,
        root: &File,
        observer: &Rc<RefCell<observation::Observer>>,
    ) -> io::Result<()> {
        self.peer.revalidate(&self.socket)?;
        check(
            wire::peer_apparmor(&self.socket)? == b"unconfined",
            "original audio HAL AppArmor identity changed",
        )?;
        let actual = observer.borrow_mut().sample_audio(
            &self.proc,
            &self.peer.pidfd,
            board.user_namespace(),
        )?;
        Self::scope(board, root, &self.peer, &actual)?;
        check(
            Node::of(&self.proc)? == self.proc_node
                && start_ticks(&self.proc, self.peer.pid)? == self.start
                && Node::of(&actual.root)? == Node::of(&self.root)?
                && Seal::of(&self.executable)? == self.service.seal
                && Seal::of(&actual.executable)? == self.service.seal,
            "audio HAL changed its original process, image or root",
        )?;
        for (held, current) in self.namespaces.iter().zip(&actual.namespaces) {
            check(
                Node::of(held)? == Node::of(current)?,
                "audio HAL namespace changed",
            )?;
        }
        self.activated.revalidate(&actual.root)?;
        self.service
            .revalidate(&self.activated.directory, SERVICE, true)?;
        self.init
            .revalidate(&self.activated.directory, INIT, false)?;
        self.peer.revalidate(&self.socket)
    }
}

pub(super) struct AudioLane {
    control: Listener,
    endpoint: Listener,
    root: File,
    selected: AudioDeclaration,
    archive: ImageMember,
    host_release: crate::production_selection::PublishedServiceProgram,
    host_program: File,
    observer: Rc<RefCell<observation::Observer>>,
    host: Option<Presenter>,
    hal: Option<Hal>,
    original_host: Option<OwnedFd>,
    original_hal: Option<OwnedFd>,
    retired: bool,
}
impl AudioLane {
    pub(super) fn prepare(
        board: &EarlyBoardResources,
        root: &File,
        control: &File,
        android: &File,
        observer: &Rc<RefCell<observation::Observer>>,
    ) -> io::Result<Option<Self>> {
        // Option exists only to decode retained pre-audio history. A new
        // production owner cannot silently omit the selected audio lane.
        let selected = board.audio_declaration()?.ok_or_else(|| {
            wire::invalid("current normal production requires its selected audio declaration")
        })?;
        check(selected.valid(), "invalid normal audio declaration")?;
        let host_release = board
            .selection()
            .normal_audio_output()
            .map_err(io::Error::other)?;
        let host_program = host_release.held_file().try_clone()?;
        let archive = ImageMember::acquire(
            root,
            APEX_FILE,
            false,
            selected.apex_bytes,
            &selected.apex_sha256,
        )?;
        let (_, gid) = mapped_ids(
            board.selection().spec().subordinate_uids.start,
            board.selection().spec().subordinate_gids.start,
        )?;
        let value = Self {
            control: Listener::bind(
                control.try_clone()?,
                c"audio.sock",
                0,
                0o666,
                libc::SOCK_SEQPACKET,
            )?,
            endpoint: Listener::bind(
                android.try_clone()?,
                c"audio",
                gid,
                0o620,
                libc::SOCK_SEQPACKET,
            )?,
            root: root.try_clone()?,
            selected,
            archive,
            host_release,
            host_program,
            observer: Rc::clone(observer),
            host: None,
            hal: None,
            original_host: None,
            original_hal: None,
            retired: false,
        };
        value.revalidate(board)?;
        Ok(Some(value))
    }
    pub(super) fn revalidate(&self, board: &EarlyBoardResources) -> io::Result<()> {
        check(
            !self.retired && board.audio_declaration()?.as_ref() == Some(&self.selected),
            "audio lane differs from the original normal cohort",
        )?;
        self.observer.borrow().clean()?;
        self.host_release.revalidate_metadata()?;
        self.archive.revalidate(&self.root, APEX_FILE, false)?;
        self.control.revalidate()?;
        self.endpoint.revalidate()
    }
    fn validate_peers(&self, board: &EarlyBoardResources) -> io::Result<()> {
        self.revalidate(board)?;
        if let Some(hal) = &self.hal {
            hal.revalidate(board, &self.root, &self.observer)?;
        }
        if let Some(host) = &self.host {
            check(
                wire::peer_apparmor(&host.connection.socket)?
                    == b"droidloom-audio-output (enforce)",
                "normal audio host lost its dedicated enforcing AppArmor profile",
            )?;
            let actual = host
                .connection
                .peer
                .revalidate(&host.connection.socket, &self.host_program)?;
            host.connection.peer.presenter(board, &actual)?;
            if host.bound {
                wire::control_live(&host.connection.socket)?;
            }
        }
        Ok(())
    }
    fn revoke(&mut self) {
        if let Some(hal) = self.hal.take() {
            wire::shutdown(&hal.socket);
        }
        if let Some(host) = self.host.take() {
            wire::shutdown(&host.connection.socket);
        }
    }
    fn retain_original(slot: &mut Option<OwnedFd>, actual: &OwnedFd) -> io::Result<()> {
        if let Some(original) = slot {
            wire::live(original)?;
            check(
                Node::of(original)? == Node::of(actual)?,
                "audio epoch cannot replace its original live process",
            )?;
        } else {
            *slot = Some(actual.try_clone()?);
        }
        Ok(())
    }
    pub(super) fn progress(&mut self, board: &EarlyBoardResources) -> io::Result<()> {
        self.revalidate(board)?;
        if let Err(error) = self.validate_peers(board) {
            // Closing both views retires a lost transport; no PCM is received,
            // acknowledged or replayed by this broker. The fixed host receiver
            // can ask for another epoch only after its successful STANDBY.
            self.revoke();
            eprintln!("audio frontend transport retired: {error}");
        }
        if let Some(socket) = self.control.accept()? {
            let accepted = (|| {
                check(
                    self.host.is_none(),
                    "one original audio host lease is already active",
                )?;
                let peer = ProgramPeer::acquire(
                    &socket,
                    &self.host_program,
                    HOST_CONTEXT,
                    libc::SOCK_SEQPACKET,
                    &self.observer,
                    None,
                )?;
                let actual = peer.revalidate(&socket, &self.host_program)?;
                peer.presenter(board, &actual)?;
                Self::retain_original(&mut self.original_host, &peer.peer.pidfd)?;
                Ok::<_, io::Error>(Presenter {
                    connection: Connection { socket, peer },
                    nonce: None,
                    grant_sent: false,
                    bound: false,
                    deadline: Instant::now() + Duration::from_secs(5),
                })
            })();
            match accepted {
                Ok(host) => self.host = Some(host),
                Err(error) => eprintln!("audio host peer rejected: {error}"),
            }
        }
        if let Some(socket) = self.endpoint.accept()? {
            let accepted = (|| {
                check(
                    self.hal.is_none(),
                    "one original audio HAL lease is already active",
                )?;
                let hal = Hal::acquire(socket, board, &self.root, &self.selected, &self.observer)?;
                Self::retain_original(&mut self.original_hal, &hal.peer.pidfd)?;
                Ok::<_, io::Error>(hal)
            })();
            match accepted {
                Ok(hal) => self.hal = Some(hal),
                Err(error) => eprintln!("audio HAL peer rejected: {error}"),
            }
        }
        if let Err(error) = self.exchange(board) {
            self.revoke();
            eprintln!("audio frontend handshake retired: {error}");
        }
        self.revalidate(board)
    }
    fn exchange(&mut self, board: &EarlyBoardResources) -> io::Result<()> {
        self.validate_peers(board)?;
        let Some(host) = self.host.as_mut() else {
            return Ok(());
        };
        if !host.bound {
            if (host.nonce.is_none() || host.grant_sent) && Instant::now() >= host.deadline {
                return Err(wire::invalid("audio grant handshake deadline expired"));
            }
            if let Some(record) = wire::receive(&host.connection.socket)? {
                if let Some(nonce) = host.nonce {
                    check(
                        host.grant_sent,
                        "audio ACK before original descriptor grant",
                    )?;
                    wire::reply(&record, wire::ACK, nonce)?;
                    host.bound = true;
                } else {
                    check(
                        record.kind == wire::HELLO,
                        "audio registration must start with Hello",
                    )?;
                    host.nonce = Some(record.nonce);
                }
            }
        }
        if let (Some(nonce), Some(hal)) = (host.nonce, self.hal.as_ref()) {
            if !host.grant_sent {
                let actual = host
                    .connection
                    .peer
                    .revalidate(&host.connection.socket, &self.host_program)?;
                host.connection.peer.presenter(board, &actual)?;
                hal.revalidate(board, &self.root, &self.observer)?;
                let record = wire::Record {
                    kind: wire::GRANT,
                    nonce,
                    pid: hal.peer.pid,
                    uid: hal.peer.uid,
                    gid: hal.peer.gid,
                    fds: vec![hal.socket.try_clone()?, hal.peer.pidfd.try_clone()?],
                };
                match wire::send(&host.connection.socket, &record) {
                    Ok(()) => {
                        host.grant_sent = true;
                        host.deadline = Instant::now() + Duration::from_secs(5);
                        hal.revalidate(board, &self.root, &self.observer)?;
                        board.revalidate()?;
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }
    pub(super) fn retire(&mut self) -> io::Result<()> {
        if self.retired {
            return Ok(());
        }
        self.revoke();
        self.observer.borrow_mut().retire()?;
        self.control.unlink()?;
        self.endpoint.unlink()?;
        self.retired = true;
        Ok(())
    }
}
impl Drop for AudioLane {
    fn drop(&mut self) {
        if let Err(error) = self.retire() {
            eprintln!("audio frontend retirement failed: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn audio_namespace_identity_has_distinct_fixed_uid_and_gid() {
        assert_eq!(mapped_ids(100_000, 200_000).unwrap(), (101_041, 201_005));
        assert!(mapped_ids(u32::MAX - 1040, 0).is_err());
        assert!(mapped_ids(0, u32::MAX - 1004).is_err());
        assert_eq!(
            mapped_ids(u32::MAX - 1041, u32::MAX - 1005).unwrap(),
            (u32::MAX, u32::MAX)
        );
    }
    #[test]
    fn audio_epoch_retains_one_actual_live_pidfd_and_rejects_a_new_process() {
        use std::os::fd::FromRawFd;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0_u32) };
        assert!(raw >= 0);
        let this = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        let mut retained = None;
        AudioLane::retain_original(&mut retained, &this).unwrap();
        AudioLane::retain_original(&mut retained, &this).unwrap();
        // A distinct kernel object's identity is rejected, not a PID number in JSON.
        let fd = File::open("/dev/null").unwrap();
        assert!(AudioLane::retain_original(&mut retained, &fd.into()).is_err());
    }
    #[test]
    fn active_apex_link_has_no_general_path_or_version_choice() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let parent = File::open(root.path()).unwrap();
        for (i, target, wanted) in [
            (0, "com.android.hardware.audio.droidloom@1", true),
            (1, "/apex/com.android.hardware.audio.droidloom@1", true),
            (2, "../com.android.hardware.audio.droidloom@1", false),
            (3, "com.android.hardware.audio.droidloom@2", false),
            (4, "/proc/self/fd/1", false),
            (5, "com.android.hardware.audio.other@1", false),
        ] {
            let name = CString::new(format!("link{i}")).unwrap();
            symlink(target, root.path().join(name.to_str().unwrap())).unwrap();
            let alias = wire::openat(&parent, &name, libc::O_PATH).unwrap();
            assert_eq!(fixed_activation_link(&alias).is_ok(), wanted);
        }
    }
}
