//! A no-exec, fixed high-category metadata child of the original factory.
//! The factory and broker relay only this child's own client socket and PIDFD.
//! The four application O_PATH descriptions arrive directly from the admitted
//! Working peer, remain in fixed slots, and are never relayed or read as data.
use super::factory_query::FactoryAuthority;
use super::{ApplicationError, Result, external, protocol, query_io, reject, require};
use crate::main_custody::MainNodeIdentity;
use crate::native_leaf_baseline_data::{IdMapRange, id_map, mapped};
use crate::native_leaf_directory_metadata::{
    Begin, Birth, ChildFrame, DIRECTORY_FDS, DirectoryMetadata, Observed, ServerFrame,
};
use crate::native_leaf_directory_metadata_transport as transport;
use std::fs::File;
use std::io::{self, Read};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::time::Instant;

static UNRETIRED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
const NSFS: libc::c_long = 0x6e736673;
static EMPTY_PATH: [u8; 1] = [0];
const STAT_MASK: u32 = libc::STATX_TYPE
    | libc::STATX_MODE
    | libc::STATX_UID
    | libc::STATX_GID
    | libc::STATX_INO
    | libc::STATX_MNT_ID;
unsafe extern "C" {
    fn droidloom_factory_context() -> libc::c_int;
    fn droidloom_factory_leaf_metadata_bootstrap(
        parent: i32,
        channel: i32,
        client_pidfd: i32,
        deadline: u64,
        filter: *const libc::sock_fprog,
    ) -> libc::c_int;
}
pub(crate) fn retirement_failed() -> bool {
    UNRETIRED.load(std::sync::atomic::Ordering::Acquire)
}
pub(super) fn retirement_unknown() {
    UNRETIRED.store(true, std::sync::atomic::Ordering::Release);
}
fn limited(path: &str) -> Result<Vec<u8>> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let mut st: libc::statfs = unsafe { mem::zeroed() };
    if unsafe { libc::fstatfs(f.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    require(
        st.f_type == libc::PROC_SUPER_MAGIC && f.metadata()?.is_file(),
        "metadata factory field is not procfs",
    )?;
    let mut bytes = Vec::new();
    f.take(16385).read_to_end(&mut bytes)?;
    require(bytes.len() <= 16384, "metadata factory field exceeds bound")?;
    Ok(bytes)
}
fn factory_context() -> Result<()> {
    if retirement_failed() {
        return Err(ApplicationError::RetirementUnproven);
    }
    require(
        unsafe { droidloom_factory_context() } == 0
            && unsafe { libc::getpid() } as i64 == unsafe { libc::syscall(libc::SYS_gettid) },
        "directory metadata requires the original factory main thread",
    )?;
    super::calendar_factory::context(false)?;
    let text = String::from_utf8(limited("/proc/self/status")?).map_err(external)?;
    let threads: Vec<_> = text
        .lines()
        .filter_map(|l| l.strip_prefix("Threads:"))
        .collect();
    require(
        threads.len() == 1 && threads[0].trim() == "1",
        "metadata factory is not single threaded",
    )?;
    super::worker::require_wait_semantics()
}
fn identity(file: &File) -> Result<MainNodeIdentity> {
    Ok(MainNodeIdentity::of(&file.metadata()?))
}
fn host_namespace() -> Result<File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC)
        .open("/proc/self/ns/user")?;
    let mut st: libc::statfs = unsafe { mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    require(
        st.f_type == NSFS,
        "metadata factory user namespace is not nsfs",
    )?;
    Ok(file)
}
fn actual_maps(
    authority: &FactoryAuthority<'_>,
    begin: &Begin,
) -> Result<(Vec<IdMapRange>, Vec<IdMapRange>)> {
    authority.check()?;
    let init = query_io::pidfd_info(authority.init)?;
    require(
        init.pid == begin.main().init.host_pid
            && identity(authority.init)? == begin.main().init.pidfd,
        "metadata Main does not name the original held init generation",
    )?;
    let uid = id_map(
        &String::from_utf8(limited(&format!("/proc/{}/uid_map", init.pid))?).map_err(external)?,
    )?;
    let gid = id_map(
        &String::from_utf8(limited(&format!("/proc/{}/gid_map", init.pid))?).map_err(external)?,
    )?;
    require(
        uid == begin.uid_map()
            && gid == begin.gid_map()
            && mapped(&uid, 0)? == authority.root_uid
            && mapped(&gid, 0)? == authority.root_gid,
        "metadata comparison ID maps differ from actual original init maps",
    )?;
    require(
        identity(authority.user_namespace)? == begin.main().persistent_data.user_namespace,
        "metadata Main original user namespace differs",
    )?;
    authority.check()?;
    Ok((uid, gid))
}
fn peer(pidfd: &File, expected: u32) -> Result<()> {
    query_io::alive(pidfd)?;
    let i = query_io::pidfd_info(pidfd)?;
    require(
        i.pid == expected
            && [
                i.ruid, i.rgid, i.euid, i.egid, i.suid, i.sgid, i.fsuid, i.fsgid,
            ] == [0; 8],
        "metadata actual client PIDFD/root credentials differ",
    )?;
    query_io::alive(pidfd)
}

/// Exactly one real child. Every error retains PIDFD custody until an actual
/// terminal wait; an unknown retirement permanently rejects this factory.
struct Helper {
    child: query_io::Child,
    socket: File,
    end: Instant,
}
impl Helper {
    fn pidfd(&self) -> Result<&File> {
        self.child
            .pidfd
            .as_ref()
            .ok_or(ApplicationError::RetirementUnproven)
    }
    fn fail(&mut self) -> Result<()> {
        if self.child.observe()? {
            return Ok(());
        }
        let fd = self.pidfd()?.as_raw_fd();
        if unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd,
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            )
        } != 0
            && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
        {
            return Err(ApplicationError::RetirementUnproven);
        }
        while !self.child.observe()? {
            if Instant::now() >= self.end {
                return Err(ApplicationError::RetirementUnproven);
            }
            let mut p = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe {
                libc::poll(
                    &mut p,
                    1,
                    self.end
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .clamp(1, 10) as i32,
                )
            } < 0
                && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
            {
                return Err(ApplicationError::RetirementUnproven);
            }
        }
        Ok(())
    }
    fn finish(&mut self) -> Result<(i32, i32)> {
        self.child.finish(self.end)?;
        let result = self
            .child
            .terminal
            .ok_or(ApplicationError::RetirementUnproven)?;
        require(
            result == (libc::CLD_EXITED, 0),
            "metadata original helper did not really exit zero",
        )?;
        Ok(result)
    }
    fn failed(&mut self) -> Result<()> {
        if self.fail().is_err() {
            UNRETIRED.store(true, std::sync::atomic::Ordering::Release);
            if let Some(fd) = self.child.pidfd.take() {
                mem::forget(fd);
            }
            return Err(ApplicationError::RetirementUnproven);
        }
        Ok(())
    }
}
impl Drop for Helper {
    fn drop(&mut self) {
        if self.child.terminal.is_none() {
            let _ = self.failed();
        }
    }
}

fn filter(bootstrap: bool) -> Vec<libc::sock_filter> {
    let ins = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let deny = 0x0005_0000 | libc::EPERM as u32;
    let allow = 0x7fff_0000;
    let mut f = vec![
        ins(0x20, 0, 0, 4),
        ins(0x15, 1, 0, 0xc000_003e),
        ins(0x06, 0, 0, 0x8000_0000),
        ins(0x20, 0, 0, 0),
        ins(0x35, 0, 1, 0x4000_0000),
        ins(0x06, 0, 0, deny),
    ];
    let mut rule = |nr: libc::c_long, alternatives: Vec<Vec<(u32, u64)>>| {
        let mut body = Vec::new();
        for args in alternatives {
            let mut one = Vec::new();
            let mut failures = Vec::new();
            for (arg, value) in args {
                for (offset, part) in [
                    (16 + 8 * arg, value as u32),
                    (20 + 8 * arg, (value >> 32) as u32),
                ] {
                    one.push(ins(0x20, 0, 0, offset));
                    failures.push(one.len());
                    one.push(ins(0x15, 0, 0, part));
                }
            }
            one.push(ins(0x06, 0, 0, allow));
            for i in failures {
                one[i].jf = u8::try_from(one.len() - i - 1).unwrap();
            }
            body.extend(one);
        }
        body.push(ins(0x06, 0, 0, deny));
        f.push(ins(0x15, 0, u8::try_from(body.len()).unwrap(), nr as u32));
        f.extend(body);
    };
    // Exactly one four-description intake occurs before the final filter.
    // Once slots 8..11 are fixed, no further SCM_RIGHTS can enter the child.
    if bootstrap {
        rule(
            libc::SYS_recvmsg,
            vec![vec![
                (0, 4),
                (2, (libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC) as u64),
            ]],
        );
    }
    rule(
        libc::SYS_sendmsg,
        [3_u64, 4]
            .map(|fd| {
                vec![
                    (0, fd),
                    (2, (libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) as u64),
                ]
            })
            .into(),
    );
    rule(
        libc::SYS_statx,
        DIRECTORY_FDS
            .into_iter()
            .map(|fd| {
                vec![
                    (0, fd as u64),
                    (1, EMPTY_PATH.as_ptr() as u64),
                    (2, (libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW) as u64),
                    (3, STAT_MASK as u64),
                ]
            })
            .collect(),
    );
    rule(
        libc::SYS_clock_gettime,
        vec![vec![(0, libc::CLOCK_MONOTONIC as u64)]],
    );
    rule(
        libc::SYS_mmap,
        [u64::MAX, u32::MAX as u64]
            .map(|fd| {
                vec![
                    (2, (libc::PROT_READ | libc::PROT_WRITE) as u64),
                    (3, (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64),
                    (4, fd),
                    (5, 0),
                ]
            })
            .into(),
    );
    rule(
        libc::SYS_mprotect,
        [
            0_u64,
            libc::PROT_READ as u64,
            (libc::PROT_READ | libc::PROT_WRITE) as u64,
        ]
        .map(|p| vec![(2, p)])
        .into(),
    );
    if bootstrap {
        rule(
            libc::SYS_socketpair,
            vec![vec![
                (0, libc::AF_UNIX as u64),
                (
                    1,
                    (libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u64,
                ),
                (2, 0),
            ]],
        );
        rule(
            libc::SYS_setsockopt,
            [0_u64, 1, 4, 6]
                .map(|fd| {
                    vec![
                        (0, fd),
                        (1, libc::SOL_SOCKET as u64),
                        (2, libc::SO_PASSCRED as u64),
                        (4, mem::size_of::<i32>() as u64),
                    ]
                })
                .into(),
        );
        // Temporary duplicates prevent overlap with 8..11 when recvmsg chose
        // low free ordinals. No pathname, execute bit, lock or write command.
        rule(
            libc::SYS_fcntl,
            vec![
                vec![(1, libc::F_DUPFD_CLOEXEC as u64), (2, 64)],
                vec![(1, libc::F_GETFL as u64)],
            ],
        );
        rule(
            libc::SYS_dup3,
            [4_u64, 6, 8, 9, 10, 11]
                .map(|fd| vec![(1, fd), (2, libc::O_CLOEXEC as u64)])
                .into(),
        );
        rule(
            libc::SYS_prctl,
            vec![vec![(0, libc::PR_SET_SECCOMP as u64), (1, 2)]],
        );
    }
    for nr in [
        libc::SYS_close,
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_madvise,
        libc::SYS_rt_sigreturn,
        libc::SYS_futex,
        libc::SYS_poll,
        libc::SYS_ppoll,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getppid,
        libc::SYS_exit_group,
        libc::SYS_exit,
    ] {
        f.extend([ins(0x15, 0, 1, nr as u32), ins(0x06, 0, 0, allow)]);
    }
    // ioctl is deliberately absent even though O_PATH receive requires the
    // SELinux directory ioctl bit. Every unsupported ABI is killed above.
    f.push(ins(0x06, 0, 0, deny));
    f
}
fn install(filter: &[libc::sock_filter]) -> Result<()> {
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr().cast_mut(),
    };
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, 2, &program) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}
fn move_exact(files: Vec<File>, targets: &[RawFd]) -> Result<Vec<File>> {
    require(
        files.len() == targets.len(),
        "metadata fixed FD transfer count differs",
    )?;
    let mut temps = Vec::new();
    for file in &files {
        let raw = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 64) };
        if raw < 0 {
            return Err(io::Error::last_os_error().into());
        }
        temps.push(unsafe { File::from_raw_fd(raw) });
    }
    drop(files);
    let mut result = Vec::new();
    for (source, &target) in temps.iter().zip(targets) {
        if unsafe { libc::dup3(source.as_raw_fd(), target, libc::O_CLOEXEC) } != target {
            return Err(io::Error::last_os_error().into());
        }
        result.push(unsafe { File::from_raw_fd(target) });
    }
    Ok(result)
}
fn held_peer_live() -> Result<()> {
    let mut p = libc::pollfd {
        fd: 5,
        events: libc::POLLIN,
        revents: 0,
    };
    let n = unsafe { libc::poll(&mut p, 1, 0) };
    require(
        n == 0 && p.revents == 0,
        "metadata original client retired during its one round",
    )
}
fn stat(fd: RawFd) -> Result<DirectoryMetadata> {
    require(DIRECTORY_FDS.contains(&fd), "metadata slot is not fixed")?;
    let mut s: libc::statx = unsafe { mem::zeroed() };
    if unsafe {
        libc::statx(
            fd,
            EMPTY_PATH.as_ptr().cast(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            STAT_MASK,
            &mut s,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    require(
        s.stx_mask & STAT_MASK == STAT_MASK,
        "metadata statx omitted a required stable field",
    )?;
    Ok(DirectoryMetadata {
        device: libc::makedev(s.stx_dev_major, s.stx_dev_minor),
        inode: s.stx_ino,
        mount_id: s.stx_mnt_id,
        mode: u32::from(s.stx_mode),
        host_uid: s.stx_uid,
        host_gid: s.stx_gid,
    })
}
fn entry(begin: &Begin, client_pid: u32, end: Instant) -> Result<()> {
    held_peer_live()?;
    let (a, b) = protocol::socketpair()?;
    let mut channels = move_exact(vec![File::from(a), File::from(b)], &[4, 6])?;
    let outgoing = channels.pop().unwrap();
    let direct = channels.pop().unwrap();
    protocol::send(
        3,
        &protocol::Message::LeafDirectoryChildReady {
            nonce: begin.nonce(),
        },
        &[outgoing.as_raw_fd()],
        end,
    )?;
    drop(outgoing);
    let request: transport::Received<ChildFrame> =
        transport::receive_packet(direct.as_raw_fd(), end)?;
    require(
        request.peer.pid == client_pid as i32 && request.peer.uid == 0 && request.peer.gid == 0,
        "metadata direct SCM sender is not the actual admitted Working peer",
    )?;
    match request.value {
        ChildFrame::Observe { nonce, sequence } => require(
            nonce == begin.nonce() && sequence == 0,
            "metadata direct phase/nonce differs",
        )?,
        _ => return Err(reject("metadata child accepts one fixed Observe frame")),
    }
    require(
        request.files.len() == 4,
        "metadata child requires four and only four held directories",
    )?;
    for file in &request.files {
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        require(
            flags >= 0 && flags & libc::O_PATH != 0,
            "metadata directory was not received as O_PATH",
        )?;
    }
    let directories = move_exact(request.files, &DIRECTORY_FDS)?;
    install(&filter(false))?;
    held_peer_live()?;
    let before = [stat(8)?, stat(9)?, stat(10)?, stat(11)?];
    let observed = Observed {
        nonce: begin.nonce(),
        sequence: 1,
        directories: before,
    };
    observed.validate(begin).map_err(external)?;
    held_peer_live()?;
    let after = [stat(8)?, stat(9)?, stat(10)?, stat(11)?];
    require(
        before == after,
        "metadata four held/named directories changed during sampling",
    )?;
    let digest = observed.digest().map_err(external)?;
    transport::send_packet(
        direct.as_raw_fd(),
        &ChildFrame::Observed { value: observed },
        &[],
        end,
    )?;
    held_peer_live()?;
    protocol::send(
        3,
        &protocol::Message::LeafDirectoryChildObserved {
            nonce: begin.nonce(),
            observed_sha256: digest,
        },
        &[],
        end,
    )?;
    drop(directories);
    Ok(())
}
fn spawn(begin: &Begin, client_pid: u32, client_pidfd: &File, end: Instant) -> Result<Helper> {
    factory_context()?;
    peer(client_pidfd, client_pid)?;
    let (socket, child_socket) = protocol::socketpair()?;
    let child_socket = query_io::above_reserved(&File::from(child_socket))?;
    let peer_fd = query_io::above_reserved(client_pidfd)?;
    let f = filter(true);
    let program = libc::sock_fprog {
        len: f.len() as u16,
        filter: f.as_ptr().cast_mut(),
    };
    let parent = unsafe { libc::getpid() };
    let mut raw_pidfd = -1;
    let args = super::worker::CloneArgs {
        flags: libc::CLONE_PIDFD as u64,
        pidfd: (&mut raw_pidfd as *mut i32) as u64,
        exit_signal: libc::SIGCHLD as u64,
        ..Default::default()
    };
    let mut mask = super::worker::SignalMask::block()?;
    let pid = unsafe { libc::syscall(libc::SYS_clone3, &args, mem::size_of_val(&args)) };
    if pid < 0 {
        return Err(io::Error::last_os_error().into());
    }
    if pid == 0 {
        if unsafe {
            droidloom_factory_leaf_metadata_bootstrap(
                parent,
                child_socket.as_raw_fd(),
                peer_fd.as_raw_fd(),
                begin.deadline_ns(),
                &program,
            )
        } != 0
        {
            unsafe { libc::_exit(125) };
        }
        let ok = entry(begin, client_pid, end).is_ok();
        unsafe { libc::_exit(if ok { 0 } else { 125 }) };
    }
    if raw_pidfd < 0 {
        UNRETIRED.store(true, std::sync::atomic::Ordering::Release);
        return Err(ApplicationError::RetirementUnproven);
    }
    let mut helper = Helper {
        child: query_io::Child {
            pid: pid as u32,
            pidfd: Some(unsafe { File::from_raw_fd(raw_pidfd) }),
            terminal: None,
        },
        socket: File::from(socket),
        end,
    };
    drop(child_socket);
    drop(peer_fd);
    let checked = (|| {
        mask.restore()?;
        let p = query_io::pidfd_info(helper.pidfd()?)?;
        require(
            p.pid == helper.child.pid && p.ppid == parent as u32,
            "metadata factory did not own the actual child",
        )?;
        factory_context()?;
        peer(client_pidfd, client_pid)
    })();
    if let Err(e) = checked {
        helper.failed()?;
        return Err(e);
    }
    Ok(helper)
}

pub(super) fn serve(
    channel: &File,
    authority: &FactoryAuthority<'_>,
    begin: Begin,
    client_pid: u32,
    files: Vec<File>,
) -> Result<()> {
    begin.validate().map_err(external)?;
    let end = begin.deadline().map_err(external)?;
    require(
        files.len() == 1,
        "metadata factory accepts only the actual client PIDFD, never app directories",
    )?;
    let client = &files[0];
    peer(client, client_pid)?;
    factory_context()?;
    authority.check()?;
    let host = host_namespace()?;
    require(
        identity(&host)? == begin.host_user_namespace(),
        "metadata helper must retain the actual host user namespace",
    )?;
    let maps = actual_maps(authority, &begin)?;
    let mut helper = spawn(&begin, client_pid, client, end)?;
    let result = (|| {
        let received = protocol::receive(helper.socket.as_raw_fd(), end)?;
        require(
            received.peer.pid == helper.child.pid as i32
                && received.peer.uid == 0
                && received.peer.gid == 0,
            "metadata ready was not sent by the original direct child",
        )?;
        match received.message {
            protocol::Message::LeafDirectoryChildReady { nonce } => {
                require(nonce == begin.nonce(), "metadata ready nonce differs")?
            }
            _ => return Err(reject("metadata child ready phase differs")),
        }
        require(
            received.files.len() == 1,
            "metadata child may return only its own connected client endpoint",
        )?;
        transport::require_seqpacket(received.files[0].as_raw_fd())?;
        peer(client, client_pid)?;
        authority.check()?;
        let birth = Birth {
            pid: helper.child.pid,
            pidfd: identity(helper.pidfd()?)?,
            host_user_namespace: identity(&host)?,
        };
        birth.validate(&begin).map_err(external)?;
        protocol::send(
            channel.as_raw_fd(),
            &protocol::Message::FactoryLeafDirectoryReply {
                reply: ServerFrame::Ready {
                    nonce: begin.nonce(),
                    birth: birth.clone(),
                },
            },
            &[received.files[0].as_raw_fd(), helper.pidfd()?.as_raw_fd()],
            end,
        )?;
        drop(received.files);
        let actual = protocol::receive(helper.socket.as_raw_fd(), end)?;
        require(
            actual.files.is_empty()
                && actual.peer.pid == helper.child.pid as i32
                && actual.peer.uid == 0
                && actual.peer.gid == 0,
            "metadata observation did not come from the same child",
        )?;
        let digest = match actual.message {
            protocol::Message::LeafDirectoryChildObserved {
                nonce,
                observed_sha256,
            } => {
                require(
                    nonce == begin.nonce()
                        && observed_sha256.len() == 64
                        && observed_sha256
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                    "metadata actual observed digest differs",
                )?;
                observed_sha256
            }
            _ => return Err(reject("metadata child completed phase differs")),
        };
        let (code, status) = helper.finish()?;
        authority.check()?;
        peer(client, client_pid)?;
        require(
            actual_maps(authority, &begin)? == maps
                && identity(&host)? == begin.host_user_namespace()
                && identity(&host_namespace()?)? == identity(&host)?,
            "metadata original maps/host namespace changed",
        )?;
        protocol::send(
            channel.as_raw_fd(),
            &protocol::Message::FactoryLeafDirectoryReply {
                reply: ServerFrame::Complete {
                    nonce: begin.nonce(),
                    birth,
                    observed_sha256: digest,
                    waitid_code: code,
                    waitid_status: status,
                },
            },
            &[],
            end,
        )
    })();
    if result.is_err() {
        helper.failed()?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn eval(f: &[libc::sock_filter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let mut a = 0_u32;
        let mut pc = 0;
        loop {
            let i = f[pc];
            pc += 1;
            match i.code {
                0x20 => {
                    a = match i.k {
                        0 => nr,
                        4 => arch,
                        n if n >= 16 && n < 64 => {
                            let j = ((n - 16) / 8) as usize;
                            if (n - 16) % 8 == 0 {
                                args[j] as u32
                            } else {
                                (args[j] >> 32) as u32
                            }
                        }
                        _ => panic!("unexpected BPF offset"),
                    }
                }
                0x15 => pc += if a == i.k { i.jt } else { i.jf } as usize,
                0x35 => pc += if a >= i.k { i.jt } else { i.jf } as usize,
                0x06 => return i.k,
                _ => panic!("unexpected BPF instruction"),
            }
        }
    }
    #[test]
    fn leaf_metadata_filters_deny_ioctl_all_abis_and_every_body_or_path_operation() {
        for boot in [false, true] {
            let f = filter(boot);
            for arch in [0xc000003e, 0x40000003, 0xc00000b7] {
                for nr in [
                    libc::SYS_ioctl as u32,
                    libc::SYS_ioctl as u32 | 0x40000000,
                    54,
                ] {
                    assert_ne!(eval(&f, arch, nr, [8, 0xff0b, 0, 0, 0, 0]), 0x7fff0000);
                }
            }
            for nr in [
                libc::SYS_openat,
                libc::SYS_openat2,
                libc::SYS_read,
                libc::SYS_pread64,
                libc::SYS_getdents64,
                libc::SYS_readlinkat,
                libc::SYS_fstat,
                libc::SYS_newfstatat,
                libc::SYS_execve,
                libc::SYS_execveat,
                libc::SYS_setns,
                libc::SYS_write,
                libc::SYS_clone3,
                libc::SYS_capset,
                libc::SYS_capget,
            ] {
                assert_ne!(
                    eval(&f, 0xc000003e, nr as u32, [8, 0, 0, 0, 0, 0]),
                    0x7fff0000
                );
            }
        }
    }
    #[test]
    fn leaf_metadata_statx_filter_binds_four_slots_empty_pointer_flags_and_mask() {
        let f = filter(false);
        let receive = [
            4,
            0,
            (libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC) as u64,
            0,
            0,
            0,
        ];
        assert_ne!(
            eval(&f, 0xc000003e, libc::SYS_recvmsg as u32, receive),
            0x7fff0000
        );
        assert_eq!(
            eval(&filter(true), 0xc000003e, libc::SYS_recvmsg as u32, receive),
            0x7fff0000
        );
        for fd in DIRECTORY_FDS {
            let args = [
                fd as u64,
                EMPTY_PATH.as_ptr() as u64,
                (libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW) as u64,
                STAT_MASK as u64,
                0,
                0,
            ];
            assert_eq!(
                eval(&f, 0xc000003e, libc::SYS_statx as u32, args),
                0x7fff0000
            );
            for index in 0..4 {
                let mut bad = args;
                bad[index] ^= 0x100;
                assert_ne!(
                    eval(&f, 0xc000003e, libc::SYS_statx as u32, bad),
                    0x7fff0000
                );
            }
        }
        assert_ne!(
            eval(
                &f,
                0xc000003e,
                libc::SYS_socketpair as u32,
                [
                    1,
                    (libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u64,
                    0,
                    0,
                    0,
                    0
                ]
            ),
            0x7fff0000
        );
    }
    #[test]
    fn leaf_metadata_rejects_non_factory_before_any_child_birth() {
        assert!(factory_context().is_err());
    }

    // This test exercises the actual kernel FD/SCM/statx/seccomp/wait boundary
    // on new private directories. It deliberately does not construct a Main,
    // factory owner or successful Android observation, or claim an LSM birth.
    fn kernel_child_round() -> Result<()> {
        let end = Instant::now() + std::time::Duration::from_secs(3);
        let direct = move_exact(vec![unsafe { File::from_raw_fd(3) }], &[4])?
            .pop()
            .unwrap();
        let bootstrap = filter(true);
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        install(&bootstrap)?;
        held_peer_live()?;
        let request: transport::Received<ChildFrame> =
            transport::receive_packet(direct.as_raw_fd(), end)?;
        let ChildFrame::Observe { nonce, sequence: 0 } = request.value else {
            return Err(reject("test round phase differs"));
        };
        require(
            request.peer.pid == unsafe { libc::getppid() } && request.files.len() == 4,
            "test round actual sender or FD count differs",
        )?;
        for file in &request.files {
            let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
            require(
                flags >= 0 && flags & libc::O_PATH != 0,
                "test kernel did not transfer actual O_PATH",
            )?;
        }
        let files = move_exact(request.files, &DIRECTORY_FDS)?;
        install(&filter(false))?;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_recvmsg,
                4,
                std::ptr::null::<libc::msghdr>(),
                libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
            )
        };
        require(
            rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EPERM),
            "real additional descriptor intake escaped final metadata seccomp",
        )?;
        held_peer_live()?;
        let rows = [stat(8)?, stat(9)?, stat(10)?, stat(11)?];
        let after = [stat(8)?, stat(9)?, stat(10)?, stat(11)?];
        require(rows == after, "test metadata changed while actually held")?;
        let mut out = 0_i32;
        for code in [0xff0b_u64, 0x541b, 0x5450, 0xffff] {
            let rc = unsafe { libc::syscall(libc::SYS_ioctl, 8, code, &mut out) };
            require(
                rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EPERM),
                "real ioctl escaped metadata seccomp",
            )?;
        }
        let mut byte = 0_u8;
        let rc = unsafe { libc::syscall(libc::SYS_read, 8, &mut byte, 1_usize) };
        require(
            rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EPERM),
            "real read escaped metadata seccomp",
        )?;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_capset,
                std::ptr::null::<u8>(),
                std::ptr::null::<u8>(),
            )
        };
        require(
            rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EPERM),
            "real capset escaped metadata seccomp",
        )?;
        let mut invalid: libc::statx = unsafe { mem::zeroed() };
        let rc = unsafe {
            libc::statx(
                7,
                EMPTY_PATH.as_ptr().cast(),
                libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                STAT_MASK,
                &mut invalid,
            )
        };
        require(
            rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EPERM),
            "statx escaped four fixed slots",
        )?;
        transport::send_packet(
            direct.as_raw_fd(),
            &ChildFrame::Observed {
                value: Observed {
                    nonce,
                    sequence: 1,
                    directories: rows,
                },
            },
            &[],
            end,
        )?;
        held_peer_live()?;
        drop(files);
        Ok(())
    }
    #[test]
    fn leaf_metadata_actual_kernel_four_opath_receive_and_seccomp_retirement() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        const MARKER: &str = "DROIDLOOM_TEST_FIXED_LEAF_METADATA_CHILD";
        const NAME: &str = "production_application::leaf_directory_metadata::tests::leaf_metadata_actual_kernel_four_opath_receive_and_seccomp_retirement";
        if std::env::var_os(MARKER).as_deref() == Some(std::ffi::OsStr::new("kernel-only-no-owner"))
        {
            let ok = kernel_child_round().is_ok();
            unsafe { libc::_exit(if ok { 0 } else { 125 }) };
        }
        struct Dirs(std::path::PathBuf);
        impl Drop for Dirs {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir(self.0.join("ce"));
                let _ = std::fs::remove_dir(self.0.join("de"));
                let _ = std::fs::remove_dir(&self.0);
            }
        }
        let name = format!(
            "droidloom-fixed-metadata-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dirs = Dirs(std::env::temp_dir().join(name));
        std::fs::create_dir(&dirs.0).unwrap();
        std::fs::set_permissions(&dirs.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["ce", "de"] {
            std::fs::create_dir(dirs.0.join(name)).unwrap();
        }
        let files: Vec<File> = ["ce", "de", "ce", "de"]
            .into_iter()
            .map(|name| {
                std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(
                        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                    .open(dirs.0.join(name))
                    .unwrap()
            })
            .collect();
        let expected: [std::fs::Metadata; 2] =
            [files[0].metadata().unwrap(), files[1].metadata().unwrap()];
        let (a, b) = protocol::socketpair().unwrap();
        let child_socket = query_io::above_reserved(&File::from(b)).unwrap();
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0_u32) };
        assert!(raw >= 0);
        let owner = query_io::above_reserved(&unsafe { File::from_raw_fd(raw as i32) }).unwrap();
        let cfd = child_socket.as_raw_fd();
        let pfd = owner.as_raw_fd();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(MARKER, "kernel-only-no-owner")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup3(cfd, 3, 0) != 3 || libc::dup3(pfd, 5, 0) != 5 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn().unwrap();
        let pid = child.id();
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
        assert!(raw >= 0);
        let end = Instant::now() + std::time::Duration::from_secs(5);
        let mut guard = Helper {
            child: query_io::Child {
                pid,
                pidfd: Some(unsafe { File::from_raw_fd(raw as i32) }),
                terminal: None,
            },
            socket: File::from(a),
            end,
        };
        drop(child_socket);
        drop(owner);
        transport::send_packet(
            guard.socket.as_raw_fd(),
            &ChildFrame::Observe {
                nonce: [53; 16],
                sequence: 0,
            },
            &files.iter().map(AsRawFd::as_raw_fd).collect::<Vec<_>>(),
            end,
        )
        .unwrap();
        let response: transport::Received<ChildFrame> =
            transport::receive_packet(guard.socket.as_raw_fd(), end).unwrap();
        assert_eq!(response.peer.pid, pid as i32);
        assert!(response.files.is_empty());
        let ChildFrame::Observed { value } = response.value else {
            panic!("actual kernel metadata missing")
        };
        assert_eq!(value.nonce, [53; 16]);
        assert_eq!(value.sequence, 1);
        crate::native_leaf_directory_metadata::compare_directories(
            &value.directories,
            expected[0].dev(),
            expected[0].uid(),
        )
        .unwrap();
        for i in 0..2 {
            assert_eq!(value.directories[i].inode, expected[i].ino());
            assert_eq!(value.directories[i].host_gid, expected[i].gid());
        }
        assert_eq!(guard.finish().unwrap(), (libc::CLD_EXITED, 0));
        let mut p = libc::pollfd {
            fd: guard.pidfd().unwrap().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut p, 1, 0) }, 1);
        assert_ne!(p.revents & libc::POLLIN, 0);
        assert_eq!(unsafe { libc::kill(-(pid as i32), 0) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
        drop(child);
    }
}
