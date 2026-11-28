//! Boot-born kernel-lineage factory. The fixed systemd launcher owns each
//! Android generation; its original broker may borrow the closed query path.
//! Both roles retain native original-peer custody and source-owned operations.
use super::*;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};

#[path = "production_instance_adoption.rs"]
mod adoption;
#[path = "production_instance_identity.rs"]
mod boot_identity;
#[path = "production_instance_host_mount.rs"]
mod host_mount;
pub use adoption::run_instance_adopter;
#[path = "production_instance_placement.rs"]
mod placement;
pub(crate) use placement::move_original_init_from_factory;
pub(crate) const FACTORY_CGROUP: &str = adoption::FACTORY_CGROUP;

const SOCKET: &str = "/run/droidloom-early/instance-factory.sock";
const START: &[u8; 8] = b"DLSTART1";
const BIRTH: &[u8; 8] = b"DLCELL01";
const DONE: &[u8; 8] = b"DLDONE01";
const FAILED: &[u8; 8] = b"DLFAIL01";
const FACTORY_SELINUX: &str = "u:r:kernel:s0";
const FACTORY_APPARMOR: &str = "droidloom-instance-factory (enforce)";
const CLIENT_SELINUX: &str = "u:r:droidloom_instance_launcher:s0";
const CLIENT_APPARMOR: &str = "droidloom-instance-launcher (enforce)";
unsafe extern "C" {
    fn droidloom_factory_context() -> libc::c_int;
    fn droidloom_factory_prepare() -> libc::c_int;
    fn droidloom_factory_boot_operation() -> *const libc::c_char;
    fn droidloom_factory_device_directory() -> libc::c_int;
}

fn wait(file: &File, events: i16, timeout: Duration) -> io::Result<bool> {
    let end = Instant::now() + timeout;
    let mut p = libc::pollfd {
        fd: file.as_raw_fd(),
        events,
        revents: 0,
    };
    loop {
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        let n = unsafe {
            libc::poll(
                &mut p,
                1,
                remaining.as_millis().max(1).min(i32::MAX as u128) as i32,
            )
        };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        cv(n)?;
        if p.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err(invalid("instance factory endpoint failed"));
        }
        return Ok(n == 1 && p.revents & (events | libc::POLLHUP) != 0);
    }
}
fn address() -> (libc::sockaddr_un, libc::socklen_t) {
    let mut address = unsafe { std::mem::zeroed::<libc::sockaddr_un>() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address.sun_path.iter_mut().zip(SOCKET.bytes()) {
        *slot = byte as libc::c_char;
    }
    (
        address,
        (std::mem::size_of::<libc::sa_family_t>() + SOCKET.len() + 1) as libc::socklen_t,
    )
}
fn socket() -> io::Result<File> {
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    cv(fd)?;
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn query_connect_remaining(end: Instant) -> io::Result<Duration> {
    let remaining = end.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "query factory connection exceeded its original deadline",
        ));
    }
    Ok(remaining)
}
fn query_socket_until(
    name: &libc::sockaddr_un,
    length: libc::socklen_t,
    end: Instant,
) -> io::Result<File> {
    query_connect_remaining(end)?;
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    cv(raw)?;
    let channel = unsafe { File::from_raw_fd(raw) };
    query_connect_remaining(end)?;
    let rc = unsafe {
        libc::connect(
            channel.as_raw_fd(),
            (name as *const libc::sockaddr_un).cast(),
            length,
        )
    };
    if rc < 0 {
        let error = io::Error::last_os_error();
        // Selected Linux unix_stream_connect() returns EAGAIN before it
        // binds a peer or queues a connection when this backlog is full.
        // It is not EINPROGRESS: writable + SO_ERROR=0 on that unconnected
        // socket must never be accepted as a completed connection. Fail
        // closed without a second connect or a new deadline.
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error);
        }
        loop {
            let remaining = query_connect_remaining(end)?;
            let mut pending = libc::pollfd {
                fd: channel.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            let rc = unsafe {
                libc::poll(
                    &mut pending,
                    1,
                    remaining.as_millis().max(1).min(i32::MAX as u128) as i32,
                )
            };
            if rc < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            query_connect_remaining(end)?;
            if rc == 0 {
                continue;
            }
            if pending.revents & libc::POLLNVAL != 0 {
                return Err(invalid(
                    "query factory connection descriptor was invalidated",
                ));
            }
            let mut error = 0_i32;
            let mut size = std::mem::size_of_val(&error) as libc::socklen_t;
            cv(unsafe {
                libc::getsockopt(
                    channel.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut error as *mut i32).cast(),
                    &mut size,
                )
            })?;
            if size as usize != std::mem::size_of_val(&error) {
                return Err(invalid(
                    "query factory pending connection status size differs",
                ));
            }
            if error != 0 {
                return Err(io::Error::from_raw_os_error(error));
            }
            if pending.revents & (libc::POLLERR | libc::POLLHUP) != 0
                || pending.revents & libc::POLLOUT == 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "query factory retired before its connection completed",
                ));
            }
            break;
        }
    }
    query_connect_remaining(end)?;
    Ok(channel)
}
fn send(socket: &File, tag: &[u8; 8], descriptors: &[&File]) -> io::Result<()> {
    send_bytes(socket, tag, descriptors)
}
fn send_bytes(socket: &File, tag: &[u8], descriptors: &[&File]) -> io::Result<()> {
    if tag.len() < 8 || tag.len() > 256 {
        return Err(invalid("fixed factory packet size differs"));
    }
    if descriptors.len() > 1 {
        return Err(invalid(
            "one original descriptor is the entire fixed protocol",
        ));
    }
    let mut io = libc::iovec {
        iov_base: tag.as_ptr().cast_mut().cast(),
        iov_len: tag.len(),
    };
    let mut control = [0usize; 8];
    let mut msg = unsafe { std::mem::zeroed::<libc::msghdr>() };
    msg.msg_iov = &mut io;
    msg.msg_iovlen = 1;
    if let Some(fd) = descriptors.first() {
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen =
            unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) } as usize;
        let header = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        if header.is_null() {
            return Err(invalid("invalid native descriptor packet"));
        }
        unsafe {
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as usize;
            std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<i32>(), fd.as_raw_fd());
        }
    }
    if !wait(socket, libc::POLLOUT, Duration::from_secs(5))? {
        return Err(invalid("instance factory response timed out"));
    }
    let n = unsafe {
        libc::sendmsg(
            socket.as_raw_fd(),
            &msg,
            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n as usize != tag.len() {
        return Err(invalid("instance factory packet was incomplete"));
    }
    Ok(())
}
fn receive(socket: &File, timeout: Duration) -> io::Result<Option<([u8; 8], Vec<File>)>> {
    receive_bytes::<8>(socket, timeout)
}
fn receive_bytes<const N: usize>(
    socket: &File,
    timeout: Duration,
) -> io::Result<Option<([u8; N], Vec<File>)>> {
    if !(8..=256).contains(&N) {
        return Err(invalid("fixed factory packet size differs"));
    }
    if !wait(socket, libc::POLLIN, timeout)? {
        return Ok(None);
    }
    let mut data = [0; N];
    let mut io = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    let mut control = [0usize; 16];
    let mut msg = unsafe { std::mem::zeroed::<libc::msghdr>() };
    msg.msg_iov = &mut io;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control);
    let n = unsafe {
        libc::recvmsg(
            socket.as_raw_fd(),
            &mut msg,
            libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut descriptors = Vec::new();
    let mut header = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    let mut malformed = false;
    while !header.is_null() {
        unsafe {
            if (*header).cmsg_level != libc::SOL_SOCKET
                || (*header).cmsg_type != libc::SCM_RIGHTS
                || (*header).cmsg_len < (libc::CMSG_LEN(0) as usize)
            {
                malformed = true;
            } else {
                let bytes = (*header).cmsg_len - libc::CMSG_LEN(0) as usize;
                if bytes % std::mem::size_of::<i32>() != 0 {
                    malformed = true;
                }
                for i in 0..bytes / std::mem::size_of::<i32>() {
                    let fd = std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<i32>().add(i));
                    if fd < 0 {
                        malformed = true;
                    } else {
                        descriptors.push(File::from_raw_fd(fd));
                    }
                }
            }
            header = libc::CMSG_NXTHDR(&msg, header);
        }
    }
    if n != N as isize
        || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
        || malformed
        || descriptors.len() > 1
    {
        return Err(invalid("invalid or truncated instance factory packet"));
    }
    Ok(Some((data, descriptors)))
}
struct Peer {
    pid: u32,
    pidfd: File,
    selinux: &'static str,
    apparmor: &'static str,
}
impl Peer {
    fn acquire(socket: &File, selinux: &'static str, apparmor: &'static str) -> io::Result<Self> {
        let mut credentials = unsafe { std::mem::zeroed::<libc::ucred>() };
        let mut length = std::mem::size_of_val(&credentials) as libc::socklen_t;
        cv(unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut credentials as *mut libc::ucred).cast(),
                &mut length,
            )
        })?;
        if length as usize != std::mem::size_of_val(&credentials)
            || credentials.pid <= 1
            || credentials.uid != 0
            || credentials.gid != 0
        {
            return Err(invalid(
                "instance factory peer is not an original privileged process",
            ));
        }
        let mut raw = -1;
        let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
        const SO_PEERPIDFD: i32 = 77;
        cv(unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                SO_PEERPIDFD,
                (&mut raw as *mut i32).cast(),
                &mut length,
            )
        })?;
        if raw < 0 {
            return Err(invalid("kernel did not return the original peer PIDFD"));
        }
        let pidfd = unsafe { File::from_raw_fd(raw) };
        if length as usize != std::mem::size_of::<i32>() {
            return Err(invalid("invalid native peer PIDFD size"));
        }
        let result = Self {
            pid: credentials.pid as u32,
            pidfd,
            selinux,
            apparmor,
        };
        result.revalidate()?;
        Ok(result)
    }
    fn revalidate(&self) -> io::Result<()> {
        if ended(&self.pidfd)? {
            return Err(invalid("the original instance-factory peer exited"));
        }
        let mut info = String::new();
        File::open(format!("/proc/self/fdinfo/{}", self.pidfd.as_raw_fd()))?
            .take(4096)
            .read_to_string(&mut info)?;
        if !info
            .lines()
            .any(|line| line == format!("Pid:\t{}", self.pid))
        {
            return Err(invalid(
                "native peer PIDFD no longer identifies the authenticated process",
            ));
        }
        if self.selinux == FACTORY_SELINUX {
            // This boot-born process executed before policy activation and has
            // never changed its initial-userns credentials or executed again.
            let own = File::open("/proc/self/exe")?;
            let actual = File::open(format!("/proc/{}/exe", self.pid))?;
            if identity(&own)? != identity(&actual)? {
                return Err(invalid(
                    "factory peer does not execute the published manager",
                ));
            }
        }
        // The ordinary launcher may be nondumpable after its MAC transition.
        // The factory also requires its native systemd MainPID/invocation and
        // exact fixed ExecStart before creating a generation.
        for (lsm, expected) in [("selinux", self.selinux), ("apparmor", self.apparmor)] {
            if std::fs::read_to_string(format!("/proc/{}/attr/{lsm}/current", self.pid))?
                .trim_end_matches(['\n', '\0'])
                != expected
            {
                return Err(invalid(
                    "instance-factory peer has a different enforced MAC role",
                ));
            }
        }
        if ended(&self.pidfd)? {
            return Err(invalid("original peer exited during revalidation"));
        }
        Ok(())
    }
}
pub(super) struct RemoteChild {
    pub pidfd: File,
    socket: File,
    peer: Peer,
    host_mount: host_mount::HostMount,
}
impl RemoteChild {
    pub fn connect() -> io::Result<Self> {
        let node = std::fs::symlink_metadata(SOCKET)?;
        if !node.file_type().is_socket()
            || node.uid() != 0
            || node.gid() != 0
            || node.mode() & 0o7777 != 0o600
        {
            return Err(invalid(
                "boot instance-factory socket is not its root-owned private endpoint",
            ));
        }
        let channel = socket()?;
        let (name, length) = address();
        cv(unsafe {
            libc::connect(
                channel.as_raw_fd(),
                (&name as *const libc::sockaddr_un).cast(),
                length,
            )
        })?;
        let peer = Peer::acquire(&channel, FACTORY_SELINUX, FACTORY_APPARMOR)?;
        let host_mount = host_mount::HostMount::acquire(&channel, &peer)?;
        host_mount.revalidate(&peer)?;
        send(&channel, START, &[])?;
        let Some((tag, mut fds)) = receive(&channel, Duration::from_secs(230))? else {
            return Err(invalid(
                "boot instance factory did not create the original namespace tree",
            ));
        };
        if &tag != BIRTH || fds.len() != 1 {
            return Err(invalid("factory did not return one original birth PIDFD"));
        }
        let pidfd = fds.remove(0);
        if ended(&pidfd)? || identity(&pidfd)? != named_identity(&Path::new(HANDOFF).join("pidfd"))?
        {
            return Err(invalid(
                "received birth PIDFD is not the live published original child",
            ));
        }
        let value = Self {
            pidfd,
            socket: channel,
            peer,
            host_mount,
        };
        value.revalidate()?;
        Ok(value)
    }
    pub fn revalidate(&self) -> io::Result<()> {
        check_fs(&self.pidfd, 0x50494446)?;
        self.host_mount.revalidate(&self.peer)
    }
    pub fn retire(self) -> io::Result<()> {
        if !ended(&self.pidfd)? {
            return Err(invalid(
                "factory completion requires original Android PIDFD death",
            ));
        }
        let end = Instant::now() + Duration::from_secs(25);
        loop {
            self.revalidate()?;
            if let Some((tag, fds)) = receive(&self.socket, Duration::from_millis(100))? {
                if &tag != DONE || !fds.is_empty() {
                    return Err(invalid("original factory could not retire this generation"));
                }
                for name in [
                    "generation.json",
                    "resources.json",
                    "pidfd",
                    "pidns",
                    "mntns",
                    "userns",
                    "cgroupns-creation",
                    "release",
                ] {
                    match std::fs::symlink_metadata(Path::new(HANDOFF).join(name)) {
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e),
                        Ok(_) => {
                            return Err(invalid(
                                "factory left an original generation handoff object",
                            ));
                        }
                    }
                }
                return Ok(());
            }
            if Instant::now() >= end {
                return Err(invalid("original factory retirement exceeded its deadline"));
            }
        }
    }
}
/// Observation-only client channel to the original boot factory. SO_PEERPIDFD
/// is created in the caller's context, not received as a kernel-origin file.
pub(crate) struct QueryEndpoint {
    channel: File,
    peer: boot_identity::Observation,
}
impl QueryEndpoint {
    pub(crate) fn connect() -> io::Result<Self> {
        Self::connect_inner(None)
    }
    pub(crate) fn connect_until(end: Instant) -> io::Result<Self> {
        query_connect_remaining(end)?;
        Self::connect_inner(Some(end))
    }
    fn connect_inner(end: Option<Instant>) -> io::Result<Self> {
        let node = std::fs::symlink_metadata(SOCKET)?;
        if !node.file_type().is_socket()
            || node.uid() != 0
            || node.gid() != 0
            || node.mode() & 0o7777 != 0o600
        {
            return Err(invalid(
                "query factory endpoint is not the private boot socket",
            ));
        }
        for (lsm, expected) in [
            ("selinux", "u:r:droidloom_broker:s0"),
            ("apparmor", "droidloom-production-broker (enforce)"),
        ] {
            if std::fs::read_to_string(format!("/proc/self/attr/{lsm}/current"))?
                .trim_end_matches(['\n', '\0'])
                != expected
            {
                return Err(invalid("query factory client is not the original broker"));
            }
        }
        let (name, length) = address();
        let channel = if let Some(end) = end {
            query_socket_until(&name, length, end)?
        } else {
            let channel = socket()?;
            cv(unsafe {
                libc::connect(
                    channel.as_raw_fd(),
                    (&name as *const libc::sockaddr_un).cast(),
                    length,
                )
            })?;
            channel
        };
        let peer = boot_identity::Observation::acquire(&channel)?;
        if let Some(end) = end {
            query_connect_remaining(end)?;
        }
        Ok(Self { channel, peer })
    }
    pub(crate) fn channel(&self) -> &File {
        &self.channel
    }
    pub(crate) fn pidfd(&self) -> &File {
        &self.peer.pidfd
    }
    pub(crate) fn pid(&self) -> u32 {
        self.peer.pid
    }
    pub(crate) fn revalidate(&self) -> io::Result<()> {
        self.peer.revalidate(&self.channel)
    }
}

struct Listener {
    socket: File,
    node: (u64, u64),
}
impl Drop for Listener {
    fn drop(&mut self) {
        if named_identity(Path::new(SOCKET)).ok() == Some(self.node) {
            let _ = std::fs::remove_file(SOCKET);
        }
    }
}
impl Listener {
    fn bind() -> io::Result<Self> {
        unsafe {
            libc::umask(0o077);
        }
        let socket = socket()?;
        let (name, length) = address();
        cv(unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&name as *const libc::sockaddr_un).cast(),
                length,
            )
        })?;
        let original = named_identity(Path::new(SOCKET))?;
        std::fs::set_permissions(SOCKET, std::fs::Permissions::from_mode(0o600))?;
        let metadata = std::fs::symlink_metadata(SOCKET)?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != 0
            || metadata.gid() != 0
            || metadata.nlink() != 1
            || metadata.mode() & 0o7777 != 0o600
            || named_identity(Path::new(SOCKET))? != original
        {
            return Err(invalid(
                "factory endpoint changed while setting its private mode",
            ));
        }
        cv(unsafe { libc::listen(socket.as_raw_fd(), 4) })?;
        Ok(Self {
            node: named_identity(Path::new(SOCKET))?,
            socket,
        })
    }
    fn accept(&self) -> io::Result<Option<File>> {
        if !wait(&self.socket, libc::POLLIN, Duration::from_millis(100))? {
            return Ok(None);
        }
        let fd = unsafe {
            libc::accept4(
                self.socket.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            )
        };
        cv(fd)?;
        Ok(Some(unsafe { File::from_raw_fd(fd) }))
    }
}
fn serve_generation(
    channel: &File,
    peer: Peer,
    listener: &Listener,
    adoption: &adoption::Adoption,
) -> io::Result<()> {
    adoption.revalidate()?;
    cv(unsafe { droidloom_factory_context() })?;
    let configuration = ConfigurationReadGuard::acquire()?;
    let Some((choice, cell, base)) =
        intake(UbuntuRoot::AfterSwitchRoot).map_err(io::Error::other)?
    else {
        return Err(invalid(
            "boot factory requires the selected immutable shared-kernel release",
        ));
    };
    let plan = Plan {
        selection_sha256: digest(&choice.sha256)?,
        base_cohort_sha256: digest(&base)?,
        host_uid: cell.host_uid,
        uid_start: cell.subordinate_uids.start,
        uid_count: cell.subordinate_uids.count,
        gid_start: cell.subordinate_gids.start,
        gid_count: cell.subordinate_gids.count,
    };
    let manager = manager::Manager::acquire()?;
    let launcher = manager.verify_launcher_pid(peer.pid)?;
    peer.revalidate()?;
    adoption.revalidate()?;
    let child = Child::spawn(&plan)?;
    send(channel, BIRTH, &[&child.pidfd])?;
    let begin = Instant::now();
    let mut owner: Option<([u8; 16], u32, File)> = None;
    let mut original_init_placed = false;
    loop {
        cv(unsafe { droidloom_factory_context() })?;
        configuration.revalidate()?;
        choice.revalidate().map_err(io::Error::other)?;
        child.revalidate()?;
        let state = manager.owner()?;
        if let Some((id, pid, process)) = &owner {
            if state.clean_exit(id, *pid)? {
                if !ended(process)? {
                    return Err(invalid(
                        "original resource owner remains live after its reported exit",
                    ));
                }
                let observer = manager.observer()?;
                if observer.state == "inactive" && observer.main_pid == 0 {
                    if observer.exec_pid > 1
                        && (observer.code != 1
                            || observer.status != 0
                            || observer.result != "success")
                    {
                        return Err(invalid("original observer did not stop normally"));
                    }
                    child.retire()?;
                    // Retirement is complete even if its original client died.
                    // A lost response never creates a successful client result.
                    let _ = send(channel, DONE, &[]);
                    return Ok(());
                }
                if observer.state == "failed" {
                    return Err(invalid("original observer failed to retire"));
                }
            }
        } else if state.live() {
            peer.revalidate()?;
            if manager.verify_launcher_pid(peer.pid)? != launcher {
                return Err(invalid(
                    "authorized launcher invocation changed before resource ownership",
                ));
            }
            let process = original_process(state.main_pid)?;
            let again = manager.owner()?;
            if state.invocation != again.invocation || state.main_pid != again.main_pid {
                return Err(invalid(
                    "original resource owner changed during factory admission",
                ));
            }
            owner = Some((state.invocation, state.main_pid, process));
        } else if begin.elapsed() > Duration::from_secs(240) || state.state == "failed" {
            return Err(invalid(
                "authorized instance never acquired its original resource owner",
            ));
        }
        if let Some((owner_id, owner_pid, owner_process)) = &owner {
            if let Some(query_channel) = listener.accept()? {
                let Ok(query_peer) = Peer::acquire(
                    &query_channel,
                    "u:r:droidloom_broker:s0",
                    "droidloom-production-broker (enforce)",
                ) else {
                    continue;
                };
                if query_peer.pid != *owner_pid
                    || identity(&query_peer.pidfd)? != identity(owner_process)?
                {
                    continue;
                }
                let validate = || -> io::Result<()> {
                    adoption.revalidate()?;
                    cv(unsafe { droidloom_factory_context() })?;
                    query_peer.revalidate()?;
                    child.revalidate()?;
                    let current = manager.owner()?;
                    if !current.live()
                        || current.invocation != *owner_id
                        || current.main_pid != *owner_pid
                    {
                        return Err(invalid("original query resource owner changed"));
                    }
                    let mut stop = [0u8; 1];
                    child.stop.read_exact_at(&mut stop, 0)?;
                    if stop != [b'0'] {
                        return Err(invalid("original Android shutdown has begun"));
                    }
                    Ok(())
                };
                let placement_request = match placement::requested(&query_channel) {
                    Ok(value) => value,
                    Err(error) => {
                        eprintln!("fixed factory operation rejected before birth: {error}");
                        continue;
                    }
                };
                if placement_request {
                    if original_init_placed {
                        let _ = send(&query_channel, FAILED, &[]);
                        continue;
                    }
                    match placement::serve(&query_channel, &child, &validate) {
                        Ok(()) => original_init_placed = true,
                        Err(error) if error.fatal() => {
                            return Err(io::Error::other(error.to_string()));
                        }
                        Err(error) => eprintln!("{error}"),
                    }
                    continue;
                }
                if !original_init_placed {
                    let _ = send(&query_channel, FAILED, &[]);
                    continue;
                }
                let authority = crate::production_application::factory_query::FactoryAuthority {
                    init: &child.pidfd,
                    owner: owner_process,
                    pid_namespace: &child.pins[0].object,
                    mount_namespace: &child.pins[1].object,
                    user_namespace: &child.pins[2].object,
                    root_uid: plan.uid_start,
                    root_gid: plan.gid_start,
                    validate: &validate,
                };
                match crate::production_application::factory_query::serve(&query_channel, authority)
                {
                    Err(crate::production_application::ApplicationError::RetirementUnproven) => {
                        return Err(invalid("original factory query retirement is unproven"));
                    }
                    // No-child rejection, cancellation and actual reaped failures
                    // cannot kill the boot factory during an orderly Android stop.
                    Err(error) => eprintln!("fixed factory query rejected: {error}"),
                    Ok(()) => {}
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}
#[repr(u8)]
#[derive(Clone, Copy)]
enum BootStage {
    Selected = 1,
    Executable = 2,
    NativePrepare = 3,
    Devices = 4,
    Publication = 5,
    Listener = 6,
    Sink = 7,
    Ready = 8,
}

const BOOT_ERROR_DETAIL: usize = 240;

struct BootDetail {
    bytes: [u8; BOOT_ERROR_DETAIL],
    len: usize,
}
impl std::fmt::Write for BootDetail {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        for byte in text.bytes() {
            if self.len == self.bytes.len() {
                return Err(std::fmt::Error);
            }
            self.bytes[self.len] = if (b' '..=b'~').contains(&byte) {
                byte
            } else {
                b'?'
            };
            self.len += 1;
        }
        Ok(())
    }
}

fn boot_error_errno(error: &io::Error) -> i32 {
    // io::Error::other and transparent selection errors may hide raw_os_error
    // on the outer value. Inspect the retained actual error objects, never
    // parse diagnostic text or infer an errno from a message.
    let mut current: &(dyn std::error::Error + 'static) = error;
    for _ in 0..16 {
        if let Some(io) = current.downcast_ref::<io::Error>() {
            if let Some(errno) = io.raw_os_error() {
                return errno;
            }
            if let Some(inner) = io.get_ref() {
                current = inner;
                continue;
            }
        }
        if let Some(crate::production_selection::SelectionError::Io(io)) =
            current.downcast_ref::<crate::production_selection::SelectionError>()
        {
            current = io;
            continue;
        }
        let Some(source) = current.source() else {
            break;
        };
        current = source;
    }
    0
}

fn boot_error_frame(
    stage: BootStage,
    error: &io::Error,
    native: Option<&str>,
) -> ([u8; 248], usize) {
    use std::fmt::Write as _;
    let mut detail = BootDetail {
        bytes: [0; BOOT_ERROR_DETAIL],
        len: 0,
    };
    if let Some(operation) = native {
        let _ = write!(&mut detail, "{operation}: {error}");
    } else {
        let _ = write!(&mut detail, "{error}");
    }
    if detail.len == 0 {
        let _ = detail.write_str("bootstrap error");
    }
    let mut frame = [0; 248];
    frame[..4].copy_from_slice(&[b'E', 1, stage as u8, detail.len as u8]);
    frame[4..8].copy_from_slice(&boot_error_errno(error).to_le_bytes());
    frame[8..8 + detail.len].copy_from_slice(&detail.bytes[..detail.len]);
    (frame, 8 + detail.len)
}

fn report_boot_error(stage: BootStage, error: &io::Error) {
    let native = if matches!(stage, BootStage::NativePrepare | BootStage::Devices) {
        // The native getter owns a static, bounded ASCII operation name and
        // preserves errno. It carries no path, identity or permission evidence.
        let pointer = unsafe { droidloom_factory_boot_operation() };
        if pointer.is_null() {
            None
        } else {
            let bytes = unsafe { std::ffi::CStr::from_ptr(pointer) }.to_bytes();
            (bytes.len() <= 96 && bytes.iter().all(|b| (b' '..=b'~').contains(b)))
                .then(|| std::str::from_utf8(bytes).ok())
                .flatten()
        }
    } else {
        None
    };
    let (frame, size) = boot_error_frame(stage, error, native);
    // One <= PIPE_BUF frame to the original board PID 1 pipe. No second
    // channel, global log, dynamic path, role transition or ready token exists.
    for _ in 0..4 {
        let count = unsafe { libc::write(libc::STDOUT_FILENO, frame.as_ptr().cast(), size) };
        if count >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            break;
        }
    }
}

fn flush_boot_ready(output: &mut impl Write) -> io::Result<()> {
    output.write_all(b"F")?;
    output.flush()
}

/// Serve fresh original namespace generations from the boot's kernel lineage.
/// Only board PID 1 can create this role; ordinary service units cannot enter it.
pub fn run_instance_factory(shutdown: &AtomicBool) -> io::Result<()> {
    let mut stage = BootStage::Selected;
    let bootstrap = (|| {
        let selected = SharedKernelLauncher::read()?
            .ok_or_else(|| invalid("public selected release is absent"))?;
        stage = BootStage::Executable;
        if !selected.entry_program()?.matches_current_process()? {
            return Err(invalid(
                "boot factory does not execute the published original manager",
            ));
        }
        stage = BootStage::NativePrepare;
        cv(unsafe { droidloom_factory_prepare() })?;
        stage = BootStage::Devices;
        cv(unsafe { droidloom_factory_device_directory() })?;
        stage = BootStage::Publication;
        let publication = boot_identity::Publication::publish()?;
        stage = BootStage::Listener;
        let listener = Listener::bind()?;
        // Validate the sink while the inherited pipe can still report failure.
        stage = BootStage::Sink;
        let sink = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open("/dev/null")?;
        let metadata = sink.metadata()?;
        if !metadata.file_type().is_char_device() || metadata.rdev() != libc::makedev(1, 3) {
            return Err(invalid(
                "factory standard output is not the original null device",
            ));
        }
        stage = BootStage::Ready;
        {
            let mut output = std::io::stdout().lock();
            flush_boot_ready(&mut output)?;
        }
        // The F byte is now in the original pipe before fd 1 can name null.
        cv(unsafe { libc::dup2(sink.as_raw_fd(), libc::STDOUT_FILENO) })?;
        drop(sink);
        Ok((selected, publication, listener))
    })();
    let (_selected, publication, listener) = match bootstrap {
        Ok(ready) => ready,
        Err(error) => {
            report_boot_error(stage, &error);
            return Err(error);
        }
    };
    let mut adoption = None;
    while !shutdown.load(Ordering::Relaxed) {
        publication.revalidate()?;
        let Some(channel) = listener.accept()? else {
            continue;
        };
        let peer = match Peer::acquire(&channel, CLIENT_SELINUX, CLIENT_APPARMOR) {
            Ok(peer) => peer,
            Err(_) => continue,
        };
        let Ok(Some((hello, hello_fds))) = receive(&channel, Duration::from_secs(5)) else {
            continue;
        };
        if &hello != host_mount::REQUEST || !hello_fds.is_empty() {
            let _ = send(&channel, FAILED, &[]);
            continue;
        }
        if let Err(error) = host_mount::serve(&channel) {
            cv(unsafe { droidloom_factory_context() })?;
            eprintln!("fixed host namespace response failed before birth: {error}");
            continue;
        }
        let Ok(Some((tag, fds))) = receive(&channel, Duration::from_secs(10)) else {
            continue;
        };
        if adoption::Adoption::request(&tag) {
            if adoption.is_some() || fds.len() != 1 {
                let _ = send(&channel, FAILED, &[]);
                continue;
            }
            let descriptor = fds.into_iter().next().unwrap();
            adoption = Some(adoption::Adoption::accept(&channel, &peer, descriptor)?);
            continue;
        }
        if &tag != START || !fds.is_empty() {
            continue;
        }
        let Some(adopted) = &adoption else {
            let _ = send(&channel, FAILED, &[]);
            continue;
        };
        if let Err(error) = serve_generation(&channel, peer, &listener, adopted) {
            let _ = send(&channel, FAILED, &[]);
            // Published original pins remain a closed slot on failure; a failed
            // generation is never silently replaced with a new one.
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query_test_address() -> (libc::sockaddr_un, libc::socklen_t) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let value = format!(
            "droidloom-query-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let mut name: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        name.sun_family = libc::AF_UNIX as libc::sa_family_t;
        assert!(value.len() + 1 < name.sun_path.len());
        for (slot, byte) in name.sun_path[1..].iter_mut().zip(value.bytes()) {
            *slot = byte as libc::c_char;
        }
        let length =
            (std::mem::size_of::<libc::sa_family_t>() + 1 + value.len()) as libc::socklen_t;
        (name, length)
    }
    fn query_test_listener(name: &libc::sockaddr_un, length: libc::socklen_t) -> File {
        let raw = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        cv(raw).unwrap();
        let file = unsafe { File::from_raw_fd(raw) };
        cv(unsafe { libc::bind(raw, (name as *const libc::sockaddr_un).cast(), length) }).unwrap();
        cv(unsafe { libc::listen(raw, 0) }).unwrap();
        file
    }
    fn query_test_accept(listener: &File) -> io::Result<File> {
        let raw = unsafe {
            libc::accept4(
                listener.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            )
        };
        cv(raw)?;
        Ok(unsafe { File::from_raw_fd(raw) })
    }
    fn query_test_peer(channel: &File) -> (libc::ucred, File) {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut size = std::mem::size_of_val(&cred) as libc::socklen_t;
        cv(unsafe {
            libc::getsockopt(
                channel.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut size,
            )
        })
        .unwrap();
        assert_eq!(size as usize, std::mem::size_of_val(&cred));
        let mut raw = -1_i32;
        let mut size = std::mem::size_of_val(&raw) as libc::socklen_t;
        cv(unsafe {
            libc::getsockopt(
                channel.as_raw_fd(),
                libc::SOL_SOCKET,
                77,
                (&mut raw as *mut i32).cast(),
                &mut size,
            )
        })
        .unwrap();
        assert_eq!(size as usize, std::mem::size_of_val(&raw));
        assert!(raw >= 0);
        (cred, unsafe { File::from_raw_fd(raw) })
    }

    #[test]
    fn query_endpoint_connects_with_nonblocking_original_peer_description() {
        let (name, length) = query_test_address();
        let listener = query_test_listener(&name, length);
        let connected =
            query_socket_until(&name, length, Instant::now() + Duration::from_secs(2)).unwrap();
        let _accepted = query_test_accept(&listener).unwrap();
        assert_ne!(
            unsafe { libc::fcntl(connected.as_raw_fd(), libc::F_GETFL) } & libc::O_NONBLOCK,
            0
        );
        assert_ne!(
            unsafe { libc::fcntl(connected.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let (cred, peer) = query_test_peer(&connected);
        assert_eq!(cred.pid, unsafe { libc::getpid() });
        assert_eq!(cred.uid, unsafe { libc::getuid() });
        assert_eq!(cred.gid, unsafe { libc::getgid() });
        assert_eq!(identity(&peer).unwrap(), identity(&self_pidfd()).unwrap());
        assert!(!ended(&peer).unwrap());
    }

    #[test]
    fn query_endpoint_full_backlog_is_not_a_pending_or_successful_connection() {
        let (name, length) = query_test_address();
        let listener = query_test_listener(&name, length);
        let _queued =
            query_socket_until(&name, length, Instant::now() + Duration::from_secs(2)).unwrap();
        let begin = Instant::now();
        let error = query_socket_until(&name, length, begin + Duration::from_secs(2)).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EAGAIN));
        assert!(begin.elapsed() < Duration::from_secs(1));
        let _accepted = query_test_accept(&listener).unwrap();
        assert_eq!(
            query_test_accept(&listener).unwrap_err().raw_os_error(),
            Some(libc::EAGAIN),
            "the failed connect must not leave a second pending connection"
        );
    }

    #[test]
    fn query_endpoint_expired_deadline_cannot_queue_a_connection() {
        let (name, length) = query_test_address();
        let listener = query_test_listener(&name, length);
        assert_eq!(
            query_socket_until(&name, length, Instant::now())
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            query_test_accept(&listener).unwrap_err().raw_os_error(),
            Some(libc::EAGAIN)
        );
    }

    struct QueryTestChild {
        pid: i32,
        pidfd: File,
        reaped: bool,
    }
    impl Drop for QueryTestChild {
        fn drop(&mut self) {
            if !self.reaped {
                unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        self.pidfd.as_raw_fd(),
                        libc::SIGKILL,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    );
                }
                loop {
                    let rc = unsafe { libc::waitpid(self.pid, std::ptr::null_mut(), 0) };
                    if rc >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                        break;
                    }
                }
            }
        }
    }
    #[test]
    fn query_endpoint_tracks_actual_peer_retirement_and_refuses_its_dead_listener() {
        let (name, length) = query_test_address();
        let (mut ready_read, ready_write) = boot_pipe();
        let (control_read, mut control_write) = boot_pipe();
        let pid = unsafe { libc::fork() };
        cv(pid).unwrap();
        if pid == 0 {
            // No allocation or Rust unwinding after fork in this test child.
            // The private listener is born here, so SO_PEERPIDFD must identify
            // this actual child rather than the process running the tests.
            unsafe {
                libc::close(ready_read.as_raw_fd());
                libc::close(control_write.as_raw_fd());
                let raw = libc::socket(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                    0,
                );
                if raw < 0
                    || libc::bind(raw, (&name as *const libc::sockaddr_un).cast(), length) != 0
                    || libc::listen(raw, 0) != 0
                    || libc::write(ready_write.as_raw_fd(), b"R".as_ptr().cast(), 1) != 1
                {
                    libc::_exit(81);
                }
                let mut control = libc::pollfd {
                    fd: control_read.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let mut byte = 0_u8;
                let ok = libc::poll(&mut control, 1, 5000) == 1
                    && libc::read(control.fd, (&mut byte as *mut u8).cast(), 1) == 1
                    && byte == b'X';
                libc::close(raw);
                libc::_exit(if ok { 0 } else { 82 });
            }
        }
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        assert!(raw >= 0, "{}", io::Error::last_os_error());
        let mut child = QueryTestChild {
            pid,
            pidfd: unsafe { File::from_raw_fd(raw as i32) },
            reaped: false,
        };
        drop(ready_write);
        drop(control_read);
        assert!(wait(&ready_read, libc::POLLIN, Duration::from_secs(2)).unwrap());
        let mut byte = [0_u8; 1];
        ready_read.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"R");
        let connected =
            query_socket_until(&name, length, Instant::now() + Duration::from_secs(2)).unwrap();
        let (cred, peer) = query_test_peer(&connected);
        assert_eq!(cred.pid, pid);
        assert_eq!(identity(&peer).unwrap(), identity(&child.pidfd).unwrap());
        assert!(!ended(&peer).unwrap());
        control_write.write_all(b"X").unwrap();
        assert!(wait(&peer, libc::POLLIN, Duration::from_secs(3)).unwrap());
        let mut status = 0_i32;
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
            pid
        );
        child.reaped = true;
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
        assert!(ended(&peer).unwrap());
        assert!(ended(&child.pidfd).unwrap());
        assert_eq!(
            query_socket_until(&name, length, Instant::now() + Duration::from_secs(2))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ECONNREFUSED)
        );
    }

    fn boot_pipe() -> (File, File) {
        let mut fds = [-1; 2];
        cv(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) }).unwrap();
        (unsafe { File::from_raw_fd(fds[0]) }, unsafe {
            File::from_raw_fd(fds[1])
        })
    }

    #[test]
    fn boot_ready_flush_reaches_original_pipe_before_writer_is_dropped() {
        let (mut read, write) = boot_pipe();
        let mut buffered = std::io::BufWriter::with_capacity(64, write);
        flush_boot_ready(&mut buffered).unwrap();
        let mut actual = [0; 1];
        read.read_exact(&mut actual).unwrap();
        assert_eq!(actual, *b"F");
        // The buffered writer is deliberately still alive. A write_all-only
        // announcement leaves the original pipe empty at this exact point.
        assert!(buffered.buffer().is_empty());
    }

    #[test]
    fn boot_error_keeps_errno_through_actual_io_and_selection_wrappers() {
        let wrapped = io::Error::other(io::Error::other(
            crate::production_selection::SelectionError::Io(io::Error::from_raw_os_error(
                libc::EACCES,
            )),
        ));
        let (frame, size) = boot_error_frame(BootStage::Publication, &wrapped, None);
        assert_eq!(&frame[..3], &[b'E', 1, 5]);
        assert_eq!(&frame[4..8], &libc::EACCES.to_le_bytes());
        assert!(size <= frame.len());
        assert_eq!(boot_error_errno(&io::Error::other("opaque failure")), 0);
    }

    #[test]
    fn boot_error_keeps_native_errno_and_a_bounded_printable_frame() {
        let error = io::Error::from_raw_os_error(libc::EACCES);
        let (frame, size) = boot_error_frame(BootStage::NativePrepare, &error, Some("aa-current"));
        assert_eq!(&frame[..3], &[b'E', 1, 3]);
        assert_eq!(&frame[4..8], &libc::EACCES.to_le_bytes());
        assert_eq!(size, 8 + usize::from(frame[3]));
        assert!(
            std::str::from_utf8(&frame[8..size])
                .unwrap()
                .starts_with("aa-current: ")
        );
        let long = io::Error::other("bad\n\u{001b}\u{2603}".repeat(200));
        let (frame, size) = boot_error_frame(BootStage::Publication, &long, None);
        assert_eq!(size, 248);
        assert_eq!(&frame[4..8], &0i32.to_le_bytes());
        assert!(frame[8..size].iter().all(|b| (b' '..=b'~').contains(b)));
    }

    fn pair() -> (File, File) {
        let mut fds = [-1; 2];
        cv(unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        })
        .unwrap();
        (unsafe { File::from_raw_fd(fds[0]) }, unsafe {
            File::from_raw_fd(fds[1])
        })
    }
    fn self_pidfd() -> File {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
        assert!(fd >= 0, "{}", io::Error::last_os_error());
        unsafe { File::from_raw_fd(fd as i32) }
    }
    #[test]
    fn native_birth_packet_preserves_original_pidfd_and_cloexec() {
        let (a, b) = pair();
        let original = self_pidfd();
        send(&a, BIRTH, &[&original]).unwrap();
        let (tag, received) = receive(&b, Duration::from_secs(1)).unwrap().unwrap();
        assert_eq!(&tag, BIRTH);
        assert_eq!(received.len(), 1);
        assert_eq!(
            identity(&received[0]).unwrap(),
            identity(&original).unwrap()
        );
        assert!(!ended(&received[0]).unwrap());
        assert_ne!(
            unsafe { libc::fcntl(received[0].as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
    }
    #[test]
    fn native_peer_pidfd_identifies_the_original_socket_creator() {
        let (a, _b) = pair();
        let mut raw = -1i32;
        let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
        cv(unsafe {
            libc::getsockopt(
                a.as_raw_fd(),
                libc::SOL_SOCKET,
                77,
                (&mut raw as *mut i32).cast(),
                &mut length,
            )
        })
        .unwrap();
        assert_eq!(length as usize, std::mem::size_of::<i32>());
        assert!(raw >= 0);
        let held = unsafe { File::from_raw_fd(raw) };
        assert_eq!(identity(&held).unwrap(), identity(&self_pidfd()).unwrap());
        assert!(!ended(&held).unwrap());
        assert!(
            Peer::acquire(&a, CLIENT_SELINUX, CLIENT_APPARMOR).is_err(),
            "an ordinary host test process cannot impersonate the production launcher"
        );
    }
    #[test]
    fn closed_or_truncated_native_packets_do_not_complete_a_generation() {
        let (a, b) = pair();
        assert_eq!(
            unsafe {
                libc::send(
                    a.as_raw_fd(),
                    b"DLDONE01!".as_ptr().cast(),
                    9,
                    libc::MSG_NOSIGNAL,
                )
            },
            9
        );
        assert!(receive(&b, Duration::from_secs(1)).is_err());
        drop(a);
        assert!(receive(&b, Duration::from_secs(1)).is_err());
    }
    #[test]
    fn extra_native_rights_are_rejected_and_closed() {
        // A private table makes the leak check independent of parallel tests.
        cv(unsafe { libc::unshare(libc::CLONE_FILES) }).unwrap();
        let (a, b) = pair();
        let first = self_pidfd();
        let second = self_pidfd();
        let before = std::fs::read_dir("/proc/thread-self/fd").unwrap().count();
        let fds = [first.as_raw_fd(), second.as_raw_fd()];
        let mut io = libc::iovec {
            iov_base: BIRTH.as_ptr().cast_mut().cast(),
            iov_len: 8,
        };
        let mut control = [0usize; 16];
        let mut packet = unsafe { std::mem::zeroed::<libc::msghdr>() };
        packet.msg_iov = &mut io;
        packet.msg_iovlen = 1;
        packet.msg_control = control.as_mut_ptr().cast();
        packet.msg_controllen =
            unsafe { libc::CMSG_SPACE(std::mem::size_of_val(&fds) as u32) } as usize;
        unsafe {
            let header = libc::CMSG_FIRSTHDR(&packet);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(&fds) as u32) as usize;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(header),
                std::mem::size_of_val(&fds),
            );
            assert_eq!(libc::sendmsg(a.as_raw_fd(), &packet, libc::MSG_NOSIGNAL), 8);
        }
        assert!(receive(&b, Duration::from_secs(1)).is_err());
        assert_eq!(
            std::fs::read_dir("/proc/thread-self/fd").unwrap().count(),
            before
        );
    }
}
