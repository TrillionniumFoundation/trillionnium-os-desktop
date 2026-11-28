//! Linux transport details. This module adds no filesystem path authority.
use super::{CAPACITY, RECORD_BYTES, deadline, ensure, invalid};
use std::fs::File;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::time::Instant;

const SO_PEERPIDFD: i32 = 77;
const TMPFS_MAGIC: libc::c_long = 0x0102_1994;
const F_SEAL_EXEC: i32 = 0x20;

pub(super) struct Received {
    pub(super) bytes: [u8; RECORD_BYTES],
    pub(super) fds: Vec<OwnedFd>,
}

pub(super) struct Connection {
    socket: OwnedFd,
    pidfd: OwnedFd,
    peer: libc::ucred,
}

impl Connection {
    pub(super) fn new(socket: OwnedFd) -> io::Result<Self> {
        ensure(
            option(&socket, libc::SO_DOMAIN)? == libc::AF_UNIX
                && option(&socket, libc::SO_TYPE)? == libc::SOCK_SEQPACKET
                && option(&socket, libc::SO_ACCEPTCONN)? == 0,
            "output transport requires a connected Unix sequenced socket",
        )?;
        let peer: libc::ucred = socket_option(&socket, libc::SO_PEERCRED)?;
        ensure(peer.pid > 0, "output peer lacks a real PID")?;
        let raw: RawFd = socket_option(&socket, SO_PEERPIDFD)?;
        ensure(raw >= 0, "output peer lacks a real pidfd")?;
        // SO_PEERPIDFD returns a newly owned descriptor on success.
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw) };
        let status = cv(unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFL) })?;
        cv(unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, status | libc::O_NONBLOCK) })?;
        let flags = cv(unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFD) })?;
        cv(unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) })?;
        let value = Self {
            socket,
            pidfd,
            peer,
        };
        value.revalidate()?;
        Ok(value)
    }

    pub(super) fn uid(&self) -> u32 {
        self.peer.uid
    }

    pub(super) fn revalidate(&self) -> io::Result<()> {
        let peer: libc::ucred = socket_option(&self.socket, libc::SO_PEERCRED)?;
        ensure(
            (peer.pid, peer.uid, peer.gid) == (self.peer.pid, self.peer.uid, self.peer.gid),
            "original output socket credential identity changed",
        )?;
        let mut checks = [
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
        loop {
            let n = unsafe { libc::poll(checks.as_mut_ptr(), checks.len() as _, 0) };
            if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            cv(n)?;
            break;
        }
        ensure(
            checks[0].revents == 0
                && checks[1].revents
                    & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)
                    == 0,
            "original output peer or connection retired",
        )
    }

    pub(super) fn poll_once(&self, backend: Option<BorrowedFd<'_>>) -> io::Result<()> {
        self.revalidate()?;
        let mut fds = [
            libc::pollfd {
                fd: self.socket.as_raw_fd(),
                events: libc::POLLIN | libc::POLLRDHUP,
                revents: 0,
            },
            libc::pollfd {
                fd: self.pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: backend.map_or(-1, |f| f.as_raw_fd()),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 100) };
        if n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(io::Error::last_os_error());
        }
        self.revalidate()
    }

    pub(super) fn wait(&self, backend: Option<BorrowedFd<'_>>, until: Instant) -> io::Result<()> {
        loop {
            deadline(until)?;
            self.revalidate()?;
            let mut fds = [
                libc::pollfd {
                    fd: self.socket.as_raw_fd(),
                    events: libc::POLLIN | libc::POLLRDHUP,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.pidfd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: backend.map_or(-1, |f| f.as_raw_fd()),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let ms = until
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(1, 100) as i32;
            let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, ms) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            self.revalidate()?;
            if n > 0 {
                return Ok(());
            }
        }
    }

    pub(super) fn receive(&self) -> io::Result<Option<Received>> {
        let mut bytes = [0u8; RECORD_BYTES + 1];
        // Aligned ancillary storage; at most four descriptors can be installed.
        // MSG_CTRUNC is terminal and the kernel closes any excess SCM_RIGHTS.
        let mut control = [0usize; 4];
        let mut iov = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        let mut message: libc::msghdr = unsafe { mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = mem::size_of_val(&control);
        let received = loop {
            let n = unsafe {
                libc::recvmsg(
                    self.socket.as_raw_fd(),
                    &mut message,
                    libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                )
            };
            if n >= 0 {
                break n as usize;
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::WouldBlock => return Ok(None),
                io::ErrorKind::Interrupted => continue,
                _ => return Err(error),
            }
        };
        // Own every delivered fd before inspecting the record, so all rejection
        // paths (including oversize and ancillary truncation) close all of them.
        let mut fds = Vec::new();
        let mut unexpected = false;
        unsafe {
            let mut current = libc::CMSG_FIRSTHDR(&message);
            while !current.is_null() {
                let header = &*current;
                let base = libc::CMSG_LEN(0) as usize;
                if header.cmsg_len < base {
                    return Err(invalid("invalid kernel ancillary header length"));
                }
                let size = header.cmsg_len - base;
                if header.cmsg_level == libc::SOL_SOCKET && header.cmsg_type == libc::SCM_RIGHTS {
                    ensure(
                        size % mem::size_of::<RawFd>() == 0,
                        "unaligned descriptor payload",
                    )?;
                    for i in 0..size / mem::size_of::<RawFd>() {
                        let raw = libc::CMSG_DATA(current)
                            .cast::<RawFd>()
                            .add(i)
                            .read_unaligned();
                        ensure(raw >= 0, "invalid received descriptor")?;
                        fds.push(OwnedFd::from_raw_fd(raw));
                    }
                } else {
                    unexpected = true;
                }
                current = libc::CMSG_NXTHDR(&message, current);
            }
        }
        ensure(
            received == RECORD_BYTES
                && message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) == 0
                && !unexpected,
            "output requires one exact record without extra ancillary data",
        )?;
        let bytes = bytes[..RECORD_BYTES].try_into().unwrap();
        Ok(Some(Received { bytes, fds }))
    }

    pub(super) fn send(&self, bytes: &[u8; RECORD_BYTES], until: Instant) -> io::Result<()> {
        loop {
            deadline(until)?;
            self.revalidate()?;
            let n = unsafe {
                libc::send(
                    self.socket.as_raw_fd(),
                    bytes.as_ptr().cast(),
                    bytes.len(),
                    libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                )
            };
            if n >= 0 {
                return ensure(
                    n as usize == bytes.len(),
                    "partial sequenced output response",
                );
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => {
                    let millis = until.saturating_duration_since(Instant::now()).as_millis();
                    let mut p = libc::pollfd {
                        fd: self.socket.as_raw_fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let n =
                        unsafe { libc::poll(&mut p, 1, millis.clamp(1, i32::MAX as u128) as i32) };
                    if n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                        return Err(io::Error::last_os_error());
                    }
                }
                _ => return Err(error),
            }
        }
    }

    pub(super) fn shutdown(&self) {
        unsafe {
            libc::shutdown(self.socket.as_raw_fd(), libc::SHUT_RDWR);
        }
    }
}

#[derive(PartialEq, Eq)]
struct MemoryIdentity {
    device: u64,
    inode: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    bytes: u64,
    seals: i32,
}

pub(super) struct Memory {
    file: File,
    identity: MemoryIdentity,
}

impl Memory {
    pub(super) fn new(fd: OwnedFd, producer_uid: u32) -> io::Result<Self> {
        let file = File::from(fd);
        let identity = Self::identity(&file)?;
        ensure(
            identity.uid == producer_uid,
            "shared output memory belongs to a different uid",
        )?;
        Ok(Self { file, identity })
    }

    fn identity(file: &File) -> io::Result<MemoryIdentity> {
        let m = file.metadata()?;
        let mut fs: libc::statfs = unsafe { mem::zeroed() };
        cv(unsafe { libc::fstatfs(file.as_raw_fd(), &mut fs) })?;
        let seals = cv(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) })?;
        let flags = cv(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) })?;
        let required = libc::F_SEAL_SEAL | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
        ensure(
            m.file_type().is_file()
                && m.nlink() == 0
                && m.len() == CAPACITY as u64
                && fs.f_type == TMPFS_MAGIC
                && seals & required == required
                && seals & !(required | F_SEAL_EXEC) == 0
                && flags & libc::O_ACCMODE == libc::O_RDONLY,
            "shared PCM descriptor is not the read-only view of the bounded producer memfd",
        )?;
        Ok(MemoryIdentity {
            device: m.dev(),
            inode: m.ino(),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            links: m.nlink(),
            bytes: m.len(),
            seals,
        })
    }

    pub(super) fn revalidate(&self) -> io::Result<()> {
        ensure(
            Self::identity(&self.file)? == self.identity,
            "shared PCM inode, bounds, access or seals changed",
        )
    }

    pub(super) fn snapshot(&self, bytes: usize) -> io::Result<Vec<u8>> {
        ensure(
            bytes > 0 && bytes <= CAPACITY && bytes % super::FRAME_BYTES == 0,
            "invalid PCM snapshot bound",
        )?;
        self.revalidate()?;
        let mut copy = vec![0; bytes];
        self.file.read_exact_at(&mut copy, 0)?;
        self.revalidate()?;
        // Mutable payload mtime/ctime are not frozen identities. Coherence
        // relies on the source-bound producer's one-in-flight-block protocol,
        // not on pretending that a writable memfd is an immutable artifact.
        Ok(copy)
    }
}

fn option(fd: &OwnedFd, name: i32) -> io::Result<i32> {
    socket_option(fd, name)
}

fn socket_option<T: Copy>(fd: &OwnedFd, name: i32) -> io::Result<T> {
    let mut value: T = unsafe { mem::zeroed() };
    let mut bytes = mem::size_of::<T>() as libc::socklen_t;
    cv(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            name,
            (&mut value as *mut T).cast(),
            &mut bytes,
        )
    })?;
    ensure(
        bytes as usize == mem::size_of::<T>(),
        "unexpected kernel socket option shape",
    )?;
    Ok(value)
}

fn cv(value: i32) -> io::Result<i32> {
    if value < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(value)
    }
}
