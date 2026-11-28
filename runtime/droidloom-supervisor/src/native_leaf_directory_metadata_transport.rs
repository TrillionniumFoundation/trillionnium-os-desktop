//! Bounded metadata-only frames. Actual peer capabilities are checked by the
//! callers; framing never constructs an owner or a successful observation.
//! Every received descriptor is adopted before any rejection, including
//! truncated control messages. Application directories never go to the broker.
use crate::native_leaf_directory_metadata::{MAGIC, MAX_BEGIN_BYTES};
use serde::{Serialize, de::DeserializeOwned};
use std::fs::File;
use std::io;
use std::mem;
use std::os::fd::{FromRawFd, RawFd};
use std::time::Instant;

const HEADER: usize = 12;
const MAX_FDS: usize = 4;
fn bad(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

pub(crate) struct Received<T> {
    pub(crate) value: T,
    pub(crate) files: Vec<File>,
    pub(crate) peer: libc::ucred,
}
fn same(a: libc::ucred, b: libc::ucred) -> bool {
    a.pid == b.pid && a.uid == b.uid && a.gid == b.gid
}
pub(crate) fn enable_credentials(fd: RawFd) -> io::Result<()> {
    let one = 1_i32;
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&one as *const i32).cast(),
            mem::size_of_val(&one) as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
/// The child enabled credentials before publication. Relays and the client
/// only read these three fixed options; they do not alter the child's socket.
pub(crate) fn require_seqpacket(fd: RawFd) -> io::Result<()> {
    for (option, expected) in [
        (libc::SO_TYPE, libc::SOCK_SEQPACKET),
        (libc::SO_DOMAIN, libc::AF_UNIX),
        (libc::SO_PASSCRED, 1),
    ] {
        let mut value = 0_i32;
        let mut bytes = mem::size_of_val(&value) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                (&mut value as *mut i32).cast(),
                &mut bytes,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if bytes as usize != mem::size_of_val(&value) || value != expected {
            return Err(bad("metadata private channel shape differs"));
        }
    }
    Ok(())
}
pub(crate) fn is_request(fd: RawFd) -> io::Result<bool> {
    let mut first = 0_u8;
    let n = unsafe {
        libc::recv(
            fd,
            (&mut first as *mut u8).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "metadata classify EOF",
        ));
    }
    Ok(first == MAGIC[0])
}
fn wait(fd: RawFd, event: i16, end: Instant) -> io::Result<()> {
    loop {
        let left = end.checked_duration_since(Instant::now()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::TimedOut, "metadata original end elapsed")
        })?;
        let mut item = libc::pollfd {
            fd,
            events: event,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut item, 1, left.as_millis().clamp(1, 20) as i32) };
        if result < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if result == 0 {
            continue;
        }
        if item.revents & libc::POLLNVAL != 0 {
            return Err(bad("metadata socket invalid"));
        }
        // Let the actual recv/send observe EOF and retain any queued reply.
        if item.revents & (event | libc::POLLHUP | libc::POLLERR) != 0 {
            return Ok(());
        }
    }
}
fn encode<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    let body = serde_json::to_vec(value).map_err(|e| bad(&e.to_string()))?;
    if body.is_empty() || body.len() > MAX_BEGIN_BYTES {
        return Err(bad("metadata frame body exceeds bound"));
    }
    let mut bytes = Vec::with_capacity(HEADER + body.len());
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&(body.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&body);
    Ok(bytes)
}
fn header(bytes: &[u8]) -> io::Result<usize> {
    if bytes.len() < HEADER || &bytes[..8] != MAGIC {
        return Err(bad("metadata frame magic differs"));
    }
    let n = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
    if n == 0 || n > MAX_BEGIN_BYTES {
        return Err(bad("metadata frame length differs"));
    }
    Ok(n)
}
fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> io::Result<T> {
    let value: T = serde_json::from_slice(bytes).map_err(|e| bad(&e.to_string()))?;
    if serde_json::to_vec(&value).map_err(|e| bad(&e.to_string()))? != bytes {
        return Err(bad("metadata frame is not its complete canonical encoding"));
    }
    Ok(value)
}
fn send(fd: RawFd, bytes: &[u8], files: &[RawFd], end: Instant, packet: bool) -> io::Result<()> {
    if files.len() > MAX_FDS || files.iter().any(|f| *f < 0) {
        return Err(bad("metadata outgoing FD count differs"));
    }
    let mut used = 0;
    while used < bytes.len() {
        if Instant::now() >= end {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "metadata send original end",
            ));
        }
        let mut iov = libc::iovec {
            iov_base: bytes[used..].as_ptr().cast_mut().cast(),
            iov_len: bytes.len() - used,
        };
        let mut control = [0_usize; 32];
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if used == 0 && !files.is_empty() {
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen =
                unsafe { libc::CMSG_SPACE(mem::size_of_val(files) as u32) } as usize;
            let h = unsafe { libc::CMSG_FIRSTHDR(&msg) };
            unsafe {
                (*h).cmsg_level = libc::SOL_SOCKET;
                (*h).cmsg_type = libc::SCM_RIGHTS;
                (*h).cmsg_len = libc::CMSG_LEN(mem::size_of_val(files) as u32) as usize;
                std::ptr::copy_nonoverlapping(
                    files.as_ptr(),
                    libc::CMSG_DATA(h).cast::<RawFd>(),
                    files.len(),
                );
            }
        }
        let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                wait(fd, libc::POLLOUT, end)?;
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "metadata frame made no progress",
            ));
        }
        if packet && n as usize != bytes.len() {
            return Err(bad("metadata packet was only partly sent"));
        }
        // A positive stream send has already transferred the SCM rights.
        used += n as usize;
    }
    Ok(())
}
pub(crate) fn send_stream<T: Serialize>(
    fd: RawFd,
    value: &T,
    files: &[RawFd],
    end: Instant,
) -> io::Result<()> {
    send(fd, &encode(value)?, files, end, false)
}
pub(crate) fn send_packet<T: Serialize>(
    fd: RawFd,
    value: &T,
    files: &[RawFd],
    end: Instant,
) -> io::Result<()> {
    send(fd, &encode(value)?, files, end, true)
}

fn recv_once(
    fd: RawFd,
    output: &mut [u8],
    end: Instant,
) -> io::Result<(usize, Vec<File>, libc::ucred)> {
    loop {
        if Instant::now() >= end {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "metadata receive original end",
            ));
        }
        let mut control = [0_usize; 64];
        let mut iov = libc::iovec {
            iov_base: output.as_mut_ptr().cast(),
            iov_len: output.len(),
        };
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = mem::size_of_val(&control);
        let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                wait(fd, libc::POLLIN, end)?;
                continue;
            }
            return Err(e);
        }
        let mut files = Vec::new();
        let mut peer = None;
        let mut invalid = false;
        let mut h = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        while !h.is_null() {
            let c = unsafe { &*h };
            let base = unsafe { libc::CMSG_LEN(0) } as usize;
            if c.cmsg_len < base {
                invalid = true;
                break;
            }
            let length = c.cmsg_len - base;
            if c.cmsg_level == libc::SOL_SOCKET && c.cmsg_type == libc::SCM_RIGHTS {
                invalid |= length % mem::size_of::<RawFd>() != 0;
                for i in 0..length / mem::size_of::<RawFd>() {
                    let raw = unsafe {
                        std::ptr::read_unaligned(libc::CMSG_DATA(h).cast::<RawFd>().add(i))
                    };
                    if raw < 0 {
                        invalid = true;
                    } else {
                        files.push(unsafe { File::from_raw_fd(raw) });
                    }
                }
            } else if c.cmsg_level == libc::SOL_SOCKET
                && c.cmsg_type == libc::SCM_CREDENTIALS
                && length == mem::size_of::<libc::ucred>()
                && peer.is_none()
            {
                peer = Some(unsafe {
                    std::ptr::read_unaligned(libc::CMSG_DATA(h).cast::<libc::ucred>())
                });
            } else {
                invalid = true;
            }
            h = unsafe { libc::CMSG_NXTHDR(&msg, h) };
        }
        if invalid
            || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
            || files.len() > MAX_FDS
        {
            return Err(bad("metadata ancillary data differs"));
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "metadata original peer disconnected",
            ));
        }
        let peer = peer
            .filter(|p| p.pid > 1)
            .ok_or_else(|| bad("metadata actual SCM credentials absent"))?;
        return Ok((n as usize, files, peer));
    }
}
pub(crate) fn receive_packet<T: DeserializeOwned + Serialize>(
    fd: RawFd,
    end: Instant,
) -> io::Result<Received<T>> {
    let mut bytes = vec![0; HEADER + MAX_BEGIN_BYTES];
    let (n, files, peer) = recv_once(fd, &mut bytes, end)?;
    bytes.truncate(n);
    let count = header(&bytes)?;
    if bytes.len() != HEADER + count {
        return Err(bad("metadata packet length differs"));
    }
    Ok(Received {
        value: decode(&bytes[HEADER..])?,
        files,
        peer,
    })
}
pub(crate) fn receive_stream<T: DeserializeOwned + Serialize>(
    fd: RawFd,
    end: Instant,
) -> io::Result<Received<T>> {
    let mut head = [0_u8; HEADER];
    let mut used = 0;
    let mut files = Vec::new();
    let mut peer = None;
    while used < HEADER {
        let (n, mut received, actual) = recv_once(fd, &mut head[used..], end)?;
        if peer.is_some_and(|p| !same(p, actual)) || (used != 0 && !received.is_empty()) {
            return Err(bad("metadata stream peer or first SCM rights changed"));
        }
        peer = Some(actual);
        files.append(&mut received);
        used += n;
    }
    let mut body = vec![0; header(&head)?];
    used = 0;
    let peer = peer.unwrap();
    while used < body.len() {
        let (n, received, actual) = recv_once(fd, &mut body[used..], end)?;
        if !received.is_empty() || !same(peer, actual) {
            return Err(bad("metadata body carried rights or a different peer"));
        }
        used += n;
    }
    Ok(Received {
        value: decode(&body)?,
        files,
        peer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_leaf_directory_metadata::ChildFrame;
    use std::os::fd::AsRawFd;
    #[test]
    fn metadata_transport_actual_private_socket_preserves_one_frame_and_all_four_fds() {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        enable_credentials(a.as_raw_fd()).unwrap();
        enable_credentials(b.as_raw_fd()).unwrap();
        let files: Vec<_> = (0..4).map(|_| File::open("/dev/null").unwrap()).collect();
        let end = Instant::now() + std::time::Duration::from_secs(2);
        let frame = ChildFrame::Observe {
            nonce: [17; 16],
            sequence: 0,
        };
        send_stream(
            a.as_raw_fd(),
            &frame,
            &files.iter().map(AsRawFd::as_raw_fd).collect::<Vec<_>>(),
            end,
        )
        .unwrap();
        let result: Received<ChildFrame> = receive_stream(b.as_raw_fd(), end).unwrap();
        assert_eq!(result.files.len(), 4);
        assert_eq!(result.peer.pid, unsafe { libc::getpid() });
        assert!(matches!(
            result.value,
            ChildFrame::Observe {
                nonce: [17, ..],
                sequence: 0
            }
        ));
        for f in result.files {
            assert_ne!(
                unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
                0
            );
        }
        assert_ne!(MAGIC[0], b'{');
        assert_ne!(MAGIC[0], b'D');
    }
}
