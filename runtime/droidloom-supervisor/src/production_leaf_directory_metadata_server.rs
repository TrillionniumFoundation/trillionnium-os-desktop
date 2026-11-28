//! Fixed Main-bound broker handoff to an original-factory metadata child.
//! This server never accepts application directory FDs. Only the admitted
//! Working client sends those four descriptions directly to the born child.
use super::{ApplicationError, Result, external, protocol, query_io, reject, require};
use crate::main_custody::MainNodeIdentity;
use crate::native_leaf_directory_metadata::{Begin, Birth, ServerFrame};
use crate::native_leaf_directory_metadata_transport as transport;
use crate::production_selection::early_generation::EarlyApplicationAuthority;
use std::fs::File;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::time::Instant;

enum Peer {
    Physical(crate::control::package::NativeUiPeer),
    Preparation(crate::control::package::PreparationPeer),
}
impl Peer {
    fn bind(stream: &UnixStream, end: Instant) -> Result<Self> {
        if let Ok(peer) = crate::control::package::NativeUiPeer::bind(stream, end) {
            return Ok(Self::Physical(peer));
        }
        Ok(Self::Preparation(
            crate::control::package::PreparationPeer::bind(stream, end)?,
        ))
    }
    fn revalidate(&self, stream: &UnixStream, end: Instant) -> Result<()> {
        match self {
            Self::Physical(p) => p.revalidate(stream, end)?,
            Self::Preparation(p) => p.revalidate(stream, end)?,
        }
        Ok(())
    }
}
fn peer_pidfd(stream: &UnixStream, expected: libc::ucred) -> Result<File> {
    // Selected Linux SO_PEERPIDFD; the returned description is obtained from
    // the actual accepted socket, never from a caller-supplied numeric PID.
    const SO_PEERPIDFD: i32 = 77;
    let mut raw = -1_i32;
    let mut count = mem::size_of_val(&raw) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&mut raw as *mut i32).cast(),
            &mut count,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    if raw < 0 {
        return Err(reject("metadata accepted peer PIDFD absent"));
    }
    let file = unsafe { File::from_raw_fd(raw) };
    require(
        count as usize == mem::size_of_val(&raw),
        "metadata accepted peer PIDFD size differs",
    )?;
    let actual = query_io::pidfd_info(&file)?;
    require(
        expected.pid > 1
            && expected.uid == 0
            && expected.gid == 0
            && actual.pid == expected.pid as u32
            && [
                actual.ruid,
                actual.rgid,
                actual.euid,
                actual.egid,
                actual.suid,
                actual.sgid,
                actual.fsuid,
                actual.fsgid,
            ] == [0; 8],
        "metadata original accepted stream credentials differ",
    )?;
    query_io::alive(&file)?;
    Ok(file)
}
fn factory_frame(
    endpoint: &crate::production_selection::FactoryQueryEndpoint,
    end: Instant,
) -> Result<(ServerFrame, Vec<File>)> {
    endpoint.revalidate()?;
    let actual = protocol::receive(endpoint.channel().as_raw_fd(), end)?;
    require(
        actual.peer.pid == endpoint.pid() as i32 && actual.peer.uid == 0 && actual.peer.gid == 0,
        "metadata reply was not sent by the same original factory",
    )?;
    let protocol::Message::FactoryLeafDirectoryReply { reply } = actual.message else {
        return Err(reject("metadata original factory response phase differs"));
    };
    endpoint.revalidate()?;
    Ok((reply, actual.files.into_iter().map(File::from).collect()))
}
fn terminal(file: &File) -> Result<()> {
    let mut p = libc::pollfd {
        fd: file.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut p, 1, 0) };
    require(
        rc == 1
            && p.revents & libc::POLLIN != 0
            && p.revents & (libc::POLLERR | libc::POLLNVAL) == 0,
        "metadata child PIDFD did not actually retire",
    )
}
fn same_birth(file: &File, birth: &Birth) -> Result<()> {
    require(
        MainNodeIdentity::of(&file.metadata()?) == birth.pidfd,
        "metadata helper PIDFD description changed",
    )
}

pub(crate) fn serve(
    stream: &UnixStream,
    authority: &EarlyApplicationAuthority<'_>,
    begin: Begin,
    actual_sender: libc::ucred,
    end: Instant,
) -> Result<()> {
    begin.validate().map_err(external)?;
    require(
        end > Instant::now()
            && end.saturating_duration_since(Instant::now())
                <= crate::native_leaf_directory_metadata::ROUND_LIMIT,
        "metadata owner exceeded the one original round",
    )?;
    let peer = Peer::bind(stream, end)?;
    let client = peer_pidfd(stream, actual_sender)?;
    peer.revalidate(stream, end)?;
    let before = authority
        .observe_main_custody(&begin.application().epoch, end)
        .map_err(external)?;
    require(
        &before == begin.main(),
        "metadata Begin differs from actual current Main and selected working data",
    )?;
    let endpoint = crate::production_selection::FactoryQueryEndpoint::connect_until(end)?;
    endpoint.revalidate()?;
    query_io::alive(&client)?;
    protocol::send(
        endpoint.channel().as_raw_fd(),
        &protocol::Message::FactoryLeafDirectoryRequest {
            begin: begin.clone(),
            client_pid: actual_sender.pid as u32,
        },
        &[client.as_raw_fd()],
        end,
    )?;
    // From this point EOF or a missing completed wait is an unknown owned
    // child outcome, never permission to replay this request on another peer.
    let mut retired = false;
    let result = (|| {
        let (ready, mut files) = factory_frame(&endpoint, end)?;
        let ServerFrame::Ready { nonce, birth } = ready else {
            return Err(reject("metadata original factory did not return Ready"));
        };
        require(
            nonce == begin.nonce() && files.len() == 2,
            "metadata Ready nonce/descriptors differ",
        )?;
        birth.validate(&begin).map_err(external)?;
        let helper = files.pop().unwrap();
        let direct = files.pop().unwrap();
        transport::require_seqpacket(direct.as_raw_fd())?;
        same_birth(&helper, &birth)?;
        query_io::alive(&helper)?;
        peer.revalidate(stream, end)?;
        query_io::alive(&client)?;
        transport::send_stream(
            stream.as_raw_fd(),
            &ServerFrame::Ready {
                nonce,
                birth: birth.clone(),
            },
            &[direct.as_raw_fd(), helper.as_raw_fd()],
            end,
        )?;
        drop(direct);
        let (complete, files) = factory_frame(&endpoint, end)?;
        let ServerFrame::Complete {
            nonce,
            birth: final_birth,
            observed_sha256,
            waitid_code,
            waitid_status,
        } = complete
        else {
            return Err(reject(
                "metadata original factory did not return its actual wait",
            ));
        };
        require(
            files.is_empty()
                && nonce == begin.nonce()
                && final_birth == birth
                && waitid_code == libc::CLD_EXITED
                && waitid_status == 0
                && observed_sha256.len() == 64
                && observed_sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "metadata source-owned wait/birth/complete digest differs",
        )?;
        same_birth(&helper, &birth)?;
        terminal(&helper)?;
        retired = true;
        peer.revalidate(stream, end)?;
        query_io::alive(&client)?;
        let after = authority
            .observe_main_custody(&begin.application().epoch, end)
            .map_err(external)?;
        require(
            before == after,
            "metadata actual Main changed across the original child round",
        )?;
        endpoint.revalidate()?;
        peer.revalidate(stream, end)?;
        query_io::alive(&client)?;
        transport::send_stream(
            stream.as_raw_fd(),
            &ServerFrame::Complete {
                nonce,
                birth: final_birth,
                observed_sha256,
                waitid_code,
                waitid_status,
            },
            &[],
            end,
        )?;
        Ok(())
    })();
    if result.is_err() && !retired {
        super::leaf_directory_metadata::retirement_unknown();
    }
    result
}
