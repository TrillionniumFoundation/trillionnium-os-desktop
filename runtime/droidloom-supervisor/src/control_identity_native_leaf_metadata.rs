//! A bounded directory-only round through the original normal factory.
//!
//! Application directory descriptions travel only on the helper's private
//! channel. The broker receives no directory FD. A reply becomes an observation
//! only after the source-bound broker reports the same helper's actual successful
//! waitid and the retained helper PIDFD independently reports retirement.
use super::*;
use crate::main_custody::MainNodeIdentity;
use crate::native_leaf_baseline_data::IdMapRange;
use crate::native_leaf_directory_metadata::{
    Begin, Birth, ChildFrame, DirectoryMetadata, Observed, ServerFrame,
};
use crate::native_leaf_directory_metadata_transport as transport;
use std::fs::File;
use std::os::fd::RawFd;

/// Created only by the actual round below. No comparison document can mint it.
/// The caller continues to own all four original directory descriptions.
pub(crate) struct ActualLeafDirectoryMetadata {
    directories: [DirectoryMetadata; 4],
}
impl ActualLeafDirectoryMetadata {
    pub(crate) fn directories(&self) -> &[DirectoryMetadata; 4] {
        &self.directories
    }
}

fn same_peer(actual: libc::ucred, pid: u32) -> Result<(), ControlError> {
    if actual.pid <= 1 || actual.pid as u32 != pid || actual.uid != 0 || actual.gid != 0 {
        return Err(ControlError::Invalid(
            "directory metadata frame came from another actual process or credentials".into(),
        ));
    }
    Ok(())
}

fn fixed_directory_fds(files: [&File; 4]) -> Result<[RawFd; 4], ControlError> {
    let raw = files.map(AsRawFd::as_raw_fd);
    for (index, fd) in raw.iter().enumerate() {
        // O_PATH needs no app_data_file getattr permission. The helper, rather
        // than this s0 process, observes the inode's directory type and metadata.
        let flags = unsafe { libc::fcntl(*fd, libc::F_GETFL) };
        let descriptor_flags = unsafe { libc::fcntl(*fd, libc::F_GETFD) };
        if flags < 0 || descriptor_flags < 0 {
            return Err(io_error(
                "check held metadata descriptor flags",
                io::Error::last_os_error(),
            ));
        }
        if flags & libc::O_PATH == 0
            || flags & libc::O_DIRECTORY == 0
            || flags & libc::O_ACCMODE != libc::O_RDONLY
            || descriptor_flags & libc::FD_CLOEXEC == 0
            || raw[..index].contains(fd)
        {
            return Err(ControlError::Invalid(
                "metadata requires four distinct held O_PATH/CLOEXEC descriptions".into(),
            ));
        }
    }
    Ok(raw)
}

fn require_helper_pidfd(file: &File, birth: &Birth) -> Result<(), ControlError> {
    // Linux 6.18 PIDFDs use pidfs. This is a filesystem/type check, not a signal,
    // proc-path reopen, or authority inferred from the serialized PID number.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut fs) } != 0 {
        return Err(io_error(
            "check metadata helper pidfs",
            io::Error::last_os_error(),
        ));
    }
    let actual = file
        .metadata()
        .map_err(|e| io_error("stat held metadata helper PIDFD", e))?;
    if fs.f_type != 0x5049_4446 || MainNodeIdentity::of(&actual) != birth.pidfd {
        return Err(ControlError::Invalid(
            "metadata helper PIDFD is not the original factory birth description".into(),
        ));
    }
    Ok(())
}

fn require_retired(file: &File) -> Result<(), ControlError> {
    let mut item = libc::pollfd {
        fd: file.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut item, 1, 0) };
    if rc < 0 {
        return Err(io_error(
            "observe metadata helper retirement",
            io::Error::last_os_error(),
        ));
    }
    if rc != 1
        || item.revents & libc::POLLIN == 0
        || item.revents & !(libc::POLLIN | libc::POLLHUP) != 0
    {
        return Err(ControlError::Invalid(
            "metadata completion lacks actual retained helper PIDFD retirement".into(),
        ));
    }
    Ok(())
}

fn completed(frame: &ServerFrame, birth: &Birth, observed: &Observed) -> Result<(), ControlError> {
    match frame {
        ServerFrame::Complete {
            nonce, birth: actual, observed_sha256, waitid_code, waitid_status,
        } if *nonce == observed.nonce && actual == birth
            && *observed_sha256 == observed.digest().map_err(ControlError::Invalid)?
            && *waitid_code == libc::CLD_EXITED && *waitid_status == 0 => Ok(()),
        _ => Err(ControlError::Invalid(
            "metadata completion differs from the same observed round and successful factory waitid".into(),
        )),
    }
}

impl NativeApplicationInspector {
    pub(crate) fn observe_leaf_directories_until(
        &self,
        main: &MainCustodyObservation,
        application: &ActualApplicationObservation,
        uid_map: &[IdMapRange],
        gid_map: &[IdMapRange],
        directories: [&File; 4],
        original_end: Instant,
    ) -> Result<ActualLeafDirectoryMetadata, ControlError> {
        self.require_observations_local(main, application, original_end)?;
        let directory_fds = fixed_directory_fds(directories)?;
        let host_userns = File::open("/proc/self/ns/user")
            .map_err(|e| io_error("hold actual metadata client user namespace", e))?;
        let host_identity = MainNodeIdentity::of(
            &host_userns
                .metadata()
                .map_err(|e| io_error("stat actual metadata client user namespace", e))?,
        );
        let begin = Begin::from_observed(
            main,
            application,
            uid_map,
            gid_map,
            host_identity,
            original_end,
        )
        .map_err(ControlError::Invalid)?;
        begin.bytes().map_err(ControlError::Invalid)?;
        let end = begin
            .deadline()
            .map_err(ControlError::Invalid)?
            .min(original_end);
        check_deadline(Some(end))?;
        let stream = progress::connect(Path::new(DEFAULT_CONTROL_SOCKET))
            .map_err(|e| io_error("connect original metadata factory peer", e))?;
        let peer = peer_credentials_checked(&stream)?;
        let broker_pidfd =
            peer_pidfd(&stream).map_err(|e| io_error("hold actual metadata broker PIDFD", e))?;
        let broker_identity = MainNodeIdentity::of(
            &broker_pidfd
                .metadata()
                .map_err(|e| io_error("stat actual metadata broker PIDFD", e))?,
        );
        if peer.pid as u32 != self.peer_pid
            || broker_identity
                != MainNodeIdentity::of(
                    &self
                        .pidfd
                        .metadata()
                        .map_err(|e| io_error("stat original metadata broker PIDFD", e))?,
                )
        {
            return Err(ControlError::Invalid(
                "metadata socket belongs to another original peer".into(),
            ));
        }
        transport::enable_credentials(stream.as_raw_fd())
            .map_err(|e| io_error("enable metadata broker credentials", e))?;
        self.require_observations_local(main, application, end)?;
        // No application directory descriptions ever enter the broker socket.
        transport::send_stream(stream.as_raw_fd(), &begin, &[], end)
            .map_err(|e| io_error("request fixed metadata helper", e))?;
        let ready = transport::receive_stream::<ServerFrame>(stream.as_raw_fd(), end)
            .map_err(|e| io_error("receive actual metadata helper birth", e))?;
        same_peer(ready.peer, self.peer_pid)?;
        let birth = match ready.value {
            ServerFrame::Ready { nonce, birth } if nonce == begin.nonce() => birth,
            _ => {
                return Err(ControlError::Invalid(
                    "metadata factory did not produce this round's fixed helper".into(),
                ));
            }
        };
        birth.validate(&begin).map_err(ControlError::Invalid)?;
        let [channel, helper_pidfd]: [File; 2] = ready.files.try_into().map_err(|_| {
            ControlError::Invalid(
                "metadata Ready must carry exactly private channel and helper PIDFD".into(),
            )
        })?;
        transport::require_seqpacket(channel.as_raw_fd())
            .map_err(|e| io_error("check actual metadata helper channel", e))?;
        require_helper_pidfd(&helper_pidfd, &birth)?;
        live(&helper_pidfd)
            .map_err(|e| io_error("metadata helper exited before observation", e))?;
        self.require_observations_local(main, application, end)?;
        transport::send_packet(
            channel.as_raw_fd(),
            &ChildFrame::Observe {
                nonce: begin.nonce(),
                sequence: 0,
            },
            &directory_fds,
            end,
        )
        .map_err(|e| io_error("send four held directories only to metadata helper", e))?;
        let response = transport::receive_packet::<ChildFrame>(channel.as_raw_fd(), end)
            .map_err(|e| io_error("receive actual held directory metadata", e))?;
        same_peer(response.peer, birth.pid)?;
        if !response.files.is_empty() {
            return Err(ControlError::Invalid(
                "metadata helper response carried unexpected descriptors".into(),
            ));
        }
        let observed = match response.value {
            ChildFrame::Observed { value } => value,
            _ => {
                return Err(ControlError::Invalid(
                    "metadata helper did not produce its exact observation".into(),
                ));
            }
        };
        observed.validate(&begin).map_err(ControlError::Invalid)?;
        let terminal = transport::receive_stream::<ServerFrame>(stream.as_raw_fd(), end)
            .map_err(|e| io_error("receive actual metadata factory retirement", e))?;
        same_peer(terminal.peer, self.peer_pid)?;
        if !terminal.files.is_empty() {
            return Err(ControlError::Invalid(
                "metadata completion carried unexpected descriptors".into(),
            ));
        }
        completed(&terminal.value, &birth, &observed)?;
        require_helper_pidfd(&helper_pidfd, &birth)?;
        require_retired(&helper_pidfd)?;
        live(&broker_pidfd).map_err(|e| io_error("metadata original broker final lifetime", e))?;
        self.require_observations_local(main, application, end)?;
        let named_userns = File::open("/proc/self/ns/user")
            .map_err(|e| io_error("recheck metadata client user namespace", e))?;
        for file in [&host_userns, &named_userns] {
            if MainNodeIdentity::of(
                &file
                    .metadata()
                    .map_err(|e| io_error("stat final metadata client user namespace", e))?,
            ) != host_identity
            {
                return Err(ControlError::Invalid(
                    "metadata client changed its actual user namespace".into(),
                ));
            }
        }
        check_deadline(Some(end))?;
        Ok(ActualLeafDirectoryMetadata {
            directories: observed.directories,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observed() -> Observed {
        let ce = DirectoryMetadata {
            device: 11,
            inode: 12,
            mount_id: 13,
            mode: libc::S_IFDIR | 0o700,
            host_uid: 2_010_017,
            host_gid: 2_099_997,
        };
        let de = DirectoryMetadata { inode: 14, ..ce };
        Observed {
            nonce: [19; 16],
            sequence: 1,
            directories: [ce, de, ce, de],
        }
    }
    fn birth() -> Birth {
        Birth {
            pid: 17,
            pidfd: MainNodeIdentity {
                device: 3,
                inode: 4,
            },
            host_user_namespace: MainNodeIdentity {
                device: 5,
                inode: 6,
            },
        }
    }
    fn complete(birth: &Birth, observed: &Observed) -> ServerFrame {
        ServerFrame::Complete {
            nonce: observed.nonce,
            birth: birth.clone(),
            observed_sha256: observed.digest().unwrap(),
            waitid_code: libc::CLD_EXITED,
            waitid_status: 0,
        }
    }
    #[test]
    fn metadata_client_complete_binds_nonce_birth_all_directory_fields_and_real_exit_kind() {
        let b = birth();
        let o = observed();
        let good = complete(&b, &o);
        completed(&good, &b, &o).unwrap();
        for key in [
            "nonce",
            "birth",
            "observed_sha256",
            "waitid_code",
            "waitid_status",
        ] {
            let mut raw = serde_json::to_value(&good).unwrap();
            match key {
                "nonce" => raw[key][0] = 1.into(),
                "birth" => raw[key]["pidfd"]["inode"] = 33.into(),
                "observed_sha256" => raw[key] = "0".repeat(64).into(),
                "waitid_code" => raw[key] = libc::CLD_KILLED.into(),
                _ => raw[key] = 1.into(),
            }
            assert!(completed(&serde_json::from_value(raw).unwrap(), &b, &o).is_err());
        }
        let mut other = o.clone();
        other.directories[0].host_gid += 1;
        assert!(completed(&good, &b, &other).is_err());
        assert!(
            completed(
                &ServerFrame::Ready {
                    nonce: o.nonce,
                    birth: b.clone()
                },
                &b,
                &o
            )
            .is_err()
        );
    }
    #[test]
    fn metadata_client_rejects_foreign_actual_scm_credentials() {
        let peer = libc::ucred {
            pid: 23,
            uid: 0,
            gid: 0,
        };
        same_peer(peer, 23).unwrap();
        for p in [
            libc::ucred { pid: 24, ..peer },
            libc::ucred { uid: 1, ..peer },
            libc::ucred { gid: 1, ..peer },
            libc::ucred { pid: 0, ..peer },
        ] {
            assert!(same_peer(p, 23).is_err());
        }
    }
    #[test]
    fn metadata_client_requires_actual_opath_distinct_descriptions_without_getattr() {
        let d = tempfile::tempdir().unwrap();
        use std::os::unix::fs::OpenOptionsExt;
        let files: Vec<_> = (0..4)
            .map(|_| {
                std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
                    .open(d.path())
                    .unwrap()
            })
            .collect();
        fixed_directory_fds([&files[0], &files[1], &files[2], &files[3]]).unwrap();
        assert!(fixed_directory_fds([&files[0], &files[1], &files[0], &files[3]]).is_err());
        let normal = File::open(d.path()).unwrap();
        assert!(fixed_directory_fds([&files[0], &files[1], &normal, &files[3]]).is_err());
    }
    #[test]
    fn metadata_client_completion_cannot_substitute_for_actual_owned_pidfd_retirement() {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = Child(
            std::process::Command::new("/usr/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap(),
        );
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.0.id(), 0_u32) };
        assert!(raw >= 0);
        let pidfd = unsafe { File::from_raw_fd(raw as i32) };
        let b = Birth {
            pid: child.0.id(),
            pidfd: MainNodeIdentity::of(&pidfd.metadata().unwrap()),
            host_user_namespace: MainNodeIdentity {
                device: 1,
                inode: 1,
            },
        };
        require_helper_pidfd(&pidfd, &b).unwrap();
        let o = observed();
        completed(&complete(&b, &o), &b, &o).unwrap();
        assert!(require_retired(&pidfd).is_err());
        let fake = File::open("/dev/null").unwrap();
        let fake_birth = Birth {
            pidfd: MainNodeIdentity::of(&fake.metadata().unwrap()),
            ..b.clone()
        };
        assert!(require_helper_pidfd(&fake, &fake_birth).is_err());
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        require_helper_pidfd(&pidfd, &b).unwrap();
        require_retired(&pidfd).unwrap();
    }
}
