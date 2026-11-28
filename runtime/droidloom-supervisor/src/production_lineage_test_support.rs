//! Actual held Linux fork lineages for both original Android entry paths.
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};

fn lineage_pipe() -> (File, File) {
    let mut raw = [-1; 2];
    assert_eq!(unsafe { libc::pipe2(raw.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    unsafe { (File::from_raw_fd(raw[0]), File::from_raw_fd(raw[1])) }
}

struct HeldLineageChild {
    pid: i32,
    release: Option<File>,
}
impl HeldLineageChild {
    fn reap(&mut self) -> i32 {
        drop(self.release.take());
        let mut status = 0;
        loop {
            let got = unsafe { libc::waitpid(self.pid, &mut status, 0) };
            if got == self.pid {
                self.pid = 0;
                return status;
            }
            assert_eq!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::Interrupted
            );
        }
    }
}
impl Drop for HeldLineageChild {
    fn drop(&mut self) {
        if self.pid != 0 {
            self.reap();
        }
    }
}

/// The caller uses its production proc parser and lineage validator, returning
/// true only when it observed the fork pair in the same actual clock tick.
pub(super) fn with_same_tick_lineage(mut observe: impl FnMut([&File; 3], [u32; 3]) -> bool) {
    let init_pid = std::process::id();
    let init_dir = File::open(format!("/proc/{init_pid}")).unwrap();
    for _ in 0..64 {
        let (mut report_read, report_write) = lineage_pipe();
        let (release_read, release_write) = lineage_pipe();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // No allocation, locking, assertions or Rust destructors in either
            // fork child. EOF on the owned pipe releases and reaps this tree.
            unsafe {
                libc::close(report_read.as_raw_fd());
                libc::close(release_write.as_raw_fd());
                libc::alarm(15);
                let grandchild = libc::fork();
                if grandchild < 0 {
                    libc::_exit(91);
                }
                if grandchild == 0 {
                    libc::close(report_write.as_raw_fd());
                    libc::alarm(10);
                    let mut byte = 0_u8;
                    loop {
                        let got =
                            libc::read(release_read.as_raw_fd(), (&mut byte as *mut u8).cast(), 1);
                        if got == 0 {
                            libc::_exit(0);
                        }
                        if got < 0 && *libc::__errno_location() == libc::EINTR {
                            continue;
                        }
                        libc::_exit(92);
                    }
                }
                libc::close(release_read.as_raw_fd());
                let bytes = grandchild.to_ne_bytes();
                if libc::write(report_write.as_raw_fd(), bytes.as_ptr().cast(), bytes.len())
                    != bytes.len() as isize
                {
                    libc::_exit(93);
                }
                libc::close(report_write.as_raw_fd());
                let mut status = 0;
                loop {
                    let got = libc::waitpid(grandchild, &mut status, 0);
                    if got == grandchild {
                        libc::_exit(if status == 0 { 0 } else { 94 });
                    }
                    if got < 0 && *libc::__errno_location() == libc::EINTR {
                        continue;
                    }
                    libc::_exit(95);
                }
            }
        }
        let mut child = HeldLineageChild {
            pid,
            release: Some(release_write),
        };
        drop(report_write);
        drop(release_read);
        let mut ready = libc::pollfd {
            fd: report_read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert!(unsafe { libc::poll(&mut ready, 1, 5000) } > 0);
        let mut bytes = [0; 4];
        report_read.read_exact(&mut bytes).unwrap();
        let grandchild = u32::try_from(i32::from_ne_bytes(bytes)).unwrap();
        let zygote_dir = File::open(format!("/proc/{pid}")).unwrap();
        let server_dir = File::open(format!("/proc/{grandchild}")).unwrap();
        let matched = observe(
            [&init_dir, &zygote_dir, &server_dir],
            [init_pid, pid as u32, grandchild],
        );
        assert_eq!(child.reap(), 0);
        if matched {
            return;
        }
    }
    panic!("no same-tick fork pair observed within 64 owned process trees");
}
