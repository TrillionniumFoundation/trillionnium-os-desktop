//! Exact compatibility for the kernel's two kexec sysfs observation aliases.
//! Other symlinks retain O_NOFOLLOW behavior. No device or state is written.
use super::*;

extern "C" {
    fn readlinkat(fd: i32, path: *const i8, buffer: *mut i8, length: usize) -> isize;
}
fn selection(relative: &str) -> Option<(&'static str, &'static [u8], &'static str)> {
    match relative {
        "kernel/kexec_loaded" => Some(("kexec_loaded", b"kexec/loaded", "loaded")),
        "kernel/kexec_crash_loaded" => {
            Some(("kexec_crash_loaded", b"kexec/crash_loaded", "crash_loaded"))
        }
        _ => None,
    }
}
fn target_matches(relative: &str, target: &[u8]) -> bool {
    selection(relative).is_some_and(|(_, expected, _)| target == expected)
}
fn link_target(link: &File) -> io::Result<Vec<u8>> {
    let mut value = [0u8; 128];
    let empty = b"\0";
    let n = unsafe {
        readlinkat(
            link.as_raw_fd(),
            empty.as_ptr().cast(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    need(
        (n as usize) < value.len(),
        "kexec observation alias exceeds exact bound",
    )?;
    Ok(value[..n as usize].to_vec())
}
fn sysfs_object(file: &File, regular: bool) -> io::Result<()> {
    let m = file.metadata()?;
    let mut raw = [0i64; 32];
    if unsafe { fstatfs(file.as_raw_fd(), raw.as_mut_ptr().cast()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    need(
        raw[0] == 0x62656572
            && m.uid() == 0
            && m.gid() == 0
            && if regular {
                m.is_file()
            } else {
                m.file_type().is_symlink()
            },
        "kexec observation is not the actual root-owned sysfs object",
    )
}
pub(super) fn read(sys: &File, relative: &str) -> io::Result<File> {
    let Some((alias, _, canonical)) = selection(relative) else {
        return beneath(sys, relative, NOFOLLOW);
    };
    // Open each fixed directory separately. Intermediate symlinks are rejected.
    let kernel = beneath(sys, "kernel", NOFOLLOW | 0x10000)?;
    match beneath(&kernel, alias, NOFOLLOW) {
        Ok(file) => {
            sysfs_object(&file, true)?;
            Ok(file)
        }
        Err(error) if error.raw_os_error() == Some(40) => {
            // O_PATH|O_NOFOLLOW holds the symlink itself; readlinkat("", ...)
            // observes that inode, not a later replacement of its pathname.
            let link = beneath(&kernel, alias, 0x200000 | NOFOLLOW)?;
            sysfs_object(&link, false)?;
            let original = ident(&link.metadata()?);
            let target = link_target(&link)?;
            need(
                target_matches(relative, &target),
                "unexpected kexec observation alias target",
            )?;
            let directory = beneath(&kernel, "kexec", NOFOLLOW | 0x10000)?;
            let file = beneath(&directory, canonical, NOFOLLOW)?;
            sysfs_object(&file, true)?;
            let named = beneath(&kernel, alias, 0x200000 | NOFOLLOW)?;
            need(
                ident(&link.metadata()?) == original
                    && ident(&named.metadata()?) == original
                    && link_target(&link)? == target
                    && link_target(&named)? == target,
                "kexec observation alias changed during open",
            )?;
            Ok(file)
        }
        Err(error) => Err(error),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_kernel_aliases_reject_escape_redirect_and_unknown_observations() {
        assert!(target_matches("kernel/kexec_loaded", b"kexec/loaded"));
        assert!(target_matches(
            "kernel/kexec_crash_loaded",
            b"kexec/crash_loaded"
        ));
        for target in [
            b"/sys/kernel/kexec/loaded".as_slice(),
            b"../../etc/passwd",
            b"../kexec/loaded",
            b"kexec/crash_loaded",
            b"kexec//loaded",
            b"kexec/loaded\0",
            b"kexec/loaded/",
        ] {
            assert!(!target_matches("kernel/kexec_loaded", target));
        }
        for relative in [
            "kernel/kexec_load_disabled",
            "kernel/../kexec_loaded",
            "class/watchdog/watchdog0/state",
            "kernel/kexec/loaded",
        ] {
            assert!(!target_matches(relative, b"kexec/loaded"));
        }
    }
}
