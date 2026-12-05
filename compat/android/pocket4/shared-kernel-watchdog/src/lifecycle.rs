//! Complete package input generation; never installs or enables a service.
//! Trial and ordinary profiles are mutually exclusive complete destinations.
use super::*;

pub const TRIAL_HEALTH_UNIT: &str = "[Unit]\nDescription=Inspect Pocket4 host without committing the shared-kernel trial\nRequires=droidloom-pocket4-watchdog.service\nWants=network-online.target ssh.service NetworkManager.service gdm.service user@1000.service systemd-logind.service\nAfter=droidloom-pocket4-watchdog.service network-online.target ssh.service NetworkManager.service gdm.service user@1000.service systemd-logind.service\nConditionKernelCommandLine=p4_wdt_trial\n\n[Service]\nType=oneshot\nExecStart=/usr/libexec/droidloom-pocket4-watchdog host-health trial\nTimeoutStartSec=60\nRemainAfterExit=yes\n";
pub const HEALTH_UNIT: &str = "[Unit]\nDescription=Validate Pocket4 normal shared-kernel host\nWants=network-online.target ssh.service NetworkManager.service gdm.service user@1000.service systemd-logind.service\nAfter=network-online.target ssh.service NetworkManager.service gdm.service user@1000.service systemd-logind.service\nBefore=droidloom-production.service\nConditionKernelCommandLine=!p4_wdt_trial\n\n[Service]\nType=oneshot\nExecStart=/usr/libexec/droidloom-pocket4-watchdog host-health normal\nTimeoutStartSec=60\nRemainAfterExit=yes\n";
pub const PRODUCTION_DROPIN: &str = "[Unit]\nRequires=droidloom-host-health.service\nAfter=droidloom-host-health.service\n\n[Service]\nExecStartPre=/usr/libexec/droidloom-pocket4-watchdog host-health normal\n";
pub const MANAGER: &str =
    "[Manager]\nWatchdogDevice=/dev/watchdog0\nRuntimeWatchdogSec=180s\nRebootWatchdogSec=180s\n";

pub fn policy() -> String {
    format!("schema=pocket4-host-health-v1\nkernel_release={TARGET}\nroot_argument={ROOTARG}\nrequired_lsms=apparmor,selinux\ncritical_units=ssh.service,NetworkManager.service,gdm.service,user@1000.service,systemd-logind.service\nssh_endpoint=127.0.0.1:22\nminimum_free_bytes=1073741824\n")
}

fn profile_files(trial: bool) -> Vec<(&'static str, String)> {
    let mut files = vec![("etc/droidloom/boot-health.conf", policy())];
    if trial {
        files.extend([
            (
                "usr/lib/systemd/system/droidloom-pocket4-watchdog.service",
                UNIT.into(),
            ),
            (
                "usr/lib/systemd/system/droidloom-boot-trial-health.service",
                TRIAL_HEALTH_UNIT.into(),
            ),
            (
                "etc/modprobe.d/droidloom-pocket4-watchdog.conf",
                "blacklist sp5100_tco\ninstall sp5100_tco /bin/false\n".into(),
            ),
        ]);
    } else {
        files.extend([
            (
                "usr/lib/systemd/system/droidloom-host-health.service",
                HEALTH_UNIT.into(),
            ),
            (
                "etc/systemd/system/droidloom-production.service.d/20-boot-health.conf",
                PRODUCTION_DROPIN.into(),
            ),
            (
                "etc/systemd/system.conf.d/80-droidloom-watchdog.conf",
                MANAGER.into(),
            ),
            (
                "etc/modules-load.d/droidloom-watchdog.conf",
                "sp5100_tco\n".into(),
            ),
        ]);
    }
    files
}

fn publish(base: &Path, name: &str, content: &[u8], mode: u32) -> io::Result<String> {
    let target = base.join(name);
    fs::create_dir_all(
        target
            .parent()
            .ok_or_else(|| err("candidate parent missing"))?,
    )?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(NOFOLLOW | CLOEXEC)
        .open(&target)?;
    f.write_all(content)?;
    f.set_permissions(fs::Permissions::from_mode(mode))?;
    f.sync_all()?;
    let mut hash = Sha::new();
    hash.update(content);
    let expected = hash.finish();
    let observed = Held::open(&target, content.len() as u64, false)?;
    need(
        observed.sha == expected
            && observed.id[6] == content.len() as i128
            && observed.f.metadata()?.mode() & 0o777 == mode,
        "generated package input content or mode differs",
    )?;
    observed.guard()?;
    Ok(format!(
        "{} {} {:o} {name}",
        hex(&expected),
        content.len(),
        mode
    ))
}

pub fn derive(out: &str) -> io::Result<()> {
    let base = Path::new(out);
    need(
        base.is_absolute(),
        "lifecycle output must be an absolute new directory",
    )?;
    fs::create_dir(base)?;
    fs::set_permissions(base, fs::Permissions::from_mode(0o700))?;
    let exe = fs::read("/proc/self/exe")?;
    for (profile, trial) in [("trial", true), ("normal", false)] {
        let root = base.join(profile);
        fs::create_dir(&root)?;
        let mut rows = vec![publish(
            &root,
            "usr/libexec/droidloom-pocket4-watchdog",
            &exe,
            0o755,
        )?];
        for (name, contents) in profile_files(trial) {
            rows.push(publish(&root, name, contents.as_bytes(), 0o644)?);
        }
        let body = format!("schema=pocket4-shared-kernel-lifecycle-inputs-v1\nprofile={profile}\nselected_kernel_release={TARGET}\ninstalled=false\nruntime_qualified=false\n{}\n", rows.join("\n"));
        publish(&root, "MANIFEST.txt", body.as_bytes(), 0o600)?;
    }
    println!("P4_LIFECYCLE_INPUTS_READY {} (source staging only; neither profile installed or activated)", base.display());
    Ok(())
}
