# Pocket4 shared-kernel boot lifecycle

This component keeps Linux and Android on the same selected host kernel. It
provides a bounded kernel trial, actual host-health admission, and package
inputs for ordinary boots managed by the kernel watchdog and systemd. It does
not install itself, change boot selection, enable a service, or qualify Android
applications when built or tested.

## Fixed source defect

The observed Pocket4 GRUB environment has the standard grub-editenv warning
comment before next_entry=. The previous parser rejected that exact comment,
so an unchanged valid environment could not pass preflight. The parser now
accepts that canonical metadata line and padding. Duplicate assignments and
other comments still fail, and original complete-file pins remain in force.

The actual source kernel exposes kexec_loaded and kexec_crash_loaded as the
relative sysfs links kexec/loaded and kexec/crash_loaded. Their exact aliases
are opened through held kernel/sysfs directories, with no symlinks in the
canonical components. The link inode and bytes must be unchanged across open,
and the final object must be actual root-owned sysfs. Other final symlinks,
absolute targets, traversal, and redirected kexec observations remain rejected.

## Actual host health

The accept command now runs host admission before sending its authenticated
commit to the original steady owner. The root-owned
/etc/droidloom/boot-health.conf selects the fixed kernel/root identity and the
five service names observed on Pocket4: SSH, NetworkManager, GDM, the
user-1000 manager, and logind. Admission checks:

- The selected kernel and sole root UUID argument; root is ext4 and writable,
  with at least the configured free space (minimum 1 GiB).
- AppArmor and SELinux are active, SELinux is enforcing, and AppArmor is enabled.
  A complete nonempty loaded policy is read from actual selinuxfs and hashed;
  both samples must retain the same whole policy. An initial enforcing mode
  with no loaded policy cannot pass. Policy reads have a 64 MiB bound and a
  two-second read deadline; missing read permission fails admission.
- Every critical service is loaded, active and running. Its actual main PID,
  nonzero invocation ID and /proc start time identify a live process.
- A connection to loopback port 22 returns an actual SSH 2.0 protocol banner.
- Two observations one second apart retain the same boot, root mount and all
  service generations. The protected policy's complete bytes are unchanged.

Read-only systemctl queries have bounded time and output. Neither this check
nor its normal-boot watchdog check opens /dev/watchdog0 or /dev/mem.
A successful host check says nothing about Android app acceptance.

## Trial lifecycle

The early process retains the original 600000 ms CLOCK_BOOTTIME trial limit.
It never starts or reprograms a stopped watchdog. Authenticated original-process
leases last 5000 ms and require SCM credentials, original ELF, PIDFD and
executable identity. Original procfs/sysfs directory descriptors survive run-init.

The generated trial service starts the steady owner and requests
droidloom-boot-trial-health.service, which performs read-only host admission.
It never commits the watchdog. Loopback SSH cannot establish that the external
controller can reconnect, so the original external controller must reconnect
to the new boot and explicitly invoke accept; accept repeats host admission.
Absent remote acceptance, missing policy or failed health leaves the original
deadline intact. A replaced/restarted owner cannot acquire the old lease.

The read-only probe reports the original policy state: 0 means the early owner
is reachable but no steady owner has attached; 1 means the original steady owner
has attached and remains unaccepted; 2 means committed; 3 means the final bounded
shutdown transition. State alone does not establish host health, Android/app
qualification, or a fresh lease. Correlate it with the original service generation
and lease/boot deadlines. A successful initramfs probe permits state 0 because
the steady service starts only after switching to the host root. Probing neither
attaches an owner nor renews a deadline.

The service has explicit shutdown conflict and ordering. Its ExecStop requests
prepare-shutdown; both caller and steady owner must observe actual systemd
stopping state. One authenticated shutdown transition grants a 30-second
absolute grace interval. It is final and cannot be renewed, and an unaccepted
trial cannot gain time beyond its original 600-second boot limit. After that
interval early stops feeding the inherited 180-second timer. A plain service
stop while the system is running cannot pretend to be normal shutdown; it
loses the existing lease.

## Ordinary production boots

The derive-lifecycle command emits two separate complete package input trees.
The trial tree contains early-owner/host-health units and the explicit
sp5100 blacklist. The normal tree contains:

- A systemd manager drop-in with WatchdogDevice=/dev/watchdog0,
  RuntimeWatchdogSec=180s and RebootWatchdogSec=180s.
- The standard kernel module load entry for sp5100_tco.
- droidloom-host-health.service and a drop-in requiring host admission before
  droidloom-production.service, rerun before each runtime start.
- The identical built ELF and protected health policy.

Normal uses the complete original normal initramfs, without the trial hook or
module blacklist. It must replace the trial cohort completely; retaining the
trial deny file is rejected. The ordinary command line has no trial nonce or
sp5100 blacklist. PID 1 owns the long-lived watchdog through the kernel.
Normal health requires an active watchdog at the selected timeout, and PID 1
holding exactly one descriptor for that character device. Trial sockets and
the trial deny file must be absent.

Systemd owns the normal reboot/stop lifecycle. RebootWatchdogSec covers its
second shutdown phase after regular services stop; it does not by itself bound
all preceding service shutdown work. See the upstream
[systemd configuration reference](https://www.freedesktop.org/software/systemd/man/latest/systemd-system.conf.html).

The generator never installs a tree or selects a boot entry. Transition from
an accepted trial to ordinary operation requires a qualified normal boot.
It never attempts live driver rebinding while the trial's raw-register owner
and enforced module blacklist are active.

## Commands

- plancheck PLAN: pinned read-only source-boot preflight.
- derive-inputs ORIGINAL_INIT NEW_DIR: generate trial init hook, ELF, both trial
  units, health policy and module configuration. Every output is manifested.
- derive-lifecycle NEW_DIR: generate mutually exclusive trial/normal host
  package inputs with complete SHA-256, size and mode manifests.
- tools/assemble_trial.rs: independently compiled static Rust archive builder;
  takes the pinned complete original image, final trial input tree, and a new
  staging directory. It preserves the original three-prefix archives byte for
  byte, changes only init, adds the selected ELF and blacklist, and compares
  every original member's complete bytes, metadata and hardlink relationships
  after a second full extraction. It creates a host-root staging tree and
  never installs units or changes boot selection.
- host-health trial|normal: actual read-only host admission.
- early, probe, steady, accept, prepare-shutdown: commands used by init/units.
- handover PLAN --execute-bounded-trial: **actuating**. Sets the pinned GRUB
  fallback, loads the selected kernel, arms and detaches the inherited timer,
  and requests systemd kexec. Never run as a test or inspection command.

Original plan schema and source-boot pins remain unchanged. A changed source
boot requires new qualification, not removal of checks.

## Validation and remaining machine evidence

Focused tests cover the observed GRUB warning, duplicate/foreign environments,
peer credentials and descriptor rejection, immutable trial deadlines, bounded
shutdown, original-service generation changes, invalid SSH banners,
read-only/ambiguous roots and policies omitting required checks. They never
open hardware devices. Static ELF and offline systemd-unit validation cover
the emitted build inputs.

Target /dev/mem access, inherited timer continuity through kernel switch,
physical timeout/reset, GRUB fallback, real normal reboot/poweroff, selected
combined enforcing policy, and Android/runtime/app acceptance remain machine
tests. Suspend/resume also requires a real driver/platform test before
acceptance; the trial profile is not a suspend policy.
