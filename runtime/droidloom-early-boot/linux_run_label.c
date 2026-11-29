// SPDX-License-Identifier: GPL-3.0-or-later
#define _GNU_SOURCE
#include "linux_run_label.h"
#include "boot_diagnostics.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/xattr.h>
#include <unistd.h>

int droidloom_hold_linux_run(struct droidloom_linux_run *run)
{
    struct stat st;
    struct statfs fs;
    int fd = open("/run", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) < 0 || fstatfs(fd, &fs) < 0) {
        int cause = errno;
        close(fd);
        errno = cause;
        return -1;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0022) ||
        (unsigned long)fs.f_type != TMPFS_MAGIC) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    *run = (struct droidloom_linux_run){ .fd = fd, .device = st.st_dev, .inode = st.st_ino };
    return 0;
}

static bool droidloom_context_matches(const char *data, ssize_t size, const char *wanted)
{
    size_t length = strlen(wanted);
    if (size != (ssize_t)length &&
        (size != (ssize_t)(length + 1) || data[length] != '\0'))
        return false;
    return memcmp(data, wanted, length) == 0;
}

static const char private_run_context[] = "u:object_r:p4_linux_run_t:s0";

static int verify_label(const struct droidloom_linux_run *run, const char *expected)
{
    char context[128];
    struct stat st;
    ssize_t size = fgetxattr(run->fd, "security.selinux", context, sizeof(context));
    if (size < 0 || fstat(run->fd, &st) < 0)
        return -1;
    if (!droidloom_context_matches(context, size, expected)) {
        errno = EACCES;
        return -1;
    }
    if (st.st_dev != run->device || st.st_ino != run->inode) {
        errno = ESTALE;
        return -1;
    }
    return 0;
}

static int apply_label_from(const struct droidloom_linux_run *run, const char *original, const char *expected)
{
    char context[128];
    ssize_t size = fgetxattr(run->fd, "security.selinux", context, sizeof(context));
    if (size < 0)
        return -1;
    if (!droidloom_context_matches(context, size, expected)) {
        if (!droidloom_context_matches(context, size, original)) {
            errno = EACCES;
            return -1;
        }
        if (fsetxattr(run->fd, "security.selinux", expected,
                      strlen(expected) + 1, 0) < 0)
            return -1;
    }
    return verify_label(run, expected);
}

static int apply_label(const struct droidloom_linux_run *run, const char *expected)
{
    return apply_label_from(run, "u:object_r:tmpfs:s0", expected);
}

int droidloom_label_private_device(const struct droidloom_linux_run *held)
{
    return apply_label(held, "u:object_r:p4_linux_private_dev_root_t:s0");
}

int droidloom_verify_linux_run(const struct droidloom_linux_run *run)
{
    return verify_label(run, private_run_context);
}

int droidloom_label_linux_run(const struct droidloom_linux_run *run)
{
    return apply_label(run, private_run_context);
}

static int hold_child(const struct droidloom_linux_run *parent, const char *name,
                      gid_t group, mode_t mode, struct droidloom_linux_run *child)
{
    int fd = openat(parent->fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat info;
    struct statx from, to;
    int error = 0;
    if (fstat(fd, &info) < 0 ||
        statx(parent->fd, "", AT_EMPTY_PATH, STATX_MNT_ID, &from) < 0 ||
        statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID, &to) < 0)
        error = errno;
    else if (!(from.stx_mask & STATX_MNT_ID) || !(to.stx_mask & STATX_MNT_ID) ||
             from.stx_mnt_id != to.stx_mnt_id || parent->device != info.st_dev ||
             !S_ISDIR(info.st_mode) || info.st_uid || info.st_gid != group ||
             (info.st_mode & 07777) != mode)
        error = EACCES;
    if (error) {
        close(fd);
        errno = error;
        return -1;
    }
    *child = (struct droidloom_linux_run){ .fd = fd, .device = info.st_dev, .inode = info.st_ino };
    return 0;
}

static int hold_runtime_directory(const struct droidloom_linux_run *parent, const char *name,
                                  mode_t mode, struct droidloom_linux_run *held)
{
    mode_t saved_umask = umask(0);
    int rc = mkdirat(parent->fd, name, mode);
    int error = errno;
    umask(saved_umask);
    if (rc < 0 && error != EEXIST) {
        errno = error;
        return -1;
    }
    return hold_child(parent, name, 0, mode, held);
}

/* libmount watches this exact directory while utab.event is absent. Holding
 * it before policy load prevents its normal ancestor fallback from reaching
 * the unrelated /run root. Keep the original tmpfs inode, owner and mode. */
int droidloom_hold_linux_mount_monitor(const struct droidloom_linux_run *run,
                                      struct droidloom_linux_run *held)
{
    return hold_runtime_directory(run, "mount", 0755, held);
}

int droidloom_label_linux_mount_monitor(const struct droidloom_linux_run *held)
{
    return apply_label(held, "u:object_r:p4_linux_mount_monitor_dir_t:s0");
}

int droidloom_hold_ubuntu_log(const struct droidloom_linux_run *run,
                            struct droidloom_linux_journal_store *store)
{
    if (hold_runtime_directory(run, "log", 0755, &store->log) < 0)
        return -1;
    struct stat st;
    if (fstatat(store->log.fd, "journal", &st, AT_SYMLINK_NOFOLLOW) < 0)
        return errno == ENOENT ? 0 : -1;
    /* Ubuntu tmpfiles may already have assigned its local systemd-journal gid
     * and setgid bit. Keep that group, its ACL and any earlier journal data. */
    mode_t mode = st.st_mode & 07777;
    if (!S_ISDIR(st.st_mode) || st.st_uid != 0 || (mode != 0755 && mode != 02755)) {
        errno = EACCES;
        return -1;
    }
    return hold_child(&store->log, "journal", st.st_gid, mode, &store->journal);
}

int droidloom_label_ubuntu_log(const struct droidloom_linux_journal_store *store)
{
    if (apply_label(&store->log, "u:object_r:p4_linux_volatile_log_root_t:s0") < 0)
        return -1;
    if (store->journal.fd >= 0)
        return apply_label(&store->journal, "u:object_r:p4_linux_volatile_journal_store_t:s0");
    return 0;
}

void droidloom_close_ubuntu_log(struct droidloom_linux_journal_store *store)
{
    if (store->journal.fd >= 0)
        close(store->journal.fd);
    if (store->log.fd >= 0)
        close(store->log.fd);
}

int droidloom_hold_ubuntu_credentials(const struct droidloom_linux_run *run,
                                     struct droidloom_linux_credentials *credentials)
{
    /* Keep the distro's root-owned directories across initial policy load.
     * Linux PID 1 and its executor retain their original credential contents. */
    if (hold_runtime_directory(run, "credentials", 0755, &credentials->root) < 0 ||
        hold_runtime_directory(run, "systemd", 0755, &credentials->systemd) < 0)
        return -1;
    return hold_runtime_directory(&credentials->systemd, "temporary-credentials", 0700,
                                  &credentials->staging);
}

int droidloom_label_ubuntu_credentials(const struct droidloom_linux_credentials *credentials)
{
    if (apply_label(&credentials->root, "u:object_r:p4_linux_credentials_root_t:s0") < 0 ||
        apply_label(&credentials->systemd, "u:object_r:p4_linux_systemd_run_t:s0") < 0)
        return -1;
    return apply_label(&credentials->staging, "u:object_r:p4_linux_credential_staging_t:s0");
}

void droidloom_close_ubuntu_credentials(struct droidloom_linux_credentials *credentials)
{
    if (credentials->staging.fd >= 0)
        close(credentials->staging.fd);
    if (credentials->systemd.fd >= 0)
        close(credentials->systemd.fd);
    if (credentials->root.fd >= 0)
        close(credentials->root.fd);
}

/* Ubuntu's init-bottom/udev settles the queue and exits its daemon. On a
 * switch_root the two old filesystem socket names may survive on the moved
 * tmpfs. Release only a refused endpoint from that exact protected directory.
 * A live or busy listener retains ownership of its name. */
static int retire_inactive_udev_socket(int dir, const char *name, int kind)
{
    const struct open_how how = {
        .flags = O_PATH | O_NOFOLLOW | O_CLOEXEC,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV,
    };
    int held = (int)syscall(SYS_openat2, dir, name, &how, sizeof(how));
    if (held < 0)
        return errno == ENOENT ? 0 : -1;
    int error = 0;
    struct stat original, current;
    if (fstat(held, &original) < 0)
        error = errno;
    else if (!S_ISSOCK(original.st_mode) || original.st_uid != 0 ||
             original.st_gid != 0 || original.st_nlink != 1 ||
             ((original.st_mode & 07777) != 0600 &&
              !(kind == SOCK_SEQPACKET && (original.st_mode & 07777) == 0755))) {
        /* Standalone Ubuntu udevd binds its control socket with umask 022.
         * The varlink server and the systemd socket units specify 0600. */
        fprintf(stderr, "Unexpected Ubuntu udev endpoint %s mode=%o uid=%u gid=%u links=%lu\n",
                name, (unsigned)original.st_mode, (unsigned)original.st_uid,
                (unsigned)original.st_gid, (unsigned long)original.st_nlink);
        error = EACCES;
    }
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    int length = snprintf(addr.sun_path, sizeof(addr.sun_path), "/proc/self/fd/%d/%s", dir, name);
    if (length < 0 || (size_t)length >= sizeof(addr.sun_path))
        error = ENAMETOOLONG;
    if (!error) {
        int fd = socket(AF_UNIX, kind | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0)
            error = errno;
        else {
            int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
            int result = rc < 0 ? errno : 0;
            close(fd);
            if (result == ECONNREFUSED) {
                if (fstatat(dir, name, &current, AT_SYMLINK_NOFOLLOW) < 0)
                    error = errno == ENOENT ? 0 : errno;
                else if (original.st_dev != current.st_dev || original.st_ino != current.st_ino)
                    error = ESTALE;
                else if (unlinkat(dir, name, 0) < 0 && errno != ENOENT)
                    error = errno;
            } else if (result != 0 && result != ENOENT && result != EAGAIN &&
                       result != EINPROGRESS) {
                error = result;
            }
        }
    }
    close(held);
    if (error)
        errno = error;
    return error ? -1 : 0;
}

int droidloom_hold_linux_udev(const struct droidloom_linux_run *run, struct droidloom_linux_run *udev)
{
    if (mkdirat(run->fd, "udev", 0755) < 0 && errno != EEXIST)
        return -1;
    if (hold_child(run, "udev", 0, 0755, udev) < 0)
        return -1;
    if (retire_inactive_udev_socket(udev->fd, "control", SOCK_SEQPACKET) < 0)
        return -1;
    return retire_inactive_udev_socket(udev->fd, "io.systemd.Udev", SOCK_STREAM);
}

int droidloom_label_linux_udev(const struct droidloom_linux_run *udev)
{
    return apply_label(udev, "u:object_r:p4_linux_udev_run_t:s0");
}

int droidloom_hold_linux_udev_data(const struct droidloom_linux_run *udev,
                                  struct droidloom_linux_run *data)
{
    /* The distribution may have processed no devices in the initramfs yet. */
    if (hold_child(udev, "data", 0, 0755, data) < 0)
        return errno == ENOENT ? 0 : -1;
    return 0;
}

int droidloom_label_linux_udev_data(const struct droidloom_linux_run *data)
{
    if (data->fd < 0)
        return 0;
    return apply_label(data, "u:object_r:p4_linux_udev_state_t:s0");
}

static int validate_empty_endpoint(int fd)
{
    int copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    if (copy < 0)
        return -1;
    DIR *dir = fdopendir(copy);
    if (!dir) {
        int error = errno;
        close(copy);
        errno = error;
        return -1;
    }
    const struct dirent *entry;
    int error = 0;
    errno = 0;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
            error = ENOTEMPTY;
            break;
        }
    }
    if (!error)
        error = errno;
    closedir(dir);
    if (error) {
        errno = error;
        return -1;
    }
    return 0;
}

int droidloom_hold_readiness_paths(const struct droidloom_linux_run *run,
                                  gid_t observer_gid, struct droidloom_readiness_paths *paths)
{
    if (hold_child(run, "droidloom-early", 0, 0700, &paths->handoff) < 0 ||
        hold_child(&paths->handoff, "readiness", observer_gid, 02710, &paths->readiness) < 0)
        return -1;
    return validate_empty_endpoint(paths->readiness.fd);
}

static int label_instance_boot_slot(const struct droidloom_readiness_paths *paths) {
    int lock=openat(paths->handoff.fd,"startup.lock",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(lock<0)return -1;
    struct stat st;
    int e=0;
    if(fstat(lock,&st))e=errno;
    else if(!S_ISREG(st.st_mode)||st.st_uid||st.st_gid||st.st_nlink!=1||(st.st_mode&07777)!=0400)e=ESTALE;
    const char label[]="u:object_r:p4_linux_instance_lock_t:s0";
    if(!e&&fsetxattr(lock,"security.selinux",label,sizeof(label),0))e=errno;
    close(lock);
    const char *names[]={"/run/droidloom-early-slot","/run/droidloom-early/private-dev"};
    mode_t modes[]={0711,0700};
    for(unsigned i=0;!e&&i<2;i++){
        int fd=open(names[i],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if(fd<0){e=errno;break;}
        struct droidloom_linux_run held={.fd=fd};
        if(fstat(fd,&st))e=errno;
        else if(!S_ISDIR(st.st_mode)||st.st_uid||st.st_gid||(st.st_mode&07777)!=modes[i])e=ESTALE;
        else {
            held.device=st.st_dev;held.inode=st.st_ino;
            if(apply_label(&held,"u:object_r:p4_linux_instance_slot_t:s0"))e=errno;
        }
        close(fd);
    }
    if(e){errno=e;return -1;}return 0;
}

int droidloom_label_readiness_paths(const struct droidloom_readiness_paths *paths)
{
    if(label_instance_boot_slot(paths))return -1;
    if (apply_label(&paths->handoff, "u:object_r:p4_linux_early_handoff_dir_t:s0") < 0)
        return -1;
    if (apply_label(&paths->readiness, "u:object_r:p4_linux_readiness_dir_t:s0") < 0)
        return -1;
    /* Mint this boot's request exactly once, before the ordinary system manager starts. */
    int fd = openat(paths->readiness.fd, "shutdown-request",
                    O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0640);
    if (fd < 0)
        return -1;
    struct stat file, parent;
    char label[100];
    const char expected[] = "u:object_r:p4_android_shutdown_request_t:s0";
    int e = 0;
    if (fchmod(fd, 0640) || fstat(fd, &file) || fstat(paths->readiness.fd, &parent))
        e = errno;
    else if (!S_ISREG(file.st_mode) || file.st_dev != parent.st_dev || file.st_uid != 0 ||
             file.st_gid != parent.st_gid || file.st_nlink != 1 || file.st_size ||
             (file.st_mode & 07777) != 0640 ||
             !droidloom_context_matches(label, fgetxattr(fd, "security.selinux", label, sizeof(label)), expected))
        e = ESTALE;
    else if (write(fd, "0", 1) != 1)
        e = errno ? errno : EIO;
    close(fd);
    if (e) { errno = e; return -1; }
    return 0;
}

struct console_node {
    const char *path;
    const char *source;
    unsigned int major;
    unsigned int minor;
    mode_t source_mode;
    mode_t target_mode;
};

static const struct console_node board_nodes[] = {
    { "/dev/console", "/usr/lib/droidloom/production/current/board-devices/console", 5, 1, 0600, 0600 },
    { "/dev/null", "/usr/lib/droidloom/production/current/board-devices/null", 1, 3, 0666, 0666 },
    { "/dev/full", "/usr/lib/droidloom/production/current/board-devices/full", 1, 7, 0666, 0666 },
};
/* Keep /dev/kmsg as the original 0644 devtmpfs inode. Normal service
 * namespaces must see the same typed inode, including ProtectKernelLogs.
 * Pre-policy diagnostics independently use the unchanged 0600 ext4 kmsg
 * backing; all four backing members remain in the normal package inventory. */

static void standard_device_failure(const struct console_node *spec, bool backing,
                                    const char *operation, const struct stat *st,
                                    const struct statfs *fs, int error)
{
    char stage[192];
    const char *path = backing ? spec->source : spec->path;
    if (st && fs)
        (void)snprintf(stage, sizeof(stage),
                       "%s %s %s uid=%lu gid=%lu mode=%#o dev=%u:%u fs=%#lx",
                       operation, backing ? "source" : "target", path,
                       (unsigned long)st->st_uid, (unsigned long)st->st_gid,
                       (unsigned int)(st->st_mode & 07777),
                       major(st->st_rdev), minor(st->st_rdev),
                       (unsigned long)fs->f_type);
    else
        (void)snprintf(stage, sizeof(stage), "%s %s %s",
                       operation, backing ? "source" : "target", path);
    droidloom_boot_diagnostics_report(DROIDLOOM_DIAGNOSTIC_POLICY, stage, error);
}

static int open_standard_node(const struct console_node *spec, bool backing, struct stat *st)
{
    struct open_how how = {
        .flags = O_PATH | O_CLOEXEC | O_NOFOLLOW,
        .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    int fd = (int)syscall(SYS_openat2, AT_FDCWD, backing ? spec->source : spec->path, &how, sizeof(how));
    if (fd < 0) {
        standard_device_failure(spec, backing, "open O_PATH", NULL, NULL, errno);
        return -1;
    }
    struct stat root;
    struct statfs fs;
    int error = 0;
    if (stat("/", &root) < 0 || fstatfs(fd, &fs) < 0 || fstat(fd, st) < 0) {
        error = errno;
        standard_device_failure(spec, backing, "read held metadata", NULL, NULL, error);
    } else if (st->st_uid != 0 || st->st_gid != 0 || !S_ISCHR(st->st_mode) ||
               (st->st_mode & 07777) != (backing ? spec->source_mode : spec->target_mode) ||
               major(st->st_rdev) != spec->major || minor(st->st_rdev) != spec->minor ||
               (backing && root.st_dev != st->st_dev) ||
               (unsigned long)fs.f_type != (backing ? EXT4_SUPER_MAGIC : TMPFS_MAGIC)) {
        error = EACCES;
        standard_device_failure(spec, backing, "validate held metadata", st, &fs, error);
    }
    if (error) {
        close(fd);
        errno = error;
        return -1;
    }
    return fd;
}

int droidloom_linux_console_descriptors(void)
{
    int fd = open("/dev/console", O_RDWR | O_NOCTTY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    struct stat state;
    int error = 0;
    if (fstat(fd, &state) < 0)
        error = errno;
    else if (!S_ISCHR(state.st_mode) || state.st_rdev != makedev(5, 1))
        error = ESTALE;
    for (int n = 0; n < 3 && !error; ++n) {
        if (dup2(fd, n) < 0 || fcntl(n, F_SETFD, 0) < 0)
            error = errno;
    }
    if (fd > 2)
        close(fd);
    if (error)
        errno = error;
    return error ? -1 : 0;
}

int droidloom_project_linux_standard_devices(void)
{
    enum { count = sizeof(board_nodes) / sizeof(board_nodes[0]) };
    int target[count], mount_fd[count];
    struct stat source[count];
    for (size_t i = 0; i < count; ++i)
        target[i] = mount_fd[i] = -1;
    size_t attached = 0;
    int error = 0;
    for (size_t i = 0; i < count && !error; ++i) {
        struct stat original;
        const struct console_node *n = &board_nodes[i];
        int fd = open_standard_node(n, true, &source[i]);
        if (fd < 0) {
            error = errno;
            break;
        }
        target[i] = open_standard_node(n, false, &original);
        if (target[i] < 0)
            error = errno;
        if (!error) {
            mount_fd[i] = (int)syscall(SYS_open_tree, fd, "", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH);
            if (mount_fd[i] < 0) {
                error = errno;
                standard_device_failure(n, true, "clone held mount", NULL, NULL, error);
            }
        }
        if (!error) {
            struct mount_attr flags = { .attr_set = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NOEXEC };
            if (syscall(SYS_mount_setattr, mount_fd[i], "", AT_EMPTY_PATH, &flags, sizeof(flags)) < 0) {
                error = errno;
                standard_device_failure(n, true, "protect held mount", NULL, NULL, error);
            }
        }
        close(fd);
    }
    for (size_t i = 0; i < count && !error; ++i) {
        if (syscall(SYS_move_mount, mount_fd[i], "", target[i], "",
                    MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH) < 0) {
            error = errno;
            standard_device_failure(&board_nodes[i], false, "attach held mount", NULL, NULL, error);
            break;
        }
        ++attached;
        struct stat now;
        if (lstat(board_nodes[i].path, &now) < 0)
            error = errno;
        else if (now.st_dev != source[i].st_dev || now.st_ino != source[i].st_ino ||
                 now.st_rdev != source[i].st_rdev)
            error = ESTALE;
        if (error)
            standard_device_failure(&board_nodes[i], false, "read attached identity", NULL, NULL, error);
    }
    if (!error && droidloom_linux_console_descriptors() < 0)
        error = errno;
    if (error) {
        while (attached > 0) {
            size_t i = --attached;
            struct stat now;
            if (lstat(board_nodes[i].path, &now) == 0 &&
                now.st_dev == source[i].st_dev && now.st_ino == source[i].st_ino)
                (void)umount2(board_nodes[i].path, MNT_DETACH);
        }
    }
    for (size_t i = 0; i < count; ++i) {
        if (mount_fd[i] >= 0) close(mount_fd[i]);
        if (target[i] >= 0) close(target[i]);
    }
    if (error)
        errno = error;
    return error ? -1 : 0;
}


/* Fixed Linux VT inventory. These are the original writable devtmpfs inodes:
 * unlike the three protected standard devices, normal udev and logind must
 * retain their DAC/ACL and owner-management semantics. Never open device body. */
#ifndef STATX_MNT_ID_UNIQUE
#define STATX_MNT_ID_UNIQUE 0x4000U
#endif
#ifndef SYS_setxattrat
#define SYS_setxattrat 463
#endif
#ifndef SYS_getxattrat
#define SYS_getxattrat 464
#endif
static const char linux_vt_context[] = "u:object_r:p4_linux_console_vt_t:s0";
static const char original_vt_context[] = "u:object_r:device:s0";

struct vt_xattr_args {
    uint64_t value;
    uint32_t size;
    uint32_t flags;
};

static int vt_fail(int error)
{
    errno = error;
    return -1;
}

static int vt_name(size_t index, char name[16], dev_t *number, mode_t *mode)
{
    if (index >= DROIDLOOM_LINUX_VT_COUNT)
        return vt_fail(EINVAL);
    if (index == 0) {
        strcpy(name, "tty");
        *number = makedev(5, 0);
        *mode = 0666;
    } else {
        (void)snprintf(name, 16, "tty%u", (unsigned int)(index - 1));
        *number = makedev(4, index - 1);
        *mode = 0600;
    }
    return 0;
}

static int vt_mount(int fd, uint64_t *identity)
{
    struct statx st;
    if (statx(fd, "", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW,
              STATX_MNT_ID_UNIQUE, &st) < 0)
        return -1;
    if (!(st.stx_mask & STATX_MNT_ID_UNIQUE))
        return vt_fail(EOPNOTSUPP);
    *identity = st.stx_mnt_id;
    return 0;
}

static bool vt_same_inode(const struct stat *a, const struct stat *b, bool same_ctime)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_rdev == b->st_rdev && a->st_mode == b->st_mode &&
           a->st_uid == b->st_uid && a->st_gid == b->st_gid &&
           a->st_nlink == b->st_nlink && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           (!same_ctime || (a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
                           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec));
}

static bool vt_same_proc_directory(const struct stat *current, const struct stat *held)
{
    /* Selected 6.18 fs/proc/fd.c: proc_fd_getattr reports the current open-FD
     * count as st_size. Our own held/verification FDs necessarily change it.
     * Only this procfs directory has a dynamic size; retain every other F9
     * field and never use this exception for a device inode or /dev. */
    struct stat compared = *current;
    compared.st_size = held->st_size;
    return vt_same_inode(&compared, held, true);
}

static int vt_open_path(int parent, const char *name, bool directory)
{
    struct open_how how = {
        .flags = O_PATH | O_CLOEXEC | O_NOFOLLOW | (directory ? O_DIRECTORY : 0),
        .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    return (int)syscall(SYS_openat2, parent, name, &how, sizeof(how));
}

/* Open the original kmsg only after the verified enforcing early transition.
 * An O_PATH carried across a SELinux SID transition is revalidated as ioctl
 * by file_to_av and can be replaced with selinux_null. There is deliberately
 * no inherited descriptor, additional alias mount or generic-device ioctl. */
static const char linux_kmsg_context[] = "u:object_r:kmsg_device:s0";
struct linux_kmsg {
    int node;
    int dev;
    int proc_fds;
    uint64_t dev_mount;
    uint64_t proc_mount;
    struct stat dev_identity;
    struct stat proc_identity;
    struct stat identity;
};

static int kmsg_admit_node(int dev, uint64_t dev_mount, struct stat *st)
{
    int fd = vt_open_path(dev, "kmsg", false);
    if (fd < 0)
        return -1;
    struct stat parent;
    struct statfs fs;
    uint64_t mount;
    int error = 0;
    if (fstat(fd, st) < 0 || fstat(dev, &parent) < 0 || fstatfs(fd, &fs) < 0 ||
        vt_mount(fd, &mount) < 0)
        error = errno;
    else if (!S_ISCHR(st->st_mode) || st->st_rdev != makedev(1, 11) ||
             (st->st_mode & 07777) != 0644 || st->st_uid || st->st_gid ||
             st->st_nlink != 1 || st->st_size != 0 || st->st_dev != parent.st_dev ||
             mount != dev_mount || fs.f_type != TMPFS_MAGIC || (fs.f_flags & ST_RDONLY))
        error = EACCES;
    if (error) {
        close(fd);
        return vt_fail(error);
    }
    return fd;
}

static int kmsg_verify_held(const struct linux_kmsg *held, bool same_ctime,
                            struct stat *current)
{
    struct stat parent, proc, named;
    struct statfs devfs, procfs;
    uint64_t mount, proc_mount;
    if (fstat(held->dev, &parent) < 0 || fstat(held->proc_fds, &proc) < 0 ||
        fstatfs(held->dev, &devfs) < 0 || fstatfs(held->proc_fds, &procfs) < 0 ||
        vt_mount(held->dev, &mount) < 0 || vt_mount(held->proc_fds, &proc_mount) < 0)
        return -1;
    if (!vt_same_inode(&parent, &held->dev_identity, true) ||
        !vt_same_proc_directory(&proc, &held->proc_identity) ||
        mount != held->dev_mount || proc_mount != held->proc_mount ||
        devfs.f_type != TMPFS_MAGIC || (devfs.f_flags & ST_RDONLY) ||
        procfs.f_type != PROC_SUPER_MAGIC)
        return vt_fail(ESTALE);
    int fd = kmsg_admit_node(held->dev, held->dev_mount, &named);
    if (fd < 0)
        return -1;
    int error = 0;
    if (fstat(held->node, current) < 0 || vt_mount(held->node, &mount) < 0)
        error = errno;
    else if (mount != held->dev_mount ||
             !vt_same_inode(current, &held->identity, same_ctime) ||
             !vt_same_inode(&named, current, true))
        error = ESTALE;
    close(fd);
    return error ? vt_fail(error) : 0;
}

static ssize_t kmsg_raw_label(struct linux_kmsg *held, bool write_label,
                              char *value, size_t size)
{
    if (write_label && (value != NULL || size != 0))
        return vt_fail(EINVAL);
    struct stat before, duplicate, after;
    uint64_t mount;
    if (kmsg_verify_held(held, true, &before) < 0)
        return -1;
    char name[32];
    (void)snprintf(name, sizeof(name), "%d", held->node);
    int fd = openat(held->proc_fds, name, O_PATH | O_CLOEXEC);
    if (fd < 0)
        return -1;
    int error = 0;
    if (fstat(fd, &duplicate) < 0 || vt_mount(fd, &mount) < 0)
        error = errno;
    else if (!vt_same_inode(&before, &duplicate, true) || mount != held->dev_mount)
        error = ESTALE;
    ssize_t result = -1;
    if (!error) {
        struct vt_xattr_args args = {
            .value = (uint64_t)(uintptr_t)(write_label ? linux_kmsg_context : value),
            .size = write_label ? sizeof(linux_kmsg_context) : size,
            .flags = 0,
        };
        result = syscall(write_label ? SYS_setxattrat : SYS_getxattrat,
                         held->proc_fds, name, 0U, "security.selinux", &args, sizeof(args));
        if (result < 0)
            error = errno;
    }
    int verified = kmsg_verify_held(held, !(write_label && result == 0), &after);
    if (verified < 0)
        error = errno;
    if (fstat(fd, &duplicate) < 0 || vt_mount(fd, &mount) < 0)
        error = errno;
    else if (verified == 0 &&
             (!vt_same_inode(&after, &duplicate, true) || mount != held->dev_mount))
        error = ESTALE;
    close(fd);
    if (error)
        return vt_fail(error);
    if (write_label)
        held->identity = after;
    return result;
}

static int kmsg_label_kind(struct linux_kmsg *held)
{
    char label[128];
    ssize_t size = kmsg_raw_label(held, false, label, sizeof(label));
    if (size < 0)
        return -1;
    if (droidloom_context_matches(label, size, original_vt_context))
        return 1;
    if (droidloom_context_matches(label, size, linux_kmsg_context))
        return 2;
    return vt_fail(EACCES);
}

static void kmsg_close(struct linux_kmsg *held)
{
    if (held->node >= 0) close(held->node);
    if (held->proc_fds >= 0) close(held->proc_fds);
    if (held->dev >= 0) close(held->dev);
    held->node = held->proc_fds = held->dev = -1;
}

static int kmsg_hold_original(struct linux_kmsg *held)
{
    if (held->node != -1 || held->dev != -1 || held->proc_fds != -1)
        return vt_fail(EINVAL);
    held->dev = vt_open_path(AT_FDCWD, "/dev", true);
    char path[64];
    (void)snprintf(path, sizeof(path), "/proc/%ld/fd", (long)getpid());
    held->proc_fds = vt_open_path(AT_FDCWD, path, true);
    struct statfs devfs, procfs;
    int error = 0;
    if (held->dev < 0 || held->proc_fds < 0 ||
        fstat(held->dev, &held->dev_identity) < 0 ||
        fstat(held->proc_fds, &held->proc_identity) < 0 ||
        fstatfs(held->dev, &devfs) < 0 || fstatfs(held->proc_fds, &procfs) < 0 ||
        vt_mount(held->dev, &held->dev_mount) < 0 ||
        vt_mount(held->proc_fds, &held->proc_mount) < 0)
        error = errno;
    else if (!S_ISDIR(held->dev_identity.st_mode) ||
             held->dev_identity.st_uid || held->dev_identity.st_gid ||
             (held->dev_identity.st_mode & 0022) || devfs.f_type != TMPFS_MAGIC ||
             (devfs.f_flags & ST_RDONLY) ||
             !S_ISDIR(held->proc_identity.st_mode) ||
             held->proc_identity.st_uid || held->proc_identity.st_gid ||
             (held->proc_identity.st_mode & 07777) != 0500 || procfs.f_type != PROC_SUPER_MAGIC)
        error = EACCES;
    if (!error) {
        held->node = kmsg_admit_node(held->dev, held->dev_mount, &held->identity);
        if (held->node < 0) error = errno;
    }
    if (error) {
        kmsg_close(held);
        return vt_fail(error);
    }
    return 0;
}

static int kmsg_relabel_held(struct linux_kmsg *held)
{
    int kind = kmsg_label_kind(held);
    if (kind < 0 || (kind == 1 && kmsg_raw_label(held, true, NULL, 0) < 0))
        return -1;
    int after = kmsg_label_kind(held);
    return after == 2 ? 0 : vt_fail(after < 0 ? errno : EACCES);
}

int droidloom_initialize_linux_kmsg(void)
{
    if (getpid() != 1 || geteuid() != 0)
        return vt_fail(EPERM);
    struct linux_kmsg held = { .node = -1, .dev = -1, .proc_fds = -1 };
    int result = kmsg_hold_original(&held);
    if (result == 0) result = kmsg_relabel_held(&held);
    int error = errno;
    kmsg_close(&held);
    return result == 0 ? 0 : vt_fail(error);
}

/* The normal static-nodes unit uses the existing /run/tmpfiles.d.  Create
 * this one root-owned tmpfs directory before the first policy load, then keep
 * its exact FD until the selected policy can assign its dedicated type.
 * Never adopt a pre-existing directory or grant the executor /run writes. */
static const char linux_tmpfiles_context[] =
    "u:object_r:p4_linux_kmod_tmpfiles_dir_t:s0";

static int tmpfiles_run_identity(const struct droidloom_linux_run *run,
                                uint64_t *mount_id)
{
    struct stat held, named;
    struct statfs fs;
    uint64_t found = 0, named_mount = 0;
    if (!run || run->fd < 0)
        return vt_fail(EINVAL);
    int fd = vt_open_path(AT_FDCWD, "/run", true);
    if (fd < 0)
        return -1;
    int rc = fstat(run->fd, &held);
    if (rc == 0) rc = fstat(fd, &named);
    if (rc == 0) rc = fstatfs(run->fd, &fs);
    if (rc == 0) rc = vt_mount(run->fd, &found);
    if (rc == 0) rc = vt_mount(fd, &named_mount);
    int error = errno;
    close(fd);
    if (rc < 0)
        return vt_fail(error);
    if (!S_ISDIR(held.st_mode) || held.st_uid || held.st_gid ||
        (held.st_mode & 07777) != 0755 || held.st_rdev ||
        held.st_dev != run->device || held.st_ino != run->inode ||
        !vt_same_inode(&held, &named, true) || found != named_mount ||
        (unsigned long)fs.f_type != TMPFS_MAGIC)
        return vt_fail(ESTALE);
    *mount_id = found;
    return 0;
}

static int tmpfiles_xattrs(int fd)
{
    char names[128];
    ssize_t size = flistxattr(fd, names, sizeof(names));
    if (size < 0)
        return -1;
    /* security.selinux may be supplied by the LSM rather than an actual xattr.
     * All other attributes are foreign to this newly created directory. */
    if (size != 0 && (size != (ssize_t)sizeof("security.selinux") ||
                     memcmp(names, "security.selinux", sizeof("security.selinux"))))
        return vt_fail(EACCES);
    return 0;
}

static int tmpfiles_verify(const struct droidloom_linux_run *run,
                           const struct droidloom_linux_tmpfiles *held,
                           bool same_ctime, struct stat *observed)
{
    struct stat current, named;
    struct statfs fs;
    uint64_t parent_mount = 0, current_mount = 0, named_mount = 0;
    if (!held || !held->prepared || held->directory.fd < 0)
        return vt_fail(EINVAL);
    if (tmpfiles_run_identity(run, &parent_mount) < 0 ||
        fstat(held->directory.fd, &current) < 0 ||
        fstatfs(held->directory.fd, &fs) < 0 ||
        vt_mount(held->directory.fd, &current_mount) < 0)
        return -1;
    int fd = vt_open_path(run->fd, "tmpfiles.d", true);
    if (fd < 0)
        return -1;
    int rc = fstat(fd, &named);
    if (rc == 0) rc = vt_mount(fd, &named_mount);
    int error = errno;
    close(fd);
    if (rc < 0)
        return vt_fail(error);
    if (!S_ISDIR(current.st_mode) || current.st_uid || current.st_gid ||
        (current.st_mode & 07777) != 0755 || current.st_nlink != 2 ||
        current.st_rdev || current.st_dev != run->device ||
        current.st_dev != held->directory.device ||
        current.st_ino != held->directory.inode ||
        !vt_same_inode(&current, &held->identity, same_ctime) ||
        !vt_same_inode(&current, &named, true) ||
        (unsigned long)fs.f_type != TMPFS_MAGIC ||
        parent_mount != held->mount_id || current_mount != held->mount_id ||
        named_mount != held->mount_id)
        return vt_fail(ESTALE);
    if (tmpfiles_xattrs(held->directory.fd) < 0)
        return -1;
    if (observed)
        *observed = current;
    return 0;
}

void droidloom_close_linux_tmpfiles(struct droidloom_linux_tmpfiles *held)
{
    if (!held)
        return;
    if (held->directory.fd >= 0)
        close(held->directory.fd);
    *held = (struct droidloom_linux_tmpfiles){ .directory.fd = -1 };
}

int droidloom_hold_linux_tmpfiles(const struct droidloom_linux_run *run,
                                 struct droidloom_linux_tmpfiles *held)
{
    if (!held || held->directory.fd != -1 || held->prepared)
        return vt_fail(EINVAL);
    uint64_t parent_mount;
    if (tmpfiles_run_identity(run, &parent_mount) < 0)
        return -1;
    mode_t saved_umask = umask(0);
    int rc = mkdirat(run->fd, "tmpfiles.d", 0755);
    int error = errno;
    umask(saved_umask);
    if (rc < 0)
        return vt_fail(error);
    if (hold_child(run, "tmpfiles.d", 0, 0755, &held->directory) < 0)
        return -1;
    if (fstat(held->directory.fd, &held->identity) < 0) {
        error = errno;
        droidloom_close_linux_tmpfiles(held);
        return vt_fail(error);
    }
    held->mount_id = parent_mount;
    held->prepared = true;
    if (tmpfiles_verify(run, held, true, NULL) < 0) {
        error = errno;
        droidloom_close_linux_tmpfiles(held);
        return vt_fail(error);
    }
    return 0;
}

static int tmpfiles_label_kind(const struct droidloom_linux_tmpfiles *held)
{
    char context[128];
    ssize_t size = fgetxattr(held->directory.fd, "security.selinux",
                            context, sizeof(context));
    if (size < 0)
        return -1;
    if (droidloom_context_matches(context, size, "u:object_r:tmpfs:s0"))
        return 0;
    if (droidloom_context_matches(context, size, linux_tmpfiles_context))
        return 1;
    return vt_fail(EACCES);
}

int droidloom_label_linux_tmpfiles(const struct droidloom_linux_run *run,
                                  struct droidloom_linux_tmpfiles *held)
{
    if (tmpfiles_verify(run, held, true, NULL) < 0)
        return -1;
    int kind = tmpfiles_label_kind(held);
    if (kind < 0)
        return -1;
    /* Recheck immediately before the sole write. An already-labelled inode
     * must retain its full ctime; only our successful xattr permits a change. */
    if (tmpfiles_verify(run, held, true, NULL) < 0)
        return -1;
    if (kind == 0 &&
        fsetxattr(held->directory.fd, "security.selinux", linux_tmpfiles_context,
                  sizeof(linux_tmpfiles_context), 0) < 0)
        return -1;
    struct stat after;
    int after_kind = tmpfiles_label_kind(held);
    if (after_kind < 0)
        return -1;
    if (after_kind != 1)
        return vt_fail(EACCES);
    if (tmpfiles_verify(run, held, kind != 0, &after) < 0)
        return -1;
    held->identity = after;
    return tmpfiles_verify(run, held, true, NULL);
}

static int vt_admit_node(int dev, uint64_t dev_mount, size_t index, struct stat *st)
{
    char name[16];
    dev_t number;
    mode_t mode;
    if (vt_name(index, name, &number, &mode) < 0)
        return -1;
    int fd = vt_open_path(dev, name, false);
    if (fd < 0)
        return -1;
    struct stat parent;
    struct statfs fs;
    uint64_t mount;
    int error = 0;
    if (fstat(fd, st) < 0 || fstat(dev, &parent) < 0 || fstatfs(fd, &fs) < 0 ||
        vt_mount(fd, &mount) < 0)
        error = errno;
    /* The selected kernel initially creates root:root. The admitted distro
     * rule changes only group to tty(5), retaining exactly these two modes. */
    else if (!S_ISCHR(st->st_mode) || st->st_rdev != number ||
             (st->st_mode & 07777) != mode || st->st_uid != 0 ||
             (st->st_gid != 0 && st->st_gid != 5) || st->st_nlink != 1 ||
             st->st_size != 0 || st->st_dev != parent.st_dev ||
             mount != dev_mount || fs.f_type != TMPFS_MAGIC ||
             (fs.f_flags & ST_RDONLY))
        error = EACCES;
    if (error) {
        close(fd);
        return vt_fail(error);
    }
    return fd;
}

static int vt_verify_held(const struct droidloom_linux_vts *held, size_t index,
                          const struct stat *expected, bool same_ctime,
                          struct stat *current)
{
    struct stat parent, proc;
    struct statfs fs;
    uint64_t mount, proc_mount;
    if (fstat(held->dev, &parent) < 0 || fstat(held->proc_fds, &proc) < 0 ||
        fstatfs(held->proc_fds, &fs) < 0 || vt_mount(held->dev, &mount) < 0 ||
        vt_mount(held->proc_fds, &proc_mount) < 0)
        return -1;
    if (!vt_same_inode(&parent, &held->dev_identity, true) ||
        !vt_same_proc_directory(&proc, &held->proc_identity) ||
        mount != held->dev_mount || proc_mount != held->proc_mount ||
        fs.f_type != PROC_SUPER_MAGIC)
        return vt_fail(ESTALE);
    const struct droidloom_linux_vt *node = &held->nodes[index];
    struct stat named;
    int fd = vt_admit_node(held->dev, held->dev_mount, index, &named);
    if (fd < 0)
        return -1;
    int error = 0;
    if (fstat(node->fd, current) < 0 || vt_mount(node->fd, &mount) < 0)
        error = errno;
    else if (mount != held->dev_mount ||
             !vt_same_inode(current, expected, same_ctime) ||
             !vt_same_inode(&named, current, true))
        error = ESTALE;
    close(fd);
    return error ? vt_fail(error) : 0;
}

/* O_PATH deliberately cannot use fsetxattr. Follow only our own numeric
 * /proc/PID/fd entry through a held, verified procfs directory; prove that
 * second O_PATH resolves to the same inode and unique mount before and after
 * each raw xattr operation. No caller path, descriptor, key or label is used. */
static ssize_t vt_raw_label(const struct droidloom_linux_vts *held, size_t index,
                            bool write_label, char *value, size_t size)
{
    const struct droidloom_linux_vt *node = &held->nodes[index];
    struct stat before, duplicate, after;
    uint64_t mount;
    if (vt_verify_held(held, index, &node->identity, true, &before) < 0)
        return -1;
    char name[32];
    (void)snprintf(name, sizeof(name), "%d", node->fd);
    int fd = openat(held->proc_fds, name, O_PATH | O_CLOEXEC);
    if (fd < 0)
        return -1;
    int error = 0;
    if (fstat(fd, &duplicate) < 0 || vt_mount(fd, &mount) < 0)
        error = errno;
    else if (!vt_same_inode(&before, &duplicate, true) || mount != held->dev_mount)
        error = ESTALE;
    ssize_t result = -1;
    if (!error) {
        struct vt_xattr_args args = {
            .value = (uint64_t)(uintptr_t)(write_label ? linux_vt_context : value),
            .size = write_label ? sizeof(linux_vt_context) : size,
            .flags = 0,
        };
        result = syscall(write_label ? SYS_setxattrat : SYS_getxattrat,
                         held->proc_fds, name, 0U, "security.selinux", &args, sizeof(args));
        if (result < 0)
            error = errno;
    }
    int verified = vt_verify_held(held, index, &before, !write_label, &after);
    if (verified < 0)
        error = errno;
    if (fstat(fd, &duplicate) < 0 || vt_mount(fd, &mount) < 0)
        error = errno;
    else if (verified == 0 &&
             (!vt_same_inode(&after, &duplicate, true) || mount != held->dev_mount))
        error = ESTALE;
    close(fd);
    if (error)
        return vt_fail(error);
    return result;
}

static int vt_label_kind(const struct droidloom_linux_vts *held, size_t index)
{
    char label[128];
    ssize_t size = vt_raw_label(held, index, false, label, sizeof(label));
    if (size < 0)
        return -1; /* An initialized devtmpfs inode always has a real SID. */
    if (droidloom_context_matches(label, size, original_vt_context))
        return 1;
    if (droidloom_context_matches(label, size, linux_vt_context))
        return 2;
    return vt_fail(EACCES);
}

void droidloom_close_linux_vts(struct droidloom_linux_vts *held)
{
    for (size_t n = 0; n < held->held_count; n++) {
        if (held->nodes[n].fd >= 0)
            close(held->nodes[n].fd);
        held->nodes[n].fd = -1;
    }
    held->held_count = 0;
    if (held->proc_fds >= 0)
        close(held->proc_fds);
    if (held->dev >= 0)
        close(held->dev);
    held->proc_fds = held->dev = -1;
    held->prepared = false;
}

int droidloom_prepare_linux_vts(struct droidloom_linux_vts *held)
{
    /* FINISH is already p4_linux_early_t and verifies the current first-load
     * enforcing status and original namespaces before and after this whole
     * transaction. FS_USE_TRANS devtmpfs requires a post-load relabel. */
    if (getpid() != 1 || geteuid() != 0 || held->held_count ||
        held->dev != -1 || held->proc_fds != -1 || held->prepared)
        return vt_fail(EPERM);
    int error = 0;
    held->dev = vt_open_path(AT_FDCWD, "/dev", true);
    char path[64];
    (void)snprintf(path, sizeof(path), "/proc/%ld/fd", (long)getpid());
    held->proc_fds = vt_open_path(AT_FDCWD, path, true);
    struct statfs devfs, procfs;
    if (held->dev < 0 || held->proc_fds < 0 ||
        fstat(held->dev, &held->dev_identity) < 0 ||
        fstat(held->proc_fds, &held->proc_identity) < 0 ||
        fstatfs(held->dev, &devfs) < 0 || fstatfs(held->proc_fds, &procfs) < 0 ||
        vt_mount(held->dev, &held->dev_mount) < 0 ||
        vt_mount(held->proc_fds, &held->proc_mount) < 0)
        error = errno;
    else if (!S_ISDIR(held->dev_identity.st_mode) ||
             held->dev_identity.st_uid || held->dev_identity.st_gid ||
             (held->dev_identity.st_mode & 0022) || devfs.f_type != TMPFS_MAGIC ||
             (devfs.f_flags & ST_RDONLY) ||
             !S_ISDIR(held->proc_identity.st_mode) ||
             held->proc_identity.st_uid || held->proc_identity.st_gid ||
             (held->proc_identity.st_mode & 07777) != 0500 ||
             procfs.f_type != PROC_SUPER_MAGIC)
        error = EACCES;
    /* All 65 metadata and prior labels are admitted before the first write. */
    for (size_t n = 0; n < DROIDLOOM_LINUX_VT_COUNT && !error; n++) {
        struct droidloom_linux_vt *node = &held->nodes[n];
        node->fd = vt_admit_node(held->dev, held->dev_mount, n, &node->identity);
        if (node->fd < 0) {
            error = errno;
            break;
        }
        held->held_count++;
        node->label_kind = vt_label_kind(held, n);
        if (node->label_kind < 0)
            error = errno;
    }
    for (size_t n = 0; n < held->held_count && !error; n++) {
        struct droidloom_linux_vt *node = &held->nodes[n];
        int kind = vt_label_kind(held, n);
        if (kind < 0)
            error = errno;
        else if (kind != node->label_kind)
            error = ESTALE;
        else if (kind != 2) {
            struct stat after;
            if (vt_raw_label(held, n, true, NULL, 0) < 0 ||
                vt_verify_held(held, n, &node->identity, false, &after) < 0)
                error = errno;
            else
                node->identity = after; /* Only this xattr's ctime may differ. */
        }
        if (!error) {
            int result = vt_label_kind(held, n);
            if (result != 2)
                error = result < 0 ? errno : EACCES;
        }
    }
    if (!error)
        held->prepared = true;
    else {
        /* Any partial post-load relabel is fatal; never start systemd or
         * services from this transaction. Close every held descriptor. */
        droidloom_close_linux_vts(held);
        return vt_fail(error);
    }
    return 0;
}

int droidloom_verify_linux_vts(const struct droidloom_linux_vts *held)
{
    if (!held->prepared || held->held_count != DROIDLOOM_LINUX_VT_COUNT ||
        held->dev < 0 || held->proc_fds < 0)
        return vt_fail(EINVAL);
    /* The same post-load transaction reads each actual SELinux SID.
     * Reject invalid/unmapped labels and changed F9 before any service. */
    for (size_t n = 0; n < held->held_count; n++) {
        int result = vt_label_kind(held, n);
        if (result != 2)
            return vt_fail(result < 0 ? errno : EACCES);
    }
    return 0;
}

int droidloom_initialize_linux_vts(void)
{
    struct droidloom_linux_vts held = { .dev = -1, .proc_fds = -1 };
    int result = droidloom_prepare_linux_vts(&held);
    if (result == 0)
        result = droidloom_verify_linux_vts(&held);
    int error = errno;
    droidloom_close_linux_vts(&held);
    return result == 0 ? 0 : vt_fail(error);
}

/* The two normal Linux entropy nodes are original devtmpfs inodes. Only
 * their SELinux labels change, after the first policy load and before PID 1
 * hands off to systemd. No entropy bytes are opened or consumed here. */
#ifndef SYS_listxattrat
#define SYS_listxattrat 465
#endif
#define LINUX_ENTROPY_COUNT 2U
#define ENTROPY_XATTR_BYTES (1024U * 1024U)
struct entropy_xattr {
    struct entropy_xattr *next;
    char *name;
    unsigned char *value;
    size_t size;
};
struct entropy_node {
    int fd;
    int label_kind;
    struct stat identity;
    struct entropy_xattr *xattrs;
    size_t xattr_count;
    size_t xattr_bytes;
};
struct linux_entropy {
    int dev;
    int proc_fds;
    uint64_t dev_mount;
    uint64_t proc_mount;
    struct stat dev_identity;
    struct stat proc_identity;
    size_t held_count;
    struct entropy_node nodes[LINUX_ENTROPY_COUNT];
};
static const char *const linux_entropy_names[LINUX_ENTROPY_COUNT] = {
    "random", "urandom"
};
static const char linux_entropy_context[] = "u:object_r:random_device:s0";

static int entropy_admit_node(int dev, uint64_t dev_mount, size_t index,
                              struct stat *identity)
{
    if (index >= LINUX_ENTROPY_COUNT)
        return vt_fail(EINVAL);
    int fd = vt_open_path(dev, linux_entropy_names[index], false);
    if (fd < 0)
        return -1;
    struct stat parent;
    struct statfs fs;
    uint64_t mount;
    int error = 0;
    if (fstat(fd, identity) < 0 || fstat(dev, &parent) < 0 ||
        fstatfs(fd, &fs) < 0 || vt_mount(fd, &mount) < 0)
        error = errno;
    else if (!S_ISCHR(identity->st_mode) ||
             identity->st_rdev != makedev(1, 8 + index) ||
             (identity->st_mode & 07777) != 0666 ||
             identity->st_uid != 0 || identity->st_gid != 0 ||
             identity->st_nlink != 1 || identity->st_size != 0 ||
             identity->st_dev != parent.st_dev || mount != dev_mount ||
             fs.f_type != TMPFS_MAGIC || (fs.f_flags & ST_RDONLY))
        error = EACCES;
    if (error) {
        close(fd);
        return vt_fail(error);
    }
    return fd;
}

/* Every operation brackets both names, both held inodes and both mounts.
 * Only the node whose label was just written may advance its ctime. */
static int entropy_verify_held(const struct linux_entropy *held,
                               size_t changed, struct stat current[LINUX_ENTROPY_COUNT])
{
    if (held->held_count != LINUX_ENTROPY_COUNT)
        return vt_fail(EINVAL);
    struct stat parent, proc;
    struct statfs devfs, procfs;
    uint64_t mount, proc_mount;
    if (fstat(held->dev, &parent) < 0 || fstat(held->proc_fds, &proc) < 0 ||
        fstatfs(held->dev, &devfs) < 0 || fstatfs(held->proc_fds, &procfs) < 0 ||
        vt_mount(held->dev, &mount) < 0 ||
        vt_mount(held->proc_fds, &proc_mount) < 0)
        return -1;
    if (!vt_same_inode(&parent, &held->dev_identity, true) ||
        !vt_same_proc_directory(&proc, &held->proc_identity) ||
        mount != held->dev_mount || proc_mount != held->proc_mount ||
        devfs.f_type != TMPFS_MAGIC || (devfs.f_flags & ST_RDONLY) ||
        procfs.f_type != PROC_SUPER_MAGIC)
        return vt_fail(ESTALE);
    for (size_t n = 0; n < LINUX_ENTROPY_COUNT; n++) {
        struct stat named;
        int fd = entropy_admit_node(held->dev, held->dev_mount, n, &named);
        if (fd < 0)
            return -1;
        int error = 0;
        if (fstat(held->nodes[n].fd, &current[n]) < 0 ||
            vt_mount(held->nodes[n].fd, &mount) < 0)
            error = errno;
        else if (mount != held->dev_mount ||
                 !vt_same_inode(&current[n], &held->nodes[n].identity, n != changed) ||
                 !vt_same_inode(&named, &current[n], true))
            error = ESTALE;
        close(fd);
        if (error)
            return vt_fail(error);
    }
    return 0;
}

/* The sole write is the fixed security.selinux context. Reads may enumerate
 * existing xattrs to prove that ACLs and every other xattr stayed unchanged.
 * All operations follow only an original numeric FD in our held procfs. */
static ssize_t entropy_raw_xattr(struct linux_entropy *held, size_t index,
                                 bool write_label, const char *key,
                                 void *value, size_t size)
{
    if (index >= LINUX_ENTROPY_COUNT ||
        (write_label && (key != NULL || value != NULL || size != 0)))
        return vt_fail(EINVAL);
    struct stat before[LINUX_ENTROPY_COUNT], after[LINUX_ENTROPY_COUNT], duplicate;
    if (entropy_verify_held(held, LINUX_ENTROPY_COUNT, before) < 0)
        return -1;
    char name[32];
    (void)snprintf(name, sizeof(name), "%d", held->nodes[index].fd);
    int fd = openat(held->proc_fds, name, O_PATH | O_CLOEXEC);
    if (fd < 0)
        return -1;
    uint64_t mount;
    int error = 0;
    if (fstat(fd, &duplicate) < 0 || vt_mount(fd, &mount) < 0)
        error = errno;
    else if (!vt_same_inode(&before[index], &duplicate, true) ||
             mount != held->dev_mount)
        error = ESTALE;
    ssize_t result = -1;
    if (!error) {
        if (!write_label && key == NULL) {
            result = syscall(SYS_listxattrat, held->proc_fds, name, 0U, value, size);
        } else {
            struct vt_xattr_args args = {
                .value = (uint64_t)(uintptr_t)(write_label ? linux_entropy_context : value),
                .size = write_label ? sizeof(linux_entropy_context) : size,
                .flags = 0,
            };
            result = syscall(write_label ? SYS_setxattrat : SYS_getxattrat,
                             held->proc_fds, name, 0U,
                             write_label ? "security.selinux" : key, &args, sizeof(args));
        }
        if (result < 0)
            error = errno;
    }
    int verified = entropy_verify_held(held,
            write_label && result == 0 ? index : LINUX_ENTROPY_COUNT, after);
    if (verified < 0)
        error = errno;
    if (fstat(fd, &duplicate) < 0 || vt_mount(fd, &mount) < 0)
        error = errno;
    else if (verified == 0 &&
             (!vt_same_inode(&after[index], &duplicate, true) || mount != held->dev_mount))
        error = ESTALE;
    close(fd);
    if (error)
        return vt_fail(error);
    if (write_label)
        held->nodes[index].identity = after[index];
    return result;
}

static int entropy_label_kind(struct linux_entropy *held, size_t index)
{
    char label[128];
    ssize_t size = entropy_raw_xattr(held, index, false, "security.selinux",
                                     label, sizeof(label));
    if (size < 0)
        return -1;
    if (droidloom_context_matches(label, size, original_vt_context))
        return 1;
    if (droidloom_context_matches(label, size, linux_entropy_context))
        return 2;
    return vt_fail(EACCES);
}

static void entropy_close(struct linux_entropy *held)
{
    for (size_t n = 0; n < held->held_count; n++) {
        if (held->nodes[n].fd >= 0)
            close(held->nodes[n].fd);
        held->nodes[n].fd = -1;
        struct entropy_xattr *entry = held->nodes[n].xattrs;
        while (entry) {
            struct entropy_xattr *next = entry->next;
            free(entry->name);
            free(entry->value);
            free(entry);
            entry = next;
        }
        held->nodes[n].xattrs = NULL;
        held->nodes[n].xattr_count = held->nodes[n].xattr_bytes = 0;
    }
    held->held_count = 0;
    if (held->proc_fds >= 0)
        close(held->proc_fds);
    if (held->dev >= 0)
        close(held->dev);
    held->proc_fds = held->dev = -1;
}

static int entropy_hold_devices(struct linux_entropy *held)
{
    if (held->held_count || held->dev != -1 || held->proc_fds != -1)
        return vt_fail(EINVAL);
    held->dev = vt_open_path(AT_FDCWD, "/dev", true);
    char path[64];
    (void)snprintf(path, sizeof(path), "/proc/%ld/fd", (long)getpid());
    held->proc_fds = vt_open_path(AT_FDCWD, path, true);
    struct statfs devfs, procfs;
    int error = 0;
    if (held->dev < 0 || held->proc_fds < 0 ||
        fstat(held->dev, &held->dev_identity) < 0 ||
        fstat(held->proc_fds, &held->proc_identity) < 0 ||
        fstatfs(held->dev, &devfs) < 0 || fstatfs(held->proc_fds, &procfs) < 0 ||
        vt_mount(held->dev, &held->dev_mount) < 0 ||
        vt_mount(held->proc_fds, &held->proc_mount) < 0)
        error = errno;
    else if (!S_ISDIR(held->dev_identity.st_mode) ||
             held->dev_identity.st_uid || held->dev_identity.st_gid ||
             (held->dev_identity.st_mode & 0022) || devfs.f_type != TMPFS_MAGIC ||
             (devfs.f_flags & ST_RDONLY) ||
             !S_ISDIR(held->proc_identity.st_mode) ||
             held->proc_identity.st_uid || held->proc_identity.st_gid ||
             (held->proc_identity.st_mode & 07777) != 0500 ||
             procfs.f_type != PROC_SUPER_MAGIC)
        error = EACCES;
    for (size_t n = 0; n < LINUX_ENTROPY_COUNT && !error; n++) {
        struct entropy_node *node = &held->nodes[n];
        node->fd = entropy_admit_node(held->dev, held->dev_mount, n, &node->identity);
        if (node->fd < 0)
            error = errno;
        else
            held->held_count++;
    }
    if (error) {
        entropy_close(held);
        return vt_fail(error);
    }
    return 0;
}

static int entropy_other_xattrs(struct linux_entropy *held, size_t index, bool capture)
{
    struct entropy_node *node = &held->nodes[index];
    /* Linux bounds each xattr list and value at 64 KiB. A separate 1 MiB
     * aggregate budget bounds this early transaction; exhaustion is fatal. */
    char *names = malloc(65536);
    unsigned char *value = malloc(65536);
    if (!names || !value) {
        free(names);
        free(value);
        return vt_fail(ENOMEM);
    }
    ssize_t length = entropy_raw_xattr(held, index, false, NULL, names, 65536);
    int error = length < 0 ? errno : 0;
    size_t count = 0;
    for (size_t at = 0; !error && at < (size_t)length;) {
        size_t left = (size_t)length - at;
        size_t name_size = strnlen(names + at, left);
        if (name_size == 0 || name_size == left || name_size > 255) {
            error = EINVAL;
            break;
        }
        const char *name = names + at;
        at += name_size + 1;
        if (strcmp(name, "security.selinux") == 0)
            continue;
        struct entropy_xattr *entry = node->xattrs;
        while (entry && strcmp(entry->name, name) != 0)
            entry = entry->next;
        ssize_t size = entropy_raw_xattr(held, index, false, name, value, 65536);
        if (size < 0) {
            error = errno;
            break;
        }
        if (capture) {
            size_t cost = sizeof(*entry) + name_size + 1 + (size_t)size;
            if (entry || cost > ENTROPY_XATTR_BYTES - node->xattr_bytes) {
                error = entry ? EINVAL : E2BIG;
                break;
            }
            entry = calloc(1, sizeof(*entry));
            if (!entry) {
                error = ENOMEM;
                break;
            }
            entry->name = strdup(name);
            entry->value = malloc(size ? (size_t)size : 1);
            if (!entry->name || !entry->value) {
                free(entry->name);
                free(entry->value);
                free(entry);
                error = ENOMEM;
                break;
            }
            memcpy(entry->value, value, size);
            entry->size = (size_t)size;
            entry->next = node->xattrs;
            node->xattrs = entry;
            node->xattr_count++;
            node->xattr_bytes += cost;
        } else if (!entry || entry->size != (size_t)size ||
                   memcmp(entry->value, value, size) != 0) {
            error = ESTALE;
            break;
        }
        count++;
    }
    if (!error && count != node->xattr_count)
        error = ESTALE;
    free(value);
    free(names);
    return error ? vt_fail(error) : 0;
}

static int entropy_verify_all(struct linux_entropy *held, bool target)
{
    for (size_t n = 0; n < LINUX_ENTROPY_COUNT; n++) {
        int kind = entropy_label_kind(held, n);
        if (kind < 0)
            return -1;
        if (kind != (target ? 2 : held->nodes[n].label_kind))
            return vt_fail(ESTALE);
        if (entropy_other_xattrs(held, n, false) < 0)
            return -1;
    }
    return 0;
}

static int entropy_relabel_held(struct linux_entropy *held)
{
    /* Admit both complete labels and all other xattrs before the first write. */
    for (size_t n = 0; n < LINUX_ENTROPY_COUNT; n++) {
        int kind = entropy_label_kind(held, n);
        if (kind < 0)
            return -1;
        held->nodes[n].label_kind = kind;
        if (entropy_other_xattrs(held, n, true) < 0)
            return -1;
    }
    for (size_t n = 0; n < LINUX_ENTROPY_COUNT; n++) {
        if (entropy_verify_all(held, false) < 0)
            return -1;
        if (held->nodes[n].label_kind == 1) {
            if (entropy_raw_xattr(held, n, true, NULL, NULL, 0) < 0)
                return -1;
            held->nodes[n].label_kind = 2;
        }
        if (entropy_verify_all(held, false) < 0)
            return -1;
    }
    return entropy_verify_all(held, true);
}

int droidloom_initialize_linux_entropy_devices(void)
{
    /* Only the original enforcing FINISH path calls this no-argument entry. */
    if (getpid() != 1 || geteuid() != 0)
        return vt_fail(EPERM);
    struct linux_entropy held = { .dev = -1, .proc_fds = -1 };
    int result = entropy_hold_devices(&held);
    if (result == 0)
        result = entropy_relabel_held(&held);
    int error = errno;
    entropy_close(&held);
    return result == 0 ? 0 : vt_fail(error);
}

static int native_ubuntu_shm(int dev, int target)
{
    int context = (int)syscall(SYS_fsopen, "tmpfs", FSOPEN_CLOEXEC);
    if (context < 0)
        return -1;
    int tree = -1, error = 0;
    if (syscall(SYS_fsconfig, context, FSCONFIG_SET_STRING, "mode", "01777", 0) < 0 ||
        syscall(SYS_fsconfig, context, FSCONFIG_CMD_CREATE, NULL, NULL, 0) < 0)
        error = errno;
    if (!error) {
        tree = (int)syscall(SYS_fsmount, context, FSMOUNT_CLOEXEC,
                           MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_STRICTATIME);
        if (tree < 0)
            error = errno;
    }
    if (!error && syscall(SYS_move_mount, tree, "", target, "",
                          MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH) < 0)
        error = errno;
    if (tree >= 0)
        close(tree);
    close(context);
    if (error) {
        errno = error;
        return -1;
    }
    return openat(dev, "shm", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

int droidloom_hold_linux_shm(struct droidloom_linux_run *out)
{
    /* Ubuntu systemd normally establishes this before starting any units.
     * The board performs that mount while still owning early host mounts. */
    int dev = open("/dev", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dev < 0)
        return -1;
    int root = -1, error = 0;
    struct stat parent, child;
    struct statfs fs;
    if (fstat(dev, &parent) < 0 || fstatfs(dev, &fs) < 0)
        error = errno;
    else if (parent.st_uid || parent.st_gid || (parent.st_mode & 0022) || fs.f_type != TMPFS_MAGIC)
        error = EACCES;
    if (!error && mkdirat(dev, "shm", 0755) < 0 && errno != EEXIST)
        error = errno;
    if (!error) {
        root = openat(dev, "shm", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (root < 0 || fstat(root, &child) < 0)
            error = errno;
    }
    if (!error && child.st_dev == parent.st_dev) {
        mode_t mode = child.st_mode & 07777;
        if (child.st_uid || child.st_gid || (mode != 0755 && mode != 01777))
            error = EACCES;
        else if (validate_empty_endpoint(root) < 0)
            error = errno;
        else {
            int mounted = native_ubuntu_shm(dev, root);
            if (mounted < 0)
                error = errno;
            close(root);
            root = mounted;
        }
    }
    if (!error && (fstat(root, &child) < 0 || fstatfs(root, &fs) < 0))
        error = errno;
    if (!error && (child.st_dev == parent.st_dev || child.st_ino != 1 || child.st_uid ||
        child.st_gid || (child.st_mode & 07777) != 01777 || fs.f_type != TMPFS_MAGIC ||
        (fs.f_flags & (ST_NODEV | ST_NOSUID)) != (ST_NODEV | ST_NOSUID) || (fs.f_flags & ST_RDONLY)))
        error = EACCES;
    if (!error && validate_empty_endpoint(root) < 0)
        error = errno;
    close(dev);
    if (error) {
        if (root >= 0)
            close(root);
        errno = error;
        return -1;
    }
    *out = (struct droidloom_linux_run){ .fd = root, .device = child.st_dev, .inode = child.st_ino };
    return 0;
}

int droidloom_label_linux_shm(const struct droidloom_linux_run *held)
{
    return apply_label(held, "u:object_r:p4_linux_shm_root_t:s0");
}

static int hold_cgroup_inode(int fd, mode_t kind, struct droidloom_linux_run *out)
{
    if (fd < 0)
        return -1;
    struct stat st;
    struct statfs fs;
    int error = 0;
    if (fstat(fd, &st) < 0 || fstatfs(fd, &fs) < 0)
        error = errno;
    else if ((st.st_mode & S_IFMT) != kind || st.st_uid || st.st_gid ||
             (st.st_mode & 0022) || fs.f_type != CGROUP2_SUPER_MAGIC)
        error = EACCES;
    if (error) {
        close(fd);
        errno = error;
        return -1;
    }
    *out = (struct droidloom_linux_run){ .fd = fd, .device = st.st_dev, .inode = st.st_ino };
    return 0;
}

/* The selected 6.18 kernfs constructor creates its root directory as 0555.
 * Prepare only this held, original unified-hierarchy root while global PID 1
 * is still before the first policy load. Later init_t can then create its
 * policy-admitted children as the owner without a global DAC override. */
static int observe_linux_cgroup_root(const struct droidloom_linux_run *held,
                                     struct stat *identity)
{
    struct stat named;
    struct statfs fs;
    int fd = vt_open_path(AT_FDCWD, "/sys/fs/cgroup", true);
    if (fd < 0)
        return -1;
    int error = 0;
    if (fstat(held->fd, identity) < 0 || fstat(fd, &named) < 0 ||
        fstatfs(held->fd, &fs) < 0)
        error = errno;
    else if (!vt_same_inode(identity, &named, true) ||
             identity->st_dev != held->device || identity->st_ino != held->inode ||
             identity->st_ino != 1 || !S_ISDIR(identity->st_mode) ||
             identity->st_uid || identity->st_gid || !identity->st_nlink ||
             fs.f_type != CGROUP2_SUPER_MAGIC || (fs.f_flags & ST_RDONLY))
        error = EACCES;
    close(fd);
    return error ? vt_fail(error) : 0;
}

static int prepare_linux_cgroup_root_mode(const struct droidloom_linux_run *held)
{
    struct stat initial, before, after, expected;
    if (getpid() != 1 || getuid() || geteuid() || getgid() || getegid())
        return vt_fail(EPERM);
    if (observe_linux_cgroup_root(held, &initial) < 0)
        return -1;
    mode_t mode = initial.st_mode & 07777;
    if (mode != 0555 && mode != 0755)
        return vt_fail(EACCES);
    bool changed = mode == 0555;
    before = initial;
    if (changed) {
        /* Selected 6.18 kernfs_iop_listxattr initializes lazy iattrs. Its first
         * allocation sets mtime and ctime, even though this size query writes
         * no xattr. Complete that normal initialization before the strict
         * chmod snapshot, on the same held root whose identity we checked. */
        if (flistxattr(held->fd, NULL, 0) < 0 ||
            observe_linux_cgroup_root(held, &before) < 0)
            return -1;
        expected = initial;
        expected.st_mtim = before.st_mtim;
        expected.st_ctim = before.st_ctim;
        if (!vt_same_inode(&before, &expected, true))
            return vt_fail(ESTALE);
        if (fchmod(held->fd, 0755) < 0)
            return -1;
    }
    if (observe_linux_cgroup_root(held, &after) < 0)
        return -1;
    expected = before;
    expected.st_mode = S_IFDIR | 0755;
    /* Only our successful mode change may advance this inode's ctime.
     * Preserve its owner, links, size, rdev, mtime and actual named identity. */
    if (!vt_same_inode(&after, &expected, !changed))
        return vt_fail(ESTALE);
    return 0;
}

static int initial_cgroup_membership(void)
{
    char data[64];
    int fd = open("/proc/1/cgroup", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    ssize_t n;
    do { n = read(fd, data, sizeof(data) - 1); } while (n < 0 && errno == EINTR);
    int error = errno;
    close(fd);
    if (n < 0) {
        errno = error;
        return -1;
    }
    data[n] = 0;
    if (!strcmp(data, "0::/\n"))
        return 0;
    if (!strcmp(data, "0::/init.scope\n"))
        return 1;
    errno = EINVAL;
    return -1;
}

int droidloom_hold_linux_init_scope(struct droidloom_linux_init_scope *held)
{
    const int dir = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int membership = initial_cgroup_membership();
    if (membership < 0 || getpid() != 1)
        return -1;
    if (hold_cgroup_inode(open("/sys/fs/cgroup", dir), S_IFDIR, &held->root) < 0)
        return -1;
    if (held->root.inode != 1) {
        errno = ESTALE;
        return -1;
    }
    if (prepare_linux_cgroup_root_mode(&held->root) < 0)
        return -1;
    if (hold_cgroup_inode(openat(held->root.fd, "cgroup.procs", O_RDONLY | O_NOFOLLOW | O_CLOEXEC),
                          S_IFREG, &held->root_membership) < 0)
        return -1;
    if (held->root_membership.device != held->root.device || held->root_membership.inode == held->root.inode) {
        errno = ESTALE;
        return -1;
    }
    if (mkdirat(held->root.fd, "system.slice", 0755) < 0 && errno != EEXIST)
        return -1;
    if (hold_cgroup_inode(openat(held->root.fd, "system.slice", dir), S_IFDIR, &held->system_slice) < 0)
        return -1;
    if (held->system_slice.device != held->root.device || held->system_slice.inode == held->root.inode) {
        errno = EXDEV;
        return -1;
    }
    if (mkdirat(held->root.fd, "init.scope", 0755) < 0 && errno != EEXIST)
        return -1;
    if (hold_cgroup_inode(openat(held->root.fd, "init.scope", dir),
                          S_IFDIR, &held->scope) < 0 ||
        hold_cgroup_inode(openat(held->root.fd, "cgroup.controllers", O_RDONLY | O_NOFOLLOW | O_CLOEXEC),
                          S_IFREG, &held->controllers) < 0 ||
        hold_cgroup_inode(openat(held->root.fd, "cgroup.subtree_control", O_RDONLY | O_NOFOLLOW | O_CLOEXEC),
                          S_IFREG, &held->root_subtree_control) < 0 ||
        hold_cgroup_inode(openat(held->scope.fd, "cgroup.procs", O_RDONLY | O_NOFOLLOW | O_CLOEXEC),
                          S_IFREG, &held->procs) < 0)
        return -1;
    if (held->root.device != held->scope.device || held->root.device != held->procs.device ||
        held->root.device != held->controllers.device ||
        held->root.device != held->root_subtree_control.device ||
        held->root_subtree_control.inode == held->root_membership.inode ||
        held->root_subtree_control.inode == held->controllers.inode ||
        held->root.inode == held->scope.inode || held->scope.inode == held->procs.inode) {
        errno = EXDEV;
        return -1;
    }
    if (!membership) {
        /* Moving only this verified global Linux PID 1 avoids giving future
         * managers arbitrary task migration through the root cgroup.procs. */
        int fd = openat(held->scope.fd, "cgroup.procs", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0)
            return -1;
        struct stat original;
        int error = 0;
        if (fstat(fd, &original) < 0)
            error = errno;
        else if (original.st_dev != held->procs.device || original.st_ino != held->procs.inode)
            error = ESTALE;
        else if (write(fd, "0\n", 2) != 2)
            error = errno ? errno : EIO;
        close(fd);
        if (error) {
            errno = error;
            return -1;
        }
    }
    if (initial_cgroup_membership() != 1) {
        errno = ESTALE;
        return -1;
    }
    return 0;
}

int droidloom_label_linux_init_scope(const struct droidloom_linux_init_scope *held)
{
    const char *original = "u:object_r:cgroup_v2:s0";
    if (apply_label_from(&held->root, original, "u:object_r:p4_linux_cgroup_root_t:s0") < 0 ||
        apply_label_from(&held->root_membership, original, "u:object_r:p4_linux_cgroup_root_membership_t:s0") < 0 ||
        verify_label(&held->scope, "u:object_r:p4_linux_cgroup_init_scope_t:s0") < 0 ||
        verify_label(&held->system_slice, "u:object_r:p4_linux_system_slice_t:s0") < 0 ||
        apply_label_from(&held->controllers, original, "u:object_r:p4_linux_cgroup_controller_list_t:s0") < 0 ||
        apply_label_from(&held->root_subtree_control, original, "u:object_r:p4_linux_cgroup_subtree_control_t:s0") < 0 ||
        verify_label(&held->procs, "u:object_r:p4_linux_cgroup_init_tasks_t:s0") < 0)
        return -1;
    return 0;
}

void droidloom_close_linux_init_scope(struct droidloom_linux_init_scope *held)
{
    if (held->root_subtree_control.fd >= 0)
        close(held->root_subtree_control.fd);
    if (held->root_membership.fd >= 0)
        close(held->root_membership.fd);
    if (held->system_slice.fd >= 0)
        close(held->system_slice.fd);
    if (held->controllers.fd >= 0)
        close(held->controllers.fd);
    if (held->procs.fd >= 0)
        close(held->procs.fd);
    if (held->scope.fd >= 0)
        close(held->scope.fd);
    if (held->root.fd >= 0)
        close(held->root.fd);
}


/* The normal mount helper resolves the root UUID through exactly one udev
 * symlink. Keep device enumeration and every block-device body operation
 * outside the remount domain. This transaction is called only from FINISH,
 * between its original-PID1 namespace / enforcing-epoch checks. */
#define ROOT_FSTAB_LIMIT 16384U
enum root_hold_index {
    ROOT_ROOT, ROOT_ETC, ROOT_FSTAB, ROOT_DEV, ROOT_DISK, ROOT_UUID_DIR,
    ROOT_PROC_FDS, ROOT_LINK, ROOT_BLOCK, ROOT_HOLDS
};
struct root_device_hold {
    int fd[ROOT_HOLDS];
    struct stat identity[ROOT_HOLDS];
    uint64_t mount[ROOT_HOLDS];
    char uuid[37];
    char name[64];
    char link[70];
};
static const char root_fstab_context[] = "u:object_r:p4_linux_remount_fstab_native_config_t:s0";
static const char root_link_context[] = "u:object_r:p4_linux_root_uuid_link_t:s0";
static const char root_block_context[] = "u:object_r:p4_linux_root_block_t:s0";

static bool root_uuid(const char *text)
{
    if (strlen(text) != 36)
        return false;
    for (size_t i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (text[i] != '-') return false;
        } else if (!((text[i] >= '0' && text[i] <= '9') ||
                     (text[i] >= 'a' && text[i] <= 'f'))) {
            return false;
        }
    }
    return true;
}

static int root_fstab_uuid(char *data, size_t size, char uuid[37])
{
    if (!size || size >= ROOT_FSTAB_LIMIT || data[size - 1] != '\n')
        return vt_fail(EINVAL);
    for (size_t i = 0; i < size; ++i)
        if ((data[i] < 32 && data[i] != '\n' && data[i] != '\t' && data[i] != '\r') ||
            (unsigned char)data[i] > 126)
            return vt_fail(EINVAL);
    data[size] = 0;
    bool found = false;
    char *line_state = NULL;
    for (char *line = strtok_r(data, "\n", &line_state); line;
         line = strtok_r(NULL, "\n", &line_state)) {
        char *words[7], *state = NULL;
        size_t count = 0;
        for (char *word = strtok_r(line, " \t\r", &state); word;
             word = strtok_r(NULL, " \t\r", &state)) {
            if (word[0] == '#') break;
            if (count == 7) return vt_fail(EINVAL);
            words[count++] = word;
        }
        if (!count) continue;
        if (count != 6) return vt_fail(EINVAL);
        if (strcmp(words[1], "/")) continue;
        if (found || strcmp(words[2], "ext4") || strcmp(words[3], "defaults") ||
            strcmp(words[4], "0") || strcmp(words[5], "1"))
            return vt_fail(EINVAL);
        const char *value;
        if (!strncmp(words[0], "UUID=", 5))
            value = words[0] + 5;
        else if (!strncmp(words[0], "/dev/disk/by-uuid/", 18))
            value = words[0] + 18;
        else
            return vt_fail(EINVAL);
        if (!root_uuid(value)) return vt_fail(EINVAL);
        memcpy(uuid, value, 37);
        found = true;
    }
    return found ? 0 : vt_fail(ENOENT);
}

static int root_capture(struct root_device_hold *held, size_t index, int fd)
{
    if (fd < 0) return -1;
    held->fd[index] = fd;
    if (fstat(fd, &held->identity[index]) < 0 ||
        vt_mount(fd, &held->mount[index]) < 0)
        return -1;
    return 0;
}

static bool root_directory(const struct stat *st)
{
    return S_ISDIR(st->st_mode) && st->st_uid == 0 && st->st_gid == 0 &&
        (st->st_mode & 07777) == 0755;
}

static bool root_block_metadata(const struct stat *st, dev_t root, dev_t dev)
{
    /* Selected kernel devtmpfs_create_node defaults to 0600/root:root.
     * Normal 50-udev-default.rules sets block GROUP=disk; normal group has
     * disk gid 6 and udev's nonzero-group default mode is exactly 0660. */
    return S_ISBLK(st->st_mode) && st->st_uid == 0 &&
        ((st->st_gid == 0 && (st->st_mode & 07777) == 0600) ||
         (st->st_gid == 6 && (st->st_mode & 07777) == 0660)) &&
        st->st_rdev == root && st->st_dev == dev &&
        st->st_nlink == 1 && st->st_size == 0;
}

static int root_read_link(const struct root_device_hold *held, char value[70])
{
    ssize_t n = readlinkat(held->fd[ROOT_LINK], "", value, 69);
    if (n < 0) return -1;
    if (n <= 6 || n >= 69 || strncmp(value, "../../", 6))
        return vt_fail(EINVAL);
    value[n] = 0;
    for (ssize_t i = 6; i < n; ++i)
        if (!((value[i] >= 'a' && value[i] <= 'z') ||
              (value[i] >= 'A' && value[i] <= 'Z') ||
              (value[i] >= '0' && value[i] <= '9') ||
              value[i] == '_' || value[i] == '-' || value[i] == '.'))
            return vt_fail(EINVAL);
    if (!strcmp(value + 6, ".") || !strcmp(value + 6, ".."))
        return vt_fail(EINVAL);
    return 0;
}

static int root_open_named(const struct root_device_hold *held, size_t index)
{
    switch (index) {
    case ROOT_ROOT: return vt_open_path(AT_FDCWD, "/", true);
    case ROOT_ETC: return vt_open_path(held->fd[ROOT_ROOT], "etc", true);
    case ROOT_FSTAB: return vt_open_path(held->fd[ROOT_ETC], "fstab", false);
    case ROOT_DEV: return vt_open_path(held->fd[ROOT_ROOT], "dev", true);
    case ROOT_DISK: return vt_open_path(held->fd[ROOT_DEV], "disk", true);
    case ROOT_UUID_DIR: return vt_open_path(held->fd[ROOT_DISK], "by-uuid", true);
    case ROOT_PROC_FDS: return vt_open_path(AT_FDCWD, "/proc/1/fd", true);
    case ROOT_LINK: return vt_open_path(held->fd[ROOT_UUID_DIR], held->uuid, false);
    case ROOT_BLOCK: return vt_open_path(held->fd[ROOT_DEV], held->name, false);
    default: return vt_fail(EINVAL);
    }
}

static int root_stable_inode(struct root_device_hold *held, size_t i, int changed)
{
    if (i >= ROOT_HOLDS || held->fd[i] < 0) return vt_fail(EINVAL);
    struct stat current, named;
    uint64_t mount, named_mount;
    int fd = root_open_named(held, i);
    if (fd < 0) return -1;
    int error = 0;
    if (fstat(held->fd[i], &current) < 0 || fstat(fd, &named) < 0 ||
        vt_mount(held->fd[i], &mount) < 0 || vt_mount(fd, &named_mount) < 0)
        error = errno;
    else if (mount != held->mount[i] || named_mount != mount ||
             (i == ROOT_PROC_FDS ?
              (!vt_same_proc_directory(&current, &held->identity[i]) ||
               !vt_same_proc_directory(&named, &current)) :
              (!vt_same_inode(&current, &held->identity[i], changed != (int)i) ||
               !vt_same_inode(&named, &current, true))))
        error = ESTALE;
    close(fd);
    if (error) return vt_fail(error);
    if (changed == (int)i)
        held->identity[i] = current; /* Only this inode's SELinux ctime changed. */
    return 0;
}

static int root_stable(struct root_device_hold *held, int changed)
{
    for (size_t i = 0; i < ROOT_HOLDS; ++i)
        if (root_stable_inode(held, i, changed) < 0) return -1;
    char link[70];
    if (root_read_link(held, link) < 0) return -1;
    if (strcmp(link, held->link) ||
        !root_block_metadata(&held->identity[ROOT_BLOCK],
                             held->identity[ROOT_ROOT].st_dev,
                             held->identity[ROOT_DEV].st_dev))
        return vt_fail(ESTALE);
    return 0;
}

static ssize_t root_raw_label(struct root_device_hold *held, size_t index,
                              bool write_label, char *value, size_t size)
{
    if (index != ROOT_LINK && index != ROOT_BLOCK)
        return vt_fail(EINVAL);
    if (root_stable(held, -1) < 0) return -1;
    char number[32];
    const char *name = held->uuid;
    int parent = held->fd[ROOT_UUID_DIR], flags = AT_SYMLINK_NOFOLLOW;
    if (index == ROOT_BLOCK) {
        (void)snprintf(number, sizeof(number), "%d", held->fd[ROOT_BLOCK]);
        parent = held->fd[ROOT_PROC_FDS];
        name = number;
        flags = 0; /* Follow only this process's held block FD, never device body. */
        int duplicate = openat(parent, name, O_PATH | O_CLOEXEC);
        struct stat st;
        uint64_t mount;
        int error = 0;
        if (duplicate < 0) return -1;
        if (fstat(duplicate, &st) < 0 || vt_mount(duplicate, &mount) < 0)
            error = errno;
        else if (mount != held->mount[ROOT_BLOCK] ||
                 !vt_same_inode(&st, &held->identity[ROOT_BLOCK], true))
            error = ESTALE;
        close(duplicate);
        if (error) return vt_fail(error);
    }
    /* Selected 6.18 fs/xattr.c path_{get,set}xattrat accepts an O_PATH parent
     * with a nonempty name. The empty-name fdget path rejects O_PATH. */
    struct vt_xattr_args args = { .value = (uintptr_t)value, .size = size, .flags = 0 };
    ssize_t result = syscall(write_label ? SYS_setxattrat : SYS_getxattrat,
        parent, name, flags, "security.selinux", &args, sizeof(args));
    int error = errno;
    if (result < 0) return vt_fail(error);
    if (root_stable(held, write_label ? (int)index : -1) < 0) return -1;
    return result;
}

static int root_apply_label(struct root_device_hold *held, size_t index, const char *expected)
{
    char context[128];
    ssize_t n = root_raw_label(held, index, false, context, sizeof(context));
    if (n < 0) return -1;
    if (!droidloom_context_matches(context, n, expected)) {
        if (!droidloom_context_matches(context, n, original_vt_context))
            return vt_fail(EACCES);
        if (root_raw_label(held, index, true, (char *)expected, strlen(expected) + 1) < 0)
            return -1;
    }
    n = root_raw_label(held, index, false, context, sizeof(context));
    if (n < 0) return -1;
    return droidloom_context_matches(context, n, expected) ? 0 : vt_fail(EACCES);
}

int droidloom_initialize_linux_root_device(void)
{
    struct root_device_hold held = {0};
    for (size_t i = 0; i < ROOT_HOLDS; ++i) held.fd[i] = -1;
    int error = 0;
    struct statfs fs;
    if (getpid() != 1 || geteuid() != 0) { error = EPERM; goto done; }
    if (root_capture(&held, ROOT_ROOT, root_open_named(&held, ROOT_ROOT)) < 0 ||
        root_capture(&held, ROOT_ETC, root_open_named(&held, ROOT_ETC)) < 0)
        goto failed;
    if (!root_directory(&held.identity[ROOT_ROOT]) ||
        !root_directory(&held.identity[ROOT_ETC]) ||
        held.identity[ROOT_ROOT].st_ino != 2 ||
        held.identity[ROOT_ETC].st_dev != held.identity[ROOT_ROOT].st_dev ||
        held.mount[ROOT_ETC] != held.mount[ROOT_ROOT]) {
        error = EACCES; goto done;
    }
    if (fstatfs(held.fd[ROOT_ROOT], &fs) < 0) goto failed;
    if (fs.f_type != EXT4_SUPER_MAGIC) { error = EACCES; goto done; }
    struct open_how how = {
        .flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW,
        .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    if (root_capture(&held, ROOT_FSTAB, (int)syscall(SYS_openat2,
            held.fd[ROOT_ETC], "fstab", &how, sizeof(how))) < 0)
        goto failed;
    const struct stat *fstab = &held.identity[ROOT_FSTAB];
    if (!S_ISREG(fstab->st_mode) || fstab->st_uid || fstab->st_gid ||
        fstab->st_nlink != 1 || (fstab->st_mode & 07777) != 0644 ||
        fstab->st_size <= 0 || fstab->st_size >= ROOT_FSTAB_LIMIT ||
        fstab->st_dev != held.identity[ROOT_ROOT].st_dev ||
        held.mount[ROOT_FSTAB] != held.mount[ROOT_ROOT]) {
        error = EACCES; goto done;
    }
    char context[128], data[ROOT_FSTAB_LIMIT + 1];
    ssize_t n = fgetxattr(held.fd[ROOT_FSTAB], "security.selinux", context, sizeof(context));
    if (n < 0) goto failed;
    if (!droidloom_context_matches(context, n, root_fstab_context)) {
        error = EACCES; goto done;
    }
    size_t used = 0;
    while (used < (size_t)fstab->st_size) {
        n = pread(held.fd[ROOT_FSTAB], data + used, (size_t)fstab->st_size - used, used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { error = n < 0 ? errno : ESTALE; goto done; }
        used += (size_t)n;
    }
    do { n = pread(held.fd[ROOT_FSTAB], data + used, 1, used); } while (n < 0 && errno == EINTR);
    if (n != 0) { error = n < 0 ? errno : ESTALE; goto done; }
    if (root_fstab_uuid(data, used, held.uuid) < 0) goto failed;
    for (size_t i = ROOT_DEV; i <= ROOT_PROC_FDS; ++i)
        if (root_capture(&held, i, root_open_named(&held, i)) < 0)
            goto failed;
    for (size_t i = ROOT_DEV; i <= ROOT_UUID_DIR; ++i) {
        if (!root_directory(&held.identity[i]) ||
            held.identity[i].st_dev != held.identity[ROOT_DEV].st_dev ||
            held.mount[i] != held.mount[ROOT_DEV]) { error = EACCES; goto done; }
        if (fstatfs(held.fd[i], &fs) < 0) goto failed;
        if (fs.f_type != TMPFS_MAGIC || (fs.f_flags & ST_RDONLY)) {
            error = EACCES; goto done;
        }
    }
    if (fstatfs(held.fd[ROOT_PROC_FDS], &fs) < 0) goto failed;
    if (fs.f_type != PROC_SUPER_MAGIC || held.identity[ROOT_PROC_FDS].st_uid ||
        held.identity[ROOT_PROC_FDS].st_gid ||
        !S_ISDIR(held.identity[ROOT_PROC_FDS].st_mode) ||
        (held.identity[ROOT_PROC_FDS].st_mode & 07777) != 0500) {
        error = EACCES; goto done;
    }
    if (root_capture(&held, ROOT_LINK, root_open_named(&held, ROOT_LINK)) < 0)
        goto failed;
    const struct stat *link = &held.identity[ROOT_LINK];
    if (!S_ISLNK(link->st_mode) || link->st_uid || link->st_gid ||
        (link->st_mode & 07777) != 0777 || link->st_nlink != 1 ||
        link->st_dev != held.identity[ROOT_DEV].st_dev ||
        held.mount[ROOT_LINK] != held.mount[ROOT_DEV]) { error = EACCES; goto done; }
    if (root_read_link(&held, held.link) < 0) goto failed;
    memcpy(held.name, held.link + 6, strlen(held.link + 6) + 1);
    if (link->st_size != (off_t)strlen(held.link)) { error = ESTALE; goto done; }
    if (root_capture(&held, ROOT_BLOCK, root_open_named(&held, ROOT_BLOCK)) < 0)
        goto failed;
    if (!root_block_metadata(&held.identity[ROOT_BLOCK],
                             held.identity[ROOT_ROOT].st_dev,
                             held.identity[ROOT_DEV].st_dev) ||
        held.mount[ROOT_BLOCK] != held.mount[ROOT_DEV]) { error = EACCES; goto done; }
    /* Admit both original SIDs before the first label mutation. */
    for (size_t i = ROOT_LINK; i <= ROOT_BLOCK; ++i) {
        const char *wanted = i == ROOT_LINK ? root_link_context : root_block_context;
        n = root_raw_label(&held, i, false, context, sizeof(context));
        if (n < 0) goto failed;
        if (!droidloom_context_matches(context, n, original_vt_context) &&
            !droidloom_context_matches(context, n, wanted)) {
            error = EACCES; goto done;
        }
    }
    if (root_stable(&held, -1) < 0 ||
        root_apply_label(&held, ROOT_BLOCK, root_block_context) < 0 ||
        root_apply_label(&held, ROOT_LINK, root_link_context) < 0 ||
        root_stable(&held, -1) < 0)
        goto failed;
    goto done;
failed:
    error = errno;
done:
    for (size_t i = 0; i < ROOT_HOLDS; ++i)
        if (held.fd[i] >= 0) close(held.fd[i]);
    return error ? vt_fail(error) : 0;
}
