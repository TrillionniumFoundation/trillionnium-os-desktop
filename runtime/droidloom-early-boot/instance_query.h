// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef DROIDLOOM_INSTANCE_QUERY_H
#define DROIDLOOM_INSTANCE_QUERY_H
#include <stdint.h>
#include <linux/filter.h>
struct droidloom_factory_query {
    /* stdin/stdout/stderr, gate, init/owner/factory pidfds, root,
       user/mnt/ipc/uts/net/cgroup namespaces, fixed executable. */
    int files[15];
    int pid_namespace;
    int cgroup;
    /* Source-selected closed role: query/browser/contacts/launch-read/launch-start. */
    uint32_t domain;
    uint64_t deadline_ns;
    const char *const *argv;
    const char *const *envp;
    const struct sock_fprog *filter;
};
/* On every return, a nonnegative pidfd denotes an actually created child that
   the caller must retain and reap, including an unsuccessful namespace restore. */
int droidloom_factory_spawn_query(const struct droidloom_factory_query *,int *,int *);
/* Only purpose 0 (kernel stdio) and 1 (fixed high Calendar metadata). */
int droidloom_factory_calendar_bootstrap(uint32_t,int,int,int,uint64_t,
        const struct sock_fprog *);
/* No exec, namespace, path, UID or context argument. Only the factory's
   private channel and its already admitted actual client PIDFD survive. */
int droidloom_factory_leaf_metadata_bootstrap(int,int,int,uint64_t,
        const struct sock_fprog *);
#endif
