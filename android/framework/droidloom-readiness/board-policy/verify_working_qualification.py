"""Verify the complete fixed working-qualification authority in the normal link.

The expected ACL below is a separately reviewed source table. It is never
learned from a candidate binary/export. Normal alias copies use the fixed
source/type/class roster and preserve only those independently stated vectors.
This verifier does not grant application, working-copy or boot qualification.
"""
import ctypes
import hashlib
import json
from collections import defaultdict
from functools import lru_cache

from derive_shared_payload_cgroup_policy import Decision, Policy, parse_expression

PARENT = "p4_linux_working_qualification_t"
PREP = "p4_linux_working_privateprep_t"
PHYSICAL = "p4_linux_working_application_t"
RETURN = "p4_linux_working_return_t"
LABELER = "p4_linux_working_watchdog_label_t"
BIRTH = "p4_linux_working_payload_birth_t"
HOSTS = frozenset((PARENT, PREP, PHYSICAL, RETURN))
CLIENTS = frozenset((PARENT, PREP, PHYSICAL))
CHILDREN = frozenset((PREP, PHYSICAL))
SUBJECTS = HOSTS | {LABELER, BIRTH}
DATA = frozenset(["p4_linux_working_config_t","p4_linux_working_unit_t","p4_linux_working_parent_t","p4_linux_working_evidence_t","p4_linux_working_output_root_t","p4_linux_working_plan_t","p4_linux_working_journal_t","p4_linux_working_comparison_t","p4_linux_working_current_dir_t","p4_linux_working_current_t","p4_linux_working_current_lock_t","p4_linux_native_leaf_source_t","p4_linux_native_leaf_layout_t","p4_linux_native_leaf_release_t","p4_linux_working_cgroup_t","p4_linux_working_limits_t","p4_linux_working_watchdog_t","p4_linux_working_apk_dir_t","p4_linux_working_apk_input_t"])
EMPTY_DIR = "p4_linux_empty_meituan_dir_t"
EMPTY_APK = "p4_linux_empty_meituan_apk_t"
EMPTY_DATA = frozenset((EMPTY_DIR, EMPTY_APK))
OWNED = SUBJECTS | DATA | EMPTY_DATA
DISK = DATA - {"p4_linux_working_comparison_t", "p4_linux_working_cgroup_t",
               "p4_linux_working_limits_t", "p4_linux_working_watchdog_t"}
GROUPS = {
    "p4_working_actors": HOSTS,
    "p4_working_clients": CLIENTS,
    "p4_working_children": CHILDREN,
    "p4_working_disk_types": DISK,
    "p4_working_data": DATA,
    "p4_working_main_proc_peers": frozenset(("droidloom_broker", "init", "system_server")),
    "p4_working_proc_peers": CLIENTS | {"droidloom_broker", "init", "system_server", "init_t"},
    "p4_working_android_traversal": frozenset(
        ("rootfs", "system_file", "system_data_root_file", "system_data_file")),
}
# These two source-only set aliases are used to derive retained groups.
# secilc omits them from the linked policy when no runtime rule names them.
# Their retained concrete anchors are still checked below; a present alias
# must retain its exact source-owned membership.
DERIVATION_ONLY_GROUPS = frozenset((
    "p4_working_data", "p4_working_main_proc_peers"))

# Source-owned literal rules. The only macro in the component has already been
# reviewed as this common HOSTS table; no candidate macro is interpreted here.
FIXED_ACL = r"""
(allow p4_working_disk_types labeledfs (filesystem (associate)))
(allow p4_linux_working_comparison_t tmpfs (filesystem (associate)))
(allow p4_linux_working_watchdog_t device (filesystem (associate)))
(allow init_t p4_linux_working_unit_t (file (getattr open read map)))
(allow p4_linux_service_executor_t p4_linux_working_unit_t (file (getattr open read)))
(allow p4_linux_service_executor_t droidloom_public_control_client_exec (file (getattr open read execute map)))
(allow p4_linux_service_executor_t p4_linux_working_qualification_t (process (transition siginh rlimitinh)))
(allow p4_linux_service_executor_t p4_linux_working_return_t (process (transition siginh rlimitinh)))
(allow p4_linux_working_qualification_t droidloom_public_control_client_exec (file (getattr open read execute map entrypoint)))
(allow p4_linux_working_return_t p4_linux_once_return_exec_t (file (getattr open read execute map entrypoint)))
(auditallow p4_linux_service_executor_t p4_linux_working_qualification_t (process (transition)))
(auditallow p4_linux_service_executor_t p4_linux_working_return_t (process (transition)))
(allow p4_linux_working_qualification_t self (process (setexec)))
(allow p4_linux_working_qualification_t self (file (write)))
(allow p4_linux_working_qualification_t p4_working_children (process (transition siginh rlimitinh)))
(allow p4_working_children droidloom_public_control_client_exec (file (getattr open read execute map entrypoint execute_no_trans)))
(allow p4_working_children p4_linux_working_qualification_t (process (sigchld)))
(allow p4_linux_working_qualification_t p4_working_children (process (getattr signull signal sigkill)))
(auditallow p4_linux_working_qualification_t p4_working_children (process (transition)))
(allow p4_working_clients p4_working_proc_peers (dir (getattr search)))
(allow p4_working_clients p4_working_proc_peers (file (getattr open read)))
(allow p4_working_clients p4_working_proc_peers (lnk_file (getattr read)))
(allow droidloom_broker p4_linux_working_application_t (dir (getattr search)))
(allow droidloom_broker p4_linux_working_application_t (file (getattr open read)))
(allow droidloom_broker p4_linux_working_application_t (lnk_file (getattr read)))
(allow p4_linux_working_qualification_t self (capability (setuid setgid sys_ptrace)))
(allow p4_working_children self (capability (setuid setgid sys_ptrace)))
(allow p4_working_clients self (cap_userns (sys_ptrace)))
(allow p4_working_clients p4_working_android_traversal (dir (getattr search)))
(allow p4_working_clients app_data_file (dir (getattr)))
(allow p4_working_clients zygote_exec (file (getattr)))
(allow p4_working_clients init_exec (file (getattr)))
(allow p4_working_clients self (unix_stream_socket (create connect getattr read write getopt setopt shutdown)))
(allow p4_working_clients self (unix_dgram_socket (create connect getattr read write sendto getopt setopt shutdown)))
(allow p4_working_clients droidloom_broker (fd (use)))
(allow p4_working_clients droidloom_broker (unix_stream_socket (getattr read write getopt shutdown)))
(allow p4_working_clients p4_working_clients (fd (use)))
(allow p4_working_clients p4_working_clients (unix_stream_socket (getattr read write getopt setopt shutdown)))
(allow p4_working_clients p4_working_clients (unix_dgram_socket (getattr read write sendto getopt setopt shutdown)))
(allow p4_working_clients p4_working_clients (fifo_file (getattr read write)))
(allow p4_working_children self (process (signull signal sigkill)))
(allow p4_working_clients droidloom_public_control_client_exec (file (getattr open read map)))
(allow p4_working_clients droidloom_container_entry_exec_t (file (getattr open read)))
(allow p4_working_clients droidloom_presenter_exec (file (getattr open read)))
(allow p4_working_clients init_exec_t (file (getattr open read)))
(allow p4_working_clients p4_linux_native_public_files (dir (getattr search)))
(allow p4_working_clients p4_linux_native_public_files (file (getattr open read)))
(allow p4_working_clients p4_linux_native_public_files (lnk_file (getattr read)))
(allow p4_working_clients p4_linux_public_accounts_t (file (getattr open read)))
(allow p4_working_clients p4_linux_machine_id_t (file (getattr open read)))
(allow p4_working_clients p4_linux_distribution_info_t (file (getattr open read)))
(allow p4_working_clients p4_linux_native_leaf_source_t (dir (getattr search open read)))
(allow p4_working_clients p4_linux_native_leaf_source_t (file (getattr open read)))
(allow p4_working_clients droidloom_public_apk_root (dir (getattr search)))
(allow p4_working_clients droidloom_public_apk_dir (dir (getattr search)))
(allow p4_working_clients droidloom_public_apk_input (file (getattr open read)))
(allow p4_linux_working_privateprep_t p4_linux_working_apk_dir_t (dir (getattr search open read)))
(allow p4_linux_working_privateprep_t p4_linux_working_apk_input_t (file (getattr open read)))
(allow p4_working_children p4_linux_native_bin_t (file (getattr open read execute execute_no_trans map)))
(typetransition p4_working_clients tmpfs file p4_linux_working_comparison_t)
(typetransition p4_working_clients tmpfs memfd_file p4_linux_working_comparison_t)
(allow p4_working_clients p4_linux_working_comparison_t (file (getattr create open read write setattr)))
(allow p4_working_clients p4_linux_working_comparison_t (memfd_file (getattr create open read write setattr)))
(allow p4_linux_working_qualification_t p4_linux_systemd_run_t (dir (getattr search)))
(allow p4_linux_working_qualification_t droidloom_manager_private_socket (sock_file (getattr write)))
(allow p4_linux_working_qualification_t init_t (unix_stream_socket (connectto)))
(allow init_t p4_linux_working_qualification_t (unix_stream_socket (getattr read write)))
(allow p4_linux_working_qualification_t p4_linux_working_unit_t (service (status)))
(allow p4_working_children p4_linux_systemd_run_t (dir (getattr search)))
(allow p4_working_children droidloom_manager_private_socket (sock_file (getattr write)))
(allow p4_working_children init_t (unix_stream_socket (connectto)))
(allow init_t p4_working_children (unix_stream_socket (getattr read write)))
(allow p4_working_children p4_linux_user_run_t (dir (getattr search)))
(allow p4_working_children p4_linux_user_run_t (sock_file (getattr write)))
(allow p4_working_children p4_linux_user_manager_t (unix_stream_socket (connectto)))
(allow p4_linux_user_manager_t p4_working_children (unix_stream_socket (getattr read write)))
(allow p4_working_children p4_linux_production_unit_file_t (service (status)))
(allow p4_working_actors p4_linux_service_executor_t (fd (use)))
(allow p4_working_actors p4_linux_service_executor_t (unix_stream_socket (read write)))
(allow p4_working_actors init_t (process (sigchld)))
(allow init_t p4_working_actors (process (getattr signull signal sigkill sigstop)))
(allow p4_working_actors p4_linux_apparmor_enabled_t (file (getattr open read)))
(genfscon cgroup2 "/system.slice/droidloom-working-qualification.service" (u object_r p4_linux_working_cgroup_t ((s0) (s0))))
(genfscon cgroup2 "/system.slice/droidloom-working-qualification.service/" (u object_r p4_linux_working_cgroup_t ((s0) (s0))))
(genfscon cgroup2 "/system.slice/droidloom-working-qualification.service/cpu.max" (u object_r p4_linux_working_limits_t ((s0) (s0))))
(genfscon cgroup2 "/system.slice/droidloom-working-qualification.service/memory.max" (u object_r p4_linux_working_limits_t ((s0) (s0))))
(genfscon cgroup2 "/system.slice/droidloom-working-qualification-return.service" (u object_r p4_linux_working_cgroup_t ((s0) (s0))))
(genfscon cgroup2 "/system.slice/droidloom-working-qualification-return.service/" (u object_r p4_linux_working_cgroup_t ((s0) (s0))))
(typetransition init_t p4_linux_system_slice_t dir "droidloom-working-qualification.service" p4_linux_working_cgroup_t)
(typetransition init_t p4_linux_system_slice_t dir "droidloom-working-qualification-return.service" p4_linux_working_cgroup_t)
(allow init_t p4_linux_working_cgroup_t (dir (getattr search open read create write add_name remove_name rmdir setattr)))
(allow init_t p4_linux_working_cgroup_t (file (getattr open read write create watch)))
(allow init_t p4_linux_working_limits_t (file (getattr open read write create watch)))
(allow p4_working_actors p4_linux_cgroup_root_t (dir (getattr search)))
(allow p4_working_actors p4_linux_system_slice_t (dir (getattr search)))
(allow p4_working_actors p4_linux_working_cgroup_t (dir (getattr search open read)))
(allow p4_working_actors p4_linux_working_cgroup_t (file (getattr open read)))
(allow p4_working_clients p4_linux_working_limits_t (file (getattr open read)))
(allow p4_linux_working_qualification_t p4_linux_working_limits_t (file (write)))
(allow p4_working_actors p4_linux_working_evidence_t (dir (getattr search open read)))
(allow p4_working_actors p4_linux_working_evidence_t (file (getattr open read)))
(allow p4_linux_working_qualification_t p4_linux_working_evidence_t (dir (write add_name)))
(allow p4_linux_working_return_t p4_linux_working_evidence_t (dir (write add_name)))
(typetransition p4_linux_working_qualification_t p4_linux_working_evidence_t file p4_linux_working_evidence_t)
(typetransition p4_linux_working_return_t p4_linux_working_evidence_t file p4_linux_working_evidence_t)
(allow p4_linux_working_qualification_t p4_linux_working_evidence_t (file (create write setattr lock)))
(allow p4_linux_working_return_t p4_linux_working_evidence_t (file (create write setattr lock)))
(allow p4_working_clients p4_linux_working_output_root_t (dir (getattr search)))
(allow p4_working_clients p4_linux_working_output_root_t (dir (write add_name)))
(typetransition p4_linux_working_qualification_t p4_linux_working_output_root_t dir p4_linux_working_plan_t)
(typetransition p4_working_children p4_linux_working_output_root_t dir p4_linux_working_journal_t)
(allow p4_working_clients p4_linux_working_plan_t (dir (getattr search open read)))
(allow p4_working_clients p4_linux_working_plan_t (file (getattr open read)))
(allow p4_linux_working_qualification_t p4_linux_working_plan_t (dir (create write add_name)))
(typetransition p4_linux_working_qualification_t p4_linux_working_plan_t file p4_linux_working_plan_t)
(allow p4_linux_working_qualification_t p4_linux_working_plan_t (file (getattr create open read write setattr lock)))
(allow p4_working_clients p4_linux_working_journal_t (dir (getattr search open read)))
(allow p4_working_clients p4_linux_working_journal_t (file (getattr open read)))
(allow p4_working_children p4_linux_working_journal_t (dir (create write add_name)))
(typetransition p4_working_children p4_linux_working_journal_t file p4_linux_working_journal_t)
(allow p4_working_children p4_linux_working_journal_t (file (getattr create open read write setattr lock)))
(allow p4_working_clients p4_linux_user_home_t (dir (getattr search)))
(allow p4_working_clients p4_linux_working_current_dir_t (dir (getattr search)))
(allow p4_working_clients p4_linux_working_current_t (file (getattr open read)))
(allow p4_linux_working_qualification_t p4_linux_working_current_lock_t (file (getattr open read lock)))
(allow p4_linux_working_qualification_t p4_linux_working_current_dir_t (dir (open read write add_name remove_name)))
(typetransition p4_linux_working_qualification_t p4_linux_working_current_dir_t file p4_linux_working_current_t)
(allow p4_linux_working_qualification_t p4_linux_working_current_t (file (getattr open read create write setattr rename unlink)))
(allow p4_working_clients p4_linux_native_leaf_layout_t (dir (getattr search)))
(allow p4_working_clients p4_linux_native_leaf_layout_t (file (getattr open read)))
(allow p4_working_clients p4_linux_native_leaf_release_t (file (getattr open read)))
(allow p4_linux_working_qualification_t p4_linux_native_leaf_layout_t (dir (write add_name)))
(typetransition p4_linux_working_qualification_t p4_linux_native_leaf_layout_t file p4_linux_native_leaf_release_t)
(allow p4_linux_working_qualification_t p4_linux_native_leaf_release_t (file (getattr open read create write setattr)))
(allow p4_linux_working_qualification_t p4_linux_working_watchdog_t (chr_file (getattr open write ioctl)))
(allowx p4_linux_working_qualification_t p4_linux_working_watchdog_t (ioctl chr_file (0x5705)))
(allow p4_linux_working_return_t p4_linux_maintenance_config_t (dir (getattr search)))
(allow p4_linux_working_return_t p4_linux_maintenance_config_t (file (getattr open read)))
(typetransition p4_linux_working_return_t p4_linux_maintenance_exec_t process p4_linux_maintenance_t)
(allow p4_linux_working_return_t p4_linux_maintenance_exec_t (file (getattr open read execute map)))
(allow p4_linux_working_return_t p4_linux_maintenance_t (process (transition siginh rlimitinh)))
(allow p4_linux_working_return_t p4_linux_maintenance_t (process2 (nnp_transition)))
(allow p4_linux_maintenance_t p4_linux_working_return_t (process (sigchld)))
(allow p4_linux_maintenance_t p4_linux_working_return_t (fd (use)))
(allow p4_linux_maintenance_t p4_linux_working_return_t (fifo_file (getattr read write)))
(allow p4_linux_maintenance_t p4_linux_working_evidence_t (file (getattr read write)))
(allow kernel p4_linux_working_watchdog_label_t (process (dyntransition getattr sigkill)))
(allow p4_linux_working_watchdog_label_t kernel (process (sigchld)))
(allow p4_linux_working_watchdog_label_t kernel (fd (use)))
(allow p4_linux_working_watchdog_label_t self (process (getattr getcap)))
(allow p4_linux_working_watchdog_label_t self (fd (use)))
(allow p4_linux_working_watchdog_label_t self (dir (getattr search)))
(allow p4_linux_working_watchdog_label_t self (file (getattr open read)))
(allow p4_linux_working_watchdog_label_t self (lnk_file (getattr read)))
(allow p4_linux_working_watchdog_label_t kernel (dir (getattr search)))
(allow p4_linux_working_watchdog_label_t kernel (file (getattr open read)))
(allow p4_linux_working_watchdog_label_t kernel (lnk_file (getattr read)))
(allow p4_linux_working_watchdog_label_t proc (dir (getattr search)))
(allow p4_linux_working_watchdog_label_t p4_linux_rootdir_t (dir (getattr search)))
(allow p4_linux_working_watchdog_label_t proc (filesystem (getattr)))
(allow p4_linux_working_watchdog_label_t device (filesystem (getattr)))
(allow p4_linux_working_watchdog_label_t device (chr_file (getattr relabelfrom)))
(allow p4_linux_working_watchdog_label_t p4_linux_working_watchdog_t (chr_file (getattr relabelto)))
(allow kernel p4_linux_working_watchdog_t (chr_file (getattr)))
(auditallow kernel p4_linux_working_watchdog_label_t (process (dyntransition)))
(auditallow p4_linux_working_watchdog_label_t p4_linux_working_watchdog_t (chr_file (relabelto)))
(allow p4_working_actors self (process (fork getattr getcap setcap getpgid setpgid getsession getsched sigchld)))
(allow p4_working_actors self (dir (getattr search open read)))
(allow p4_working_actors self (file (getattr open read)))
(allow p4_working_actors self (lnk_file (getattr read)))
(allow p4_working_actors self (fd (use)))
(allow p4_working_actors self (fifo_file (getattr read write)))
(allow p4_working_actors p4_linux_rootdir_t (dir (getattr search)))
(allow p4_working_actors p4_linux_etc_dir_t (dir (getattr search)))
(allow p4_working_actors p4_linux_product_store_t (dir (getattr search)))
(allow p4_working_actors p4_linux_var_lib_t (dir (getattr search)))
(allow p4_working_actors p4_linux_run_t (dir (getattr search)))
(allow p4_working_actors p4_linux_runtime_lib_t (file (getattr open read execute map)))
(allow p4_working_actors p4_linux_elf_interpreter_t (file (getattr open read execute map)))
(allow p4_working_actors p4_linux_usrmerge_link_t (lnk_file (getattr read)))
(allow p4_working_actors p4_linux_standardio_t (chr_file (getattr open read write)))
(allow p4_working_actors null_device (chr_file (getattr open read write)))
(allow p4_working_actors p4_linux_working_config_t (dir (getattr search)))
(allow p4_working_actors p4_linux_working_config_t (file (getattr open read)))
(allow p4_working_actors p4_linux_working_unit_t (file (getattr open read)))
(allow p4_working_actors p4_linux_once_config_t (dir (getattr search)))
(allow p4_working_actors p4_linux_once_parent_t (dir (getattr search)))
(allow p4_working_actors p4_linux_working_parent_t (dir (getattr search)))
(allow p4_working_actors droidloom_package_config_parents (dir (getattr search)))
(allow p4_working_actors p4_linux_mac_release_input_t (file (getattr open read)))
(allow p4_working_actors p4_linux_early_handoff_dir_t (dir (getattr search)))
(allow p4_working_actors p4_linux_host_mount_identity_t (file (getattr open read)))
(allow p4_working_actors p4_linux_native_dev_root_t (dir (getattr search)))
(allow p4_working_actors p4_linux_root_uuid_link_t (lnk_file (getattr read)))
(allow p4_working_actors p4_linux_root_block_t (blk_file (getattr)))
(allow p4_working_actors labeledfs (filesystem (getattr)))
(allow p4_working_actors tmpfs (filesystem (getattr)))
(allow p4_working_actors proc (filesystem (getattr)))
(allow p4_working_actors sysfs (filesystem (getattr)))
(allow p4_working_actors proc (dir (getattr search)))
(allow p4_working_actors proc (lnk_file (getattr read)))
(allow p4_working_actors proc (file (getattr open read)))
(allow p4_working_actors proc_random (dir (getattr search)))
(allow p4_working_actors proc_random (file (getattr open read)))
(allow p4_working_actors proc_cmdline (file (getattr open read)))
(allow p4_working_actors selinuxfs (dir (getattr search)))
(allow p4_working_actors selinuxfs (file (getattr open read)))
(allow p4_working_actors sysfs (dir (getattr search open read)))
(allow p4_working_actors sysfs (file (getattr open read)))
(allow p4_working_actors device (dir (getattr search)))
(allowx p4_working_actors p4_kernel_ns_handle_t (ioctl file (0xb703)))

"""

# Source-owned EMPTY diagnostic. The two inputs have no generic Linux-data
# membership. Its service entry is explicit; no new default transition exists.
EMPTY_ACL = r"""
(allow p4_linux_empty_meituan_dir_t labeledfs (filesystem (associate)))
(allow p4_linux_empty_meituan_apk_t labeledfs (filesystem (associate)))
(allow init_t p4_linux_working_output_root_t (dir (getattr search)))
(allow init_t p4_linux_empty_meituan_dir_t (dir (getattr search)))
(allow init_t p4_linux_empty_meituan_apk_t (file (getattr)))
(allow p4_linux_working_privateprep_t p4_linux_empty_meituan_dir_t (dir (getattr search)))
(allow p4_linux_working_privateprep_t p4_linux_empty_meituan_apk_t (file (getattr open read)))
(allow p4_linux_service_executor_t p4_linux_working_privateprep_t (process (transition siginh rlimitinh)))
(auditallow p4_linux_service_executor_t p4_linux_working_privateprep_t (process (transition)))
(allow droidloom_broker p4_linux_working_privateprep_t (dir (getattr search)))
(allow droidloom_broker p4_linux_working_privateprep_t (file (getattr open read)))
(allow droidloom_broker p4_linux_working_privateprep_t (lnk_file (getattr read)))
"""
# These are existing normal rules whose closed attributes gain the new types.
# No grant is inferred from a unit capability bounding set or an old JSON report.
INHERITED_ACL = r"""
(allow p4_working_actors p4_linux_timezone_link_t (lnk_file (getattr read)))
(allow p4_working_actors p4_kernel_ns_handle_t (file (getattr open read ioctl)))
(allow p4_working_actors p4_kernel_ns_handle_t (filesystem (getattr)))
(allow p4_working_actors p4_kernel_pid_handle_t (filesystem (getattr)))
(allow p4_working_clients droidloom_public_control_dir (dir (getattr search)))
(allow p4_working_clients droidloom_public_control_socket (sock_file (getattr write)))
(allow p4_working_clients droidloom_broker (unix_stream_socket (connectto)))
(allow droidloom_broker p4_working_clients (unix_stream_socket (read write)))
(allow droidloom_metadata_observer p4_working_data (dir (getattr search)))
(allow droidloom_query_io p4_working_data (dir (getattr search)))
(allow p4_linux_working_cgroup_t cgroup_v2 (filesystem (associate)))
(allow p4_linux_working_limits_t cgroup_v2 (filesystem (associate)))
"""
# Independently reviewed empty-inode birth and its original preparation peer.
# The selected shmem allocation does not pass through normal create/open hooks.
# F_GET/ADD_SEALS do not add a setattr or ioctl grant. SCM_RIGHTS does check the
# returned O_RDWR description, so the original parent alone receives RW body
# access and later opens its own held descriptor read-only after actual reap.
# The separate native-APK component supplies these concrete cross-component
# edges. Keep an independent expectation here because this verifier closes
# every incoming/outgoing edge of the working actors and source objects too.
# The parent, return and birth roles receive no helper/copy/Reader authority.
NATIVE_APK_CLIENT_ACL = r"""
(allow droidloom_broker p4_linux_native_leaf_source_t (dir (getattr search)))
(allow p4_linux_working_privateprep_t droidloom_native_helper_source (dir (getattr search open read)))
(allow p4_linux_working_privateprep_t droidloom_native_helper_source (file (getattr open read)))
(allow p4_linux_working_application_t droidloom_native_helper_source (dir (getattr search open read)))
(allow p4_linux_working_application_t droidloom_native_helper_source (file (getattr open read)))
(allow p4_linux_working_privateprep_t droidloom_native_leaf_apk_reader (fd (use)))
(allow p4_linux_working_application_t droidloom_native_leaf_apk_reader (fd (use)))
(allow p4_linux_working_privateprep_t droidloom_native_leaf_apk_copy (file (getattr read)))
(allow p4_linux_working_privateprep_t droidloom_native_leaf_apk_copy (memfd_file (getattr read)))
(allow p4_linux_working_application_t droidloom_native_leaf_apk_copy (file (getattr read)))
(allow p4_linux_working_application_t droidloom_native_leaf_apk_copy (memfd_file (getattr read)))
"""

# This no-exec actor is separate from the original six Working subjects.
# The table is fixed source intent, not a projection learned from a policy.
LEAF_METADATA = "droidloom_native_leaf_metadata"
LEAF_METADATA_DIR_TYPES = ("app_data_file", "system_app_data_file", "privapp_data_file")
LEAF_METADATA_LEVELS = (
    "s0", "s0:c0", "s0:c1,c512", "s0:c1023",
    "s0:c0.c1022", "s0:c0.c1023",
)
LEAF_METADATA_ACL = r"""
(allow kernel droidloom_native_leaf_metadata (process (dyntransition sigkill)))
(allow droidloom_native_leaf_metadata kernel (process (sigchld)))
(allow droidloom_native_leaf_metadata droidloom_native_leaf_metadata (process (setcap)))
(allow droidloom_native_leaf_metadata kernel (fd (use)))
(allow droidloom_native_leaf_metadata kernel (unix_stream_socket (write)))
(allow droidloom_native_leaf_metadata droidloom_native_leaf_metadata (unix_stream_socket (create setopt read write)))
(allow droidloom_native_leaf_metadata p4_linux_working_privateprep_t (fd (use)))
(allow droidloom_native_leaf_metadata p4_linux_working_application_t (fd (use)))
(allow kernel droidloom_native_leaf_metadata (fd (use)))
(allow kernel droidloom_native_leaf_metadata (unix_stream_socket (getopt read write)))
(allow droidloom_broker droidloom_native_leaf_metadata (fd (use)))
(allow droidloom_broker droidloom_native_leaf_metadata (unix_stream_socket (getopt read write)))
(allow p4_linux_working_privateprep_t droidloom_native_leaf_metadata (fd (use)))
(allow p4_linux_working_privateprep_t droidloom_native_leaf_metadata (unix_stream_socket (getopt read write)))
(allow p4_linux_working_application_t droidloom_native_leaf_metadata (fd (use)))
(allow p4_linux_working_application_t droidloom_native_leaf_metadata (unix_stream_socket (getopt read write)))
(allow droidloom_native_leaf_metadata app_data_file (dir (getattr ioctl)))
(allow droidloom_native_leaf_metadata system_app_data_file (dir (getattr ioctl)))
(allow droidloom_native_leaf_metadata privapp_data_file (dir (getattr ioctl)))
(allowx droidloom_native_leaf_metadata app_data_file (ioctl dir (not (range 0x0000 0xffff))))
(allowx droidloom_native_leaf_metadata system_app_data_file (ioctl dir (not (range 0x0000 0xffff))))
(allowx droidloom_native_leaf_metadata privapp_data_file (ioctl dir (not (range 0x0000 0xffff))))
"""
# These six edges also touch the original Working subjects; their original
# complete bidirectional verifier must see exactly the same cross-component ACL.
LEAF_METADATA_CLIENT_ACL = r"""
(allow droidloom_native_leaf_metadata p4_linux_working_privateprep_t (fd (use)))
(allow droidloom_native_leaf_metadata p4_linux_working_application_t (fd (use)))
(allow p4_linux_working_privateprep_t droidloom_native_leaf_metadata (fd (use)))
(allow p4_linux_working_privateprep_t droidloom_native_leaf_metadata (unix_stream_socket (getopt read write)))
(allow p4_linux_working_application_t droidloom_native_leaf_metadata (fd (use)))
(allow p4_linux_working_application_t droidloom_native_leaf_metadata (unix_stream_socket (getopt read write)))
"""
LEAF_METADATA_RUNTIME_INPUTS = (
    "../../../../runtime/droidloom-early-boot/instance_query.c",
    "../../../../runtime/droidloom-early-boot/instance_query.h",
    "../../../../runtime/droidloom-supervisor/src/native_leaf_directory_metadata.rs",
    "../../../../runtime/droidloom-supervisor/src/native_leaf_directory_metadata_transport.rs",
    "../../../../runtime/droidloom-supervisor/src/production_leaf_directory_metadata.rs",
    "../../../../runtime/droidloom-supervisor/src/production_leaf_directory_metadata_server.rs",
    "../../../../runtime/droidloom-supervisor/src/production_application_factory_query.rs",
    "../../../../runtime/droidloom-supervisor/src/production_application_protocol.rs",
    "../../../../runtime/droidloom-supervisor/src/production_application.rs",
    "../../../../runtime/droidloom-supervisor/src/production_early_application_control.rs",
    "../../../../runtime/droidloom-supervisor/src/lib.rs",
    "../../../../runtime/droidloom-supervisor/src/control_identity.rs",
    "../../../../runtime/droidloom-supervisor/src/control_identity_native_fixture.rs",
    "../../../../runtime/droidloom-supervisor/src/control_identity_native_leaf_metadata.rs",
    "../../../../runtime/droidloom-supervisor/src/native_leaf_baseline.rs",
    "../../../../runtime/droidloom-supervisor/src/native_leaf_baseline_channel.rs",
    "../../../../runtime/droidloom-supervisor/src/native_leaf_baseline_data.rs",
    "../../../../runtime/droidloom-supervisor/src/bin/droidloomd.rs",
    "../../../../runtime/droidloom-supervisor/src/control_progress.rs",
    "../../../../runtime/droidloom-supervisor/src/droidloom-early-observer.service",
    "../../../../runtime/droidloom-supervisor/src/droidloom-instance-factory.service",
    "../../../../runtime/droidloom-supervisor/src/droidloom-instance-launcher.service",
    "../../../../runtime/droidloom-supervisor/src/droidloom-production.service",
    "../../../../runtime/droidloom-supervisor/src/main_custody.rs",
    "../../../../runtime/droidloom-supervisor/src/production_application_calendar_factory.rs",
    "../../../../runtime/droidloom-supervisor/src/production_cgroup.rs",
    "../../../../runtime/droidloom-supervisor/src/production_devices_early.rs",
    "../../../../runtime/droidloom-supervisor/src/production_early_application.rs",
    "../../../../runtime/droidloom-supervisor/src/production_early_cgroup.rs",
    "../../../../runtime/droidloom-supervisor/src/production_early_generation.rs",
    "../../../../runtime/droidloom-supervisor/src/production_early_lifecycle.rs",
    "../../../../runtime/droidloom-supervisor/src/production_early_query_assets.rs",
    "../../../../runtime/droidloom-supervisor/src/production_early_retirement.rs",
    "../../../../runtime/droidloom-supervisor/src/production_instance_adoption.rs",
    "../../../../runtime/droidloom-supervisor/src/production_instance_factory.rs",
    "../../../../runtime/droidloom-supervisor/src/production_instance_identity.rs",
    "../../../../runtime/droidloom-supervisor/src/production_instance_launcher.rs",
    "../../../../runtime/droidloom-supervisor/src/production_instance_manager.rs",
    "../../../../runtime/droidloom-supervisor/src/production_instance_manager_adoption.rs",
    "../../../../runtime/droidloom-supervisor/src/production_mounts_early.rs",
    "../../../../runtime/droidloom-supervisor/src/production_persistent_data_early.rs",
    "../../../../runtime/droidloom-supervisor/src/production_selection.rs",
    "../../../../runtime/droidloom-supervisor/src/production_unit_lifetime.rs",
    "../../../../runtime/droidloom-supervisor/src/production_early_orderly.rs",
)


def _leaf_metadata_expected():
    result = {}
    ordinary = 0
    empty_ioctl = 0
    for form in _forms(LEAF_METADATA_ACL):
        tag, source, target, permission = form
        if tag == "allow":
            kind, names = permission
            values = frozenset(names)
            ordinary += 1
        elif tag == "allowx":
            # This expected empty set is literal, independent of the exported
            # expression evaluator and of any candidate policy result.
            if (source != LEAF_METADATA or target not in LEAF_METADATA_DIR_TYPES or
                    permission != ["ioctl", "dir",
                                   ["not", ["range", "0x0000", "0xffff"]]]):
                raise ValueError("Unreviewed leaf metadata ioctl expectation")
            kind, values = "dir", frozenset()
            empty_ioctl += 1
        else:
            raise ValueError("Invalid independent leaf metadata AV tag")
        key = (tag, source, target, kind)
        if (key in result or source == "self" or target == "self"
                or LEAF_METADATA not in (source, target)):
            raise ValueError("Invalid independent leaf metadata authority table")
        result[key] = values
    if len(result) != 22 or ordinary != 19 or empty_ioctl != 3:
        raise ValueError("Leaf metadata authority table is incomplete")
    return result


def _leaf_metadata_ioctl_denials(matrix):
    """Require all three explicit xperm rows and inspect their full u16 space.

    The normal caller exports this matrix from the actual linked binary.
    An absent allowx row is not an empty allowlist: with the receive base bit
    it would leave ioctl commands unrestricted by extended permissions.
    These are policy readback checks, not executing-kernel syscall claims.
    """
    keys = [("allowx", LEAF_METADATA, target, "dir")
            for target in LEAF_METADATA_DIR_TYPES]
    for key in keys:
        if key not in matrix:
            raise ValueError("Leaf metadata lost an explicit empty ioctl node")
        if matrix[key]:
            raise ValueError("Leaf metadata gained an ioctl command for " + key[2])
    rows = []
    for _, source, target, kind in keys:
        values = matrix[("allowx", source, target, kind)]
        bitmap = bytearray(8192)
        checked = 0
        for command in range(65536):
            if command in values:
                raise ValueError(
                    f"Leaf metadata gained ioctl command {command:#06x} for {target}")
            checked += 1
        rows.append([source, target, kind, checked, 0,
                     hashlib.sha256(bitmap).hexdigest()])
    return rows


def _leaf_metadata_mentions(value, index):
    return any(token == LEAF_METADATA or
               (token in index.definitions and LEAF_METADATA in index.members(token))
               for token in _atoms(value))


def _leaf_metadata_projection(forms, index):
    """Expand all six AV tags, both directions and every concrete endpoint."""
    matrix = defaultdict(set)
    for form in forms:
        tag = form[0]
        if tag in FLOW_TAGS:
            if len(form) != 4 or not isinstance(form[3], list):
                raise ValueError("Unmodeled leaf metadata raw rule")
            sources = index.members(form[1])
            targets = None if form[2] == "self" else index.members(form[2])
            if LEAF_METADATA not in sources and (
                    targets is None or LEAF_METADATA not in targets):
                continue
            if tag.endswith("x"):
                if (len(form[3]) != 3 or form[3][0] != "ioctl"
                        or form[3][1] not in index.classes):
                    raise ValueError("Unmodeled leaf metadata extended permission")
                # A zero xperm node is security-significant when the base
                # ioctl bit permits O_PATH file_receive. Preserve its presence,
                # including an empty-list spelling from a binary exporter.
                kind = form[3][1]
                values = set() if form[3][2] == [] else _xvalues(form[3][2])
            else:
                if len(form[3]) != 2 or form[3][0] not in index.classes:
                    raise ValueError("Unknown leaf metadata permission class")
                kind, names = form[3]
                if (not isinstance(names, list) or any(not isinstance(n, str) for n in names)
                        or not set(names) <= index.classes[kind]):
                    raise ValueError("Unknown leaf metadata permission")
                values = set(names)
            for source in sources:
                for target in ({source} if targets is None else targets):
                    if LEAF_METADATA in (source, target):
                        matrix[(tag, source, target, kind)].update(values)
                        if len(matrix) > MAX_MATRIX_ROWS:
                            raise ValueError("Leaf metadata authority exceeds its bound")
        elif tag in TRANSITION_TAGS:
            if len(form) not in (5, 6):
                raise ValueError("Unmodeled leaf metadata transition")
            if (LEAF_METADATA in index.members(form[1])
                    or LEAF_METADATA in index.members(form[2])
                    or _leaf_metadata_mentions(form[-1], index)):
                raise ValueError("Leaf metadata gained a transition or default type")
        elif tag in ("typepermissive", "typebounds", "typealias", "typealiasactual"):
            if _leaf_metadata_mentions(form, index):
                raise ValueError("Leaf metadata became permissive, bounded or aliased")
        elif tag in CONTEXT_TAGS:
            if _leaf_metadata_mentions(form, index):
                raise ValueError("Leaf metadata gained an object or SID context")
        elif tag in ("constrain", "mlsconstrain", "validatetrans", "mlsvalidatetrans"):
            if _leaf_metadata_mentions(form, index):
                raise ValueError("Leaf metadata gained a private constraint exception")
        elif tag not in ("type", "typeattribute", "typeattributeset", "roletype",
                         "class", "common", "classcommon", "expandtypeattribute"):
            # Conditional and optional authority cannot evade the raw projection
            # by naming an attribute, its complement, or a nested endpoint.
            if _leaf_metadata_mentions(form, index):
                raise ValueError("Unmodeled statement contains leaf metadata authority")
    # Never discard a present empty allowx row: absence means a different
    # ioctl authority than a linked zero-driver allowlist.
    return {key: frozenset(values) for key, values in matrix.items()}


def _leaf_metadata_membership(forms, index):
    declarations = [form for form in forms if form == ["type", LEAF_METADATA]]
    if len(declarations) != 1 or LEAF_METADATA in index.attributes:
        raise ValueError("Leaf metadata requires exactly one concrete type")
    if index.roles[LEAF_METADATA] != {"object_r", "r"}:
        raise ValueError("Leaf metadata process role differs")
    for group in (
            "domain", "coredomain", "appdomain", "mlstrustedsubject", "mlstrustedobject",
            "mlsvendorcompat", "netdomain", "p4_linux_native_processes",
            "p4_linux_mac_roles", "p4_linux_procs", "p4_handle_owner",
            "p4_working_actors", "p4_working_clients", "p4_working_children"):
        if group in index.definitions and LEAF_METADATA in index.members(group):
            raise ValueError("Leaf metadata inherited forbidden membership: " + group)
    board = "p4_all_board_owned"
    if board in index.attributes or board in index.definitions or board in index.types:
        if LEAF_METADATA not in index.members(board):
            raise ValueError("Leaf metadata left the source-owned board boundary")
    if "kernel" not in index.members("mlstrustedsubject"):
        raise ValueError("Original kernel MLS transition authority changed")
    selected = set(LEAF_METADATA_DIR_TYPES)
    # The unchanged selected plat policy already marks system_app_data_file
    # trusted at the object level. Its three private types are all members of
    # app_data_file_type, whose second dir/getattr MLS constraint (line 473)
    # still requires source dominance and has no trusted-object exception.
    if (not selected <= index.types or
            not selected <= index.members("app_data_file_type") or
            selected & index.members("mlstrustedobject") != {"system_app_data_file"}):
        raise ValueError("Selected private directory MLS classification changed")


def _leaf_metadata_source_contract(here):
    path = here / "linux-native-leaf-metadata.cil"
    body = path.read_bytes()
    forms = _forms(body.decode())
    expected = [
        ["type", LEAF_METADATA], ["roletype", "r", LEAF_METADATA],
        ["typeattributeset", "p4_all_board_owned", [LEAF_METADATA]],
        *_forms(LEAF_METADATA_ACL),
    ]
    if sorted(map(_canonical, forms)) != sorted(map(_canonical, expected)):
        raise ValueError("Leaf metadata component differs from its independent table")
    missing = set(LEAF_METADATA_RUNTIME_INPUTS) - set(SOURCE_PINS)
    if missing:
        raise ValueError("Leaf metadata normal runtime lacks source pins: " + repr(sorted(missing)))
    source = here / "native-engine-observer-source.json"
    raw = source.read_bytes()
    actual = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    if actual != {
            "bytes": 55080,
            "sha256": "38c7ffb15d9df1010868df4bb94191f98a0d198b476de148402f4b2eaab2b726"
}:
        raise ValueError("Selected Android directory-label source changed")
    return {
        path.name: {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()},
        source.name: actual,
    }


def _leaf_metadata_effective(source, target, kind, source_level, target_level):
    # Fixed original plat policy f6422dd...: process setcap and socket create
    # require equal categories; directory getattr requires dominance. No new
    # trusted subject/object or original MLS constraint is introduced.
    categories = {
        "s0": frozenset(),
        "s0:c0": frozenset((0,)),
        "s0:c1,c512": frozenset((1, 512)),
        "s0:c1023": frozenset((1023,)),
        "s0:c0.c1022": frozenset(range(1023)),
        "s0:c0.c1023": frozenset(range(1024)),
    }
    if (source_level not in categories or target_level not in categories
            or LEAF_METADATA not in (source, target)):
        raise ValueError("Unreviewed leaf metadata effective query")
    wanted = set(_leaf_metadata_expected().get(("allow", source, target, kind), ()))
    same = categories[source_level] == categories[target_level]
    if source == target == LEAF_METADATA:
        if kind == "process" and not same:
            wanted.discard("setcap")
        if kind == "unix_stream_socket" and not same:
            wanted.discard("create")
    if source == LEAF_METADATA and target in LEAF_METADATA_DIR_TYPES and kind == "dir":
        if not categories[source_level] >= categories[target_level]:
            wanted.discard("getattr")
    return frozenset(wanted)


def _verify_leaf_metadata_policy(forms, index, vector, context):
    _leaf_metadata_membership(forms, index)
    wanted = _leaf_metadata_expected()
    actual = _leaf_metadata_projection(forms, index)
    if actual != wanted:
        changed = [list(key) for key in sorted(set(actual) | set(wanted))
                   if actual.get(key, frozenset()) != wanted.get(key, frozenset())]
        raise ValueError("Leaf metadata complete raw authority differs: " + repr(changed[:16]))
    ioctl_denials = _leaf_metadata_ioctl_denials(actual)
    checks = []
    queries = {(source, target, kind) for _, source, target, kind in wanted}
    # Missing raw rows are zero by the full bidirectional closure above. These
    # additional actual libsepol queries also exercise sensitive negative vectors.
    for kind in ("capability", "capability2", "cap_userns", "cap2_userns"):
        queries.add((LEAF_METADATA, LEAF_METADATA, kind))
    for kind in ("binder", "security", "process2", "file", "dir", "tcp_socket",
                 "udp_socket", "netlink_route_socket", "unix_dgram_socket"):
        queries.add((LEAF_METADATA, "kernel", kind))
    for target in LEAF_METADATA_DIR_TYPES:
        for kind in ("file", "lnk_file", "memfd_file"):
            queries.add((LEAF_METADATA, target, kind))
    queries.add((LEAF_METADATA, "droidloom_broker", "fd"))
    queries.add(("droidloom_broker", LEAF_METADATA, "process"))
    for source, target, kind in sorted(queries):
        if kind not in index.classes:
            raise ValueError("Selected ABI lacks a checked leaf metadata class: " + kind)
        for source_level in LEAF_METADATA_LEVELS:
            for target_level in LEAF_METADATA_LEVELS:
                expected = _leaf_metadata_effective(
                    source, target, kind, source_level, target_level)
                source_context = context(source, source_level)
                target_context = context(target, target_level)
                observed = vector(source_context, target_context, kind)
                if observed != expected:
                    raise ValueError(
                        f"Leaf metadata constrained authority differs: {source_context} -> "
                        f"{target_context} {kind}: {sorted(observed)} != {sorted(expected)}")
                checks.append([source_context, target_context, kind, sorted(observed)])
    rows = [[*key, sorted(value)] for key, value in sorted(actual.items())]
    return {
        "schema": "droidloom.native-leaf-directory-metadata-policy.v1",
        "actor": LEAF_METADATA, "original_working_subjects_unchanged": len(SUBJECTS),
        "raw_authority_rows": len(rows), "raw_authority_sha256": _hash(rows),
        "ordinary_allow_rows": 19, "explicit_empty_ioctl_rows": len(ioctl_denials),
        "ioctl_u16_command_space": 65536,
        "exported_ioctl_command_checks": sum(row[3] for row in ioctl_denials),
        "allowed_extended_ioctl_commands": sum(row[4] for row in ioctl_denials),
        "exported_ioctl_denial_sha256": _hash(ioctl_denials),
        "raw_av_tags_checked": sorted(FLOW_TAGS),
        "raw_concrete_endpoint_pairs": 2 * len(index.types) - 1,
        "raw_permission_classes": len(index.classes),
        "raw_unlisted_rows_zero": True,
        "transition_context_and_private_constraint_exceptions": 0,
        "mcs_ordered_pairs": len(LEAF_METADATA_LEVELS) ** 2,
        "actual_constrained_vectors": len(checks), "constrained_sha256": _hash(checks),
        "private_directory_types": list(LEAF_METADATA_DIR_TYPES),
        "private_file_body_permissions": 0,
        "selinux_directory_ioctl_base_bit": True,
        "runtime_seccomp_must_deny_every_ioctl_syscall": True,
        "source_bootstrap_process_setcap_only": True,
        "runtime_qualified": False,
    }


PAYLOAD_BIRTH_ACL = r"""
(allow p4_linux_working_privateprep_t self (process (setexec)))
(allow p4_linux_working_privateprep_t p4_linux_working_payload_birth_t (process (transition siginh rlimitinh getattr sigkill)))
(allow p4_linux_working_privateprep_t p4_linux_working_payload_birth_t (process2 (nnp_transition)))
(auditallow p4_linux_working_privateprep_t p4_linux_working_payload_birth_t (process (transition)))
(allow p4_linux_working_payload_birth_t p4_linux_working_privateprep_t (process (sigchld)))
(allow p4_linux_working_payload_birth_t self (process (getattr getcap)))
(allow p4_linux_working_payload_birth_t p4_linux_working_privateprep_t (fd (use)))
(allow p4_linux_working_payload_birth_t p4_linux_working_privateprep_t (fifo_file (getattr read)))
(allow p4_linux_working_payload_birth_t p4_linux_working_privateprep_t (unix_stream_socket (getattr getopt read write)))
(allow p4_linux_working_payload_birth_t droidloom_public_control_client_exec (file (getattr open read execute map entrypoint)))
(allow p4_linux_working_payload_birth_t p4_linux_elf_interpreter_t (file (getattr open read execute map)))
(allow p4_linux_working_payload_birth_t p4_linux_runtime_lib_t (file (getattr open read execute map)))
(allow p4_linux_working_payload_birth_t p4_linux_console_ld_cache_native_config_t (file (getattr open read map)))
(allow p4_linux_working_payload_birth_t p4_linux_rootdir_t (dir (getattr search)))
(allow p4_linux_working_payload_birth_t p4_linux_etc_dir_t (dir (getattr search)))
(allow p4_linux_working_payload_birth_t p4_linux_usrmerge_link_t (lnk_file (getattr read)))
(allow p4_linux_working_payload_birth_t proc (dir (getattr search)))
(allow p4_linux_working_payload_birth_t proc (lnk_file (getattr read)))
(allow p4_linux_working_payload_birth_t proc (filesystem (getattr)))
(allow p4_linux_working_payload_birth_t self (dir (getattr search)))
(allow p4_linux_working_payload_birth_t self (file (getattr open read)))
(allow p4_linux_working_payload_birth_t self (lnk_file (getattr read)))
(allow p4_linux_working_payload_birth_t tmpfs (filesystem (getattr)))
(allow p4_linux_working_privateprep_t p4_kernel_pid_handle_t (file (getattr ioctl)))
(allowx p4_linux_working_privateprep_t p4_kernel_pid_handle_t (ioctl file (0xff0b)))
(allow p4_linux_working_payload_birth_t p4_kernel_pid_handle_t (file (getattr ioctl)))
(allowx p4_linux_working_payload_birth_t p4_kernel_pid_handle_t (ioctl file (0xff0b)))
(typetransition p4_linux_working_payload_birth_t tmpfs file droidloom_apk_payload)
(typetransition p4_linux_working_payload_birth_t tmpfs memfd_file droidloom_apk_payload)
(allow p4_linux_working_payload_birth_t droidloom_apk_payload (file (getattr)))
(allow p4_linux_working_payload_birth_t droidloom_apk_payload (memfd_file (getattr)))
(allow p4_linux_working_privateprep_t p4_linux_working_payload_birth_t (fd (use)))
(allow p4_linux_working_privateprep_t droidloom_apk_payload (file (getattr open read write)))
(allow p4_linux_working_privateprep_t droidloom_apk_payload (memfd_file (getattr open read write)))
"""
# These are fixed normal producer aliases, not names discovered in a final
# policy. The original-return verifier independently checks the first 32 rows;
# the remaining exact provider rows are checked again below.
FIXED_ALIASES = [{"source":"p4_linux_setup_exec_t","target":"p4_linux_tmpfiles_exec_t","class":"file"},{"source":"p4_linux_runtime_lib_t","target":"p4_linux_tmpfiles_usr_config_t","class":"file"},{"source":"p4_linux_native_config_t","target":"p4_linux_tmpfiles_etc_config_t","class":"file"},{"source":"p4_linux_rootdir_t","target":"p4_linux_tmpfiles_config_dir_t","class":"dir"},{"source":"p4_linux_rootdir_t","target":"p4_linux_tmpfiles_runtime_dir_t","class":"dir"},{"source":"p4_linux_native_data_t","target":"p4_linux_tmpfiles_nologin_t","class":"file"},{"source":"p4_linux_usrmerge_link_t","target":"p4_linux_tmpfiles_shm_link_t","class":"lnk_file"},{"source":"p4_linux_rootdir_t","target":"p4_linux_kmod_tmpfiles_dir_t","class":"dir"},{"source":"p4_linux_native_data_t","target":"p4_linux_kmod_static_nodes_t","class":"file"},{"source":"p4_linux_rootdir_t","target":"p4_linux_journal_catalog_dir_t","class":"dir"},{"source":"p4_linux_native_data_t","target":"p4_linux_journal_catalog_file_t","class":"file"},{"source":"p4_linux_setup_exec_t","target":"p4_linux_random_seed_exec_t","class":"file"},{"source":"p4_linux_native_data_t","target":"p4_linux_random_seed_file_t","class":"file"},{"source":"p4_linux_runtime_lib_t","target":"p4_linux_timesyncd_exec_t","class":"file"},{"source":"p4_linux_rootdir_t","target":"p4_linux_timesyncd_run_t","class":"dir"},{"source":"p4_linux_native_data_t","target":"p4_linux_timesyncd_run_t","class":"file"},{"source":"p4_linux_rootdir_t","target":"p4_linux_timesyncd_state_t","class":"dir"},{"source":"p4_linux_native_data_t","target":"p4_linux_timesyncd_state_t","class":"file"},{"source":"p4_linux_native_config_t","target":"p4_linux_timesyncd_config_t","class":"file"},{"source":"p4_linux_native_config_t","target":"p4_linux_timesyncd_nsswitch_t","class":"file"},{"source":"p4_linux_rootdir_t","target":"p4_linux_timesyncd_netif_t","class":"dir"},{"source":"p4_linux_native_data_t","target":"p4_linux_timesyncd_netif_t","class":"file"},{"source":"port","target":"p4_linux_timesyncd_dns_port_t","class":"tcp_socket"},{"source":"p4_linux_setup_exec_t","target":"p4_linux_ldconfig_exec_t","class":"file"},{"source":"p4_linux_native_config_t","target":"p4_linux_ldconfig_config_t","class":"file"},{"source":"p4_linux_rootdir_t","target":"p4_linux_ldconfig_config_dir_t","class":"dir"},{"source":"p4_linux_rootdir_t","target":"p4_linux_ldconfig_aux_dir_t","class":"dir"},{"source":"p4_linux_native_data_t","target":"p4_linux_ldconfig_aux_t","class":"file"},{"source":"p4_linux_setup_exec_t","target":"p4_linux_update_done_exec_t","class":"file"},{"source":"p4_linux_rootdir_t","target":"p4_linux_update_done_var_dir_t","class":"dir"},{"source":"p4_linux_native_config_t","target":"p4_linux_update_done_etc_file_t","class":"file"},{"source":"p4_linux_native_data_t","target":"p4_linux_update_done_var_file_t","class":"file"},{"class":"file","source":"p4_linux_runtime_lib_t","target":"p4_linux_remount_exec_t"},{"class":"file","source":"p4_linux_native_bin_t","target":"p4_linux_remount_mount_exec_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_remount_fstab_native_config_t"},{"class":"lnk_file","source":"device","target":"p4_linux_root_uuid_link_t"},{"class":"blk_file","source":"device","target":"p4_linux_root_block_t"},{"class":"dir","source":"p4_linux_rootdir_t","target":"p4_linux_systemd_state_parent_t"},{"class":"file","source":"p4_linux_native_bin_t","target":"p4_linux_netplan_exec_t"},{"class":"file","source":"p4_linux_runtime_lib_t","target":"p4_linux_netplan_library_t"},{"class":"file","source":"p4_linux_runtime_lib_t","target":"p4_linux_netplan_yaml_t"},{"class":"dir","source":"p4_linux_rootdir_t","target":"p4_linux_netplan_input_dir_t"},{"class":"file","source":"p4_linux_network_manager_run_t","target":"p4_linux_netplan_output_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_netplan_private_config_t"},{"class":"dir","source":"p4_linux_network_manager_run_t","target":"p4_linux_netplan_profiles_dir_t"},{"class":"dir","source":"p4_linux_rootdir_t","target":"p4_linux_netplan_link_dir_t"},{"class":"dir","source":"p4_linux_rootdir_t","target":"p4_linux_netplan_rule_dir_t"},{"class":"file","source":"p4_linux_native_data_t","target":"p4_linux_netplan_link_rule_t"},{"class":"dir","source":"p4_linux_etc_dir_t","target":"p4_linux_sysusers_etc_root_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_sysusers_passwd_lock_t"},{"class":"file","source":"p4_linux_native_bin_t","target":"p4_linux_console_helper_native_bin_t"},{"class":"file","source":"p4_linux_native_bin_t","target":"p4_linux_console_vtrgb_native_bin_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_console_cache_exec_native_config_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_console_cache_native_config_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_console_config_native_config_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_console_public_native_config_t"},{"class":"file","source":"p4_linux_native_data_t","target":"p4_linux_console_public_native_data_t"},{"class":"dir","source":"p4_linux_rootdir_t","target":"p4_linux_console_cache_dir_t"},{"class":"file","source":"p4_linux_runtime_lib_t","target":"p4_linux_console_entry_runtime_lib_t"},{"class":"file","source":"p4_linux_runtime_lib_t","target":"p4_linux_console_library_runtime_lib_t"},{"class":"file","source":"p4_linux_runtime_lib_t","target":"p4_linux_console_public_runtime_lib_t"},{"class":"file","source":"p4_linux_native_bin_t","target":"p4_linux_console_interpreter_native_bin_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_console_ld_cache_native_config_t"},{"class":"file","source":"p4_linux_runtime_lib_t","target":"p4_linux_console_locale_runtime_lib_t"}]
EXTRA_ALIAS_PROVIDERS = {"derive_native_remount_policy.py":[{"class":"file","source":"p4_linux_runtime_lib_t","target":"p4_linux_remount_exec_t"},{"class":"file","source":"p4_linux_native_bin_t","target":"p4_linux_remount_mount_exec_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_remount_fstab_native_config_t"},{"class":"lnk_file","source":"device","target":"p4_linux_root_uuid_link_t"},{"class":"blk_file","source":"device","target":"p4_linux_root_block_t"}],"derive_native_logind_state_policy.py":[{"class":"dir","source":"p4_linux_rootdir_t","target":"p4_linux_systemd_state_parent_t"}],"derive_native_netplan_policy.py":[{"class":"file","source":"p4_linux_native_bin_t","target":"p4_linux_netplan_exec_t"},{"class":"file","source":"p4_linux_runtime_lib_t","target":"p4_linux_netplan_library_t"},{"class":"file","source":"p4_linux_runtime_lib_t","target":"p4_linux_netplan_yaml_t"},{"class":"dir","source":"p4_linux_rootdir_t","target":"p4_linux_netplan_input_dir_t"},{"class":"file","source":"p4_linux_network_manager_run_t","target":"p4_linux_netplan_output_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_netplan_private_config_t"},{"class":"dir","source":"p4_linux_network_manager_run_t","target":"p4_linux_netplan_profiles_dir_t"},{"class":"dir","source":"p4_linux_rootdir_t","target":"p4_linux_netplan_link_dir_t"},{"class":"dir","source":"p4_linux_rootdir_t","target":"p4_linux_netplan_rule_dir_t"},{"class":"file","source":"p4_linux_native_data_t","target":"p4_linux_netplan_link_rule_t"}],"derive_native_sysusers_policy.py":[{"class":"dir","source":"p4_linux_etc_dir_t","target":"p4_linux_sysusers_etc_root_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_sysusers_passwd_lock_t"}],"native-console-setup.json":[{"class":"file","source":"p4_linux_native_bin_t","target":"p4_linux_console_helper_native_bin_t"},{"class":"file","source":"p4_linux_native_bin_t","target":"p4_linux_console_vtrgb_native_bin_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_console_cache_exec_native_config_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_console_cache_native_config_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_console_config_native_config_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_console_public_native_config_t"},{"class":"file","source":"p4_linux_native_data_t","target":"p4_linux_console_public_native_data_t"},{"class":"dir","source":"p4_linux_rootdir_t","target":"p4_linux_console_cache_dir_t"},{"class":"file","source":"p4_linux_runtime_lib_t","target":"p4_linux_console_entry_runtime_lib_t"},{"class":"file","source":"p4_linux_runtime_lib_t","target":"p4_linux_console_library_runtime_lib_t"},{"class":"file","source":"p4_linux_runtime_lib_t","target":"p4_linux_console_public_runtime_lib_t"},{"class":"file","source":"p4_linux_native_bin_t","target":"p4_linux_console_interpreter_native_bin_t"},{"class":"file","source":"p4_linux_native_config_t","target":"p4_linux_console_ld_cache_native_config_t"},{"class":"file","source":"p4_linux_runtime_lib_t","target":"p4_linux_console_locale_runtime_lib_t"}]}
FIXED_FILE_CONTEXTS = r"""

# Fixed working-copy qualification roles, published inputs and output partitions.
/usr/lib/systemd/system/droidloom-working-qualification(-return)?\.service -- u:object_r:p4_linux_working_unit_t:s0
/etc/droidloom/qualification/working-(early|return)\.json -- u:object_r:p4_linux_working_config_t:s0
/var/lib/droidloom/qualification/working-qualification-[0-9a-f]{64} -d u:object_r:p4_linux_working_parent_t:s0
/var/lib/droidloom/qualification/working-qualification-[0-9a-f]{64}/runtime-evidence -d u:object_r:p4_linux_working_evidence_t:s0
/var/lib/droidloom/qualification/working-qualification-[0-9a-f]{64}/runtime-evidence/[A-Za-z0-9_.-]+ -- u:object_r:p4_linux_working_evidence_t:s0
/var/lib/droidloom-qualification -d u:object_r:p4_linux_working_output_root_t:s0
/var/lib/droidloom-qualification/empty-meituan-diagnostic -d u:object_r:p4_linux_empty_meituan_dir_t:s0
/var/lib/droidloom-qualification/empty-meituan-diagnostic/official\.apk -- u:object_r:p4_linux_empty_meituan_apk_t:s0
/var/lib/droidloom-qualification/physical-[0-9a-f]{64} -d u:object_r:p4_linux_working_plan_t:s0
/var/lib/droidloom-qualification/physical-[0-9a-f]{64}/PLAN\.json -- u:object_r:p4_linux_working_plan_t:s0
/var/lib/droidloom-qualification/native-ui-[0-9]+-[0-9]+-[0-9]+ -d u:object_r:p4_linux_working_journal_t:s0
/var/lib/droidloom-qualification/native-ui-[0-9]+-[0-9]+-[0-9]+/[A-Za-z0-9_.-]+ -- u:object_r:p4_linux_working_journal_t:s0
/usr/libexec/droidloom/native-application-leaves(/cohorts(/cp3a-20261126-apps-r2(/.*)?)?)? -d u:object_r:p4_linux_native_leaf_source_t:s0
/usr/libexec/droidloom/native-application-leaves/cohorts/cp3a-20261126-apps-r2(/.*)? -- u:object_r:p4_linux_native_leaf_source_t:s0
/usr/libexec/droidloom/native-application-leaves/materials(/apps41)? -d u:object_r:p4_linux_native_leaf_source_t:s0
/usr/libexec/droidloom/native-application-leaves/materials/apps41/(SELECTED41|SIGNATURE-HANDOFF|IMPORT|NORMAL-INPUT-VERIFICATION|APP-RELEASE-GATES)\.json -- u:object_r:p4_linux_native_leaf_source_t:s0
/usr/libexec/droidloom/native\-application\-leaves/prebuilt\-state\-fixtures -d u:object_r:p4_linux_native_leaf_source_t:s0
/usr/libexec/droidloom/native\-application\-leaves/prebuilt\-state\-fixtures/20261128\-r1 -d u:object_r:p4_linux_native_leaf_source_t:s0
/usr/libexec/droidloom/native\-application\-leaves/prebuilt\-state\-fixtures/20261129\-r1 -d u:object_r:p4_linux_native_leaf_source_t:s0
/etc/droidloom/native-application-leaves(/(catalogs|current-preimages|releases))? -d u:object_r:p4_linux_native_leaf_layout_t:s0
/etc/droidloom/native-application-leaves/(catalogs|current-preimages|releases)/\.layout -- u:object_r:p4_linux_native_leaf_layout_t:s0
/etc/droidloom/native-application-leaves/(catalogs|current-preimages|releases)/[0-9a-f]{64}\.json -- u:object_r:p4_linux_native_leaf_release_t:s0
/home/alex/work/pocket4-android-final -d u:object_r:p4_linux_working_current_dir_t:s0
/home/alex/work/pocket4-android-final/CONTINUATION_CURRENT\.json -- u:object_r:p4_linux_working_current_t:s0
/home/alex/work/pocket4-android-final/\.working-native-source-[0-9]+-[0-9a-f]{64}\.new -- u:object_r:p4_linux_working_current_t:s0
/home/alex/work/pocket4-android-final/(\.CONTINUATION_CURRENT\.lock|\.qpr1-kernel-control-8b88\.lock) -- u:object_r:p4_linux_working_current_lock_t:s0

"""
PERMANENT_HANDOFF_ACL = r"""
(allow p4_linux_working_qualification_t p4_linux_production_commit_t (process (transition siginh rlimitinh getattr signull signal sigkill)))
(allow p4_linux_production_commit_t p4_linux_working_qualification_t (process (sigchld)))
(auditallow p4_linux_working_qualification_t p4_linux_production_commit_t (process (transition)))
(allow p4_linux_production_commit_t p4_linux_working_config_t (file (getattr open read)))
(allow p4_linux_production_verify_t p4_linux_working_config_t (file (getattr open read)))
(allow p4_linux_working_qualification_t p4_linux_production_config_t (file (getattr open read)))
(allow p4_linux_production_commit_t p4_linux_working_qualification_t (fd (use)))
(allow p4_linux_production_commit_t p4_linux_working_qualification_t (unix_stream_socket (getattr read write getopt setopt shutdown)))
(allow p4_linux_working_qualification_t p4_linux_production_commit_t (dir (getattr search)))
(allow p4_linux_working_qualification_t p4_linux_production_commit_t (file (getattr open read)))
(allow p4_linux_working_qualification_t p4_linux_production_commit_t (lnk_file (getattr read)))
(allow p4_linux_production_commit_t p4_linux_working_qualification_t (dir (getattr search)))
(allow p4_linux_production_commit_t p4_linux_working_qualification_t (file (getattr open read)))
(allow p4_linux_production_commit_t p4_linux_working_qualification_t (lnk_file (getattr read)))
(allow p4_linux_production_commit_t p4_linux_working_plan_t (file (getattr read)))
"""

SOURCE_PINS = {
    "../../../../graphics/droidloom-composer-service/src/control.rs": {
        "bytes": 36533,
        "sha256": "64990fb840adccdee6b3b7c7e4f00dd4e64cc8e54d143055c6c9e5f9ed7fd2f0"
    },
    "../../../../graphics/droidloom-composer-service/src/control_ime.rs": {
        "bytes": 12949,
        "sha256": "70e08375edf6d9810213b6a673d29c85ab0e9bf8f0f91b90fa6b08e0f15d0b8e"
    },
    "../../../../graphics/droidloom-composer-service/src/input.rs": {
        "bytes": 15292,
        "sha256": "9c27e4bcb100af15fdf1caefee4134771acad76e70169f991b1afb0962b386ff"
    },
    "../../../../graphics/droidloom-composer-service/src/main.rs": {
        "bytes": 18407,
        "sha256": "1799f4aebe13108c944e21c9103d70eb8a512e0c9032bc84ed86da47eb30c72b"
    },
    "../../../../graphics/droidloom-denial-ipc/src/kernel_owner.rs": {
        "bytes": 28998,
        "sha256": "596d52f4ac8d90d0ab7355dc427be1d8322e705d64f6514774ba932d56fed790"
    },
    "../../../../graphics/droidloom-task-control/src/ime_fixture.rs": {
        "bytes": 16425,
        "sha256": "b9d84373e3181a28571247fb6accfe52d2c654354f75dfdca4acf110ec16b985"
    },
    "../../../../graphics/droidloom-task-control/src/lib.rs": {
        "bytes": 24182,
        "sha256": "f069813a9f867afd98b5d68b32bc7766f6dd980269badf468d1a2f645ecd1b79"
    },
    "../../../../packaging/systemd/system/droidloom-physical-qualification@.service": {
        "bytes": 722,
        "sha256": "d0f3d72c74f035ddac79fff4a8ebaee6d3277157166a68019a34f6fcd520408b"
    },
    "../../../../packaging/systemd/system/droidloom-working-qualification.service": {
        "bytes": 1170,
        "sha256": "2ced44f05dc540a9d4d778b8e43e1294af12e25831c92ccbd583631c5e3d7669"
    },
    "../../../../packaging/ubuntu/production/libsepol-empty-ioctl.patch": {
        "bytes": 1875,
        "sha256": "3c201c3f117eeb813e6346ab6fa7ccc00f7e01ee8246bc60077e45cac3934223"
    },
    "../../../../packaging/ubuntu/production/native_current_layout.rs": {
        "bytes": 4487,
        "sha256": "a6f010198e2e3708c8be825504008831373dd13dd51cb113b6976c334ab7aad3"
    },
    "../../../../packaging/ubuntu/production/native_current_qualification.rs": {
        "bytes": 15460,
        "sha256": "8bdaaa9330c88f6a03c1061a241ddeed960014a52344871e7bc3ac5ec87759b1"
    },
    "../../../../runtime/droidloom-applications/src/clock_timer.rs": {
        "bytes": 73682,
        "sha256": "0f19c1541c4270bc0caee84a76df8bde013a6ee42391cedeaddfecb847b5057d"
    },
    "../../../../runtime/droidloom-applications/src/family_browser.rs": {
        "bytes": 34339,
        "sha256": "470c42557485b44900cdeae0c09609e15c0b5d61bc291e63ac05c288a0e5cef1"
    },
    "../../../../runtime/droidloom-applications/src/family_browser_case.rs": {
        "bytes": 9668,
        "sha256": "a0922c46aa85b5b23407d6caedae327938a86f57edfbf81a7798f11e292dd0b2"
    },
    "../../../../runtime/droidloom-applications/src/family_browser_pixels.rs": {
        "bytes": 11050,
        "sha256": "9361863ed4f6d604bd8ba92504324052944b6bd0ff11635034dbc277a58afd90"
    },
    "../../../../runtime/droidloom-applications/src/family_browser_return.rs": {
        "bytes": 20386,
        "sha256": "777f3325e5fd1c8c954b4f5bc3547276c55646a37b2182fa2ea860e74ae8f710"
    },
    "../../../../runtime/droidloom-applications/src/family_browser_return_case.rs": {
        "bytes": 8847,
        "sha256": "82184dbd7bd90590105afe079454914e850bb3cbb6e5a9a41ec29e36a8796738"
    },
    "../../../../runtime/droidloom-applications/src/family_browser_return_controls.rs": {
        "bytes": 22744,
        "sha256": "1b237df18101c6b9a1a2d24cfc38003b24f5ba262e7b01745235e4649e76924d"
    },
    "../../../../runtime/droidloom-applications/src/family_browser_return_settings.rs": {
        "bytes": 6919,
        "sha256": "dc23847ffeb03de6d38b201c05e2429830c28ffc010f289dac18a8ff8fbc3f51"
    },
    "../../../../runtime/droidloom-applications/src/family_browser_return_trace.rs": {
        "bytes": 15951,
        "sha256": "52756cf80fbcea929bc2deddf6352f01e043026c42e8c2b3dce68fadd4d45945"
    },
    "../../../../runtime/droidloom-applications/src/family_browser_trace.rs": {
        "bytes": 19678,
        "sha256": "a5e57a6277f8108cd380475bdbd7dd5065464960fcb137bca124287a329865d6"
    },
    "../../../../runtime/droidloom-applications/src/family_collaboration.rs": {
        "bytes": 53972,
        "sha256": "f34f56506d19599cb5b0fa72f03454697b6749e5eb8c76aa2739a4b92e7edd4f"
    },
    "../../../../runtime/droidloom-applications/src/family_collaboration_case.rs": {
        "bytes": 11950,
        "sha256": "952b79773ceb2b732006582f9f60a407e3ce5c96bb7be5d78d23dbf1f77a0967"
    },
    "../../../../runtime/droidloom-applications/src/family_collaboration_document.rs": {
        "bytes": 24064,
        "sha256": "5f06d4919328d80f3669ccfd50a7915049b6fe400b53fa6c959a981e8b1cdef2"
    },
    "../../../../runtime/droidloom-applications/src/family_collaboration_draft.rs": {
        "bytes": 37928,
        "sha256": "1c895343589630bf95279ca1d284949852e2e0dac1ed6e18c0a6a8d43c065bf8"
    },
    "../../../../runtime/droidloom-applications/src/family_delivery_start.rs": {
        "bytes": 41353,
        "sha256": "527f668eca9b0885865e2c8b8a216a5e7216e297bc1ba1bd77fde610fa96ff8e"
    },
    "../../../../runtime/droidloom-applications/src/family_delivery_start_case.rs": {
        "bytes": 7146,
        "sha256": "26e6859d3337de5a0434b6210aa7b58f32928eaa6c6dde6f92255fbb310fe02a"
    },
    "../../../../runtime/droidloom-applications/src/family_dialer.rs": {
        "bytes": 63157,
        "sha256": "ae6959b490638111f905c0140002ef12ccbcb03c61e6acc641866a5a6e9f611d"
    },
    "../../../../runtime/droidloom-applications/src/family_dialer_case.rs": {
        "bytes": 8996,
        "sha256": "4c166f59209d53be6d6b1c8628f8a8454592fb1d9d0632786fe5e7c587223342"
    },
    "../../../../runtime/droidloom-applications/src/family_dialer_fixture.rs": {
        "bytes": 57559,
        "sha256": "3d567cf015f29f2b2c89cee7b331c653b2bf4a2d1b32173a0c2f7c1d866b3338"
    },
    "../../../../runtime/droidloom-applications/src/family_housing.rs": {
        "bytes": 99587,
        "sha256": "6c8f91946f80b218e40aae45c7733b5977c1c629822420a0b88d20531c840f92"
    },
    "../../../../runtime/droidloom-applications/src/family_housing_case.rs": {
        "bytes": 11009,
        "sha256": "5e410c2be18ac32b21af01328c3f0197e9b69463c56f929d5da9a7b887385bdd"
    },
    "../../../../runtime/droidloom-applications/src/family_news.rs": {
        "bytes": 65364,
        "sha256": "b6ce6afe0077da80c67c6fb0defb94b025eb23aed8b1766157cc37a78a309823"
    },
    "../../../../runtime/droidloom-applications/src/family_news_case.rs": {
        "bytes": 10943,
        "sha256": "a0ec6922b7924ae383943fe4c3af1f652ddaa3cd1421b346a2a15316facc3642"
    },
    "../../../../runtime/droidloom-applications/src/family_observation.rs": {
        "bytes": 53610,
        "sha256": "8efb46b94d429aacc3cd1097ab98ff046d438f54470152b9ae2a3514f24a6dc5"
    },
    "../../../../runtime/droidloom-applications/src/family_services.rs": {
        "bytes": 58416,
        "sha256": "e5beb93b11363968c1d059605f9c04d84622ff1044826de11a5dd0e77cff5e89"
    },
    "../../../../runtime/droidloom-applications/src/family_services_case.rs": {
        "bytes": 7291,
        "sha256": "263d741ceeafbec148d5045e08c1cbbcc0b42834a597477cb36a72a571a61e17"
    },
    "../../../../runtime/droidloom-applications/src/family_travel.rs": {
        "bytes": 127567,
        "sha256": "2ac070e5a707c9a8c7729e6b80fcb74a93691d823f8b89da6c303e9ce7ea1ca8"
    },
    "../../../../runtime/droidloom-applications/src/family_travel_case.rs": {
        "bytes": 12010,
        "sha256": "e6413db07b154393c4c773d556bf764a104b87733d4ddfd6855980339e33c285"
    },
    "../../../../runtime/droidloom-applications/src/family_travel_sources.rs": {
        "bytes": 12910,
        "sha256": "13fb90ac9bdf622e751b444e8641f6a4fcdfb30c4ff5de45e0cc81204567090b"
    },
    "../../../../runtime/droidloom-applications/src/family_video_search.rs": {
        "bytes": 57678,
        "sha256": "bd77c6b42ddb93d7dc22c65e763905003cd1b59b420b15885063dd728781276f"
    },
    "../../../../runtime/droidloom-applications/src/family_video_search_case.rs": {
        "bytes": 7065,
        "sha256": "711ba5fdac2035f4e551dca691667f48b15e989b721a0f4c64777f3eecdbdb5f"
    },
    "../../../../runtime/droidloom-applications/src/leaf_adoption.rs": {
        "bytes": 13859,
        "sha256": "317b9f7862a1bfbdcd17f29a6d1a0b337c39dfc52220d8990dda2ca5636c9460"
    },
    "../../../../runtime/droidloom-applications/src/leaf_release.rs": {
        "bytes": 37965,
        "sha256": "73faf73fef47411bd500855600e5aad4372364ac189b4508207fcaff35c7012e"
    },
    "../../../../runtime/droidloom-applications/src/leaf_routes.rs": {
        "bytes": 145381,
        "sha256": "576083d59bdad16199f9eb818b47bb213032b792b65ce6ec1982a51e56375738"
    },
    "../../../../runtime/droidloom-applications/src/leaf_sources.json": {
        "bytes": 7639,
        "sha256": "0044ecfa3a983fc9d59533534b665e1526a6538d301db234dd66ed0db9169fea"
    },
    "../../../../runtime/droidloom-applications/src/leaf_working_adoption.rs": {
        "bytes": 9993,
        "sha256": "30d6e9e952b7d161e2d375c2dd758341ffc8e1cc29e71f68d074f34f65ce71e7"
    },
    "../../../../runtime/droidloom-applications/src/main.rs": {
        "bytes": 30219,
        "sha256": "ebf627df7f820be53d4fdcc070ec0b17a17c30940393f0a64a0b2e3b643acb6e"
    },
    "../../../../runtime/droidloom-applications/src/physical_acceptance.rs": {
        "bytes": 93072,
        "sha256": "de97ea76ec164d19bbc9bca2195b0e7752d54a89564f6833d81155f4605592a1"
    },
    "../../../../runtime/droidloom-applications/src/runtime_identity_admissions.json": {
        "bytes": 3058,
        "sha256": "21e8bce8a585453176de945adc3b569d2874c8da15c208e34f003eafd5e2c7d4"
    },
    "../../../../runtime/droidloom-applications/src/working_dispatch.rs": {
        "bytes": 5632,
        "sha256": "4e533582a778a7e33ae36719ad730cf2f931de8d0f74043bed16584d31875f93"
    },
    "../../../../runtime/droidloom-applications/src/working_install.rs": {
        "bytes": 7065,
        "sha256": "7e504e63c95240048eded1dacb561b5f3686f0e7a2da832207a71fc852797603"
    },
    "../../../../runtime/droidloom-early-boot/board_policy.c": {
        "bytes": 58619,
        "sha256": "feb5ad943565e5ee8f716c8c86ee3d9bd874d433959636c271100faf207daa43"
    },
    "../../../../runtime/droidloom-early-boot/instance_query.c": {
        "bytes": 14243,
        "sha256": "5d7ce121a3f26dc20e5ce3fdcf1ba5577130d3ae597df5f69b131ae80c8b8660"
    },
    "../../../../runtime/droidloom-early-boot/instance_query.h": {
        "bytes": 1312,
        "sha256": "8725741ed85db16955bb901397e252e345362f5a4e399c37ec8e10a9e7856a94"
    },
    "../../../../runtime/droidloom-early-boot/linux_run_label.c": {
        "bytes": 88715,
        "sha256": "50d8af87e078ff3c4eb3465d52d70d61c36632c54a16238e569dcee9b07cd6e9"
    },
    "../../../../runtime/droidloom-supervisor/src/apk_payload.rs": {
        "bytes": 19270,
        "sha256": "afd57bee123fcc843f649e731cb4a8ce9591e33608784dc4bb8f0a488e2cf61a"
    },
    "../../../../runtime/droidloom-supervisor/src/application_account_state.rs": {
        "bytes": 17233,
        "sha256": "9bc63152929a49ba86512d7c7f1c4b66e82f05b860ff68e1cfff765d0544337c"
    },
    "../../../../runtime/droidloom-supervisor/src/application_contacts_fixture.rs": {
        "bytes": 22362,
        "sha256": "f974de82e56ef1abe5140f5972831fd37034e99ae4a7bcc23f56a6a3817c1afa"
    },
    "../../../../runtime/droidloom-supervisor/src/application_permission_state.rs": {
        "bytes": 45814,
        "sha256": "cd07717a379271ed12ddf4db46d0255011303b9705b12e5c4e85aa5b5c7c52b5"
    },
    "../../../../runtime/droidloom-supervisor/src/application_probe.rs": {
        "bytes": 22628,
        "sha256": "fe45e97245f74b9b02d8c9cc1e2e9237c44aecb84efa4aa62ee6ad6aa49a2ddd"
    },
    "../../../../runtime/droidloom-supervisor/src/bin/droidloomd.rs": {
        "bytes": 13573,
        "sha256": "e4a2b917666d140640bc0256275253ff8f54fe54b137fa56a3197a0e4066ff51"
    },
    "../../../../runtime/droidloom-supervisor/src/control.rs": {
        "bytes": 98640,
        "sha256": "66c1d08a1434baeae871d8ded99788db7cf9a771423c5c92c80f27063931580f"
    },
    "../../../../runtime/droidloom-supervisor/src/control_identity.rs": {
        "bytes": 79093,
        "sha256": "7741315c78cf6d3263aba23f75763216ced090e86525d9ee64156c64c4ae558c"
    },
    "../../../../runtime/droidloom-supervisor/src/control_identity_native_fixture.rs": {
        "bytes": 14424,
        "sha256": "4845cb998ad56979aface83787fafd8b2e4d833c133deee2721abaa40d265e47"
    },
    "../../../../runtime/droidloom-supervisor/src/control_identity_native_leaf_metadata.rs": {
        "bytes": 16524,
        "sha256": "633f1df22d89103b8dc79856b1e79f86c5ccd725adc2005c4c6c1f73d557023e"
    },
    "../../../../runtime/droidloom-supervisor/src/control_identity_working_install.rs": {
        "bytes": 6216,
        "sha256": "d4c6f0360bcbcad02b555e1dd9e8420cc5a5b82e504b0871bcde95987c189ea2"
    },
    "../../../../runtime/droidloom-supervisor/src/control_progress.rs": {
        "bytes": 30286,
        "sha256": "9e159b3cb129d65901134ddd44a8515b465d88adfb9d2ae36f9da4297d15faaf"
    },
    "../../../../runtime/droidloom-supervisor/src/droidloom-early-observer.service": {
        "bytes": 587,
        "sha256": "f452f7178ef7e8a48bc0d89f46298cba4126ddf4ea65e1892a1471705b51874b"
    },
    "../../../../runtime/droidloom-supervisor/src/droidloom-instance-factory.service": {
        "bytes": 777,
        "sha256": "6d2f4476a86a234755078d72c83390a5730ba999d3f0b6127928af799fc6217b"
    },
    "../../../../runtime/droidloom-supervisor/src/droidloom-instance-launcher.service": {
        "bytes": 1002,
        "sha256": "087c358c6432eba43fe1047240f7012a07e3696b88cb1c0ad1c8185b11c6860a"
    },
    "../../../../runtime/droidloom-supervisor/src/droidloom-production.service": {
        "bytes": 1138,
        "sha256": "f8bf590dfefd0f516f829a99def3950901d9767970c0e31344f7404e57f15ade"
    },
    "../../../../runtime/droidloom-supervisor/src/lib.rs": {
        "bytes": 41098,
        "sha256": "f5e3e72d9e542503adc123aa4ae766df4c20487638e480a6ee6e910e757cd7fc"
    },
    "../../../../runtime/droidloom-supervisor/src/main_custody.rs": {
        "bytes": 20772,
        "sha256": "2ac0af6bad591370cb017b6358d8a8618b8a84724d9fbf49512858c5217d97d2"
    },
    "../../../../runtime/droidloom-supervisor/src/native_application_ui_browser.rs": {
        "bytes": 11653,
        "sha256": "2dde75b3e584a4d6d221f94a9e47deba6ee09e396bf59b6aa3c24aa8ffe0e8fb"
    },
    "../../../../runtime/droidloom-supervisor/src/native_application_ui_common.rs": {
        "bytes": 38547,
        "sha256": "908ea77da0e65ee9544fddf5b92b102eca6b739346991bb121f1dd38dccaf84b"
    },
    "../../../../runtime/droidloom-supervisor/src/native_application_ui_entry.rs": {
        "bytes": 46213,
        "sha256": "4a7bd98ce31f9e32eeb3ace4f18e275436a9aee9679ba592b64d8b479c7826b6"
    },
    "../../../../runtime/droidloom-supervisor/src/native_application_ui_family.rs": {
        "bytes": 32318,
        "sha256": "d88aea249fbd5c2d24ae40117b306a5b43f44caeab1a722a426d5fe8778129db"
    },
    "../../../../runtime/droidloom-supervisor/src/native_application_ui_family_controls.rs": {
        "bytes": 31617,
        "sha256": "67fe2ada9db5d3b1cf0fb0f175d186651aefb1f2759b14db0ee07ed9da2f4e03"
    },
    "../../../../runtime/droidloom-supervisor/src/native_application_ui_gateway.rs": {
        "bytes": 62825,
        "sha256": "8a06b7fcace7e28c84989e457d8f39feaf7cb8887e62abfdfb316e498170f909"
    },
    "../../../../runtime/droidloom-supervisor/src/native_application_ui_ime.rs": {
        "bytes": 11385,
        "sha256": "8ebedef407db59886cfebc6f0cd9a76eb1e83d532bce994fc101a66311abb4b3"
    },
    "../../../../runtime/droidloom-supervisor/src/native_application_ui_permissions.rs": {
        "bytes": 42411,
        "sha256": "8e3ed9ea57497f3a110f46d02de2703245c78c780e5d62fd8895877cbc151b2c"
    },
    "../../../../runtime/droidloom-supervisor/src/native_application_ui_protocol.rs": {
        "bytes": 45639,
        "sha256": "d5971a00119bb41f1ab7e37cc2d8401676abd1d1035e54f71ccef05a99de78dd"
    },
    "../../../../runtime/droidloom-supervisor/src/native_browser_reference.png": {
        "bytes": 647,
        "sha256": "0827a055c423abfa698dd7e0c5ecca742b831a3c95d01a089a4504886d7dd6b2"
    },
    "../../../../runtime/droidloom-supervisor/src/native_browser_reference.rs": {
        "bytes": 6442,
        "sha256": "dbbd73893b9fb6ff2c6661323bd9bc5e8832ef27bd65d071506d732bc948f229"
    },
    "../../../../runtime/droidloom-supervisor/src/native_contacts_fixture.rs": {
        "bytes": 4919,
        "sha256": "e4f6b4aef63f4cbfa47d1472f115b5c2047506c5dbad1d707321a972965c715f"
    },
    "../../../../runtime/droidloom-supervisor/src/native_family_controls.json": {
        "bytes": 27857,
        "sha256": "289e66a65fccd5add35b91c76311db0407d516e435e6176b314270589e5c40a9"
    },
    "../../../../runtime/droidloom-supervisor/src/native_feishu_readonly_contract.rs": {
        "bytes": 11794,
        "sha256": "9ed0d0983f1bf51def08ea586ebda19f093d4ab4ea740e24b43bd1f4391e64a0"
    },
    "../../../../runtime/droidloom-supervisor/src/native_gms_identity.rs": {
        "bytes": 16637,
        "sha256": "f749e149be7852d3b211483ef90f0f8c213e06e320a9a4f4b93c67408b394294"
    },
    "../../../../runtime/droidloom-supervisor/src/native_gms_identity_manifest.json": {
        "bytes": 50103,
        "sha256": "dc2db8a8e380e2a3e569a772c8f8db4bf22abf2617ea60b39103ce341c84b862"
    },
    "../../../../runtime/droidloom-supervisor/src/native_ime_binding.rs": {
        "bytes": 9293,
        "sha256": "80c9aba37a71c382b263f242171aa410fc6bfa30783cdd1f4efaabfcaca2d9f9"
    },
    "../../../../runtime/droidloom-supervisor/src/native_ime_contract.rs": {
        "bytes": 2448,
        "sha256": "7a9ba9c3efb75e5a569759f2c9a4da4f542d9a4bf4074a65c1c475221cc1946a"
    },
    "../../../../runtime/droidloom-supervisor/src/native_ime_receiver.rs": {
        "bytes": 36693,
        "sha256": "e0eb5735c5f5da8d58662c7cb5759e1f78bbc86422da5c9d8555a63b7155b0f2"
    },
    "../../../../runtime/droidloom-supervisor/src/native_leaf_apk_protocol.rs": {
        "bytes": 29451,
        "sha256": "8d0838110d5d6da7412f77463dab1cc8948ba1ac2f670fb50db12cb87cc2780c"
    },
    "../../../../runtime/droidloom-supervisor/src/native_leaf_baseline.rs": {
        "bytes": 16493,
        "sha256": "d212cfc3b838fc75ead5f33f67582ce401952cb486989b0b6927bc7913aa9410"
    },
    "../../../../runtime/droidloom-supervisor/src/native_leaf_baseline_channel.rs": {
        "bytes": 46881,
        "sha256": "800977b01e1c61b6911d6627979d1b45a086afc5a776ccb99fb6923219722f77"
    },
    "../../../../runtime/droidloom-supervisor/src/native_leaf_baseline_data.rs": {
        "bytes": 31838,
        "sha256": "1a2963792e4b35d4cb27a6a6b837372004e8eb398c0f77d73e8eafc71563d8fc"
    },
    "../../../../runtime/droidloom-supervisor/src/native_leaf_directory_metadata.rs": {
        "bytes": 16738,
        "sha256": "57ce314a385f4fa91353d93f4b8573131e7b2e8d7d6308f99932872a6d99b9dd"
    },
    "../../../../runtime/droidloom-supervisor/src/native_leaf_directory_metadata_transport.rs": {
        "bytes": 13997,
        "sha256": "8d35fe63fa19e301cc47cb7979cd1ef82d5f780167bea45899a8e914e1dc9291"
    },
    "../../../../runtime/droidloom-supervisor/src/native_leaf_engine.rs": {
        "bytes": 6754,
        "sha256": "ee74aa0f3c00ad1c7a3753b0fdde659df5c8576a523480958b9fc10b1797eeb9"
    },
    "../../../../runtime/droidloom-supervisor/src/native_leaf_fixture.rs": {
        "bytes": 41639,
        "sha256": "d9f602d3b4d02f7f37389423123653cd3e79bd52d247756f81457e4d3286cc42"
    },
    "../../../../runtime/droidloom-supervisor/src/native_leaf_fixture_material.rs": {
        "bytes": 11781,
        "sha256": "f20585486dad4302ee6b74b65600eea83fe32972ba4c0f8389bed9a24b8c2774"
    },
    "../../../../runtime/droidloom-supervisor/src/native_source_files.rs": {
        "bytes": 23997,
        "sha256": "be41b3b2283854747d8e941458cfe714da0b2346e8982da4c77eaa17d71be361"
    },
    "../../../../runtime/droidloom-supervisor/src/native_source_files_working.rs": {
        "bytes": 23434,
        "sha256": "137443094fc80f21db73ebec56488f0ca2bc3ef3bda58c29ba80bbd431ba99d7"
    },
    "../../../../runtime/droidloom-supervisor/src/native_working_contract.rs": {
        "bytes": 23686,
        "sha256": "0003aafe316709275784720882bd524c7543d738bc737760c209b21596291ad7"
    },
    "../../../../runtime/droidloom-supervisor/src/native_working_install.rs": {
        "bytes": 17010,
        "sha256": "e15a74145983fcf731786f62b2eeb8d5a7978617bbcfa88007514e8464a2717d"
    },
    "../../../../runtime/droidloom-supervisor/src/physical_qualification_budget.rs": {
        "bytes": 16432,
        "sha256": "10fdb80661a02ab535508e7d2598b76f2c5bdc7aa0cc30dfa0026770b6d4f5fe"
    },
    "../../../../runtime/droidloom-supervisor/src/physical_qualification_channel.rs": {
        "bytes": 38922,
        "sha256": "d2cb454f6f7043c78b29b1a73a3d83a1c9ed95091c0f97ee7ac676a54c25ee74"
    },
    "../../../../runtime/droidloom-supervisor/src/physical_qualification_owner.rs": {
        "bytes": 48270,
        "sha256": "ba10079c91a9153a8cd6979e1739904f6cbcc3617ee3e3311cde0e336e0c1dfb"
    },
    "../../../../runtime/droidloom-supervisor/src/physical_qualification_resources.rs": {
        "bytes": 7432,
        "sha256": "7c98f8283303846bdcf9426202a442e55cb979e7713fb86ce5a949af013e2d4d"
    },
    "../../../../runtime/droidloom-supervisor/src/prebuilt_native_helpers.rs": {
        "bytes": 42243,
        "sha256": "d9d8f8972f9d1a4ddaad8e490a0af1c2dcaafd30a733c8a2a3f7e8dd8e750174"
    },
    "../../../../runtime/droidloom-supervisor/src/production_application.rs": {
        "bytes": 37391,
        "sha256": "aa8acc2e935da99b60510a4dc39e9d87d9e1be0453f223ffe7f68350ca55c513"
    },
    "../../../../runtime/droidloom-supervisor/src/production_application_calendar_factory.rs": {
        "bytes": 11468,
        "sha256": "d187ad6359240b5aa226262c11d4bd9edbdb7e87a1f9b6b46b69f8510e774d4b"
    },
    "../../../../runtime/droidloom-supervisor/src/production_application_contacts.rs": {
        "bytes": 29573,
        "sha256": "347eb30acbe7462bfb721bc8b3fb62140fc1b3d00bc2383b00335e551e18ad34"
    },
    "../../../../runtime/droidloom-supervisor/src/production_application_contacts_snapshot.rs": {
        "bytes": 5825,
        "sha256": "0f6e36957a3422d362836b639f27aa713d5748c9c841281670f006e3f2e28b4f"
    },
    "../../../../runtime/droidloom-supervisor/src/production_application_exec_stop.rs": {
        "bytes": 31304,
        "sha256": "155c332c18abf90fb4590b4c2d840ae90372deb41927fa78df183b7a3fc3ddf2"
    },
    "../../../../runtime/droidloom-supervisor/src/production_application_factory_query.rs": {
        "bytes": 91355,
        "sha256": "672613e5bcfb058a6d3b7eae21800081115178cc5c2ab79cdb783d67ff25106e"
    },
    "../../../../runtime/droidloom-supervisor/src/production_application_operation.rs": {
        "bytes": 30676,
        "sha256": "e10fadfe6e10a463d840dc868d8fcc48427962b651a8a88265588dce228af5ec"
    },
    "../../../../runtime/droidloom-supervisor/src/production_application_protocol.rs": {
        "bytes": 18995,
        "sha256": "ba323b8c31455524e684efbce5a5a0082860370ed5bc19fccc477fa67cb1abe4"
    },
    "../../../../runtime/droidloom-supervisor/src/production_application_query_io.rs": {
        "bytes": 81504,
        "sha256": "e13c10a14a9e86cc7212f6d9ad74a69d17d45116421461a8911dd6565627539f"
    },
    "../../../../runtime/droidloom-supervisor/src/production_application_task_control.rs": {
        "bytes": 26867,
        "sha256": "aced584929da2a875f2f1517b7548b037498a7c2d8537ff2cc92cf4b47180863"
    },
    "../../../../runtime/droidloom-supervisor/src/production_application_task_ime.rs": {
        "bytes": 24291,
        "sha256": "9c16f133190804fc2ddfa4f213a6d478d7f31acde94bb99247232aa0cc7889e9"
    },
    "../../../../runtime/droidloom-supervisor/src/production_application_worker.rs": {
        "bytes": 27896,
        "sha256": "49ade3c82d21c142635975eb0d7b27127596cd17be5a8e6cb7031c4f51c96c4a"
    },
    "../../../../runtime/droidloom-supervisor/src/production_application_working_install.rs": {
        "bytes": 2290,
        "sha256": "aa45e938590a445f44f8e93ac1f83fcffcd2496365d43fd9376e830f7c18c83e"
    },
    "../../../../runtime/droidloom-supervisor/src/production_cgroup.rs": {
        "bytes": 69143,
        "sha256": "fe45335d9c8262473ec931eecc0b89fbf8d7c4908976ac5cb4fdd0a2789ac850"
    },
    "../../../../runtime/droidloom-supervisor/src/production_devices_early.rs": {
        "bytes": 11216,
        "sha256": "9d693a6d074d1bde2711ee24d1b22dc086a32c96d8654e8dda3a601a0e32f2ad"
    },
    "../../../../runtime/droidloom-supervisor/src/production_early_application.rs": {
        "bytes": 47023,
        "sha256": "7e9ae668086ea48268681903104a8babaae6a68842161951c67895059db508d1"
    },
    "../../../../runtime/droidloom-supervisor/src/production_early_application_control.rs": {
        "bytes": 78746,
        "sha256": "da0279f01699fa73ba2d8e82cd8ce5c420ee68e1728bd003dd6d8473597b2a99"
    },
    "../../../../runtime/droidloom-supervisor/src/production_early_cgroup.rs": {
        "bytes": 19774,
        "sha256": "73ddbedb93709803c5884c81ef25cb456b81c7b20c80d328891a2cc84c426675"
    },
    "../../../../runtime/droidloom-supervisor/src/production_early_generation.rs": {
        "bytes": 27082,
        "sha256": "1706b818f8e9667c44ff0b62e8279dbaaf0b6084a595a79fbd2ebb7d817df1da"
    },
    "../../../../runtime/droidloom-supervisor/src/production_early_lifecycle.rs": {
        "bytes": 30792,
        "sha256": "ee7e83c13c7eb4f96ddc4217bd3e6cadfa79caa2a40f240ece65fc8eee2c4c46"
    },
    "../../../../runtime/droidloom-supervisor/src/production_early_orderly.rs": {
        "bytes": 3868,
        "sha256": "fd87fe60e7110135e9e03e750d77ef78f59c9b08c13cca99f6896aebd619683a"
    },
    "../../../../runtime/droidloom-supervisor/src/production_early_query_assets.rs": {
        "bytes": 11857,
        "sha256": "6028cd31b5fe6b78a273b21819feb59a1dee531a0f7d08f6b6d8a43021542981"
    },
    "../../../../runtime/droidloom-supervisor/src/production_early_retirement.rs": {
        "bytes": 2944,
        "sha256": "8fb6f383c914e61b453beaf00d91f21b8e3b4d601706bbc0b19061ac94ba66a8"
    },
    "../../../../runtime/droidloom-supervisor/src/production_host_admission.rs": {
        "bytes": 191923,
        "sha256": "238897166d3506d16c967824c868d7fc64a0d85c9fe182c241413dcca6c28df5"
    },
    "../../../../runtime/droidloom-supervisor/src/production_instance_adoption.rs": {
        "bytes": 9237,
        "sha256": "f647ac60784776c728f9b1bf8717ab79155477854bd47903f45373e40dc29ae8"
    },
    "../../../../runtime/droidloom-supervisor/src/production_instance_factory.rs": {
        "bytes": 54317,
        "sha256": "ebaf1df2723c8b433132f5fc5c190ec89366913e7181103517d0bb4daa2bfe2f"
    },
    "../../../../runtime/droidloom-supervisor/src/production_instance_identity.rs": {
        "bytes": 18839,
        "sha256": "e1c6f9947dca2bb51d09e6f7c9ff595fbff2a2016d7d6d377c92fcd81aae95b3"
    },
    "../../../../runtime/droidloom-supervisor/src/production_instance_launcher.rs": {
        "bytes": 18314,
        "sha256": "ef9dea4f8668494cb41f75b3c503e2a18c9d02fa17c5b1fa4d8558dfd60c4943"
    },
    "../../../../runtime/droidloom-supervisor/src/production_instance_manager.rs": {
        "bytes": 21418,
        "sha256": "8cce11bec7821c37dbf2fd431bd1e96bc2a97e393a0a62160d4afab3069e321a"
    },
    "../../../../runtime/droidloom-supervisor/src/production_instance_manager_adoption.rs": {
        "bytes": 10309,
        "sha256": "2e31eaa410053d97c2bc0b3bd62f22fff905daca84d3220b28d34d1c3a1510cd"
    },
    "../../../../runtime/droidloom-supervisor/src/production_leaf_directory_metadata.rs": {
        "bytes": 38337,
        "sha256": "1b496f603e9117951342a3c142a17a5644d7c3af96eb5157bd2a1810a12fa5e4"
    },
    "../../../../runtime/droidloom-supervisor/src/production_leaf_directory_metadata_server.rs": {
        "bytes": 8582,
        "sha256": "88934b08138496f3404ba20fd4f8f98549e43cea5be04f18f2ef01b46f1fe1b9"
    },
    "../../../../runtime/droidloom-supervisor/src/production_mac.rs": {
        "bytes": 85051,
        "sha256": "581568c242a9cf92e4e6ecf6e3ebbaca67586fb5c731bb664fa0c8aca8726343"
    },
    "../../../../runtime/droidloom-supervisor/src/production_mac_self_attr.rs": {
        "bytes": 11858,
        "sha256": "4b09da80158464f3d6c1e07304795c02e0d865f9a435f0a87daabc63ec402adc"
    },
    "../../../../runtime/droidloom-supervisor/src/production_metadata_observer.rs": {
        "bytes": 50742,
        "sha256": "54e6f77cd38bacfd343fd9143a916f997092ced886f1880e852ed43ad341d96b"
    },
    "../../../../runtime/droidloom-supervisor/src/production_mounts_early.rs": {
        "bytes": 5219,
        "sha256": "6a43c397dde48e768f19c8eb8872e581983f5a6b8aa33919ed2d1fd124f004ec"
    },
    "../../../../runtime/droidloom-supervisor/src/production_native_fixture_slot.rs": {
        "bytes": 4871,
        "sha256": "bf8cf75c5554bef32b60f13328db6e847d52c883787aa1d7f0bcaf6a614ca625"
    },
    "../../../../runtime/droidloom-supervisor/src/production_native_ime_control.rs": {
        "bytes": 38926,
        "sha256": "47404fc9ff8f82ad21f22c929b7a44cb3244066e0f5a6641f420b07428573412"
    },
    "../../../../runtime/droidloom-supervisor/src/production_native_ime_execution.rs": {
        "bytes": 30724,
        "sha256": "4cb4705776665a26bb22ce8ecd5428707db34dd4cbab62e030b7c7cba3994535"
    },
    "../../../../runtime/droidloom-supervisor/src/production_native_leaf_apk_io.rs": {
        "bytes": 7399,
        "sha256": "799267dd0312ef21e437d935fd56fa58b1f6de22ffaad29207b551ae74419fae"
    },
    "../../../../runtime/droidloom-supervisor/src/production_native_leaf_fixture.rs": {
        "bytes": 17700,
        "sha256": "7f42ccdcc7a4b77d1d47344d15f3f2d09adaaf39c0b737ceae26a160f03e3e8d"
    },
    "../../../../runtime/droidloom-supervisor/src/production_persistent_data_early.rs": {
        "bytes": 4309,
        "sha256": "10ffb487ce12af74a39ff27e98129d32a837dcd133c9797e77bd4683c8158c9a"
    },
    "../../../../runtime/droidloom-supervisor/src/production_query_input_profile.rs": {
        "bytes": 4907,
        "sha256": "fb6be27770ae2bcdc49ca5e3ee145281ac0562762e8595d0d809ffe3b8e94c50"
    },
    "../../../../runtime/droidloom-supervisor/src/production_selection.rs": {
        "bytes": 25600,
        "sha256": "3ca5ebf07f2ec9e03c7cf66d54a20e5bb8c035b51f6bbe8bb5ff2920bfe6ea8f"
    },
    "../../../../runtime/droidloom-supervisor/src/production_unit_lifetime.rs": {
        "bytes": 27531,
        "sha256": "156297be8f9548f2e51022873b8c9b7e17d7e793ebab262e885864795050461f"
    },
    "../../../../runtime/droidloom-supervisor/src/production_working_apk_payload.rs": {
        "bytes": 20728,
        "sha256": "6a64b407346995c554be18d8a5f93bf2bf47e908031920e5219ec35bade7e9ff"
    },
    "../../../../runtime/droidloom-supervisor/src/production_working_payload_birth.rs": {
        "bytes": 25734,
        "sha256": "406d20940cee8ca3827993890d00d4cd33a51b3ddc0f6c95fa35d93271c3e209"
    },
    "../../../../runtime/droidloom-supervisor/src/working_preparation_budget.rs": {
        "bytes": 2948,
        "sha256": "e778e4170844f6c63c5993cf4b7e5a3d93f6c7e61441eaff00d1046a6c195ff0"
    },
    "../../../../runtime/droidloom-supervisor/src/working_qualification.rs": {
        "bytes": 23359,
        "sha256": "81b2e292281deafa45816d5c51fff100f199556262417f89b049ec1d935fc806"
    },
    "../../../../runtime/droidloom-supervisor/src/working_qualification_boot.rs": {
        "bytes": 20568,
        "sha256": "0ef35d346279c6a246355228a18a2758c1905365fc542441d118accdd12c32fa"
    },
    "../../../../runtime/droidloom-supervisor/src/working_qualification_evidence.rs": {
        "bytes": 4690,
        "sha256": "9f8b56d2bd6fe349df07e59c39ba6f4d86b3a983847d650d72f0c456e9465433"
    },
    "../../../../runtime/droidloom-supervisor/src/working_qualification_preparation_channel.rs": {
        "bytes": 14549,
        "sha256": "2b42c4e0143658f6fa471190a2e4116ae5448d11b683269a24df2eef0928e3fe"
    },
    "../../../../runtime/droidloom-supervisor/src/working_qualification_publication.rs": {
        "bytes": 19176,
        "sha256": "c085a125d3a3df79247a4decb56665aa00a87d29cc7ae41bf4b241ce11d9dfca"
    },
    "../../../../runtime/droidloom-supervisor/src/working_qualification_source.rs": {
        "bytes": 16209,
        "sha256": "32e842775660ab42eaee9b97b23b6a0947fd69077c683986ff6109eaffca41dd"
    },
    "../../../../runtime/droidloom-supervisor/src/working_qualification_source_locks.rs": {
        "bytes": 3628,
        "sha256": "8f49d83d0f954178848b482fd97b226b4a6e27e09b9e3cb4ef6e5927c4009a19"
    },
    "../../../../runtime/droidloom-supervisor/src/working_qualification_witness.rs": {
        "bytes": 5657,
        "sha256": "d5e07d57d4bff216a736d24902ba4b51112857ff108f87e0a4833a45336c352d"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/boot_native_remount.rs": {
        "bytes": 18483,
        "sha256": "6e16fc38ead0a8397854d99681a4093c37ca1f0a0ea469ebef5bc58c704d5408"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_original_label_journal.rs": {
        "bytes": 40377,
        "sha256": "7b4c3abf76858880dd418dea583977e12642f4a6aece84a62f2b1ae4767cdf27"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_original_label_plan.rs": {
        "bytes": 38732,
        "sha256": "76848df1d611e80e11a16ea9162a055687e077b1a40f63f8f2562ff000da4cc1"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_original_label_runtime.rs": {
        "bytes": 60930,
        "sha256": "b822f0e7afb24236c4f2adb3bc255dcbde757f9dd2f58150f4830ef2553d69d4"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_original_label_scope.rs": {
        "bytes": 38810,
        "sha256": "4674c63cc20956e74cad1a436c76f0eabca4d969f4aa494a4cd1ad10a63449bd"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_original_labels.rs": {
        "bytes": 36305,
        "sha256": "ebaf61c193c47465aa8ef9d1bc2af91d01d62443963fca3960806a40914a1459"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_original_once_files.rs": {
        "bytes": 113643,
        "sha256": "4c39be8c2cd3a37fe320f865127531c4ef1d15c2174579f8c7e0bd5a60bd2729"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_original_qualification.rs": {
        "bytes": 22265,
        "sha256": "e1ec6292f295c3ded373217c99191eb229dbd4247c5928cf0c74db68953d35af"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_original_returned_history.rs": {
        "bytes": 32937,
        "sha256": "d1ac541aa187d3c9851a0037e5a2b0662639a055936f31d1e3c5da74f9f38540"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_original_working_qualification.rs": {
        "bytes": 9192,
        "sha256": "03553aa258d832ba9374864bdd0fadfbe2a2bfdf261af6c5cf0922c33ad7ba62"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_current_evidence.rs": {
        "bytes": 49005,
        "sha256": "8d12ed99b92605b1bce0fb8f9e226e6b9f4a4b5d3c8c17210e789ff3df3a8930"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_current_labels.rs": {
        "bytes": 49476,
        "sha256": "5aff45fd1772856dd99ba00b0c9b1ad13b583fccb50c5fee68f0849ed882d2c7"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_current_layout.rs": {
        "bytes": 48532,
        "sha256": "4721071b24a07a2648b2072213906bd41dc3c8f5fcc6fb2e97d6e072dc11710a"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_current_metadata.rs": {
        "bytes": 47048,
        "sha256": "baa0aff4cc886dfce9120496086e186117a78c420b8991812ddc493a0bdd7151"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_current_return.rs": {
        "bytes": 104343,
        "sha256": "448992ed6da2e6f03c45d858fda17b04b5b53d1cb5e1bd33228d9d346a838d57"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_custody.rs": {
        "bytes": 10816,
        "sha256": "d563c6ac2e095975a779e1d3005a9a81ca25c43b55945aa88041be8cfe2ee132"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_dispatch.rs": {
        "bytes": 57188,
        "sha256": "6b9aa070fdee584649689aa3495db75c37b015b588870c17129062043b5e336c"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_label_writer.rs": {
        "bytes": 51035,
        "sha256": "84d0229e89e94e33e03107b16f3a963022fc1410fa889d3a8443937b6fe78196"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_leaf_directory_return.rs": {
        "bytes": 43359,
        "sha256": "5d2c47409bc8cee3bfd68fdfff8cc222ab69ccaea7b828d343bb9c1a1f148af3"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_leaf_publication_evidence.rs": {
        "bytes": 30751,
        "sha256": "e4011a3a2c9e0d8c7023078437fdd35170af4dbdea035fe4e043f2bff89fdf7e"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_materials.rs": {
        "bytes": 26426,
        "sha256": "dcfcf89483d7990800c5178cabdab4edc36130cbf4afcd32ded246da5b6ac041"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_recovery.rs": {
        "bytes": 14648,
        "sha256": "8993852f51602029e56c94d6d5c84b1b0ab244453d17a623d7325ccd09b77f34"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_retirement.rs": {
        "bytes": 50738,
        "sha256": "e66a6fe16952936bdabf5cddba2fa2e96b526ad03c0caf0c714d5453dbc56a33"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_return_data.rs": {
        "bytes": 30652,
        "sha256": "a3dfa6f9bc7cbc7edcd7b13b6a8eee26002029d7701f637680169e934ef691f7"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_return_dispatch.rs": {
        "bytes": 7870,
        "sha256": "f0f66446a9c1eed737b42c8d786045743406d0a47cc52cfdde254f8ca9607ffc"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_return_label_history.rs": {
        "bytes": 11496,
        "sha256": "d4cb94f70e6aa0754b2a91425dbcfca623492871bd378899c799f2cf10e57c8e"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_return_label_writer.rs": {
        "bytes": 37853,
        "sha256": "40def90ac77282c85853208bf8b4e9a1e773047fc0309f70debd3fbf2900c047"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_return_owner.rs": {
        "bytes": 30141,
        "sha256": "521ac0e58e2463f2efd2761e87756af00063fb0a7cfb3144afa5b6bdc37b5908"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_return_quiescence.rs": {
        "bytes": 46309,
        "sha256": "822ecd8dbb072bb272b27f77096a19a899ef1794615382aac57c9acd0ab332cc"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_return_sources.rs": {
        "bytes": 20110,
        "sha256": "f3ce8d68ee1ba7ae0d648a0833b02ea5c899e53a44bf4eb429d4c89e58c7b1b0"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_returned_label_proof.rs": {
        "bytes": 11176,
        "sha256": "c44004e906637485e2d54aed9d743c7eb1ac6684e1de7a1b9828ff593b916b74"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_runtime.rs": {
        "bytes": 44306,
        "sha256": "53715f6a7d34e76af61f13242e0e666aaac7d3c9a387155aec92018fbfa0af81"
    },
    "../../../../tools/droidloom-update/resources/ime-receiver/AndroidManifest.xml": {
        "bytes": 1149,
        "sha256": "99a8a02bf746fc7f76a7aff3c82c724470498890e33e340678018f76670d9d3b"
    },
    "../../../../tools/droidloom-update/resources/ime-receiver/ReceiverActivity.java": {
        "bytes": 15941,
        "sha256": "6249da2937efe62701ba9e07f3e81ee5168ac3d88854121c650b77b80f00d8ab"
    },
    "../../../../tools/droidloom-update/resources/ime-receiver/ReceiverStateProvider.java": {
        "bytes": 9311,
        "sha256": "31c96d4fd55cd5fa761b6f1a35279ccc0985cbc675c5598f92fec7ff0c52bc61"
    },
    "../../../../tools/droidloom-update/resources/ime-receiver/res/values/ids.xml": {
        "bytes": 291,
        "sha256": "2c0475c36b6c1b9dd3b5aed50f695dd7bc1fb9969cc401daf977f658b7597bc3"
    },
    "../../../../tools/droidloom-update/resources/ime-receiver/tests/sdk37-badging.txt": {
        "bytes": 711,
        "sha256": "00dbff9395ec49996f8c09d784817d1c98c2dddd9d30c88b5c76e89b03a21457"
    },
    "../../../../tools/droidloom-update/resources/ime-receiver/tests/sdk37-manifest.txt": {
        "bytes": 2777,
        "sha256": "c3b4009de8db749d5283c058cddda3f1e6b4096d4d271a2b97c70c8f31e4d7cb"
    },
    "../../../../tools/droidloom-update/resources/ime-receiver/tests/sdk37-permissions.txt": {
        "bytes": 33,
        "sha256": "ffeffc7fb85034300156cca578ef5bec6fba192ee5255eabfe7266602e034280"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/build.py": {
        "bytes": 37552,
        "sha256": "717a42367b8345c634720c19abe113913d6ec266f8e978d24aa0d7d1664a360c"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/ime-r1/MANIFEST.json": {
        "bytes": 40128,
        "sha256": "884658b55b1dfc97129d956284a4ec045799b8c5bf23941d32804982755c543d"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/ime-r1/source/AndroidManifest.xml": {
        "bytes": 1149,
        "sha256": "99a8a02bf746fc7f76a7aff3c82c724470498890e33e340678018f76670d9d3b"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/ime-r1/source/ReceiverActivity.java": {
        "bytes": 15941,
        "sha256": "6249da2937efe62701ba9e07f3e81ee5168ac3d88854121c650b77b80f00d8ab"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/ime-r1/source/ReceiverStateProvider.java": {
        "bytes": 9311,
        "sha256": "31c96d4fd55cd5fa761b6f1a35279ccc0985cbc675c5598f92fec7ff0c52bc61"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/ime-r1/source/ime_receiver.rs": {
        "bytes": 48536,
        "sha256": "cef385b6f579320ffa67f8a49635885dcb5cc9fcf660cb3ac79f10d6a3800ea6"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/ime-r1/source/res/values/ids.xml": {
        "bytes": 291,
        "sha256": "2c0475c36b6c1b9dd3b5aed50f695dd7bc1fb9969cc401daf977f658b7597bc3"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/state-r1/features/MANIFEST.json": {
        "bytes": 16943,
        "sha256": "943aa4b47117d5a164dd8f69fecbc3be975d936bb78d17a2eef3d0d1c4823c0f"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/state-r1/features/SOURCE.json": {
        "bytes": 2389,
        "sha256": "f6c5426f1363bd16d259a14676696e9353efd630d52b562481975e1d2a7782c8"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/state-r1/features/STATE-SOURCE.json": {
        "bytes": 15992,
        "sha256": "55aa42d39f0659449b50ebd257e9e0b57a0d832a7ebb49ab7b1920060bf665bb"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/state-r1/rotation/MANIFEST.json": {
        "bytes": 16172,
        "sha256": "69e35a784613abf7f63d1fe794d3b0cc47fd3d0b5b9d443f01534eabbf324a63"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/state-r1/rotation/SOURCE.json": {
        "bytes": 924,
        "sha256": "cf0fb33c74e066afcfc660bd9dadfafdd8cd5b77c361d649bf0680100c019193"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/state-r1/rotation/STATE-SOURCE.json": {
        "bytes": 15995,
        "sha256": "2c38c042ac2eea340faf0e2203b7c1cc6acd115fcccb0bcbb5f783df9d33c503"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/state-r1/saf/MANIFEST.json": {
        "bytes": 16781,
        "sha256": "5b965fdab8fd49af9686854fb65f7ce0442e83f716752802ede2f646cc429dbb"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/state-r1/saf/SOURCE.json": {
        "bytes": 2281,
        "sha256": "a6ac2ec4a91930e573bca80b712738a7db647036a9ba86b3d2f169cd55b7123a"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/state-r1/saf/STATE-SOURCE.json": {
        "bytes": 15851,
        "sha256": "d11880a5c19c7783b5d7b130f081740887e559891aee0fc3ebda0cb3f339cb2b"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/state-r1/video/MANIFEST.json": {
        "bytes": 16071,
        "sha256": "ce4e38dd0c556987330d700a3130e22e898bd649fd50c2ceb4a352059031c13b"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/state-r1/video/SOURCE.json": {
        "bytes": 1053,
        "sha256": "c06e5e21187d5b5b3a813b9d70e23f20ac0a51092cc530b79b289fa01b7c7552"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/products/state-r1/video/STATE-SOURCE.json": {
        "bytes": 16188,
        "sha256": "1b3bb25444ed190edac68bb7ff95e72d2ff16ea271c192ca4349a185c7aa68c2"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/sources/features/documents_build.py": {
        "bytes": 17202,
        "sha256": "b7b4f3865086ffa5378b570c52e49093e3f2adf9ca1bd4b3b57b224adce42d2f"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/sources/saf/documents_build.py": {
        "bytes": 17156,
        "sha256": "256ac387cf2ddba7df575b604383af96837dc1aa67c77a8f443c588f5b410141"
    },
    "../../../../tools/droidloom-update/resources/prebuilt-helpers/sources/state/FixedStateProvider.java": {
        "bytes": 11630,
        "sha256": "f64e47dd052a3dd60e912c69d79ce075fbd88baea1d4db29a3dab3ad02dd3545"
    },
    "../../../../tools/droidloom-update/resources/working-preparation/apps41/NORMAL-INPUT-VERIFICATION.json": {
        "bytes": 129840,
        "sha256": "78a512d9cf3465613b2f4ccd79de656a4280dee37311e8c6958a6136f2bf2513"
    },
    "../../../../tools/droidloom-update/resources/working-preparation/apps41/SELECTED41.json": {
        "bytes": 592108,
        "sha256": "4abd5c5d0a8ac89e739b2ba6dd508435a1d355b9ce975ba5ceacb50c1ee4a4a0"
    },
    "../../../../tools/droidloom-update/src/ime_receiver.rs": {
        "bytes": 52121,
        "sha256": "7b11cc46d4041815393317d17268ad0451e6380e634bc5a7b6cddac732bb294b"
    },
    "../../../../tools/droidloom-update/src/main.rs": {
        "bytes": 73635,
        "sha256": "eb9eac5b07cb3c6f952fd6fb7d48db6d49f139298d4c709fb83b2c14f91b86f7"
    },
    "../../../../tools/droidloom-update/src/policy_tools.rs": {
        "bytes": 32525,
        "sha256": "feec6333a681c66e5e08624ebe41d95091d3b00aa43f9f179c702f12df2f8ca9"
    },
    "../../../../tools/droidloom-update/src/working_prebuilt_helpers.rs": {
        "bytes": 8804,
        "sha256": "1c94b217b8071b0e2503c08eefe96400cac66ed2d130a1d8c779a756ea4ac01a"
    },
    "../../../../tools/droidloom-update/src/working_prebuilt_inputs.rs": {
        "bytes": 11216,
        "sha256": "dfbf284a205b91f62d4c50f93db5ab2273dcd970afdc907bafdbdde052c90614"
    },
    "../../../../tools/droidloom-update/src/working_preparation_apks.rs": {
        "bytes": 15340,
        "sha256": "c01f3395a5affe189d837483301e5f72c35f237651110ce8fb2dc41885f93294"
    },
    "../../../../tools/droidloom-update/src/working_preparation_materials.rs": {
        "bytes": 13778,
        "sha256": "3b7de07cafe00ad29ff7cf424a8cd47eba80111e1fc84b257f103f08ab77b92c"
    },
    "apparmor/droidloom-instance-factory": {
        "bytes": 11483,
        "sha256": "1d885307d78f323147c26d38703d9e194e7073148eefc4a3c2207faac9eab69a"
    },
    "apparmor/droidloom-production-android": {
        "bytes": 3332,
        "sha256": "d329e79d1f58ed233335f0be91954e2b06479b91e4c20c84e588a8f17f2ae243"
    },
    "apparmor/droidloom-production-broker": {
        "bytes": 24814,
        "sha256": "21d9c79325eaea0ef46768d09401a80421b3d5771702432fc151b98592fb45f9"
    },
    "apparmor/droidloom-working-application": {
        "bytes": 17328,
        "sha256": "d212578b20ef372643da9e07a01db130db5ac663f033636cf9f385129962ea3a"
    },
    "apparmor/droidloom-working-privateprep": {
        "bytes": 29159,
        "sha256": "643d96abe724226419927bf7b99ac7d663fb6db40f78bdc6e2991082b06434c9"
    },
    "apparmor/droidloom-working-qualification": {
        "bytes": 8428,
        "sha256": "11ad279abf4dd3aab2f74dc0cf5ddba8e28d769566d850eda9802a237040ffc1"
    },
    "apparmor/droidloom-working-qualification-return": {
        "bytes": 3906,
        "sha256": "f55df8787c44ccfb79243949696ec6ca37c4c3b6afb50546c2da2d3659989e6a"
    },
    "compile_shared_kernel_policy.py": {
        "bytes": 141996,
        "sha256": "1a41864977ad889af444eda0b1a51cd2df985fc77c8a616b1f9988024468f018"
    },
    "cp3a-kernel-handle-inputs.json": {
        "bytes": 2082,
        "sha256": "14d8d611f89142db2627602987ac56b86bc77c28146d032e944400731f96a2e4"
    },
    "derive_native_kmod_static_policy.py": {
        "bytes": 39553,
        "sha256": "33adbc1cf5d28e1e1c436624f2ddaf348345c8c4cf4b3c44237f86cf138aa014"
    },
    "derive_native_tmpfiles_policy.py": {
        "bytes": 64896,
        "sha256": "5839416c77a205a147726d324c0a85de2a592a38995649100d45a3494a829d1c"
    },
    "empty-meituan-source.json": {
        "bytes": 7752,
        "sha256": "e2621089d3927dac1b1063e144c0b3f4b3576b6227aeaa0bbbca65496bfa33df"
    },
    "linux-application-roles.cil": {
        "bytes": 12245,
        "sha256": "23fb063822c867beeafa3fa82fab90af9955e966f7289755ed89038c709eed5d"
    },
    "linux-fixed-metadata-observer.cil": {
        "bytes": 7463,
        "sha256": "3ca8f5dbdfab9a6449cc10953b462d408cc9ffb479d567311159332855b59a60"
    },
    "linux-fixture-state.cil": {
        "bytes": 8106,
        "sha256": "8403c0260b7cdcdf5fe2f63e7fea3d4a31fc0a09512bf829c3bf1003c0a6f0ea"
    },
    "linux-ime-control.cil": {
        "bytes": 5644,
        "sha256": "a3b2a770c27fd1adeae18dd21a0cbc6627cdaf6e168e4a05b7a9099f993216ba"
    },
    "linux-native-apk.cil": {
        "bytes": 9697,
        "sha256": "c61ba1a38073472cf17812116f96bbe5ddba5bab1e65ce3e675fa57783e6c1a5"
    },
    "linux-query-owner.cil": {
        "bytes": 17912,
        "sha256": "b6a381d6b7e9584444a33c095a47df71e8f85131df8c5b4b4beeaa69e174ac11"
    },
    "linux-service-file_contexts": {
        "bytes": 2557,
        "sha256": "cf5afe7e4c668760a54ed6cd06ffec58d42856e1f028f8832fc29b9b9416d814"
    },
    "native-apk-source.json": {
        "bytes": 35893,
        "sha256": "c6bfd21612e3a10af41c2d14d84f2d4dd64edb8e54d944a9665d8477a8a66018"
    },
    "native-audio-source.json": {
        "bytes": 10844,
        "sha256": "7f44b189d7b00128bc85d8c96deb6d49df8aae149033b276b9186ce714142b71"
    },
    "native-engine-observer-source.json": {
        "bytes": 55080,
        "sha256": "38c7ffb15d9df1010868df4bb94191f98a0d198b476de148402f4b2eaab2b726"
    },
    "native-kmod-static-source.json": {
        "bytes": 10876,
        "sha256": "8a810050b12fa8d0f8b3d992c277d977163156a8f2d869d37d0d2c812acb80dd"
    },
    "native-remount-source.json": {
        "bytes": 5185,
        "sha256": "338c21bf6cd04661c879f91f7012394985724de3937bc7b1f3918e7a620d2aaa"
    },
    "native-tmpfiles-source.json": {
        "bytes": 40470,
        "sha256": "3a0d3185dda2e645f2947c3ff73dbc1633a6de2a81b5888d043e9d9860451d6a"
    },
    "native-user-cgroups.json": {
        "bytes": 1852,
        "sha256": "266164a91680bf24bbd0b5bf86d9dd81dc51ab410502e45d3065fa28ddb0ea6e"
    },
    "original-once-source.json": {
        "bytes": 3574,
        "sha256": "8819643d88cccbce64e95f59383eaf302369f9557b417734e5d044f47a47e1df"
    },
    "pocket4-linux-board.cil": {
        "bytes": 20390,
        "sha256": "2245df0c3592277dd49f30a646578c083596a8aff8e310a68aa09ef734855ae9"
    },
    "production-commit-source.json": {
        "bytes": 10296,
        "sha256": "dfd51b69ea8c25d5d549ea6bcb01c0e21ff50c7ad7e356123a8bd86da20ae9ee"
    },
    "test_fixture_state.py": {
        "bytes": 12884,
        "sha256": "e13026e6e157a9928f961eb1605cc7ad6562b8bd7cc0a4c0a2faf1b278204c2b"
    },
    "test_native_ime_control.py": {
        "bytes": 11521,
        "sha256": "a7a0f7e75d8aaa8b969e031c96ce89e403ae1da8a592e4ceaabedc322894d7c6"
    },
    "test_working_qualification.py": {
        "bytes": 49337,
        "sha256": "bf353123fcd26b8adb57894fd2debcaee89695351204d83d1a22ab841f325e50"
    },
    "ubuntu-dbus.cil": {
        "bytes": 6131,
        "sha256": "4191264276c0d8d9a531d9a6b266aef2e9fb8bf68096f9f54175c48fb9d2db2e"
    },
    "ubuntu-real-root-file_contexts": {
        "bytes": 40622,
        "sha256": "19b8ad6a14222e18566a13d61f40e610666f7232a3a0723216f88a958bf10b4f"
    },
    "ubuntu-systemd-unit-status.cil": {
        "bytes": 2228,
        "sha256": "5d6cbabec2063cf885b42cf796e7eb2e80a19c9eec08c02d48a1626d864d49e5"
    },
    "ubuntu-working-qualification.cil": {
        "bytes": 50515,
        "sha256": "a2f1530db9c9c0abba3add6db3d59da651ac11f71548b3f67b572cec9741e1b1"
    },
    "verify_fixture_state.py": {
        "bytes": 27777,
        "sha256": "9a67c042fdfc91d8a04ef077660ef5b42ebcf0d20865072800bbe1bbf9371e15"
    },
    "verify_native_apk.py": {
        "bytes": 44960,
        "sha256": "7b7d0af91e3c0edecc88b9cc8262667b8bfa987ea6267176d460f3885a989e94"
    },
    "verify_native_entropy.py": {
        "bytes": 7902,
        "sha256": "7a180839c8bb8e72e7faf789a03b500b25cc583e39a8e46ba13e5edf1b85defa"
    },
    "verify_native_ime_control.py": {
        "bytes": 23547,
        "sha256": "73f48ce3662975c44712e0ba634b6aebcd64e5701a0d5e4c9e31245aa9b028f1"
    },
    "verify_native_original_projection.py": {
        "bytes": 41414,
        "sha256": "be9d05a344b9a832f039444286c3faab56b0099a5fa0c9ad66a933f8e0ec7a9c"
    },
    "verify_production_commit.py": {
        "bytes": 31800,
        "sha256": "1c76cbf3a7d3b6ea2bb82322e1168a9e38a1a6516e88a45f869c71e45674d089"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_file_custody.rs": {
        "bytes": 66528,
        "sha256": "c352acf21ccc25fce14fede846572eb39153c43f6df89d17b17a768756a8233e"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_files.rs": {
        "bytes": 16240,
        "sha256": "91bf833800514946885ccf7c046fd43ec5a86a1607a0e4564bf44129d381aeea"
    },
    "../../../../tools/droidloom-ubuntu-fixture/src/cold_working_return_files.rs": {
        "bytes": 12674,
        "sha256": "fd95d3d0878160bb9d0c3b6521eb9fd21452db4cb2db50bc73c8d98868c18170"
    },
    "../../../../runtime/droidloom-supervisor/src/droidloom-manager-label.service": {
        "bytes": 688,
        "sha256": "950117ce47fbbc389de135d346f7c7c0e20e025565065a1f498e1f2b4d9d376c"
    },
    "../../../../packaging/systemd/user/droidloom-production-desktop.service": {
        "bytes": 681,
        "sha256": "6295f71619f19e2fb39599d6c6c3ba0a8f5312a3f2564f65802dbe06345df4bd"
    },
    "../../../../packaging/systemd/user/droidloom-production-audio.service": {
        "bytes": 666,
        "sha256": "68a06b85d8e63b8eb346f14314f2e97a3adc87547132c5a2ef77f8ef44700260"
    },
    "../../../../runtime/droidloom-applications/src/family_news_navigation.rs": {
        "bytes": 54166,
        "sha256": "18f4961e4db663ae9b9c41d83c1752ffc0d881ac7b902cbfeaf23d92951460b8"
    }
}

LEVELS = ("s0", "s0:c0", "s0:c1,c512", "s0:c0.c1023")
FLOW_TAGS = frozenset(("allow", "auditallow", "dontaudit", "allowx",
                       "auditallowx", "dontauditx"))
TRANSITION_TAGS = frozenset(("typetransition", "typechange", "typemember", "rangetransition"))
CONTEXT_TAGS = frozenset(("genfscon", "filecon", "portcon", "nodecon", "netifcon",
                         "fsuse", "pirqcon", "iomemcon", "ioportcon", "pcidevicecon",
                         "devicetreecon", "sidcontext"))
MAX_MATRIX_ROWS = 250000


def _forms(text):
    result = []
    for raw in text.splitlines():
        line = raw.strip()
        if line and not line.startswith(";"):
            form = parse_expression(line)
            if not isinstance(form, list) or not form:
                raise ValueError("Malformed working policy export")
            result.append(form)
    return result


def _canonical(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def _hash(value):
    return hashlib.sha256(_canonical(value).encode()).hexdigest()


class _Index:
    """Strict concrete expansion for a binary export, including negative sets."""
    def __init__(self, forms):
        self.types = {f[1] for f in forms if f[0] == "type" and len(f) == 2}
        self.attributes = {f[1] for f in forms if f[0] == "typeattribute" and len(f) == 2}
        self.definitions = defaultdict(list)
        self.roles = defaultdict(set)
        self.classes = {}
        common, inherited = {}, {}
        for f in forms:
            if f[0] == "typeattributeset":
                if len(f) != 3:
                    raise ValueError("Malformed working type membership")
                self.definitions[f[1]].append(f[2])
            elif f[0] == "roletype":
                if len(f) != 3 or f[2] not in self.types:
                    raise ValueError("Nonconcrete working role binding")
                self.roles[f[2]].add(f[1])
            elif f[0] in ("common", "class"):
                if len(f) != 3 or not isinstance(f[2], list) or any(
                        not isinstance(n, str) for n in f[2]):
                    raise ValueError("Malformed working class declaration")
                (common if f[0] == "common" else self.classes)[f[1]] = set(f[2])
            elif f[0] == "classcommon":
                if len(f) != 3:
                    raise ValueError("Malformed working common class")
                inherited[f[1]] = f[2]
        for name, base in inherited.items():
            if name not in self.classes or base not in common:
                raise ValueError("Unknown working inherited class")
            self.classes[name].update(common[base])
        self._cache = {}

    def members(self, expression, active=()):
        if isinstance(expression, str):
            if expression in self.types:
                return frozenset((expression,))
            if expression in self._cache:
                return self._cache[expression]
            if expression in active or expression not in self.definitions:
                raise ValueError("Unknown/cyclic working attribute: " + expression)
            result = frozenset().union(*(
                self.members(v, (*active, expression))
                for v in self.definitions[expression]))
            self._cache[expression] = result
            return result
        if not isinstance(expression, list):
            raise ValueError("Invalid working membership")
        if not expression:
            return frozenset()
        op, *args = expression
        if op == "all":
            if args:
                raise ValueError("Invalid working all set")
            return frozenset(self.types)
        if op == "not":
            if len(args) != 1:
                raise ValueError("Invalid working complement")
            return frozenset(self.types) - self.members(args[0], active)
        if op in ("and", "or", "xor"):
            if not args or (op == "xor" and len(args) != 2):
                raise ValueError("Invalid working Boolean set")
            values = [self.members(v, active) for v in args]
            if op == "and":
                return frozenset.intersection(*values)
            if op == "xor":
                return values[0] ^ values[1]
            return frozenset().union(*values)
        return frozenset().union(*(self.members(v, active) for v in expression))

    def expected(self, expression):
        if isinstance(expression, str) and expression in GROUPS:
            return GROUPS[expression]
        # The two pre-existing public attributes retain their old projected
        # membership. They cannot silently acquire any of this component's types.
        if expression in ("p4_linux_native_public_files", "droidloom_package_config_parents"):
            result = self.members(expression)
            if result & OWNED:
                raise ValueError("Working types entered an old public file attribute")
            return result
        if isinstance(expression, str) and expression in self.types:
            return frozenset((expression,))
        raise ValueError("Unreviewed expected working attribute: " + str(expression))


def _contains_owned(value):
    if isinstance(value, list):
        return any(_contains_owned(x) for x in value)
    return value in OWNED


def _xvalues(expr):
    if isinstance(expr, str):
        n = int(expr, 0)
        if not 0 <= n <= 65535:
            raise ValueError("Working ioctl exceeds the selected u16 ABI")
        return {n}
    if not isinstance(expr, list) or not expr:
        raise ValueError("Invalid working ioctl expression")
    if expr[0] == "range":
        if len(expr) != 3:
            raise ValueError("Invalid working ioctl range")
        lo, hi = (int(n, 0) for n in expr[1:])
        if not 0 <= lo <= hi <= 65535:
            raise ValueError("Invalid working ioctl bounds")
        return set(range(lo, hi + 1))
    if expr[0] == "not":
        if len(expr) != 2:
            raise ValueError("Invalid working ioctl complement")
        return set(range(65536)) - _xvalues(expr[1])
    return set().union(*(_xvalues(v) for v in expr))


def _project(forms, index, *, expected=False):
    """All raw authority with any owned endpoint, not just selected positives."""
    resolve = index.expected if expected else index.members
    matrix = defaultdict(set)
    transitions, contexts = set(), set()
    for f in forms:
        tag = f[0]
        if tag in FLOW_TAGS:
            if len(f) != 4 or not isinstance(f[3], list):
                raise ValueError("Unmodeled working raw rule")
            sources = resolve(f[1])
            targets = None if f[2] == "self" else resolve(f[2])
            if not (sources & OWNED) and not (targets is not None and targets & OWNED):
                continue
            if tag.endswith("x"):
                if len(f[3]) != 3 or f[3][0] != "ioctl" or f[3][1] not in index.classes:
                    raise ValueError("Unmodeled working extended permission")
                kind, values = f[3][1], _xvalues(f[3][2])
            else:
                if len(f[3]) != 2 or f[3][0] not in index.classes:
                    raise ValueError("Unknown working permission class")
                kind, names = f[3]
                if not isinstance(names, list) or not set(names) <= index.classes[kind]:
                    raise ValueError("Unknown working permission")
                values = set(names)
            for source in sources:
                for target in ({source} if targets is None else targets):
                    if source in OWNED or target in OWNED:
                        matrix[(tag, source, target, kind)].update(values)
                        if len(matrix) > MAX_MATRIX_ROWS:
                            raise ValueError("Working authority matrix exceeds its bound")
        elif tag in TRANSITION_TAGS:
            if len(f) not in (5, 6):
                raise ValueError("Unmodeled working transition")
            sources, targets = resolve(f[1]), resolve(f[2])
            output = f[-1]
            if sources & OWNED or targets & OWNED or _contains_owned(output):
                if tag != "typetransition" or not isinstance(output, str) or output not in index.types:
                    raise ValueError("Working actor gained an unreviewed transition")
                for source in sources:
                    for target in targets:
                        if source in OWNED or target in OWNED or output in OWNED:
                            transitions.add((tag, source, target, f[3],
                                             f[4] if len(f) == 6 else "", output))
        elif tag in ("typepermissive", "typebounds") and _contains_owned(f):
            raise ValueError("Working authority became permissive or unreviewed bounded")
        elif tag in CONTEXT_TAGS and _contains_owned(f):
            contexts.add(_canonical(f))
        elif tag in ("constrain", "mlsconstrain", "validatetrans", "mlsvalidatetrans"):
            if _contains_owned(f) or any(
                    ("p4_working_" in token)
                    for token in _atoms(f)):
                raise ValueError("Working policy introduced a private constraint exception")
        elif tag not in ("type", "typeattribute", "typeattributeset", "roletype",
                         "class", "common", "classcommon", "expandtypeattribute"):
            # A conditional or another wrapper can contain an owned allow without
            # naming its endpoint at the top level. Reject the whole unmodeled
            # statement; never silently omit its nested authority from the matrix.
            if any(token in OWNED or
                   (token in index.definitions and index.members(token) & OWNED)
                   for token in _atoms(f)):
                raise ValueError("Unmodeled statement contains working authority")
    return {k: frozenset(v) for k, v in matrix.items() if v}, transitions, contexts


def _atoms(value):
    if isinstance(value, list):
        for item in value:
            yield from _atoms(item)
    else:
        yield value


def _validate_membership(index):
    if len(OWNED) != 27 or not OWNED <= index.types:
        raise ValueError("The fixed 27-type working authority is incomplete")
    for group, expected in GROUPS.items():
        if (group in DERIVATION_ONLY_GROUPS and
                group not in index.attributes and group not in index.definitions and
                group not in index.types):
            continue
        if index.members(group) != expected:
            raise ValueError("Working closed membership differs: " + group)
    if index.members("p4_linux_procs") & OWNED != HOSTS:
        raise ValueError("Working Linux process membership differs")
    if index.members("p4_linux_data") & OWNED != DATA:
        raise ValueError("Working Linux object membership differs")
    if index.members("p4_handle_owner") & OWNED != HOSTS:
        raise ValueError("Working namespace handle ownership differs")
    # This source-only boundary can be omitted by the normal link after its
    # neverallows are checked. A retained group must contain exactly the old
    # hosts/objects and the new empty-payload role, never the r-role label child.
    board = "p4_all_board_owned"
    if (board in index.attributes or board in index.definitions or board in index.types):
        if index.members(board) & OWNED != HOSTS | DATA | EMPTY_DATA | {BIRTH}:
            raise ValueError("Working board-owned boundary differs")
    for group in ("domain", "coredomain", "mlstrustedsubject", "mlstrustedobject",
                  "netdomain", "p4_linux_native_processes", "p4_linux_mac_roles"):
        if index.members(group) & OWNED:
            raise ValueError("Working authority inherited a forbidden group: " + group)
    for name in OWNED:
        # The normal binary binds object_r to every concrete type, including
        # process types. Its process-role membership remains independently fixed.
        expected = {"object_r"}
        if name in SUBJECTS:
            expected.add("r" if name == LABELER else "system_r")
        if index.roles[name] != expected:
            raise ValueError("Working type has an unreviewed role: " + name)


def _fixed_aliases(here):
    from verify_original_once import fixed_native_aliases
    from derive_native_remount_policy import ALIASES as remount
    from derive_native_logind_state_policy import ALIASES as logind
    from derive_native_netplan_policy import ALIASES as netplan
    from derive_native_sysusers_policy import ALIASES as sysusers
    from derive_observed_client_policy import ALIASES as observed_client
    current = {
        "derive_native_remount_policy.py": remount,
        "derive_native_logind_state_policy.py": logind,
        "derive_native_netplan_policy.py": netplan,
        "derive_native_sysusers_policy.py": sysusers,
        "native-console-setup.json": json.loads(
            (here / "native-console-setup.json").read_text())["aliases"],
    }
    if current != EXTRA_ALIAS_PROVIDERS:
        raise ValueError("Working fixed normal alias providers changed")
    rows = [*fixed_native_aliases(), *(r for group in current.values() for r in group)]
    if rows != FIXED_ALIASES or len(rows) != 64:
        raise ValueError("Working fixed normal alias roster differs")
    keys = {(r["target"], r["class"]) for r in rows}
    if len(keys) != len(rows) or any((r["source"], r["class"]) in keys for r in rows):
        raise ValueError("Working aliases are repeated, cyclic or chained")
    if observed_client != [{"source": "droidloom_public_control_client_exec",
                            "target": "p4_linux_observed_client_exec_t", "class": kind}
                           for kind in ("file", "dir")]:
        raise ValueError("Working public-client object alias differs")
    return [*rows, *observed_client]


FIXED_DEVICE_VIEWS = [
    {"source": "device", "target": "p4_linux_tmpfiles_static_dir_t", "class": "dir"},
    {"source": "device", "target": "p4_linux_tmpfiles_static_node_t", "class": "chr_file"},
]
FIXED_UEVENT_SOURCES = (
    "sysfs", "sysfs_devices_system_cpu", "sysfs_hwrandom",
    "sysfs_loop", "sysfs_net", "sysfs_uprobe",
)


def _fixed_device_views(here):
    from derive_native_tmpfiles_policy import DEVICE_VIEWS, contract
    if DEVICE_VIEWS != FIXED_DEVICE_VIEWS:
        raise ValueError("Working normal device views differ")
    contract(here)
    return [dict(row) for row in FIXED_DEVICE_VIEWS]


def _fixed_native_views(here):
    from derive_native_uevent_policy import mapping
    expected = [{"source": source, "target": "p4_native_uevent_" + source}
                for source in FIXED_UEVENT_SOURCES]
    if mapping(here / "native-uevent-labels.json") != expected:
        raise ValueError("Working normal uevent views differ")
    return [*_fixed_device_views(here),
            *(dict(row, **{"class": "file"}) for row in expected)]


def _expectation(index, aliases, native_views=()):
    matrix, transitions, contexts = _project(
        _forms(FIXED_ACL + INHERITED_ACL + NATIVE_APK_CLIENT_ACL + LEAF_METADATA_CLIENT_ACL + PAYLOAD_BIRTH_ACL + EMPTY_ACL + PERMANENT_HANDOFF_ACL),
        index, expected=True)
    matrix = defaultdict(set, {k: set(v) for k, v in matrix.items()})
    base = {k: frozenset(v) for k, v in matrix.items()}
    for row in aliases:
        for subject in SUBJECTS:
            values = base.get(("allow", subject, row["source"], row["class"]), ())
            matrix[("allow", subject, row["target"], row["class"])].update(values)
    # These two normal producers retain an existing source/class vector.
    # They are distinct from the 66 object aliases. The watchdog label child
    # is explicitly excluded by the normal tmpfiles producer; only the four
    # existing native working hosts participate in these read-only views.
    for row in native_views:
        for subject in HOSTS:
            values = base.get(("allow", subject, row["source"], row["class"]), ())
            matrix[("allow", subject, row["target"], row["class"])].update(values)
    # The original normal console producer gives actual dynamic-loader clients
    # this one immutable loader cache. Its independent source/type is fixed above.
    for subject in HOSTS | {BIRTH}:
        matrix[("allow", subject, "p4_linux_console_ld_cache_native_config_t", "file")].update(
            ("getattr", "open", "read", "map"))
    return {k: frozenset(v) for k, v in matrix.items() if v}, transitions, contexts


def _compare(actual, wanted):
    for label, observed, expected in zip(("raw authority", "transitions", "contexts"), actual, wanted):
        if observed != expected:
            if isinstance(observed, dict):
                changed = [list(k) for k in sorted(set(observed) | set(expected))
                           if observed.get(k, frozenset()) != expected.get(k, frozenset())]
            else:
                changed = sorted(observed ^ expected)
            raise ValueError("Working " + label + " differs: " + repr(changed[:12]))



# The one new edge between pre-existing types is independently fixed here.
# Do not copy a candidate's observed permissions into the expected table.
UNIT_READER_PAIR = ("p4_linux_user_manager_t", "p4_linux_production_unit_file_t")
UNIT_READER_ACL = "(allow p4_linux_user_manager_t p4_linux_production_unit_file_t (file (getattr open read)))"
UNIT_FILE_CONTEXTS = (
    r"/etc/systemd/system/droidloom-production\.service -- u:object_r:p4_linux_production_unit_file_t:s0",
    r"/usr/lib/systemd/user/droidloom-production-desktop\.service -- u:object_r:p4_linux_production_unit_file_t:s0",
)


def _unit_file_contexts(text):
    lines = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line and ":p4_linux_production_unit_file_t:" in line:
            lines.append(line)
    if sorted(lines) != sorted(UNIT_FILE_CONTEXTS):
        raise ValueError("Fixed system/desktop unit file contexts differ")
    return lines


def _unit_reader_projection(forms, index, *, expected=False):
    resolve = index.expected if expected else index.members
    matrix = defaultdict(set)
    wanted_source, wanted_target = UNIT_READER_PAIR

    def inspect(form, nested=False):
        if not isinstance(form, list) or not form:
            return
        tag = form[0]
        if not isinstance(tag, str):
            for child in form:
                if isinstance(child, list):
                    inspect(child, True)
            return
        if tag in FLOW_TAGS or tag in TRANSITION_TAGS:
            if len(form) < 4:
                raise ValueError("Unmodeled fixed unit-reader rule")
            sources = resolve(form[1])
            targets = sources if form[2] == "self" else resolve(form[2])
            if wanted_source not in sources or wanted_target not in targets:
                return
            if nested or tag in TRANSITION_TAGS:
                raise ValueError("Unmodeled fixed unit-reader authority")
            if len(form) != 4 or not isinstance(form[3], list):
                raise ValueError("Unmodeled fixed unit-reader permission")
            if tag.endswith("x"):
                if len(form[3]) != 3 or form[3][0] != "ioctl" or form[3][1] not in index.classes:
                    raise ValueError("Unmodeled fixed unit-reader ioctl")
                kind, values = form[3][1], _xvalues(form[3][2])
            else:
                if len(form[3]) != 2 or form[3][0] not in index.classes:
                    raise ValueError("Unknown fixed unit-reader class")
                kind, names = form[3]
                if not isinstance(names, list) or not set(names) <= index.classes[kind]:
                    raise ValueError("Unknown fixed unit-reader permission")
                values = set(names)
            matrix[(tag, wanted_source, wanted_target, kind)].update(values)
        else:
            for child in form[1:]:
                if isinstance(child, list):
                    inspect(child, True)

    for form in forms:
        inspect(form)
    return {key: frozenset(value) for key, value in matrix.items() if value}


def source_inputs(here):
    return [here / name for name in dict.fromkeys((
        *SOURCE_PINS, *LEAF_METADATA_RUNTIME_INPUTS,
        "linux-native-leaf-metadata.cil", "native-engine-observer-source.json"))]


APK_SELECTION = "../../../../tools/droidloom-update/resources/working-preparation/apps41/SELECTED41.json"
APK_SELECTION_SHA256 = "4abd5c5d0a8ac89e739b2ba6dd508435a1d355b9ce975ba5ceacb50c1ee4a4a0"
APK_ROOT = "/var/lib/droidloom-public-apks/" + APK_SELECTION_SHA256


def _apk_paths(here):
    # This is the independently fixed original-publisher source, never a list
    # learned from a linked policy, installed directory, or runtime receipt.
    raw = (here / APK_SELECTION).read_bytes()
    if len(raw) != 592108 or hashlib.sha256(raw).hexdigest() != APK_SELECTION_SHA256:
        raise ValueError("Fixed original APK source selection changed")
    source = json.loads(raw)
    rows = source["applications"]
    apks = [item for row in rows for item in row["material_files"]]
    hashes = {item["sha256"] for item in apks}
    if (len(rows) != 41 or len(apks) != 67 or len(hashes) != 67
            or sum(item["bytes"] for item in apks) != 5192131867
            or any(len(value) != 64 or any(c not in "0123456789abcdef" for c in value)
                   for value in hashes)):
        raise ValueError("Fixed original APK source roster differs")
    return tuple(APK_ROOT + "/" + value + ".apk" for value in sorted(hashes))


def _apk_file_contexts(here):
    return [APK_ROOT + " -d u:object_r:p4_linux_working_apk_dir_t:s0", *(
        path.replace(".apk", r"\.apk") + " -- u:object_r:p4_linux_working_apk_input_t:s0"
        for path in _apk_paths(here))]


def _apk_apparmor(here, profiles):
    expected = ["/var/lib/droidloom-public-apks/ r,", APK_ROOT + "/ r,",
                *(path + " r," for path in _apk_paths(here))]
    for profile, body in profiles.items():
        actual = [line.split("#", 1)[0].strip() for line in body.splitlines()
                  if "/var/lib/droidloom-public-apks" in line.split("#", 1)[0]]
        wanted = expected if profile == "droidloom-working-privateprep" else []
        if sorted(actual) != sorted(wanted):
            raise ValueError("Working original APK AppArmor paths differ: " + profile)
    if set(profiles) != {"droidloom-working-qualification", "droidloom-working-privateprep",
                         "droidloom-working-application", "droidloom-working-qualification-return"}:
        raise ValueError("Working original APK profile roster differs")



def _current_apparmor(profiles):
    # These existing CURRENT paths are independent of the linked policy. Only
    # the parent performs the fixed-directory O_RDONLY open and fsync for CAS.
    root = "/home/alex/work/pocket4-android-final/"
    read_current = root + "CONTINUATION_CURRENT.json r,"
    ancestors = "/home/{,alex/,alex/work/,alex/work/pocket4-android-final/} r,"
    expected = {
        "droidloom-working-qualification": [
            ancestors, read_current,
            root + " rw,",
            root + "{.CONTINUATION_CURRENT.lock,.qpr1-kernel-control-8b88.lock} rk,",
            root + "{CONTINUATION_CURRENT.json,.working-native-source-[0-9]*-[0-9a-f]*.new} rwk,",
        ],
        "droidloom-working-privateprep": [ancestors, read_current],
        "droidloom-working-application": [ancestors, read_current],
        "droidloom-working-qualification-return": [],
    }
    if set(profiles) != set(expected):
        raise ValueError("Working CURRENT AppArmor profile roster differs")
    for name, body in profiles.items():
        actual = [line.split("#", 1)[0].strip() for line in body.splitlines()
                  if "pocket4-android-final" in line.split("#", 1)[0]]
        if sorted(actual) != sorted(expected[name]):
            raise ValueError("Working CURRENT AppArmor paths differ: " + name)



def _ime_source_closure(here):
    """The Working source pin set must include both actual finite IME actors."""
    from verify_fixture_state import source_inputs as fixture_sources
    from verify_native_ime_control import source_inputs as control_sources
    root = here.parents[3]
    required = set()
    for path in (*fixture_sources(here), *control_sources(here)):
        path = path.resolve()
        try:
            name = path.relative_to(here).as_posix()
        except ValueError:
            name = "../../../../" + path.relative_to(root).as_posix()
        required.add(name)
    required.update(("verify_fixture_state.py", "verify_native_ime_control.py"))
    missing = required - set(SOURCE_PINS)
    if missing:
        raise ValueError("Working IME owner/source closure is incomplete: " + repr(sorted(missing)))
    return required

def verify_sources(here):
    _ime_source_closure(here)
    result = {}
    for name, pin in SOURCE_PINS.items():
        body = (here / name).read_bytes()
        actual = {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        if actual != pin:
            raise ValueError("Changed working authority source: " + name)
        result[name] = actual
    lines = []
    for name in ("ubuntu-native-file_contexts", "ubuntu-real-root-file_contexts"):
        for raw in (here / name).read_text().splitlines():
            line = raw.split("#", 1)[0].strip()
            if line and any(":" + label + ":" in line for label in OWNED):
                lines.append(line)
    expected = [line for line in FIXED_FILE_CONTEXTS.splitlines()
                if line and not line.startswith("#")]
    expected.extend(_apk_file_contexts(here))
    if sorted(lines) != sorted(expected):
        raise ValueError("Working published path/type roster differs")
    profiles = {name: (here / "apparmor" / name).read_text() for name in (
        "droidloom-working-qualification", "droidloom-working-privateprep",
        "droidloom-working-application", "droidloom-working-qualification-return")}
    _apk_apparmor(here, profiles)
    _current_apparmor(profiles)
    _unit_file_contexts((here / "linux-service-file_contexts").read_text())
    _fixed_native_views(here)
    result.update(_leaf_metadata_source_contract(here))
    return result


def _private_android_metadata(subject, source_level, target_level, kind, raw):
    # Selected original plat_sepolicy.cil (f6422dd5853e815d340f2e9c4dcba2bb1
    # 016b55ffc2a073fc916ac23dfe66fc2), mlsconstrain dir getattr at line 473:
    # (neq t2 app_data_file_type) or (dom l1 l2) or mlstrustedsubject.
    # app_data_file is private app data and all six subjects are independently
    # forbidden from mlstrustedsubject. Metadata is subject to this constraint.
    # Fixed same-sensitivity category sets encode the four reviewed levels;
    # the oracle is not learned from the candidate's constrained decisions.
    categories = {
        "s0": frozenset(),
        "s0:c0": frozenset((0,)),
        "s0:c1,c512": frozenset((1, 512)),
        "s0:c0.c1023": frozenset(range(1024)),
    }
    if (subject not in SUBJECTS or kind not in ("file", "dir") or
            source_level not in categories or target_level not in categories):
        raise ValueError("Unreviewed Android private metadata query")
    wanted = frozenset(("getattr",)) if subject in CLIENTS and kind == "dir" else frozenset()
    if frozenset(raw) != wanted:
        raise ValueError("Android private metadata raw authority changed")
    return wanted if categories[source_level] >= categories[target_level] else frozenset()


def verify(library, binary, exported, here):
    sources = verify_sources(here)
    text = exported.read_text()
    forms = _forms(text)
    index = _Index(forms)
    _validate_membership(index)
    aliases = _fixed_aliases(here)
    expected = _expectation(index, aliases, _fixed_native_views(here))
    actual = _project(forms, index)
    _compare(actual, expected)
    unit_expected = _unit_reader_projection(_forms(UNIT_READER_ACL), index, expected=True)
    unit_actual = _unit_reader_projection(forms, index)
    if unit_actual != unit_expected:
        raise ValueError("Fixed user-manager production-unit raw authority differs")
    policy = Policy(library, binary)
    sids, classes, checks = {}, {}, []
    def context(name, level="s0"):
        roles = index.roles[name]
        role = "system_r" if name in HOSTS else "r" if "r" in roles else "system_r" if "system_r" in roles else "object_r"
        return f"u:{role}:{name}:{level}"
    def sid(value):
        if value not in sids:
            number = ctypes.c_uint32()
            raw = value.encode()
            if policy.lib.sepol_context_to_sid(raw, len(raw) + 1, ctypes.byref(number)):
                raise ValueError("Invalid working linked context: " + value)
            sids[value] = number.value
        return sids[value]
    def vector(subject, target, kind):
        if kind not in classes:
            names = sorted(index.classes[kind])
            classes[kind] = policy.permissions(kind, names)
        number, bits = classes[kind]
        mask = sum(bits.values())
        result = Decision()
        if policy.lib.sepol_compute_av(sid(subject), sid(target), number, mask, ctypes.byref(result)):
            raise ValueError("Cannot query working linked authority")
        return frozenset(n for n, bit in bits.items() if result.allowed & bit)
    def exact(subject, target, kind, wanted):
        observed = vector(subject, target, kind)
        if observed != frozenset(wanted):
            raise ValueError(f"Working constrained authority differs: {subject} -> {target} {kind}: {sorted(observed)} != {sorted(wanted)}")
        checks.append([subject, target, kind, sorted(observed)])
    # Complete s0 vectors for every allowed row. Raw closure above also proves
    # every missing row has no permission, independently of MLS constraints.
    for (tag, subject, target, kind), permissions in sorted(expected[0].items()):
        if tag == "allow":
            exact(context(subject), context(target), kind, permissions)
    for (tag, subject, target, kind), permissions in sorted(unit_expected.items()):
        exact(context(subject), context(target), kind, permissions)
    for subject in SUBJECTS:
        own = context(subject)
        for kind in ("capability", "capability2", "cap_userns", "cap2_userns"):
            exact(own, own, kind, expected[0].get(("allow", subject, subject, kind), ()))
        for kind in ("binder", "security"):
            exact(own, context("kernel"), kind, ())
        # Preserve Android private body denial and check all sixteen ordered
        # MCS pairs. The original constraint also restricts directory getattr;
        # same-category and dominating-category metadata remain independently
        # expected, while incomparable or lower source categories are denied.
        for source_level in LEVELS:
            for target_level in LEVELS:
                for kind in ("file", "dir"):
                    raw = expected[0].get(("allow", subject, "app_data_file", kind), ())
                    permitted = _private_android_metadata(
                        subject, source_level, target_level, kind, raw)
                    exact(context(subject, source_level),
                          context("app_data_file", target_level), kind, permitted)
    # The old normal query birth already owns kernel:self setcurrent. Verify
    # that actual existing bit and the sole new destination without adding it.
    if "setcurrent" not in vector(context("kernel"), context("kernel"), "process"):
        raise ValueError("Existing normal PID 1 setcurrent is absent")
    exact(context("kernel"), context(LABELER), "process", ("dyntransition", "getattr", "sigkill"))
    for level in LEVELS[1:]:
        for target in ("device", "p4_linux_working_watchdog_t"):
            observed = vector(context(LABELER), context(target, level), "chr_file")
            if observed & {"relabelfrom", "relabelto"}:
                raise ValueError("Working label child can relabel another MLS range")
            checks.append([context(LABELER), context(target, level), "chr_file", sorted(observed)])
    leaf_metadata = _verify_leaf_metadata_policy(forms, index, vector, context)
    raw_rows = [[*key, sorted(value)] for key, value in sorted(actual[0].items())]
    return {
        "schema": "droidloom.working-qualification-policy-readback.v1",
        "concrete_types": len(OWNED), "host_roles": len(HOSTS),
        "private_birth_roles": 2, "normal_aliases": len(aliases),
        "raw_authority_rows": len(raw_rows),
        "raw_authority_sha256": _hash(raw_rows),
        "transitions": len(actual[1]), "context_bindings": len(actual[2]),
        "constrained_vectors": len(checks), "constrained_sha256": _hash(checks),
        "fixed_unit_reader_rows": len(unit_actual), "fixed_unit_file_contexts": len(UNIT_FILE_CONTEXTS),
        "watchdog_ioctl_u16_space": 65536, "watchdog_ioctl": 0x5705,
        "source_files": sources, "runtime_qualified": False,
        "leaf_directory_metadata": leaf_metadata,
    }
