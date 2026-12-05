#!/usr/bin/python3
"""Finite original existing-volume owner of a private MM compile and ordinary
Debian -F proof, with tests/docs/strict symbols unchanged. No product authority,
installation, service start, publication, reboot, formatting or second raw."""
import os,sys,json,hashlib,pathlib,stat,fcntl,subprocess,signal,select,time,uuid,ctypes,shlex,pwd,traceback,resource,socket,struct,math
RUN_ID = 'p4-workspace-volume-boot-f39d-20261205-r11'
UNIT = 'p4-workspace-volume-boot-f39d-20261205-r11.service'
P=pathlib.Path("/home/qq/work/p4-continued-production-20261127-2ab09bea-r1")
TASK="p4-cp4a-build-f39d-20261203-r1"
RAW_BYTES=601295421440
RAW_F9 = [66306, 111153987, 33152, 1, 0, 0, 601295421440, 1796479837701999271, 1796479837701999271]
RAW_UUID="45ca2a2d-2451-4821-b415-0ead6f9c4f71"
RAW_SUPERBLOCK_SHA = '9f13164d94de1314e135e5433801af16dd516a53b1f973b174107f91c1940e9b'
REMOTE_BASE="/var/lib/droidloom-build-volumes"
REMOTE_DIR=REMOTE_BASE+"/"+TASK
RAW_NAME="cp4a-build-560g.raw"
RAW_PATH=REMOTE_DIR+"/"+RAW_NAME
RUN="/run/"+RUN_ID
REMOTE_SOCKET=RUN+"/sockets/export.sock"
FORWARD_SOCKET=RUN+"/sockets/forward.sock"
ATTACH_SOCKET=RUN+"/attach.sock"
MOUNT=RUN+"/mnt"
DEVICE="/dev/nbd15"
NBD_NAME="nbd15"
EXPORT=TASK
PACKAGE_VERSION="1:10.2.1+ds-1ubuntu3.3"
POCKET_FLOOR=80*1024**3
AI_FLOOR=32*1024**3
R=None
HELD=[]
CHILDREN=[]
END=None
LOCAL=True
EVENTS=None
BUILD_LOG_LIMIT=512*1024**2
MEMORY_FLOOR=16*1024**3
NORMAL_RETIRED=True
CLEANING=False
MAX_SECONDS=7200
BUILD_DISK_FLOOR=128*1024**3
WORKSPACE_NAME='mm-audio-env-compile-f39d-20261205-r2'
BUILD_ROOT='/run/p4-mm-volume-private-boot-f39d-20261205-r3/mnt/mm-audio-env-compile-f39d-20261205-r2'
PROOF_PARENT='/run/p4-mm-volume-private-boot-f39d-20261205-r3/mnt/mm-private-proof-f39d-20261205-r2'
PROOF_WORK='/run/p4-mm-volume-private-boot-f39d-20261205-r3/mnt/mm-private-proof-f39d-20261205-r2/ordinary-work'
COMPILE_SCOPE='/home/qq/work/p4-continued-production-20261127-2ab09bea-r1/current-android17-r2-producer-f39d-20261202-r1/normal-mm-audio-env-private-compile-boot-r2'
COMPILE_SCRIPT='/home/qq/work/p4-continued-production-20261127-2ab09bea-r1/current-android17-r2-producer-f39d-20261202-r1/normal-mm-audio-env-private-compile-boot-r2.py'
COMPILE_SHA='c067c15437fbc3e6cc9bddc77483abe65cca136372ebd8fa9d357265ec3b4d6d'
BUNDLE_PATH='/home/qq/work/p4-continued-production-20261127-2ab09bea-r1/current-android17-r2-producer-f39d-20261202-r1/normal-mm-audio-env-private-source-boot-r2.json.gz'
BUNDLE_SHA='a95e85f625e15d352111fe6cb45bba4fd860143c7bb67e28aea836912702c05c'
SOURCE_HEAD='95b676dd79a0344c551e469ed6742151739519f4'
PYTHON_PATH="/usr/bin/python3.14"
PRIVATE_IDENTITY="/home/qq/.ssh/id_ed25519_ai395_mesh"
OUTPUT_PATH = '/home/qq/work/p4-continued-production-20261127-2ab09bea-r1/current-android17-r2-producer-f39d-20261202-r1/normal-sms-startup-phone-volume-owner-boot-r11'

AUDIO_WORKSPACE = '/run/p4-workspace-volume-boot-f39d-20261205-r11/mnt/workspace-sms-startup-phone-f39d-20261205-r11'
AUDIO_SCRIPT = '/home/qq/work/p4-continued-production-20261127-2ab09bea-r1/current-android17-r2-producer-f39d-20261202-r1/normal-sms-startup-phone-env-volume-shadow-check-boot-r11.py'
AUDIO_SOURCE_SHA = '0b9b913b3b1462ec49367428b51dd3dffe679219b6674f7f6b0f4d5869e0b046'
AUDIO_BUNDLE_PATH = '/home/qq/work/p4-continued-production-20261127-2ab09bea-r1/current-android17-r2-producer-f39d-20261202-r1/normal-helper-normal31-workspace-source-boot-r10.json.gz'
AUDIO_BUNDLE_SHA = 'ba0e8e0c6e10e70d112d3adedef4270fef3499fba46d1776763338a262d4030e'
AUDIO_RESULT_PATH = '/home/qq/work/p4-continued-production-20261127-2ab09bea-r1/current-android17-r2-producer-f39d-20261202-r1/normal-sms-startup-phone-env-volume-shadow-check-boot-r11/RESULT.json'
AUDIO_EXPECTED = {'command_labels': ['head-before', 'status-before', 'roster-before', 'rustfmt-sms-startup-phone', 'cargo-sms-startup-phone-workspace-check', 'test-sms-phone-1', 'test-sms-phone-2', 'test-sms-phone-3', 'test-sms-phone-4', 'test-sms-phone-5', 'test-sms-phone-6', 'test-sms-phone-7', 'test-sms-phone-8', 'test-sms-phone-9', 'test-sms-phone-10', 'test-sms-phone-11', 'test-sms-phone-12', 'test-sms-phone-13', 'test-sms-phone-14', 'test-sms-phone-15', 'test-sms-phone-16', 'test-sms-phone-17', 'test-sms-phone-18', 'test-sms-phone-19', 'test-sms-phone-20', 'test-sms-phone-21', 'test-sms-phone-22', 'test-sms-phone-23', 'test-sms-phone-24', 'test-sms-phone-25', 'test-sms-phone-26', 'test-sms-phone-27', 'test-sms-phone-28', 'test-sms-phone-29', 'test-sms-phone-30', 'cargo-startup-fixture-check', 'head-after', 'status-after', 'roster-after'], 'focused_tests': [{'cargo_target_args': ['--lib'], 'exact_names': ['control::application_command::working_qualification::application_materials::tests::normal_material_split_versions_equal_their_exact_original_members'], 'filter': 'control::application_command::working_qualification::application_materials::tests::normal_material_split_versions_equal_their_exact_original_members', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['native_working_install::tests::pending_source_comparisons_preserve_unverified_state_and_require_normal_owner'], 'filter': 'native_working_install::tests::pending_source_comparisons_preserve_unverified_state_and_require_normal_owner', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--bin', 'droidloom-update'], 'exact_names': ['coherent_images::full_release::native_profile::application_inputs::tests::normal_metadata_must_match_the_current_original_package_split_and_version'], 'filter': 'coherent_images::full_release::native_profile::application_inputs::tests::normal_metadata_must_match_the_current_original_package_split_and_version', 'package': 'droidloom-update', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['working_preparation_materials::apk_materials::tests::working_apk_whole_descriptor_rejects_wrong_bytes_growth_and_expired_end'], 'filter': 'working_preparation_materials::apk_materials::tests::working_apk_whole_descriptor_rejects_wrong_bytes_growth_and_expired_end', 'package': 'droidloom-update', 'passed': 1}, {'cargo_target_args': ['--bin', 'droidloom-update'], 'exact_names': ['coherent_images::full_release::native_profile::application_inputs::custody::tests::fixed_build_input_comparisons_close_five_documents_and_all_original_apks'], 'filter': 'coherent_images::full_release::native_profile::application_inputs::custody::tests::fixed_build_input_comparisons_close_five_documents_and_all_original_apks', 'package': 'droidloom-update', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['control::application_command::working_qualification::application_materials::tests::normal_material_comparisons_preserve_source_only_phase_and_totals'], 'filter': 'control::application_command::working_qualification::application_materials::tests::normal_material_comparisons_preserve_source_only_phase_and_totals', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['native_working_install::tests::working_original_install_roster_is_exact_and_excludes_image_gallery'], 'filter': 'native_working_install::tests::working_original_install_roster_is_exact_and_excludes_image_gallery', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['runtime_plan::family_observation::family_travel::sources::tests::complete_travel_apk_sets_reject_missing_extra_changed_and_wrong_subject'], 'filter': 'runtime_plan::family_observation::family_travel::sources::tests::complete_travel_apk_sets_reject_missing_extra_changed_and_wrong_subject', 'package': 'droidloom-applications', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['runtime_plan::runtime_identity::tests::compiled_current_physical_selection_has_one_exact_41_material_admission'], 'filter': 'runtime_plan::runtime_identity::tests::compiled_current_physical_selection_has_one_exact_41_material_admission', 'package': 'droidloom-applications', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['runtime_plan::runtime_identity::tests::current_original_install_commands_match_real_cli_arity_without_latest_credit'], 'filter': 'runtime_plan::runtime_identity::tests::current_original_install_commands_match_real_cli_arity_without_latest_credit', 'package': 'droidloom-applications', 'passed': 1}, {'cargo_target_args': ['--bin', 'droidloom-update'], 'exact_names': ['coherent_images::full_release::native_profile::cold_signatures::roster::tests::exact_cold_artifact_roles_and_complete_roster_cannot_be_forged_by_json_shape'], 'filter': 'coherent_images::full_release::native_profile::cold_signatures::roster::tests::exact_cold_artifact_roles_and_complete_roster_cannot_be_forged_by_json_shape', 'package': 'droidloom-update', 'passed': 1}, {'cargo_target_args': ['--bin', 'droidloom-update'], 'exact_names': ['coherent_images::full_release::native_profile::cold_signatures::roster::tests::original_base_signing_is_not_replaced_by_split_caps_or_image_only_input'], 'filter': 'coherent_images::full_release::native_profile::cold_signatures::roster::tests::original_base_signing_is_not_replaced_by_split_caps_or_image_only_input', 'package': 'droidloom-update', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['native_application_ui_gateway::cleanup::tests::normal_cleanup_requires_full_global_dump_and_rejects_inline_automation'], 'filter': 'native_application_ui_gateway::cleanup::tests::normal_cleanup_requires_full_global_dump_and_rejects_inline_automation', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['native_application_ui_gateway::cleanup::tests::normal_cleanup_preserves_all_original_user_configuration_and_unique_roster'], 'filter': 'native_application_ui_gateway::cleanup::tests::normal_cleanup_preserves_all_original_user_configuration_and_unique_roster', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['native_application_ui_gateway::cleanup::tests::normal_cleanup_evidence_has_separate_finite_body_and_response_ledgers'], 'filter': 'native_application_ui_gateway::cleanup::tests::normal_cleanup_evidence_has_separate_finite_body_and_response_ledgers', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['native_application_ui_gateway::tests::native_ui_gateway_normal_chunks_keep_one_absolute_factory_deadline'], 'filter': 'native_application_ui_gateway::tests::native_ui_gateway_normal_chunks_keep_one_absolute_factory_deadline', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['native_application_ui_protocol::transport::tests::chunk_transport_joins_the_complete_bound_without_expanding_original_wire_limit'], 'filter': 'native_application_ui_protocol::transport::tests::chunk_transport_joins_the_complete_bound_without_expanding_original_wire_limit', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['native_application_ui_protocol::transport::tests::chunk_transport_rejects_missing_duplicate_reordered_or_cross_invocation_parts'], 'filter': 'native_application_ui_protocol::transport::tests::chunk_transport_rejects_missing_duplicate_reordered_or_cross_invocation_parts', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['native_application_ui_protocol::transport::tests::chunk_transport_requires_exact_manifest_digest_length_and_terminal_footer'], 'filter': 'native_application_ui_protocol::transport::tests::chunk_transport_requires_exact_manifest_digest_length_and_terminal_footer', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['native_application_ui_protocol::transport::tests::chunk_transport_requires_canonical_bytes_and_never_accepts_old_single_bundle'], 'filter': 'native_application_ui_protocol::transport::tests::chunk_transport_requires_canonical_bytes_and_never_accepts_old_single_bundle', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['normal_actions_helper::tests::normal_actions_helper_uses_the_complete_same_product_artifact'], 'filter': 'normal_actions_helper::tests::normal_actions_helper_uses_the_complete_same_product_artifact', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['normal_actions_helper::tests::normal_actions_helper_rejects_missing_split_duplicate_and_cross_product'], 'filter': 'normal_actions_helper::tests::normal_actions_helper_rejects_missing_split_duplicate_and_cross_product', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['normal_actions_helper::tests::normal_actions_helper_rejects_publication_apex_and_manifest_substitution'], 'filter': 'normal_actions_helper::tests::normal_actions_helper_rejects_publication_apex_and_manifest_substitution', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--lib'], 'exact_names': ['production_application::operation::tests::normal_helper_factory_end_is_original_and_never_rebound'], 'filter': 'production_application::operation::tests::normal_helper_factory_end_is_original_and_never_rebound', 'package': 'droidloom-supervisor', 'passed': 1}, {'cargo_target_args': ['--bin', 'droidloom-update'], 'exact_names': ['coherent_images::full_release::signing::actions::tests::actions_identity_rejects_renamed_provider_and_apex_or_presigned_aliases'], 'filter': 'coherent_images::full_release::signing::actions::tests::actions_identity_rejects_renamed_provider_and_apex_or_presigned_aliases', 'package': 'droidloom-update', 'passed': 1}, {'cargo_target_args': ['--bin', 'droidloom-update'], 'exact_names': ['coherent_images::full_release::signing::actions::manifest::tests::normal_actions_manifest_requires_the_actual_self_target_without_other_components'], 'filter': 'coherent_images::full_release::signing::actions::manifest::tests::normal_actions_manifest_requires_the_actual_self_target_without_other_components', 'package': 'droidloom-update', 'passed': 1}, {'cargo_target_args': ['--bin', 'droidloom-update'], 'exact_names': ['coherent_images::full_release::signing::actions::manifest::tests::normal_actions_manifest_rejects_duplicate_attributes_and_incomplete_trees'], 'filter': 'coherent_images::full_release::signing::actions::manifest::tests::normal_actions_manifest_rejects_duplicate_attributes_and_incomplete_trees', 'package': 'droidloom-update', 'passed': 1}, {'cargo_target_args': ['--bin', 'droidloom-update'], 'exact_names': ['coherent_images::full_release::signing::actions::policy::tests::normal_helper_mac_requires_same_production_der_package_and_unique_selector'], 'filter': 'coherent_images::full_release::signing::actions::policy::tests::normal_helper_mac_requires_same_production_der_package_and_unique_selector', 'package': 'droidloom-update', 'passed': 1}, {'cargo_target_args': ['--bin', 'droidloom-update'], 'exact_names': ['coherent_images::full_release::signing::actions::policy::tests::normal_helper_mac_rejects_partial_unknown_and_cross_partition_policy'], 'filter': 'coherent_images::full_release::signing::actions::policy::tests::normal_helper_mac_rejects_partial_unknown_and_cross_partition_policy', 'package': 'droidloom-update', 'passed': 1}, {'cargo_target_args': ['--bin', 'droidloom-update'], 'exact_names': ['coherent_images::full_release::signing_projection::tests::original_r2_provider_blocks_are_selected_without_changing_crypto_rules'], 'filter': 'coherent_images::full_release::signing_projection::tests::original_r2_provider_blocks_are_selected_without_changing_crypto_rules', 'package': 'droidloom-update', 'passed': 1}], 'fixture_tests': [], 'projection_count': 4342, 'source_count': 4225}


HELPER_WORKSPACE = '/run/p4-workspace-volume-boot-f39d-20261205-r11/mnt/audio-helper-compile-f39d-20261205-r11'
HELPER_SCOPE = '/home/qq/work/p4-continued-production-20261127-2ab09bea-r1/current-android17-r2-producer-f39d-20261202-r1/normal-workspace-audio-helper-compile-boot-r11'
HELPER_SCRIPT = '/home/qq/work/p4-continued-production-20261127-2ab09bea-r1/current-android17-r2-producer-f39d-20261202-r1/normal-workspace-audio-helper-compile-boot-r11.py'
HELPER_SOURCE_SHA = '04f211046614c3d4b713d33deb1069ae259b470f80fa8affe80757f5960394c8'
HELPER_BUNDLE_PATH = '/home/qq/work/p4-continued-production-20261127-2ab09bea-r1/current-android17-r2-producer-f39d-20261202-r1/normal-workspace-audio-helper-source-boot-r11.json.gz'
HELPER_BUNDLE_SHA = '11482699224eafbdb9894086f4c151ac62be69aaab0f77713a8de68d980a0fa7'

def f9(s):
    return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]

def sha(b): return hashlib.sha256(b).hexdigest()

def fdhash(fd):
    h=hashlib.sha256();os.lseek(fd,0,os.SEEK_SET)
    while True:
        b=os.read(fd,1024*1024)
        if not b: break
        h.update(b)
    return h.hexdigest()

def json_bytes(v): return (json.dumps(v,sort_keys=True,indent=2)+"\n").encode()

def exact_write(fd,b):
    off=0
    while off<len(b):
        n=os.write(fd,b[off:])
        if n<=0: raise RuntimeError("short write")
        off+=n

def emit(kind,**v):
    e={"event":kind,"monotonic":time.monotonic(),**v}
    if kind in ("HEARTBEAT","NORMAL_PROGRESS"):
        counters=R.setdefault("periodic_events",{})
        previous=counters.get(kind,{"count":0})
        counters[kind]={"count":previous["count"]+1,"last":e}
    else:R["events"].append(e)
    if EVENTS is not None:
        exact_write(EVENTS,(json.dumps(e,sort_keys=True)+"\n").encode());os.fsync(EVENTS)
    print(json.dumps(e,sort_keys=True),flush=True)

def remain(cap=60,cleanup=False):
    n=END-time.monotonic()-(20 if cleanup else 900)
    if n<2: raise RuntimeError("original owner deadline exhausted")
    return min(cap,n)

def available(path):
    s=os.statvfs(path);return s.f_frsize*s.f_bavail

def space():
    path=str(P) if LOCAL else REMOTE_BASE
    if not os.path.exists(path): path="/var/lib"
    free=available(path)
    floor=AI_FLOOR if LOCAL else POCKET_FLOOR
    if free<floor: raise RuntimeError("reserved free-space floor reached")
    return free

def hold(path,expected=None):
    real=os.path.realpath(path)
    fd=os.open(real,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    s=os.fstat(fd)
    if not stat.S_ISREG(s.st_mode): raise RuntimeError("nonregular input")
    rec={"path":path,"resolved":real,"f9":f9(s),"sha256":fdhash(fd)}
    if f9(os.fstat(fd))!=rec["f9"]: raise RuntimeError("input changed during hash")
    if expected is not None:
        if rec["resolved"]!=expected["resolved"] or rec["f9"]!=expected["f9"] or rec["sha256"]!=expected["sha256"]:
            raise RuntimeError("input pin differs: "+path)
    HELD.append((rec,fd))
    return fd,rec

def guards():
    for rec,fd in HELD:
        if os.path.realpath(rec["path"])!=rec["resolved"] or f9(os.stat(rec["resolved"],follow_symlinks=False))!=rec["f9"] or f9(os.fstat(fd))!=rec["f9"] or fdhash(fd)!=rec["sha256"]:
            raise RuntimeError("held input changed: "+rec["path"])

def start_ticks(pid):
    s=pathlib.Path("/proc/%d/stat"%pid).read_text()
    return int(s[s.rfind(")")+2:].split()[19])

class Child:
    def __init__(self,a,pass_fds=(),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=None):
        self.argv=a
        self.p=subprocess.Popen(a,stdin=stdin,stdout=stdout,stderr=stderr,
                                pass_fds=pass_fds,start_new_session=True,
                                env=env if env is not None else {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C","DEBIAN_FRONTEND":"noninteractive"})
        self.pidfd=os.pidfd_open(self.p.pid)
        self.start=start_ticks(self.p.pid)
        self.rec={"argv":a,"pid":self.p.pid,"start_ticks":self.start,"started":time.monotonic()}
        self.closed=False
        CHILDREN.append(self)
    def retired(self):
        ready=pid_ready(self.pidfd)
        try: os.killpg(self.p.pid,0); group=False
        except ProcessLookupError: group=True
        self.rec["pidfd_retired"]=ready;self.rec["process_group_retired"]=group
        return ready and group
    def signal(self,sig):
        if self.p.poll() is None:
            if start_ticks(self.p.pid)!=self.start: raise RuntimeError("original child identity mismatch")
            signal.pidfd_send_signal(self.pidfd,sig)
    def terminate_owned_group(self):
        # Only members of the session created by this Popen can be selected.
        held=[]
        for pp in pathlib.Path("/proc").iterdir():
            if not pp.name.isdigit():continue
            pid=int(pp.name)
            try:
                text=(pp/"stat").read_text();fields=text[text.rfind(")")+2:].split()
                if int(fields[2])!=self.p.pid or int(fields[3])!=self.p.pid:continue
                born=int(fields[19])
                if born<self.start:raise RuntimeError("older process in original child session")
                pf=os.pidfd_open(pid)
                if start_ticks(pid)!=born:os.close(pf);raise RuntimeError("child identity raced")
                held.append((pid,born,pf))
            except (FileNotFoundError,ProcessLookupError):continue
        self.rec["timeout_original_session_members"]=[{"pid":pid,"start_ticks":born} for pid,born,pf in held]
        for pid,born,pf in sorted(held,key=lambda x:x[0]==self.p.pid):
            if not pid_ready(pf):signal.pidfd_send_signal(pf,signal.SIGTERM)
        stop=time.monotonic()+8
        while time.monotonic()<stop and any(not pid_ready(pf) for _,_,pf in held):time.sleep(.05)
        for pid,born,pf in held:
            if not pid_ready(pf):signal.pidfd_send_signal(pf,signal.SIGKILL)
        for _,_,pf in held:os.close(pf)
    def wait(self,seconds=30):
        if self.closed:return self.p.returncode
        self.p.wait(timeout=seconds)
        self.rec["exit_code"]=self.p.returncode
        self.rec["ended"]=time.monotonic()
        quiet_until=time.monotonic()+min(3,max(0,END-time.monotonic()-5))
        while not self.retired() and time.monotonic()<quiet_until:time.sleep(.05)
        if not self.retired(): raise RuntimeError("original child/group still live")
        if not self.closed: os.close(self.pidfd);self.closed=True
        return self.p.returncode

def run(a,timeout=60,pass_fds=(),ok=(0,),cleanup=False):
    if len(R["commands"])>=32:raise RuntimeError("fixed owner command receipt limit exceeded")
    if not cleanup: space()
    c=Child(a,pass_fds=pass_fds)
    try:
        out,err=c.p.communicate(timeout=remain(timeout,cleanup))
    except subprocess.TimeoutExpired:
        c.terminate_owned_group()
        out,err=c.p.communicate(timeout=5)
        c.rec["timed_out"]=True
    rc=c.wait(1)
    c.rec["stdout_bytes"]=len(out);c.rec["stdout_sha256"]=sha(out)
    c.rec["stderr_bytes"]=len(err);c.rec["stderr_sha256"]=sha(err)
    if len(out)<=8192: c.rec["stdout"]=out.decode("utf-8","replace")
    if len(err)<=8192: c.rec["stderr"]=err.decode("utf-8","replace")
    R["commands"].append(c.rec)
    if rc not in ok or c.rec.get("timed_out"): raise RuntimeError("normal command failed: "+a[0])
    return out,err,c.rec

def open_dir(path):
    fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        for part in pathlib.PurePosixPath(path).parts[1:]:
            n=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            os.close(fd);fd=n
        return fd
    except BaseException: os.close(fd);raise

def new_dir(parentfd,name,mode=0o700,uid=0,gid=0):
    if "/" in name or name in ("",".",".."): raise RuntimeError("invalid new basename")
    os.mkdir(name,mode,dir_fd=parentfd)
    fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parentfd)
    os.fchown(fd,uid,gid);os.fchmod(fd,mode);os.fsync(parentfd)
    return fd,f9(os.fstat(fd))

def inode_guard(path,fd,initial):
    a=os.fstat(fd);b=os.stat(path,follow_symlinks=False)
    if (a.st_dev,a.st_ino)!=(initial[0],initial[1]) or (b.st_dev,b.st_ino)!=(a.st_dev,a.st_ino):
        raise RuntimeError("original inode/name changed: "+path)

def mount_id(fd):
    for line in pathlib.Path("/proc/self/fdinfo/%d"%fd).read_text().splitlines():
        if line.startswith("mnt_id:"): return int(line.split()[1])
    raise RuntimeError("no original mount id")

def decode_mount(s):
    for a,b in (("\\040"," "),("\\011","\t"),("\\012","\n"),("\\134","\\")):s=s.replace(a,b)
    return s

def mount_rows():
    return [line.split() for line in pathlib.Path("/proc/self/mountinfo").read_text().splitlines()]

def mounted_here():
    return [x for x in mount_rows() if decode_mount(x[4])==MOUNT]

def nbd_state(name):
    p=pathlib.Path("/sys/class/block")/name
    if not p.exists(): return {"exists":False}
    r={"exists":True,"name":name,"dev":(p/"dev").read_text().strip(),
       "size":int((p/"size").read_text()),"holders":sorted(x.name for x in (p/"holders").iterdir()),
       "slaves":sorted(x.name for x in (p/"slaves").iterdir())}
    r["pid"]=(p/"pid").read_text().strip() if (p/"pid").exists() else None
    return r

def nbd_unused(name):
    s=nbd_state(name)
    if not s["exists"] or s["size"] or s["pid"] or s["holders"] or s["slaves"]: raise RuntimeError("NBD is not unused")
    return s

def superblock(fd):
    b=os.pread(fd,1024,1024)
    if len(b)!=1024 or b[56:58]!=b"\x53\xef":raise RuntimeError("not ext4 superblock")
    le=lambda o,n:int.from_bytes(b[o:o+n],"little")
    log=le(24,4);incompat=le(96,4)
    blocks=le(4,4)+(le(336,4)<<32 if incompat&0x80 else 0)
    return {"bytes":blocks*(1024<<log),"block_size":1024<<log,"inodes":le(0,4),
            "inode_size":le(88,2),"uuid":str(uuid.UUID(bytes=b[104:120])),
            "state":le(58,2),"superblock_sha256":sha(b)}

def ext4_fd(fd):
    buf=ctypes.create_string_buffer(256);libc=ctypes.CDLL(None,use_errno=True)
    if libc.fstatfs(fd,ctypes.byref(buf))!=0:raise OSError(ctypes.get_errno(),"fstatfs original descriptor")
    if int.from_bytes(buf.raw[:8],sys.byteorder)!=0xef53:raise RuntimeError("original backing filesystem is not ext4")

def original_raw_guard(fd,dirfd,initial):
    s=os.fstat(fd);n=os.stat(RAW_NAME,dir_fd=dirfd,follow_symlinks=False)
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=0 or s.st_gid!=0 or stat.S_IMODE(s.st_mode)!=0o600 or s.st_size!=RAW_BYTES:
        raise RuntimeError("raw descriptor policy changed")
    if (s.st_dev,s.st_ino)!=(initial[0],initial[1]) or (n.st_dev,n.st_ino)!=(s.st_dev,s.st_ino):
        raise RuntimeError("raw inode/name changed")
    return f9(s)

def io_idle():
    assert os.uname().machine=="x86_64"
    # Linux x86-64 ioprio_set(IOPRIO_WHO_PROCESS,0,IOPRIO_CLASS_IDLE<<13).
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.syscall(251,1,0,3<<13)!=0:raise OSError(ctypes.get_errno(),"ioprio_set")

def tool_set(rows):
    for x in rows:hold(x["path"],x)

def report_child(c):
    return {**c.rec,"returncode":c.p.poll()}

def interrupted(sig,frame):
    if not CLEANING:raise RuntimeError("original owner received signal %d"%sig)

def pid_ready(fd):
    p=select.poll();p.register(fd,select.POLLIN);return bool(p.poll(0))

def cpu_list(value):
    result=set()
    for field in value.strip().split(","):
        if not field:raise RuntimeError("empty CPU field")
        pair=field.split("-")
        if len(pair)==1:pair=pair*2
        if len(pair)!=2 or any(not x.isdecimal() for x in pair):raise RuntimeError("nonordinary CPU field")
        lo,hi=map(int,pair)
        if lo>hi or hi>4095:raise RuntimeError("CPU range outside closed bound")
        result.update(range(lo,hi+1))
    return result

def proc_group(pid):
    lines=pathlib.Path("/proc/%d/cgroup"%pid).read_text().splitlines()
    selected=[x[3:] for x in lines if x.startswith("0::")]
    if len(selected)!=1:raise RuntimeError("one original cgroup v2 membership required")
    return selected[0]

class OwnedNormalGroup:
    def __init__(self,spec):
        self.parent_path="/system.slice/"+UNIT
        if proc_group(os.getpid())!=self.parent_path:raise RuntimeError("owner was not launched in its one reviewed root system unit")
        self.parent=open_dir("/sys/fs/cgroup"+self.parent_path)
        self.parent_node=f9(os.fstat(self.parent))
        if self.parent_node[4:6]!=[0,0]:raise RuntimeError("foreign system service cgroup")
        actual_cpus=cpu_list(pathlib.Path("/sys/fs/cgroup"+self.parent_path+"/cpuset.cpus.effective").read_text())
        host_cpus=cpu_list(pathlib.Path("/sys/fs/cgroup/cpuset.cpus.effective").read_text())
        if actual_cpus!=set(spec["unit_cpus"]) or 26 not in actual_cpus or len(host_cpus-actual_cpus)<2:
            raise RuntimeError("reviewed owner CPU allowance does not retain two host CPUs")
        for name,expected in (("memory.max",spec["memory_max_bytes"]),("pids.max",spec["tasks_max"])):
            value=pathlib.Path("/sys/fs/cgroup"+self.parent_path+"/"+name).read_text().strip()
            if value!=str(expected):raise RuntimeError("root unit resource limit differs: "+name)
        os.mkdir("normal",0o755,dir_fd=self.parent)
        self.fd=os.open("normal",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.parent)
        self.node=f9(os.fstat(self.fd));self.path=self.parent_path+"/normal"
        self.procs=os.open("cgroup.procs",os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.fd)
        self.held={};self.observed=0;self.retired_observed=0;self.peak=0;self.birth=None
        self.guard()
        if self.members():raise RuntimeError("new original normal cgroup is populated")
    def guard(self):
        current=f9(os.fstat(self.fd));named=f9(os.stat("normal",dir_fd=self.parent,follow_symlinks=False))
        if current[:6]!=self.node[:6] or named[:6]!=self.node[:6]:raise RuntimeError("original normal cgroup changed")
        p=f9(os.fstat(self.parent));n=f9(os.stat("/sys/fs/cgroup"+self.parent_path,follow_symlinks=False))
        key=lambda x:x[:3]+x[4:6]
        if key(p)!=key(self.parent_node) or key(n)!=key(self.parent_node):raise RuntimeError("original system cgroup parent changed")
    def members(self):
        self.guard();f=os.open("cgroup.procs",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.fd)
        try:b=os.read(f,65537)
        finally:os.close(f)
        if len(b)>65536:raise RuntimeError("normal cgroup process roster exceeds bound")
        return sorted(set(int(x) for x in b.decode().split()))
    def observe(self):
        for key,(pid,born,pf) in list(self.held.items()):
            if pid_ready(pf):os.close(pf);del self.held[key];self.retired_observed+=1
        for pid in self.members():
            try:
                born=start_ticks(pid);key=(pid,born)
                if key in self.held:continue
                if self.birth is None or born<self.birth:raise RuntimeError("foreign older member entered the new original normal cgroup")
                pf=os.pidfd_open(pid)
                if start_ticks(pid)!=born or proc_group(pid)!=self.path:os.close(pf);raise RuntimeError("normal cgroup process identity raced")
                self.held[key]=(pid,born,pf);self.observed+=1
            except (FileNotFoundError,ProcessLookupError):continue
        self.peak=max(self.peak,len(self.held))
        return len(self.held)
    def stop(self,seconds=120):
        deadline=time.monotonic()+remain(seconds,True);term=set();killed=set();force=time.monotonic()+30
        while True:
            self.observe()
            if not self.members() and not self.held:break
            if time.monotonic()>deadline:raise RuntimeError("original normal cgroup did not retire; no unmount permitted")
            for key,(pid,born,pf) in list(self.held.items()):
                try:
                    if key not in term and not pid_ready(pf):signal.pidfd_send_signal(pf,signal.SIGTERM);term.add(key)
                    elif time.monotonic()>force and key not in killed and not pid_ready(pf):signal.pidfd_send_signal(pf,signal.SIGKILL);killed.add(key)
                except ProcessLookupError:pass
            time.sleep(.1)
        return {"term_original_members":len(term),"kill_original_members":len(killed)}
    def empty(self):
        self.observe();values={}
        f=os.open("cgroup.events",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.fd)
        try:body=os.read(f,4096).decode()
        finally:os.close(f)
        for line in body.splitlines():
            k,v=line.split();values[k]=int(v)
        if self.members() or self.held or values.get("populated")!=0:raise RuntimeError("original normal cgroup still populated")
        return {"path":self.path,"populated":0,"observed_members":self.observed,"observed_pidfds_retired":self.retired_observed,"peak_observed_live":self.peak}
    def remove_empty(self):
        result=self.empty();self.guard();os.close(self.procs);os.close(self.fd);os.rmdir("normal",dir_fd=self.parent);os.close(self.parent);return result

class ControlLines:
    def __init__(self,stream):self.fd=stream.fileno();self.buffer=bytearray();self.eof=False
    def receive(self,seconds):
        if b"\n" not in self.buffer:
            p=select.poll();p.register(self.fd,select.POLLIN|select.POLLHUP|select.POLLERR)
            if not p.poll(int(seconds*1000)):return None
            data=os.read(self.fd,65536)
            if not data:self.eof=True;raise EOFError("original owner control channel closed")
            self.buffer.extend(data)
            if len(self.buffer)>1048576:raise RuntimeError("oversized original owner control record")
        if b"\n" not in self.buffer:return None
        at=self.buffer.index(10);line=bytes(self.buffer[:at]);del self.buffer[:at+1]
        return json.loads(line)

def control_message(channel,seconds):
    until=time.monotonic()+seconds
    while time.monotonic()<until:
        value=channel.receive(min(1,max(.001,until-time.monotonic())))
        if value is not None:return value
    raise TimeoutError("original control channel deadline")

def bounded_unused(blockfd):
    if blockfd is not None:os.close(blockfd)
    run(["/usr/bin/udevadm","settle","--timeout=30"],35,cleanup=True)
    until=time.monotonic()+remain(30,True);last=None
    while time.monotonic()<until:
        last=nbd_state(NBD_NAME)
        if last["exists"] and not last["size"] and not last["pid"] and not last["holders"] and not last["slaves"]:
            return last
        time.sleep(.1)
    raise RuntimeError("original NBD did not become unused after mapper retirement and descriptor close: "+str(last))

def ordinary_path(path):
    if not isinstance(path,str):raise RuntimeError("normal path is not text")
    p=pathlib.PurePosixPath(path)
    if not path.startswith("/") or str(p)!=path or any(x in (".","..","") for x in path.split("/")[1:]):
        raise RuntimeError("normal input path is not ordinary absolute")
    return p

def strict_json(body):
    def pairs(rows):
        result={}
        for key,value in rows:
            if key in result:raise RuntimeError("duplicate original JSON member: "+key)
            result[key]=value
        return result
    def bad_number(value):raise RuntimeError("non-finite original JSON number: "+value)
    def finite_number(value):
        result=float(value)
        if not math.isfinite(result):return bad_number(value)
        return result
    return json.loads(body,object_pairs_hook=pairs,parse_constant=bad_number,parse_float=finite_number)

def ordinary_sha(value):
    return isinstance(value,str) and len(value)==64 and all(c in "0123456789abcdef" for c in value)

class ForkProcess:
    def __init__(self,pid):self.pid=pid;self.returncode=None
    def poll(self):
        if self.returncode is None:
            p,s=os.waitpid(self.pid,os.WNOHANG)
            if p:self.returncode=os.waitstatus_to_exitcode(s)
        return self.returncode
    def wait(self,timeout):
        until=time.monotonic()+timeout
        while self.poll() is None:
            if time.monotonic()>until:raise subprocess.TimeoutExpired("original normal child",timeout)
            time.sleep(.02)
        return self.returncode

def remote_wait_for_close(q,rawfd,rawdirfd,original):
    channel=ControlLines(sys.stdin.buffer);last_report=0;floor_ok=True
    while time.monotonic()<END-600:
        if q.p.poll() is not None:raise RuntimeError("original exporter retired while its normal owner is live")
        original_raw_guard(rawfd,rawdirfd,original)
        if time.monotonic()-last_report>=15:
            free=available(REMOTE_BASE);floor_ok=free>=POCKET_FLOOR
            emit("HEARTBEAT",task=TASK,free_bytes=free,floor_ok=floor_ok,raw_inode=original[:2]);last_report=time.monotonic()
        msg=channel.receive(1)
        if msg is not None:
            if msg.get("command") not in ("STOP","ABORT") or msg.get("task")!=TASK:raise RuntimeError("invalid original owner stop record")
            return msg
    raise RuntimeError("original remote owner exhausted its normal-build retirement reserve")

def remote_main(frame):
    global R,LOCAL,END,EVENTS,CLEANING
    LOCAL=False;END=time.monotonic()+frame["seconds"]
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    R={"schema":"p4-original-build-volume-remote-owner.v1","events":[],"commands":[],"success":False}
    assert os.geteuid()==0 and 60<=frame["seconds"]<=MAX_SECONDS
    assert frame["task"]==TASK and frame["raw_bytes"]==RAW_BYTES
    assert sha(pathlib.Path("/etc/machine-id").read_bytes())==frame["machine_id_sha256"]
    allowed=sorted(os.sched_getaffinity(0));assert len(allowed)>=3
    os.sched_setaffinity(0,{allowed[-1]});os.nice(15);io_idle()
    runfd=open_dir(RUN);run_initial=f9(os.fstat(runfd))
    sourcefd=globals()["_BOOT_SOURCE_FD"]
    sourceinitial=f9(os.fstat(sourcefd));sourcehash=fdhash(sourcefd)
    assert sourcehash==frame["source_sha256"]
    q=None;rawfd=None;rawdirfd=None;basefd=None;parentfd=None;sockinitial=None
    try:
        tool_set(frame["tools"])
        R["free_before"]=space()
        # This is the already allocated, exact original 560 GiB inode. No
        # second raw allocation occurs, so only its original free-space floor
        # is required; the full raw identity/geometry is checked below.
        if R["free_before"]<POCKET_FLOOR:raise RuntimeError("existing-volume owner would cross Pocket4 floor")
        if frame["original_raw"]["f9"]!=RAW_F9 or frame["original_raw"]["uuid"]!=RAW_UUID or frame["original_raw"]["superblock_sha256"]!=RAW_SUPERBLOCK_SHA:
            raise RuntimeError("actual existing raw differs from the closed original scope")
        if pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()!=frame["original_raw"]["boot_id"]:
            raise RuntimeError("original raw host boot changed")
        ver,_,_=run(["/usr/bin/dpkg-query","-W","-f="+"$"+"{Version}","qemu-utils"],30)
        if ver.decode()!=PACKAGE_VERSION:raise RuntimeError("installed package version differs")
        qf,qrec=hold("/usr/bin/qemu-nbd",frame["qemu_nbd_pin"])
        R["qemu_nbd"]=qrec
        parentfd=open_dir("/var/lib")
        basefd=os.open("droidloom-build-volumes",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parentfd)
        bs=os.fstat(basefd);ext4_fd(basefd)
        if bs.st_uid!=0 or bs.st_gid!=0 or stat.S_IMODE(bs.st_mode)!=0o700:raise RuntimeError("existing raw-volume parent changed")
        rawdirfd=os.open(TASK,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=basefd)
        ds=os.fstat(rawdirfd)
        if ds.st_uid!=0 or ds.st_gid!=0 or stat.S_IMODE(ds.st_mode)!=0o700:raise RuntimeError("existing raw directory changed")
        rawfd=os.open(RAW_NAME,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=rawdirfd)
        fcntl.flock(rawfd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        original=f9(os.fstat(rawfd))
        if original!=RAW_F9 or f9(os.stat(RAW_NAME,dir_fd=rawdirfd,follow_symlinks=False))!=RAW_F9:
            raise RuntimeError("original existing raw full identity changed")
        ext4_fd(rawfd)
        if os.fstat(rawfd).st_dev!=bs.st_dev or mount_id(rawfd)!=mount_id(basefd):raise RuntimeError("existing raw backing mount differs")
        # The prior export was retired. Fresh custody requires no other process
        # to hold this inode, as well as this original exclusive flock.
        references=[];scanned=0;scan_end=time.monotonic()+remain(30)
        for pp in pathlib.Path("/proc").iterdir():
            if not pp.name.isdigit() or int(pp.name)==os.getpid():continue
            try:
                for fp in (pp/"fd").iterdir():
                    if time.monotonic()>scan_end:raise RuntimeError("raw original-reference scan deadline")
                    try:
                        st=fp.stat();scanned+=1
                        if (st.st_dev,st.st_ino)==tuple(RAW_F9[:2]):references.append({"pid":int(pp.name),"fd":fp.name})
                    except (FileNotFoundError,ProcessLookupError):continue
            except (FileNotFoundError,ProcessLookupError):continue
        if references:raise RuntimeError("another original raw owner remains: "+str(references))
        R["raw_reference_scan"]={"other_references":references,"descriptors":scanned}
        R["raw_initial"]=original;R["raw_path"]=RAW_PATH;R["raw_bytes"]=RAW_BYTES
        R["raw_backing_mount_id"]=mount_id(rawfd)
        fsuuid=RAW_UUID;R["filesystem_uuid"]=fsuuid
        sb=superblock(rawfd)
        if sb["bytes"]!=RAW_BYTES or sb["uuid"]!=RAW_UUID or sb["superblock_sha256"]!=RAW_SUPERBLOCK_SHA or sb["state"]!=1:
            raise RuntimeError("original existing filesystem geometry/UUID/superblock changed")
        run(["/usr/sbin/e2fsck","-f","-n","/proc/self/fd/%d"%rawfd],120,pass_fds=(rawfd,))
        if f9(os.fstat(rawfd))!=RAW_F9:raise RuntimeError("read-only filesystem inspection changed the original raw")
        R["superblock_before_export"]=superblock(rawfd)
        if R["superblock_before_export"]!=sb:raise RuntimeError("raw superblock changed across read-only inspection")
        emit("reopened_original_existing_descriptor",raw_path=RAW_PATH,raw_bytes=RAW_BYTES,uuid=fsuuid,raw_f9=original)
        space();original_raw_guard(rawfd,rawdirfd,original);guards()
        qlog=os.open("qemu-server.log",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600,dir_fd=runfd)
        q=Child(["/usr/bin/qemu-nbd","--verbose","--persistent","--shared=1",
                 "--socket="+REMOTE_SOCKET,"--export-name="+EXPORT,
                 "--cache=writeback","--aio=threads","--format=raw","/proc/self/fd/%d"%rawfd],
                pass_fds=(rawfd,),stdout=qlog,stderr=qlog)
        os.close(qlog)
        waitend=time.monotonic()+remain(30)
        while not os.path.lexists(REMOTE_SOCKET):
            if q.p.poll() is not None or time.monotonic()>waitend:raise RuntimeError("server did not produce its private socket")
            time.sleep(.1)
        ss=os.lstat(REMOTE_SOCKET);assert stat.S_ISSOCK(ss.st_mode)
        sockinitial=f9(ss)
        os.chown(REMOTE_SOCKET,1000,1000,follow_symlinks=False);os.chmod(REMOTE_SOCKET,0o600,follow_symlinks=False)
        if os.lstat(REMOTE_SOCKET).st_ino!=sockinitial[1]:raise RuntimeError("new server socket replaced")
        emit("READY",raw_identity=original,raw_path=RAW_PATH,uuid=fsuuid,raw_bytes=RAW_BYTES,
             qemu_pid=q.p.pid,qemu_start_ticks=q.start,free_bytes=space())
        msg=remote_wait_for_close(q,rawfd,rawdirfd,original)
        if msg.get("command") not in ("STOP","ABORT") or msg.get("task")!=TASK:raise RuntimeError("invalid closed control command")
        q.signal(signal.SIGTERM)
        if q.wait(remain(30,True))!=0:raise RuntimeError("original server exit was not zero")
        R["commands"].append(q.rec)
        q=None
        os.fsync(rawfd);original_raw_guard(rawfd,rawdirfd,original)
        run(["/usr/sbin/e2fsck","-f","-n","/proc/self/fd/%d"%rawfd],600,pass_fds=(rawfd,),cleanup=True)
        R["superblock_after_close"]=superblock(rawfd)
        if R["superblock_after_close"]["uuid"]!=fsuuid:raise RuntimeError("post-close UUID mismatch")
        if R["superblock_after_close"]["bytes"]!=RAW_BYTES or R["superblock_after_close"]["state"]!=1:
            raise RuntimeError("post-close original filesystem is not clean or differs in geometry")
        if msg["command"]=="STOP":
            if msg.get("normal_child_retired") is not True or msg.get("original_nbd_unused") is not True:
                raise RuntimeError("normal owner stop omits complete original retirement")
            R["success"]=True
        R["raw_final"]=original_raw_guard(rawfd,rawdirfd,original)
        R["free_after"]=space()
        guards()
    except BaseException:
        R["error"]=traceback.format_exc()
    finally:
        CLEANING=True
        if q is not None:
            try:q.signal(signal.SIGTERM);q.wait(remain(30,True));R["commands"].append(q.rec)
            except BaseException:R["server_retirement_error"]=traceback.format_exc()
        if rawfd is not None:
            try:os.fsync(rawfd);R["retained_raw_f9"]=f9(os.fstat(rawfd))
            except BaseException:R["raw_fsync_error"]=traceback.format_exc()
            os.close(rawfd)
        for fd in (rawdirfd,basefd,parentfd):
            if fd is not None:os.close(fd)
        try:
            if fdhash(sourcefd)!=sourcehash or f9(os.fstat(sourcefd))!=sourceinitial:raise RuntimeError("original worker source changed")
            guards();R["input_bookends_equal"]=True
        except BaseException:R["bookend_error"]=traceback.format_exc();R["success"]=False
        for rec,fd in HELD:os.close(fd)
        R["all_original_children_retired"]=all(c.closed for c in CHILDREN)
        if not R["all_original_children_retired"]:R["success"]=False
        b=json_bytes(R);rf=os.open("REMOTE-RESULT.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600,dir_fd=runfd)
        exact_write(rf,b);os.fsync(rf);os.close(rf);os.close(runfd)
        wire=json.dumps({"event":"FINAL","result":R,"result_sha256":sha(b),"result_bytes":len(b)})
        wire_ok=len(wire.encode("utf-8"))+1<=900*1024
        if not wire_ok:
            wire=json.dumps({"event":"FINAL","result":{"success":False,"all_original_children_retired":R["all_original_children_retired"],"error":"complete original FINAL exceeds900KiB; full original remote RESULT is retained"},
                             "full_result_path":RUN+"/REMOTE-RESULT.json","full_result_sha256":sha(b),"full_result_bytes":len(b),"original_success_observed":R["success"],"full_wire_bytes":len(wire.encode("utf-8"))+1})
        print(wire,flush=True)
    return 0 if R["success"] and wire_ok else 1

class NormalChild(Child):
    def __init__(self,args,programfd,spec,group,stdout,stderr,*,uid,cwd,inherited):
        need(uid == 1000 and cwd in (HELPER_WORKSPACE, AUDIO_WORKSPACE), "fixed private helper/workspace child role/path")
        self.argv=args;gate_r,gate_w=os.pipe2(os.O_CLOEXEC);report_r,report_w=os.pipe2(os.O_CLOEXEC)
        env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C.UTF-8","HOME":"/home/qq","USER":"qq","LOGNAME":"qq"}
        if uid==0:env.update(HOME="/root",USER="root",LOGNAME="root")
        pid=os.fork()
        if pid==0:
            try:
                os.close(gate_w);os.close(report_r)
                if os.read(gate_r,1)!=b"G":raise RuntimeError("original parent did not admit child identity")
                os.setsid();exact_write(group.procs,str(os.getpid()).encode())
                if proc_group(os.getpid())!=group.path:raise RuntimeError("normal child lost original cgroup")
                os.close(group.procs);os.sched_setaffinity(0,set(spec["build_cpus"]))
                if resource.getrlimit(resource.RLIMIT_NOFILE)!=(1048576,1048576):
                    raise RuntimeError("normal child lost the original finite descriptor budget")
                os.setgroups([]);os.setresgid(uid,uid,uid);os.setresuid(uid,uid,uid)
                os.chdir(cwd);null=os.open("/dev/null",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
                os.dup2(null,0);os.close(null);os.dup2(stdout,1);os.dup2(stderr,2)
                exact_write(report_w,b'{"stage":"READY"}\n')
                if os.read(gate_r,1)!=b"X":raise RuntimeError("original parent did not admit namespace/privilege state")
                os.close(gate_r);os.set_inheritable(programfd,True)
                for fd in inherited:os.set_inheritable(fd,True)
                os.execve("/proc/self/fd/%d"%programfd,args,env)
            except BaseException as error:
                try:exact_write(report_w,(json.dumps({"stage":"ERROR","error":str(error)[:2048]})+"\n").encode())
                except BaseException:pass
                os._exit(126)
        os.close(gate_r);os.close(report_w);self.p=ForkProcess(pid);registered=False
        try:
            # The child cannot join its cgroup or execute until this original
            # pidfd/start identity is retained by the parent and its group.
            self.pidfd=os.pidfd_open(pid);self.start=start_ticks(pid);group.birth=self.start
            self.rec={"argv":args,"pid":pid,"start_ticks":self.start,"started":time.monotonic()}
            self.closed=False;CHILDREN.append(self);group.original_child=self;registered=True
            exact_write(gate_w,b"G");data=bytearray();until=time.monotonic()+remain(30)
            while b"\n" not in data:
                if time.monotonic()>until:raise TimeoutError("original normal child preparation handshake")
                poll=select.poll();poll.register(report_r,select.POLLIN|select.POLLHUP)
                if not poll.poll(100):continue
                block=os.read(report_r,4096)
                if not block:raise RuntimeError("normal child closed before original READY")
                data.extend(block)
                if len(data)>4096:raise RuntimeError("oversized normal child preparation report")
            if json.loads(data)!={"stage":"READY"}:raise RuntimeError("normal child pre-exec failed: "+data.decode())
            ns=os.readlink("/proc/%d/ns/mnt"%pid);status=pathlib.Path("/proc/%d/status"%pid).read_text()
            if ns!=os.readlink("/proc/self/ns/mnt") or proc_group(pid)!=group.path or start_ticks(pid)!=self.start:
                raise RuntimeError("original normal child lost its mount namespace/cgroup identity")
            for field in ("Uid:","Gid:"):
                values=next(x for x in status.splitlines() if x.startswith(field)).split()[1:]
                if list(map(int,values))!=[uid]*4:raise RuntimeError("normal child privilege drop differs")
            self.rec["pre_exec_original_namespace"]=ns;self.rec["pre_exec_uid_gid"]=[uid,uid]
            group.observe();exact_write(gate_w,b"X");os.close(gate_w);gate_w=None
            # CLOEXEC of the original report descriptor proves exec completed;
            # an exec failure emits ERROR before exiting and remains retained.
            data=bytearray();until=time.monotonic()+remain(30)
            while True:
                if time.monotonic()>until:raise TimeoutError("original normal ELF exec handshake")
                poll=select.poll();poll.register(report_r,select.POLLIN|select.POLLHUP)
                if not poll.poll(100):continue
                block=os.read(report_r,4096)
                if not block:break
                data.extend(block)
                if len(data)>4096:raise RuntimeError("oversized original normal exec report")
            if data:raise RuntimeError("original normal ELF exec failed: "+data.decode())
        finally:
            if gate_w is not None:os.close(gate_w)
            os.close(report_r)
            if not registered:
                # No G was sent: this direct child cannot join/mutate/exec.
                # Closing its original gate releases it only to exit126.
                code=self.p.wait(30)
                pf=getattr(self,"pidfd",None)
                if pf is not None:
                    if not pid_ready(pf):raise RuntimeError("unadmitted fork pidfd is not retired")
                    os.close(pf)
                R["unadmitted_normal_fork_retired"]={"pid":pid,"exit_code":code,"first_gate_never_released":True,"original_waitpid_completed":True}

# Only private compile + ordinary Debian proof run here. No complete-product,
# physical publication, reboot, service enabling or daemon registration entry.
VOLUME_FD = None
VOLUME_NODE = None
VOLUME_MOUNT_ID = None
ROUTE = None


def need(value, message):
    if not value:
        raise RuntimeError(message)


def f5(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid]


def full_body(fd, maximum):
    before = f9(os.fstat(fd))
    need(stat.S_ISREG(before[2]) and 0 <= before[6] <= maximum,
         "bounded original regular body differs")
    pieces = []
    at = 0
    while at < before[6]:
        remain(30, True)
        block = os.pread(fd, min(1024**2, before[6] - at), at)
        need(block, "original body shortened")
        pieces.append(block)
        at += len(block)
    need(not os.pread(fd, 1, at) and before == f9(os.fstat(fd)),
         "original body changed during complete read")
    return b"".join(pieces)


class OriginalFixedRoute:
    """Root keeps original public files; private identity is O_PATH only.

    The only caller remains sudo -u qq /usr/bin/ssh pocket4. This comparison
    comes from the actual r3 route, not from an alternative endpoint/config.
    """
    def __init__(self, expected):
        self.expected = expected
        self.private = []
        self.aliases = []
        self.parents = []
        self.config = None
        seen = set()
        for row in expected["inputs"]:
            for path in (row["path"], row["canonical"]):
                current = pathlib.Path(path).parent
                for directory in [*reversed(current.parents), current]:
                    if str(directory) in seen:
                        continue
                    seen.add(str(directory))
                    requested = str(directory)
                    canonical = os.path.realpath(requested)
                    if canonical != requested:
                        need(requested == "/bin" and canonical == "/usr/bin",
                             "unexpected original route parent alias")
                        alias = os.open(requested, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
                        alias_node = f9(os.fstat(alias))
                        link = os.readlink(requested)
                        self.aliases.append((requested, alias, alias_node, link))
                        need(stat.S_ISLNK(alias_node[2]) and alias_node[3:6] == [1, 0, 0]
                             and link == "usr/bin"
                             and alias_node == f9(os.stat(requested, follow_symlinks=False))
                             and os.path.realpath(requested) == canonical,
                             "original /bin parent alias changed")
                    fd = open_dir(canonical)
                    node = f5(os.fstat(fd))
                    need(node[3] in (0, 1000) and not node[2] & 0o022,
                         "original route parent is foreign or writable")
                    self.parents.append((canonical, fd, node))
            alias = os.open(row["path"], os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
            alias_node = f9(os.fstat(alias))
            self.aliases.append((row["path"], alias, alias_node,
                                 os.readlink(row["path"]) if stat.S_ISLNK(alias_node[2]) else None))
            need(os.path.realpath(row["path"]) == row["canonical"],
                 "actual fixed SSH route canonical path changed")
            if row["body_read"]:
                need(row["body_hashed"] and ordinary_sha(row["sha256"]),
                     "public route body pin missing")
                hold(row["path"], {"path": row["path"], "resolved": row["canonical"],
                                   "f9": row["f9"], "sha256": row["sha256"]})
            else:
                need(row["path"] == PRIVATE_IDENTITY and row["canonical"] == PRIVATE_IDENTITY
                     and row["body_hashed"] is False and row["sha256"] is None
                     and alias_node == row["f9"]
                     and alias_node[2:6] == [stat.S_IFREG | 0o600, 1, 1000, 1000],
                     "original private identity metadata differs")
                self.private.append((alias, row))
        need(len(self.private) == 1, "one original metadata-only private identity required")
        self.config = open_dir("/etc/ssh/ssh_config.d")
        self.config_f5 = f5(os.fstat(self.config))
        self.guard()

    def guard(self):
        for name, fd, node in self.parents:
            need(f5(os.fstat(fd)) == node == f5(os.stat(name, follow_symlinks=False)),
                 "original SSH route parent FD/name changed")
        for name, fd, node, link in self.aliases:
            need(f9(os.fstat(fd)) == node == f9(os.stat(name, follow_symlinks=False))
                 and (os.readlink(name) if stat.S_ISLNK(node[2]) else None) == link,
                 "original route alias or private O_PATH changed")
        for path in self.expected["absent_adjuncts"]:
            need(not os.path.lexists(path), "originally absent SSH adjunct appeared")
        need(f5(os.fstat(self.config)) == self.config_f5
             == f5(os.stat("/etc/ssh/ssh_config.d", follow_symlinks=False))
             and sorted(os.listdir(self.config)) == self.expected["config_directory_names"],
             "original SSH configuration directory changed")
        guards()

    def close(self):
        for _, fd, _, _ in self.aliases:
            os.close(fd)
        for _, fd, _ in self.parents:
            os.close(fd)
        if self.config is not None:
            os.close(self.config)


def admit_build(spec):
    need(spec["schema"] == "p4.private-workspace-existing-volume-build.v2"
         and spec["compile_seconds"] == 1800 and spec["audio_seconds"] == 3600
         and spec["compile_workspace"] == HELPER_WORKSPACE and spec["audio_workspace"] == AUDIO_WORKSPACE
         and spec["unit_cpus"] == [26, 27] and spec["memory_max_bytes"] == 32 * 1024**3
         and spec["tasks_max"] == 4096 and spec["free_floor_bytes"] == 128 * 1024**3
         and spec["normal_product_created"] is False and spec["debs_imported_into_normal_producer"] is False,
         "closed helper/workspace specification differs")
    for role, path, maximum, wanted in (
        ("helper_controller", HELPER_SCRIPT, 256 * 1024, HELPER_SOURCE_SHA),
        ("helper_bundle", HELPER_BUNDLE_PATH, 1024**2, HELPER_BUNDLE_SHA),
        ("audio_controller", AUDIO_SCRIPT, 256 * 1024, AUDIO_SOURCE_SHA),
        ("audio_bundle", AUDIO_BUNDLE_PATH, 16 * 1024**2, AUDIO_BUNDLE_SHA),
    ):
        pin = spec[role]
        need(pin["path"] == pin["resolved"] == path and pin["f9"][3:6] == [1, 1000, 1000]
             and not pin["f9"][2] & 0o022 and 0 < pin["f9"][6] <= maximum
             and pin["sha256"] == wanted, "fixed helper/workspace source input differs")
        hold(path, pin)
    programfd, pin = hold(PYTHON_PATH, spec["python"])
    need(pin["f9"][4:6] == [0, 0] and os.pread(programfd, 4, 0) == b"\x7fELF",
         "original workspace Python differs")
    return programfd


def volume_guard():
    need(VOLUME_FD is not None and f5(os.fstat(VOLUME_FD)) == VOLUME_NODE
         == f5(os.stat(MOUNT, follow_symlinks=False))
         and mount_id(VOLUME_FD) == VOLUME_MOUNT_ID,
         "original private volume mount FD/name changed")
    rows = mounted_here()
    need(len(rows) == 1 and int(rows[0][0]) == VOLUME_MOUNT_ID
         and rows[0][2] == "43:15" and rows[0][rows[0].index("-") + 1] == "ext4"
         and "rw" in rows[0][5].split(","), "original private writable ext4 mount differs")


def long_resources():
    local_free = space()
    volume_guard()
    v = os.fstatvfs(VOLUME_FD)
    free = v.f_frsize * v.f_bavail
    need(free >= BUILD_DISK_FLOOR, "original writable build volume below128GiB")
    memory = dict((a, int(b.split()[0]) * 1024) for a, b in
                  (line.split(":", 1) for line in pathlib.Path("/proc/meminfo").read_text().splitlines()))
    need(memory["MemAvailable"] >= MEMORY_FLOOR, "host available memory below16GiB")
    if ROUTE is not None:
        ROUTE.guard()
    return {"local_free_bytes": local_free, "original_volume_free_bytes": free,
            "original_volume_mount_id": VOLUME_MOUNT_ID,
            "available_memory_bytes": memory["MemAvailable"]}


def sealed_output(path, maximum, require_single=True):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOATIME)
    try:
        node = f9(os.fstat(fd))
        need(stat.S_ISREG(node[2]) and (node[3] == 1 if require_single else node[3] > 0)
             and node[4] in (0, 1000, 65000) and not node[2] & 0o022,
             "original retired output protection differs: " + str(path))
        body = full_body(fd, maximum)
        need(node == f9(os.fstat(fd)) == f9(os.stat(path, follow_symlinks=False)),
             "original retired output FD/name changed")
        pin = {"path": str(path), "resolved": str(path), "f9": node, "sha256": sha(body)}
        HELD.append((pin, fd))
        return body, pin
    except BaseException:
        os.close(fd)
        raise


def save_private_output(output, name, body):
    need("/" not in name and name not in ("", ".", ".."), "private output basename")
    fd = os.open(output / name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        exact_write(fd, body)
        os.fchown(fd, 1000, 1000)
        os.fchmod(fd, 0o400)
        os.fsync(fd)
        node = f9(os.fstat(fd))
        need(node == f9(os.stat(output / name, follow_symlinks=False))
             and full_body(fd, len(body)) == body, "new private output did not retain exact body")
        return {"path": str(output / name), "f9": node, "bytes": len(body), "sha256": sha(body)}
    finally:
        os.close(fd)


def private_stage(stage, spec, args, programfd, uid, cwd, inherited, seconds, ssh, channel, output):
    global NORMAL_RETIRED, CLEANING
    need(stage in ("COMPILE", "AUDIO") and uid == 1000, "fixed private helper/workspace stage role")
    group = OwnedNormalGroup(spec)
    NORMAL_RETIRED = False
    CLEANING = False
    child = None
    result = {"stage": stage, "success": False, "seconds": seconds, "uid": uid}
    R.setdefault("private_stages", []).append(result)
    logfds = []
    try:
        for name in (stage + "-STDOUT.log", stage + "-STDERR.log"):
            fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            os.fchown(fd, 1000, 1000)
            logfds.append(fd)
        long_resources()
        guards()
        need(END - time.monotonic() >= seconds + 120 + 900,
             "preparation consumed fixed private stage retirement reserve")
        child = NormalChild(args, programfd, spec, group, logfds[0], logfds[1],
                            uid=uid, cwd=cwd, inherited=inherited)
        result["original_child"] = child.rec
        emit("PRIVATE_STAGE_STARTED", stage=stage, pid=child.p.pid,
             start_ticks=child.start, argv=args, uid=uid)
        last_remote = time.monotonic()
        deadline = min(child.rec["started"] + seconds + 120, END - 900)
        last_report = 0
        while child.p.poll() is None:
            group.observe()
            need(time.monotonic() < deadline, "private original stage deadline exceeded")
            need(ssh.p.poll() is None, "original exporter SSH retired during private stage")
            msg = channel.receive(1)
            if msg is not None:
                need(msg.get("event") == "HEARTBEAT" and msg.get("task") == TASK,
                     "unexpected original exporter heartbeat")
                last_remote = time.monotonic()
                result["last_remote_heartbeat"] = msg
                need(msg.get("floor_ok") is True, "original backing-volume free floor")
            need(time.monotonic() - last_remote <= 90, "original exporter heartbeat expired")
            need(all(os.fstat(fd).st_size <= BUILD_LOG_LIMIT for fd in logfds),
                 "private stage log bound")
            if time.monotonic() - last_report >= 15:
                metrics = long_resources()
                emit("NORMAL_PROGRESS", stage=stage, pid=child.p.pid,
                     elapsed=time.monotonic() - child.rec["started"], **metrics)
                last_report = time.monotonic()
        result["exit_code"] = child.wait(remain(30, True))
        R["commands"].append(child.rec)
        child = None
        result["cgroup_retirement"] = group.empty()
        result["success"] = result["exit_code"] == 0
    except BaseException:
        result["error"] = traceback.format_exc()
    finally:
        CLEANING = True
        if child is None:
            pending = getattr(group, "original_child", None)
            if pending is not None and not pending.closed:
                child = pending
        if child is not None or group.members():
            result["cancellation"] = group.stop()
            if child is not None:
                child.signal(signal.SIGTERM)
                result["exit_code"] = child.wait(remain(30, True))
                R["commands"].append(child.rec)
                child = None
        result["cgroup_retirement"] = group.remove_empty()
        NORMAL_RETIRED = True
        for fd in logfds:
            os.fsync(fd)
            os.close(fd)
        result["logs"] = []
        for name in (stage + "-STDOUT.log", stage + "-STDERR.log"):
            if os.path.exists(output / name):
                _, pin = sealed_output(output / name, BUILD_LOG_LIMIT)
                result["logs"].append(pin)
        emit("PRIVATE_STAGE_RETIRED", stage=stage, success=result["success"],
             exit_code=result.get("exit_code"), cgroup=result["cgroup_retirement"])
    return result


def collect_private_reports(output, retirement):
    """Retain real report/log bytes before the original mount is closed."""
    import base64, gzip
    need(NORMAL_RETIRED and retirement["cgroup_retirement"]["populated"] == 0,
         "original private subtree must retire before report capture")
    rows = []
    directories = []
    aggregate = 0
    source = pathlib.Path(PROOF_WORK)
    try:
        scopefd = open_dir(str(source))
    except FileNotFoundError:
        return {"proof_scope_absent": True, "original_stage_retirement": retirement}
    try:
        scope_node = f9(os.fstat(scopefd))
        scope_names = sorted(os.listdir(scopefd))
        paths = [source / name for name in ("RESULT.json", "DRIVER-RESULT.json", "INIT-RESULT.json")]
        logs = source / "root/build/native22-command-logs"
        try:
            logfd = open_dir(str(logs))
        except FileNotFoundError:
            logfd = None
        if logfd is not None:
            node = f9(os.fstat(logfd))
            names = sorted(os.listdir(logfd))
            need(len(names) <= 512, "ordinary private command log roster exceeds bound")
            need(all(len(name) == 10 and name[:3].isdigit() and name[3:] in (".stdout", ".stderr")
                     for name in names), "nonordinary private command log name")
            directories.append((str(logs), logfd, node, names))
            paths.extend(logs / name for name in names)
        for path in paths:
            if not os.path.lexists(path):
                rows.append({"path": str(path), "absent": True})
                continue
            body, pin = sealed_output(path, 128 * 1024**2)
            aggregate += len(body)
            need(aggregate <= 192 * 1024**2, "aggregate private report/log bound")
            rows.append({**pin, "bytes": len(body), "base64": base64.b64encode(body).decode()})
        for path, fd, node, names in directories:
            need(f9(os.fstat(fd)) == node == f9(os.stat(path, follow_symlinks=False))
                 and sorted(os.listdir(fd)) == names, "original log directory changed after retirement")
        need(f9(os.fstat(scopefd)) == scope_node == f9(os.stat(source, follow_symlinks=False))
             and sorted(os.listdir(scopefd)) == scope_names, "original report scope changed")
        guards()
        decoded = json_bytes({"schema": "p4.private-mm-debian-complete-original-bodies.v1",
                              "original_stage_retirement": retirement, "files": rows,
                              "scope_f9": scope_node, "scope_names": scope_names,
                              "all_original_bookends": True})
        zipped = gzip.compress(decoded, 9, mtime=0)
        need(len(zipped) <= 32 * 1024**2, "compressed original report bound")
        result = {"archive": save_private_output(output, "ORIGINALS.json.gz", zipped),
                  "decoded_bytes": len(decoded), "decoded_sha256": sha(decoded),
                  "original_files": len(rows), "raw_source_bytes": aggregate,
                  "all_original_bookends": True}
        return result
    finally:
        # Success was assigned only after complete books. On any read error,
        # preserve that error but still close our own original report FDs so
        # they cannot themselves keep the already retired private mount busy.
        remaining = []
        for pin, fd in HELD:
            if pathlib.PurePosixPath(pin["path"]).is_relative_to(PROOF_WORK):
                os.close(fd)
            else:
                remaining.append((pin, fd))
        HELD[:] = remaining
        for _, fd, _, _ in directories:
            os.close(fd)
        os.close(scopefd)


def normal_build(spec, programfd, mountfd, ssh, channel, output):
    global CLEANING
    volume_guard()
    root_names = sorted(os.listdir(mountfd))
    helper_name = pathlib.Path(HELPER_WORKSPACE).name
    audio_name = pathlib.Path(AUDIO_WORKSPACE).name
    need(len(root_names) <= 512 and helper_name not in root_names and audio_name not in root_names,
         "original volume root is not bounded/fresh for the two workspaces")
    original_children = {name: f9(os.stat(name, dir_fd=mountfd, follow_symlinks=False)) for name in root_names}
    helperfd = audiofd = None
    result = {"success": False, "normal_product_created": False, "debs_imported_into_normal_producer": False,
              "volume_old_root_children": original_children, "new_private_names": []}
    R["private_build"] = result
    try:
        helperfd, helpernode = new_dir(mountfd, helper_name, mode=0o700, uid=1000, gid=1000)
        result["new_private_names"].append(helper_name)
        args = [PYTHON_PATH, "-I", "-B", HELPER_SCRIPT, str(helperfd), json.dumps(f5(os.fstat(helperfd)))]
        compiled = private_stage("COMPILE", dict(spec, build_cpus=[27]), args, programfd, 1000,
                                 HELPER_WORKSPACE, (helperfd,), spec["compile_seconds"], ssh, channel, output)
        result["compile"] = compiled
        body, report_pin = sealed_output(pathlib.Path(HELPER_SCOPE) / "RESULT.json", 8 * 1024**2)
        report = strict_json(body)
        result["compile_result"] = report_pin
        need(compiled["success"] is report["success"] and report["success"] is True
             and report["C_written"] is False and report["all_original_bookends"] is True
             and report["changed_inputs"] == [] and report["original_children_retired"] is True
             and report["head"] == SOURCE_HEAD and report["source_count"] == 4225 and report["projection_count"] == 4227
             and [row["label"] for row in report["commands"]] == ["head-before", "status-before", "roster-before",
                 "rustfmt-audio-scope-helper", "cargo-audio-scope-helper-build", "head-after", "status-after", "roster-after"]
             and all(row["exit"] == 0 and row["pidfd_retired"] and row["group_absent"]
                     and row["controller_failure"] is None for row in report["commands"])
             and report["private_audio_library_built"] is True and report["private_audio_library_loaded"] is False
             and report["private_audio_scope"] == {"repo": AUDIO_WORKSPACE + "/source-projection",
                                                   "work": AUDIO_WORKSPACE + "/original-audio-inputs"},
             "new exact-scope helper did not actually compile and retire")
        helper_binding = report["original_volume_binding"]
        need(helper_binding["path"] == HELPER_WORKSPACE and helper_binding["f5"] == f5(os.fstat(helperfd))
             and helper_binding["mount_id"] == VOLUME_MOUNT_ID and helper_binding["inherited_original_fd"] is True
             and helper_binding["free_floor_bytes"] == 128 * 1024**3,
             "compiled helper original mount binding differs")
        library = report["private_audio_library"]
        library_path = HELPER_SCOPE + "/audio-inputs-private.so"
        need(library["path"] == library_path and library["f9"][2:6] == [stat.S_IFREG | 0o500, 1, 1000, 1000]
             and 4096 <= library["bytes"] == library["f9"][6] <= 64 * 1024**2,
             "actual newly compiled helper path/shape differs")
        library_fd, original_library = hold(library_path, dict(path=library_path, resolved=library_path,
            f9=library["f9"], sha256=library["sha256"]))
        need(os.pread(library_fd, 6, 0) == b"\x7fELF\x02\x01", "actual helper is not host ELF")
        result["actual_private_audio_library"] = original_library
        audiofd, audionode = new_dir(mountfd, audio_name, mode=0o700, uid=1000, gid=1000)
        result["new_private_names"].append(audio_name)
        audio_args = [PYTHON_PATH, "-I", "-B", AUDIO_SCRIPT, str(audiofd), json.dumps(f5(os.fstat(audiofd))),
                      str(library_fd), json.dumps(library, sort_keys=True)]
        audio = private_stage("AUDIO", dict(spec, build_cpus=[27]), audio_args, programfd, 1000,
                              AUDIO_WORKSPACE, (audiofd, library_fd), spec["audio_seconds"], ssh, channel, output)
        result["audio"] = audio
        body, audio_pin = sealed_output(pathlib.Path(AUDIO_RESULT_PATH), 8 * 1024**2)
        actual = strict_json(body)
        need(actual["schema"] == "p4.normal-application-bridge-radio_compile.v1"
             and actual["C_written"] is False and actual["all_original_bookends"] is True
             and actual["changed_inputs"] == [] and actual["original_children_retired"] is True
             and actual["source_count"] == 4225 and actual["parent"] == SOURCE_HEAD,
             "actual workspace source/child custody did not close")
        binding = actual["original_volume_binding"]
        need(binding["path"] == AUDIO_WORKSPACE and binding["f5"] == f5(os.fstat(audiofd))
             and binding["mount_id"] == VOLUME_MOUNT_ID and binding["inherited_original_fd"] is True
             and binding["free_floor_bytes"] == 128 * 1024**3,
             "actual inherited workspace mount binding differs")
        need(audio["success"] is actual["success"], "workspace process exit/report success mismatch")
        environment_commands = actual.get("audio_environment_commands", [])
        need(len(environment_commands) <= 17 and all(row["pidfd_retired"] and row["group_absent"]
             for row in environment_commands), "original Audio18 extractors have not retired")
        if "audio_environment_preparation" in actual:
            need(actual.get("audio_environment_final", {}).get("original_live_owner_retired") is True
                 and actual["audio_environment_final"]["all_original_inputs_unchanged"] is True,
                 "original live Rust audio owner did not retire")
        result["audio_result"] = audio_pin
        result["production_workspace_check_succeeded"] = actual.get("cargo_check_succeeded", False)
        result["independent_fixture_check_succeeded"] = actual.get("fixture_check_succeeded", False)
        if actual["success"]:
            need(actual["cargo_check_succeeded"] is True and actual["fixture_check_succeeded"] is True
                 and actual["head"] == SOURCE_HEAD and actual["projection_count"] == AUDIO_EXPECTED["projection_count"]
                 and [x["label"] for x in actual["commands"]] == AUDIO_EXPECTED["command_labels"]
                 and all(x["exit"] == 0 and x["pidfd_retired"] and x["group_absent"]
                         and x["controller_failure"] is None for x in actual["commands"]),
                 "workspace exact commands did not all pass")
            need(len(environment_commands) == 17
                 and [row["label"] for row in environment_commands] == ["audio-input-extract-" + str(i).zfill(2) for i in range(1, 18)]
                 and all(row["exit"] == 0 and row["controller_failure"] is None for row in environment_commands)
                 and actual["audio_library_binding"]["f9"] == library["f9"]
                 and actual["audio_library_binding"]["sha256"] == library["sha256"]
                 and actual["audio_library_binding"]["inherited_original_fd"] is True
                 and actual["audio_environment_preparation"]["actual_extraction_commands"] == 17
                 and actual["audio_environment_preparation"]["normal_product_owner_created"] is False,
                 "normal Audio18 or actual inherited helper binding did not close")
            for key, expected_key in (("focused_test_counts", "focused_tests"), ("fixture_test_counts", "fixture_tests")):
                counts = actual[key]
                expected = AUDIO_EXPECTED[expected_key]
                need(len(counts) == len(expected), "workspace focused test roster differs")
                for got, wanted in zip(counts, expected):
                    actual_names = got["actual_names"]
                    declared_names = wanted.get("exact_names")
                    need(isinstance(actual_names, list) and all(isinstance(name, str) for name in actual_names),
                         "workspace actual test names are not a string roster")
                    if declared_names is None:
                        names_match = all(name.split("::")[-1] == wanted["filter"] for name in actual_names)
                    else:
                        need(isinstance(declared_names, list) and len(declared_names) == wanted["passed"]
                             and all(isinstance(name, str) for name in declared_names)
                             and len(set(declared_names)) == wanted["passed"],
                             "workspace declared exact test roster differs")
                        names_match = set(actual_names) == set(declared_names)
                    need(got["test"] == wanted["filter"]
                         and tuple(got[k] for k in ("passed", "failed", "ignored", "measured")) == (wanted["passed"], 0, 0, 0)
                         and type(got["filtered_out"]) is int and got["filtered_out"] >= 0
                         and len(actual_names) == wanted["passed"] and len(set(actual_names)) == wanted["passed"]
                         and names_match,
                         "workspace focused test did not execute its actual closed set")
        result["success"] = actual["success"]
    finally:
        if audiofd is not None:
            inode_guard(AUDIO_WORKSPACE, audiofd, audionode)
            os.close(audiofd)
        if helperfd is not None:
            inode_guard(HELPER_WORKSPACE, helperfd, helpernode)
            os.close(helperfd)
        for name, node in original_children.items():
            need(f9(os.stat(name, dir_fd=mountfd, follow_symlinks=False)) == node,
                 "an old original volume root child changed: " + name)
        need(sorted(os.listdir(mountfd)) == sorted(root_names + result["new_private_names"]),
             "original volume root closed names changed")
        result["old_volume_root_children_unchanged"] = True
        CLEANING = False
    return result


BOOTSTRAP=r'''
import os,sys,hashlib,pathlib
n=int(sys.argv[1]);want=sys.argv[2];task=sys.argv[3];peer=sys.argv[4]
assert 1<n<262144 and len(want)==64 and task=='p4-workspace-volume-boot-f39d-20261205-r11'
assert os.geteuid()==0 and hashlib.sha256(pathlib.Path("/etc/machine-id").read_bytes()).hexdigest()==peer
b=sys.stdin.buffer.read(n);assert len(b)==n and hashlib.sha256(b).hexdigest()==want
parent=os.open("/run",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
os.mkdir(task,0o711,dir_fd=parent)
d=os.open(task,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
os.fchmod(d,0o711)
os.mkdir("sockets",0o700,dir_fd=d)
sd=os.open("sockets",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=d)
os.fchown(sd,1000,1000);os.fchmod(sd,0o700);os.close(sd)
f=os.open("worker.py",os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)
at=0
while at<len(b):at+=os.write(f,b[at:])
os.fsync(f);os.fsync(d);os.close(d);os.close(parent)
os.lseek(f,0,0);assert hashlib.sha256(os.read(f,len(b)+1)).hexdigest()==want
sys.argv=["/proc/self/fd/%d"%f,"--remote"]
exec(compile(b,sys.argv[0],"exec"),{"__name__":"__main__","__file__":sys.argv[0],"_BOOT_SOURCE_FD":f})
'''

def main(auth_path,auth_sha):
    global R,LOCAL,END,EVENTS,CLEANING,VOLUME_FD,VOLUME_NODE,VOLUME_MOUNT_ID,ROUTE
    LOCAL=True;END=time.monotonic()+MAX_SECONDS
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    assert os.geteuid()==0
    os.sched_setaffinity(0,{26});os.nice(15);io_idle()
    af=os.open(auth_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    ast=os.fstat(af);ab=os.read(af,65537)
    assert stat.S_ISREG(ast.st_mode) and ast.st_uid==0 and ast.st_nlink==1 and stat.S_IMODE(ast.st_mode)==0o600
    assert len(ab)<65537 and sha(ab)==auth_sha and f9(os.fstat(af))==f9(ast)
    A=json.loads(ab)
    need(A["schema"]=="p4-private-mm-existing-volume-owner-authorization.v1"
         and A["task"]==TASK and A["run_id"]==RUN_ID and A["system_unit"]==UNIT
         and A["raw_path"]==RAW_PATH and A["original_raw_f9"]==RAW_F9 and A["raw_uuid"]==RAW_UUID
         and A["raw_bytes"]==RAW_BYTES and A["mountpoint"]==MOUNT and A["device"]==DEVICE
         and A["max_seconds"]==MAX_SECONDS and A["private_compile_seconds"]==1800 and A["private_audio_seconds"]==3600
         and A["free_floor_bytes"]==128*1024**3
         and A["private_mount_namespace"] is True and A["existing_raw_only"] is True
         and A["allow_format"] is False and A["allow_install"] is False
         and A["allow_service_start"] is False and A["allow_publication"] is False
         and A["allow_reboot"] is False and A["nbd_timeout_seconds"]==30,
         "private existing-volume authorization scope differs")
    sourcefd,sourcepin=hold(os.path.abspath(__file__))
    source=os.pread(sourcefd,sourcepin["f9"][6],0)
    assert sourcepin["sha256"]==A["controller_sha256"]
    ip=pathlib.Path(__file__).with_name("INPUTS.json")
    inf,inp=hold(str(ip));ib=os.pread(inf,inp["f9"][6],0)
    assert sha(ib)==A["inputs_sha256"]
    I=json.loads(ib)
    assert I["schema"]=="p4-existing-build-volume-owner-inputs.v1"
    buildpath=pathlib.Path(__file__).with_name("BUILD.json")
    buildfd,buildpin=hold(str(buildpath));buildbytes=os.pread(buildfd,buildpin["f9"][6]+1,0)
    if len(buildbytes)>65536 or sha(buildbytes)!=A["build_sha256"]:raise RuntimeError("original closed build specification differs")
    BUILD=json.loads(buildbytes)
    programfd=admit_build(BUILD)
    assert sha(pathlib.Path("/etc/machine-id").read_bytes())==I["ai395_machine_id_sha256"]
    assert pathlib.Path("/proc/sys/kernel/osrelease").read_text().strip()==I["ai395_kernel"]
    assert pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()==I["ai395_boot_id"]
    O=pathlib.Path(OUTPUT_PATH)
    O.mkdir(mode=0o700);os.chown(O,1000,1000)
    R={"schema":"p4-private-mm-original-existing-volume-owner.v1","events":[],"commands":[],"success":False,
       "authorization":{"path":auth_path,"sha256":auth_sha,"f9":f9(ast)},"source":sourcepin,"inputs":inp,"build_specification":buildpin,
       "scope":{"raw":RAW_PATH,"raw_bytes":RAW_BYTES,"mountpoint":MOUNT,"device":DEVICE,"duration":MAX_SECONDS,
                "normal_product_created":False,"private_debs_imported_into_normal_producer":False,"publication":False,"reboot":False,"service_starts":0}}
    EVENTS=os.open(O/"EVENTS.jsonl",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600);os.fchown(EVENTS,1000,1000)
    ssh=None;localq=None;blockfd=None;mountfd=None;mountparent=None;mount_original=None;runfd=None
    own_module=False;attached=False;mounted=False;remote_final=None;module_before=None;mounttarget=None;channel=None
    retired_mapper=None;retired_export_ssh=None
    try:
        tool_set(I["ai395_tools"]);R["free_before"]=space()
        ROUTE=OriginalFixedRoute(I["original_fixed_route"])
        R["original_route"]=I["original_fixed_route"]
        # The reviewed root system unit already supplies this finite budget.
        # Confirm the real inherited limits before the long producer starts;
        # do not discover a 1024-FD caller at the final 476-source publication.
        soft_nofile,hard_nofile=resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft_nofile!=1048576 or hard_nofile!=1048576:
            raise RuntimeError("original owner NOFILE differs from its reviewed system unit")
        R["original_nofile"]={"soft":soft_nofile,"hard":hard_nofile,"unchanged":True}
        priorfd,priorpin=hold(I["prior_trial"]["path"],I["prior_trial"])
        prior=json.loads(os.pread(priorfd,priorpin["f9"][6]+1,0))
        if prior["known_remaining_children"] or not prior["input_bookends_equal"] or not prior["introduced_nbd_module_removed"]:
            raise RuntimeError("previous actual trial did not retire cleanly")
        if prior["final_mount_rows"] or not prior["remote_final"]["result"]["all_original_children_retired"] or prior["remote_final"]["result"]["retained_raw_f9"]!=I["original_raw_predecessor"]["f9"]:
            raise RuntimeError("previous actual original raw retirement differs")
        cf,cp=hold(I["readonly_closure"]["path"],I["readonly_closure"])
        closure=json.loads(os.pread(cf,cp["f9"][6]+1,0))
        if not closure["success"] or not closure["original_input_bookends_equal"] or not closure["original_raw_readonly_verify_completed"]:
            raise RuntimeError("prior actual readonly closure was not complete")
        if closure["prior_original_result_sha256"]!=priorpin["sha256"] or closure["remote"]["original_raw_f9"]!=I["original_raw_predecessor"]["f9"] or closure["remote"]["original_superblock_sha256"]!=I["original_raw_predecessor"]["superblock_sha256"]:
            raise RuntimeError("prior original raw closure comparison differs")
        if not closure["remote"]["success"] or closure["remote"]["raw_reference_scan"]["other_references"]:
            raise RuntimeError("prior readonly raw owner did not close")
        # Each original retirement bridges only its own epoch. Twelve fixed
        # retired parents connect the retained trial to the current raw.
        R["raw_retirements"] = []
        transitions = (
            ("previous_raw_retirement", I["original_raw_predecessor"], I["intermediate_raw"]),
            ("successful_raw_retirement", I["intermediate_raw"], I["final_before_raw"]),
            ("workspace_r1_retirement", I["final_before_raw"], I["workspace_r2_before_raw"]),
            ("workspace_r2_retirement", I["workspace_r2_before_raw"], I["uac_before_raw"]),
            ("uac_raw_retirement", I["uac_before_raw"], I["workspace_r3_before_raw"]),
            ("workspace_r3_retirement", I["workspace_r3_before_raw"], I["workspace_r4_before_raw"]),
            ("workspace_r4_retirement", I["workspace_r4_before_raw"], I["workspace_r5_before_raw"]),
            ("workspace_r5_retirement", I["workspace_r5_before_raw"], I["workspace_r6_before_raw"]),
            ("workspace_r6_retirement", I["workspace_r6_before_raw"], I["workspace_r7_before_raw"]),
            ("workspace_r7_retirement", I["workspace_r7_before_raw"], I["workspace_r8_before_raw"]),
            ("workspace_r8_retirement", I["workspace_r8_before_raw"], I["workspace_r9_before_raw"]),
            ("current_raw_retirement", I["workspace_r9_before_raw"], I["original_raw"]),
        )
        for key, before, after in transitions:
            currentfd,currentpin=hold(I[key]["path"],I[key])
            current=json.loads(os.pread(currentfd,currentpin["f9"][6]+1,0))
            retired=current["remote_final"]["result"]
            need(current["schema"]=="p4-private-mm-original-existing-volume-owner.v1"
                 and current["known_remaining_children"]==[] and current["final_mount_rows"]==[]
                 and current["input_bookends_equal"] is True and current["original_route_bookends_equal"] is True
                 and current["introduced_nbd_module_removed"] is True
                 and current["nbd_after_descriptor_close"]["pid"] is None
                 and current["nbd_after_descriptor_close"]["size"]==0
                 and all(row["pidfd_retired"] and row["process_group_retired"] for row in current["commands"])
                 and all(stage["cgroup_retirement"]["populated"]==0
                         and stage["cgroup_retirement"]["observed_members"]==stage["cgroup_retirement"]["observed_pidfds_retired"]
                         for stage in current["private_stages"])
                 and retired["all_original_children_retired"] is True and retired["input_bookends_equal"] is True
                 and all(row["pidfd_retired"] and row["process_group_retired"] for row in retired["commands"])
                 and retired["raw_initial"]==before["f9"]
                 and retired["raw_final"]==retired["retained_raw_f9"]==after["f9"]
                 and retired["superblock_before_export"]["superblock_sha256"]==before["superblock_sha256"]
                 and retired["superblock_after_close"]["superblock_sha256"]==after["superblock_sha256"]
                 and retired["superblock_after_close"]["state"]==1,
                 "original retired parent does not bridge its exact retained raw epoch: "+key)
            R["raw_retirements"].append(currentpin)
        need(I["original_raw"]["f9"]==RAW_F9
             and I["original_raw"]["superblock_sha256"]==RAW_SUPERBLOCK_SHA,
             "actual current raw scope differs from final retained transition")
        R["historical_raw_predecessor"]=I["original_raw_predecessor"]
        if proc_group(os.getpid())!="/system.slice/"+UNIT:
            raise RuntimeError("owner must start in its exact reviewed root system service")
        kmod_pin=next(x for x in I["ai395_tools"] if x["path"]=="/usr/sbin/modprobe")
        hold("/usr/sbin/insmod",kmod_pin);hold("/usr/sbin/rmmod",kmod_pin)
        modulefd=next(fd for rec,fd in HELD if rec["path"].endswith("/nbd.ko.zst"))
        assert I["nbd_timeout_header_lines"]==["#define NBD_SET_TIMEOUT _IO( 0xab, 9 )"]
        oldns=os.readlink("/proc/self/ns/mnt")
        libc=ctypes.CDLL(None,use_errno=True)
        if libc.unshare(0x00020000)!=0:raise OSError(ctypes.get_errno(),"private mount namespace")
        newns=os.readlink("/proc/self/ns/mnt");assert newns!=oldns
        run(["/usr/bin/mount","--make-rprivate","/"],30)
        R["mount_namespace"]={"original":oldns,"owner":newns}
        rfd=open_dir("/run");runfd,runinitial=new_dir(rfd,RUN_ID,mode=0o755);os.close(rfd)
        sockdir,_=new_dir(runfd,"sockets",uid=1000,gid=1000);os.close(sockdir)
        mountparent=open_dir(RUN)
        mounttarget,mount_original=new_dir(mountparent,"mnt")
        module_before=pathlib.Path("/sys/module/nbd").exists()
        R["nbd_module_originally_loaded"]=module_before
        if module_before:raise RuntimeError("NBD module changed from the approved absent preflight")
        run(["/usr/sbin/insmod","/proc/self/fd/%d"%modulefd,"nbds_max=16","max_part=0"],30,pass_fds=(modulefd,))
        own_module=True
        if pathlib.Path("/sys/module/nbd/parameters/nbds_max").read_text().strip()!="16" or pathlib.Path("/sys/module/nbd/parameters/max_part").read_text().strip()!="0":
            raise RuntimeError("NBD module parameters differ")
        R["all_nbd_before"]={p.name:nbd_unused(p.name) for p in pathlib.Path("/sys/class/block").glob("nbd*")}
        nbd_unused(NBD_NAME)
        # Device add uevents are asynchronous. Wait for the admitted normal
        # daemon before capturing the original device node; never rewrite its
        # permissions or permit an identity change after it has been captured.
        R["device_before_udev_settle"]=f9(os.stat(DEVICE,follow_symlinks=False)) if os.path.lexists(DEVICE) else None
        run(["/usr/bin/udevadm","settle","--timeout=30"],35)
        info,_,_=run(["/usr/bin/udevadm","info","--wait-for-initialization=30","--query=property","--name="+DEVICE],35)
        props=dict(line.split("=",1) for line in info.decode().splitlines() if "=" in line)
        if props.get("DEVNAME")!=DEVICE or props.get("SUBSYSTEM")!="block" or props.get("DEVPATH")!="/devices/virtual/block/nbd15":
            raise RuntimeError("settled original udev node properties differ")
        ds=os.stat(DEVICE,follow_symlinks=False)
        if not stat.S_ISBLK(ds.st_mode) or ds.st_uid!=0 or ds.st_gid!=6 or stat.S_IMODE(ds.st_mode)!=0o660 or ds.st_nlink!=1:
            raise RuntimeError("settled original device node does not match normal block policy")
        R["device_after_udev_settle"]=f9(ds);R["udev_properties"]=props
        rdev="%d:%d"%(os.major(ds.st_rdev),os.minor(ds.st_rdev))
        if rdev!=nbd_state(NBD_NAME)["dev"]:raise RuntimeError("block device/sysfs mismatch")
        R["device_f9"]=f9(ds);R["device_rdev"]=rdev
        # Inspect every live mount namespace before attaching this exact unused device.
        seen=set()
        for pp in pathlib.Path("/proc").iterdir():
            if not pp.name.isdigit():continue
            try:
                ns=os.readlink(pp/"ns/mnt")
                if ns in seen:continue
                lines=(pp/"mountinfo").read_text().splitlines();seen.add(ns)
                if any(x.split()[2]==rdev for x in lines):raise RuntimeError("selected NBD is mounted elsewhere")
            except (FileNotFoundError,ProcessLookupError):continue
        R["mount_namespaces_checked"]=len(seen)
        blockfd=os.open(DEVICE,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
        assert os.fstat(blockfd).st_rdev==ds.st_rdev
        scmd=["/usr/bin/sudo","-n","-H","-u","qq","--","/usr/bin/ssh",
              "-T","-a","-S","none","-o","ControlMaster=no","-o","BatchMode=yes",
              "-o","StrictHostKeyChecking=yes","-o","ConnectTimeout=10",
              "-o","ServerAliveInterval=5","-o","ServerAliveCountMax=3",
              "-o","ExitOnForwardFailure=yes","-o","StreamLocalBindUnlink=no",
              "-L",FORWARD_SOCKET+":"+REMOTE_SOCKET,"pocket4",
              "/usr/bin/sudo -n -- /usr/bin/python3 -I -c "+shlex.quote(BOOTSTRAP)+" "+
              str(len(source))+" "+shlex.quote(sha(source))+" "+shlex.quote(RUN_ID)+" "+shlex.quote(I["pocket4_machine_id_sha256"])]
        serr=os.open(O/"SSH-STDERR.log",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600);os.fchown(serr,1000,1000)
        ROUTE.guard()
        ssh=Child(scmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=serr);os.close(serr)
        channel=ControlLines(ssh.p.stdout)
        frame={"task":TASK,"raw_bytes":RAW_BYTES,"seconds":int(min(MAX_SECONDS,END-time.monotonic()-30)),
               "machine_id_sha256":I["pocket4_machine_id_sha256"],"source_sha256":sha(source),
               "tools":I["pocket4_tools"],"qemu_nbd_pin":I["qemu_nbd_pin"],"original_raw":I["original_raw"]}
        ssh.p.stdin.write(source+json.dumps(frame).encode()+b"\n");ssh.p.stdin.flush()
        while True:
            msg=control_message(channel,remain(600))
            R["events"].append({"remote":msg})
            if msg.get("event")=="READY":ready=msg;break
            if msg.get("event")=="FINAL":remote_final=msg;raise RuntimeError("remote provisioning did not reach READY")
        assert ready["raw_path"]==RAW_PATH and ready["raw_bytes"]==RAW_BYTES
        R["remote_ready"]=ready;emit("attach_new_nbd",device=DEVICE,uuid=ready["uuid"])
        qlog=os.open(O/"LOCAL-QEMU.log",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600);os.fchown(qlog,1000,1000)
        opts="driver=nbd,server.type=unix,server.path="+FORWARD_SOCKET+",export="+EXPORT
        localq=Child(["/usr/bin/qemu-nbd","--connect="+DEVICE,"--verbose","--socket="+ATTACH_SOCKET,
                      "--cache=writeback","--image-opts",opts],stdout=qlog,stderr=qlog)
        os.close(qlog)
        until=time.monotonic()+remain(30)
        while True:
            st=nbd_state(NBD_NAME)
            if st["size"]*512==RAW_BYTES and st["pid"]:
                # The in-kernel owner can be the client thread TID, not only the process PID.
                tid=int(st["pid"])
                tstatus=pathlib.Path("/proc/%d/status"%tid).read_text()
                tgid=int(next(x for x in tstatus.splitlines() if x.startswith("Tgid:")).split()[1])
                if tgid!=localq.p.pid:raise RuntimeError("NBD attached by another original process")
                attached=True;R["attached_nbd"]=st;break
            if localq.p.poll() is not None or time.monotonic()>until:raise RuntimeError("original local mapper did not attach")
            time.sleep(.1)
        fcntl.ioctl(blockfd,0xab09,30)  # NBD_SET_TIMEOUT from the held linux/nbd.h.
        R["nbd_request_timeout_seconds"]=30
        qp=pathlib.Path("/sys/class/block")/NBD_NAME/"queue/io_timeout"
        if qp.exists():R["nbd_queue_io_timeout_ms"]=int(qp.read_text())
        run(["/usr/bin/udevadm","settle","--timeout=30"],35)
        R["device_after_attach_settle"]=f9(os.stat(DEVICE,follow_symlinks=False))
        if R["device_after_attach_settle"][:6]!=R["device_f9"][:6] or f9(os.fstat(blockfd))[:6]!=R["device_f9"][:6]:
            raise RuntimeError("original settled device node changed")
        sb=superblock(blockfd)
        if sb["bytes"]!=RAW_BYTES or sb["uuid"]!=ready["uuid"]:raise RuntimeError("mapped original UUID/geometry mismatch")
        inode_guard(MOUNT,mounttarget,mount_original)
        run(["/usr/bin/mount","--no-canonicalize","-t","ext4","-o","rw,nosuid,nodev,noatime","/proc/self/fd/%d"%blockfd,"/proc/self/fd/%d"%mounttarget],30,pass_fds=(blockfd,mounttarget))
        mounted=True
        rows=mounted_here()
        if len(rows)!=1 or rows[0][2]!=rdev or rows[0][rows[0].index("-")+1]!="ext4":raise RuntimeError("mount identity differs")
        mountfd=open_dir(MOUNT)
        if os.fstat(mountfd).st_dev!=os.makedev(*map(int,rdev.split(":"))):raise RuntimeError("mounted FD device differs")
        rootstat=os.fstat(mountfd)
        if not stat.S_ISDIR(rootstat.st_mode) or rootstat.st_uid!=0 or rootstat.st_gid!=0 or stat.S_IMODE(rootstat.st_mode)!=0o755:
            raise RuntimeError("original ext4 root does not permit the admitted qq traversal; permissions are not modified")
        R["original_build_mount"]={"mount_id":mount_id(mountfd),"row":rows[0],"root_f9":f9(rootstat)}
        VOLUME_FD=mountfd;VOLUME_NODE=f5(os.fstat(mountfd));VOLUME_MOUNT_ID=mount_id(mountfd)
        R["private_build"]=normal_build(BUILD,programfd,mountfd,ssh,channel,O)
        if not NORMAL_RETIRED or not R["private_build"]["success"]:raise RuntimeError("private workspace check did not close successfully")
        if libc.syncfs(mountfd)!=0:raise OSError(ctypes.get_errno(),"syncfs original complete build mount")
        os.close(mountfd);mountfd=None
        run(["/usr/bin/umount",MOUNT],30);mounted=False
        if mounted_here():raise RuntimeError("original build mount remains")
        run(["/usr/sbin/blockdev","--flushbufs",DEVICE],30)
        run(["/usr/bin/qemu-nbd","--disconnect",DEVICE],30);attached=False
        if localq.wait(remain(30,True))!=0:raise RuntimeError("original local mapper exit was not zero")
        R["commands"].append(localq.rec);retired_mapper=localq;localq=None
        closing=blockfd;blockfd=None;R["nbd_after_descriptor_close"]=bounded_unused(closing)
        ssh.p.stdin.write(json.dumps({"command":"STOP","task":TASK,"normal_child_retired":True,"original_nbd_unused":True}).encode()+b"\n");ssh.p.stdin.flush()
        while True:
            msg=control_message(channel,remain(660,True))
            R["events"].append({"remote":msg})
            if msg.get("event")=="FINAL":remote_final=msg;break
        ssh.p.stdin.close()
        if ssh.wait(remain(30,True))!=0:raise RuntimeError("original SSH exit was not zero")
        R["commands"].append(ssh.rec);retired_export_ssh=ssh;ssh=None
        if not remote_final["result"]["success"] or not remote_final["result"]["all_original_children_retired"]:
            raise RuntimeError("remote original owner did not close")
        R["remote_final"]=remote_final
        guards();R["success"]=True
    except BaseException:
        R["error"]=traceback.format_exc()
    finally:
        CLEANING=True
        # No force/lazy umount and no signals to unrelated processes.
        try:
            if not NORMAL_RETIRED:raise RuntimeError("normal original cgroup retirement incomplete; retain mount and no disconnect/remote stop")
            if mountfd is not None:os.close(mountfd);mountfd=None
            if mounted:
                run(["/usr/bin/umount",MOUNT],30,cleanup=True);mounted=False
            if mounted_here():raise RuntimeError("busy private mount retained; no disconnect")
            if attached:
                run(["/usr/sbin/blockdev","--flushbufs",DEVICE],30,cleanup=True)
                run(["/usr/bin/qemu-nbd","--disconnect",DEVICE],30,cleanup=True);attached=False
            if localq is not None:
                if localq.p.poll() is None:localq.signal(signal.SIGTERM)
                localq.wait(remain(30,True));R["commands"].append(localq.rec);localq=None
            if blockfd is not None:
                closing=blockfd;blockfd=None;R["nbd_after_descriptor_close"]=bounded_unused(closing)
            if ssh is not None:
                if ssh.p.poll() is None:
                    try:ssh.p.stdin.write(json.dumps({"command":"ABORT","task":TASK}).encode()+b"\n");ssh.p.stdin.flush()
                    except (BrokenPipeError,ValueError):pass
                    try:
                        while True:
                            m=control_message(channel,remain(660,True))
                            if m.get("event")=="FINAL":remote_final=m;break
                    except (EOFError,TimeoutError):pass
                ssh.wait(remain(30,True));R["commands"].append(ssh.rec);ssh=None
            if blockfd is not None:os.close(blockfd);blockfd=None
            if own_module:
                states={p.name:nbd_state(p.name) for p in pathlib.Path("/sys/class/block").glob("nbd*")}
                if all(not s["size"] and not s["pid"] and not s["holders"] and not s["slaves"] for s in states.values()):
                    run(["/usr/sbin/rmmod","nbd"],30,cleanup=True)
                    R["introduced_nbd_module_removed"]=not pathlib.Path("/sys/module/nbd").exists()
                else:R["module_retained_for_new_other_owner"]=states
            if mountparent is not None and mount_original is not None:
                s=os.stat("mnt",dir_fd=mountparent,follow_symlinks=False)
                if (s.st_dev,s.st_ino)!=(mount_original[0],mount_original[1]):raise RuntimeError("new empty mountpoint replaced")
                if mounttarget is not None:os.close(mounttarget);mounttarget=None
                os.rmdir("mnt",dir_fd=mountparent)
        except BaseException:
            R["cleanup_error"]=traceback.format_exc();R["success"]=False
        R["known_remaining_children"]=[report_child(c) for c in CHILDREN if not c.closed]
        if R["known_remaining_children"]:R["success"]=False
        def authorization_guard():
            if f9(os.fstat(af))!=f9(ast) or f9(os.stat(auth_path,follow_symlinks=False))!=f9(ast) or fdhash(af)!=auth_sha:
                raise RuntimeError("root authorization changed")
        try:
            guards();authorization_guard()
            R["input_bookends_equal"]=True
        except BaseException:R["bookend_error"]=traceback.format_exc();R["success"]=False
        if ROUTE is not None:
            try:ROUTE.guard();R["original_route_bookends_equal"]=True
            except BaseException:R["route_bookend_error"]=traceback.format_exc();R["success"]=False
            ROUTE.close();ROUTE=None
        R["known_remaining_children"]=[report_child(c) for c in CHILDREN if not c.closed]
        if R["known_remaining_children"]:R["success"]=False
        if remote_final is not None:R["remote_final"]=remote_final
        R["final_mount_rows"]=mounted_here()
        R["free_after"]=available(P);R["duration_seconds"]=MAX_SECONDS-(END-time.monotonic())
        for fd in (mounttarget,mountparent,runfd,af):
            if fd is not None:os.close(fd)
        for rec,fd in HELD:os.close(fd)
        if EVENTS is not None:os.fsync(EVENTS);os.close(EVENTS)
        b=json_bytes(R);rf=os.open(O/"RESULT.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        exact_write(rf,b);os.fsync(rf);os.fchown(rf,1000,1000);os.close(rf)
        print(json.dumps({"event":"RESULT","path":str(O/"RESULT.json"),"bytes":len(b),"sha256":sha(b),"success":R["success"],"known_remaining_children":R["known_remaining_children"]}),flush=True)
    return 0 if R["success"] else 1
if __name__=="__main__":
    if sys.argv[1:]==["--remote"]:
        frame=json.loads(sys.stdin.buffer.readline(1048577))
        raise SystemExit(remote_main(frame))
    if len(sys.argv)==4 and sys.argv[1]=="--owner":
        raise SystemExit(main(sys.argv[2],sys.argv[3]))
    raise SystemExit("Only the fixed private owner or its original exporter is executable.")
