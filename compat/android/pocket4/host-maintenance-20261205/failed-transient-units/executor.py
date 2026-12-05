#!/usr/bin/python3
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

AUDIT = Path('/var/lib/p4-failed-transient-retirement-cc15097a-20261205-r1')
ORIGINAL = "{\"schema\": \"pocket4-old-failed-unit-readonly-v1\", \"at_unix\": 1796488664.746123, \"boot\": \"35b00187-d384-4dc5-adbf-e74fa843b88c\", \"old_units\": {\"argv\": [\"/usr/bin/systemctl\", \"show\", \"--no-pager\", \"--property=Id,LoadState,ActiveState,SubState,Result,MainPID,ControlPID,ExecMainPID,ExecMainCode,ExecMainStatus,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic,InvocationID,FragmentPath,DropInPaths,Transient,UnitFileState,ControlGroup,Job,Requires,Wants,RequiredBy,WantedBy,TriggeredBy,Triggers,OnFailure,OnSuccess\", \"p4-continue-2ab09bea-startup-retirement-probe-r1.scope\", \"p4-cold-reader-f12c-r2.service\", \"p4-cold-reader-f12c-r3-diagnostic.service\", \"p4-cold-stage-f12c-r1.service\", \"p4-continue-2ab09bea-three-sdk37-r1.service\", \"p4-continue-2ab09bea-three-sdk37-r2.service\", \"p4-continue-2ab09bea-verify41.service\", \"p4-fullcal-aa9ff4e3-r1-controller.service\", \"p4-fullcal-aa9ff4e3-r2-controller.service\", \"p4-h1-calibration-query8-collection-20261129-r1.service\", \"p4-h1-prepare-native-20261129-r1.service\", \"p4-meituan-pc6-public-observer-20261130-r1.service\", \"p4-native-reimport-aa9ff4e3-r1.service\"], \"exit_code\": 0, \"stdout\": \"Id=p4-continue-2ab09bea-startup-retirement-probe-r1.scope\\nRequires=system.slice\\nWants=\\nRequiredBy=\\nWantedBy=\\nOnSuccess=\\nOnFailure=\\nTriggers=\\nTriggeredBy=\\nLoadState=loaded\\nActiveState=failed\\nSubState=failed\\nFragmentPath=/run/systemd/transient/p4-continue-2ab09bea-startup-retirement-probe-r1.scope\\nDropInPaths=\\nUnitFileState=transient\\nJob=\\nTransient=yes\\nInvocationID=04b939fcd27c472e854554d7c6aca924\\nResult=success\\nControlGroup=\\n\\nId=p4-cold-reader-f12c-r2.service\\nRequires=system.slice sysinit.target\\nWants=\\nRequiredBy=\\nWantedBy=\\nOnSuccess=\\nOnFailure=\\nTriggers=\\nTriggeredBy=\\nLoadState=loaded\\nActiveState=failed\\nSubState=failed\\nFragmentPath=/run/systemd/transient/p4-cold-reader-f12c-r2.service\\nDropInPaths=\\nUnitFileState=transient\\nJob=\\nTransient=yes\\nInvocationID=98dbe5eb425548b8b27ef3f1fd99ddbd\\nMainPID=0\\nControlPID=0\\nResult=exit-code\\nExecMainStartTimestampMonotonic=220215564078\\nExecMainExitTimestampMonotonic=220306988429\\nExecMainPID=777694\\nExecMainCode=1\\nExecMainStatus=1\\nControlGroup=\\n\\nId=p4-cold-reader-f12c-r3-diagnostic.service\\nRequires=system.slice sysinit.target\\nWants=\\nRequiredBy=\\nWantedBy=\\nOnSuccess=\\nOnFailure=\\nTriggers=\\nTriggeredBy=\\nLoadState=loaded\\nActiveState=failed\\nSubState=failed\\nFragmentPath=/run/systemd/transient/p4-cold-reader-f12c-r3-diagnostic.service\\nDropInPaths=\\nUnitFileState=transient\\nJob=\\nTransient=yes\\nInvocationID=12ba74dceb0c4b9c990500ae8cf61dc9\\nMainPID=0\\nControlPID=0\\nResult=exit-code\\nExecMainStartTimestampMonotonic=220644627992\\nExecMainExitTimestampMonotonic=220732079090\\nExecMainPID=782476\\nExecMainCode=1\\nExecMainStatus=1\\nControlGroup=\\n\\nId=p4-cold-stage-f12c-r1.service\\nRequires=system.slice sysinit.target\\nWants=\\nRequiredBy=\\nWantedBy=\\nOnSuccess=\\nOnFailure=\\nTriggers=\\nTriggeredBy=\\nLoadState=loaded\\nActiveState=failed\\nSubState=failed\\nFragmentPath=/run/systemd/transient/p4-cold-stage-f12c-r1.service\\nDropInPaths=\\nUnitFileState=transient\\nJob=\\nTransient=yes\\nInvocationID=66389f51447b4108bcb6e8b246b20c37\\nMainPID=0\\nControlPID=0\\nResult=exit-code\\nExecMainStartTimestampMonotonic=218757789212\\nExecMainExitTimestampMonotonic=218758524660\\nExecMainPID=760517\\nExecMainCode=1\\nExecMainStatus=1\\nControlGroup=\\n\\nId=p4-continue-2ab09bea-three-sdk37-r1.service\\nRequires=system.slice sysinit.target\\nWants=\\nRequiredBy=\\nWantedBy=\\nOnSuccess=\\nOnFailure=\\nTriggers=\\nTriggeredBy=\\nLoadState=loaded\\nActiveState=failed\\nSubState=failed\\nFragmentPath=/run/systemd/transient/p4-continue-2ab09bea-three-sdk37-r1.service\\nDropInPaths=\\nUnitFileState=transient\\nJob=\\nTransient=yes\\nInvocationID=6018744f4c6c4c24838f53ce73637b26\\nMainPID=0\\nControlPID=0\\nResult=exit-code\\nExecMainStartTimestampMonotonic=52287860299\\nExecMainExitTimestampMonotonic=52289603636\\nExecMainPID=2000654\\nExecMainCode=1\\nExecMainStatus=1\\nControlGroup=\\n\\nId=p4-continue-2ab09bea-three-sdk37-r2.service\\nRequires=system.slice sysinit.target\\nWants=\\nRequiredBy=\\nWantedBy=\\nOnSuccess=\\nOnFailure=\\nTriggers=\\nTriggeredBy=\\nLoadState=loaded\\nActiveState=failed\\nSubState=failed\\nFragmentPath=/run/systemd/transient/p4-continue-2ab09bea-three-sdk37-r2.service\\nDropInPaths=\\nUnitFileState=transient\\nJob=\\nTransient=yes\\nInvocationID=7b646efd80744df298c26ed1e9160b83\\nMainPID=0\\nControlPID=0\\nResult=exit-code\\nExecMainStartTimestampMonotonic=52557729375\\nExecMainExitTimestampMonotonic=52574469806\\nExecMainPID=2003958\\nExecMainCode=1\\nExecMainStatus=1\\nControlGroup=\\n\\nId=p4-continue-2ab09bea-verify41.service\\nRequires=system.slice sysinit.target\\nWants=\\nRequiredBy=\\nWantedBy=\\nOnSuccess=\\nOnFailure=\\nTriggers=\\nTriggeredBy=\\nLoadState=loaded\\nActiveState=failed\\nSubState=failed\\nFragmentPath=/run/systemd/transient/p4-continue-2ab09bea-verify41.service\\nDropInPaths=\\nUnitFileState=transient\\nJob=\\nTransient=yes\\nInvocationID=25f006ec95614d7d9704aa2811601341\\nMainPID=0\\nControlPID=0\\nResult=exit-code\\nExecMainStartTimestampMonotonic=41010324637\\nExecMainExitTimestampMonotonic=41010342228\\nExecMainPID=1661679\\nExecMainCode=1\\nExecMainStatus=1\\nControlGroup=\\n\\nId=p4-fullcal-aa9ff4e3-r1-controller.service\\nRequires=system.slice sysinit.target\\nWants=\\nRequiredBy=\\nWantedBy=\\nOnSuccess=\\nOnFailure=\\nTriggers=\\nTriggeredBy=\\nLoadState=loaded\\nActiveState=failed\\nSubState=failed\\nFragmentPath=/run/systemd/transient/p4-fullcal-aa9ff4e3-r1-controller.service\\nDropInPaths=\\nUnitFileState=transient\\nJob=\\nTransient=yes\\nInvocationID=40be17b72b04458cbf5f1d421de9b8d1\\nMainPID=0\\nControlPID=0\\nResult=exit-code\\nExecMainStartTimestampMonotonic=21044344231\\nExecMainExitTimestampMonotonic=21050009321\\nExecMainPID=914202\\nExecMainCode=1\\nExecMainStatus=1\\nControlGroup=\\n\\nId=p4-fullcal-aa9ff4e3-r2-controller.service\\nRequires=system.slice sysinit.target\\nWants=\\nRequiredBy=\\nWantedBy=\\nOnSuccess=\\nOnFailure=\\nTriggers=\\nTriggeredBy=\\nLoadState=loaded\\nActiveState=failed\\nSubState=failed\\nFragmentPath=/run/systemd/transient/p4-fullcal-aa9ff4e3-r2-controller.service\\nDropInPaths=\\nUnitFileState=transient\\nJob=\\nTransient=yes\\nInvocationID=4406ddada0fe44818e566f080ecb1d66\\nMainPID=0\\nControlPID=0\\nResult=exit-code\\nExecMainStartTimestampMonotonic=21969925506\\nExecMainExitTimestampMonotonic=22068832070\\nExecMainPID=938044\\nExecMainCode=1\\nExecMainStatus=1\\nControlGroup=\\n\\nId=p4-h1-calibration-query8-collection-20261129-r1.service\\nRequires=system.slice sysinit.target\\nWants=\\nRequiredBy=\\nWantedBy=\\nOnSuccess=\\nOnFailure=\\nTriggers=\\nTriggeredBy=\\nLoadState=loaded\\nActiveState=failed\\nSubState=failed\\nFragmentPath=/run/systemd/transient/p4-h1-calibration-query8-collection-20261129-r1.service\\nDropInPaths=\\nUnitFileState=transient\\nJob=\\nTransient=yes\\nInvocationID=3cf2bb617ec146e599c1ef5b754f73ec\\nMainPID=0\\nControlPID=0\\nResult=exit-code\\nExecMainStartTimestampMonotonic=161882446853\\nExecMainExitTimestampMonotonic=162232377202\\nExecMainPID=3546424\\nExecMainCode=1\\nExecMainStatus=1\\nControlGroup=\\n\\nId=p4-h1-prepare-native-20261129-r1.service\\nRequires=system.slice sysinit.target\\nWants=\\nRequiredBy=\\nWantedBy=\\nOnSuccess=\\nOnFailure=\\nTriggers=\\nTriggeredBy=\\nLoadState=loaded\\nActiveState=failed\\nSubState=failed\\nFragmentPath=/run/systemd/transient/p4-h1-prepare-native-20261129-r1.service\\nDropInPaths=\\nUnitFileState=transient\\nJob=\\nTransient=yes\\nInvocationID=7c00bb4eb1884ef9817b52b984229c57\\nMainPID=0\\nControlPID=0\\nResult=exit-code\\nExecMainStartTimestampMonotonic=136255862714\\nExecMainExitTimestampMonotonic=136356894044\\nExecMainPID=1815066\\nExecMainCode=1\\nExecMainStatus=1\\nControlGroup=\\n\\nId=p4-meituan-pc6-public-observer-20261130-r1.service\\nRequires=system.slice sysinit.target\\nWants=\\nRequiredBy=\\nWantedBy=\\nOnSuccess=\\nOnFailure=\\nTriggers=\\nTriggeredBy=\\nLoadState=loaded\\nActiveState=failed\\nSubState=failed\\nFragmentPath=/run/systemd/transient/p4-meituan-pc6-public-observer-20261130-r1.service\\nDropInPaths=\\nUnitFileState=transient\\nJob=\\nTransient=yes\\nInvocationID=642e56bcb04f4e37b5ad5e95cd8ec79c\\nMainPID=0\\nControlPID=0\\nResult=exit-code\\nExecMainStartTimestampMonotonic=234715075607\\nExecMainExitTimestampMonotonic=234766242508\\nExecMainPID=1198538\\nExecMainCode=1\\nExecMainStatus=1\\nControlGroup=\\n\\nId=p4-native-reimport-aa9ff4e3-r1.service\\nRequires=system.slice sysinit.target\\nWants=\\nRequiredBy=\\nWantedBy=\\nOnSuccess=\\nOnFailure=\\nTriggers=\\nTriggeredBy=\\nLoadState=loaded\\nActiveState=failed\\nSubState=failed\\nFragmentPath=/run/systemd/transient/p4-native-reimport-aa9ff4e3-r1.service\\nDropInPaths=\\nUnitFileState=transient\\nJob=\\nTransient=yes\\nInvocationID=fc6ebc81e9804ae0a6237436c837cb2f\\nMainPID=0\\nControlPID=0\\nResult=exit-code\\nExecMainStartTimestampMonotonic=21353564955\\nExecMainExitTimestampMonotonic=21367445249\\nExecMainPID=922535\\nExecMainCode=1\\nExecMainStatus=1\\nControlGroup=\\n\", \"stderr\": \"\"}, \"logrotate\": {\"argv\": [\"/usr/bin/systemctl\", \"show\", \"--no-pager\", \"--property=Id,LoadState,ActiveState,SubState,Result,MainPID,ControlPID,ExecMainPID,ExecMainCode,ExecMainStatus,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic,InvocationID,FragmentPath,DropInPaths,Transient,UnitFileState,ControlGroup,Job,Requires,Wants,RequiredBy,WantedBy,TriggeredBy,Triggers,OnFailure,OnSuccess\", \"logrotate.service\"], \"exit_code\": 0, \"stdout\": \"Id=logrotate.service\\nRequires=sysinit.target system.slice -.mount\\nWants=tmp.mount -.mount\\nRequiredBy=\\nWantedBy=\\nOnSuccess=\\nOnFailure=\\nTriggers=\\nTriggeredBy=logrotate.timer\\nLoadState=loaded\\nActiveState=failed\\nSubState=failed\\nFragmentPath=/usr/lib/systemd/system/logrotate.service\\nDropInPaths=\\nUnitFileState=static\\nJob=\\nTransient=no\\nInvocationID=9d2df8ac2ccc40ff9bdf4b5904233503\\nMainPID=0\\nControlPID=0\\nResult=exit-code\\nExecMainStartTimestampMonotonic=680877438291\\nExecMainExitTimestampMonotonic=680877617457\\nExecMainPID=1113185\\nExecMainCode=1\\nExecMainStatus=1\\nControlGroup=\\n\", \"stderr\": \"\"}, \"logrotate_journal\": {\"argv\": [\"/usr/bin/journalctl\", \"--no-pager\", \"-u\", \"logrotate.service\", \"-n\", \"45\", \"-o\", \"short-iso\"], \"exit_code\": 0, \"stdout\": \"2026-12-03T00:06:21-08:00 alex-G1628-04 systemd[1]: Starting logrotate.service - Rotate log files...\\n2026-12-03T00:06:21-08:00 alex-G1628-04 logrotate[4061966]: error: cloud-init-base:1 duplicate log entry for /var/log/cloud-init.log\\n2026-12-03T00:06:21-08:00 alex-G1628-04 logrotate[4061966]: error: found error in file cloud-init-base, skipping\\n2026-12-03T00:06:21-08:00 alex-G1628-04 systemctl[4062007]: Warning: The unit file, source configuration file or drop-ins of cups.service changed on disk. Run 'systemctl daemon-reload' to reload units.\\n2026-12-03T00:06:23-08:00 alex-G1628-04 systemd[1]: logrotate.service: Main process exited, code=exited, status=1/FAILURE\\n2026-12-03T00:06:23-08:00 alex-G1628-04 systemd[1]: logrotate.service: Failed with result 'exit-code'.\\n2026-12-03T00:06:23-08:00 alex-G1628-04 systemd[1]: Failed to start logrotate.service - Rotate log files.\\n2026-12-03T00:06:23-08:00 alex-G1628-04 systemd[1]: logrotate.service: Consumed 2.157s CPU time over 2.352s wall clock time, 158M memory peak.\\n2026-12-04T00:05:50-08:00 alex-G1628-04 systemd[1]: Starting logrotate.service - Rotate log files...\\n2026-12-04T00:05:50-08:00 alex-G1628-04 logrotate[2194349]: error: cloud-init-base:1 duplicate log entry for /var/log/cloud-init.log\\n2026-12-04T00:05:50-08:00 alex-G1628-04 logrotate[2194349]: error: found error in file cloud-init-base, skipping\\n2026-12-04T00:05:50-08:00 alex-G1628-04 systemctl[2194391]: Warning: The unit file, source configuration file or drop-ins of cups.service changed on disk. Run 'systemctl daemon-reload' to reload units.\\n2026-12-04T00:05:50-08:00 alex-G1628-04 systemd[1]: logrotate.service: Main process exited, code=exited, status=1/FAILURE\\n2026-12-04T00:05:50-08:00 alex-G1628-04 systemd[1]: logrotate.service: Failed with result 'exit-code'.\\n2026-12-04T00:05:50-08:00 alex-G1628-04 systemd[1]: Failed to start logrotate.service - Rotate log files.\\n2026-12-05T00:31:56-08:00 alex-G1628-04 systemd[1]: Starting logrotate.service - Rotate log files...\\n2026-12-05T00:31:56-08:00 alex-G1628-04 logrotate[1113185]: error: cloud-init-base:1 duplicate log entry for /var/log/cloud-init.log\\n2026-12-05T00:31:56-08:00 alex-G1628-04 logrotate[1113185]: error: found error in file cloud-init-base, skipping\\n2026-12-05T00:31:56-08:00 alex-G1628-04 systemd[1]: logrotate.service: Main process exited, code=exited, status=1/FAILURE\\n2026-12-05T00:31:56-08:00 alex-G1628-04 systemd[1]: logrotate.service: Failed with result 'exit-code'.\\n2026-12-05T00:31:56-08:00 alex-G1628-04 systemd[1]: Failed to start logrotate.service - Rotate log files.\\n\", \"stderr\": \"\"}, \"mutations\": false}\n"
HISTORY = json.loads(ORIGINAL)
NAMES = HISTORY['old_units']['argv'][4:]
BOOT = HISTORY['boot']
PHASE = sys.argv[1] if len(sys.argv) == 2 else ''
END = time.monotonic() + 100
ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C'}
FIELDS = ('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
PROPERTIES = ('Id','Names','LoadState','ActiveState','SubState','Result','MainPID','ControlPID','ExecMainPID','ExecMainCode','ExecMainStatus','ExecMainStartTimestampMonotonic','ExecMainExitTimestampMonotonic','InvocationID','FragmentPath','SourcePath','DropInPaths','Transient','UnitFileState','ControlGroup','Job','Requires','Wants','RequiredBy','WantedBy','RequisiteOf','BoundBy','UpheldBy','TriggeredBy','Triggers','OnFailure','OnSuccess','PartOf','ConsistsOf','PropagatesStopTo','StopPropagatedFrom','NeedDaemonReload','StateChangeTimestampMonotonic','InactiveEnterTimestampMonotonic')
INVERSE = ('RequiredBy','WantedBy','RequisiteOf','BoundBy','UpheldBy','TriggeredBy','Triggers','OnFailure','OnSuccess','PartOf','ConsistsOf','PropagatesStopTo','StopPropagatedFrom')
SET_PROPERTIES = set(INVERSE) | {'Requires','Wants','Names'}
CONFIG_ROOTS = ()
FDS = []
OWNED = False
RECORD = {'schema':'pocket4-exact-old-transient-retirement-v1','phase':PHASE,'started_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'success':False,'units':[],'historical_task_success_claimed':False,'task_stop_kill_restart_or_rerun':False}

def require(ok, why):
    if not ok:
        raise RuntimeError(why)

def left(reserve=0):
    value = END - time.monotonic() - reserve
    require(value > 0, 'original_deadline_expired')
    return value

def f9(s):
    return {k:getattr(s,k) for k in FIELDS}

def protected_parents(path, include=False):
    values = list(reversed(path.parents))
    if include:
        values.append(path)
    for p in values:
        s=p.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == s.st_gid == 0 and not s.st_mode & 0o022, 'unprotected_or_aliased_parent:'+str(p))

def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try: os.fsync(fd)
    finally: os.close(fd)

def create(path, body, mode=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    try:
        with os.fdopen(fd,'wb',closefd=False) as out:
            out.write(body);out.flush();os.fsync(fd)
    finally:
        os.close(fd)
    sync_dir(path.parent)
    return {'path':str(path),'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest(),'f9':f9(path.lstat())}

def create_json(path, value):
    return create(path,(json.dumps(value,indent=2,ensure_ascii=False)+'\n').encode())

def capture(path, maximum=1048576):
    protected_parents(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    FDS.append(fd)
    before=f9(os.fstat(fd))
    require(stat.S_ISREG(before['st_mode']) and before['st_uid']==before['st_gid']==0 and before['st_nlink']==1 and not before['st_mode']&0o022,'unprotected_file:'+str(path))
    require(before['st_size']<=maximum,'file_bound:'+str(path))
    body=os.pread(fd,maximum+1,0)
    require(len(body)==before['st_size'] and f9(os.fstat(fd))==before and f9(path.lstat())==before,'file_changed:'+str(path))
    return {'path':str(path),'fd':fd,'f9':before,'sha256':hashlib.sha256(body).hexdigest(),'body':body}

def check_capture(item):
    path=Path(item['path'])
    require(f9(os.fstat(item['fd']))==item['f9'] and f9(path.lstat())==item['f9'],'retained_file_changed:'+str(path))
    require(hashlib.sha256(os.pread(item['fd'],item['f9']['st_size']+1,0)).hexdigest()==item['sha256'],'retained_body_changed:'+str(path))

def public_capture(item):
    return {k:v for k,v in item.items() if k not in ('fd','body')}

def run(args, limit=6):
    left(3)
    p=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV,text=True)
    try:
        out,err=p.communicate(timeout=min(limit,left(3)))
        return {'argv':args,'exit_code':p.returncode,'stdout':out,'stderr':err,'effect_outcome_unknown':False}
    except BaseException as e:
        p.stdout.close();p.stderr.close()
        try:
            if p.poll() is None: p.kill()
        except ProcessLookupError:
            pass
        reaped=False
        try:
            p.wait(timeout=min(1.0,max(0.01,END-time.monotonic())))
            reaped=True
        except subprocess.TimeoutExpired:
            pass
        return {'argv':args,'exit_code':p.returncode,'stdout':'','stderr':'','effect_outcome_unknown':True,'interrupted':type(e).__name__+': '+str(e),'owned_client_pid':p.pid,'owned_client_reaped':reaped}

def parse_blocks(text):
    parsed={}
    for block in text.strip().split('\n\n'):
        if not block.strip():continue
        row=dict(line.split('=',1) for line in block.splitlines() if '=' in line)
        require(row.get('Id') in NAMES and row['Id'] not in parsed,'unexpected_or_duplicate_unit')
        parsed[row['Id']]=row
    return parsed

def show(names):
    result=run(['/usr/bin/systemctl','show','--no-pager','--property='+','.join(PROPERTIES),'--']+list(names))
    require(not result['effect_outcome_unknown'],'state_query_outcome_unknown')
    parsed=parse_blocks(result['stdout'])
    require(set(parsed)==set(names),'missing_unit_properties')
    require(result['exit_code']==0 or all(x.get('LoadState')=='not-found' for x in parsed.values()),'state_query_failed')
    return result,parsed

def same_property(key,a,b):
    if key in SET_PROPERTIES:return sorted(a.split())==sorted(b.split())
    return a==b

ORIGINAL_STATES=parse_blocks(HISTORY['old_units']['stdout'])

def eligible_properties(name,row):
    reasons=[]
    old=ORIGINAL_STATES[name]
    for key,value in old.items():
        if not same_property(key,row.get(key,''),value):reasons.append('original_property_changed:'+key)
    for key,value in (('Id',name),('LoadState','loaded'),('ActiveState','failed'),('SubState','failed'),('Transient','yes'),('UnitFileState','transient')):
        if row.get(key)!=value:reasons.append('unexpected_'+key)
    for key in ('Job','ControlGroup','DropInPaths','SourcePath'):
        if row.get(key,''):reasons.append('nonempty_'+key)
    if row.get('NeedDaemonReload')!='no':reasons.append('needs_daemon_reload')
    for key in ('MainPID','ControlPID'):
        if row.get(key,'0')!='0':reasons.append('live_'+key)
    for key in INVERSE:
        if row.get(key,''):reasons.append('dependency_'+key)
    if set(row.get('Names','').split())!={name}:reasons.append('alias_names')
    if row.get('FragmentPath')!='/run/systemd/transient/'+name:reasons.append('unexpected_fragment_path')
    return reasons

def process_and_cgroup_refs():
    hits={name:[] for name in NAMES};errors=[];checked=0
    for entry in os.scandir('/proc'):
        if not entry.name.isdecimal():continue
        checked+=1
        require(checked<=16384,'process_census_bound')
        try:
            raw=Path(entry.path,'cgroup').read_text()
            st=Path(entry.path,'stat').read_text()
        except FileNotFoundError:
            continue
        except ProcessLookupError:
            continue
        except Exception as e:
            errors.append({'pid':entry.name,'error':type(e).__name__})
            continue
        pieces=st[st.rfind(')')+2:].split()
        require(len(pieces)>19,'process_stat_shape')
        for name in NAMES:
            if any(name in line.split(':',2)[-1].split('/') for line in raw.splitlines()):
                hits[name].append({'pid':int(entry.name),'starttime':pieces[19],'state':pieces[0],'cgroup':raw})
    groups={name:[] for name in NAMES};count=0
    for base,dirs,files in os.walk('/sys/fs/cgroup',followlinks=False):
        count+=1;require(count<=16384,'cgroup_census_bound')
        left(3)
        for name in NAMES:
            if name in Path(base).parts:
                groups[name].append(base)
    return {'processes':checked,'cgroup_directories':count,'errors':errors,'process_hits':hits,'cgroup_hits':groups}

def future_references():
    hits={name:[] for name in NAMES};errors=[];files=0;size=0
    for root in CONFIG_ROOTS:
        if not root.exists():continue
        try:
            protected_parents(root,True)
        except Exception as e:
            errors.append({'root':str(root),'error':str(e)})
            continue
        for base,dirs,leaves in os.walk(root,followlinks=False):
            for d in dirs:
                if Path(base,d).is_symlink():errors.append({'path':str(Path(base,d)),'error':'aliased_unit_directory_unproved'})
            dirs[:]=[d for d in dirs if not Path(base,d).is_symlink()]
            for leaf in leaves:
                path=Path(base,leaf)
                if root==Path('/run/systemd/transient') and path.name in NAMES:continue
                files+=1;require(files<=16384,'configuration_file_count_bound')
                left(3)
                try:
                    st=path.lstat()
                    if stat.S_ISLNK(st.st_mode):
                        target=os.readlink(path)
                        for name in NAMES:
                            if leaf==name or Path(target).name==name:hits[name].append({'path':str(path),'kind':'alias_or_dependency_link','target':target})
                        continue
                    if not stat.S_ISREG(st.st_mode):continue
                    if path.suffix not in ('.service','.scope','.socket','.path','.timer','.target','.slice','.conf'):continue
                    require(st.st_size<=2097152,'configuration_file_size_bound:'+str(path))
                    body=path.read_bytes();size+=len(body);require(size<=33554432,'configuration_total_bound')
                    if f9(path.lstat())!=f9(st):raise RuntimeError('configuration_changed')
                    for name in NAMES:
                        if leaf==name or name.encode() in body:hits[name].append({'path':str(path),'kind':'named_or_text_reference','sha256':hashlib.sha256(body).hexdigest()})
                except FileNotFoundError:
                    continue
                except Exception as e:
                    errors.append({'path':str(path),'error':type(e).__name__+': '+str(e)})
    return {'files':files,'bytes':size,'errors':errors,'hits':hits}

def guard_refs(name,refs,config):
    reasons=[]
    if refs['errors']:reasons.append('process_census_unproved')
    if config['errors']:reasons.append('future_reference_census_unproved')
    if refs['process_hits'][name]:reasons.append('live_process_reference')
    if refs['cgroup_hits'][name]:reasons.append('cgroup_or_descendant_exists')
    if config['hits'][name]:reasons.append('future_configuration_reference')
    return reasons

def main():
    global OWNED, CONFIG_ROOTS
    require(os.getuid()==os.geteuid()==0 and os.getgid()==os.getegid()==0 and sys.flags.isolated and sys.flags.ignore_environment and sys.flags.no_user_site,'root_isolated_required')
    os.umask(0o077)
    require(PHASE in ('preflight','apply'),'phase_invalid')
    require(len(NAMES)==len(set(NAMES))==13 and all(re.fullmatch(r'p4-[A-Za-z0-9_.-]+\.(service|scope)',n) for n in NAMES),'exact_roster_invalid')
    require(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==BOOT,'boot_changed')
    protected_parents(AUDIT)
    unit_paths=run(['/usr/bin/systemd-analyze','unit-paths'])
    require(unit_paths['exit_code']==0 and not unit_paths['effect_outcome_unknown'],'unit_search_paths_unavailable')
    paths=unit_paths['stdout'].splitlines()
    require(paths and len(paths)<=32 and len(set(paths))==len(paths) and all(p.startswith('/') and '..' not in Path(p).parts for p in paths),'unit_search_paths_invalid')
    CONFIG_ROOTS=tuple(Path(p) for p in paths)
    RECORD['actual_system_unit_search_paths']=unit_paths
    source_text=sys.orig_argv[sys.orig_argv.index('-c')+1]
    if PHASE=='preflight':
        AUDIT.mkdir(mode=0o700);sync_dir(AUDIT.parent);OWNED=True
        (AUDIT/'fragments').mkdir(mode=0o700);sync_dir(AUDIT)
        RECORD['original_record']=create(AUDIT/'ORIGINAL-READONLY.json',ORIGINAL.encode())
        RECORD['executor']=create(AUDIT/'executor.py',source_text.encode())
        raw,states=show(NAMES)
        RECORD['current_properties_command']=raw
        refs=process_and_cgroup_refs();config=future_references()
        RECORD['process_cgroup_census']=refs;RECORD['future_reference_census']=config
        for name in NAMES:
            row={'name':name,'original_properties':ORIGINAL_STATES[name],'preflight_properties':states[name],'reasons':eligible_properties(name,states[name])+guard_refs(name,refs,config)}
            path=Path('/run/systemd/transient')/name
            try:
                item=capture(path)
                row['fragment_original']=public_capture(item)
                row['fragment_preserved']=create(AUDIT/'fragments'/name,item['body'])
                check_capture(item)
            except FileNotFoundError:
                row['fragment_absent']=True;row['reasons'].append('fragment_not_present')
            except Exception as e:
                row['reasons'].append('fragment_not_preservable:'+str(e))
            row['eligible']=not row['reasons'];RECORD['units'].append(row)
        RECORD['success']=True
        return
    protected_parents(AUDIT,True)
    executor_item=capture(AUDIT/'executor.py',65536)
    require(executor_item['body']==source_text.encode(),'executor_changed_after_preflight')
    original_item=capture(AUDIT/'ORIGINAL-READONLY.json',65536)
    require(original_item['body']==ORIGINAL.encode(),'original_readonly_record_changed')
    pre_item=capture(AUDIT/'PREFLIGHT.json',2097152)
    pre=json.loads(pre_item['body'])
    require(pre['phase']=='preflight' and pre['success'] and [r['name'] for r in pre['units']]==NAMES,'preflight_invalid')
    create_json(AUDIT/'APPLY-INTENT.json',{'schema':RECORD['schema'],'boot':BOOT,'names':NAMES,'preflight_sha256':pre_item['sha256'],'only_effect':'systemctl reset-failed -- exact-unit, one attempt','historical_task_success_claimed':False})
    OWNED=True
    RECORD['preflight_sha256']=pre_item['sha256']
    for prior in pre['units']:
        name=prior['name'];row={'name':name,'original_properties':prior['original_properties'],'action_attempted':False,'historical_task_success_claimed':False}
        RECORD['units'].append(row)
        try:
            left(8)
            require(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==BOOT,'boot_changed')
            raw,states=show([name]);row['before']=states[name]
            reasons=eligible_properties(name,states[name])
            if not prior['eligible']:reasons.extend(['preflight_retained']+prior['reasons'])
            for k,v in prior['preflight_properties'].items():
                if not same_property(k,states[name].get(k,''),v):reasons.append('preflight_property_changed:'+k)
            item=capture(Path('/run/systemd/transient')/name)
            require(public_capture(item)==prior['fragment_original'],'fragment_changed_since_preservation')
            copy=capture(Path(prior['fragment_preserved']['path']))
            require(copy['body']==item['body'] and copy['sha256']==prior['fragment_preserved']['sha256'],'preserved_fragment_changed')
            refs=process_and_cgroup_refs();config=future_references()
            row['process_cgroup_census']=refs;row['future_reference_census']=config
            reasons+=guard_refs(name,refs,config)
            if reasons:
                row.update(disposition='retained',reasons=sorted(set(reasons)))
                create_json(AUDIT/(name+'.RESULT.json'),row)
                continue
            check_capture(item);check_capture(copy);check_capture(executor_item);check_capture(original_item);check_capture(pre_item)
            _,last=show([name])
            require(all(same_property(k,last[name].get(k,''),v) for k,v in states[name].items()),'state_changed_before_reset')
            check_capture(item)
            intent={'name':name,'boot':BOOT,'original_invocation':prior['original_properties']['InvocationID'],'before':last[name],'fragment_sha256':item['sha256'],'argv':['/usr/bin/systemctl','reset-failed','--',name],'attempted_once':True,'historical_task_success_claimed':False,'at_monotonic_ns':time.monotonic_ns()}
            create_json(AUDIT/(name+'.INTENT.json'),intent)
            row['action_attempted']=True
            row['command']=run(intent['argv'])
            # Regardless of the client result, reconcile by reads only.
            for attempt in range(3):
                _,post=show([name]);row['after']=post[name]
                if post[name].get('LoadState')=='not-found' and post[name].get('ActiveState')=='inactive':break
                if attempt<2 and left(4)>0:time.sleep(0.1)
            post=row['after']
            retired=post.get('ActiveState')=='inactive' and post.get('SubState')=='dead' and post.get('LoadState') in ('not-found','loaded') and post.get('MainPID','0')=='0' and post.get('ControlPID','0')=='0' and not post.get('ControlGroup') and not post.get('Job')
            row['disposition']='retired_failed_cache' if retired else 'outcome_unresolved_no_replay'
            row['reset_client_exit_zero']=row['command']['exit_code']==0 and not row['command']['effect_outcome_unknown']
            row['fragment_path_after_exists']=os.path.lexists('/run/systemd/transient/'+name)
        except Exception as e:
            row.setdefault('disposition','outcome_unresolved_no_replay' if row['action_attempted'] else 'retained')
            row['failure']=type(e).__name__+': '+str(e)
        create_json(AUDIT/(name+'.RESULT.json'),row)
    _,final=show(NAMES);RECORD['final_properties']=final
    RECORD['boot_after']=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    require(RECORD['boot_after']==BOOT,'boot_changed_after')
    RECORD['retired_count']=sum(r.get('disposition')=='retired_failed_cache' for r in RECORD['units'])
    RECORD['retained_count']=sum(r.get('disposition')=='retained' for r in RECORD['units'])
    RECORD['unknown_count']=sum(r.get('disposition')=='outcome_unresolved_no_replay' for r in RECORD['units'])
    RECORD['success']=RECORD['unknown_count']==0
    RECORD['all_13_retired']=RECORD['retired_count']==13

try:
    main()
except BaseException as error:
    RECORD['failure']=type(error).__name__+': '+str(error)
    raise
finally:
    RECORD['finished_utc']=datetime.datetime.now(datetime.timezone.utc).isoformat()
    receipt=None
    if OWNED:
        receipt=create_json(AUDIT/('PREFLIGHT.json' if PHASE=='preflight' else 'RESULT.json'),RECORD)
    for fd in reversed(FDS):os.close(fd)
    print(json.dumps({'phase':PHASE,'success':RECORD['success'],'audit':str(AUDIT),'receipt':receipt,'units':[{'name':r['name'],'eligible':r.get('eligible'),'disposition':r.get('disposition'),'reasons':r.get('reasons'),'failure':r.get('failure'),'after':r.get('after')} for r in RECORD['units']],'failure':RECORD.get('failure'),'historical_task_success_claimed':False}),flush=True)
