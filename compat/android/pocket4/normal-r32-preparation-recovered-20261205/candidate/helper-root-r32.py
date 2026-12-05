import os,sys,pathlib,json,hashlib,stat,time,subprocess,fcntl
BINDING=None  # Actual clean R32 HEAD/tree and retained r9 pin only.
if not isinstance(BINDING,dict) or set(BINDING)!={'head','tree','bytes','sha256','node'}:raise RuntimeError('unbound actual R32 producer')
if not all(isinstance(BINDING[k],str) and len(BINDING[k])==n and all(c in '0123456789abcdef' for c in BINDING[k]) for k,n in [('head',40),('tree',40),('sha256',64)]):raise RuntimeError('actual source/producer digest shape differs')
if type(BINDING['bytes']) is not int or not 0<BINDING['bytes']<512*1024*1024 or not isinstance(BINDING['node'],list) or len(BINDING['node'])!=9 or not all(type(x)is int for x in BINDING['node']):raise RuntimeError('actual producer identity shape differs')
if BINDING['node'][2:7]!=[stat.S_IFREG|0o500,1000,1000,1,BINDING['bytes']]:raise RuntimeError('actual retained producer metadata differs')
P=pathlib.Path
W=P('/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1')
PRODUCER=W/'producer-r9/droidloom-update'
HELPER=P('/usr/libexec/droidloom-build-inputs/apps41/64186adabe82af35ea05fd0aaa652673a6174545aa14ca3fbb6206b93abd2e42/droidloom-update')
INPUT=P('/var/lib/droidloom-build-inputs/apps41/64186adabe82af35ea05fd0aaa652673a6174545aa14ca3fbb6206b93abd2e42')
AUDIT=W/'r32-fixtures-webview-helper-update-r1'
NEW_SHA=BINDING['sha256'];NEW_BYTES=BINDING['bytes']
OLD_SHA='9ef63d28e5da91158d14b6952ba7c265a53088d93195c8105813dd723bb625bd';OLD_BYTES=430757456
def stamp():return time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
def f9(z):return [z.st_dev,z.st_ino,z.st_mode,z.st_uid,z.st_gid,z.st_nlink,z.st_size,z.st_mtime_ns,z.st_ctime_ns]
def save(name,v):
 fd=os.open(AUDIT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'w') as f:json.dump(v,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
 directory=os.open(AUDIT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:os.fsync(directory)
 finally:os.close(directory)
def original(path,expected_bytes,expected_sha,uid,mode):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC);f=os.fdopen(fd,'rb')
 before=f9(os.fstat(f.fileno()))
 if before[2]!=stat.S_IFREG|mode or before[3]!=uid or before[4]!=uid or before[5]!=1 or before[6]!=expected_bytes:raise RuntimeError('original metadata differs '+str(path))
 h=hashlib.sha256()
 for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 if h.hexdigest()!=expected_sha or f9(os.fstat(f.fileno()))!=before or f9(os.lstat(path))!=before:raise RuntimeError('original byte or name guard failed '+str(path))
 f.seek(0);return f,before
def tree():
 files={};dirs={}
 for parent,names,leaves in os.walk(INPUT,followlinks=False):
  q=P(parent);z=q.lstat()
  if not stat.S_ISDIR(z.st_mode) or z.st_uid!=0 or z.st_gid!=0 or stat.S_IMODE(z.st_mode)!=0o700:raise RuntimeError('protected input directory differs')
  dirs[str(q.relative_to(INPUT))]=f9(z)
  for n in names:
   if (q/n).is_symlink():raise RuntimeError('input directory alias')
  for n in leaves:
   p=q/n;z=p.lstat()
   if not stat.S_ISREG(z.st_mode) or z.st_uid!=0 or z.st_gid!=0 or z.st_nlink!=1 or stat.S_IMODE(z.st_mode)!=0o400:raise RuntimeError('protected input node differs')
   files[str(p.relative_to(INPUT))]=f9(z)
 if len(files)!=72 or sum(x.startswith('apks/') for x in files)!=67 or sum(x.startswith('documents/') for x in files)!=5:raise RuntimeError('protected input roster differs')
 return {'directories':dirs,'files':files}
def owners(dev,ino):
 matches=[];denied=[]
 for p in P('/proc').iterdir():
  if not p.name.isdigit() or int(p.name)==os.getpid():continue
  try:
   raw=(p/'stat').read_text();birth=raw.rsplit(')',1)[1].split()[19];kinds=set()
   try:
    z=(p/'exe').stat()
    if (z.st_dev,z.st_ino)==(dev,ino):kinds.add('executable')
   except (FileNotFoundError,ProcessLookupError):pass
   for fd in (p/'fd').iterdir():
    try:
     z=fd.stat()
     if (z.st_dev,z.st_ino)==(dev,ino):kinds.add('open_fd')
    except (FileNotFoundError,ProcessLookupError):pass
   try:
    if str(HELPER) in (p/'maps').read_text():kinds.add('mapped_named_helper')
   except (FileNotFoundError,ProcessLookupError):pass
   if kinds:matches.append({'pid':int(p.name),'birth_ticks':birth,'comm':(p/'comm').read_text().strip(),'references':sorted(kinds)})
  except PermissionError:denied.append(int(p.name))
  except (FileNotFoundError,ProcessLookupError):pass
 if denied:raise RuntimeError('helper original-owner census incomplete '+json.dumps(denied))
 return matches
if os.getuid()!=0 or os.geteuid()!=0 or os.getgid()!=0 or os.getegid()!=0:raise RuntimeError('root helper publication requires actual root')
old_receipt=json.loads((W/'APPS-PROTECTED-CURRENT-RESULT-r31.json').read_bytes())
if old_receipt['helper']['path']!=str(HELPER) or old_receipt['helper']['sha256']!=OLD_SHA:raise RuntimeError('original helper receipt differs')
z=HELPER.lstat();old_node=f9(z)
if old_node!=old_receipt['helper']['node']:raise RuntimeError('R31 original helper identity changed')
references=owners(z.st_dev,z.st_ino)
if references:raise RuntimeError('helper still referenced by original owner '+json.dumps(references))
for parent in list(HELPER.parents):
 z=parent.lstat()
 if not stat.S_ISDIR(z.st_mode) or z.st_uid!=0 or z.st_gid!=0 or z.st_mode&0o022:raise RuntimeError('fixed protected helper parent differs '+str(parent))
snapshot=tree();save('INPUT-NODES-BEFORE.json',snapshot)
source,source_node=original(PRODUCER,NEW_BYTES,NEW_SHA,1000,0o500)
if source_node!=BINDING['node']:raise RuntimeError('retained R32 producer original identity changed')
old,checked_old=original(HELPER,OLD_BYTES,OLD_SHA,0,0o755)
if checked_old!=old_node:raise RuntimeError('helper changed since original-owner census')
parent_fd=os.open(HELPER.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
parent_before=f9(os.fstat(parent_fd));stage='.droidloom-update-r32-cc15097a.stage'
intent={'schema':'p4.current-helper-original-atomic-update-intent.v1','utc':stamp(),'source':str(PRODUCER),'source_node':source_node,'source_sha256':NEW_SHA,'old_helper':str(HELPER),'old_node':old_node,'old_sha256':OLD_SHA,'new_bytes':NEW_BYTES,'stage_name':stage,'original_owner_count':len(references),'input_nodes':len(snapshot['files'])}
save('INTENT.json',intent)
fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o755,dir_fd=parent_fd)
h=hashlib.sha256()
with os.fdopen(fd,'wb') as out:
 for b in iter(lambda:source.read(1024*1024),b''):out.write(b);h.update(b)
 out.flush();os.fsync(out.fileno());os.fchmod(out.fileno(),0o755);os.fsync(out.fileno());staged=f9(os.fstat(out.fileno()))
 if staged[2]!=stat.S_IFREG|0o755 or staged[3:6]!=[0,0,1] or staged[6]!=NEW_BYTES or h.hexdigest()!=NEW_SHA:raise RuntimeError('staged original helper differs')
if f9(os.fstat(source.fileno()))!=source_node or f9(PRODUCER.lstat())!=source_node:raise RuntimeError('producer source changed before publication')
if f9(os.fstat(old.fileno()))!=old_node or f9(os.stat(HELPER.name,dir_fd=parent_fd,follow_symlinks=False))!=old_node:raise RuntimeError('old helper changed before atomic publication')
if f9(os.stat(stage,dir_fd=parent_fd,follow_symlinks=False))!=staged:raise RuntimeError('staged helper changed')
if f9(os.fstat(parent_fd))[:6]!=parent_before[:6]:raise RuntimeError('helper parent identity or ownership changed')
late_references=owners(old_node[0],old_node[1])
if late_references:raise RuntimeError('original helper acquired a live reference before publication '+json.dumps(late_references))
if f9(os.fstat(old.fileno()))!=old_node or f9(os.stat(HELPER.name,dir_fd=parent_fd,follow_symlinks=False))!=old_node:raise RuntimeError('old helper changed during final original-owner census')
os.replace(stage,HELPER.name,src_dir_fd=parent_fd,dst_dir_fd=parent_fd);os.fsync(parent_fd)
save('PUBLISHED.json',{'utc':stamp(),'helper':str(HELPER),'previous_node':old_node,'new_named_node':f9(HELPER.lstat()),'stage_name_absent':not os.path.lexists(HELPER.parent/stage)})
published,new_node=original(HELPER,NEW_BYTES,NEW_SHA,0,0o755)
after=tree();save('INPUT-NODES-AFTER.json',after)
if after!=snapshot:raise RuntimeError('protected application inputs changed during helper publication')
helps={}
for command in ['native-application-input-helper','native22-build-helper']:
 r=subprocess.run([str(HELPER),command,'--help'],capture_output=True,text=True,timeout=30,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
 helps[command]={'exit':r.returncode,'required_flags':all(x in r.stdout for x in ['--socket','--parent-pid','--parent-uid','--deadline-monotonic-ns']),'stdout':r.stdout,'stderr':r.stderr}
 if r.returncode or not helps[command]['required_flags']:raise RuntimeError('same-generation root helper help failed '+command)
if f9(os.fstat(published.fileno()))!=new_node or f9(HELPER.lstat())!=new_node:raise RuntimeError('current helper changed after help verification')
result={'schema':'p4.current-protected-helper-atomic-update.v1','head':BINDING['head'],'tree':BINDING['tree'],'release':32,'producer':{'path':str(PRODUCER),'node':source_node,'bytes':NEW_BYTES,'sha256':NEW_SHA},'helper':{'path':str(HELPER),'node':new_node,'bytes':NEW_BYTES,'sha256':NEW_SHA},'old_helper_node':old_node,'original_owner_count_at_update':len(references),'final_original_owner_count_at_update':len(late_references),'all_72_protected_nodes_unchanged_during_update':True,'protected_root':str(INPUT),'application_count':41,'apk_count':67,'apk_bytes':5281371635,'documents_count':5,'prior_actual_sha_and_sdk37_receipt':old_receipt['prior_actual_sha_and_sdk37_receipt'],'helpers':helps,'legacy97f6_path_created':False,'full_producer_started':False,'android_started':False,'runtime_accepted_count':0,'finished_utc':stamp()}
save('RESULT.json',result)
print(json.dumps(result),flush=True)
