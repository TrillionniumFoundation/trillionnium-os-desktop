import os,sys,json,pathlib,hashlib,time,subprocess,stat
BOOT='35b00187-d384-4dc5-adbf-e74fa843b88c'
AUDIT=pathlib.Path('/var/lib/p4-camera-fprintd-observation-cc15097a-20261205-r1')
PCI=pathlib.Path('/sys/devices/pci0000:00/0000:00:08.3/0000:c7:00.0')
PORT=PCI/'usb3/3-0:1.0/usb3-port4'
PIN={
 '/usr/lib/systemd/system/fprintd.service':'da6722b0404c3a8e4ab3b3a6247be0bf9f0e8bf10f99e9f9457004f8a202c050',
 '/usr/share/dbus-1/system-services/net.reactivated.Fprint.service':'6fa36c7cb928689c3f40e2990a05daab0c25a0395e4a3d05400a4aa0cfe42b2c',
 '/etc/systemd/system/fprintd.service.d/20-pocket4-ft9362.conf':'b50ab25ff4d94a4a0be9afe22519c40d02e96902c4041517444bd3e9ad1e4187',
 '/etc/udev/rules.d/60-pocket4-ft9362.rules':'57efb45dc9bf43c16b286c559424cb51b41c510010b851dc7fd28eda63c68032'
}
fds=[]
def f9(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def f5(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid]
def read(p):
 try:
  with open(p,'rb') as f:b=f.read(16385)
  if len(b)>16384:raise RuntimeError('bounded read overflow: '+str(p))
  return b.decode('utf-8','strict').strip()
 except OSError as e:return {'errno':e.errno}
def save(name,obj):
 b=(json.dumps(obj,ensure_ascii=False,indent=2,sort_keys=True)+'\n').encode()
 fd=os.open(AUDIT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  view=memoryview(b)
  while view:view=view[os.write(fd,view):]
  os.fsync(fd)
 finally:os.close(fd)
 d=os.open(AUDIT,os.O_RDONLY|os.O_DIRECTORY);os.fsync(d);os.close(d)
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def cmd(argv,timeout=8):
 try:
  r=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=timeout)
  return {'argv':argv,'exit':r.returncode,'stdout':r.stdout,'stderr':r.stderr,'timed_out':False}
 except subprocess.TimeoutExpired as e:return {'argv':argv,'exit':None,'stdout':(e.stdout or b'').decode() if isinstance(e.stdout,bytes) else (e.stdout or ''),'stderr':(e.stderr or b'').decode() if isinstance(e.stderr,bytes) else (e.stderr or ''),'timed_out':True}
def service():
 r=cmd(['/usr/bin/systemctl','show','fprintd.service','-p','LoadState','-p','ActiveState','-p','SubState','-p','MainPID','-p','ControlPID','-p','InvocationID','-p','FragmentPath','-p','DropInPaths','-p','Job','-p','NRestarts','-p','Result','-p','Restart','-p','ExecMainStatus','-p','ExecMainCode'])
 if r['exit']!=0:raise RuntimeError('service state unknown')
 return dict(x.split('=',1) for x in r['stdout'].splitlines() if '=' in x)
def usb(name):
 p=PCI/'usb3'/name
 if name=='3-3.3':p=PCI/'usb3/3-3/3-3.3'
 try:fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
 except OSError as e:return {'present':False,'errno':e.errno}
 try:
  before=f5(os.fstat(fd))
  v={'present':True,'f5':before,'properties':{}}
  for k in ['idVendor','idProduct','serial','product','devnum','authorized','power/control','power/runtime_status','power/autosuspend_delay_ms']:
   v['properties'][k]=read(pathlib.Path('/proc/self/fd')/str(fd)/k)
  v['same_node_bookend']=f5(os.fstat(fd))==before and f5(os.stat(p,follow_symlinks=False))==before
  return v
 except OSError as e:return {'present':False,'changed_during_read':True,'errno':e.errno}
 finally:os.close(fd)
def neighbors():return {n:usb(n) for n in ['3-1','3-3','3-3.3','3-5']}
def guard_files():
 for item in fds:
  if f9(os.fstat(item['fd']))!=item['f9'] or f9(os.stat(item['path'],follow_symlinks=False))!=item['f9']:raise RuntimeError('changed control '+item['path'])
def initial_guard():
 if read('/proc/sys/kernel/random/boot_id')!=BOOT:raise RuntimeError('boot changed')
 if f5(os.stat(PCI))!=[25,13131,16877,0,0]:raise RuntimeError('controller changed')
 if read(PCI/'vendor')!='0x1022' or read(PCI/'device')!='0x151f':raise RuntimeError('controller hardware changed')
 if read(PORT/'disable')!='0' or read(PORT/'state')!='not attached':raise RuntimeError('original empty camera port changed')
 s=service()
 if not(s['LoadState']=='loaded' and s['ActiveState']=='inactive' and s['SubState']=='dead' and s['MainPID']=='0' and s['ControlPID']=='0' and s['Job']==''):raise RuntimeError('fingerprint service is not the original inactive service')
 if s['FragmentPath']!='/usr/lib/systemd/system/fprintd.service' or s['DropInPaths']!='/etc/systemd/system/fprintd.service.d/20-pocket4-ft9362.conf':raise RuntimeError('service controls changed')
 guard_files()
 return s
for path,digest in PIN.items():
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW);s=os.fstat(fd)
 if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_nlink!=1 or s.st_mode&0o022 or s.st_size>16384:raise RuntimeError('unsafe service control')
 b=os.read(fd,16385)
 if hashlib.sha256(b).hexdigest()!=digest:raise RuntimeError('control hash mismatch')
 fds.append({'path':path,'fd':fd,'f9':f9(s),'sha256':digest})
before=initial_guard();original_neighbors=neighbors()
for name,vendor,product in [('3-1','258a','000c'),('3-3','05e3','0608'),('3-3.3','2808','0752'),('3-5','8087','0032')]:
 n=original_neighbors[name]
 if not n.get('same_node_bookend') or n['properties']['idVendor']!=vendor or n['properties']['idProduct']!=product:raise RuntimeError('neighbor mismatch')
if AUDIT.exists():raise RuntimeError('original audit already exists; reconcile, do not replay')
AUDIT.mkdir(mode=0o700)
t0=time.time();end=time.monotonic()+56
intent={'schema':'pocket4-existing-fprintd-one-start-camera-observation.v1','boot_id':BOOT,'started_unix':t0,'end_monotonic':end,'operation':'one ordinary systemctl start fprintd.service; no Verify/Enroll, restart, stop or USB/sysfs write','before':before,'neighbors_before':original_neighbors,'controls':[{k:v for k,v in x.items() if k!='fd'} for x in fds],'existing_automatic_restart_policy_preserved':True}
save('INTENT.json',intent)
initial_guard()
effect=cmd(['/usr/bin/systemctl','start','fprintd.service'],timeout=min(20,max(1,end-time.monotonic()-30)))
effect['at_unix']=time.time()
save('START-REQUEST.json',effect)
samples=[];states=[];last=None
observe_end=min(end-8,time.monotonic()+32)
while time.monotonic()<observe_end:
 camera=usb('3-4')
 samples.append({'unix':time.time(),'camera':camera})
 s=service()
 if s!=last:states.append({'unix':time.time(),'state':s});last=s
 time.sleep(min(1,max(0,observe_end-time.monotonic())))
after_neighbors=neighbors()
result={'schema':'pocket4-existing-fprintd-camera-observation-result.v1','start_request':effect,'samples':samples,'service_states':states,'neighbors_before':original_neighbors,'neighbors_after':after_neighbors,'camera_ever_enumerated':any(x['camera'].get('present') and x['camera'].get('same_node_bookend') and x['camera']['properties'].get('idVendor')=='1e08' and x['camera']['properties'].get('idProduct')=='5520' for x in samples),'camera_current':usb('3-4'),'service_after':service(),'boot_id_after':read('/proc/sys/kernel/random/boot_id'),'finished_unix':time.time(),'camera_production_ready':False,'images_or_biometrics_captured':False,'usb_control_writes':False,'second_start_requested':False,'source_qualification_claimed':False}
guard_files()
result['controls_unchanged']=True
save('RESULT.json',result)
print(json.dumps(result,ensure_ascii=False,sort_keys=True))
