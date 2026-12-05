#!/usr/bin/python3 -I
"""Fixed EG25-GC host-to-modem USB PCM playback volume, no AT or calls."""
import json,os,re,subprocess,sys,time,stat
from pathlib import Path
USB=Path('/sys/devices/pci0000:00/0000:00:08.1/0000:c5:00.4/usb1/1-1')
NODE='alsa_output.usb-Quectel_EG25-GC_0123456789ABCDEF-05.mono-fallback'
DEVICE='alsa_card.usb-Quectel_EG25-GC_0123456789ABCDEF-05'
ENV=dict(os.environ, XDG_RUNTIME_DIR='/run/user/1000', PIPEWIRE_REMOTE='pipewire-0')

# One root-protected internal module supplies the same original-MM guard to both helpers.
API = None
GUARD = None
DEADLINE = None
GuardRefused = RuntimeError
ACTIONS = []
NODE_IDENTITIES = {}
CARD_IDENTITY = None
ENV.pop('DBUS_SYSTEM_BUS_ADDRESS', None)

def load_guard():
    if os.getuid() != 1000 or os.geteuid() != 1000:
        raise RuntimeError('UNEXPECTED_USER')
    if not (sys.flags.isolated and sys.flags.ignore_environment and sys.flags.no_user_site):
        raise RuntimeError('ISOLATED_PYTHON_REQUIRED')
    script = Path(__file__).absolute()
    if script.resolve(strict=True) != script:
        raise RuntimeError('SCRIPT_ALIAS')
    for path in (script, *script.parents):
        st = path.lstat()
        expected_type = stat.S_ISREG if path == script else stat.S_ISDIR
        if (not expected_type(st.st_mode) or st.st_uid != 0 or st.st_gid != 0
                or st.st_mode & 0o022 or (path == script and st.st_nlink != 1)):
            raise RuntimeError('UNPROTECTED_CALIBRATION_SOURCE')
    module = script.with_name('modem_idle_guard.py')
    def identity(st):
        return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
                st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    fd = os.open(module, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as source:
        before = os.fstat(source.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_gid != 0
                or before.st_nlink != 1 or before.st_mode & 0o022 or before.st_size > 65536):
            raise RuntimeError('UNPROTECTED_MODEM_GUARD')
        body = source.read(65537)
        if (len(body) != before.st_size or identity(os.fstat(source.fileno())) != identity(before)
                or identity(module.lstat()) != identity(before)):
            raise RuntimeError('MODEM_GUARD_SOURCE_CHANGED')
    scope = {'__name__': 'p4_modem_idle_guard', '__file__': str(module)}
    exec(compile(body, str(module), 'exec', dont_inherit=True), scope)
    if scope.get('ABI') != 'p4.modem-idle-guard.v1':
        raise RuntimeError('MODEM_GUARD_ABI_CHANGED')
    return scope

def remaining_for_change(seconds):
    if DEADLINE - time.monotonic() < seconds:
        raise GuardRefused('CALIBRATION_APPLY_BUDGET')

def query(argv,seconds=5):
 return API['run_command'](argv,seconds,ENV,DEADLINE)
def no_calls():
 GUARD.require_no_calls()
 return True
def locate():
 global CARD_IDENTITY
 if os.getuid()!=1000 or os.geteuid()!=1000:raise RuntimeError('WRONG_USER')
 if Path(__file__).stat().st_uid!=0:raise RuntimeError('UNTRUSTED_SCRIPT_OWNER')
 if not USB.is_dir() or USB.resolve(strict=True)!=USB: raise RuntimeError('MODEM_USB_MISSING')
 for k,v in [('idVendor','2c7c'),('idProduct','0125'),('product','EG25-GC')]:
  if (USB/k).read_text().strip()!=v:raise RuntimeError('MODEM_USB_MISMATCH')
 cards=[]
 for c in Path('/sys/class/sound').glob('card[0-9]*'):
  if re.fullmatch('card[0-9]+',c.name):
   try:
    if (c/'id').read_text().strip()=='EG25GC' and USB in (c/'device').resolve(strict=True).parents:
     cards.append(int(c.name[4:]))
   except OSError:pass
 if len(cards)!=1:raise RuntimeError('MODEM_CARD_NOT_UNIQUE')
 card_path=(Path('/sys/class/sound')/('card'+str(cards[0]))).resolve(strict=True)
 info=card_path.stat();card_identity=(str(card_path),info.st_dev,info.st_ino)
 if CARD_IDENTITY is None:CARD_IDENTITY=card_identity
 elif CARD_IDENTITY!=card_identity:raise GuardRefused('ORIGINAL_MODEM_CARD_CHANGED')
 graph=json.loads(query(['/usr/bin/pw-dump'],6))
 if len(graph)>20000:raise RuntimeError('TOO_MANY_PW_OBJECTS')
 devs={x['id']:x.get('info',{}).get('props',{}) for x in graph if x.get('type')=='PipeWire:Interface:Device'}
 nodes=[x for x in graph if x.get('type')=='PipeWire:Interface:Node' and x.get('info',{}).get('props',{}).get('node.name')==NODE]
 if len(nodes)!=1:raise RuntimeError('MODEM_SINK_NOT_UNIQUE')
 x=nodes[0];p=x['info']['props'];d=devs.get(p.get('device.id'),{})
 if p.get('media.class')!='Audio/Sink' or p.get('device.api')!='alsa' or p.get('audio.channels')!=1:
  raise RuntimeError('MODEM_SINK_CLASS_MISMATCH')
 if d.get('device.name')!=DEVICE or d.get('device.bus')!='usb' or d.get('device.vendor.id')!='0x2c7c' or d.get('device.product.id')!='0x0125' or str(d.get('api.alsa.card'))!=str(cards[0]):
  raise RuntimeError('MODEM_SINK_OWNER_MISMATCH')
 if x['info'].get('state') not in ('idle','suspended'):
  raise GuardRefused('MODEM_PHYSICAL_SINK_BUSY')
 identity=(x['id'],p.get('object.serial'),p.get('device.id'),d.get('object.serial'))
 if any(type(value) is not int or value<=0 for value in identity):
  raise GuardRefused('PIPEWIRE_IDENTITY_FIELDS_INVALID_USB')
 if 'usb' not in NODE_IDENTITIES:NODE_IDENTITIES['usb']=identity
 elif NODE_IDENTITIES['usb']!=identity:raise GuardRefused('ORIGINAL_MODEM_SINK_CHANGED')
 return x['id']
def main():
 global API,GUARD,DEADLINE,GuardRefused
 if sys.argv[1:] not in (['--check'],['--apply']):raise RuntimeError('INVALID_ACTION')
 DEADLINE=time.monotonic()+23
 API=load_guard();GuardRefused=API['Refused']
 with API['ModemIdleGuard'](query,DEADLINE) as GUARD:
  if sys.argv[1:]==['--check']:
   no_calls();node=locate();no_calls()
   if locate()!=node:raise GuardRefused('ORIGINAL_MODEM_SINK_CHANGED')
   print('UPLINK_USB_IDENTITY_VERIFIED',flush=True)
   print(json.dumps({'modem_guard':GUARD.comparison(),'nodes':NODE_IDENTITIES}),flush=True)
   return
  node=None
  for i in range(40):
   try:
    no_calls()
    node=locate()
    break
   except GuardRefused:raise
   except RuntimeError:
    if i==39:raise
    time.sleep(min(.25,max(0,DEADLINE-time.monotonic()-3)))
  if node is None:raise RuntimeError('MODEM_SINK_NOT_READY')
  remaining_for_change(3)
  no_calls()
  if locate()!=node:raise GuardRefused('ORIGINAL_MODEM_SINK_CHANGED')
  no_calls()
  ACTIONS.append('usb_software')
  query(['/usr/bin/wpctl','set-volume',str(node),'1.00'])
  no_calls()
  if locate()!=node:raise GuardRefused('NODE_CHANGED_AFTER_UPDATE')
  if query(['/usr/bin/wpctl','get-volume',str(node)])!='Volume: 1.00':
   raise RuntimeError('USB_GAIN_NOT_UNITY')
  no_calls()
  if locate()!=node:raise GuardRefused('NODE_CHANGED_AT_READBACK')
  print(json.dumps({'status':'EG25_UPLINK_PCM_GAIN_UNITY',
                   'no_modem_AT':True,'no_phone_call':True,'volume':1.0,
                   'modem_guard':GUARD.comparison()}),flush=True)
if __name__=='__main__':
 try:main()
 except Exception as e:
  print('UPLINK_CALIBRATION_REFUSED',str(e)[:90],json.dumps({'actions_attempted':ACTIONS}),flush=True)
  raise SystemExit(1)
