#!/usr/bin/python3 -I
"""Pocket4 post-boot telephony HDA calibration; no modem writes or phone calls."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

SOUND = Path('/sys/class/sound')
PCI = Path('/sys/devices/pci0000:00/0000:00:08.1/0000:c5:00.6')
SINK = 'alsa_output.pci-0000_c5_00.6.analog-stereo'
SOURCE = 'alsa_input.pci-0000_c5_00.6.analog-stereo'
DEVICE = 'alsa_card.pci-0000_c5_00.6'
ENV = dict(os.environ)
ENV['XDG_RUNTIME_DIR'] = '/run/user/1000'
ENV['PIPEWIRE_REMOTE'] = 'pipewire-0'

# One root-protected internal module supplies the same original-MM guard to both helpers.
API = None
GUARD = None
DEADLINE = None
GuardRefused = RuntimeError
ACTIONS = []
NODE_IDENTITIES = {}
CARD_IDENTITY = None
MIXER_LIMITS = {'Master': (0, 87), 'Capture': (0, 63),
                'Internal Mic Boost': (0, 3), 'Speaker': (0, 87), 'PCM': (0, 255)}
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

def out(argv, timeout=5):
    return API['run_command'](argv, timeout, ENV, DEADLINE)

def require_hardware():
    global CARD_IDENTITY
    assert os.getuid()==1000 and os.geteuid()==1000, 'UNEXPECTED_USER'
    p=Path(__file__)
    st=p.stat()
    assert st.st_uid==0 and not (st.st_mode & 0o022), 'SCRIPT_NOT_ROOT_PROTECTED'
    found=[]
    for card in SOUND.glob('card[0-9]*'):
        if not re.fullmatch(r'card[0-9]+',card.name):
            continue
        try:
            if (card/'device').resolve(strict=True)==PCI and (card/'id').read_text().strip()=='Generic_1':
                found.append(card)
        except (OSError, ValueError):
            pass
    if len(found)!=1:
        raise RuntimeError('EXPECTED_REALTEK_CARD_MISSING_OR_AMBIGUOUS')
    node = found[0].resolve(strict=True)
    info = node.stat()
    identity = (str(node), info.st_dev, info.st_ino)
    if CARD_IDENTITY is None:
        CARD_IDENTITY = identity
    elif CARD_IDENTITY != identity:
        raise GuardRefused('ORIGINAL_HDA_CARD_CHANGED')
    return found[0].name

def no_call():
    GUARD.require_no_calls()
    return True

def endpoints():
    require_hardware()
    raw=json.loads(out(['/usr/bin/pw-dump'],6))
    devices={o['id']:o.get('info',{}).get('props',{}) for o in raw if o.get('type')=='PipeWire:Interface:Device'}
    assert len(raw)<=20000
    result={}
    for k,name,klass in [('speaker',SINK,'Audio/Sink'),('mic',SOURCE,'Audio/Source')]:
        found=[o for o in raw if o.get('type')=='PipeWire:Interface:Node' and o.get('info',{}).get('props',{}).get('node.name')==name]
        if len(found)!=1:raise RuntimeError('ENDPOINT_NOT_UNIQUE_'+k)
        o=found[0]; p=o['info']['props']; d=devices.get(p.get('device.id'),{})
        if p.get('media.class')!=klass or p.get('device.api')!='alsa' or d.get('device.name')!=DEVICE or d.get('device.bus-path')!='pci-0000:c5:00.6':
            raise RuntimeError('ENDPOINT_IDENTITY_MISMATCH_'+k)
        if o['info'].get('state') not in ('idle', 'suspended'):
            raise GuardRefused('PHYSICAL_ENDPOINT_BUSY_'+k)
        identity = (o['id'], p.get('object.serial'), p.get('device.id'), d.get('object.serial'))
        if any(type(value) is not int or value <= 0 for value in identity):
            raise GuardRefused('PIPEWIRE_IDENTITY_FIELDS_INVALID_'+k)
        if k not in NODE_IDENTITIES:
            NODE_IDENTITIES[k] = identity
        elif NODE_IDENTITIES[k] != identity:
            raise GuardRefused('ORIGINAL_ENDPOINT_CHANGED_'+k)
        result[k]=o['id']
    return result

def checked_change(label, argv, ids, timeout=5):
    no_call()
    if endpoints() != ids:
        raise GuardRefused('ORIGINAL_ENDPOINTS_CHANGED')
    no_call()
    ACTIONS.append(label)
    out(argv, timeout)
    no_call()
    if endpoints() != ids:
        raise GuardRefused('ORIGINAL_ENDPOINTS_CHANGED_AFTER_UPDATE')

def parsed_control(name,pattern):
    text=out(['/usr/bin/amixer','-c','Generic_1','get',name],4)
    limits=re.findall(r'Limits: (?:(?:Playback|Capture) )?(-?\d+) - (-?\d+)',text)
    if len(limits)!=1 or tuple(map(int,limits[0]))!=MIXER_LIMITS[name]:
        raise GuardRefused('MIXER_RAW_RANGE_CHANGED_'+name)
    found=re.findall(pattern,text)
    if len(found)==0:raise RuntimeError('MISSING_MIXER_'+name)
    return found

def ready():
    require_hardware()
    if not no_call():
        raise RuntimeError('ACTIVE_CALL_NO_CHANGES')
    ids=endpoints()
    for name,pattern in [('Master',r'Mono: Playback (\d+)'),
                         ('Capture',r'Front Left: Capture (\d+)'),
                         ('Internal Mic Boost',r'Front Left: (\d+)'),
                         ('Speaker',r'Front Left: Playback (\d+)'),
                         ('PCM',r'Front (?:Left|Right): Playback (\d+)')]:
        parsed_control(name,pattern)
    return ids

def apply():
    ids=None
    end=min(time.monotonic()+17, DEADLINE-6)
    while time.monotonic()<end:
        try:
            ids=ready()
            break
        except GuardRefused:
            raise
        except Exception:
            time.sleep(min(.4, max(0, end-time.monotonic())))
    if ids is None:
        raise RuntimeError('CALIBRATION_PREFLIGHT_NOT_READY_OR_CALL_ACTIVE')
    remaining_for_change(6)
    if not no_call():raise RuntimeError('CALL_STARTED_ABORT')
    # Resolve each ALSA device against real PCI identity, never shift desktop defaults.
    checked_change('speaker_software', ['/usr/bin/wpctl','set-volume',str(ids['speaker']),'1.00'], ids)
    checked_change('mic_software', ['/usr/bin/wpctl','set-volume',str(ids['mic']),'1.00'], ids)
    for name,args in [('Internal Mic Boost',['1']),
                      ('Capture',['23,23','cap']),
                      ('Speaker',['87','unmute']),
                      ('Master',['87','unmute']),
                      ('PCM',['253'])]:
        checked_change('mixer:'+name, ['/usr/bin/amixer','-c','Generic_1','sset',name,*args], ids, 4)
    # The user-session mixer may update card routes asynchronously; force a final
    # hardware readback and refuse to claim success if analog gain differs.
    time.sleep(.25)
    if parsed_control('Master',r'Mono: Playback (\d+)')!=['87']:
        raise RuntimeError('MASTER_NOT_AT_UNITY')
    if parsed_control('Capture',r'Front (?:Left|Right): Capture (\d+)')!=['23','23']:
        raise RuntimeError('CAPTURE_NOT_AT_0DB')
    if parsed_control('Internal Mic Boost',r'Front (?:Left|Right): (\d+)')!=['1','1']:
        raise RuntimeError('MIC_BOOST_NOT_10DB')
    if parsed_control('Speaker',r'Front (?:Left|Right): Playback (\d+)')!=['87','87']:
        raise RuntimeError('SPEAKER_NOT_AT_UNITY')
    if parsed_control('PCM',r'Front (?:Left|Right): Playback (\d+)')!=['253','253']:
        raise RuntimeError('PCM_RAW_GAIN_NOT_253')
    value=out(['/usr/bin/wpctl','get-volume',str(ids['speaker'])])
    if not re.search(r'Volume:\s+1\.00(?:\s|$)',value) or '[MUTED]' in value:
        raise RuntimeError('SOFTWARE_SPEAKER_NOT_UNITY')
    micvalue=out(['/usr/bin/wpctl','get-volume',str(ids['mic'])])
    if micvalue!='Volume: 1.00':
        raise RuntimeError('SOFTWARE_MIC_NOT_UNITY')
    if not no_call():
        raise RuntimeError('CALL_STARTED_DURING_CALIBRATION')
    if endpoints() != ids:raise GuardRefused('ORIGINAL_ENDPOINTS_CHANGED_AT_READBACK')
    print(json.dumps({'status':'post_boot_calibration_verified',
         'speaker_hw':'0dB','mic_capture_hw':'0dB','mic_boost':'10dB',
         'speaker_software':'100%', 'mic_software':'100%',
         'call_active':False,'modem_mutated':False,'modem_guard':GUARD.comparison()},sort_keys=True),flush=True)

if __name__ == '__main__':
    try:
        if sys.argv[1:] not in (['--check'], ['--apply']):
            raise RuntimeError('INVALID_MODE')
        DEADLINE = time.monotonic() + 23
        API = load_guard()
        GuardRefused = API['Refused']
        with API['ModemIdleGuard'](out, DEADLINE) as GUARD:
            if sys.argv[1:] == ['--check']:
                ids = ready()
                no_call()
                if endpoints() != ids:raise GuardRefused('ORIGINAL_ENDPOINTS_CHANGED')
                print('CALIBRATION_PREFLIGHT_PASS', flush=True)
                print(json.dumps({'modem_guard':GUARD.comparison(), 'nodes':NODE_IDENTITIES,
                                  'mixer_raw_limits':MIXER_LIMITS}), flush=True)
            else:
                apply()
    except Exception as e:
        print(json.dumps({'status':'CALIBRATION_FAILED','error':str(e)[:100],
                          'actions_attempted':ACTIONS}),flush=True)
        raise SystemExit(1)
