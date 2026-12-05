import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = Path(__file__).parent

def module(name):
    path = ROOT.parent / 'source' / name
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec'), value.__dict__)
    return value

G = module('modem_idle_guard.py')

class Bus:
    def __init__(self, pid, usb):
        self.pid, self.usb = pid, usb
        self.owner = ':1.18'
        self.names = ['2']
        self.calls = []
        self.commands = []
    def run(self, argv, _timeout):
        self.commands.append(argv)
        args = argv[3:]
        if args[0] == 'call' and args[1] == 'org.freedesktop.DBus':
            method = args[4]
            value = {'GetNameOwner': self.owner, 'GetConnectionUnixUser': 0,
                     'GetConnectionUnixProcessID': self.pid}[method]
            return json.dumps({'type': 's' if method == 'GetNameOwner' else 'u', 'data': [value]})
        if args[0] == 'call':
            assert args[1] == self.owner
            return json.dumps({'type': 's', 'data': ['<node>' + ''.join('<node name="'+n+'"/>' for n in self.names) + '</node>']})
        assert args[0] == 'get-property' and args[1] == self.owner
        return json.dumps({'type': 's', 'data': str(self.usb)} if args[-1] == 'Device'
                          else {'type': 'ao', 'data': self.calls})

class OriginalIdentity(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir='/tmp')
        self.usb = Path(self.temp.name) / 'usb'
        self.usb.mkdir()
        for name, value in [('idVendor','2c7c'),('idProduct','0125'),('product','EG25-GC')]:
            (self.usb / name).write_text(value+'\n')
        self.child = subprocess.Popen(['/usr/bin/python3','-I','-c','import time; time.sleep(60)'],
                                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.previous_usb = G.USB
        G.USB = self.usb
        self.bus = Bus(self.child.pid, self.usb)
        self.guard = G.ModemIdleGuard(self.bus.run, time.monotonic()+10)
    def tearDown(self):
        self.guard.close()
        G.USB = self.previous_usb
        if self.child.poll() is None:
            self.child.terminate()
        self.child.wait(timeout=2)
        self.temp.cleanup()
    def test_observed_property_and_method_shapes_select_actual_modem(self):
        self.guard.require_no_calls()
        self.assertEqual(self.guard.path, G.MODEMS+'/2')
        self.assertTrue(self.guard.comparison()['original_pidfd_held'])
        self.assertTrue(self.guard.comparison()['original_usb_fd_held'])
        self.assertFalse(any('/Modem/0' in x for args in self.bus.commands for x in args))
    def test_numeric_path_is_dynamic_not_fixed_two(self):
        self.bus.names = ['7']
        self.guard.require_no_calls()
        self.assertEqual(self.guard.path, G.MODEMS+'/7')
    def test_busy_call_rejected(self):
        self.bus.calls = ['/org/freedesktop/ModemManager1/Call/4']
        with self.assertRaisesRegex(G.Refused, 'CALLS_NOT_EMPTY'):
            self.guard.require_no_calls()
    def test_unique_owner_change_cannot_rebind(self):
        self.guard.require_no_calls()
        self.bus.owner = ':1.19'
        with self.assertRaisesRegex(G.Refused, 'UNIQUE_OWNER_CHANGED'):
            self.guard.require_no_calls()
        self.assertEqual(self.guard.owner, ':1.18')
    def test_usb_inode_replacement_rejected(self):
        self.guard.require_no_calls()
        self.usb.rename(self.usb.with_name('retired'))
        self.usb.mkdir()
        with self.assertRaisesRegex(G.Refused, 'USB_INODE_CHANGED'):
            self.guard.require_no_calls()
    def test_actual_pidfd_terminal_process_rejected(self):
        self.guard.require_no_calls()
        self.child.terminate(); self.child.wait(timeout=2)
        with self.assertRaisesRegex(G.Refused, 'PROCESS_TERMINAL'):
            self.guard.require_no_calls()
    def test_duplicate_physical_modem_is_ambiguous(self):
        self.bus.names = ['2','7']
        with self.assertRaisesRegex(G.Refused, 'AMBIGUOUS'):
            self.guard.require_no_calls()
    def test_partial_usb_binding_failure_is_fatal_not_readiness_retry(self):
        (self.usb/'product').unlink()
        with self.assertRaisesRegex(G.Refused, 'PHYSICAL_IDENTITY_UNAVAILABLE'):
            self.guard.require_no_calls()

class SequenceGuard:
    def __init__(self, fail_at=None): self.count, self.fail_at = 0, fail_at
    def require_no_calls(self):
        self.count += 1
        if self.count == self.fail_at: raise G.Refused('MODEM_CALLS_NOT_EMPTY')
    def __enter__(self): return self
    def __exit__(self,*_): pass
    def comparison(self): return {'synthetic_fixture':True}

class CallerBoundaries(unittest.TestCase):
    def graph(self, h, state='suspended'):
        return [dict(id=58,type='PipeWire:Interface:Device',info=dict(props={'device.name':h.DEVICE,'device.bus-path':'pci-0000:c5:00.6','object.serial':80})),
                *[dict(id=identifier,type='PipeWire:Interface:Node',info=dict(state=state,props={'node.name':name,'media.class':klass,'device.api':'alsa','device.id':58,'object.serial':identifier+100}))
                  for identifier,name,klass in [(39,h.SINK,'Audio/Sink'),(42,h.SOURCE,'Audio/Source')]]]
    def hda(self):
        h=module('boot-hda-calibrate.py')
        h.GuardRefused=G.Refused
        h.require_hardware=lambda: 'card1'
        h.GUARD=SequenceGuard()
        h.graph=self.graph(h)
        h.writes=[]
        def run(args,*_):
            if args[0]=='/usr/bin/pw-dump':return json.dumps(h.graph)
            h.writes.append(args); return ''
        h.out=run
        return h
    def test_hda_call_appearing_after_node_check_prevents_write(self):
        h=self.hda(); ids=h.endpoints(); h.GUARD=SequenceGuard(fail_at=2)
        with self.assertRaises(G.Refused):h.checked_change('test',['/usr/bin/amixer','sset'],ids)
        self.assertEqual(h.writes,[]);self.assertEqual(h.ACTIONS,[])
    def test_hda_actual_node_state_and_serial_changes_prevent_write(self):
        for change in ('running','serial'):
            h=self.hda(); ids=h.endpoints()
            if change=='running': h.graph[1]['info']['state']='running'
            else:h.graph[1]['info']['props']['object.serial']+=1
            with self.assertRaises(G.Refused):h.checked_change('test',['/usr/bin/amixer','sset'],ids)
            self.assertEqual(h.writes,[])
    def test_hda_same_original_idle_nodes_allow_original_command(self):
        h=self.hda();ids=h.endpoints();cmd=['/usr/bin/amixer','-c','Generic_1','sset','Master','87','unmute']
        h.checked_change('mixer:Master',cmd,ids)
        self.assertEqual(h.writes,[cmd]);self.assertEqual(h.GUARD.count,3)
    def test_usb_call_appearing_before_write_prevents_wpctl(self):
        u=module('usb-uplink-volume-boot.py');guard=SequenceGuard(fail_at=3);writes=[]
        u.load_guard=lambda:{'Refused':G.Refused,'ModemIdleGuard':lambda *_:guard}
        u.locate=lambda:51
        u.query=lambda args,*_:writes.append(args)
        with mock.patch.object(sys,'argv',['usb-uplink-volume-boot.py','--apply']):
            with self.assertRaises(G.Refused):u.main()
        self.assertEqual(writes,[]);self.assertEqual(u.ACTIONS,[])
    def test_actual_amixer_ranges_and_changed_range_rejection(self):
        h=module('boot-hda-calibrate.py');h.GuardRefused=G.Refused
        values=json.loads((ROOT/'observed-amixer.json').read_text())
        h.out=lambda args,*_:values[args[-1]]
        self.assertEqual(h.parsed_control('Master',r'Mono: Playback (\d+)'),['56'])
        self.assertEqual(h.parsed_control('Capture',r'Front Left: Capture (\d+)'),['63'])
        self.assertEqual(h.parsed_control('Internal Mic Boost',r'Front Left: (\d+)'),['3'])
        self.assertEqual(h.parsed_control('Speaker',r'Front Left: Playback (\d+)'),['87'])
        self.assertEqual(h.parsed_control('PCM',r'Front (?:Left|Right): Playback (\d+)'),['252','252'])
        values['Master']=values['Master'].replace('0 - 87','0 - 100')
        with self.assertRaisesRegex(G.Refused,'RAW_RANGE_CHANGED'):h.parsed_control('Master',r'Mono: Playback (\d+)')
    def test_unprotected_local_module_tree_is_rejected(self):
        for name in ('boot-hda-calibrate.py','usb-uplink-volume-boot.py'):
            h=module(name)
            with self.assertRaisesRegex(RuntimeError,'UNPROTECTED_CALIBRATION_SOURCE'):
                h.load_guard()
    def test_timeout_child_is_killed_and_reaped_within_deadline(self):
        original=subprocess.Popen;children=[]
        def spawn(*args,**kwargs):
            child=original(*args,**kwargs);children.append(child);return child
        begin=time.monotonic()
        with mock.patch.object(subprocess,'Popen',spawn):
            with self.assertRaisesRegex(G.Refused,'FAILED_OR_TIMED_OUT'):
                G.run_command(['/usr/bin/python3','-I','-c','import time; time.sleep(60)'],.05,dict(os.environ),begin+1.5)
        self.assertLess(time.monotonic()-begin,1.5)
        self.assertIsNotNone(children[0].returncode)

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    captured=io.StringIO()
    started=time.monotonic()
    result=unittest.TextTestRunner(stream=captured,verbosity=2).run(suite)
    (ROOT/'TEST-OUTPUT.txt').write_text(captured.getvalue())
    report={'passed':result.wasSuccessful(),'tests_run':result.testsRun,
            'failures':len(result.failures),'errors':len(result.errors),
            'elapsed_seconds':time.monotonic()-started,
            'scope':'Local synthetic DBus/USB/PW fixtures, actual owned-child PIDFD and command retirement; actual readonly amixer text. No remote/device mutations or real service readiness claim.'}
    (ROOT/'TEST-RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(captured.getvalue());print(json.dumps(report))
    raise SystemExit(not result.wasSuccessful())
