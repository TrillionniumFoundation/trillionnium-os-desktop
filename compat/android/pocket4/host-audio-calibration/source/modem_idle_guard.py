"""Read-only, invocation-long ModemManager and physical EG25 ownership guard."""
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import time
import xml.etree.ElementTree as ET

ABI = 'p4.modem-idle-guard.v1'
USB = Path('/sys/devices/pci0000:00/0000:00:08.1/0000:c5:00.4/usb1/1-1')
MANAGER = 'org.freedesktop.ModemManager1'
MODEMS = '/org/freedesktop/ModemManager1/Modem'
DBUS = ['org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus']


class Refused(RuntimeError):
    """A bound identity, no-call condition, or deadline changed; never retry it."""


class NotReady(RuntimeError):
    """No writes are allowed while the same original owner is still preparing."""


def run_command(argv, seconds, env, deadline):
    """Bound these calibration clients, including their timeout retirement."""
    left = deadline - time.monotonic()
    if left <= 1.0:
        raise Refused('CALIBRATION_COMMAND_RETIREMENT_BUDGET')
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=env)
    try:
        left = deadline - time.monotonic()
        if left <= 1.0:
            raise Refused('CALIBRATION_COMMAND_RETIREMENT_BUDGET')
        stdout, _ = process.communicate(timeout=min(seconds, left - 1.0))
    except BaseException:
        process.kill()
        try:
            process.communicate(timeout=max(.001, deadline - time.monotonic() - .05))
        except subprocess.TimeoutExpired:
            os.write(2, b'UNRESOLVED_CALIBRATION_COMMAND_RETIREMENT\n')
            os._exit(124)
        raise Refused('CALIBRATION_COMMAND_FAILED_OR_TIMED_OUT') from None
    if time.monotonic() >= deadline:
        raise Refused('CALIBRATION_DEADLINE')
    if process.returncode:
        raise RuntimeError('COMMAND_FAILED_' + Path(argv[0]).name)
    if len(stdout) > 16 * 1024 * 1024:
        raise Refused('CALIBRATION_REPLY_TOO_LARGE')
    try:
        return stdout.decode('utf-8').strip()
    except UnicodeDecodeError:
        raise Refused('CALIBRATION_REPLY_NOT_UTF8') from None


class ModemIdleGuard:
    def __init__(self, run, deadline):
        self.run = run
        self.deadline = deadline
        self.owner = None
        self.pid = None
        self.birth = None
        self.pidfd = None
        self.device_fd = None
        self.device_identity = None
        self.path = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        for key in ('pidfd', 'device_fd'):
            fd = getattr(self, key)
            if fd is not None:
                os.close(fd)
                setattr(self, key, None)

    def _left(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise Refused('CALIBRATION_DEADLINE')
        return left

    def _wire(self, argv, signature, pending=False):
        timeout = min(3.0, self._left())
        try:
            raw = self.run(['/usr/bin/busctl', '--system', '--json=short', *argv], timeout)
        except Refused:
            raise
        except Exception:
            self._left()
            if pending and self.owner is None:
                raise NotReady('MODEM_MANAGER_NOT_READY') from None
            raise Refused('ORIGINAL_MODEM_QUERY_FAILED') from None
        if len(raw.encode('utf-8')) > 65536:
            raise Refused('MODEM_REPLY_TOO_LARGE')
        try:
            reply = json.loads(raw)
        except (ValueError, TypeError):
            raise Refused('MODEM_REPLY_NOT_JSON') from None
        if not isinstance(reply, dict) or reply.get('type') != signature or 'data' not in reply:
            raise Refused('MODEM_REPLY_SIGNATURE_MISMATCH')
        return reply['data']

    def _method(self, method, value, signature, pending=False):
        data = self._wire(['call', *DBUS, method, 's', value], signature, pending)
        if not isinstance(data, list) or len(data) != 1:
            raise Refused('MODEM_METHOD_REPLY_SHAPE')
        result = data[0]
        if signature == 's' and not isinstance(result, str):
            raise Refused('MODEM_METHOD_NOT_STRING')
        if signature == 'u' and (type(result) is not int or not 0 <= result <= 0xffffffff):
            raise Refused('MODEM_METHOD_NOT_UINT')
        return result

    def _property(self, path, interface, name, signature):
        data = self._wire(['get-property', self.owner, path, interface, name], signature)
        if signature == 's' and not isinstance(data, str):
            raise Refused('MODEM_PROPERTY_NOT_STRING')
        return data

    def _birth(self):
        try:
            text = Path(f'/proc/{self.pid}/stat').read_text()
            if int(text.split(' ', 1)[0]) != self.pid:
                raise ValueError()
            return int(text.rsplit(')', 1)[1].split()[19])
        except (OSError, ValueError, IndexError, UnicodeError):
            raise Refused('MODEM_PROCESS_IDENTITY_UNAVAILABLE') from None

    def _live(self):
        self._left()
        poller = select.poll()
        poller.register(self.pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
        if poller.poll(0):
            raise Refused('ORIGINAL_MODEM_PROCESS_TERMINAL')
        if self._birth() != self.birth:
            raise Refused('MODEM_PROCESS_BIRTH_CHANGED')

    def _same_owner(self):
        self._live()
        if self._method('GetNameOwner', MANAGER, 's') != self.owner:
            raise Refused('MODEM_UNIQUE_OWNER_CHANGED')
        self._live()

    def _bind_owner(self):
        owner = self._method('GetNameOwner', MANAGER, 's', pending=True)
        if not re.fullmatch(r':[0-9]+\.[0-9]+', owner):
            raise Refused('INVALID_MODEM_UNIQUE_OWNER')
        # Once a unique name has been seen, this invocation can never rebind it.
        self.owner = owner
        if self._method('GetConnectionUnixUser', owner, 'u') != 0:
            raise Refused('MODEM_OWNER_NOT_ROOT')
        self.pid = self._method('GetConnectionUnixProcessID', owner, 'u')
        if not 0 < self.pid <= 0x7fffffff:
            raise Refused('INVALID_MODEM_OWNER_PID')
        self.birth = self._birth()
        try:
            self.pidfd = os.pidfd_open(self.pid, 0)
        except (OSError, OverflowError):
            raise Refused('MODEM_PIDFD_UNAVAILABLE') from None
        self._same_owner()
        if self._method('GetConnectionUnixProcessID', owner, 'u') != self.pid:
            raise Refused('MODEM_CONNECTION_PROCESS_CHANGED')

    def _same_device(self):
        try:
            held = os.fstat(self.device_fd)
            named = USB.lstat()
        except OSError:
            raise Refused('ORIGINAL_MODEM_USB_DISAPPEARED') from None
        if (not stat.S_ISDIR(named.st_mode)
                or (held.st_dev, held.st_ino) != self.device_identity
                or (named.st_dev, named.st_ino) != self.device_identity):
            raise Refused('ORIGINAL_MODEM_USB_INODE_CHANGED')

    def _bind_device(self):
        try:
            if USB.resolve(strict=True) != USB:
                raise Refused('MODEM_USB_ALIAS')
            self.device_fd = os.open(USB, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            raise NotReady('MODEM_USB_NOT_READY') from None
        except OSError:
            raise Refused('MODEM_USB_OPEN_FAILED') from None
        held = os.fstat(self.device_fd)
        self.device_identity = (held.st_dev, held.st_ino)
        self._same_device()
        try:
            for name, expected in [('idVendor', '2c7c'), ('idProduct', '0125'), ('product', 'EG25-GC')]:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.device_fd)
                with os.fdopen(fd, 'rb') as stream:
                    raw = stream.read(257)
                if len(raw) > 256 or raw.decode('ascii').strip() != expected:
                    raise Refused('MODEM_USB_PHYSICAL_IDENTITY_MISMATCH')
        except (OSError, UnicodeError):
            raise Refused('MODEM_USB_PHYSICAL_IDENTITY_UNAVAILABLE') from None
        self._same_device()

    def _bind_path(self):
        data = self._wire(['call', self.owner, MODEMS,
                           'org.freedesktop.DBus.Introspectable', 'Introspect'], 's')
        if (not isinstance(data, list) or len(data) != 1
                or not isinstance(data[0], str) or '<!ENTITY' in data[0]):
            raise Refused('MODEM_INTROSPECTION_REPLY_SHAPE')
        try:
            root = ET.fromstring(data[0])
        except ET.ParseError:
            raise Refused('MODEM_INTROSPECTION_NOT_XML') from None
        nodes = root.findall('node')
        if root.tag != 'node' or len(nodes) > 32:
            raise Refused('MODEM_INTROSPECTION_ROSTER_INVALID')
        names = [node.get('name', '') for node in nodes]
        if len(set(names)) != len(names) or any(not re.fullmatch(r'[0-9]+', n) for n in names):
            raise Refused('MODEM_OBJECT_PATH_INVALID')
        matches = []
        for name in names:
            path = MODEMS + '/' + name
            if self._property(path, MANAGER + '.Modem', 'Device', 's') == str(USB):
                matches.append(path)
        if len(matches) > 1:
            raise Refused('PHYSICAL_MODEM_OBJECT_AMBIGUOUS')
        if not matches:
            raise NotReady('PHYSICAL_MODEM_OBJECT_NOT_READY')
        self.path = matches[0]

    def require_no_calls(self):
        self._left()
        if self.owner is None:
            self._bind_owner()
        self._same_owner()
        if self.device_fd is None:
            self._bind_device()
        self._same_device()
        if self.path is None:
            self._bind_path()
        self._same_owner()
        if self._property(self.path, MANAGER + '.Modem', 'Device', 's') != str(USB):
            raise Refused('BOUND_MODEM_DEVICE_CHANGED')
        calls = self._property(self.path, MANAGER + '.Modem.Voice', 'Calls', 'ao')
        if not isinstance(calls, list) or calls:
            raise Refused('MODEM_CALLS_NOT_EMPTY')
        self._same_owner()
        self._same_device()

    def comparison(self):
        return {'unique_owner': self.owner, 'pid': self.pid, 'birth_ticks': self.birth,
                'modem_path': self.path, 'usb_device_inode': self.device_identity,
                'original_pidfd_held': self.pidfd is not None,
                'original_usb_fd_held': self.device_fd is not None}
