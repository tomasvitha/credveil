"""SSH: one non-interactive exec carrying all commands. plink on Windows, OpenSSH elsewhere.

Both take the same inventory and behave the same: one SHA256 pin per device, password-only login
when the device has a password and no key, the same errors.
"""
import base64
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from types import SimpleNamespace

from .. import config
from . import Result, TransportError, decode, register

WINDOWS = os.name == 'nt'
NO_MATCH = 'SHA256:' + 'A' * 43           # a pin no real key has

# ssh runs a ProxyJump as a second ssh with the same environment; its prompt names the jump host
# (`user@jump's password:`, `(user@jump) Password:`), which must not get the device's password.
ASKPASS = '''#!/bin/sh
case "$1" in
    *"@credveil-pinned'"*|*"@credveil-pinned)"*|*"@$CREDVEIL_HOST'"*|*"@$CREDVEIL_HOST)"*) ;;
    *@*) exit 1 ;;
esac
exec cat "$CREDVEIL_PWFILE"
'''


def _which(*names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    raise TransportError(f'{names[0]} not found on PATH')


def _uses_plink(d):
    return WINDOWS or d.get('ssh_client') == 'plink'


def _shared_known_hosts():
    return os.path.join(config.home(), 'known_hosts')


def argv(d, cmdfile, tmp):
    """argv and env for one exec that reads its commands from cmdfile."""
    port, host, user = str(d.get('port', 22)), d['host'], d.get('user')
    target = f'{user}@{host}' if user else host
    pw = d.get('password_file')
    if _uses_plink(d):
        if not d.get('hostkey'):
            raise config.UsageError(f'device {d["alias"]!r}: no hostkey pin (run: credveil hostkey {d["alias"]})')
        a = [_which('plink', 'plink.exe'), '-ssh', '-batch', '-P', port, '-hostkey', d['hostkey'], '-m', cmdfile]
        if pw:
            a += ['-pwfile', pw]
            if not d.get('key_file'):
                a.append('-noagent')
        if d.get('key_file'):
            a += ['-i', d['key_file']]
        return a + [target], None
    if d.get('hostkey'):
        kh = _pinned_known_hosts(d, tmp)
    elif os.path.isfile(_shared_known_hosts()):
        kh = _shared_known_hosts()            # inventories from before the pin
    else:
        raise config.UsageError(f'device {d["alias"]!r}: no hostkey pin (run: credveil hostkey {d["alias"]})')
    a = [_which('ssh'), '-T', '-p', port, '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={kh}',
         '-o', 'BatchMode=no' if pw else 'BatchMode=yes', '-o', 'NumberOfPasswordPrompts=1',
         # the user's ssh_config still applies, but must not leave a logged-in connection behind for
         # others to use, nor hand the agent to the device
         '-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'ForwardAgent=no', '-o', 'PermitLocalCommand=no']
    if d.get('hostkey'):
        a += ['-o', 'HostKeyAlias=credveil-pinned', '-o', 'GlobalKnownHostsFile=/dev/null']
    if pw and not d.get('key_file'):
        a += ['-o', 'PubkeyAuthentication=no']
    if d.get('key_file'):
        a += ['-i', d['key_file']]
    env = None
    if pw:
        helper = os.path.join(tmp, 'askpass.sh')
        with open(helper, 'w') as fh:
            fh.write(ASKPASS)
        os.chmod(helper, 0o700)
        env = dict(os.environ, SSH_ASKPASS=helper, SSH_ASKPASS_REQUIRE='force', CREDVEIL_PWFILE=pw,
                   CREDVEIL_HOST=host.lower(),      # ssh prints it so
                   DISPLAY=os.environ.get('DISPLAY', 'credveil:0'))
    # OpenSSH sends the remote command as one string; verified line by line on FortiOS only.
    with open(cmdfile, encoding='utf-8') as fh:
        return a + [target, fh.read()], env


def run(d, cmds, timeout):
    with tempfile.TemporaryDirectory(prefix='credveil-') as tmp:
        cmdfile = os.path.join(tmp, 'cmds.txt')
        with open(cmdfile, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write('\n'.join(cmds) + '\n')
        a, env = argv(d, cmdfile, tmp)
        try:
            p = subprocess.run(a, stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=timeout)
        except subprocess.TimeoutExpired as e:
            return Result(decode(e.stdout), decode(e.stderr) + f'\ncredveil: timeout after {timeout}s', 93)
    return Result(decode(p.stdout), decode(p.stderr), p.returncode)


def _quiet(a, **kw):
    """stdout and stderr of a scan helper; a timeout counts as no answer."""
    try:
        p = subprocess.run(a, capture_output=True, timeout=30, **kw)
        return decode(p.stdout), decode(p.stderr)
    except subprocess.TimeoutExpired:
        return '', ''


def _fingerprint(blob):
    return 'SHA256:' + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip('=')


def _keys(text):
    """(type, blob) of each key in known_hosts-style text."""
    out = []
    for line in text.splitlines():
        f = line.split()
        if len(f) < 3 or f[0].startswith(('#', '@')):
            continue
        try:
            _fingerprint(f[2])
        except ValueError:
            continue
        out.append((f[1], f[2]))
    return out


def _keyscan(d):
    """The device's keys in the order plink and ssh prefer them. One connection per type, made only
    when needed: sshd penalises a source that keeps connecting without logging in."""
    for kind in ('ed25519', 'ecdsa', 'rsa'):
        out, _ = _quiet([_which('ssh-keyscan'), '-T', '8', '-t', kind, '-p', str(d.get('port', 22)), d['host']],
                        stdin=subprocess.DEVNULL)
        yield from _keys(out)


def scan(d):
    """(key type, SHA256 fingerprint) of the host key this client would negotiate, or None.

    Never logs in: plink gets a pin nothing can match, ssh-keyscan has no login."""
    if _uses_plink(d):
        out, err = _quiet([_which('plink', 'plink.exe'), '-ssh', '-batch', '-v', '-noagent', '-P',
                           str(d.get('port', 22)), '-hostkey', NO_MATCH, f'credveil-probe@{d["host"]}', 'exit'],
                          stdin=subprocess.DEVNULL)
        m = re.search(r'(\S+) \d+ (SHA256:[A-Za-z0-9+/]{43})', out + err)
        return (m[1], m[2]) if m else None
    key = next(_keyscan(d), None)
    return (key[0], _fingerprint(key[1])) if key else None


def _pinned_known_hosts(d, tmp):
    """A known_hosts holding just the key that matches the inventory pin (OpenSSH pins keys, not
    fingerprints). The pin decides which key is right; $CREDVEIL_HOME/host_keys caches the key, so
    the device is scanned once, not on every run."""
    cache = os.path.join(config.home(), 'host_keys')
    try:
        with open(cache, encoding='utf-8') as fh:
            cached = _keys(fh.read())
    except OSError:
        cached = []
    for known, keys in ((True, cached), (False, _keyscan(d))):
        for kind, blob in keys:
            if _fingerprint(blob) != d['hostkey']:
                continue
            if not known:
                try:
                    with open(cache, 'a', encoding='utf-8', newline='\n') as fh:
                        fh.write(f'{d["host"]} {kind} {blob}\n')
                except OSError:
                    pass                              # only a cache
            path = os.path.join(tmp, 'known_hosts')
            with open(path, 'w', newline='\n') as fh:
                fh.write(f'credveil-pinned {kind} {blob}\n')
            return path
    raise TransportError(f'{d["alias"]}: no answer, or its host key is not the pinned {d["hostkey"]}')


def missing_pin(d):
    """What the host-key check still needs, as a list for `credveil status`."""
    if d.get('hostkey') or (not _uses_plink(d) and os.path.isfile(_shared_known_hosts())):
        return []
    return ['no hostkey pin']


def wants_ppk():
    return _uses_plink({})


register('ssh', SimpleNamespace(run=run, scan=scan, missing_pin=missing_pin, wants_ppk=wants_ppk))
