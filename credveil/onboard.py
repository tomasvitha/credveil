"""`credveil onboard`: the one way to add devices. The operator runs it in their own terminal.

The agent fills in what is not secret; the operator confirms host keys and types the password.
It refuses to run without a terminal, so an agent's shell cannot answer the questions. Nothing is
written before every answer is in; existing aliases and credential files are never overwritten.
"""
import getpass
import json
import os
import re
import sys
import tomllib

from . import config, connectors, packs

ALIAS_RE = re.compile(r'[A-Za-z0-9_-]+')
HOST_RE = re.compile(r'[A-Za-z0-9.:_-]+')


class Console:
    """Terminal I/O, swapped in tests."""

    def require_terminal(self):
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise config.UsageError('onboard needs a terminal: the operator runs it (on Windows in '
                                    'PowerShell; a Git Bash window does not count as one)')

    def say(self, text=''):
        print(text, flush=True)

    def ask(self, text):
        return input(text).strip()

    def secret(self, text):
        return getpass.getpass(text)


def parse_devices(specs):
    out = {}
    for s in specs:
        alias, sep, host = s.partition('=')
        if not sep or not ALIAS_RE.fullmatch(alias) or not HOST_RE.fullmatch(host) or host.startswith('-'):
            raise config.UsageError(f'bad device {s!r}: use alias=address (letters, digits, - and _ in the alias)')
        if alias in out:
            raise config.UsageError(f'alias {alias!r} given twice')
        out[alias] = host
    return out


def block(alias, fields):
    # a JSON string is also a valid TOML basic string
    lines = [f'{k} = {json.dumps(v)}' for k, v in fields.items()]
    return f'[device.{alias}]\n' + '\n'.join(lines) + '\n'


def _read(path):
    try:
        with open(path, encoding='utf-8') as fh:
            return fh.read()
    except FileNotFoundError:
        return ''


def _line_end(text):
    return text if not text or text.endswith('\n') else text + '\n'


def _replace(path, text):
    tmp = path + '.new'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(text)
    os.replace(tmp, path)


def _write_secret(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8', newline='') as fh:
        fh.write(value)


def run(specs, vendor=None, user=None, port=22, key_file=None, creds=None, console=None):
    con = console or Console()
    con.require_terminal()
    home = config.home()
    inv = config.load(home, required=False)

    con.say('1/4 Devices')
    devices = parse_devices(specs or con.ask('  alias=address (space between several): ').split())
    if not devices:
        raise config.UsageError('no devices given')
    taken = sorted(set(devices) & set(inv.devices if inv else {}))
    if taken:
        raise config.UsageError(f'already in the inventory: {", ".join(taken)} (edit inventory.toml by hand)')
    vendor = vendor or con.ask('  vendor (see `credveil vendors`): ')
    packs.get(vendor)
    user = user or con.ask('  user: ')
    if not user:
        raise config.UsageError('no user given')
    for alias, host in devices.items():
        con.say(f'  {alias}  {host}  {vendor}  {user}')

    con.say('2/4 Host keys: compare each with a source other than this network path')
    ssh = connectors.get('ssh')
    pins = {}
    for alias, host in devices.items():
        scan = ssh.scan({'alias': alias, 'host': host, 'port': port})
        if not scan.fingerprints:
            con.say(f'  {alias}: no answer from {host}, skipped')
            continue
        if scan.pinned_in_inventory and len(scan.fingerprints) != 1:
            con.say(f'  {alias}: {len(scan.fingerprints)} fingerprints, pin it by hand; skipped')
            continue
        for fp in scan.fingerprints:
            con.say(f'  {alias}: {fp}')
        if con.ask('  matches? [y/N] ').lower() in ('y', 'yes'):
            pins[alias] = scan
        else:
            con.say(f'  {alias}: skipped')
    if not pins:
        raise config.UsageError('no device confirmed, nothing written')

    con.say('3/4 Credential')
    fields, pw, pw_path = {}, None, None
    if key_file:
        path = os.path.abspath(os.path.expanduser(key_file))
        if not os.path.isfile(path):
            raise config.UsageError(f'no key file at {path}')
        fields['key_file'] = path
        con.say('  SSH key, no password needed')
    else:
        name = creds or next(iter(pins))
        if not ALIAS_RE.fullmatch(name):
            raise config.UsageError(f'bad credential name {name!r}')
        fields['password_file'] = f'creds/{name}.pw'
        pw_path = os.path.join(home, 'creds', f'{name}.pw')
        if os.path.exists(pw_path):
            con.say(f'  using the stored creds/{name}.pw')
        else:
            pw = con.secret('  password (one for all devices above, not shown): ')
            if not pw or pw != pw.strip():
                raise config.UsageError('empty password, or one with spaces around it; nothing written')

    inv_path = os.path.join(home, 'inventory.toml')
    text = _read(inv_path)
    for alias, scan in pins.items():
        d = {'host': devices[alias], 'vendor': vendor, 'user': user, **fields}
        if port != 22:
            d['port'] = port
        if scan.pinned_in_inventory:
            d['hostkey'] = scan.fingerprints[0]
        text = _line_end(text) + ('\n' if text else '') + block(alias, d)
    tomllib.loads(text)                               # a broken result raises before any write

    os.makedirs(os.path.join(home, 'creds'), mode=0o700, exist_ok=True)
    if pw:
        _write_secret(pw_path, pw)
    keys = ''.join(s.known_hosts for s in pins.values())
    if keys:
        kh = os.path.join(home, 'known_hosts')
        _replace(kh, _line_end(_read(kh)) + keys)
    _replace(inv_path, text)

    con.say('4/4 Done: ' + ', '.join(pins))
    con.say('Tell the agent it can connect.')
    return 0
