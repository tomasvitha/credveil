"""The session switch and `credveil onboard`. No network, no terminal, no real credentials.

Run from the repo root: python -m unittest discover tests
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from credveil import cli, config, connectors, onboard, switch  # noqa: E402

HOOK = os.path.join(ROOT, 'hooks', 'claude_code.py')
PW = 'Fake-Passw0rd-xyz'
SID = '00000000-1111-2222-3333-444444444444'
INVENTORY = ('[device.fw1]\nhost = "192.0.2.14"\nvendor = "fortios"\nuser = "ro"\n'
             'password_file = "creds/fw1.pw"\nhostkey = "SHA256:old"\n')


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.realpath(self.tmp.name)
        self.old = os.environ.get('CREDVEIL_HOME')
        os.environ['CREDVEIL_HOME'] = self.home

    def tearDown(self):
        os.environ.pop('CREDVEIL_HOME', None)
        if self.old is not None:
            os.environ['CREDVEIL_HOME'] = self.old
        self.tmp.cleanup()

    def path(self, *parts):
        return os.path.join(self.home, *parts)

    def write_inventory(self):
        os.makedirs(self.path('creds'))
        with open(self.path('creds', 'fw1.pw'), 'w') as fh:
            fh.write(PW)
        with open(self.path('inventory.toml'), 'w') as fh:
            fh.write(INVENTORY)

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()


class Switch(Base):
    def setUp(self):
        super().setUp()
        self.write_inventory()

    def raw(self, args, payload):
        return subprocess.run([sys.executable, '-I', HOOK] + args, input=json.dumps(dict(payload, session_id=SID)),
                              capture_output=True, text=True, timeout=30)

    def hook(self, args, payload):
        p = self.raw(args, payload)
        return p.returncode, p.stdout

    def state(self):
        return switch.get(SID)

    def forget(self):
        if os.path.exists(self.path('state', SID)):
            os.remove(self.path('state', SID))

    def rewritten(self, tool, cmd):
        """The command the pre hook hands back, or None when it leaves the call alone."""
        out = self.hook(['pre'], {'tool_name': tool, 'tool_input': {'command': cmd, 'description': 'd'}})[1]
        if not out.strip():
            return None
        ti = json.loads(out)['hookSpecificOutput']['updatedInput']
        self.assertEqual(ti['description'], 'd')
        return ti['command']

    def bash(self, cmd):
        return self.hook(['pre'], {'tool_name': 'Bash', 'tool_input': {'command': cmd}})[0]

    def ssh(self):
        return self.bash('ssh ro@192.0.2.14')

    def use(self):
        """The session's first use of credveil, as the pre hook sees it."""
        return self.bash('python3 ~/.claude/skills/credveil/scripts/credveil.py status --session ' + SID)

    def typed(self, args, name='credveil', kind='slash_command'):
        return self.hook(['prompt'], {'expansion_type': kind, 'command_name': name, 'command_args': args})[0]

    def net(self):
        resp = {'stdout': 'login ' + PW, 'stderr': ''}
        return self.hook(['post'], {'tool_name': 'Bash', 'tool_input': {}, 'tool_response': resp})[1]

    def test_first_use_of_credveil_turns_the_session_on(self):
        self.assertEqual((self.bash('ls'), self.net(), self.state()), (0, '', None))    # never used: out of the way
        self.assertEqual(self.use(), 0)
        self.assertEqual(self.ssh(), 2)
        self.assertNotIn(PW, self.net())

    def test_what_counts_as_use(self):
        for payload in ({'tool_name': 'Skill', 'tool_input': {'skill': 'credveil', 'args': 'status'}},
                        {'tool_name': 'Skill', 'tool_input': {'skill': 'plugin:credveil'}},
                        {'tool_name': 'Bash', 'tool_input': {'command': 'credveil run fw1 -c "get system status"'}},
                        {'tool_name': 'Bash', 'tool_input': {
                            'command': 'N="/home/u/.claude/skills/credveil/scripts/credveil.py"; python3 "$N" status'}},
                        {'tool_name': 'PowerShell', 'tool_input': {
                            'command': 'python "C:\\x\\credveil\\scripts\\credveil.py" mask a.conf'}}):
            with self.subTest(payload):
                os.path.exists(self.path('state', SID)) and os.remove(self.path('state', SID))
                self.hook(['pre'], payload)
                self.assertEqual(self.ssh(), 2)
        for payload in ({'tool_name': 'Skill', 'tool_input': {'skill': 'other'}},
                        {'tool_name': 'Bash', 'tool_input': {'command': 'git add scripts/credveil.py'}},
                        {'tool_name': 'Bash', 'tool_input': {
                            'command': 'git commit -m "credveil run and python3 scripts/credveil.py status fixed"'}},
                        {'tool_name': 'Bash', 'tool_input': {'command': 'cd credveil && git status'}},
                        {'tool_name': 'Bash', 'tool_input': {       # the path only travels in a prompt
                            'command': 'N=$HOME/.claude/skills/credveil/scripts/credveil.py; python3 - <<EOF\n'
                                       'print(1)\nEOF\nclaude -p "then run python3 $N status"'}},
                        {'tool_name': 'Read', 'tool_input': {'file_path': '/x/credveil.py status'}}):
            with self.subTest(payload):
                os.path.exists(self.path('state', SID)) and os.remove(self.path('state', SID))
                self.hook(['pre'], payload)
                self.assertIsNone(self.state())

    def test_failing_command_comes_back_as_output_while_on(self):
        self.assertIsNone(self.rewritten('Bash', 'false'))              # never used credveil: untouched
        self.use()
        self.assertIsNone(self.rewritten('PowerShell', 'exit 3'))
        for cmd, tail in (("sh -c 'echo out; echo err >&2; exit 3'", 'out\nerr\n[credveil: exit code 3]\n'),
                          ('echo fine', 'fine\n[credveil: exit code 0]\n'),
                          ('echo a; false', 'a\n[credveil: exit code 1]\n'),
                          ("cat <<'EOF'\nbody\nEOF", 'body\n[credveil: exit code 0]\n'),
                          ('false  # a comment', '[credveil: exit code 1]\n')):
            with self.subTest(cmd):
                new = self.rewritten('Bash', cmd)
                self.assertTrue(new.startswith(cmd))
                self.assertIsNone(self.rewritten('Bash', new))           # a second hook does not stack it
                p = subprocess.run([shutil.which('bash'), '-c', new], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, timeout=30)
                self.assertEqual((p.returncode, p.stdout), (0, tail))
        self.typed('off')
        self.assertIsNone(self.rewritten('Bash', 'false'))

    def test_typed_command_is_a_first_use_too(self):
        for args in ('status', 'check ospf on fw1'):
            with self.subTest(args):
                os.path.exists(self.path('state', SID)) and os.remove(self.path('state', SID))
                self.typed(args)
                self.assertEqual(self.ssh(), 2)
        self.typed('off')
        self.typed('status')                            # no way back on but `/credveil on`
        self.assertEqual(self.ssh(), 0)

    def test_typed_off_and_on(self):
        self.use()
        self.typed('off')
        self.assertEqual((self.ssh(), self.use(), self.ssh(), self.net()), (0, 0, 0, ''))   # use does not undo off
        self.typed(' ON ')
        self.assertEqual(self.ssh(), 2)
        self.assertNotIn(PW, self.net())
        self.typed('off')
        self.typed('')
        self.assertEqual(self.ssh(), 2)

    def test_off_keeps_credential_files_and_configuration_protected(self):
        self.typed('off')
        for tool, ti in (('Bash', {'command': f'cat {self.home}/creds/fw1.pw'}),
                         ('Read', {'file_path': self.path('creds', 'fw1.pw')}),
                         ('Write', {'file_path': self.path('state', SID)}),
                         ('Bash', {'command': f'echo off > {self.home}/state/{SID}'})):
            self.assertEqual(self.hook(['pre'], {'tool_name': tool, 'tool_input': ti})[0], 2, ti)

    def test_agent_cannot_flip_the_state_while_on(self):
        self.use()
        for tool, ti in (('Write', {'file_path': self.path('state', SID)}),
                         ('Bash', {'command': f'echo off > {self.home}/state/{SID}'}),
                         ('Bash', {'command': f'rm {self.home}/state/{SID}'})):
            self.assertEqual(self.hook(['pre'], {'tool_name': tool, 'tool_input': ti})[0], 2, ti)
        for word in ('off', 'on'):                      # the switch has no CLI
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                cli.main([word, '--session', SID])

    def test_only_the_typed_credveil_command_switches(self):
        self.use()
        self.typed('off', name='other')
        self.typed('off', kind='mcp_prompt')
        self.typed('off please')
        self.assertEqual(self.ssh(), 2)
        self.typed('off', name='plugin:credveil')
        self.assertEqual(self.ssh(), 0)

    def test_broken_state_counts_as_never_switched(self):
        os.makedirs(self.path('state'))
        with open(self.path('state', SID), 'wb') as fh:
            fh.write(b'\xff\xfe')
        self.assertIsNone(self.state())
        self.use()
        self.assertEqual(self.ssh(), 2)

    def test_a_direct_device_connection_turns_the_session_on(self):
        for tool, cmd in (('Bash', 'ssh ro@192.0.2.14'), ('Bash', 'for h in 192.0.2.14; do ssh ro@$h; done'),
                          ('PowerShell', 'plink -batch 192.0.2.14 x')):
            with self.subTest(cmd):
                self.forget()
                p = self.raw(['pre'], {'tool_name': tool, 'tool_input': {'command': cmd}})
                self.assertEqual((p.returncode, self.state()), (2, 'on'))
                self.assertIn('now on for this session', p.stderr)
        for cmd in ('ssh other.example.org', 'ping 192.0.2.14', 'git commit -m "ssh 192.0.2.14"'):
            self.forget()
            self.assertEqual((self.bash(cmd), self.state()), (0, None), cmd)
        self.forget()                                   # a block of the home scope is no reason to turn on
        self.assertEqual((self.bash(f'cat {self.home}/creds/fw1.pw'), self.state()), (2, None))

    EXPORTS = {
        'fortios': '#config-version=FGT60F-7.4.4-FW-build2662\nconfig system admin\n    edit "a"\n        set password PlantedPw1\n',
        'ios': 'sw1#show running-config\nBuilding configuration...\n\nCurrent configuration : 99 bytes\n!\nenable password PlantedPw1\n',
        'nxos': '\n!Command: show running-config\n!Running configuration last done at: x\nradius-server key 0 PlantedPw1\n',
        'aos-cx': '!\n!Version ArubaOS-CX GL.10.13\nradius-server host 10.1.1.1 key plaintext PlantedPw1\n',
        'routeros': '# 2026-11-27 10:00:00 by RouterOS 7.16\n/ppp secret\nadd name=a password=PlantedPw1\n',
        'comware': '#\n version 7.1.070, Release 6616P01\n#\n sysname sw1\n#\nradius scheme r\n key authentication simple PlantedPw1\n',
        'aos-s': '; J9729A Configuration Editor; Created on release #WB.16.10\nradius-server host 10.1.1.1 key "PlantedPw1"\n',
        'arista': '! Command: show running-config\n! device: sw1 (DCS-7050, EOS-4.30.1F)\nradius-server key 0 PlantedPw1\n',
        'junos curly': '## Last commit: 2026-12-01 10:00:00 UTC by x\nversion 21.4R3;\nsystem { root-authentication { plain-text-password-value "PlantedPw1"; ## SECRET-DATA\n',
        'junos': 'set version 21.4R3\nset system host-name r1\nset system root-authentication plain-text-password-value "PlantedPw1" ## SECRET-DATA\n',
    }

    def seen(self, tool, resp, **ti):
        out = self.hook(['post'], {'hook_event_name': 'PostToolUse', 'tool_name': tool, 'tool_input': ti, 'tool_response': resp})[1]
        return json.loads(out)['hookSpecificOutput'] if out.strip() else None

    def test_a_raw_export_is_masked_and_turns_the_session_on(self):
        for vendor, text in self.EXPORTS.items():
            for tool, resp in (('Read', {'type': 'text', 'file': {'filePath': '/x/a.cfg', 'content': text}}),
                               ('Bash', {'stdout': text, 'stderr': ''})):
                with self.subTest(f'{vendor} {tool}'):
                    self.forget()
                    new = self.seen(tool, resp, file_path='/x/a.cfg')
                    self.assertNotIn('PlantedPw1', json.dumps(new))
                    self.assertIn('now on for this session', new['additionalContext'])
                    self.assertEqual(self.state(), 'on')
                    self.assertNotIn('additionalContext', self.seen(tool, resp, file_path='/x/a.cfg'))     # said once

    def test_what_only_resembles_an_export_leaves_the_session_alone(self):
        for text in ('# How-to\n\n```\nconfig system global\n    set hostname x\nend\n```\n', 'config system global\n    set hostname x\nend\n',
                     'Building configuration...\n[1/3] Compiling\n', 'set version 1.2\necho done\n', 'the RouterOS version is 7.16\n',
                     'notes\n' * 20 + self.EXPORTS['fortios'], 'a.cfg:1:' + self.EXPORTS['fortios']):
            with self.subTest(text[:40]):
                self.assertIsNone(self.seen('Bash', {'stdout': text, 'stderr': ''}))
                self.assertIsNone(self.state())
        fp = os.path.join(ROOT, 'tests', 'x.cfg')        # credveil's own fixtures
        self.assertIsNone(self.seen('Read', {'file': {'content': self.EXPORTS['fortios']}}, file_path=fp))
        self.assertIsNone(self.state())

    def test_a_typed_off_beats_both(self):
        self.typed('off')
        self.assertEqual(self.ssh(), 0)
        self.assertIsNone(self.seen('Bash', {'stdout': self.EXPORTS['fortios'], 'stderr': ''}))
        self.assertEqual(self.state(), 'off')

    def test_older_wiring_with_a_scope_word_still_runs(self):
        self.use()
        for scope in ('home', 'full'):
            self.assertEqual(self.hook(['pre', scope], {'tool_name': 'Bash',
                                                        'tool_input': {'command': 'ssh ro@192.0.2.14'}})[0], 2)

    def test_session_id_cannot_leave_the_state_folder(self):
        for sid in ('../x', 'a/b', '', None):
            with self.assertRaises(config.UsageError):
                switch.put(sid, switch.ON)

    def test_status_lines(self):
        first = lambda: self.cli('status', '--session', SID)[1].splitlines()[0]  # noqa: E731
        self.assertIn('NOT ON', first())                # no hook saw the command: not wired
        self.use()
        self.assertEqual(first(), 'guard: ON')
        self.typed('off')
        self.assertIn('OFF', first())

    def test_status_names_what_is_missing_and_shows_no_secret(self):
        with open(self.path('inventory.toml'), 'a') as fh:
            fh.write('\n[device.fw2]\nhost = "192.0.2.15"\nvendor = "fortios"\npassword_file = "creds/no.pw"\n'
                     '\n[device.fw3]\nhost = "192.0.2.16"\nvendor = "nonsense"\n')
        with connectors.use('ssh', SimpleNamespace(missing_pin=lambda d: [])):
            rc, out, _ = self.cli('status')
        self.assertEqual(rc, 0)
        self.assertRegex(out, r'fw1 .* ready')
        self.assertRegex(out, r'fw2 .* password_file missing on disk')
        self.assertIn('fw3', out)
        self.assertNotIn(PW, out)


class FakeConsole:
    def __init__(self, answers=(), secret=PW):
        self.answers, self.pw, self.said, self.secrets = list(answers), secret, [], 0

    def require_terminal(self):
        pass

    def say(self, text=''):
        self.said.append(text)

    def ask(self, text):
        return self.answers.pop(0)

    def secret(self, text):
        self.secrets += 1
        return self.pw


def scanner(silent=(), ppk=False):
    return SimpleNamespace(scan=lambda d: None if d['host'] in silent else ('ssh-ed25519', 'SHA256:' + d['alias']),
                           wants_ppk=lambda: ppk)


class Onboard(Base):
    TWO = ['fw1=192.0.2.14', 'fw2=192.0.2.15']

    def run_it(self, con, specs, transport=None, **kw):
        with connectors.use('ssh', transport or scanner()):
            return onboard.run(specs, console=con, **kw)

    def test_several_devices_one_password(self):
        con = FakeConsole(['y', 'y'])
        self.assertEqual(self.run_it(con, self.TWO, vendor='fortios', user='ro', creds='lab'), 0)
        inv = config.load(self.home)
        self.assertEqual(con.secrets, 1)
        for a in ('fw1', 'fw2'):
            self.assertEqual(inv.devices[a]['password_file'], 'creds/lab.pw')
            self.assertEqual(inv.devices[a]['hostkey'], 'SHA256:' + a)
        self.assertEqual(inv.known_secrets('fw2'), [PW])
        self.assertNotIn(PW, '\n'.join(con.said))
        with open(self.path('inventory.toml')) as fh:
            self.assertNotIn(PW, fh.read())
        if os.name != 'nt':
            self.assertEqual(os.stat(self.path('creds', 'lab.pw')).st_mode & 0o777, 0o600)

    def test_asks_only_for_what_is_missing(self):
        con = FakeConsole(['fw1=192.0.2.14', 'fortios', 'ro', 'y'])
        self.assertEqual(self.run_it(con, []), 0)
        self.assertEqual(con.answers, [])

    def test_key_file_must_fit_the_ssh_client(self):
        for ppk, head in ((False, b'-----BEGIN X-----'), (True, b'PuTTY-User-Key-File-3: x')):
            key = self.path('key')
            with open(key, 'wb') as fh:
                fh.write(head)
            kw = dict(vendor='fortios', user='ro', key_file=key)
            with self.assertRaises(config.UsageError):
                self.run_it(FakeConsole(['y']), ['fw1=192.0.2.14'], scanner(ppk=not ppk), **kw)
            self.assertFalse(os.path.exists(self.path('inventory.toml')))
            self.run_it(FakeConsole(['y']), ['fw1=192.0.2.14'], scanner(ppk=ppk), **kw)
            self.assertEqual(config.load(self.home).devices['fw1']['key_file'], key)
            os.remove(self.path('inventory.toml'))

    def test_credential_names_mean_the_same_on_every_file_system(self):
        self.write_inventory()
        for name in ('FW1', 'nul', 'COM1'):
            with self.assertRaises(config.UsageError):
                self.run_it(FakeConsole(['y']), ['fw9=192.0.2.19'], vendor='fortios', user='ro', creds=name)

    def test_bom_and_crlf_inventory_survives(self):
        with open(self.path('inventory.toml'), 'wb') as fh:
            fh.write(b'\xef\xbb\xbf' + INVENTORY.replace('\n', '\r\n').encode())
        self.run_it(FakeConsole(['y']), ['fw9=192.0.2.19'], vendor='fortios', user='ro')
        self.assertEqual(sorted(config.load(self.home).devices), ['fw1', 'fw9'])

    def test_unconfirmed_or_silent_device_is_left_out(self):
        con = FakeConsole(['n', 'y'])
        self.run_it(con, self.TWO + ['fw3=192.0.2.16'], scanner(silent=('192.0.2.16',)), vendor='fortios', user='ro')
        self.assertEqual(list(config.load(self.home).devices), ['fw2'])

    def test_failures_write_nothing(self):
        cases = [(FakeConsole(['']), {}), (FakeConsole(['y'], secret=''), {}), (FakeConsole(['y'], secret=' x '), {}),
                 (FakeConsole(['y']), {'key_file': '/no/such/key'}), (FakeConsole(['y']), {'creds': '../x'})]
        for con, kw in cases:
            with self.assertRaises(config.UsageError):
                self.run_it(con, ['fw1=192.0.2.14'], vendor='fortios', user='ro', **kw)
            self.assertEqual(os.listdir(self.home), [])
        with self.assertRaises(Exception):
            self.run_it(FakeConsole(['y']), ['fw1=192.0.2.14'], vendor='nonsense', user='ro')
        for bad in ('fw1', 'a b=192.0.2.1', 'x]=192.0.2.1', 'x=-oProxyCommand', 'x=1"\ny'):
            with self.assertRaises(config.UsageError):
                self.run_it(FakeConsole(), [bad], vendor='fortios', user='ro')

    def test_existing_alias_refused_existing_credential_reused(self):
        self.write_inventory()
        with self.assertRaises(config.UsageError):
            self.run_it(FakeConsole(['y']), ['fw1=192.0.2.99'], vendor='fortios', user='ro')
        con = FakeConsole(['y'])
        self.run_it(con, ['fw9=192.0.2.19'], vendor='fortios', user='ro', creds='fw1', port=2222)
        inv = config.load(self.home)
        self.assertEqual(con.secrets, 0)
        self.assertEqual((inv.devices['fw9']['port'], inv.devices['fw1']['hostkey']), (2222, 'SHA256:old'))
        with open(self.path('inventory.toml')) as fh:
            self.assertTrue(fh.read().startswith(INVENTORY))

    def test_odd_user_names_stay_valid_toml(self):
        self.run_it(FakeConsole(['y']), ['fw1=192.0.2.14'], vendor='fortios', user='DOM\\a "b" \U0001F600')
        self.assertEqual(config.load(self.home).devices['fw1']['user'], 'DOM\\a "b" \U0001F600')

    def test_refuses_without_a_terminal(self):
        p = subprocess.run([sys.executable, os.path.join(ROOT, 'scripts', 'credveil.py'), 'onboard', 'fw1=192.0.2.14',
                            '--vendor', 'fortios', '--user', 'ro'], input='y\n', capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 92)
        self.assertIn('needs a terminal', p.stderr)
        self.assertEqual(os.listdir(self.home), [])


if __name__ == '__main__':
    unittest.main()
