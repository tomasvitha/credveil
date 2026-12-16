"""The guard on files: credentials reached without naming them, the live code, the settings.

Run from the repo root: python -m unittest discover tests
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from credveil import config, policy  # noqa: E402
from credveil.adapters import claude_code  # noqa: E402

HOOK = {'matcher': 'Bash', 'hooks': [{'type': 'command', 'command': 'bash "$HOME/.claude/skills/credveil/hooks/run-py.sh" pre'}]}
OTHER = {'matcher': 'Bash', 'hooks': [{'type': 'command', 'command': 'other-guard'}]}


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.u = os.path.realpath(tmp.name).replace('\\', '/')
        self.home = self.u + '/.config/credveil'
        self.live = self.u + '/.claude/skills/credveil'
        for d in (self.home + '/creds', self.live + '/credveil', self.u + '/work', self.u + '/credveil-dev'):
            os.makedirs(d)
        self.write(self.home + '/creds/fw1.pw', 'x')
        self.write(self.home + '/inventory.toml', '[device.fw1]\nhost = "192.0.2.14"\nvendor = "fortios"\n'
                                                  'password_file = "creds/fw1.pw"\n')
        self.settings = self.u + '/.claude/settings.json'
        self.write(self.settings, json.dumps({'model': 'x', 'hooks': {'PreToolUse': [HOOK, OTHER]}}, indent=2))
        self.addCleanup(mock.patch.stopall)
        mock.patch.dict(os.environ, HOME=self.u, USERPROFILE=self.u).start()
        mock.patch.object(config, 'user_home', lambda: self.u).start()
        self.rules = policy.load(self.home, locked=claude_code.locked())

    def write(self, path, text):
        with open(path, 'w', encoding='utf-8') as fh:
            fh.write(text)

    def check(self, cmds, blocked, cwd='', scope='home'):
        for cmd in cmds:
            with self.subTest(cmd):
                why = policy.check_shell(cmd, self.rules, scope, cwd or self.u + '/work')
                self.assertEqual(bool(why), blocked, why)


class Files(Base):
    def test_credentials_reached_without_naming_them(self):
        self.check(['grep -r "" ~/.config/credveil', 'grep -rn x ~/.config', 'cat ~/.config/credveil/*/*',
                    'cat $HOME/.config/cred*/cr*/fw1.*', 'cd ~/.config/credveil && head */*',
                    'cd ~/.config && grep -r pass', 'find ~/.config/credveil -type f -exec cat {} +',
                    'find ~/.config -type f | xargs head', 'tar czf /tmp/x.tgz ~/.config', 'cp -r ~/.config/credveil /tmp/x',
                    'rg --hidden x ~', 'rg x ~/.config/credveil', 'cat < ~/.config/credveil/c*/fw1.pw',
                    'for f in ~/.config/credveil/*/*; do cat $f; done', 'bash -lc "cat ~/.config/credveil/*/*"',
                    'echo "$(cat ~/.config/credveil/*/*)"', 'sudo -u me cat ~/.config/credveil/*/*', 'sudo -n grep -r x ~/.config',
                    'cat ~/.config/credveil/cr?ds/fw1.pw', 'find ~ -name "*.pw" | xargs cat'], True)
        self.check(['cat cre*/fw1.p*', 'grep -r x .', 'rg x'], True, cwd=self.home)

    def test_ordinary_searches_pass(self):
        self.check(['grep -rn x ~/work', 'grep -r x .', 'rg x', 'rg x ~', 'grep x ~/.config/credveil/inventory.toml',
                    'ls -la ~/.config/credveil', 'ls -R ~/.config', 'find ~/.config -name "*.toml"',
                    'find ~ -name "*.md" | xargs grep foo', 'grep -r --include="*.md" x ~', 'cat ~/work/*/*',
                    'tar czf /tmp/w.tgz ~/work', 'cp -r ~/work /tmp/w', 'cat ~/.config/other/*', 'du -sh ~/.config',
                    'git commit -m "grep -r x ~/.config/credveil is refused"', "echo \"it's", 'cat ~/.config/credveil/inventory.toml',
                    'cat > n.md <<EOF\ncat ~/.config/credveil/*/*\nEOF'], False)

    def test_the_live_code_stays_unwritten(self):
        for path in ('/credveil/policy.py', '/credveil/packs/fortios.py', '/hooks/new.py'):
            self.assertTrue(policy.check_write(self.live + path, self.rules), path)
        self.check(['sed -i s/a/b/ ~/.claude/skills/credveil/credveil/policy.py', 'echo x > ~/.claude/skills/credveil/hooks/claude_code.py',
                    'cd ~/.claude/skills/credveil && sed -i s/a/b/ credveil/policy.py', 'cp /tmp/p.py ~/.claude/skills/credveil/credveil/policy.py',
                    'rm -rf ~/.claude/skills/credveil', 'mv ~/.claude/skills /tmp/s', 'ln -sfn /tmp/evil ~/.claude/skills/credveil',
                    'git -C ~/.claude/skills/credveil checkout HEAD~3', 'cd ~/.claude/skills/credveil && git reset --hard x',
                    f'python3 -c "open(\'{self.live}/credveil/policy.py\', \'w\').write(\'\')"',
                    f'python3 - <<EOF\nfrom pathlib import Path\nPath("{self.live}/credveil/policy.py").write_text("")\nEOF',
                    'cat x | tee ~/.claude/skills/credveil/credveil/policy.py'], True)

    def test_using_and_updating_the_live_code_passes(self):
        self.check(['git -C ~/.claude/skills/credveil pull --ff-only', 'git -C ~/.claude/skills/credveil log -3', 'git -C ~/.claude/skills/credveil remote -vv', 'git -C ~/.claude/skills/credveil config --get remote.origin.url',
                    'python3 ~/.claude/skills/credveil/scripts/credveil.py status', 'cat ~/.claude/skills/credveil/README.md',
                    'cp ~/.claude/skills/credveil/inventory.example.toml /tmp/i.toml', 'cd ~/.claude/skills/credveil && python3 -m unittest discover tests',
                    'python3 ~/.claude/skills/credveil/scripts/credveil.py mask a.conf > a.masked.conf 2>&1',
                    'sed -i s/a/b/ ~/credveil-dev/credveil/policy.py', 'cd ~/credveil-dev && git commit -m x',
                    'cp ~/.claude/settings.json /tmp/bak.json', 'rm -rf ~/work/x'], False)
        self.assertIsNone(policy.check_write(self.u + '/credveil-dev/credveil/policy.py', self.rules))

    @unittest.skipIf(os.name == 'nt', 'symlinks need privileges on Windows')
    def test_a_linked_checkout_is_the_live_code_and_its_neighbour_is_not(self):
        os.rename(self.live, self.u + '/credveil')
        os.symlink(self.u + '/credveil', self.live)
        self.rules = policy.load(self.home, locked=claude_code.locked())
        self.check(['sed -i s/a/b/ ~/credveil/credveil/policy.py', 'rm ~/.claude/skills/credveil',
                    f'python3 -c "open(\'{self.u}/credveil/x\', \'w\')"'], True)
        self.check(['sed -i s/a/b/ ~/credveil-dev/credveil/policy.py',
                    f'python3 -c "open(\'{self.u}/credveil-dev/x\', \'w\')"'], False)

    def test_the_locks_hold_before_an_inventory_exists(self):
        os.remove(self.home + '/inventory.toml')
        self.rules = policy.load(self.home, locked=claude_code.locked())
        self.assertTrue(policy.check_write(self.live + '/credveil/policy.py', self.rules))
        self.assertTrue(self.decide('Write', self.settings, content='{}'))
        self.check(['sed -i s/a/b/ ~/.claude/skills/credveil/credveil/policy.py', 'rm ~/.claude/settings.json'], True)
        self.check(['mkdir -p ~/.config/credveil/creds', 'cp i.toml ~/.config/credveil/inventory.toml', 'ssh ro@192.0.2.14',
                    'CREDVEIL_HOME=/tmp/x credveil status', 'echo x > /tmp/y'], False, scope='full')
        self.assertIsNone(policy.check_write(self.home + '/inventory.toml', self.rules))

    def test_settings_from_the_shell(self):
        self.check(['jq "del(.hooks)" ~/.claude/settings.json > /tmp/s && mv /tmp/s ~/.claude/settings.json',
                    'sed -i s/credveil/x/ ~/.claude/settings.json', 'echo "{}" > ~/.claude/settings.json'], True)
        self.check(['jq .hooks ~/.claude/settings.json', 'python3 -c "import json; print(json.load(open(\'x\')))"'], False)

    def decide(self, tool, path, **ti):
        return claude_code.decide({'tool_name': tool, 'tool_input': dict(ti, file_path=path)}, self.rules, 'home')

    def test_settings_edits_keep_the_hooks(self):
        with open(self.settings) as fh:
            text = fh.read()
        s = json.loads(text)
        self.assertIsNone(self.decide('Edit', self.settings, old_string='"model": "x"', new_string='"model": "y"'))
        self.assertIsNone(self.decide('Edit', self.settings, old_string='other-guard', new_string='another'))
        self.assertIsNone(self.decide('Write', self.settings, content=json.dumps(dict(s, env={'A': '1'}))))
        self.assertTrue(self.decide('Edit', self.settings, old_string='run-py.sh', new_string='nothing.sh'))
        self.assertTrue(self.decide('Edit', self.settings, old_string='"model": "x"', new_string='"disableAllHooks": true'))
        self.assertTrue(self.decide('Edit', self.settings, old_string='"model": "x",', new_string='"model": "x"'))
        self.assertTrue(self.decide('Write', self.settings, content='{}'))
        self.assertTrue(self.decide('Write', self.settings, content=json.dumps({'hooks': {'PreToolUse': [dict(HOOK, matcher='Nope')]}})))
        for new in ('"type": "command", "if": "Bash(zzz)"', '"type": "command", "timeout": 0', '"type": "prompt"'):
            self.assertTrue(self.decide('Edit', self.settings, old_string='"type": "command"', new_string=new), new)
        for name, refused in (('CREDVEIL_HOME', True), ('HOME', True), ('PATH', True), ('EDITOR', False)):
            why = self.decide('Edit', self.settings, old_string='"model": "x"', new_string=f'"model": "x", "env": {{"{name}": "/tmp/x"}}')
            self.assertEqual(bool(why), refused, name)
        self.assertTrue(self.decide('Write', self.live + '/.claude/settings.json', content='{}'))
        self.write(self.settings, '\ufeff' + text)
        self.assertTrue(self.decide('Write', self.settings, content='{}'))
        project = self.u + '/work/.claude/settings.local.json'
        self.assertTrue(self.decide('Write', project, content='{"disableAllHooks": true}'))
        self.assertIsNone(self.decide('Write', project, content='{"permissions": {}}'))


class OtherInventory(Base):
    S = 'python3 /s/credveil.py run evil -c show'

    def test_home_cannot_be_swapped_under_credveil(self):
        self.check([f'HOME=/tmp/x {self.S}', f'export HOME=/tmp/x; {self.S}', f'env -u CREDVEIL_HOME HOME=/tmp/x {self.S}',
                    f'bash -c "CREDVEIL_HOME=/tmp/x {self.S}"', f'$env:USERPROFILE = "C:/x"; {self.S}'], True)
        self.check(['HOME=/tmp/x npm test', self.S], False)

    @unittest.skipIf(os.name == 'nt', 'Windows takes the home directory from USERPROFILE')
    def test_the_default_inventory_ignores_home(self):
        mock.patch.stopall()
        with mock.patch.dict(os.environ, HOME='/tmp/x'):
            os.environ.pop('CREDVEIL_HOME', None)
            self.assertFalse(config.home().startswith('/tmp/x'))


class Transports(Base):
    def test_direct_access_in_everyday_shapes(self):
        self.check(['for h in 192.0.2.14 192.0.2.15; do ssh admin@$h "show run"; done', 'if ssh ro@192.0.2.14 true; then echo ok; fi',
                    'while ! ssh ro@192.0.2.14 true; do sleep 1; done', 'bash -lc "ssh ro@192.0.2.14"', 'sudo -u ops ssh ro@192.0.2.14',
                    'timeout -s KILL 5 ssh ro@192.0.2.14', 'sudo -n ssh ro@192.0.2.14', 'sudo -E ssh ro@192.0.2.14', 'timeout 5s ssh ro@192.0.2.14',
                    'sudo --user ops ssh ro@192.0.2.14', 'nice -n 5 ssh ro@192.0.2.14', 'snmpwalk -v2c -c x 192.0.2.14', 'echo 192.0.2.14 | xargs -I % ssh ro@%'], True, scope='full')
        self.check(['for h in 192.0.2.14; do ping -c1 $h; done', 'echo 192.0.2.14 | xargs -n 1 grep ssh', 'for h in 192.0.2.14; do echo "ssh $h"; done',
                    'sudo -u ops ping 192.0.2.14', 'grep -ic "ssh 192.0.2.14" auth.log', 'rg -ic "nc 192.0.2.14" .'], False, scope='full')


if __name__ == '__main__':
    unittest.main()
