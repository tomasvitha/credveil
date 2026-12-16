"""plink and OpenSSH behave the same. Both branches run on every OS. No network.

Run from the repo root: python -m unittest discover tests
"""
import base64
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from credveil import config, connectors  # noqa: E402
from credveil.connectors import ssh  # noqa: E402

ED = base64.b64encode(b'synthetic ed25519 key').decode()
RSA = base64.b64encode(b'synthetic rsa key').decode()


def fp(blob):
    return 'SHA256:' + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip('=')


KEYSCAN = {'ed25519': f'# 192.0.2.14:22 SSH-2.0-x\n192.0.2.14 ssh-ed25519 {ED}\n', 'ecdsa': '',
           'rsa': f'192.0.2.14 ssh-rsa {RSA}\n'}
PLINK = f'Host key fingerprint is:\r\nssh-ed25519 255 {fp(ED)}\r\nHost key did not appear in manually configured list\r\n'


class Parity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for p in (mock.patch.dict(os.environ, CREDVEIL_HOME=self.tmp.name),
                  mock.patch.object(ssh.shutil, 'which', lambda n: '/bin/' + n)):
            p.start()
            self.addCleanup(p.stop)
        self.cmdfile = os.path.join(self.tmp.name, 'cmds.txt')
        with open(self.cmdfile, 'w') as fh:
            fh.write('show\n')
        self.calls = []

    def both(self, fn, reply=None):
        """fn's result (or its exception type) under plink and under OpenSSH."""
        def run(a, **kw):
            self.calls.append(a)
            if reply:
                return reply(a)
            text = PLINK if 'plink' in a[0] else KEYSCAN[a[a.index('-t') + 1]]
            return SimpleNamespace(stdout=b'' if 'plink' in a[0] else text.encode(),
                                   stderr=text.encode() if 'plink' in a[0] else b'', returncode=1)
        out = []
        for windows in (True, False):
            with mock.patch.object(ssh, 'WINDOWS', windows), mock.patch.object(ssh.subprocess, 'run', run):
                try:
                    out.append(fn())
                except (config.UsageError, connectors.TransportError) as e:
                    out.append(type(e))
        return out

    def dev(self, **kw):
        return dict({'alias': 'fw1', 'host': '192.0.2.14', 'user': 'ro'}, **kw)

    def argv(self, **kw):
        return self.both(lambda: ssh.argv(self.dev(**kw), self.cmdfile, self.tmp.name)[0])

    def test_scan_gives_the_same_single_key(self):
        self.assertEqual(self.both(lambda: ssh.scan(self.dev())), [('ssh-ed25519', fp(ED))] * 2)

    def test_scan_never_logs_in(self):
        self.both(lambda: ssh.scan(self.dev()))
        self.assertEqual(self.calls[0][self.calls[0].index('-hostkey') + 1], ssh.NO_MATCH)
        self.assertIn('ssh-keyscan', self.calls[1][0])

    def test_no_answer_and_timeout(self):
        silent = lambda a: SimpleNamespace(stdout=b'', stderr=b'', returncode=1)  # noqa: E731
        self.assertEqual(self.both(lambda: ssh.scan(self.dev()), silent), [None, None])

        def slow(a):
            raise subprocess.TimeoutExpired(a, 30)
        self.assertEqual(self.both(lambda: ssh.scan(self.dev()), slow), [None, None])

    def test_one_inventory_pin_serves_both(self):
        plink, openssh = self.argv(hostkey=fp(RSA))
        self.assertEqual(plink[plink.index('-hostkey') + 1], fp(RSA))
        kh = next(x for x in openssh if x.startswith('UserKnownHostsFile=')).split('=', 1)[1]
        with open(kh) as fh:
            self.assertEqual(fh.read(), f'credveil-pinned ssh-rsa {RSA}\n')
        self.assertIn('StrictHostKeyChecking=yes', openssh)

    def test_openssh_scans_a_pinned_device_once(self):
        self.argv(hostkey=fp(ED))
        n = len(self.calls)
        self.argv(hostkey=fp(ED))
        self.assertEqual((n, len(self.calls)), (1, 1))

    def test_openssh_refuses_a_key_that_is_not_the_pinned_one(self):
        self.assertIs(self.argv(hostkey='SHA256:other')[1], connectors.TransportError)

    def test_missing_pin(self):
        self.assertEqual(self.argv(), [config.UsageError] * 2)
        self.assertEqual(self.both(lambda: ssh.missing_pin(self.dev())), [['no hostkey pin']] * 2)
        self.assertEqual(self.both(lambda: ssh.missing_pin(self.dev(hostkey='SHA256:x'))), [[]] * 2)

    def test_password_device_offers_no_agent_keys(self):
        plink, openssh = self.argv(hostkey=fp(ED), password_file='pw')
        self.assertIn('-noagent', plink)
        self.assertIn('PubkeyAuthentication=no', openssh)
        plink, openssh = self.argv(hostkey=fp(ED), key_file='key')
        self.assertNotIn('-noagent', plink)
        self.assertNotIn('PubkeyAuthentication=no', openssh)

    def test_no_shared_connection_and_no_forwarded_agent(self):
        openssh = self.argv(hostkey=fp(ED))[1]
        for opt in ('ControlMaster=no', 'ControlPath=none', 'ForwardAgent=no'):
            self.assertIn(opt, openssh)

    @unittest.skipIf(os.name == 'nt', 'OpenSSH branch')
    def test_askpass_answers_only_for_the_device(self):
        pw = os.path.join(self.tmp.name, 'pw')
        with open(pw, 'w') as fh:
            fh.write('Fake-Passw0rd-xyz')
        with mock.patch.object(ssh, 'WINDOWS', False), mock.patch.object(ssh, '_pinned_known_hosts', lambda d, t: 'kh'):
            env = ssh.argv(self.dev(hostkey=fp(ED), password_file=pw), self.cmdfile, self.tmp.name)[1]
        for prompt, answered in (("ro@credveil-pinned's password: ", True), ('(ro@credveil-pinned) Password: ', True),
                                 ('(ro@192.0.2.14) Password: ', True), ('Password: ', True), ("ro@jump.example.net's password: ", False),
                                 ('(me@jump.example.net) Password: ', False)):
            p = subprocess.run([env['SSH_ASKPASS'], prompt], env=env, capture_output=True, text=True)
            self.assertEqual(p.stdout, 'Fake-Passw0rd-xyz' if answered else '', prompt)

    def test_no_password_in_argv(self):
        pw = os.path.join(self.tmp.name, 'pw')
        with open(pw, 'w') as fh:
            fh.write('Fake-Passw0rd-xyz')
        for a in self.argv(hostkey=fp(ED), password_file=pw):
            self.assertNotIn('Fake-Passw0rd-xyz', ' '.join(a))


if __name__ == '__main__':
    unittest.main()
