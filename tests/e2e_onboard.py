"""End to end: `onboard` in a real terminal, then `run`, against a real sshd on this machine.

The same script on Linux and Windows; CI runs it on both (needs ptyprocess or pywinpty).
CREDVEIL_E2E_USER / CREDVEIL_E2E_PW name a throwaway local account sshd accepts by password.
"""
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

if os.name == 'nt':
    from winpty import PtyProcess
else:
    from ptyprocess import PtyProcessUnicode as PtyProcess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = [sys.executable, os.path.join(ROOT, 'scripts', 'credveil.py')]
USER, PW = os.environ.pop('CREDVEIL_E2E_USER'), os.environ.pop('CREDVEIL_E2E_PW')


def report(kind, e, tb):
    """Show the failure as a CI annotation too (readable without signing in)."""
    sys.__excepthook__(kind, e, tb)
    text = f'line {tb.tb_lineno}: {kind.__name__}: {e}'.replace(PW, '<pw>')
    print('::error::' + text.replace('%', '%25').replace('\r', '').replace('\n', '%0A'))


sys.excepthook = report


class Terminal:
    def __init__(self, args):
        self.text, self.p = '', PtyProcess.spawn(args, env=dict(os.environ), dimensions=(50, 200))
        self.t = threading.Thread(target=self._pump, daemon=True)
        self.t.start()

    def _pump(self):
        try:
            while True:
                self.text += self.p.read(1024)
        except (EOFError, OSError):
            pass

    def answer(self, prompt, reply):
        end = time.time() + 60
        while prompt not in self.text:
            assert time.time() < end and self.t.is_alive(), f'no {prompt!r} in:\n{self.text}'
            time.sleep(0.1)
        time.sleep(0.5)
        self.p.write(reply + '\r')

    def finish(self):
        self.t.join(60)
        return self.text


def cli(*a):
    p = subprocess.run(CLI + list(a), capture_output=True, text=True, encoding='utf-8', timeout=90)
    return p.returncode, p.stdout, p.stderr


def onboard(spec, creds, pw):
    t = Terminal(CLI + ['onboard', spec, '--vendor', 'generic', '--user', USER, '--creds', creds])
    t.answer('matches?', 'y')
    t.answer('not shown', pw)
    text = t.finish()
    assert pw not in text, 'password echoed'
    assert [x for x in ('1/4', '2/4', '3/4', '4/4') if x not in text] == [], text
    return text


with tempfile.TemporaryDirectory() as home:
    os.environ['CREDVEIL_HOME'] = home
    text = onboard('good=127.0.0.1', 'lab', PW)
    assert len(re.findall(r'SHA256:[A-Za-z0-9+/]{43}', text)) == 1, text
    onboard('bad=127.0.0.1', 'wrong', 'Wrong-' + PW)

    rc, out, err = cli('status')
    assert out.count('ready') == 2, out + err
    inv = os.path.join(home, 'inventory.toml')
    rc, out, err = cli('run', 'good', '-c', 'echo credveil-ok')         # read-only unless lifted
    assert rc == 94 and 'credveil-ok' not in out, (rc, out, err)
    with open(inv, encoding='utf-8') as fh:
        data = fh.read()
    with open(inv, 'w', encoding='utf-8') as fh:
        fh.write(data.replace('vendor = "generic"', 'vendor = "generic"\nread_only = false'))
    for _ in range(6):                        # several in a row: sshd must not penalise us
        rc, out, err = cli('run', 'good', '-c', 'echo credveil-ok')
        assert rc == 0 and 'credveil-ok' in out and 'credveil: masked' in err, (rc, out, err)
    rc, out, err = cli('hostkey', 'good')
    assert rc == 0 and out.startswith('SHA256:'), (rc, out, err)
    pin = out.split()[0]

    with open(inv, encoding='utf-8') as fh:
        data = fh.read()
    assert data.count(pin) == 2 and PW not in data
    with open(inv, 'w', encoding='utf-8') as fh:
        fh.write(data.replace(pin, 'SHA256:' + 'B' * 43))
    rc, out, err = cli('run', 'good', '-c', 'echo credveil-ok')
    assert rc != 0 and 'credveil-ok' not in out, ('changed host key accepted', rc, out, err)

    with open(inv, 'w', encoding='utf-8') as fh:
        fh.write(data)
    rc, out, err = cli('run', 'bad', '-c', 'echo credveil-ok')
    assert rc != 0 and 'credveil-ok' not in out, (rc, out, err)
print('e2e ok')
