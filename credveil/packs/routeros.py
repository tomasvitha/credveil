"""MikroTik RouterOS: `key=value` parameters under a `/menu` path, `security.passphrase=` included.

An export breaks long lines with a trailing `\\`, also between `password=` and its value or inside
a quoted one, so a value may continue on the next lines."""
import re

from ..mask.generic import MASK
from ..mask.syntax import AssignRules
from . import Pack, fingerprints, register

PARAMS = AssignRules(
    keys=frozenset({
        'password', 'secret', 'passphrase', 'private-key', 'preshared-key', 'pre-shared-key',
        'wpa-pre-shared-key', 'wpa2-pre-shared-key', 'authentication-key', 'auth-key',
        'authentication-password', 'encryption-password', 'auth-password', 'priv-password',
        'radius-secret', 'shared-secret', 'psk'}),
    suffixes=('-password', '-secret', '-key'),
    not_secret=frozenset({'public-key', 'host-key', 'key-size', 'auth-key-id'}),
)
# a parameter whose value is cut by the line break: nothing yet, an open quote, part of a bare word
CUT_RE = re.compile(r'(?<![\w.-])([A-Za-z_][\w.-]*)=("(?:[^"\\]|\\.)*|[^\s"]*)\\$')
MENU_WORDS = ('add', 'set', 'remove', 'print', 'edit', 'export')


class Lines:
    def __init__(self):
        self.menu = ''
        self.cut = None             # inside a secret value that goes on: '"' quoted, '' bare

    def secret(self, key):
        return PARAMS.is_secret(key.rsplit('.', 1)[-1]) or (
            key == 'name' and self.menu.startswith('/snmp community'))

    def _rest(self, line, counts):
        """A line that begins inside a secret value."""
        body = line.lstrip()
        lead, quoted = line[:len(line) - len(body)], self.cut == '"'
        if not quoted and body.startswith('"'):
            body, quoted = body[1:], True
        m = re.match(r'(?:[^"\\]|\\.)*"' if quoted else r'[^\s\\]*(?:\\.[^\s\\]*)*(?!\\$)(?=\s|$)', body)
        if not m:                   # it does not end here either, unless nothing continues the line
            self.cut = ('"' if quoted else '') if body.endswith('\\') else None
            return lead + MASK
        self.cut = None
        return lead + MASK + self.line(body[m.end():], counts)

    def line(self, line, counts):
        if self.cut is not None:
            return self._rest(line, counts)
        s = line.strip()
        if s.startswith('/'):
            parts = []
            for t in s.split():
                if '=' in t or t in MENU_WORDS or t.startswith('['):
                    break
                parts.append(t)
            self.menu = '/' + ' '.join(parts).replace('/', ' ').strip()
        m = CUT_RE.search(line)
        if m and self.secret(m.group(1)):
            self.cut = m.group(2)[:1] if m.group(2).startswith('"') else ''
            counts['kv'] += 1
            return PARAMS.mask(line[:m.start(1)], counts, extra=self.secret) + f'{m.group(1)}={MASK}\\'
        return PARAMS.mask(line, counts, extra=self.secret)


register(Pack(
    name='routeros',
    aliases=('mikrotik',),
    line_masker=Lines,
    json_secret_keys=PARAMS.keys,
    fingerprints=fingerprints(r'^# .* by RouterOS \d'),
))
