"""The masker: multi-line blocks, then the vendor pack, then the vendor-neutral rules."""
import re
from collections import Counter

from .. import packs
from . import generic as g


class Masker:
    """One instance per output stream; it keeps block and config-path state across lines.

        m = Masker('fortios', known=[password, token])
        clean = m.text(raw)       # m.counts says what was masked
        m.leaks(clean)            # line numbers where a known secret survived

    tier=g.NET is the output net: no vendor pack, and only the rules that are unambiguous in any
    text. `net_mask` wraps it.
    """

    def __init__(self, vendor='generic', known=(), tier=g.FULL):
        self.tier = tier
        self.pack = packs.get(vendor) if tier == g.FULL else None
        self.counts = Counter()
        self._lines = self.pack.line_masker() if self.pack else None
        self._rules, self._backstops, self._hint = g.rules(
            tier, self.pack.json_secret_keys if self.pack else frozenset())
        self._plain = tuple(r for r in self._rules if not r.hints)
        self._known = g.known_rule(tuple(known), g.MIN_KNOWN if tier == g.FULL else g.MIN_KNOWN_NET)
        self._pem = None          # [prefix, label, lines, key material seen] inside a PEM block
        self._ppk = 0             # PuTTY key lines still to swallow
        self._hexrun = 0
        self._hexlead = ''

    def feed(self, line, backstops=True):
        """One physical line in, zero or more lines out."""
        if self._pem is not None:
            return self._in_pem(line, backstops)
        if self._ppk:
            self._ppk -= 1
            return ['<masked:ppk-private-lines>'] if not self._ppk else []
        m = g.PEM_BEGIN_RE.search(line)
        if m and (self.tier == g.FULL or g.pem_private(m.group(1))):     # the net leaves public material
            self._pem = [line[:m.start()], m.group(1), [line[m.start():]], False]
            return self._flush_hex()
        p = g.PPK_RE.search(line)
        if p and int(p.group(1)):
            self._ppk = int(p.group(1))
            self.counts['ppk'] += 1
            return self._flush_hex() + [self._line(line, backstops)]
        if self.tier == g.FULL and self._is_hex(line):
            if not self._hexrun:
                self._hexlead = line[:len(line) - len(line.lstrip())]
            self._hexrun += 1
            return []
        return self._flush_hex() + [self._line(line, backstops)]

    def _is_hex(self, line):
        if self._hexrun:
            return g.HEXMORE_RE.match(line) or g.HEXTEXTMORE_RE.match(line)
        return g.HEXLINE_RE.match(line) and re.search(r'[A-Fa-f]', line) or g.HEXTEXT_RE.match(line)

    def _line(self, line, backstops):
        """The rules for one line that belongs to no block."""
        if self._lines:
            line = self._lines.line(line, self.counts)
        for r in self._rules if self._hint.search(line) else self._plain:
            line = r.apply(line, self.counts)
        if backstops:
            for r in self._backstops:
                line = r.apply(line, self.counts)
        return self._known.apply(line, self.counts) if self._known else line

    def _in_pem(self, line, backstops):
        prefix, label, body, has_key = self._pem
        end = f'-----END {label}-----'
        if end in line:
            self._pem = None
            self.counts['pem'] += 1
            return [prefix + g.pem_marker(label, '\n'.join(body + [line])) + line.split(end, 1)[1]]
        # Device output stays closed once key material was seen: a pager line (`--More--`) may sit
        # inside a key, and the rest of it must not print. The net cannot hold arbitrary text so.
        if g.PEM_BODY_RE.match(line) or (has_key and self.tier == g.FULL):
            body.append(line)
            self._pem[3] = has_key or bool(g.PEM_KEY_RE.match(line))
            return []
        return self._cut_pem(backstops) + self.feed(line, backstops)      # not a key body: the block is over

    def _cut_pem(self, backstops):
        """A block that never reached its END: the body stays hidden. A BEGIN with no key material
        behind it (quoted in code or documentation) hid nothing, so those lines come back."""
        prefix, label, body, has_key = self._pem
        self._pem = None
        if not has_key:
            return [self._line(x, backstops) for x in [prefix + body[0]] + body[1:]]
        self.counts['pem'] += 1
        return [prefix + f'<masked:unterminated-{g.slug(label)}>']

    def _flush_hex(self):
        if not self._hexrun:
            return []
        n, self._hexrun = self._hexrun, 0
        self.counts['hexdump'] += 1
        return [f'{self._hexlead}<hexdump:{n} lines>']

    def close(self):
        out = self._flush_hex()
        if self._pem is not None:
            out += self._cut_pem(True)
        if self._ppk:
            out.append('<masked:ppk-private-lines>')
            self._ppk = 0
        return out

    def text(self, raw, backstops=True):
        if not raw:
            return raw
        trailing = raw.endswith('\n')
        lines = raw.replace('\r\n', '\n').replace('\r', '\n').split('\n')
        out = []
        for line in lines[:-1] if trailing else lines:
            out.extend(self.feed(line, backstops))
        out.extend(self.close())
        return '\n'.join(out) + ('\n' if trailing else '')

    def leaks(self, text):
        """1-based line numbers where a known secret (or an encoding of it) still appears."""
        rx = self._known and self._known.pattern
        if not rx or not rx.search(text):
            return []
        return [i for i, line in enumerate(text.split('\n'), 1) if rx.search(line)]

    def summary(self):
        return ', '.join(f'{k}={v}' for k, v in sorted(self.counts.items())) or 'nothing'


def net_mask(text, known=(), counts=None):
    """Mask only what is unambiguous in any text; used where the text's system is unknown.
    Text with nothing to mask comes back as it was, line endings included."""
    if not isinstance(text, str) or not text:
        return text
    m = Masker(known=known, tier=g.NET)
    out = m.text(text)
    if counts is not None:
        counts.update(m.counts)
    return out if m.counts else text


def _secret_value(v, key):
    """A value that may be a secret under a secret key; a short number there is an id or a length."""
    if isinstance(v, list):
        return any(_secret_value(x, key) for x in v)
    return bool(v and (isinstance(v, str) or type(v) in (int, float) and len(str(v)) > 3
                       and g.NUMERIC_SECRET_RE.search(key)))


def mask_json(obj, masker):
    """A masked copy of a parsed JSON value: secret keys by name, every string by the rules."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if g.json_key_is_secret(kl, masker.pack.json_secret_keys) and _secret_value(v, kl):
                masker.counts['json-key'] += 1
                out[k] = [g.MASK if _secret_value(x, kl) else mask_json(x, masker) for x in v] if isinstance(v, list) else g.MASK
            elif isinstance(v, str):
                out[k] = masker.text(v, backstops=kl not in g.IDENTITY_KEYS)
            else:
                out[k] = mask_json(v, masker)
        return out
    if isinstance(obj, list):
        return [mask_json(v, masker) for v in obj]
    if isinstance(obj, str):
        return masker.text(obj)
    return obj
