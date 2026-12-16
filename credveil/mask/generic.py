"""Vendor-neutral rules: one table, two tiers.

FULL  device output and config exports, after the vendor pack: every rule.
NET   text of unknown origin (any tool output, source code and documentation included): only the
      forms that are unambiguous anywhere. Where a form needs a stricter pattern there, the table
      holds a second row for it.
"""
import base64
import functools
import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass

MASK = '<masked>'
FULL, NET = 'full', 'net'
BOTH = (FULL, NET)


def sha8(text):
    return hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest()[:8]


def slug(label):
    return label.lower().replace(' ', '-')


def pem_private(label):
    return 'PRIVATE' in label or 'ENCRYPTED' in label


def pem_marker(label, block):
    if pem_private(label):
        return f'<masked:{slug(label)}>'
    return f'<pem:{slug(label)} sha={sha8(block)}>'


# Multi-line blocks; the engine keeps their state. A block starts where BEGIN ends its line and
# runs while the lines look like a key body (base64, a `Header: value`, blank; `file:12:` from
# grep may lead each). Without one line of key material it was a BEGIN quoted in code or prose.
PEM_BEGIN_RE = re.compile(r'-----BEGIN ([A-Z0-9 ]+)-----\s*$')
PEM_BODY_RE = re.compile(r'^\s*(?:\S*:)?(?:[A-Za-z0-9+/=]+|[A-Za-z-]+: .*)?\s*$')
PEM_KEY_RE = re.compile(r'^\s*(?:\S*:)?[A-Za-z0-9+/=]{16,}\s*$')
PPK_RE = re.compile(r'Private-Lines:\s*(\d+)\s*$')
HEXMORE_RE = re.compile(r'^\s*(?:0x[0-9a-fA-F]+:?\s+)?(?:[0-9A-Fa-f]{2,8}\s+)*[0-9A-Fa-f]{2,8}\s*$')
# A dump starts with 4+ groups of one width (2, 4 or 8 digits): `ae0 ae1 ae2` and `Fa0 Fa1` are
# interface names. Once inside, HEXMORE_RE takes the shorter last line too.
HEXLINE_RE = re.compile(r'^\s*(?:0x[0-9a-fA-F]+:?\s+)?(?:(?:[0-9A-Fa-f]{2}\s+){3,}[0-9A-Fa-f]{2}'
                        r'|(?:[0-9A-Fa-f]{4}\s+){3,}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{8}\s+){3,}[0-9A-Fa-f]{8})\s*$')

# A dump with its text beside it (sniffer, tcpdump -X, xxd, hexdump -C): the offset is required, for the first
# line four groups too. The text column is the payload in clear, so the whole line goes.
_HEXTEXT = (r'^\s*(?:0x[0-9A-Fa-f]{2,8}:?|[0-9A-Fa-f]{8}(?::|(?=\s.*\|\s*$)))\s+(?:(?:[0-9A-Fa-f]{4}|[0-9A-Fa-f]{2})\s+){%d,}'
            r'(?:[0-9A-Fa-f]{4}|[0-9A-Fa-f]{2})?(?:\s.*)?$')
HEXTEXT_RE, HEXTEXTMORE_RE = re.compile(_HEXTEXT % 4), re.compile(_HEXTEXT % 1)

LONGHEX_RE = re.compile(r'(?<![0-9A-Za-z])[0-9A-Fa-f]{32,}(?![0-9A-Za-z])')
B64_RE = re.compile(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])')
# Base64url: `-`/`_` are outside the standard alphabet. Long hyphenated names share its shape, so
# only a token with an opaque run counts, and only here, not in the output net.
B64URL_RE = re.compile(r'(?<![A-Za-z0-9+_-])[A-Za-z0-9_-]{40,}={0,2}(?![A-Za-z0-9+/=_-])')
_URLSAFE = re.compile(r'[-_]')
AUTH_HEADER_RE = re.compile(
    r'(?i)\b((?:proxy-)?authorization\s*:\s*(?:bearer|basic|token|apikey)?\s*|'
    r'x-(?:api-key|auth-token|api-token)\s*:\s*)(?!<masked)\S+')

# JSON-shaped `"key": "value"` in plain text (a JSON body printed by a CLI, a log line)
JSON_BASE_KEYS = frozenset({
    'password', 'passwd', 'secret', 'psk', 'pre-shared-key', 'preshared-key', 'passphrase',
    'private-key', 'private_key', 'token', 'api-key', 'api_key', 'apikey', 'access_token',
    'refresh_token', 'client_secret', 'client-secret', 'shared-secret',
    'ciphertext', 'session_key', 'auth-password', 'priv-password', 'key-string'})
JSON_SECRET_SUFFIXES = ('-password', '_password', '-passwd', '-pwd', '-secret', '_secret',
                        '-token', '_token', '-psk', '_psk', '-private-key', '_private_key',
                        'secret-access-key', 'secret_access_key', 'secretaccesskey')
JSON_PAIR_RE = re.compile(r'("([A-Za-z0-9_.-]+)"\s*:\s*)(?:"((?:[^"\\]|\\.)*)"|(\d{4,})(?![\d.]))')


# Only these hold a number that is a secret; `max_token` or a key id is a count or a name.
NUMERIC_SECRET_RE = re.compile(r'pass|pwd|psk|secret', re.I)


def json_key_is_secret(key, extra=frozenset()):
    k = key.lower()
    return k in JSON_BASE_KEYS or k in extra or k.endswith(JSON_SECRET_SUFFIXES)


# Values right after these labels skip the broad hex/base64 backstops: they identify, they do
# not authenticate. Explicit secret forms (PEM, ENC, crypt hashes, known credentials) still apply.
IDENTITY_KEYS = frozenset({
    'user', 'username', 'user-name', 'user_name', 'xauthuser', 'xauth-user', 'xauth_user',
    'srcuser', 'dstuser', 'unauthuser', 'login', 'group', 'groups', 'xauthgroup', 'usergroup'})
PUBLIC_ID_LABELS = (r'fingerprint', r'thumbprint', r'serial(?:[ _-]?number)?(?:\s*\(hex\))?',
                    r'commit', r'uuid', r'object[ _-]?id')
_CTX_RE = re.compile(
    r'(?i)(?:^|[\s,{;(\[])["\']?(?:xauth[ _-]?user|'
    + '|'.join(re.escape(k) for k in sorted(IDENTITY_KEYS, key=len, reverse=True))
    + r')["\']?\s*[=:]\s*["\']?$'
    + r'|\b(?:' + '|'.join(PUBLIC_ID_LABELS) + r')\s*[=:]?\s*["\']?$')


def _exempt(line, start):
    return bool(_CTX_RE.search(line[max(0, start - 40):start]))


def b64_suspicious(tok):
    return (sum(c.isupper() for c in tok) >= 3 and sum(c.islower() for c in tok) >= 3
            and sum(c.isdigit() for c in tok) >= 3)


# A new word inside a path segment: a capital after a non-capital, a letter after a digit.
_WORD_START = re.compile(r'(?<=[^A-Z])[A-Z]|(?<=[0-9])[A-Za-z]')


def _path_like(tok):
    """True for a local path (`/Users/x/AppData/Local/Temp/.../s7/x`): four or more segments, each
    at most three words. A base64 blob holds a `/` about once in 64 characters, and a segment of it
    switches case and digits far more often."""
    parts = tok.split('/')
    return '+' not in tok and len(parts) >= 4 and all(len(_WORD_START.findall(p)) <= 2 for p in parts)


def _b64_blob(tok):
    return b64_suspicious(tok) and not _path_like(tok)


@dataclass(frozen=True)
class Rule:
    category: str
    pattern: re.Pattern
    repl: object = MASK           # the replacement, or f(match) -> text; None leaves the match
    tiers: tuple = BOTH
    hints: tuple = ()             # the rule runs only on a line holding one of these substrings
    backstop: bool = False        # a broad shape: not after an identity label, off where the caller says

    def apply(self, line, counts):
        for h in self.hints:
            if h in line:
                break
        else:
            if self.hints:
                return line
        if not self.pattern.search(line):       # the common case, without building the closure
            return line
        n = 0

        def sub(m):
            nonlocal n
            if self.backstop and _exempt(m.string, m.start()):
                return m.group(0)
            new = self.repl if isinstance(self.repl, str) else self.repl(m)
            if new is None:
                return m.group(0)
            n += 1
            return new
        line = self.pattern.sub(sub, line)
        if n:
            counts[self.category] += n
        return line


def _r(category, pattern, repl=MASK, **kw):
    return Rule(category, re.compile(pattern), repl, **kw)


# ---------------------------------------------------------------------------------------------
# Credential families: the shape itself is the evidence, so no vendor context is needed
# ---------------------------------------------------------------------------------------------
def _opaque(tok):
    """True for a run of random characters, False for a long name made of short words."""
    return any(len(part) >= 20 and b64_suspicious(part) for part in re.split(r'[-_=]', tok))


_DIGEST = r'[A-Za-z0-9+/.]{16,}={0,2}'
# name, hints, pattern. A pattern needs the whole structure (a digest, not only the scheme's
# name): the output net runs these on source code and documentation too. A `keep` group stays.
# Almost no device line carries a hint, so the substring test keeps these patterns off most lines.
_FAMILIES = (
    ('jwt', ('eyJ',),
     r'(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}'
     r'(?![A-Za-z0-9_-])'),
    ('github-token', ('ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_'),
     r'\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b'),
    ('gitlab-token', ('glpat-',), r'\bglpat-[A-Za-z0-9_-]{20,}'),
    ('slack-token', ('xox',), r'\bxox[abposr]-[A-Za-z0-9-]{10,}'),
    ('stripe-key', ('k_live_',), r'\b[rs]k_live_[A-Za-z0-9]{20,}'),
    ('google-key', ('AIza',), r'\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])'),
    # AWS ids are base32; a name in capitals usually has a 0, 1, 8 or 9, or no digit at all
    ('aws-key-id', ('AKIA', 'ASIA'), r'\b(?:AKIA|ASIA)(?=[A-Z]*[2-7])[A-Z2-7]{16}\b'),
    ('api-key', ('sk-',), r'(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{32,}'),
    # an incoming-webhook address is its own credential: whoever has it can post; the host stays
    ('webhook', ('hooks.slack.com/',), r'(?P<keep9>hooks\.slack\.com/[a-z]+/)[A-Za-z0-9/_-]{20,}'),
    ('webhook', ('.webhook.office.com/',), r'(?P<keep10>\.webhook\.office\.com/webhookb2/)[A-Za-z0-9@/_-]{20,}'),
    ('webhook', ('/api/webhooks/',), r'(?P<keep11>\bdiscord(?:app)?\.com/api/webhooks/)\d+/[A-Za-z0-9_-]{20,}'),
    ('webhook', ('sig=',), r'(?P<keep12>[?&;]sig=)[A-Za-z0-9%_-]{30,}'),         # Power Automate, Azure SAS
    # The scheme stays: it says what the system stores and is not the secret.
    ('hash', ('argon2', 'scrypt'),
     r'(?<![A-Za-z0-9])(?P<keep1>\$?(?:argon2(?:id|i|d)|scrypt)\$)(?:v=\d+\$)?'
     r'[a-z]+=\d+(?:,[a-z]+=\d+)*\$[A-Za-z0-9+/.]{4,}\$' + _DIGEST),
    ('hash', ('pbkdf2',),
     r'(?<![A-Za-z0-9])(?P<keep2>\$?pbkdf2(?:[_-]sha(?:1|256|512))?\$)\d+\$'
     r'[A-Za-z0-9+/._-]{4,}={0,2}\$' + _DIGEST),
    ('hash', ('scrypt$',),
     r'(?<![A-Za-z0-9])(?P<keep3>scrypt\$)[A-Za-z0-9]{4,}\$\d+\$\d+\$\d+\$' + _DIGEST),   # Django
    # LDAP: the digest length is fixed by the scheme, salted forms carry at least 4 bytes more
    ('hash', ('{SSHA', '{SMD5', '{SHA', '{MD5'),
     r'(?P<keep4>\{MD5\})[A-Za-z0-9+/]{22}==|(?P<keep5>\{SHA\})[A-Za-z0-9+/]{27}='
     r'|(?P<keep6>\{SHA256\})[A-Za-z0-9+/]{43}=|(?P<keep7>\{SHA512\})[A-Za-z0-9+/]{86}=='
     r'|(?P<keep8>\{(?:SMD5|SSHA(?:256|384|512)?)\})[A-Za-z0-9+/]{24,}={0,2}'),
)


def _family(category, hints, pattern):
    def repl(m):
        if category == 'api-key' and not _opaque(m.group(0)):
            return None
        return (m.group(m.lastindex) if m.lastindex else '') + f'<masked:{category}>'
    return _r(category, pattern, repl, hints=hints)


# `scheme://user:password@host`. Not in the output net: source code and documentation are full of
# templates. Quotes end the match, so compact JSON stays JSON; a value that starts like a template
# or is a port followed by punctuation is not a password. The bounds keep it linear.
URL_USERINFO_RE = re.compile(
    r'(?<=[A-Za-z0-9]://)([^\s/:@"\'<>{}$\[\]]{0,64}:)'
    r'(?![{<]|\$[A-Za-z_{(]|%[(s]|\d{1,5}[,;?#&|)\]])[^\s/"\'<>]{1,256}@')


def _pem_escaped(m):
    return f'<masked:{slug(m.group(1))}>'


# Specific forms first, the broad backstops last. Where FULL and NET differ, FULL takes anything of
# the shape and NET wants enough structure to rule out prose and code (`ENC algorithm`, `$1$2`).
_SPECIFIC = (
    # a PEM block on one line, its newlines JSON-escaped or gone; the net leaves public material
    _r('pem', r'-----BEGIN ([A-Z0-9 ]+)-----(?:(?!-----BEGIN ).)*?-----END \1-----', lambda m: pem_marker(m.group(1), m.group(0)),
       tiers=(FULL,), hints=('-----BEGIN',)),
    _r('pem', r'-----BEGIN ([A-Z0-9 ]*PRIVATE KEY[A-Z ]*)-----(?:(?!-----BEGIN ).)*?-----END \1-----', _pem_escaped,
       tiers=(NET,), hints=('-----BEGIN',)),
    # the same, cut off before its END
    _r('pem', r'-----BEGIN ([A-Z0-9 ]*PRIVATE KEY[A-Z ]*)-----'
              r'(?:\\n(?:[A-Za-z0-9+/=]+|Proc-Type:[^\\]*|DEK-Info:[^\\]*)?)+', _pem_escaped, hints=('-----BEGIN',)),
    # a PuTTY key inside a JSON string; one with real newlines is a block for the engine
    _r('ppk', r'(Private-Lines:\s*\d+)(?:\\n[A-Za-z0-9+/=]+(?=\\|"|$))+',
       lambda m: m.group(1) + r'\n<masked:ppk-private-lines>', hints=('Private-Lines',)),
    _r('enc', r'\bENC\s+(?!<masked)[A-Za-z0-9+/=]{8,}', 'ENC ' + MASK, tiers=(FULL,), hints=('ENC',)),
    _r('enc', r'\bENC\s+(?!<masked)[A-Za-z0-9+/=]{24,}', 'ENC ' + MASK, tiers=(NET,), hints=('ENC',)),
    # crypt ($1$ $5$ $6$ $y$ $2b$, Cisco type 8/9 $8$ $9$), Junos $9$, Comware $c$ $h$
    _r('hash', r'"?\$(?:1|5|6|8|9|c|h|y|2[aby]?)\$[^\s"]*"?', tiers=(FULL,), hints=('$',)),
    _r('hash', r'\$(?:1|5|6|8|9|y|2[aby])\$[./A-Za-z0-9]{2,}\$[./A-Za-z0-9]{20,}', tiers=(NET,), hints=('$',)),
    _r('hash', r'\$9\$[./A-Za-z0-9-]{8,}', tiers=(NET,), hints=('$9$',)),                    # Junos
    _r('hash', r'\$[ch]\$\d+\$[A-Za-z0-9+/=$]{8,}', tiers=(NET,), hints=('$c$', '$h$')),      # Comware
    _r('hex', r'\b0x[0-9A-Fa-f]{16,}\b', tiers=(FULL,), hints=('0x',)),          # NX-OS SNMPv3 localized keys
    _r('session-key', r'\b((?:key|Key|KEY)=\d+\s+)[0-9A-Fa-f]{8,}', lambda m: m.group(1) + MASK,
       hints=('ey=', 'EY=')),                                                    # FortiOS tunnel list
    _r('session-key', r'\b(key:\s+)[0-9a-f]{16}(?:-[0-9a-f]{1,16})+', lambda m: m.group(1) + MASK,
       hints=('key:',)),                                                         # FortiOS IKEv1 SA
    Rule('header', AUTH_HEADER_RE, lambda m: m.group(1) + MASK, tiers=(FULL,)),
) + tuple(_family(*f) for f in _FAMILIES) + (
    Rule('url-userinfo', URL_USERINFO_RE, lambda m: m.group(1) + '<masked:url-password>@', tiers=(FULL,),
         hints=('://',)),
)
_BACKSTOPS = (
    Rule('hex', LONGHEX_RE, lambda m: f'<hex:{len(m.group(0))}>', tiers=(FULL,), backstop=True),
    Rule('b64', B64URL_RE, lambda m: '<masked:b64>' if _URLSAFE.search(m.group(0)) and _opaque(m.group(0)) else None,
         tiers=(FULL,), backstop=True),
    Rule('b64', B64_RE, lambda m: '<masked:b64>' if _b64_blob(m.group(0)) else None,
         tiers=(FULL,), backstop=True),
    # the net: longer, and no exemption after a label, since any text may carry any label
    _r('b64', r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{60,}={0,2}(?![A-Za-z0-9+/=])',
       lambda m: '<masked:b64>' if _b64_blob(m.group(0)) else None, tiers=(NET,)),
)


@functools.lru_cache(maxsize=None)
def rules(tier, json_keys=frozenset()):
    """(specific rules, backstops, hint pattern) of one tier; json_keys are the pack's own secret
    key names. A line the hint pattern does not find needs only the rules without hints."""
    def pair(m):
        value = m.group(3) or NUMERIC_SECRET_RE.search(m.group(2)) and m.group(4)
        secret = json_key_is_secret(m.group(2), json_keys) and value and MASK not in value
        return m.group(1) + f'"{MASK}"' if secret else None
    # JSON-shaped `"key": "value"` in plain text (a JSON body printed by a CLI, a log line)
    specific = _SPECIFIC + (Rule('json', JSON_PAIR_RE, pair, tiers=(FULL,), hints=('"',)),)
    specific = tuple(r for r in specific if tier in r.tiers)
    hints = sorted({h for r in specific for h in r.hints}, key=len, reverse=True)
    return specific, tuple(r for r in _BACKSTOPS if tier in r.tiers), re.compile('|'.join(map(re.escape, hints)))


def variants(secret, min_len):
    """The secret and the encodings it is likely to appear in."""
    vs = {secret, urllib.parse.quote(secret, safe=''), urllib.parse.quote_plus(secret)}
    b = base64.b64encode(secret.encode()).decode()
    vs.update((b, b.rstrip('=')))
    esc = json.dumps(secret, ensure_ascii=False)[1:-1]         # inside a JSON string or a quoted CLI value
    vs.update((esc, esc.replace('/', '\\/'), json.dumps(secret)[1:-1]))
    return [v for v in vs if len(v) >= min_len]


# Shortest known credential that is checked. The CLI checks one device's own credentials, so 4
# is affordable; the output net checks every device's in any text, where short values ("admin")
# would mask ordinary output.
MIN_KNOWN, MIN_KNOWN_NET, WORD_KNOWN = 4, 6, 6


@functools.lru_cache(maxsize=64)
def known_rule(known, min_len=MIN_KNOWN):
    """One rule for the known credentials (a tuple) and their encodings, or None. A value shorter than
    WORD_KNOWN matches only as a whole word: `test` is not found in `latest`."""
    vs = {v for k in known if k and len(k.strip()) >= min_len for v in variants(k.strip(), min_len)}
    if not vs:
        return None
    return _r('known', '|'.join(
        re.escape(v) if len(v) >= WORD_KNOWN else rf'(?<![A-Za-z0-9]){re.escape(v)}(?![A-Za-z0-9])'
        for v in sorted(vs, key=len, reverse=True)), '<masked:known>')


