"""Vendor-neutral rules, applied after the vendor pack on every line, and the output net."""
import base64
import hashlib
import re
import urllib.parse
from collections import Counter

MASK = '<masked>'


def sha8(text):
    return hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest()[:8]


def pem_marker(label, block):
    slug = label.lower().replace(' ', '-')
    if 'PRIVATE' in label or 'ENCRYPTED' in label:
        return f'<masked:{slug}>'
    return f'<pem:{slug} sha={sha8(block)}>'


PEM_BEGIN_RE = re.compile(r'-----BEGIN ([A-Z0-9 ]+)-----')
PEM_INLINE_RE = re.compile(r'-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----', re.S)
PPK_RE = re.compile(r'^\s*Private-Lines:\s*(\d+)\s*$')
HEXMORE_RE = re.compile(r'^\s*(?:0x[0-9a-fA-F]+:?\s+)?(?:[0-9A-Fa-f]{2,8}\s+)*[0-9A-Fa-f]{2,8}\s*$')
# A dump starts with 4+ groups of one width (2, 4 or 8 digits): `ae0 ae1 ae2` and `Fa0 Fa1` are
# interface names. Once inside, HEXMORE_RE takes the shorter last line too.
HEXLINE_RE = re.compile(r'^\s*(?:0x[0-9a-fA-F]+:?\s+)?(?:(?:[0-9A-Fa-f]{2}\s+){3,}[0-9A-Fa-f]{2}'
                        r'|(?:[0-9A-Fa-f]{4}\s+){3,}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{8}\s+){3,}[0-9A-Fa-f]{8})\s*$')

ENC_RE = re.compile(r'\bENC\s+(?!<masked)[A-Za-z0-9+/=]{8,}')
# crypt ($1$ $5$ $6$ $y$ $2b$, Cisco type 8/9 $8$ $9$), Junos $9$, Comware $c$ $h$
HASH_RE = re.compile(r'"?\$(?:1|5|6|8|9|c|h|y|2[aby]?)\$[^\s"]*"?')
HEX0X_RE = re.compile(r'\b0x[0-9A-Fa-f]{16,}\b')       # NX-OS SNMPv3 localized keys
KEYHEX_RE = re.compile(r'\b((?:key|Key|KEY)=\d+\s+)[0-9A-Fa-f]{8,}')  # FortiOS tunnel list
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
JSON_PAIR_RE = re.compile(r'("([A-Za-z0-9_.-]+)"\s*:\s*)"((?:[^"\\]|\\.)*)"')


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


def _sub(rx, repl, s, counts, cat):
    new, n = rx.subn(repl, s)
    if n:
        counts[cat] += n
    return new


def _sub_where(rx, cond, repl, s, counts, cat):
    n = 0

    def f(m):
        nonlocal n
        if not cond(m):
            return m.group(0)
        n += 1
        return repl(m)
    new = rx.sub(f, s)
    if n:
        counts[cat] += n
    return new


def _backstop(rx, keep, s, counts, cat):
    n = 0

    def repl(m):
        nonlocal n
        if _exempt(s, m.start()) or keep(m.group(0)):
            return m.group(0)
        n += 1
        return '<masked:b64>' if cat == 'b64' else f'<hex:{len(m.group(0))}>'
    new = rx.sub(repl, s)
    if n:
        counts[cat] += n
    return new


# ---------------------------------------------------------------------------------------------
# Credential families: the shape itself is the evidence, so no vendor context is needed
# ---------------------------------------------------------------------------------------------
def _opaque(tok):
    """True for a run of random characters, False for a long name made of short words."""
    return any(len(part) >= 20 and b64_suspicious(part) for part in re.split(r'[-_=]', tok))


_DIGEST = r'[A-Za-z0-9+/.]{16,}={0,2}'
# name, marker, pattern. A pattern needs the whole structure (a digest, not only the scheme's
# name): the output net runs these on source code and documentation too. `keep` groups stay.
_FAMILIES = (
    ('jwt', '<masked:jwt>',
     r'(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}'
     r'(?![A-Za-z0-9_-])'),
    ('github-token', '<masked:github-token>',
     r'\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b'),
    ('gitlab-token', '<masked:gitlab-token>', r'\bglpat-[A-Za-z0-9_-]{20,}'),
    ('slack-token', '<masked:slack-token>', r'\bxox[abposr]-[A-Za-z0-9-]{10,}'),
    ('stripe-key', '<masked:stripe-key>', r'\b[rs]k_live_[A-Za-z0-9]{20,}'),
    ('google-key', '<masked:google-key>', r'\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])'),
    # AWS ids are base32; a name in capitals usually has a 0, 1, 8 or 9, or no digit at all
    ('aws-key-id', '<masked:aws-key-id>', r'\b(?:AKIA|ASIA)(?=[A-Z]*[2-7])[A-Z2-7]{16}\b'),
    ('api-key', '<masked:api-key>', r'(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{32,}'),
    # The scheme stays: it says what the system stores and is not the secret.
    ('hash', '<masked:hash>',
     r'(?<![A-Za-z0-9])(?P<keep1>\$?(?:argon2(?:id|i|d)|scrypt)\$)(?:v=\d+\$)?'
     r'[a-z]+=\d+(?:,[a-z]+=\d+)*\$[A-Za-z0-9+/.]{4,}\$' + _DIGEST),
    ('hash', '<masked:hash>',
     r'(?<![A-Za-z0-9])(?P<keep2>\$?pbkdf2(?:[_-]sha(?:1|256|512))?\$)\d+\$'
     r'[A-Za-z0-9+/._-]{4,}={0,2}\$' + _DIGEST),
    ('hash', '<masked:hash>',
     r'(?<![A-Za-z0-9])(?P<keep3>scrypt\$)[A-Za-z0-9]{4,}\$\d+\$\d+\$\d+\$' + _DIGEST),   # Django
    # LDAP: the digest length is fixed by the scheme, salted forms carry at least 4 bytes more
    ('hash', '<masked:hash>',
     r'(?P<keep4>\{MD5\})[A-Za-z0-9+/]{22}==|(?P<keep5>\{SHA\})[A-Za-z0-9+/]{27}='
     r'|(?P<keep6>\{SHA256\})[A-Za-z0-9+/]{43}=|(?P<keep7>\{SHA512\})[A-Za-z0-9+/]{86}=='
     r'|(?P<keep8>\{(?:SMD5|SSHA(?:256|384|512)?)\})[A-Za-z0-9+/]{24,}={0,2}'),
)
# One alternation, one pass: an export is masked line by line and each extra rule scans it again.
_FAMILY_RE = re.compile('|'.join(f'(?P<f{i}>{f[2]})' for i, f in enumerate(_FAMILIES)))
_KEEP = tuple(f'keep{i}' for i in range(1, 9))
# Almost no device line carries a marker, so a substring test keeps the alternation off most lines.
_FAMILY_HINTS = ('eyJ', 'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_', 'glpat-', 'xox',
                 'k_live_', 'AIza', 'AKIA', 'ASIA', 'sk-', 'pbkdf2', 'scrypt', 'argon2',
                 '{SSHA', '{SMD5', '{SHA', '{MD5')


def mask_families(text, counts):
    """Tokens and hashes recognisable on their own; they run before the broad backstops."""
    if not any(h in text for h in _FAMILY_HINTS):
        return text

    def repl(m):
        cat, marker, _ = _FAMILIES[int(m.lastgroup[1:])]      # the outer group closes last
        if cat == 'api-key' and not _opaque(m.group(0)):
            return m.group(0)
        counts[cat] += 1
        keep = next((m.group(k) for k in _KEEP if m.group(k)), '') if cat == 'hash' else ''
        return keep + marker
    return _FAMILY_RE.sub(repl, text)


# `scheme://user:password@host`. Not in the output net: source code and documentation are full of
# templates. Quotes end the match, so compact JSON stays JSON; a value that starts like a template
# or is a port followed by punctuation is not a password. The bounds keep it linear.
URL_USERINFO_RE = re.compile(
    r'(?<=[A-Za-z0-9]://)([^\s/:@"\'<>{}$\[\]]{0,64}:)'
    r'(?![{<]|\$[A-Za-z_{(]|%[(s]|\d{1,5}[,;?#&|)\]])[^\s/"\'<>]{1,256}@')


def mask_line(line, counts, json_keys=frozenset(), backstops=True):
    """Vendor-neutral rules for one line. Specific forms first, the broad backstops last."""
    line = _sub(PEM_INLINE_RE, lambda m: pem_marker(m.group(1), m.group(0)), line, counts, 'pem')
    line = _sub(ENC_RE, 'ENC ' + MASK, line, counts, 'enc')
    line = _sub(HASH_RE, MASK, line, counts, 'hash')
    line = _sub(HEX0X_RE, MASK, line, counts, 'hex')
    line = _sub(KEYHEX_RE, lambda m: m.group(1) + MASK, line, counts, 'session-key')
    line = _sub(AUTH_HEADER_RE, lambda m: m.group(1) + MASK, line, counts, 'header')
    line = mask_families(line, counts)
    line = _sub(URL_USERINFO_RE, lambda m: m.group(1) + '<masked:url-password>@', line, counts,
                'url-userinfo')
    line = _sub_where(JSON_PAIR_RE, lambda m: json_key_is_secret(m.group(2), json_keys)
                      and m.group(3) and MASK not in m.group(3),
                      lambda m: m.group(1) + f'"{MASK}"', line, counts, 'json')
    if backstops:
        line = _backstop(LONGHEX_RE, lambda t: False, line, counts, 'hex')
        line = _backstop(B64URL_RE, lambda t: not (_URLSAFE.search(t) and _opaque(t)), line, counts, 'b64')
        if B64_RE.search(line):
            line = _backstop(B64_RE, lambda t: not b64_suspicious(t), line, counts, 'b64')
    return line


def variants(secret, min_len):
    """The secret and the encodings it is likely to appear in."""
    vs = {secret, urllib.parse.quote(secret, safe=''), urllib.parse.quote_plus(secret)}
    b = base64.b64encode(secret.encode()).decode()
    vs.update((b, b.rstrip('=')))
    return [v for v in vs if len(v) >= min_len]


# Shortest known credential that is checked. The CLI checks one device's own credentials, so 4
# is affordable; the output net checks every device's in any text, where short values ("admin")
# would mask ordinary output.
MIN_KNOWN, MIN_KNOWN_NET, WORD_KNOWN = 4, 6, 6


# ---------------------------------------------------------------------------------------------
# The output net: only what is unambiguous in ANY text, source code included
# ---------------------------------------------------------------------------------------------
NET_PRIV_BLOCK_RE = re.compile(
    r'-----BEGIN ([A-Z ]*PRIVATE KEY)-----'
    r'(?:(?:\r?\n|\\n)(?:[A-Za-z0-9+/=]+|Proc-Type:[^\r\n\\]*|DEK-Info:[^\r\n\\]*)?)*'
    r'(?:(?:\r?\n|\\n)?-----END \1-----)?')
NET_PPK_RE = re.compile(r'Private-Lines:\s*(\d+)')
NET_RULES = (
    (re.compile(r'\bENC\s+(?!<masked)[A-Za-z0-9+/=]{24,}'), lambda m: 'ENC ' + MASK, 'enc'),
    (re.compile(r'\$(?:1|5|6|8|9|y|2[aby])\$[./A-Za-z0-9]{2,}\$[./A-Za-z0-9]{20,}'), lambda m: MASK, 'hash'),
    (re.compile(r'\$9\$[./A-Za-z0-9-]{8,}'), lambda m: MASK, 'hash'),           # Junos
    (re.compile(r'\$[ch]\$\d+\$[A-Za-z0-9+/=$]{8,}'), lambda m: MASK, 'hash'),   # Comware
    (KEYHEX_RE, lambda m: m.group(1) + MASK, 'session-key'),
)
NET_B64_RE = re.compile(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{60,}={0,2}(?![A-Za-z0-9+/=])')


def net_mask(text, known=(), counts=None):
    """Mask only unambiguous secret forms; used where the text's system is unknown."""
    counts = Counter() if counts is None else counts
    if not isinstance(text, str) or not text:
        return text
    new = _sub(NET_PRIV_BLOCK_RE, lambda m: f'<masked:{m.group(1).lower().replace(" ", "-")}>',
               text, counts, 'pem')
    new = _mask_ppk(new, counts)
    for rx, repl, cat in NET_RULES:
        new = _sub(rx, repl, new, counts, cat)
    new = mask_families(new, counts)
    new = _sub_where(NET_B64_RE, lambda m: b64_suspicious(m.group(0)), lambda m: '<masked:b64>',
                     new, counts, 'b64')
    return mask_known(new, known_re(known, MIN_KNOWN_NET), counts)


def _mask_ppk(text, counts):
    """`Private-Lines: N` and the N key lines after it (real newlines or JSON-escaped ones)."""
    m = NET_PPK_RE.search(text)
    while m:
        nl = '\\n' if text[m.end():m.end() + 2] == '\\n' else '\n'
        parts = text[m.end():].split(nl, int(m.group(1)) + 1)
        rest = parts[-1] if len(parts) > int(m.group(1)) + 1 else ''
        text = text[:m.end()] + nl + '<masked:ppk-private-lines>' + (nl + rest if rest or len(parts) > 1 else '')
        counts['pem'] += 1
        m = NET_PPK_RE.search(text, m.end() + len(nl) + 26)
    return text


def known_re(known, min_len=MIN_KNOWN):
    """One pattern for the known credentials and their encodings, or None. A value shorter than
    WORD_KNOWN matches only as a whole word: `test` is not found in `latest`."""
    vs = {v for k in known if k and len(k.strip()) >= min_len for v in variants(k.strip(), min_len)}
    if not vs:
        return None
    return re.compile('|'.join(
        re.escape(v) if len(v) >= WORD_KNOWN else rf'(?<![A-Za-z0-9]){re.escape(v)}(?![A-Za-z0-9])'
        for v in sorted(vs, key=len, reverse=True)))


def mask_known(text, rx, counts):
    if rx is None:
        return text
    return _sub(rx, '<masked:known>', text, counts, 'known')
