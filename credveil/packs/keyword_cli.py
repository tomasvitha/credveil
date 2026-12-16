"""Keyword-then-value CLIs: Cisco IOS/IOS-XE, Aruba AOS-CX/AOS-S, HPE Comware, Arista EOS, Juniper
Junos (set and curly format). Running configs and the common `show` outputs. NX-OS builds on it."""
import re

from ..mask.syntax import KeywordRules, RegexRule, TableMasker
from ..readonly import Commands
from . import Pack, fingerprints, register

HASH_ALGOS = frozenset({'md5', 'sha', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512',
                        'sha-1', 'sha-224', 'sha-256', 'sha-384', 'sha-512',
                        'aes', 'aes128', 'aes192', 'aes256', 'aes-128', 'aes-192', 'aes-256',
                        'des', '3des', 'des56'})

WORDS = KeywordRules(
    secret_words=frozenset({
        'password', 'passwd', 'secret', 'key', 'key-string', 'key-octet-string', 'hex-key', 'pre-shared-key', 'psk', 'passphrase',
        'encrypted-password', 'encrypted-key', 'authentication-key', 'auth-key', 'md5', 'message-digest-key',
        'community', 'auth-pass', 'priv-pass', 'auth-password', 'priv-password', 'shared-secret',
        'wpa-passphrase', 'wpa-psk', 'ciphertext', 'tacacs-key', 'radius-key', 'server-key',
        'ike-psk', 'secret-key', 'authentication-password', 'privacy-password', 'enable-password',
        'auth', 'priv', 'authentication-mode', 'privacy-mode'}),
    type_tokens=frozenset({
        '0', '3', '4', '5', '6', '7', '8', '9', '128', '192', '256', 'ciphertext', 'plaintext',
        'encrypted', 'hash', 'cipher', 'simple', 'irreversible-cipher', 'ascii', 'ascii-text',
        'hex', 'hexadecimal', 'unencrypted', 'local', 'remote', 'plain',
        'read', 'write'} | HASH_ALGOS),      # Comware `community read [cipher] <name>`
    not_after={
        'key': {'chain', 'config-key', 'exchange', 'generate', 'pair', 'rsa', 'ec', 'zeroize',
                'storage', 'source', 'id', 'timeout', 'recovery', 'type', 'string', 'mypubkey',
                'pubkey', 'import', 'export', 'decrypt', 'param',
                'accounting', 'authorization'},            # Comware RADIUS/HWTACACS schemes: RULES
        'md5': {'key-chain'},                           # `authentication md5 key-chain NAME`
        'passphrase': {'lifetime', 'warntime', 'gracetime'},
        'password': {'manager', 'operator', 'complexity', 'encryption', 'policy', 'minimum-length',
                     'level', 'history', 'aging', 'recovery', 'all', 'port-access', 'include-credentials'},
        'pre-shared-key': {'address', 'hostname'},
        'psk': {'set-key'},                             # RULES
        'secret': {'level'},                            # `enable secret level 15 …`: RULES
        'authentication-mode': {'scheme', 'none', 'password'},     # Comware line/VTY login mode
    },
    # `community` is a secret only in SNMP statements. Everywhere else it is a BGP community, which
    # routing work has to read; SNMP `show` output (`Community name: …`) passes for the same reason.
    after_prefix={'community': 'snmp'},
    id_words=frozenset({'key', 'md5'}),
    not_values=frozenset({
        'is', 'are', 'was', 'not', 'no', 'none', 'of', 'for', 'to', 'the', 'and', 'or', 'on', 'in',
        'with', 'required', 'configured', 'enabled', 'disabled', 'id', 'size', 'length', 'attribute',
        'authentication', 'encryption', 'change', 'changed', 'expired', 'expires', 'never', 'failed',
        'mismatch', 'timeout', 'retries', 'methods', 'group', '--'}),
    # `auth`/`priv` name a secret only in SNMPv3 form: `auth sha <pw>`, `priv aes 128 <pw>`
    needs_next={'auth': HASH_ALGOS, 'priv': HASH_ALGOS},
    skip_prefixes=('description', 'remark', 'alias'),
)

RULES = (
    # positional community: `snmp-server host <h> [traps|informs] [vrf v] [version 1|2c] <community>`
    RegexRule(re.compile(r'^\s*snmp-server host \S+(?: (?:traps|informs))?(?: vrf \S+)?'
                         r'(?: version (?:1|2c))? (?!version\b|traps\b|informs\b|vrf\b|use-vrf\b|'
                         r'filter-vrf\b|source-interface\b|udp-port\b)(\S+)'),
              category='community'),
    # HSRP / VRRP / GLBP plain-text authentication
    RegexRule(re.compile(r'^\s*(?:standby|vrrp|glbp)(?: \d+)? authentication (?:text )?'
                         r'(?!md5\b|text\b|key-chain\b)(\S+)\s*$'), category='fhrp'),
    # the same inside a group (NX-OS, IOS key groups) and as `show hsrp` prints it
    RegexRule(re.compile(r'^\s*authentication text (?:string )?("[^"]*"|\S+)', re.I), category='fhrp'),
    # SNMPv3 privacy password with the default algorithm left out
    RegexRule(re.compile(r'\bsnmp-server user .* priv (?!(?:aes(?:-?(?:128|192|256))?|3?des|des56)\s+\S)(\S+)'),
              category='word'),
    RegexRule(re.compile(r'^\s*enable (?:password|secret) level \d+ (?:\d )?("[^"]*"|\S+)'), category='word'),
    RegexRule(re.compile(r'\bpsk set-key (?:ascii|hex) (?:\d )?("[^"]*"|\S+)'), category='word'),       # Catalyst 9800
    RegexRule(re.compile(r'^\s*ip(?:v6)? nhrp authentication (\S+)\s*$'), category='word'),             # DMVPN
    RegexRule(re.compile(r'^\s*(?:area|domain)-password (?:(?:clear|md5) )?(\S+)'), category='word'),   # IS-IS
    RegexRule(re.compile(r'^\s*(?:area|domain)-authentication-mode (?:md5|simple) (?:(?:cipher|plain|simple) )?(\S+)'),
              category='word'),                                                                         # Comware IS-IS
    RegexRule(re.compile(r'^\s*key (?:authentication|accounting|authorization) (?:(?:cipher|simple) )?'
                         r'(?!(?:is|not|failed|failure|succeeded|required|enabled|disabled|mismatch)\b)(\S+)\s*$'), category='word'),
    RegexRule(re.compile(r'\bsap pmk (\S+)'), category='word'),                           # CTS manual mode
    RegexRule(re.compile(r'\bkey config-key (?:ascii|password-encrypt) (?:\d )?(\S+)'), category='word'),
    RegexRule(re.compile(r'\bcrypto (?:ca|pki) (?:import|export) \S+ pkcs12 \S+ (?:password )?(\S+)'), category='word'),
    RegexRule(re.compile(r'^\s*key \S+ -- text (?:\d )?((?!"?<masked)(?:"[^"]*"|\S+))', re.I), category='word'),   # show key chain
    RegexRule(re.compile(r'\b(?:sha1|sha256|plaintext)\s+"([^"]+)"'), category='word'),  # AOS-S
    RegexRule(re.compile(r'"([^"]+)"(?=[^"]*## SECRET-DATA)'), category='word'),       # Junos
)
# A value behind an address or a name the keyword rules would take for it: these finish the line.
POSITIONAL = (
    RegexRule(re.compile(r'^\s*ip msdp password (?:peer )?\S+ (?:(?:encrypted )?\d )?(\S+)\s*$'), category='word'),
    RegexRule(re.compile(r'^\s*mpls ldp (?:\S+ )*?password option \d+ for \S+ (?:\d )?(?!key-chain\b)(\S+)\s*$'),
              category='word'),
)
JUNOS_SECRET_DATA = '## SECRET-DATA'
TABLE_COLUMNS = ('preshared key', 'pre-shared key', 'psk', 'password', 'secret', 'shared secret',
                 'key string')


class Lines:
    def __init__(self):
        self.table = TableMasker(TABLE_COLUMNS)

    def line(self, line, counts):
        for r in POSITIONAL:
            new = r.mask(line, counts)
            if new != line:
                return new
        line = self.table.mask(line, counts)
        for r in RULES:
            line = r.mask(line, counts)
        if JUNOS_SECRET_DATA in line:     # the marker only says a value was there; it is masked now
            line = line.replace(' ' + JUNOS_SECRET_DATA, '').replace(JUNOS_SECRET_DATA, '').rstrip()
        return WORDS.mask(line, counts)


HEADERS = (r'^Current configuration : \d+ bytes', r'^! Last configuration change', r'^!Version ArubaOS-CX',
           r'^; \w+ Configuration Editor', r'^ ?version \d+\.\d+\.\d+, Release', r'^## Last commit:',
           r'^! device: \S+ \(.*EOS')
register(Pack(
    name='cli',
    aliases=('aos-s', 'procurve', 'comware', 'arista', 'eos', 'junos', 'juniper'),
    line_masker=Lines,
    fingerprints=fingerprints(*HEADERS, r'^Building configuration\.\.\.', r'^set version \S+'),
    # build tools say `Building configuration...` and `set version 1.2` too
    headers=fingerprints(*HEADERS, r'^Building configuration\.\.\.\s*\n\s*(?:\n\s*)?(?:Current configuration|!)', r'^set version \S+\nset \S'),
))
# Not `redirect`, `tee`, `append`, `format`: they write or load a file.
IOS_READ_ONLY = Commands(
    allow=('show', 'ping', 'traceroute', 'terminal length', 'terminal width'),
    deny=('show tech-support',),
    filters=frozenset({'include', 'exclude', 'begin', 'section', 'count'}),
)
AOSCX_READ_ONLY = Commands(
    allow=('show', 'ping', 'ping6', 'traceroute', 'traceroute6', re.compile(r'no page')),
    deny=('show tech',),                                        # `… local-file` writes it to the switch
    filters=frozenset({'include', 'exclude', 'begin', 'count'}),
)

register(Pack(name='ios', aliases=('iosxe', 'ios-xe', 'cisco'), line_masker=Lines, read_only=IOS_READ_ONLY))
register(Pack(name='aos-cx', aliases=('aoscx', 'arubacx'), line_masker=Lines, read_only=AOSCX_READ_ONLY))
