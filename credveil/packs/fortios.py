"""FortiOS (FortiGate, FortiAnalyzer, FortiManager): `set <key> <value>` inside `config` paths.

SNMP v1/v2c community names are masked as `set name` directly under `config system snmp community`
(they grant read access in clear text); `config hosts` inside it and BGP communities stay. `ENC`
blobs are caught by the generic rules whatever the key.
"""
import re

from ..mask.generic import MASK
from ..mask.syntax import RegexRule
from ..readonly import Commands
from . import ApiProfile, Pack, fingerprints, register

SECRET_KEYS = frozenset({
    'passwd', 'password', 'old-password', 'psksecret', 'psksecret-remote', 'ppk-secret',
    'private-key', 'secret', 'key', 'key-string', 'md5-key', 'authentication-key',
    'auth-pwd', 'priv-pwd', 'authpasswd', 'passphrase', 'sae-password', 'api-key',
    'authkey', 'enckey',                         # `config vpn ipsec manualkey`
    'secondary-key', 'tertiary-key', 'secret-key', 'auth-password-l1', 'auth-password-l2', 'seed'})
SECRET_SUFFIXES = ('-password', '-passwd', '-pwd', '-secret', '-private-key', '-key-string')
NOT_SECRET_PATHS = ('gui-dashboard',)        # dashboard widgets use `key` as a field name
SNMP_COMMUNITY = 'system snmp community'   # its `set name` is the v1/v2c community string

HTTP_HEADERS = 'http-headers'              # automation actions: `set key "Authorization"`, `set value …`
PLAIN_HEADERS = frozenset({'accept', 'content-type', 'user-agent', 'host'})
# `diagnose debug config-error-log read`: >>> "set" "psksecret" "value" @ root.vpn…
ERRLOG_RE = re.compile(r'("set" "([A-Za-z0-9_-]+)" )(".*?")(?=\s*(?:@|$))')
SET_RE = re.compile(r'^(\s*set\s+)([A-Za-z0-9_-]+)(\s+)(.+?)\s*$')
IKE_KEY = RegexRule(re.compile(
    r'\b(?:SKEYSEED|SK_[a-z]{1,3}|PSK|psk|pre-?shared[- _]?key|shared secret|'
    r'enc[- _]key|auth[- _]key|integ[- _]key|ESP[- _]key|AH[- _]key)(?:\s*[:=]\s*|\s+)'
    r'(?!<masked|<hex)((?=[^\s"]*\d)[A-Za-z0-9+/=:._-]{8,})'), category='ike')  # a digit: not "mismatch"


def is_secret(path, key, val):
    """The FortiOS rule for one parsed `set key val` at config path `path`."""
    if val.startswith('ENC '):
        return True
    if any(n in path for n in NOT_SECRET_PATHS):
        return False
    if path.rsplit('/', 1)[-1] == HTTP_HEADERS:
        return key == 'value'
    if key == 'name' and (path == SNMP_COMMUNITY or path.endswith('/' + SNMP_COMMUNITY)):
        return True
    return key in SECRET_KEYS or key.startswith('hostkey-') or key.endswith(SECRET_SUFFIXES)


class Lines:
    def __init__(self):
        self.path = []
        self.header = ''          # the name of the HTTP header whose value comes next

    def line(self, line, counts):
        s = line.strip()
        if s.startswith('config '):
            self.path.append(s[7:].strip())
        elif s == 'end' and self.path:
            self.path.pop()
        m = SET_RE.match(line)
        if m and m.group(2) == 'key':
            self.header = m.group(4).strip('"').lower()
        if m and m.group(2) == 'value' and self.header in PLAIN_HEADERS:
            return line
        if m and MASK not in m.group(4) and is_secret('/'.join(self.path), m.group(2), m.group(4)):
            counts['set'] += 1
            return m.group(1) + m.group(2) + m.group(3) + MASK
        def logged(e):
            if MASK in e.group(3) or not is_secret('', e.group(2), e.group(3).strip('"')):
                return e.group(0)
            counts['set'] += 1
            return f'{e.group(1)}"{MASK}"'
        return IKE_KEY.mask(ERRLOG_RE.sub(logged, line), counts)


def wrap(cmds, context):
    if context.get('vdom'):
        return ['config vdom', f'edit {context["vdom"]}'] + cmds + ['end']
    if context.get('global'):
        return ['config global'] + cmds + ['end']
    return cmds


# FortiOS pages `get`/`show` output even in an SSH exec, with or without a pty, and has no
# per-session switch (`config system console / set output standard` changes the device). Output
# piped into `grep` is not paged, so a `grep -v` that drops nothing turns the pager off. Measured
# on FortiOS 7.6.9: the same bytes as unpaged output; 7.4.13 full output too. `execute` rejects
# a pipe, and a second grep changes what the first one keeps, so only plain `get`/`show` get it.
UNPAGE = ' | grep -v credveil-unpaged'


def unpage(cmd):
    words = cmd.split()
    if words and words[0].lower() in ('get', 'show') and '|' not in cmd:
        return cmd + UNPAGE
    return cmd


def _phrases(prefix, text):
    return tuple(f'{prefix} {x.strip()}' for x in text.split(','))


# `execute` and `diagnose` act at once and cannot be taken back, so they are listed command by
# command. Not here on purpose: anything that clears, flushes, kills, tests a daemon or recalculates,
# `execute telnet` (it would read the next commands), `diagnose debug application`, and the sniffer levels
# that print packet contents (2, 3, 5, 6: LDAP binds, SNMP communities, HTTP logins of other people).
READ_ONLY = Commands(
    allow=('get', 'show')
    + _phrases('execute', 'ping, ping6, ping-options, ping6-options, traceroute, traceroute-options, tracert6, '
                          'log filter, log display')
    + _phrases('diagnose sys', 'session list, session stat, session full-stat, session filter, session6 list, '
               'session6 stat, session6 filter, ha status, ha history read, ha checksum cluster, ha checksum show, '
               'top-summary, vd list, link-monitor status, ntp status, flash list, logdisk usage, '
               'sdwan health-check, sdwan service, sdwan service4, sdwan service6, sdwan member, sdwan zone, '
               'sdwan neighbor, sdwan sla-log, sdwan intf-sla-log, virtual-wan-link health-check, '
               'virtual-wan-link service, virtual-wan-link member')
    + _phrases('diagnose', 'ip address list, ip arp list, ip route list, ip rtcache list, ipv6 address list, '
               'ipv6 neighbor-cache list, ipv6 route list, netlink interface list, netlink device list, '
               'netlink aggregate list, netlink aggregate name, netlink brctl list, netlink brctl name host, '
               'netlink dstmac list, hardware deviceinfo, hardware sysinfo, autoupdate versions, '
               'npu np6 port-list, npu np6xlite port-list, npu np7 port-list')
    + _phrases('diagnose firewall', 'iprope list, iprope show, iprope lookup, proute list, proute6 list, '
               'ippool list, ippool-all list, ippool-all stats, fqdn list, dynamic list, auth list, '
               'shaper traffic-shaper list, shaper per-ip-shaper list')
    + _phrases('diagnose vpn', 'tunnel list, tunnel stat, ike gateway list, ike config list, ike status, '
               'ike log filter, ike log-filter, ipsec status, ssl list, ssl statistics')
    + _phrases('diagnose debug', 'flow filter, flow filter6, flow show, flow trace stop, enable, disable, reset, '
               'crashlog read, config-error-log read, console timestamp')
    + (re.compile(r'diagnose debug flow trace start6? [0-9]{1,4}'),
       re.compile(r'diagnose sniffer packet [\w./-]+ (?:\'[^\']*\'|"[^"]*"|none) [14] [1-9][0-9]{0,3}(?: [al])?'),
       re.compile(r'diagnose sys top [0-9]{1,3} [0-9]{1,3} [1-9][0-9]?'),
       re.compile(r'fnsysctl ifconfig(?: [\w.-]+)?')),
    filters=frozenset({'grep'}),
    quoted_pipes=True,      # `grep -i "a\|b"`: FortiOS 7.4.13 and 7.6.9 keep a quoted `|`
)

register(Pack(
    name='fortios',
    aliases=('fortigate', 'fortianalyzer', 'faz', 'fortimanager', 'fmg'),
    line_masker=Lines,
    json_secret_keys=SECRET_KEYS,
    fingerprints=fingerprints(r'^#config-version=F', r'^config system global\s*$'),
    headers=fingerprints(r'^#config-version=F'),        # the section alone is in every how-to
    wrap_commands=wrap,
    unpage=unpage,
    read_only=READ_ONLY,
    api=ApiProfile(prefixes=('/api/v2/monitor/', '/api/v2/cmdb/', '/api/v2/log/'),
                   context_param='vdom', forbidden_params=('access_token',)),
))
