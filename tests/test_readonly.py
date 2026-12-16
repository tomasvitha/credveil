"""Read-only devices: what may be sent, per vendor, and that a refused command never reaches SSH.

Run from the repo root: python -m unittest discover tests
"""
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from credveil import cli, connectors, packs, readonly  # noqa: E402
from credveil.connectors import Result  # noqa: E402

UNPAGE = ' | grep -v credveil-unpaged'          # FortiOS: output piped into grep is not paged

ALLOWED = {
    'nxos': ('show version', 'SHOW  vlan id 9', 'show running-config | section bgp', 'ping 192.0.2.1 vrf management',
             'show mac address-table vlan 9 | include Po1 | count', 'show vpc | json-pretty', 'terminal length 0',
             'traceroute 192.0.2.1', 'show interface trunk | no-more'),
    'ios': ('show ip route', 'show running-config | section router bgp', 'ping 192.0.2.1 repeat 5', 'terminal length 0'),
    'aos-cx': ('show vsx status', 'show interface brief | include up', 'no page', 'ping 192.0.2.1'),
    'fortios': ('get system status', 'show full-configuration system interface | grep -f port1',
                'execute ping 192.0.2.1', 'execute ping-options count 3', 'execute log display',
                "diagnose sniffer packet port1 'host 192.0.2.1 and port 179' 4 20 l",
                'diagnose sniffer packet any "icmp" 4 10', 'diagnose debug flow filter addr 192.0.2.1',
                'diagnose debug flow trace start 20', 'diagnose debug enable', 'diagnose debug disable',
                'diagnose debug reset', 'diagnose sys session filter clear', 'diagnose vpn tunnel list name HQ',
                'diagnose sys top 5 20 1', 'get system status | grep -i "hostname\\|version\\|current HA"',
                "get system status | grep -i 'hostname\\|version'", 'get system status | grep "it\'s\\|x"'),
}
REFUSED_EVERYWHERE = ('configure terminal', 'conf t', 'reload', 'write memory', 'showtech', 'sh version', '', ' ',
                      'show version ; configure terminal', 'show version;reload', 'show version\nreload',
                      'show version\rreload', 'show version reload', 'show version\x08', 'show version\treload',
                      'show running-config > bootflash:x', 'show running-config >> x', 'show version | ',
                      'show version | tee x', 'show version | include "a;b"', 'show version | include a | redirect x',
                      'show version `reload`', '-oProxyCommand=touch /tmp/x', 'do show version', 'no show', '| show')
REFUSED = {
    'nxos': ('show version | vsh', 'show version | less', 'show version | sed "w x"', 'show version | email x',
             'show version | sort -o x', 'run bash', 'bash', 'python', 'guestshell', 'copy running-config startup-config',
             'clear counters', 'debug ip bgp all', 'show tech-support', 'show tech', 'show tec details', 'show tech-support details | no-more',
             'install all nxos x', 'terminal event-manager bypass', 'attach module 1', 'reload module 1',
             'no page', 'show run | include a|b', 'show run | include "a|vsh"'),
    'ios': ('show running-config | redirect tftp://192.0.2.9/x', 'show version | append flash:x', 'tclsh', 'more x',
            'show version | include "a|redirect x"',
            'show version | format x', 'show tech-support', 'show tech', 'copy run start', 'debug all', 'test crash'),
    'aos-cx': ('show tech all local-file', 'show tec all local-file', 'show version | redirect x', 'no pager', 'no page x', 'start-shell',
               'boot system', 'no vlan 10', 'diagnostics'),
    'fortios': ('config system global', 'end', 'execute reboot', 'execute telnet 192.0.2.1', 'execute log delete-all',
                'execute backup config flash', 'execute date 2026-01-01', 'diagnose sys session clear',
                'diagnose sys kill 9 100', 'diagnose vpn tunnel flush', 'diagnose vpn ike gateway clear',
                'diagnose test application dnsproxy 99', 'diagnose sys ha reset-uptime',
                'diagnose sys ha checksum recalculate', 'diagnose firewall iprope clear', 'diagnose ip arp delete p x',
                'diagnose debug application ike -1', 'diagnose sniffer packet any', "diagnose sniffer packet any 'icmp' 4",
                "diagnose sniffer packet any 'icmp' 4 0", "diagnose sniffer packet any 'port 389' 6 100 l",
                "diagnose sniffer packet any 'port 389' 3 100", "diagnose sniffer packet any 'icmp' 4 99999",
                'diagnose debug flow trace start', 'diag sys session list', 'exec ping 192.0.2.1',
                'fnsysctl ifconfig port1 down', 'fnsysctl kill 1', 'get system status | tee',
                'get system status | grep "a|b" | tee x', 'get system status | grep "a | tee x',
                'get "x|y" | grep a', 'get system status | grep "a\\" | tee "', "get system status | grep 'a\\' | tee '",
                'get system status | grep a|tee', 'show "x | grep y"',
                'get system status | grep "a\\"b" | tee "c" "', "get system status | grep 'a\\'b' | tee 'c' '",
                'get system status | grep "a|b"', "get system status | grep 'a|b'", 'get system status | grep a"|b"',
                'get system status | grep "a\\\\|b"', 'get system status | grep "a|execute reboot"'),
}


class Lists(unittest.TestCase):
    def test_diagnostics_pass(self):
        for vendor, cmds in ALLOWED.items():
            for c in cmds:
                with self.subTest(f'{vendor}: {c}'):
                    self.assertIsNone(readonly.reason(c, packs.get(vendor).read_only))

    def test_everything_else_is_refused(self):
        for vendor in ALLOWED:
            for c in REFUSED_EVERYWHERE + REFUSED[vendor]:
                with self.subTest(f'{vendor}: {c!r}'):
                    self.assertIsNotNone(readonly.reason(c, packs.get(vendor).read_only))

    def test_a_system_without_a_list_takes_only_the_operators_phrases(self):
        for vendor in ('generic', 'junos', 'comware', 'routeros', 'aos-s', 'eos'):
            self.assertIsNone(packs.get(vendor).read_only)
        self.assertIsNotNone(readonly.reason('show version', None))
        self.assertIsNone(readonly.reason('show version', None, ['show']))
        for c in ('show version | match x', 'show $(reboot)', 'show [reboot]', 'show & reboot', 'show {x}'):
            self.assertIsNotNone(readonly.reason(c, None, ['show']), c)

    def test_operator_phrases_extend_the_list_but_not_the_form(self):
        nx, extra = packs.get('nxos').read_only, ['show tech-support', 'ethanalyzer local']
        self.assertIsNone(readonly.reason('show tech-support vpc', nx, extra))
        self.assertIsNone(readonly.reason('ethanalyzer local interface mgmt', nx, extra))
        for c in ('ethanalyzer', 'ethanalyzer localx', 'show tech-support > bootflash:x', 'ethanalyzer local ; reload'):
            self.assertIsNotNone(readonly.reason(c, nx, extra), c)


class Run(unittest.TestCase):
    """Through the CLI: what reaches the transport."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ['CREDVEIL_HOME'] = self.tmp.name
        self.sent = []

    def tearDown(self):
        os.environ.pop('CREDVEIL_HOME', None)
        self.tmp.cleanup()

    def run_cli(self, device, *argv, stdin=''):
        with open(os.path.join(self.tmp.name, 'inventory.toml'), 'w') as fh:
            fh.write('[device.d]\nhost = "192.0.2.14"\n' + device)
        out, err, old = io.StringIO(), io.StringIO(), sys.stdin
        ssh = SimpleNamespace(run=lambda d, cmds, t: self.sent.append(cmds) or Result('ok\n', '', 0),
                              missing_pin=lambda d: [])
        sys.stdin = io.StringIO(stdin)
        try:
            with connectors.use('ssh', ssh), redirect_stdout(out), redirect_stderr(err):
                rc = cli.main(list(argv))
        finally:
            sys.stdin = old
        return rc, out.getvalue(), err.getvalue()

    def test_read_only_is_the_default(self):
        rc, out, err = self.run_cli('vendor = "nxos"\n', 'run', 'd', '-c', 'reload')
        self.assertEqual((rc, out, self.sent), (cli.EXIT_REFUSED, '', []))
        self.assertIn('read-only', err)
        self.assertEqual(self.run_cli('vendor = "nxos"\n', 'run', 'd', '-c', 'show version')[0], 0)
        self.assertEqual(self.sent, [['show version']])

    def test_one_refused_command_stops_the_batch_also_from_stdin(self):
        rc, _, err = self.run_cli('vendor = "nxos"\n', 'run', 'd', stdin='show version\nreload\nshow clock\n')
        self.assertEqual((rc, self.sent), (cli.EXIT_REFUSED, []))
        self.assertIn("'reload'", err)
        self.assertNotIn("'show clock'", err)

    def test_a_line_break_inside_one_argument(self):
        self.assertEqual(self.run_cli('vendor = "ios"\n', 'run', 'd', '-c', 'show clock\nreload')[0], cli.EXIT_REFUSED)
        self.assertEqual(self.sent, [])

    def test_operator_lifts_it(self):
        self.assertEqual(self.run_cli('vendor = "nxos"\nread_only = false\n', 'run', 'd', '-c', 'reload')[0], 0)
        self.assertEqual(self.sent, [['reload']])

    def test_operator_extends_it(self):
        dev = 'vendor = "junos"\nallow = ["show"]\n'
        self.assertEqual(self.run_cli(dev, 'run', 'd', '-c', 'show bgp summary')[0], 0)
        self.assertEqual(self.run_cli(dev, 'run', 'd', '-c', 'request system reboot')[0], cli.EXIT_REFUSED)
        self.assertEqual(self.sent, [['show bgp summary']])

    def test_a_wrong_value_is_an_error_not_a_writable_device(self):
        for bad in ('read_only = "false"', 'read_only = 0', 'allow = "show"', 'allow = [""]', 'allow = [1]', 'vdoms = "root"'):
            with self.subTest(bad):
                self.assertEqual(self.run_cli(f'vendor = "nxos"\n{bad}\n', 'run', 'd', '-c', 'reload')[0], cli.EXIT_USAGE)
        self.assertEqual(self.sent, [])

    def test_vdom_must_be_listed_because_edit_creates_it(self):
        dev = 'vendor = "fortios"\nvdoms = ["root"]\n'
        for vdom in ('roott', 'x\nconfig system global', 'ROOT'):
            rc, _, err = self.run_cli(dev, 'run', 'd', '--vdom', vdom, '-c', 'get router info bgp summary')
            self.assertEqual((rc, self.sent), (cli.EXIT_REFUSED, []), vdom)
            self.assertIn('vdoms', err)
        self.assertEqual(self.run_cli(dev, 'run', 'd', '--vdom', 'root', '-c', 'get system status')[0], 0)
        self.assertEqual(self.run_cli(dev, 'run', 'd', '--global', '-c', 'get system status')[0], 0)
        self.assertEqual(self.sent, [['config vdom', 'edit root', 'get system status' + UNPAGE, 'end'],
                                     ['config global', 'get system status' + UNPAGE, 'end']])

    def test_fortios_get_and_show_are_sent_unpaged(self):
        cmds = ['get system status', 'show firewall policy', 'get system status | grep -i "a\\|b"',
                'execute ping 192.0.2.1', 'diagnose sys ha status']
        rc, _, _ = self.run_cli('vendor = "fortios"\n', 'run', 'd', *[x for c in cmds for x in ('-c', c)])
        self.assertEqual(rc, 0)
        self.assertEqual(self.sent, [[cmds[0] + UNPAGE, cmds[1] + UNPAGE] + cmds[2:]])
        self.run_cli('vendor = "nxos"\n', 'run', 'd', '-c', 'show version')
        self.assertEqual(self.sent[-1], ['show version'])      # only a pack that defines it

    def test_the_wrapper_cannot_be_typed(self):
        rc = self.run_cli('vendor = "fortios"\n', 'run', 'd', '-c', 'config global', '-c', 'get system status')[0]
        self.assertEqual((rc, self.sent), (cli.EXIT_REFUSED, []))

    def test_refusal_names_the_branch_of_the_list(self):
        err = self.run_cli('vendor = "fortios"\n', 'run', 'd', '-c', 'diagnose sys kill 9 1')[2]
        self.assertIn('diagnose sys session list', err)
        self.assertNotIn('execute ping', err)
        self.assertIn('execute', err)

    def test_status_and_list_show_the_access(self):
        for dev, word in (('vendor = "nxos"\n', 'read-only'), ('vendor = "nxos"\nread_only = false\n', 'FULL ACCESS'),
                          ('vendor = "junos"\n', 'read-only, empty list')):
            for cmd in ('status', 'list'):
                self.assertIn(word, self.run_cli(dev, cmd)[1], (dev, cmd))


if __name__ == '__main__':
    unittest.main()
