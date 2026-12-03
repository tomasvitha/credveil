"""Diagnostic text that looks a little like a credential and must come out unchanged.

Most lines were eaten by a draft of the credential-family rules. `BOTH` holds for every pack and
for the output net; `NET` only for the net, which also sees source code and documentation.

Run from the repo root: python -m unittest discover tests
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from credveil.mask import Masker, net_mask  # noqa: E402

PACKS = ('generic', 'cli', 'nxos', 'fortios', 'routeros')

BOTH = (
    # long hyphenated names: mixed case and digits, but no opaque run
    '    edit "Azure-Prod-WestEurope-2_VNET-Spoke-01_Subnet-App-03"',
    '-rw-r--r-- 1 f f 12 20261127-ACME_Main-FW_HQ-DC1-DC2_Config_Export_Final.xlsx',
    'class TestFortiOS74_MaskingOfTunnelListOutput_WithVDOM2',
    'mcp__1a59c906-04da-521d-bda7-7f71b9f9e01c__batch',
    # URLs: ports, templates, addresses, userinfo without a password
    'GET https://proxy.local:8080/path@v1',
    'GET https://[2001:db8::1]:8443/a user@host',
    '{"url":"http://fw1:8443","mail":"a@b"}',
    'http://fw1:8443,mail=a@b',
    'http://fw1:8443?mail=a@b',
    'ssh://git@host:22/x',
    'url = f"https://{user}:{pw}@{host}/x"',
    'postgres://u:${DB_PASSWORD}@db',
    'https://$USER:$PASS@$HOST/x',
    'curl https://<user>:<password>@host/',
    # hash schemes without a digest
    '$argon2id$v=19$m=65536',
    'pbkdf2_sha256$<iterations>$<salt>$<hash>',
    'algorithm {MD5}checksum',
    # token prefixes inside names
    'disk-sk-hynix-pc801-nvme-2000gm-abc0123456789',
    'site ASIAPAC0SINGAPORE001',
    '{"ssh-access-key": "enable"}',
)

NET = (
    'set name "VPN-Site-To-Site_HQ-North-01_BRANCH-South-02_Backup"',
    'GET https://api:p4ssw0rd@host/x',          # URL userinfo is a Masker rule only
)


class MustStay(unittest.TestCase):
    def test_every_pack(self):
        for pack in PACKS:
            for line in BOTH:
                with self.subTest(f'{pack}: {line}'):
                    self.assertEqual(Masker(pack).text(line), line)

    def test_net(self):
        for line in BOTH + NET:
            with self.subTest(line):
                self.assertEqual(net_mask(line), line)

    def test_second_pass_counts_nothing(self):
        text = ('value: $argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG\n'
                'GET https://api:p4ssw0rd@host/x\nuserPassword {SSHA}5en6G6MezRroT3XKqkdPOmY/BfQ=\n')
        once = Masker('generic').text(text)
        again = Masker('generic')
        self.assertEqual(again.text(once), once)
        self.assertEqual(sum(again.counts.values()), 0)


if __name__ == '__main__':
    unittest.main()
