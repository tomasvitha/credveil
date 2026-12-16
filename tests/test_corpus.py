"""Corpus of vendor output shapes: every case names what must go and what must stay.

Values are synthetic; the shapes follow real command output (noted per case) or config input
syntax. A leak found in the field becomes a case here first, then a rule. So does over-masking.

Run from the repo root: python -m unittest discover tests
"""
import base64
import os
import sys
import unittest
from typing import NamedTuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from credveil.mask import Masker, mask_any, net_mask  # noqa: E402


class Case(NamedTuple):
    source: str          # the command or config form that produces this text
    vendor: str
    text: str
    secrets: tuple
    keep: tuple = ()


LEAKS = [
    Case('IOS show crypto isakmp key', 'ios',
         'Keyring      Hostname/Address                            Preshared Key\n\n'
         'default      192.0.2.10                                  PskKey123\n'
         'default      198.51.100.7                                Other9Psk\n',
         ('PskKey123', 'Other9Psk'), ('192.0.2.10', '198.51.100.7', 'Keyring')),
    Case('IOS running-config snmp-server host', 'ios',
         'snmp-server host 10.1.1.1 version 2c s3cretRO\nsnmp-server host 10.1.1.2 traps version 2c Trap5Comm\n'
         'snmp-server host 10.1.1.3 informs version 3 priv v3user\n',
         ('s3cretRO', 'Trap5Comm'), ('10.1.1.1', 'version 3 priv v3user')),
    Case('IOS HSRP authentication', 'ios',
         'interface Vlan10\n standby 1 authentication md5 key-string HsrpKey1\n'
         ' standby 2 authentication HsrpTxt1\n vrrp 3 authentication text VrrpTxt1\n',
         ('HsrpKey1', 'HsrpTxt1', 'VrrpTxt1'), ('standby 1 authentication md5 key-string',)),
    Case('IOS IKEv2 keyring', 'ios',
         'crypto ikev2 keyring K\n peer P\n  address 192.0.2.9\n  pre-shared-key local Local1Psk\n'
         '  pre-shared-key remote Remote1Psk\n',
         ('Local1Psk', 'Remote1Psk'), ('address 192.0.2.9',)),
    Case('IOS SNMPv3 user (input syntax)', 'ios',
         'snmp-server user u grp v3 auth sha AuthPw123 priv aes 128 PrivPw456\n',
         ('AuthPw123', 'PrivPw456'), ('snmp-server user u grp v3 auth sha',)),
    Case('IOS key ids before md5', 'ios',
         'ntp authentication-key 1 md5 NtpKey1 7\n ip ospf message-digest-key 1 md5 7 0822455D0A16\n',
         ('NtpKey1', '0822455D0A16'), ('authentication-key 1 md5', 'message-digest-key 1 md5')),
    Case('SNMP community statements (config), four syntaxes', 'cli',
         'snmp-server community Comm1RO ro\nno snmp-server community Comm2Old\n'
         'snmp-agent community write Comm3Rw\nset snmp community Comm4Jun authorization read-only\n',
         ('Comm1RO', 'Comm2Old', 'Comm3Rw', 'Comm4Jun'), ('snmp-server community', 'authorization read-only')),
    Case('FortiOS show system snmp community (global and in a VDOM wrapper)', 'fortios',
         'config system snmp community\n    edit 1\n        set name "FgComm1"\n        config hosts\n'
         '            edit 1\n                set ip 192.0.2.50 255.255.255.255\n            next\n'
         '        end\n        set query-v2c-port 161\n    next\n    edit 2\n        set name FgComm2\n    next\nend\n'
         'config global\nconfig system snmp community\n    edit 3\n        set name "FgComm3"\n    next\nend\nend\n'
         'config router community-list\n    edit "CL-1"\n        config rule\n            edit 1\n'
         '                set action permit\n                set match "65000:100"\n            next\n'
         '        end\n    next\nend\nconfig system snmp user\n    edit "snmpv3mon"\n        set status enable\n'
         '    next\nend\n',
         ('FgComm1', 'FgComm2', 'FgComm3'),
         ('set ip 192.0.2.50 255.255.255.255', 'set query-v2c-port 161', 'edit "CL-1"', 'set match "65000:100"',
          'edit "snmpv3mon"')),
    Case('Comware simple authentication', 'comware', ' authentication-mode simple plain SimplePw1\n',
         ('SimplePw1',), ('authentication-mode simple plain',)),
    Case('FortiOS manual IPsec keys', 'fortios',
         'config vpn ipsec manualkey\n    edit "m"\n        set authkey 0102030405060708-090a0b0c0d0e0f10\n'
         '        set enckey 1112131415161718-191a1b1c1d1e1f20\n        set localspi 0x100\n',
         ('0102030405060708', '1112131415161718'), ('set localspi 0x100',)),
    Case('values with punctuation, a qualifier before the value', 'ios',
         'username a password 0 Zx9kLm2q,\ncrypto isakmp key Ab12Cd34: address 192.0.2.1\n'
         'Password (encrypted): Xy12Zw34\nenable password 123\n',
         ('Zx9kLm2q', 'Ab12Cd34', 'Xy12Zw34', 'password 123'), ('address 192.0.2.1',)),
    Case('Junos SNMP community in a group', 'junos',
         'set groups G snmp community GrpComm authorization read-only\n', ('GrpComm',)),
    Case('key table with a rule line, a ragged row and an address header', 'ios',
         'Keyring      Hostname/Address                            Preshared Key\n'
         '------------------------------------------------------------------\n'
         'default      192.0.2.10                                  PskKey123\n'
         'default 198.51.100.7 Other9Psk\n'
         'default      198.51.100.8                                Third8Psk\n\n'
         'IPv4 Address       Preshared Key\n192.0.2.10         Psk4Key123\n',
         ('PskKey123', 'Third8Psk', 'Psk4Key123'), ('192.0.2.10',)),
    Case('hexdump with a short last line', 'generic',
         '0x0000:  4500 003c 1c46 4000 4006 b1e6 ac10 0a63\n0x0010:  ac10 0a0c ab12\n'
         'aa bb cc dd ee ff 00 11\n22 33 4a\n', ('ab12', '4a', 'b1e6')),
    Case('IOS autonomous AP wpa-psk', 'ios', ' wpa-psk ascii 0 WifiPass123\n', ('WifiPass123',)),
    Case('AOS-CX SNMPv3 user (input syntax)', 'aos-cx',
         'snmpv3 user u auth sha auth-pass plaintext AuthCx1 priv aes priv-pass plaintext PrivCx1\n',
         ('AuthCx1', 'PrivCx1'), ('snmpv3 user u auth sha',)),
    Case('AOS-CX show running-config json', 'aos-cx',
         '{\n  "password": "Hunter2Json",\n  "psk": "Psk1abc",\n  "name": "core-1"\n}\n',
         ('Hunter2Json', 'Psk1abc'), ('"name": "core-1"',)),
    Case('Comware SNMPv3 user (input syntax)', 'comware',
         'snmp-agent usm-user v3 u g authentication-mode sha AuthCw1 privacy-mode aes128 PrivCw1\n',
         ('AuthCw1', 'PrivCw1'), ('snmp-agent usm-user v3 u g',)),
    Case('aligned or labelled values', 'ios',
         'neighbor 192.0.2.2 password\tBgpTab1\nneighbor 192.0.2.3  password  BgpDbl1\n'
         'Password: Hunter2Echo\nsecret: Hunter2Col\npassword=Hunter2Eq\n',
         ('BgpTab1', 'BgpDbl1', 'Hunter2Echo', 'Hunter2Col', 'Hunter2Eq'), ('neighbor 192.0.2.3',)),
    Case('quoted value with spaces', 'fortios', '    set password "Pl@in Pw 99"\n', ('Pl@in', 'Pw 99')),
    Case('Junos curly with SECRET-DATA', 'junos',
         'authentication-key "$9$Hk5FCtO-dsYoaREyKvL7-dVwYgJGi.5Q"; ## SECRET-DATA\n',
         ('Hk5FCtO', 'dVwYgJGi', 'SECRET-DATA'), ('authentication-key',)),
    Case('shell env and headers', 'generic',
         'export DB_PASSWORD=Hunter2Env\n$env:API_TOKEN = "Tok3nPwsh"\nAuthorization: Bearer abcDEF123ghiJKL456\n'
         'X-Api-Key: Key9ApiXyz\npassword: YamlPw1\n',
         ('Hunter2Env', 'Tok3nPwsh', 'abcDEF123ghiJKL456', 'Key9ApiXyz', 'YamlPw1'), ('export DB_PASSWORD=',)),
    Case('Zabbix/Kimai-style JSON in text', 'generic',
         '{"result": {"tls_psk": "0123abcdPsk", "api_token": "Kimai7Tok", "host": "srv1"}}\n',
         ('0123abcdPsk', 'Kimai7Tok'), ('"host": "srv1"',)),
    Case('PuTTY key file', 'generic',
         'PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\n'
         'AAAAIPlantedPuttyPrivLine48charsAbCdEf0123456789xy\nPrivate-MAC: 0f' + '1a' * 31 + '\n',
         ('PlantedPuttyPriv',), ('Encryption: none',)),
    Case('session JWT in a log dump', 'generic',
         '2026-11-27T10:00:00Z INFO login ok, token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.'
         'eyJzdWIiOiJhZG1pbiIsInZkIjoicm9vdCJ9.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U seen\n',
         ('eyJhbGciOiJIUzI1NiI', 'dozjgNryP4J3jVmN'), ('INFO login ok, token',)),
    Case('hash export with an argon2 and an LDAP digest', 'generic',
         'ro:$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$RdescudvJCsgt3ub+b+dWRWJTmaaJObG\n'
         'cn=admin: {SSHA}5en6G6MezRroT3XKqkdPOmY/BfQ=\n',
         ('RdescudvJCsgt3ub', '5en6G6MezRroT3XK'), ('argon2id', '{SSHA}', 'cn=admin')),
    Case('URL-safe session token', 'generic',
         'SESSION=8fJ2kLmQ_9xYzAbC-dEfGhIjKlMnOpQrStUvWxYz0123456789\n',
         ('8fJ2kLmQ_9xYzAbC',), ('SESSION=',)),
    Case('NX-OS SNMPv3 users (privacy without an algorithm, SHA-2 names)', 'nxos',
         'snmp-server user a network-operator auth sha256 NxAuth1 priv NxPriv1\n'
         'snmp-server user b network-operator auth sha-256 NxAuth2 priv aes-256 NxPriv2 localizedV2key\n'
         'snmp-server user c network-operator auth sha-512 NxAuth3 priv aes-128 NxPriv3 engineID 128:0:0:9:3\n'
         'snmp-server user d network-operator auth md5 NxAuth4 priv aesNxPriv4 localizedkey\n',
         ('NxAuth1', 'NxPriv1', 'NxAuth2', 'NxPriv2', 'NxAuth3', 'NxPriv3', 'NxAuth4', 'NxPriv4'),
         ('snmp-server user a network-operator auth sha256', 'priv aes-128', 'engineID 128:0:0:9:3', 'localizedV2key')),
    Case('NX-OS key chains (MACsec, tunnel encryption), also as shown', 'nxos',
         'key chain KC macsec\n  key 1000\n    key-octet-string 7 0728305f4f0c cryptographic-algorithm AES_256_CMAC\n'
         'key chain OSPF\n  key 70000\n    key-string 7 070c285f4d06\n'
         'Key-Chain OSPF\n  Key 1 -- text 7 "0a1b2c3dshow"\n',
         ('0728305f4f0c', '070c285f4d06', '0a1b2c3dshow'),
         ('  key 1000\n', '  key 70000\n', 'cryptographic-algorithm AES_256_CMAC', 'Key 1 -- text 7')),
    Case('NX-OS FHRP authentication inside the group', 'nxos',
         'interface Vlan10\n  hsrp 10\n    authentication text NxHsrp1\n  hsrp 11\n'
         '    authentication md5 key-string NxHsrp2\n  vrrp 5\n    authentication text NxVrrp1\n'
         '    Authentication text "NxShown1"\nauthentication text NxFlat1\n',     # flattened: no indent
         ('NxHsrp1', 'NxHsrp2', 'NxVrrp1', 'NxShown1', 'NxFlat1'), ('  hsrp 10\n', 'authentication md5 key-string')),
    Case('NX-OS/IOS MSDP and LDP passwords behind an address', 'nxos',
         'ip msdp password 192.0.2.9 3 NxMsdp1\nip msdp password 192.0.2.8 NxMsdp2\n'
         'ip msdp password peer 192.0.2.7 7 IosMsdp3\nmpls ldp password option 1 for ACL1 7 NxLdp1\n',
         ('NxMsdp1', 'NxMsdp2', 'IosMsdp3', 'NxLdp1'), ('password 192.0.2.9 3', 'peer 192.0.2.7', 'option 1 for ACL1')),
    Case('NX-OS BFD, CTS and master keys, PKCS#12 password', 'nxos',
         'bfd authentication keyed-sha1 keyid 2 hex-key 4e784266\n  sap pmk NxSap1abcdef modelist gcm-encrypt\n'
         'key config-key ascii NxMaster1\ncrypto ca import T1 pkcs12 bootflash:x.p12 NxP12pw\n',
         ('4e784266', 'NxSap1abcdef', 'NxMaster1', 'NxP12pw'), ('keyid 2', 'modelist gcm-encrypt', 'bootflash:x.p12')),
    Case('NX-OS accounts, AAA servers, vPC-side protocols', 'nxos',
         'username admin password 5 $5$NXSALT$NxHash1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  role network-admin\n'
         'tacacs-server host 192.0.2.1 key 7 "NxTac1" timeout 5\nradius-server key 0 NxRad1\n'
         'snmp-server community NxComm1 group network-operator\n'
         'snmp-server host 192.0.2.2 traps version 2c NxTrap1 udp-port 163\n'
         'router bgp 65001\n  neighbor 192.0.2.3\n    password 3 a667d47acc18ea6b\n'
         'fcsp dhchap password 7 NxFcsp1\nvtp password NxVtp1\n',
         ('NxHash1', 'NxTac1', 'NxRad1', 'NxComm1', 'NxTrap1', 'a667d47acc18', 'NxFcsp1', 'NxVtp1'),
         ('role network-admin', 'timeout 5', 'group network-operator', 'udp-port 163', 'neighbor 192.0.2.3')),
    Case('IOS enable password per level, 9800 PSK, DMVPN, IS-IS', 'ios',
         'enable password level 15 7 EnLvl1pw\nenable secret level 5 0 EnLvl2pw\n'
         ' security wpa psk set-key ascii 0 WlcPsk1x\n ip nhrp authentication NhrpKey1\n'
         ' area-password IsisArea1\n domain-password IsisDom1 authenticate snp validate\n',
         ('EnLvl1pw', 'EnLvl2pw', 'WlcPsk1x', 'NhrpKey1', 'IsisArea1', 'IsisDom1'),
         ('level 15 7', 'psk set-key ascii 0', 'authenticate snp validate')),
    Case('AOS-S encrypt-credentials', 'aos-s', 'radius-server host 192.0.2.1 encrypted-key "Abc1defghijk="\n',
         ('Abc1defghijk',), ('host 192.0.2.1',)),
    Case('Comware RADIUS scheme and IS-IS', 'comware',
         ' key authentication simple CwAuth1\n key accounting simple CwAcct1\n key authentication CwOld1\n'
         ' area-authentication-mode md5 plain CwIsis1\n',
         ('CwAuth1', 'CwAcct1', 'CwOld1', 'CwIsis1'), ('key accounting simple',)),
    Case('RouterOS dotted parameters and wrapped lines', 'routeros',
         '/interface wifi\nset [ find ] configuration.ssid=x security.passphrase="Wifi Pass1" disabled=no\n'
         '/ppp secret\nadd name=a password=\\\n    RosCut1 service=l2tp\nadd name=b password=\\\n    "Ros Cut2" service=l2tp\n'
         'add name=c password="Ros Cu\\\n    t3tail x" service=pptp\nadd name=d password=RosCu\\\n    t4tail service=sstp\n'
         '/snmp community\nset [ find default=yes ] name=\\\n    RosComm5\n/ip route\nadd dst-address=10.0.0.0/8 gateway=10.1.1.1\n',
         ('Wifi', 'Pass1', 'RosCut1', 'Ros Cut2', 'Cut2', 'Ros Cu', 't3tail', 'RosCu', 't4tail', 'RosComm5'),
         ('configuration.ssid=x', 'disabled=no', 'service=l2tp', 'service=pptp', 'service=sstp', 'gateway=10.1.1.1')),
    Case('FortiOS automation actions', 'fortios',
         'config system automation-action\n    edit "t"\n        set uri "hooks.slack.com/services/T0AB12CD3/B0AB12CD3/PlantedHook0123456789"\n'
         '        config http-headers\n            edit 1\n                set key "X-Auth"\n                set value "HdrTok1"\n'
         '            next\n            edit 2\n                set key "Content-Type"\n                set value "application/json"\n',
         ('PlantedHook', 'HdrTok1'), ('hooks.slack.com/services/', 'set key "X-Auth"', 'application/json')),
    Case('FortiOS plain-text keys and the config error log', 'fortios',
         'config user tacacs+\n    edit "t"\n        set secondary-key PlainSec1\n'
         '>>> "set" "psksecret" "ErrLog1" @ root.vpn.ipsec.phase1-interface.x:failed command (error -61)\n'
         '>>> "set" "snmp-index" "24" @ global.system.interface.x:command parse error (error -61)\n',
         ('PlainSec1', 'ErrLog1'), ('"snmp-index" "24"', 'phase1-interface.x')),
    Case('FortiOS diagnose vpn ike gateway list, IKEv1', 'fortios',
         '  proposal: aes128-sha256\n  key: 0f1e2d3c4b5a6978-8796a5b4c3d2e1f0\n  lifetime/rekey: 86400/3000\n',
         ('0f1e2d3c4b5a6978', '8796a5b4c3d2e1f0'), ('proposal: aes128-sha256', 'lifetime/rekey')),
    Case('hexdump -C', 'generic', '00000000  70 61 73 73 3d 50 6c 61  6e 74 65 64 48 43 0a 41  |pass=PlantedHC.A|\n'
         '00000010  42 43 0a                                          |BC.|\n', ('PlantedHC', '70 61 73', '|BC.|')),
    Case('packet dump with its text column', 'fortios',
         "2.5 port1 in 192.0.2.1.40000 -> 192.0.2.9.389: psh 1 ack 2\n"
         '0x0000\t 0009 0f89 10ea 5254 0012 3456 0800 4500\t......RT..4V..E.\n'
         '0x0010\t 5041 5353 2050 6c61 6e74 6564 0d0a\t\tPASS.Planted..\n0x0020\t 6564 3120 78\t\t\ted1.x\n\n'
         '3.5 port1 in 192.0.2.1.40000 -> 192.0.2.9.389: ack 3\n',
         ('Planted', '5041 5353', 'ed1.x'), ('psh 1 ack 2', '389: ack 3')),
]

# Text that must come out unchanged (diagnostics the masking used to eat).
UNCHANGED = [
    Case('description free text', 'ios',
         'interface Po1\n description password reset portal uplink\n description key account link\n', ()),
    Case('NX-OS config without a secret', 'nxos',
         'snmp-server host 192.0.2.2 use-vrf management\nsnmp-server host 192.0.2.2 filter-vrf default\n'
         'snmp-server host 192.0.2.2 source-interface mgmt0\nsnmp-server host 192.0.2.2 informs version 3 auth admin\n'
         'crypto key param rsa label x modulus 2048\nusername ops passphrase  lifetime 99999 warntime 14 gracetime 7\n'
         '  hsrp 10\n    authentication md5 key-chain KC\nkey chain KC macsec\n  key 1000\n  key 1001\n'
         'ntp trusted-key 1\n  isis authentication key-chain IS-KC level-2\n', ()),
    Case('show crypto key mypubkey', 'ios', 'R1#show crypto key mypubkey rsa\n', ()),
    Case('certificate serial and fingerprint', 'ios',
         '  Certificate Serial Number (hex): 4F1A2B3C4D5E6F708192A3B4C5D6E7F8\n'
         '  SHA1 Fingerprint: 0123456789ABCDEF0123456789ABCDEF01234567\n', ()),
    Case('git log', 'generic', 'commit 3f2a9c1d8b7e6f5a4c3b2a19087f6e5d4c3b2a19\n', ()),
    Case('tunnel key length', 'fortios', '  dec: spi=8a1b2c3d esp=aes key=16\n', ()),
    Case('aaa and syslog prose', 'ios',
         'aaa authentication login default local\n%SEC-6-IPACCESSLOGP: auth failed for user bob\n', ()),
    Case('RouterOS wrapped lines without a secret', 'routeros',
         '/ip firewall filter\nadd action=accept chain=input comment=\\\n    "allow mgmt" src-address=10.0.0.0/8 \\\n    protocol=tcp\n', ()),
    Case('status prose about keys', 'comware', ' key authentication failed\n key authentication required\n', ()),
    Case('registers and counters with an offset', 'generic', '0x0010: 12 errors on port 3\n0x00000001 up\n1000: 10 20 30 40 50 60\n', ()),
    Case('shell without secrets', 'generic',
         'export PATH=/usr/bin\nmax_tokens: 100\npassword_file = "creds/fw1.pw"\n', ()),
]


class Corpus(unittest.TestCase):
    def test_leaks_masked_and_context_kept(self):
        for c in LEAKS:
            with self.subTest(c.source):
                out = Masker(c.vendor).text(c.text)
                for s in c.secrets:
                    self.assertNotIn(s, out, f'{c.source}: secret survived\n{out}')
                for k in c.keep:
                    self.assertIn(k, out, f'{c.source}: over-masked\n{out}')

    def test_diagnostics_unchanged(self):
        for c in UNCHANGED:
            with self.subTest(c.source):
                self.assertEqual(Masker(c.vendor).text(c.text), c.text)


class NetHashes(unittest.TestCase):
    """The output net on arbitrary text: every crypt-like form goes whole."""

    def test_hash_forms(self):
        for line, tail in (
                ('enable secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM', 'X.Hsg'),
                ('enable secret 8 $8$dsYGNam3K1SIJO$7nv/35M/qr6t.dVc7UY9zrJDWRVqncHub1PE9UlMQFs', '7nv/35M'),
                ('authentication-key "$9$Hk5FCtO-dsYoaREyKvL7-dVwYgJGi.5Q";', 'dVwYgJGi'),
                (' password cipher $c$3$PlantedCipherBody0123456789abcdef==', 'PlantedCipher')):
            self.assertNotIn(tail, net_mask(line), line)

    def test_ppk_lines(self):
        body = base64.b64encode(bytes(range(36))).decode()          # 48 chars, an ed25519 line
        out = net_mask(f'Private-Lines: 1\n{body}\nPrivate-MAC: x\n')
        self.assertNotIn(body, out)
        self.assertIn('Private-MAC', out)


class Detection(unittest.TestCase):
    def test_exports_detected(self):
        for head, secret in (('#config-version=FGT60F-7.4.4-FW-build2662\nconfig system admin\n'
                              '    edit "a"\n        set password Plain1Pw\n', 'Plain1Pw'),
                             ('# 2026-11-27 10:00:00 by RouterOS 7.16\n/ppp secret\nadd name=a password=Ros1Pw\n',
                              'Ros1Pw'),
                             ('!Version ArubaOS-CX GL.10.13\nradius-server host 10.1.1.1 key plaintext CxRad1\n',
                              'CxRad1'),
                             ('!Command: show running-config\n!Running configuration last done at: Wed Dec  2 2026\n'
                              'key chain KC\n  key 1000\n    key-octet-string 7 NxOctet1\n', 'NxOctet1')):
            self.assertNotIn(secret, mask_any(head))

    def test_undetected_text_gets_only_the_net(self):
        src = 'password = read_pw()\nkey = "abc"\n'
        self.assertEqual(mask_any(src), src)


if __name__ == '__main__':
    unittest.main()
