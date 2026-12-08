"""Operational output that troubleshooting needs: routing, interfaces, VLANs, state tables.

Nothing here is a credential, so every block must come out byte-identical from its pack and from
the output net. Values are synthetic; the shapes follow the named commands. Over-masking found in
the field becomes a block (or a line) here first, then a rule change.

Run from the repo root: python -m unittest discover tests
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from credveil.mask import Masker, net_mask  # noqa: E402

IOS = {
    'route-map and community-list config': '''\
route-map RM-CUST-IN permit 10
 match community CL-CUSTOMER
 match ip address prefix-list PL-CUST
 set community 65000:100 65000:200 additive
 set community no-export
 set extcommunity rt 65000:100
 set large-community 65000:1:100 additive
 set comm-list CL-STRIP delete
 set local-preference 200
ip community-list standard CL-CUSTOMER permit 65000:100
ip community-list expanded CL-RE permit _65000:1[0-9]+_
ip bgp-community new-format
ip extcommunity-list standard EC-RT permit rt 65000:100
router bgp 65000
 bgp router-id 10.0.0.1
 neighbor 10.0.0.2 remote-as 65001
 neighbor 10.0.0.2 send-community both
 neighbor 10.0.0.2 route-map RM-CUST-IN in
 neighbor 10.0.0.2 ttl-security hops 1
 neighbor 10.0.0.2 ebgp-multihop 2
 address-family l2vpn evpn
  neighbor 10.0.0.2 send-community extended
''',
    'show ip bgp <prefix>': '''\
R1#show ip bgp 10.20.0.0/16
BGP routing table entry for 10.20.0.0/16, version 1042
Paths: (2 available, best #1, table default)
  Advertised to update-groups:
     3
  Refresh Epoch 1
  65001 65010
    10.0.0.2 from 10.0.0.2 (10.255.0.2)
      Origin IGP, metric 0, localpref 200, valid, external, best
      Community: 65000:100 65000:200 no-export
      Extended Community: RT:65000:100 SoO:65000:1
      Large Community: 65000:1:100
      rx pathid: 0, tx pathid: 0x0
R1#show ip bgp community 65000:100
R1#show ip bgp community no-export
R1#show ip bgp community-list CL-CUSTOMER
   Network          Next Hop            Metric LocPrf Weight Path
*> 10.20.0.0/16     10.0.0.2                 0    200      0 65001 65010 i
* i                 10.0.0.6                 0    100      0 65002 65010 i
''',
    'show ip bgp summary / neighbors': '''\
BGP router identifier 10.0.0.1, local AS number 65000
BGP table version is 1042, main routing table version 1042
Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
10.0.0.2        4        65001  120394  120011     1042    0    0 5w3d          412
10.0.0.6        4        65002       0       0        1    0    0 never    Idle
BGP neighbor is 10.0.0.2,  remote AS 65001, external link
  BGP version 4, remote router ID 10.255.0.2
  BGP state = Established, up for 5w3d
  Neighbor capabilities:
    Route refresh: advertised and received(new)
    Four-octets ASN Capability: advertised and received
  Community attribute sent to this neighbor
  Option Flags: nagle, path mtu, md5
  Connection is ECN Disabled, Mininum incoming TTL 0, Outgoing TTL 1
''',
    'show ip route': '''\
Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP
       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area
Gateway of last resort is 10.0.0.2 to network 0.0.0.0
B*    0.0.0.0/0 [20/0] via 10.0.0.2, 5w3d
      10.0.0.0/8 is variably subnetted, 14 subnets, 4 masks
O IA     10.30.0.0/16 [110/20] via 10.1.1.2, 2d03h, GigabitEthernet0/1
D EX     10.40.0.0/16 [170/3072] via 10.1.2.2, 00:12:04, Vlan20
S        10.50.0.0/24 [1/0] via 10.1.1.254
Routing entry for 10.30.0.0/16
  Known via "ospf 1", distance 110, metric 20, type inter area
  Last update from 10.1.1.2 on GigabitEthernet0/1, 2d03h ago
''',
    'ospf state': '''\
Neighbor ID     Pri   State           Dead Time   Address         Interface
10.255.0.2        1   FULL/DR         00:00:36    10.1.1.2        GigabitEthernet0/1
GigabitEthernet0/1 is up, line protocol is up
  Internet Address 10.1.1.1/24, Area 0, Attached via Network Statement
  Process ID 1, Router ID 10.255.0.1, Network Type BROADCAST, Cost: 1
  Cryptographic authentication enabled
    Youngest key id is 1
  Message digest authentication enabled
      No key configured, using default key id 0
  Simple password authentication enabled
router ospf 1
 area 0 authentication message-digest
interface GigabitEthernet0/1
 ip ospf authentication message-digest
 ip ospf authentication key-chain OSPF-KC
 ip ospf network point-to-point
''',
    'key chain and its state': '''\
key chain OSPF-KC
 key 1
  cryptographic-algorithm hmac-sha-256
  accept-lifetime 00:00:00 Jan 1 2026 infinite
 key 2
Key-chain OSPF-KC:
    key 1 -- text "<masked>"
        accept lifetime (always valid) - (always valid) [valid now]
        send lifetime (always valid) - (always valid) [valid now]
''',
    'interfaces and vlans': '''\
GigabitEthernet1/0/1 is up, line protocol is up (connected)
  Hardware is Gigabit Ethernet, address is 0011.2233.4455 (bia 0011.2233.4455)
  Description: uplink core-1 Te1/1/1
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
  Full-duplex, 1000Mb/s, media type is 10/100/1000BaseTX
  5 minute input rate 1234000 bits/sec, 210 packets/sec
     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored
Port      Name               Status       Vlan       Duplex  Speed Type
Gi1/0/1   uplink core-1      connected    trunk      a-full a-1000 10/100/1000BaseTX
VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
10   USERS                            active    Gi1/0/2, Gi1/0/3
20   SERVERS                          active    Gi1/0/10
Port        Vlans allowed on trunk
Gi1/0/1     10,20,30-40
          Mac Address Table
Vlan    Mac Address       Type        Ports
  10    0011.2233.4455    DYNAMIC     Gi1/0/2
Group  Port-channel  Protocol    Ports
1      Po1(SU)         LACP      Gi1/0/1(P)  Gi1/0/2(P)
Interface              IP-Address      OK? Method Status                Protocol
Vlan10                 10.10.0.1       YES NVRAM  up                    up
''',
    'spanning tree, fhrp, lldp, ntp': '''\
VLAN0010
  Spanning tree enabled protocol rstp
  Root ID    Priority    4106
             Address     0011.2233.4400
Interface           Role Sts Cost      Prio.Nbr Type
Gi1/0/1             Root FWD 4         128.1    P2p
Vlan10 - Group 1 (version 2)
  State is Active
  Virtual IP address is 10.10.0.254
  Authentication MD5, key-chain "HSRP-KC"
  Authentication MD5, key-string
  Authentication text, string "<masked>"
  Preemption enabled
Device ID           Local Intf     Hold-time  Capability      Port ID
core-1.example.com  Gi1/0/1        120        B,R             Te1/1/1
ntp authenticate
ntp trusted-key 1
     address         ref clock       st   when   poll reach  delay  offset   disp
*~10.0.0.10       .GPS.            1     33     64   377  1.200   0.512  0.321
''',
    'aaa, crypto and system state': '''\
aaa new-model
aaa authentication login default group tacacs+ local
aaa authorization exec default group tacacs+ local if-authenticated
service password-encryption
password encryption aes
no service password-recovery
% Password required, but none set
% Authentication failed
%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: bob] [Source: 10.1.1.9] [Reason: Login Authentication Failed]
Global IKE policy
Protection suite of priority 10
        encryption algorithm:   AES - Advanced Encryption Standard (256 bit keys).
        hash algorithm:         Secure Hash Standard 2 (256 bit)
        authentication method:  Pre-Shared Key
        Diffie-Hellman group:   #14 (2048 bit)
crypto isakmp policy 10
 encryption aes 256
 hash sha256
 authentication pre-share
 group 14
crypto ipsec transform-set TS esp-aes 256 esp-sha256-hmac
 mode tunnel
Interface: Tunnel1
Session status: UP-ACTIVE
Peer: 192.0.2.9 port 500
  IKEv2 SA: local 192.0.2.1/500 remote 192.0.2.9/500 Active
      Auth sign: PSK, Auth verify: PSK
      Encr: AES-CBC, keysize: 256, PRF: SHA256, Hash: SHA256, DH Grp:14
ip ssh version 2
SSH Enabled - version 2.0
Authentication methods:publickey,keyboard-interactive,password
Authentication timeout: 120 secs; Authentication retries: 3
Minimum expected Diffie Hellman key size : 2048 bits
crypto ikev2 proposal PROP
 encryption aes-cbc-256
 integrity sha256 md5
 group 14
Key name: r1.example.com
 Key type: RSA KEYS
 Storage Device: private-config
key 5 is active
Last password change: never
Password expires: never
snmp-server group RO v3 priv
snmp-server view ALL iso included
User name: monitor
Authentication Protocol: SHA
Privacy Protocol: AES128
''',
}

# SNMP v1/v2c community names in `show` output pass: a weak secret by design, and the word
# `community` cannot be told from a BGP community there. Config statements still mask them.
IOS['show snmp community'] = '''\
Community name: ExampleRO
Community Index: ExampleRO
Community SecurityName: ExampleRO
storage-type: nonvolatile        active
'''

NXOS_EVPN = {
    'nx-os evpn / vxlan': '''\
BGP routing table information for VRF default, address family L2VPN EVPN
Route Distinguisher: 10.255.0.1:32777    (L2VNI 10010)
*>l[2]:[0]:[0]:[48]:[0011.2233.4455]:[0]:[0.0.0.0]/216
                      10.255.1.1                        100      32768 i
      Extcommunity: RT:65000:10010 ENCAP:8 Router MAC:0011.2233.4400
      Community: 65000:100
Interface Peer-IP                                 State LearnType Uptime   Router-Mac
nve1      10.255.1.2                              Up    CP        5w3d     0011.2233.4401
VNI      Multicast-group   State Mode Type [BD/VRF]      Flags
nve1     10010    UnicastBGP        Up    CP   L2 [10]
route-map RM-EVPN permit 10
  set community 65000:100 additive
  match community CL-FABRIC exact-match
vpc domain 1
  role priority 100
  peer-keepalive destination 10.0.0.2 source 10.0.0.1 vrf management
vPC keep-alive status             : peer is alive
key chain KC
  key 1
''',
    'nx-os l2, vpc, interfaces': '''\
VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
9    PLK-MSK                          active    Po1, Po35, Eth1/33
VLAN Type         Vlan-mode
9    enet         CE
Port          Native  Status        Port
              Vlan                  Channel
Eth1/33       1       trnk-bndl     Po33
Port          Vlans Allowed on Trunk
Po33          2-4,9-10
Port          STP Forwarding
Po33          2-4,9-10
        Ports: Po33 is error disabled on 0 vlans
Legend:
        * - primary entry, G - Gateway MAC, (R) - Routed MAC, O - Overlay MAC
        age - seconds since last seen,+ - primary entry using vPC Peer-Link, (T) - True, (F) - False
   VLAN     MAC Address      Type      age     Secure NTFY Ports
---------+-----------------+--------+---------+------+----+------------------
*    9     0009.0f09.0122   dynamic  0         F      F    Po35
+    9     0009.0f09.0320   dynamic  NA        F      F    Po1
VLAN0009
  Spanning tree enabled protocol rstp
  Root ID    Priority    8201
             Address     0023.04ee.be0a
             Cost        1
             Port        4096 (port-channel1)
Interface        Role Sts Cost      Prio.Nbr Type
Po1              Root FWD 1         128.4096 (vPC peer-link) Network P2p
vPC domain id                     : 10
Peer status                       : peer adjacency formed ok
Configuration consistency status  : success
Per-vlan consistency status       : success
Type-2 inconsistency reason       : Consistency Check Not Performed
id    Port          Status Consistency Reason                Active vlans
33    Po33          up     success     success               2-4,9-10
Name                        Type  Local Value            Peer Value
STP Mode                    1     Rapid-PVST             Rapid-PVST
Allowed VLANs               -     2-4,9-10               2-4,9-10
Group Port-       Type     Protocol  Member Ports
      Channel
33    Po33(SU)    Eth      LACP      Eth1/33(P)
Vlan10 - Group 10 (HSRP-V2) (IPv4)
  Local state is Active, priority 110 (Cfged 110), may preempt
  Virtual mac address is 0000.0c9f.f00a (Default MAC)
2026 Dec  3 08:00:01 PLK-H01 %VPC-6-PEER_KEEP_ALIVE_RECV_SUCCESS: In domain 10, vPC peer keep-alive receive is successful
Software
  BIOS: version 05.47
  NXOS: version 10.3(4a) [Maintenance Release]
  NXOS image file is: bootflash:///nxos64-cs.10.3.4a.M.bin
Reason: Reset Requested by CLI command reload
''',
}

AOSCX = {
    'aos-cx bgp, vsx, interfaces': '''\
route-map RM-OUT permit seq 10
     match community-list CL-CUST
     set community 65000:100 additive
     set community no-advertise
ip community-list standard CL-CUST seq 10 permit 65000:100
  Network            Nexthop         Metric     LocPref    Weight Path
*>e 10.20.0.0/16     10.0.0.2        0          100        0       65001 i
    Communities            : 65000:100 65000:200
    Extended Communities   : RT:65000:100
VSX Operational State
  ISL channel             : In-Sync
  Config Sync Status      : In-Sync
  NAE                     : peer_reachable
Interface 1/1/1 is up
 Admin state is up
 Description: uplink
 Hardware: Ethernet, MAC Address: 00:11:22:33:44:55
 MTU 9198
VLAN  Name                              Status  Reason                  Type      Interfaces
10    USERS                             up      ok                      static    1/1/1,lag1
Aggregate lag1 is up
 Aggregate mode : active
ae0 ae1 ae2
''',
}

COMWARE = {
    'comware display': '''\
route-policy RP-IN permit node 10
 if-match community-filter 1
 apply community 65000:100 additive
 apply community no-export
ip community-filter 1 permit 65000:100
 BGP local router ID: 10.255.0.1
  Peer                    AS  MsgRcvd  MsgSent OutQ PrefRcv Up/Down  State
  10.0.0.2             65001    12039    12001    0     412 0842h11m Established
     Network            NextHop         MED        LocPrf     PrefVal Path/Ogn
* >e 10.20.0.0/16       10.0.0.2        0                     0       65001i
 Community       : <65000:100>, <65000:200>, No-Export
Destination/Mask   Proto   Pre Cost        NextHop         Interface
10.30.0.0/16       O_INTER 10  20          10.1.1.2        GE1/0/1
 Authentication mode: none
 OSPF Process 1 with Router ID 10.255.0.1
 Router ID       Address         Pri Dead-Time  State             Interface
 10.255.0.2      10.1.1.2        1   36         Full/DR           GE1/0/1
 password-control enable
user-interface vty 0 4
 authentication-mode scheme
 authentication-mode none
 undo password-recovery enable
''',
}

JUNOS = {
    'junos config and show': '''\
set policy-options community CM-CUST members 65000:100
set policy-options policy-statement PS-IN term 1 from community CM-CUST
set policy-options policy-statement PS-IN term 1 then community add CM-CUST
set policy-options policy-statement PS-IN term 1 then community delete CM-OLD
set protocols bgp group EBGP neighbor 10.0.0.2 peer-as 65001
set protocols bgp group EBGP authentication-algorithm aes-128-cmac-96
set protocols bgp group EBGP authentication-key-chain BGP-KC
set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 authentication md5 1
policy-options {
    community CM-CUST members 65000:100;
    policy-statement PS-IN {
        term 1 {
            from community CM-CUST;
            then community add CM-CUST;
        }
    }
}
inet.0: 412 destinations, 824 routes (412 active, 0 holddown, 0 hidden)
10.20.0.0/16       *[BGP/170] 5w3d 02:11:04, localpref 100
                      AS path: 65001 65010 I, validation-state: unverified
                    > to 10.0.0.2 via ge-0/0/1.0
                Communities: 65000:100 65000:200 no-export
Peer                     AS      InPkt     OutPkt    OutQ   Flaps Last Up/Dwn State|#Active/Received/Accepted/Damped...
10.0.0.2              65001     120394     120011       0       2        5w3d Establ
  Authentication key is configured
  Authentication key chain: BGP-KC
Address          Interface              State           ID               Pri  Dead
10.1.1.2         ge-0/0/1.0             Full            10.255.0.2       128    36
Physical interface: ge-0/0/1, Enabled, Physical link is Up
  Link-level type: Ethernet, MTU: 1514, Speed: 1000mbps
ae0 ae1 ae2
''',
}

FORTIOS = {
    'fortios routing config and state': '''\
config router route-map
    edit "RM-IN"
        config rule
            edit 1
                set match-community "CL-CUST"
                set set-community "65000:100" "65000:200"
                set set-community-additive enable
                set set-extcommunity-rt "65000:100"
            next
        end
    next
end
config router community-list
    edit "CL-CUST"
        config rule
            edit 1
                set action permit
                set match "65000:100"
            next
        end
    next
end
config router bgp
    set as 65000
    set router-id 10.255.0.1
    config neighbor
        edit "10.0.0.2"
            set remote-as 65001
            set send-community6 disable
            set keep-alive-timer 10
            set auth-options none
        next
    end
end
config router ospf
    config ospf-interface
        edit "p1"
            set authentication message-digest
            set hello-interval 10
        next
    end
end
config router key-chain
    edit "KC"
        config key
            edit "1"
                set accept-lifetime 00:00:00 01 01 2026 infinite
                set algorithm hmac-sha256
            next
        end
    next
end
BGP routing table entry for 10.20.0.0/16
Paths: (1 available, best #1, table Default-IP-Routing-Table)
  65001 65010
    10.0.0.2 from 10.0.0.2 (10.255.0.2)
      Origin IGP metric 0, localpref 100, valid, external, best
      Community: 65000:100 65000:200
      Extended Community: RT:65000:100
      Last update: Mon Nov 30 10:11:12 2026
Neighbor        V         AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
10.0.0.2        4      65001  120394  120011     1042    0    0 5w3d          412
Routing table for VRF=0
B       10.20.0.0/16 [20/0] via 10.0.0.2 (recursive is directly connected, port1), 5w3d, [1/0]
O IA    10.30.0.0/16 [110/20] via 10.1.1.2, port2, 2d03h
Neighbor ID     Pri   State           Dead Time   Address         Interface
10.255.0.2        1   Full/DR         00:00:36    10.1.1.2        port2
''',
    'fortios vpn and system state': '''\
name=S2S-HQ ver=2 serial=1 192.0.2.1:500->192.0.2.9:500 tun_id=192.0.2.9 dst_mtu=1500
bound_if=5 lgwy=static/1 tun=intf mode=auto/1 encap=none/552 options[0228]=npu frag-rfc
proxyid_num=1 child_num=0 refcnt=4 ilast=0 olast=0 ad=/0
stat: rxp=1204 txp=1310 rxb=160424 txb=98112
dpd: mode=on-demand on=1 idle=20000ms retry=3 count=0 seqno=0
natt: mode=none draft=0 interval=0 remote_port=0
proxyid=S2S-HQ proto=0 sa=1 ref=2 serial=1
  src: 0:10.10.0.0/255.255.0.0:0
  dst: 0:10.20.0.0/255.255.0.0:0
  SA:  ref=6 options=10226 type=00 soft=0 mtu=1438 expire=41712/0B replaywin=2048
       seqno=51f esn=0 replaywin_lastseq=000004b5 qat=0 rekey=0 hash_search_len=1
  life: type=01 bytes=0/0 timeout=42897/43200
vd: root/0
name: S2S-HQ
version: 2
interface: port1 5
addr: 192.0.2.1:500 -> 192.0.2.9:500
created: 86012s ago
IKE SA: created 1/1  established 1/1  time 10/10/10 ms
IPsec SA: created 1/2  established 1/2  time 0/5/10 ms
  id/spi: 12 0a1b2c3d4e5f6071/8192a3b4c5d6e7f8
  direction: initiator
  status: established 86012-86012s ago = 10ms
  proposal: aes256-sha256
  lifetime/rekey: 86400/100
  DPD sent/recv: 00000000/00000000
ike 0:S2S-HQ:12: PSK authentication succeeded
ike 0:S2S-HQ: auth verify done
ike 0:S2S-HQ:12: peer proposal mismatch, no proposal chosen
session info: proto=6 proto_state=01 duration=12 expire=3587 timeout=3600 flags=00000000
orgin->sink: org pre->post, reply pre->post dev=5->6/6->5 gwy=10.0.0.2/10.10.0.5
hook=post dir=org act=snat 10.10.0.5:51234->203.0.113.7:443(192.0.2.1:51234)
misc=0 policy_id=12 pol_uuid_idx=541 auth_info=0 chk_client_info=0 vd=0
serial=00a1b2c3 tos=ff/ff app_list=0 app=0 url_cat=0
HA Health Status: OK
Model: FortiGate-400F
Mode: HA A-P
Group Name: HQ-CLUSTER
Group ID: 12
Primary     : FG4H0FT922900001, FG4H0FT922900001, HA cluster index = 0
Version: FortiGate-400F v7.4.4,build2662,240514 (GA.F)
Serial-Number: FG4H0FT922900001
''',
}

ROUTEROS = {
    'routeros print and export': '''\
/routing bgp connection
add as=65000 local.role=ebgp name=peer1 remote.address=10.0.0.2 remote.as=65001 output.filter-chain=bgp-out
/routing filter rule
add chain=bgp-out rule="if (dst in 10.20.0.0/16) { set bgp-communities 65000:100; accept }"
/routing filter community-list
add communities=65000:100 list=CL-CUST
/interface vlan
add interface=bridge name=vlan10 vlan-id=10
/ip route
add dst-address=10.50.0.0/24 gateway=10.1.1.254 routing-table=main
Flags: D - DYNAMIC; A - ACTIVE; c - CONNECT, b - BGP, o - OSPF
 #      DST-ADDRESS        GATEWAY         DISTANCE
 0  Ab  10.20.0.0/16       10.0.0.2              20
/ip ssh
set host-key-size=4096 strong-crypto=yes
/ip ipsec proposal
set [ find default=yes ] enc-algorithms=aes-256-cbc pfs-group=modp2048
''',
}

# Local paths an agent prints around device output: slash-separated runs of 60+ characters that
# look like base64 to the backstops (a relay saw `C:<masked:b64>_static.out`).
LOCAL = {
    'scratchpad and home paths': '''saved C:/Users/someone/AppData/Local/Temp/claude/s/771745189456/scratchpad/s7/x_static.out (4123 bytes)
/home/someone/Documents/Claude/credveil-dev/tests/fixtures/FortiGate400F/run2/routes.txt
cat /c/Users/someone/AppData/Local/Temp/claude/s/123456789012/scratchpad/s8/hzs_bgp_adv.out
''',
}

BLOCKS = (('generic', LOCAL), ('ios', IOS), ('nxos', NXOS_EVPN), ('aos-cx', AOSCX), ('comware', COMWARE), ('junos', JUNOS),
          ('fortios', FORTIOS), ('routeros', ROUTEROS))


def diff(before, after):
    a, b = before.split('\n'), after.split('\n')
    if len(a) != len(b):
        return f'line count {len(a)} -> {len(b)}\n{after}'
    return '\n'.join(f'  {x!r}\n  -> {y!r}' for x, y in zip(a, b) if x != y)


class Operational(unittest.TestCase):
    def test_pack_leaves_operational_output_alone(self):
        for vendor, blocks in BLOCKS:
            for name, text in blocks.items():
                with self.subTest(f'{vendor}: {name}'):
                    out = Masker(vendor).text(text)
                    self.assertEqual(out, text, '\n' + diff(text, out))

    def test_net_leaves_operational_output_alone(self):
        for vendor, blocks in BLOCKS:
            for name, text in blocks.items():
                with self.subTest(f'{vendor}: {name}'):
                    out = net_mask(text)
                    self.assertEqual(out, text, '\n' + diff(text, out))


if __name__ == '__main__':
    unittest.main()
