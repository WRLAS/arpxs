# ==========================================================================
# 【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
# 在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
# 一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
# 分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
# ==========================================================================
"""
Offline test for the numbered (menu-driven) interactive UI and device identification:
  - auto scan on start, numbered main screen, device panel (one-key limits,
    custom rate validation, block, free, upload/download-only, single-host monitor)
  - release-all action, Ctrl+C emergency release (stays in menu), exit on '0'
  - legacy commands still work when input is not a number
  - identity/model helpers: rate parsing, OUI/vendor, random MAC, EUI-64,
    NBSTAT parser, UPnP XML, mDNS DNS records/TXT, HTTP title, SSH banner,
    deep_identify composition and display_model()/display_name()

Run:  python tests\test_interactive_offline.py
"""
import os
import socket
import struct
import sys
import types

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from scapy.all import Ether, ARP

import evillimiter.core as core_mod
import evillimiter.hosts as hosts_mod
import evillimiter.menu as menu_mod
import evillimiter.net as net_mod
from evillimiter.console import IO, IS_WINDOWS
from evillimiter.hosts import Host
from evillimiter.menu import _parse_rate_input

assert IS_WINDOWS, "this test simulates the Windows backend"

GATEWAY = "192.168.1.1"
GATEWAY_MAC = "bb:bb:bb:bb:bb:01"
LOCAL_MAC = "aa:aa:aa:aa:aa:01"
LOCAL_IP = "192.168.1.9"

HOSTS_FOUND = {
    "192.168.1.50": "cc:cc:cc:cc:cc:01",
    "192.168.1.60": "02:00:00:00:00:aa",   # locally administered (random MAC, phone-like)
}


class FakeL2Socket:
    def __init__(self, iface=None):
        self.sent = []

    def send(self, frame):
        self.sent.append(bytes(frame))

    def close(self):
        pass


class FakeSniffer:
    instances = []

    def __init__(self, iface=None, filter=None, prn=None, store=False, promisc=None):
        self.iface = iface
        self.filter = filter
        self.prn = prn
        self.running = False
        FakeSniffer.instances.append(self)

    def start(self):
        self.running = True

    def stop(self):
        self.running = False


def fake_sendp(packets, iface=None, verbose=0, **kw):
    for p in packets:
        target = p[1].pdst
        if target in HOSTS_FOUND:
            pkt = Ether(src=HOSTS_FOUND[target], dst=LOCAL_MAC) / ARP(
                op=2, psrc=target, hwsrc=HOSTS_FOUND[target], pdst=LOCAL_IP)
            for s in list(FakeSniffer.instances):
                if s.running and s.filter == 'arp':
                    s.prn(pkt)


def test_identity_helpers():
    hosts_mod.DEEP_PROBE = False

    r = _parse_rate_input('5bit')
    assert r.rate == 5
    assert _parse_rate_input('500kbit').rate == 500000
    assert _parse_rate_input('1mbit').rate == 1000000
    assert _parse_rate_input('2gbit').rate == 2000000000
    assert _parse_rate_input('100').rate == 100000
    assert _parse_rate_input('1.5mbit').rate == 1500000
    for bad in ('', 'abc', '0', '0kbit', '-5kbit', '5xyz', '100tbit'):
        try:
            _parse_rate_input(bad)
            raise AssertionError('should reject %r' % bad)
        except ValueError:
            pass

    vendor, rnd = hosts_mod.lookup_vendor('b8:27:eb:01:02:03')
    assert vendor.startswith('Raspberry Pi') and not rnd
    vendor, rnd = hosts_mod.lookup_vendor('02:00:00:00:00:aa')
    assert vendor == '' and rnd, "locally administered MAC should be flagged as random"
    assert hosts_mod.eui64_link_local('02:00:00:00:00:aa') == 'fe80::ff:fe00:aa'

    # synthetic NBSTAT response
    name1 = b'PHONE-PC       '
    rdata = struct.pack('>B', 2) + bytes([15]) + name1 + struct.pack('>H', 0x0400) \
        + bytes([1]) + b'WORKGROUP      ' + struct.pack('>H', 0x8400)
    resp = struct.pack('>HHHHHH', 0x1234, 0x8500, 0, 1, 0, 0)
    resp += b'\x20' + b'CK' + b'A' * 30 + b'\x00' + struct.pack('>HH', 0x0021, 0x0001)
    resp += b'\xc0\x0c' + struct.pack('>HHIH', 0x0021, 0x0001, 0, len(rdata)) + rdata
    assert hosts_mod.parse_nbstat_response(resp) == 'PHONE-PC'
    assert hosts_mod.parse_nbstat_response(b'') == ''
    assert hosts_mod.parse_nbstat_response(b'\x00' * 10) == ''

    # resolve_identity (deep probe disabled)
    h = Host('192.168.1.45', '02:00:00:00:00:aa', '')
    hosts_mod.resolve_identity(h)
    assert h.mac_random is True
    assert '192' not in h.display_name() and h.display_name() != ''
    assert 'fe80::ff:fe00:aa' in h.v6addrs
    assert '手机/平板' in h.display_model()

    # ---- UPnP XML / model composition
    xml = (b'<?xml version="1.0"?><root><device><deviceType>urn:schemas-upnp-org:device:'
           b'InternetGatewayDevice:2</deviceType><friendlyName>\xe5\xae\xa2\xe5\x8e\x85\xe8\xb7\xaf\xe7\x94\xb1\xe5\x99\xa8</friendlyName>'
           b'<manufacturer>TP-Link</manufacturer><modelName>TL-WDR7650</modelName>'
           b'<modelNumber>1.0</modelNumber></device></root>')
    info = hosts_mod._upnp_model_from_xml(xml)
    assert info['manufacturer'] == 'TP-Link' and info['model_name'] == 'TL-WDR7650'
    assert info['friendly_name'] == '客厅路由器'
    assert hosts_mod._compose_model('TP-Link', 'TL-WDR7650', '') == 'TP-Link TL-WDR7650'
    assert hosts_mod._compose_model('TP-Link', 'TP-Link Archer AX55', '') == 'TP-Link Archer AX55'
    assert hosts_mod._compose_model('Apple', 'Apple TV', '') == 'Apple TV'
    # broken XML falls back to regex extraction
    info2 = hosts_mod._upnp_model_from_xml(b'<root><device><manufacturer>Xiaomi</manufacturer><modelName>Mi Router</modelName>')
    assert info2['manufacturer'] == 'Xiaomi' and info2['model_name'] == 'Mi Router'

    # ---- mDNS DNS packet parse + TXT extraction
    def enc(name):
        return hosts_mod._dns_encode_name(name)

    txt_items = [b'md=Chromecast Ultra', 'fn=客厅电视'.encode('utf-8')]
    txt_rdata = b''.join(bytes([len(x)]) + x for x in txt_items)
    rec_txt = enc('x._googlecast._tcp.local') + struct.pack('>HHIH', 16, 1, 120, len(txt_rdata)) + txt_rdata
    rec_ptr_name = 'Living Room._googlecast._tcp.local'
    rec_ptr_rdata = enc(rec_ptr_name)
    rec_ptr = enc('_googlecast._tcp.local') + struct.pack('>HHIH', 12, 1, 120, len(rec_ptr_rdata)) + rec_ptr_rdata
    pkt = struct.pack('>HHHHHH', 0, 0x8400, 0, 2, 0, 0) + rec_txt + rec_ptr
    recs = hosts_mod.parse_dns_records(pkt)
    assert len(recs) == 2
    assert recs[0]['type'] == 16 and recs[0]['txt'] == ['md=Chromecast Ultra', 'fn=客厅电视']
    assert recs[1]['type'] == 12 and recs[1]['target'] == 'Living Room._googlecast._tcp.local'
    extracted = hosts_mod._mdns_extract(recs)
    assert extracted['model'] == 'Chromecast Ultra'
    assert extracted['name'] == '客厅电视'
    assert 'googlecast' in ' '.join(extracted['services'])
    assert hosts_mod.parse_dns_records(b'') == []
    assert hosts_mod.parse_dns_records(b'\x00' * 15) == []
    # truncated packet must not raise
    try:
        hosts_mod.parse_dns_records(pkt[:-5])
    except Exception:
        raise AssertionError('parse_dns_records must never raise')

    # Apple _device-info style
    recs2 = [{'name': '_device-info._tcp.local', 'type': 16,
              'txt': ['model=iPhone15,2', 'osvers=17.2']}]
    ex2 = hosts_mod._mdns_extract(recs2)
    assert ex2['model'] == 'iPhone15,2'

    # ---- SSH banner
    assert 'Ubuntu' in hosts_mod._ssh_description('SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6')
    assert 'OpenSSH 8.9p1' in hosts_mod._ssh_description('SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6')
    assert hosts_mod._ssh_description('') == ''
    assert hosts_mod._type_from_upnp('urn:schemas-upnp-org:device:InternetGatewayDevice:2') == '路由器'
    assert hosts_mod._type_from_upnp('urn:schemas-upnp-org:device:MediaRenderer:1') == '电视/音箱/投屏设备'
    assert 'Google Cast' in hosts_mod._type_from_services(['googlecast'])
    assert hosts_mod._type_from_services(['ipp']) == '打印机'

    # ---- deep_identify composition (probe functions stubbed)
    assert hosts_mod._tls_info_from_strings('Huawei Optical Home Network RSA CA') == {
        'vendor': 'Huawei（华为）', 'type_hint': '光猫/光网络设备'}
    assert hosts_mod._tls_info_from_strings('Synology DiskStation')['type_hint'] == 'NAS'
    assert hosts_mod._tls_info_from_strings('nginx self-signed') == {'vendor': '', 'type_hint': ''}
    orig = (hosts_mod.ssdp_probe, hosts_mod.mdns_probe, hosts_mod.http_probe, hosts_mod.ssh_probe,
            hosts_mod.tls_probe)
    try:
        hosts_mod.DEEP_PROBE = True
        hosts_mod.tls_probe = lambda ip, timeout=0.8: {}
        h1 = Host('192.168.1.1', '04:ca:ed:00:00:01', '')
        hosts_mod.ssdp_probe = lambda ip, timeout=0.5: {
            'model': 'TP-Link TL-WDR7650', 'name': '客厅路由器', 'manufacturer': 'TP-Link',
            'device_type': 'urn:schemas-upnp-org:device:InternetGatewayDevice:2', 'server': 'Linux/3.10'}
        hosts_mod.mdns_probe = lambda ip, timeout=0.6: {}
        hosts_mod.http_probe = lambda ip, timeout=0.5: {}
        hosts_mod.ssh_probe = lambda ip, timeout=0.4: ''
        hosts_mod.deep_identify(h1)
        assert h1.model == 'TP-Link TL-WDR7650' and h1.model_source == 'UPnP'
        assert h1.name == '客厅路由器'
        assert h1.type_hint == '路由器'
        assert h1.display_model() == 'TP-Link TL-WDR7650'
        assert '客厅路由器' in h1.display_name()

        h2 = Host('192.168.1.46', 'aa:bb:cc:dd:ee:01', '')
        hosts_mod.ssdp_probe = lambda ip, timeout=0.5: {}
        hosts_mod.mdns_probe = lambda ip, timeout=0.6: {
            'model': 'iPhone15,2', 'name': '小明的 iPhone', 'manufacturer': 'Apple', 'services': ['airplay']}
        hosts_mod.deep_identify(h2)
        assert 'iPhone15,2' in h2.model and h2.model_source == 'mDNS'
        assert h2.name == '小明的 iPhone'
        assert '苹果' in h2.type_hint

        h3 = Host('192.168.1.47', 'aa:bb:cc:dd:ee:02', '')
        hosts_mod.mdns_probe = lambda ip, timeout=0.6: {}
        hosts_mod.http_probe = lambda ip, timeout=0.5: {'title': 'TL-WDR7660 无线路由器', 'server': 'lighttpd', 'port': 80}
        hosts_mod.deep_identify(h3)
        assert h3.model == 'TL-WDR7660 无线路由器' and h3.model_source == 'HTTP'

        h4 = Host('192.168.1.48', 'aa:bb:cc:dd:ee:03', '')
        hosts_mod.http_probe = lambda ip, timeout=0.5: {}
        hosts_mod.ssh_probe = lambda ip, timeout=0.4: 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6'
        hosts_mod.deep_identify(h4)
        assert 'Ubuntu' in h4.model and h4.model_source == 'SSH'

        h5 = Host('192.168.1.49', '02:00:00:00:00:aa', '')
        hosts_mod.DEEP_PROBE = False
        hosts_mod.resolve_identity(h5)
        assert h5.model == '' and h5.display_model() == '手机/平板（随机 MAC，推测）'

        # TLS 证书只提供厂商/类型线索；随机 MAC 也接受证书厂商
        hosts_mod.DEEP_PROBE = True
        hosts_mod.http_probe = lambda ip, timeout=0.5: {}
        hosts_mod.ssh_probe = lambda ip, timeout=0.4: ''
        hosts_mod.tls_probe = lambda ip, timeout=0.8: {'vendor': 'Huawei（华为）', 'type_hint': '光猫/光网络设备'}
        h6 = Host('192.168.1.50', '02:00:00:00:00:ab', '')
        hosts_mod.deep_identify(h6)
        assert h6.model == '' and h6.vendor == 'Huawei（华为）' and h6.type_hint == '光猫/光网络设备'
        # HTTP 页面只有登录框时给出类型提示而不是误当型号
        hosts_mod.tls_probe = lambda ip, timeout=0.8: {}
        hosts_mod.mdns_probe = lambda ip, timeout=0.6: {}
        hosts_mod.http_probe = lambda ip, timeout=0.5: {'title': '', 'server': '', 'hint': '光猫/光网络设备', 'port': 80}
        h7 = Host('192.168.1.51', '04:ca:ed:00:00:01', '')
        hosts_mod.deep_identify(h7)
        assert h7.model == '' and h7.vendor == '' and h7.type_hint == '光猫/光网络设备'
        assert h7.display_model() == '光猫/光网络设备（未公开型号）'
        hosts_mod.tls_probe = lambda ip, timeout=0.8: {'vendor': 'Huawei（华为）', 'type_hint': '光猫/光网络设备'}
        h8 = Host('192.168.1.52', '04:ca:ed:00:00:02', '')
        hosts_mod.deep_identify(h8)
        assert h8.vendor == 'Huawei（华为）' and h8.type_hint == '光猫/光网络设备'
        assert h8.display_model() == 'Huawei（华为） 光猫/光网络设备（未公开型号）'
        assert hosts_mod.lookup_vendor('04:ca:ed:00:00:01')[0].startswith('Huawei')
    finally:
        hosts_mod.ssdp_probe, hosts_mod.mdns_probe, hosts_mod.http_probe, hosts_mod.ssh_probe, hosts_mod.tls_probe = orig
        hosts_mod.DEEP_PROBE = False

    print('identity/model helpers OK')


def main():
    test_identity_helpers()

    core_mod.conf = types.SimpleNamespace(L2socket=FakeL2Socket)
    core_mod.AsyncSniffer = FakeSniffer
    hosts_mod.AsyncSniffer = FakeSniffer
    hosts_mod.sendp = fake_sendp
    core_mod.send = lambda *a, **k: None
    net_mod.get_gateway_linklocal = lambda iface=None: None
    hosts_mod.DEEP_PROBE = False

    def no_dns(ip):
        raise socket.herror()

    hosts_mod.socket.gethostbyaddr = no_dns
    menu_mod.socket.gethostbyaddr = no_dns
    hosts_mod.netbios_name = lambda ip, timeout=0.6: ''

    captured = []

    def fake_print(text='', end='\n', flush=False):
        captured.append(str(text))

    feed = [
        '1',       # main -> device 1 panel
        '1',       # one-key 512kbit
        '0',       # back
        '2',       # device 2 panel
        '4',       # custom rate
        'abc',     # invalid -> error, re-prompt
        '5bit',    # valid -> limit 5bit
        '0',       # back
        '1',       # device 1 panel
        '5',       # block
        '6',       # free
        '7',       # upload-only 512kbit
        '8',       # download-only 512kbit
        '3',       # extreme 5bit
        '0',       # back
        '4',       # main: release all (N+2)
        '5',       # main: help (N+3)
        '999',     # invalid index
        'abc',     # legacy unknown command
        '',        # empty input ignored
        '2',       # device 2 panel
        '1',       # limit again (so Ctrl+C has something to release)
        '9',       # single-host monitor (fake clear interrupts)
        '0',       # back to main
    ]
    state = {'i': 0, 'interrupted': False}

    def fake_input(prompt=''):
        captured.append(str(prompt))
        idx = state['i']
        if idx < len(feed):
            cmd = feed[idx]
            state['i'] += 1
            captured.append('>>> ' + cmd)
            return cmd
        if not state['interrupted']:
            state['interrupted'] = True
            raise KeyboardInterrupt()
        captured.append('>>> 0')
        return '0'

    IO.print = staticmethod(fake_print)
    IO.input = staticmethod(fake_input)
    IO.error = staticmethod(lambda text: captured.append('ERR  ' + str(text)))
    IO.ok = staticmethod(lambda text, end='\n': captured.append('OK   ' + str(text)))
    IO.spacer = staticmethod(lambda: None)

    clear_calls = {'n': 0}

    def fake_clear():
        clear_calls['n'] += 1
        if clear_calls['n'] >= 2:
            raise KeyboardInterrupt()

    IO.clear = staticmethod(fake_clear)

    real_iface = net_mod.get_default_interface()
    globals()['LOCAL_MAC'] = net_mod.get_local_mac(real_iface)
    menu = menu_mod.MainMenu('1.5.0', real_iface, GATEWAY, GATEWAY_MAC, '255.255.255.0')
    fwd = menu.forwarder
    assert fwd is not None

    menu.start()

    assert not fwd._running, 'forwarder must stop on exit'
    assert all(not h.spoofed for h in menu.hosts), 'all hosts must be restored on exit'

    joined = '\n'.join(captured)
    checks = [
        ('发现', 'auto scan on start'),
        ('请输入序号: ', 'numbered prompt'),
        ('设备型号', 'main table/panel shows model column'),
        ('主机名', 'panel shows hostname field'),
        ('身份推测', 'panel shows identity hint'),
        ('IPv6', 'panel shows IPv6'),
        ('[网关]', 'gateway tagged in table'),
        ('一键限速 512kbit', 'one-key limit option'),
        ('已限速为', 'limit applied'),
        ('速率无效', 'invalid custom rate rejected'),
        ('5bit', 'custom 5bit rate applied'),
        ('已阻断', 'block applied'),
        ('的限速/阻断，网络已恢复', 'free host'),
        ('仅限制上传 512kbit', 'upload-only option'),
        ('仅限制下载 512kbit', 'download-only option'),
        ('极限限速 5bit', 'extreme option'),
        ('已解除 1 台设备', 'release-all action count'),
        ('正在解除全部限速并恢复网络（Ctrl+C）', 'Ctrl+C emergency release'),
        ('再按一次 Ctrl+C', 'Ctrl+C hint'),
        ('只用输入序号', 'help shows numbered usage'),
        ('序号无效', 'invalid index rejected'),
        ('未知命令', 'legacy parser handles non-numeric input'),
        ('实时监控', 'single-host monitor'),
        ('已退出实时监控', 'monitor returns to panel'),
        ('手机/平板', 'random MAC device hint in table/panel'),
    ]
    for needle, desc in checks:
        assert needle in joined, 'missing %r (%s)\n--- captured ---\n%s' % (needle, desc, joined[-4000:])

    assert all(not h.limited and not h.blocked and not h.spoofed for h in menu.hosts)

    print('interactive inputs exercised: %d' % (state['i'] + 1))
    print('ALL INTERACTIVE TESTS PASSED')


if __name__ == '__main__':
    main()