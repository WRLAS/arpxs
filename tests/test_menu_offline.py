# ==========================================================================
# 【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
# 在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
# 一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
# 分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
# ==========================================================================
"""
Offline integration test: drives the legacy command loop (scan / hosts / limit /
block / free / monitor / analyze / watch / add / help / clear / quit) against
the Windows code paths with fake Npcap sockets, so the menu logic, limiter and
forwarder wiring are verified without touching a real network.

Run:  python tests\test_menu_offline.py
"""
import os
import socket
import sys
import types

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from scapy.all import Ether, ARP

import evillimiter.core as core_mod
import evillimiter.hosts as hosts_mod
import evillimiter.menu as menu_mod
import evillimiter.net as net_mod
from evillimiter.console import IO, IS_WINDOWS

assert IS_WINDOWS, "this test simulates the Windows backend"

GATEWAY = "192.168.1.1"
GATEWAY_MAC = "bb:bb:bb:bb:bb:01"
LOCAL_MAC = "aa:aa:aa:aa:aa:01"
LOCAL_IP = "192.168.1.9"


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


hosts_found = {
    "192.168.1.50": "cc:cc:cc:cc:cc:01",
    "192.168.1.60": "dd:dd:dd:dd:dd:01",
}


def fake_sendp(packets, iface=None, verbose=0, **kw):
    arps = FakeSniffer.instances
    for p in packets:
        target = p[1].pdst
        if target in hosts_found:
            pkt = Ether(src=hosts_found[target], dst=LOCAL_MAC) / ARP(
                op=2, psrc=target, hwsrc=hosts_found[target], pdst=LOCAL_IP)
            for s in list(arps):
                if s.running and s.filter == 'arp':
                    s.prn(pkt)


def main():
    core_mod.conf = types.SimpleNamespace(L2socket=FakeL2Socket)
    core_mod.AsyncSniffer = FakeSniffer
    hosts_mod.AsyncSniffer = FakeSniffer
    hosts_mod.sendp = fake_sendp
    core_mod.send = lambda *a, **k: None
    # offline: never touch the real LAN, IPv6 ND state or run deep model probes
    net_mod.get_gateway_linklocal = lambda iface=None: None
    hosts_mod.DEEP_PROBE = False
    hosts_mod.netbios_name = lambda ip, timeout=0.6: ''
    hosts_mod.socket.gethostbyaddr = lambda ip: (_ for _ in ()).throw(socket.herror())

    captured = []

    def fake_print(text='', end='\n', flush=False):
        captured.append(str(text))

    commands = [
        'scan',
        'hosts --force',
        'limit 0 400kbit',
        'limit 1 200kbit --upload',
        'stats',
        'limit 0 badrate',
        'hosts --force',
        'block 0',
        'free 0',
        'monitor --interval 50',
        'analyze 0 --duration 1',
        'watch add 1',
        'watch',
        'watch remove all',
        'add 192.168.1.70 --mac aa:bb:cc:dd:ee:ff',
        'hosts --force',
        'clear',
        'help',
        'quit',
    ]
    feed = iter(commands)

    def fake_input(prompt=''):
        try:
            cmd = next(feed)
        except StopIteration:
            raise KeyboardInterrupt()
        captured.append('>>> ' + cmd)
        return cmd

    IO.print = staticmethod(fake_print)
    IO.input = staticmethod(fake_input)

    clear_calls = {'n': 0}

    def fake_clear():
        clear_calls['n'] += 1
        if clear_calls['n'] == 3:
            raise KeyboardInterrupt()
        captured.append('<CLEAR>')

    IO.clear = staticmethod(fake_clear)

    real_iface = net_mod.get_default_interface()
    globals()["LOCAL_MAC"] = net_mod.get_local_mac(real_iface)
    menu = menu_mod.MainMenu('1.5.0', real_iface, GATEWAY, GATEWAY_MAC, '255.255.255.0')
    fwd = menu.forwarder
    assert fwd is not None
    assert menu.limiter.__class__.__name__ == 'WindowsLimiter'
    assert fwd._running, "forwarder should be started together with the spoofer"
    fwd_sock = fwd._out
    assert isinstance(fwd_sock, FakeL2Socket)

    menu.start()

    assert not fwd._running, "forwarder must be stopped on quit"
    assert menu.hosts == [] or all(not h.spoofed for h in menu.hosts)

    joined = '\n'.join(captured)
    assert '台主机' in joined, joined[:2500]
    assert '已限速为' in joined and '上传 / 下载' in joined
    assert '上传' in joined and '200kbit' in joined
    assert '转发器统计' in joined and '当前限速策略' in joined
    assert '限速速率无效' in joined
    assert '已阻断' in joined
    assert '带宽监控' in joined
    assert '正在统计流量' in joined and '上传' in joined
    assert '重连监控列表' in joined
    assert '主机已添加' in joined
    assert '192.168.1.70' in joined
    assert '扫描局域网内在线主机' in joined
    assert '未知命令' not in joined and '缺少参数' not in joined

    print('menu commands exercised: %d' % len(commands))
    print('packets sent by spoofer blocked (send patched), forwarder frames:', len(fwd_sock.sent))
    print('ALL MENU TESTS PASSED')


if __name__ == '__main__':
    main()