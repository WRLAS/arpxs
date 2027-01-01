# ==========================================================================
# 【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
# 在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
# 一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
# 分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
# ==========================================================================
"""
Offline self-test for the Windows forwarder/shaper (no Npcap, no admin needed).

Run:  python tests\test_forwarder_offline.py
"""
import os
import sys
import time
import threading

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from scapy.all import Ether, IP, UDP, Raw
from evillimiter.core import WindowsForwarder, WindowsLimiter, Direction
from evillimiter.hosts import Host

LM, GW = "aa:aa:aa:aa:aa:01", "bb:bb:bb:bb:bb:01"
HM = "cc:cc:cc:cc:cc:01"


def mac(s):
    return bytes.fromhex(s.replace(":", ""))


def main():
    fwd = WindowsForwarder("dummy", LM, GW, local_ip="192.168.1.9")
    sent = []

    class FakeSock:
        def send(self, frame):
            sent.append((time.monotonic(), bytes(frame)))

    fwd._out = FakeSock()
    fwd._running = True
    worker = threading.Thread(target=fwd._sender_loop, daemon=True)
    worker.start()

    host = Host("192.168.1.50", HM, "")
    fwd.add_host(host)
    lim = WindowsLimiter("dummy", forwarder=fwd)

    def up_pkt(payload_len=1000):
        p = Ether(src=HM, dst=LM) / IP(src="192.168.1.50", dst="8.8.8.8") / UDP(sport=1234, dport=53) / Raw(b"x" * payload_len)
        return bytes(p)

    def down_pkt(payload_len=1000):
        p = Ether(src=GW, dst=LM) / IP(src="8.8.8.8", dst="192.168.1.50") / UDP(sport=53, dport=1234) / Raw(b"x" * payload_len)
        return bytes(p)

    # 1. pass-through upload: dst = gateway MAC, src = local MAC, IP payload untouched
    raw = up_pkt()
    fwd._handle_packet(Ether(raw))
    assert len(sent) == 1
    f0 = sent[0][1]
    assert f0[:6] == mac(GW), f0[:6].hex()
    assert f0[6:12] == mac(LM), f0[6:12].hex()
    assert f0[12:] == raw[12:]
    print("pass-through upload: OK")

    # 2. pass-through download: dst = host MAC
    sent.clear()
    raw = down_pkt()
    fwd._handle_packet(Ether(raw))
    assert len(sent) == 1 and sent[0][1][:6] == mac(HM) and sent[0][1][6:12] == mac(LM) and sent[0][1][12:] == raw[12:]
    print("pass-through download: OK")

    # 3. own traffic / own injected frames are never relayed
    sent.clear()
    raw = bytes(Ether(src=HM, dst=LM) / IP(src="192.168.1.50", dst="192.168.1.9") / UDP(sport=1, dport=2) / Raw(b"x" * 100))
    fwd._handle_packet(Ether(raw))
    raw = bytes(Ether(src=LM, dst=GW) / IP(src="192.168.1.50", dst="8.8.8.8") / UDP(sport=1, dport=2) / Raw(b"x" * 100))
    fwd._handle_packet(Ether(raw))
    assert len(sent) == 0
    print("own traffic ignored: OK")

    # 4. block upload only
    lim.block(host, Direction.OUTGOING)
    fwd._handle_packet(Ether(up_pkt()))
    assert len(sent) == 0
    fwd._handle_packet(Ether(down_pkt()))
    assert len(sent) == 1
    print("block upload: OK")

    # 5. limit both directions to 800 kbit/s (= 100 kB/s); packets of 1038 bytes
    lim.limit(host, Direction.BOTH, 800000)
    sent.clear()
    fwd.stats.update(forwarded=0, dropped=0, delayed=0)
    count = 60
    raw = up_pkt(1000)
    t0 = time.monotonic()
    for _ in range(count):
        fwd._handle_packet(Ether(raw))
        time.sleep(0.002)
    time.sleep(1.2)
    elapsed = sent[-1][0] - t0
    total = sum(len(f) for _, f in sent)
    rate_kbit = total * 8 / elapsed / 1000
    print("limited: forwarded=%d/%d bytes=%d elapsed=%.2fs rate=%.0fkbit/s dropped=%d delayed=%d"
          % (len(sent), count, total, elapsed, rate_kbit, fwd.stats["dropped"], fwd.stats["delayed"]))
    assert len(sent) >= count * 0.9
    assert 700 <= rate_kbit <= 950, "rate out of range"

    # 6. free -> immediate forwarding again
    lim.unlimit(host, Direction.BOTH)
    sent.clear()
    fwd._handle_packet(Ether(up_pkt()))
    assert len(sent) == 1
    print("unlimit: OK")

    # ---- IPv6 data plane (same per-host shaper) ----
    from scapy.all import IPv6
    from evillimiter.net import eui64_link_local

    host_ll = eui64_link_local(HM)
    assert host_ll == "fe80::cecc:ccff:fecc:cc01", host_ll
    assert host_ll in host.v6addrs, "EUI-64 link-local should be seeded on add_host"

    def up6_pkt(src6="2408:8220::abcd", payload_len=1000):
        p = Ether(src=HM, dst=LM) / IPv6(src=src6, dst="2408:8220::1") / UDP(sport=1234, dport=53) / Raw(b"x" * payload_len)
        return bytes(p)

    def down6_pkt(dst6="2408:8220::abcd", payload_len=1000):
        p = Ether(src=GW, dst=LM) / IPv6(src="2408:8220::1", dst=dst6) / UDP(sport=53, dport=1234) / Raw(b"x" * payload_len)
        return bytes(p)

    # 6a. IPv6 pass-through: upload + learned global address + download
    sent.clear()
    raw6 = up6_pkt()
    fwd._handle_packet(Ether(raw6))
    assert len(sent) == 1 and sent[0][1][:6] == mac(GW) and sent[0][1][6:12] == mac(LM) and sent[0][1][12:] == raw6[12:]
    assert "2408:8220::abcd" in host.v6addrs
    sent.clear()
    raw6d = down6_pkt("2408:8220::abcd")
    fwd._handle_packet(Ether(raw6d))
    assert len(sent) == 1 and sent[0][1][:6] == mac(HM) and sent[0][1][12:] == raw6d[12:]
    sent.clear()
    fwd._handle_packet(Ether(down6_pkt(host_ll)))
    assert len(sent) == 1 and sent[0][1][:6] == mac(HM)
    print("ipv6 pass-through (upload+download, EUI-64/learned): OK")

    # 6b. IPv6 traffic goes through the very same per-host shaper (limit 800kbit)
    lim.limit(host, Direction.BOTH, 800000)
    sent.clear()
    fwd.stats.update(seen=0, ipv4=0, ipv6=0, forwarded=0, dropped=0, delayed=0)
    raw6 = up6_pkt(payload_len=1000)
    for _ in range(30):
        fwd._handle_packet(Ether(raw6))
    time.sleep(0.6)
    assert len(sent) > 0, "ipv6 traffic should be forwarded under a normal limit"
    assert fwd.stats["ipv6"] == 30 and fwd.stats["ipv4"] == 0, fwd.stats
    print("ipv6 shaped by same shaper: OK (forwarded=%d delayed=%d)" % (len(sent), fwd.stats["delayed"]))

    # 6c. extreme low rate (5 bit/s): normal frames exceed the delay budget
    #     -> dropped, nothing forwarded (IPv4 and IPv6 alike)
    lim.limit(host, Direction.BOTH, 5)
    sent.clear()
    fwd.stats.update(dropped=0)
    for _ in range(10):
        fwd._handle_packet(Ether(up_pkt(100)))
        fwd._handle_packet(Ether(up6_pkt(payload_len=100)))
    time.sleep(0.2)
    assert len(sent) == 0, "5 bit/s limit must not let normal frames through"
    assert fwd.stats["dropped"] >= 20, fwd.stats
    print("5 bit/s limit drops ipv4+ipv6 frames: OK (dropped=%d)" % fwd.stats["dropped"])

    lim.unlimit(host, Direction.BOTH)

    # 7. replace host (reconnect with new IP)
    lim.limit(host, Direction.BOTH, 800000)
    new_host = Host("192.168.1.77", HM, "")
    fwd.add_host(new_host)
    fwd.replace_host(host, new_host)
    lim.replace(host, new_host)
    sent.clear()
    raw2 = bytes(Ether(src=HM, dst=LM) / IP(src="192.168.1.77", dst="8.8.8.8") / UDP(sport=1, dport=2) / Raw(b"x" * 1000))
    fwd._handle_packet(Ether(raw2))
    fwd._handle_packet(Ether(raw2))
    # rate 800kbit -> 2 packets back to back: first goes through burst, second delayed
    time.sleep(0.05)
    assert len(sent) == 2
    # IPv6 learned addresses must follow the host across replace_host
    sent.clear()
    fwd._handle_packet(Ether(down6_pkt("2408:8220::abcd")))
    assert len(sent) == 1 and sent[0][1][:6] == mac(HM)
    print("replace host: OK")

    fwd._running = False
    worker.join(timeout=1)
    print("ALL TESTS PASSED")


if __name__ == '__main__':
    main()