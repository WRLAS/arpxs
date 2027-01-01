# ==========================================================================
# 【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
# 在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
# 一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
# 分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
# ==========================================================================
"""Offline regression tests for the reliability/performance refactor.

Run:
    python -m unittest discover -s tests -p "test_reliability_offline.py" -v
"""
import os
import struct
import sys
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from scapy.all import ARP, Ether, IP, IPv6, Raw, UDP

import evillimiter.core as core_mod
import evillimiter.hosts as hosts_mod
import evillimiter.menu as menu_mod
import evillimiter.net as net_mod
from evillimiter.console import BarChart, IO
from evillimiter.core import (
    ARPSpoofer, BandwidthMonitor, Direction, HostWatcher,
    WindowsForwarder, WindowsLimiter,
)
from evillimiter.hosts import Host, HostScanner
from evillimiter.menu import MainMenu
from evillimiter.net import BitRate, ByteValue, mac_to_bytes, parse_bitrate

LOCAL_MAC = 'aa:aa:aa:aa:aa:01'
GATEWAY_MAC = 'bb:bb:bb:bb:bb:01'
HOST_MAC = 'cc:cc:cc:cc:cc:01'
HOST_IP = '192.168.1.50'
GATEWAY_IP = '192.168.1.1'
LOCAL_IP = '192.168.1.9'


def _mac_bytes(value):
    return bytes.fromhex(value.replace(':', ''))


def _upload(host_ip=HOST_IP, host_mac=HOST_MAC, payload_len=1000):
    packet = (Ether(src=host_mac, dst=LOCAL_MAC) /
              IP(src=host_ip, dst='8.8.8.8') /
              UDP(sport=1234, dport=53) / Raw(b'x' * payload_len))
    return bytes(packet)


def _download(host_ip=HOST_IP, payload_len=1000):
    packet = (Ether(src=GATEWAY_MAC, dst=LOCAL_MAC) /
              IP(src='8.8.8.8', dst=host_ip) /
              UDP(sport=53, dport=1234) / Raw(b'x' * payload_len))
    return bytes(packet)


class FakeSocket(object):
    def __init__(self, iface=None):
        self.sent = []
        self.events = []
        self.closed = False
        self.fail_send = False
        self.lock = threading.Lock()

    def send(self, frame):
        with self.lock:
            if self.closed or self.fail_send:
                raise OSError('socket send failed')
            self.sent.append((time.monotonic(), bytes(frame)))
            self.events.append(('send', bytes(frame)))

    def close(self):
        with self.lock:
            self.closed = True
            self.events.append(('close', None))


class FakeSniffer(object):
    instances = []

    def __init__(self, iface=None, filter=None, prn=None, store=False, promisc=None):
        self.filter = filter
        self.prn = prn
        self.running = False
        self.stop_calls = 0
        FakeSniffer.instances.append(self)

    def start(self):
        self.running = True

    def stop(self):
        self.running = False
        self.stop_calls += 1


class FoundationTests(unittest.TestCase):
    def test_bitrate_and_bytevalue_formatting(self):
        self.assertEqual(str(BitRate(0)), '0bit')
        self.assertEqual(str(BitRate(999)), '999bit')
        self.assertEqual(str(BitRate(1000)), '1kbit')
        self.assertEqual(str(BitRate(10_000_000_000)), '10gbit')
        self.assertEqual(str(BitRate(10 ** 12)), '1tbit')
        self.assertEqual(str(ByteValue(0)), '0b')
        self.assertEqual(str(ByteValue(1024 ** 4)), '1tb')
        self.assertEqual(str(ByteValue(1024 ** 5)), '1pb')
        self.assertEqual(BitRate(1_000_000).fmt('%5d'), '    1mbit')

    def test_parse_bitrate_units_and_validation(self):
        cases = {
            '5bit': 5,
            '500kbit': 500000,
            '1.5mbit': 1500000,
            '2gbit': 2000000000,
            '100': 100000,
            '1.5 mbit': 1500000,
            '2兆比特': 2000000,
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(parse_bitrate(text), expected)
                self.assertEqual(BitRate.from_rate_string(text).rate, expected)
        for bad in (None, '', 'abc', '0', '0kbit', '-5kbit', '5xyz', '100tbit'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_bitrate(bad)

    def test_mac_helpers_are_canonical(self):
        self.assertEqual(net_mod.normalize_mac('02-00-00-00-00-AA'), '0200000000aa')
        self.assertEqual(net_mod.eui64_link_local('02:00:00:00:00:aa'), 'fe80::ff:fe00:aa')
        self.assertEqual(hosts_mod.eui64_link_local('02:00:00:00:00:aa'), 'fe80::ff:fe00:aa')
        self.assertIsNone(net_mod.eui64_link_local('not-a-mac'))
        self.assertEqual(mac_to_bytes('CC:CC:CC:CC:CC:01'), _mac_bytes(HOST_MAC))
        with self.assertRaises(ValueError):
            mac_to_bytes('bad')

    def test_ip_and_mac_validation(self):
        self.assertTrue(net_mod.validate_ip_address('192.168.1.50'))
        for bad in ('999.168.1.1', '1.2.3', '192.168.1', 'abc', '1.2.3.4;id'):
            self.assertFalse(net_mod.validate_ip_address(bad))
        self.assertTrue(net_mod.validate_mac_address('CC:CC:CC:CC:CC:01'))
        self.assertFalse(net_mod.validate_mac_address('cc-cc-cc-cc-cc-01'))

    def test_host_equality_and_hash_are_consistent(self):
        first = Host(HOST_IP, HOST_MAC.upper(), '')
        same = Host(HOST_IP, HOST_MAC, '')
        other_mac = Host(HOST_IP, 'dd:dd:dd:dd:dd:01', '')
        self.assertEqual(first.mac, HOST_MAC)
        self.assertEqual(first, same)
        self.assertEqual(hash(first), hash(same))
        self.assertNotEqual(first, other_mac)
        self.assertEqual(len({first, same, other_mac}), 2)

    def test_console_helpers(self):
        self.assertEqual(IO._remove_colors('\x1b[31m红色\x1b[0m'), '红色')
        self.assertEqual(BarChart().get(), '')
        chart = BarChart(max_bar_length=10)
        chart.add_value(0, 'a')
        chart.add_value(50, 'b')
        self.assertIn('b', chart.get())


class ForwarderPolicyTests(unittest.TestCase):
    def setUp(self):
        self.forwarder = WindowsForwarder('dummy', LOCAL_MAC, GATEWAY_MAC, local_ip=LOCAL_IP)
        self.sock = FakeSocket()
        self.forwarder._out = self.sock
        self.forwarder._running = True
        self.worker = threading.Thread(target=self.forwarder._sender_loop, daemon=True)
        self.worker.start()
        self.forwarder._sender_thread = self.worker
        self.host = Host(HOST_IP, HOST_MAC, '')
        self.forwarder.add_host(self.host)
        self.limiter = WindowsLimiter('dummy', forwarder=self.forwarder)

    def tearDown(self):
        self.forwarder.stop()

    def test_direction_policy_replaces_other_direction(self):
        self.limiter.limit(self.host, Direction.BOTH, 800000)
        self.limiter.limit(self.host, Direction.OUTGOING, 1_000_000)
        policy = self.limiter.get_policy(self.host)
        self.assertEqual(policy['mode'], 'limit')
        self.assertEqual(policy['direction'], Direction.OUTGOING)
        self.assertEqual(policy['rate'], 1_000_000)
        self.assertTrue(self.host.limited)

        # Download must now be pass-through; a stale download limit would queue these.
        for _ in range(5):
            self.forwarder._handle_packet(Ether(_download()))
        self.assertEqual(len(self.sock.sent), 5)

    def test_partial_unlimit_keeps_other_direction(self):
        self.limiter.limit(self.host, Direction.BOTH, 80000)
        self.limiter.unlimit(self.host, Direction.OUTGOING)
        policy = self.limiter.get_policy(self.host)
        self.assertEqual(policy['direction'], Direction.INCOMING)
        self.assertTrue(self.host.limited)

        # Upload is free now.
        for _ in range(5):
            self.forwarder._handle_packet(Ether(_upload()))
        self.assertEqual(len(self.sock.sent), 5)

        # Download is still shaped and its queued packets survive the partial unlimit.
        self.sock.sent.clear()
        for _ in range(3):
            self.forwarder._handle_packet(Ether(_download()))
        self.assertEqual(len(self.sock.sent), 0)
        self.limiter.unlimit(self.host, Direction.INCOMING)
        self.assertEqual(len(self.sock.sent), 3)
        self.assertIsNone(self.limiter.get_policy(self.host))
        self.assertFalse(self.host.limited)
        self.assertFalse(self.host.blocked)

    def test_unlimit_flushes_queued_frames_without_loss(self):
        self.limiter.limit(self.host, Direction.BOTH, 80000)
        for _ in range(4):
            self.forwarder._handle_packet(Ether(_upload()))
        self.assertEqual(len(self.sock.sent), 0)
        self.assertEqual(self.forwarder.get_stats()['delayed'], 4)

        self.limiter.unlimit(self.host, Direction.BOTH)
        self.assertEqual(len(self.sock.sent), 4)
        stats = self.forwarder.get_stats()
        self.assertEqual(stats['forwarded'], 4)
        self.assertEqual(stats['dropped'], 0)

    def test_block_discards_pending_and_counts_drops(self):
        self.limiter.limit(self.host, Direction.BOTH, 80000)
        for _ in range(3):
            self.forwarder._handle_packet(Ether(_upload()))
        self.limiter.block(self.host, Direction.BOTH)
        stats = self.forwarder.get_stats()
        self.assertEqual(stats['dropped'], 3)
        self.assertEqual(stats['up_dropped'], 3)
        self.assertTrue(self.host.blocked)
        self.assertFalse(self.host.limited)

        self.forwarder._handle_packet(Ether(_upload()))
        self.assertEqual(self.forwarder.get_stats()['dropped'], 4)
        self.assertEqual(len(self.sock.sent), 0)

    def test_stop_discards_pending_and_joins_sender(self):
        self.limiter.limit(self.host, Direction.BOTH, 80000)
        for _ in range(3):
            self.forwarder._handle_packet(Ether(_upload()))
        started = time.monotonic()
        self.forwarder.stop()
        elapsed = time.monotonic() - started
        stats = self.forwarder.get_stats()
        self.assertEqual(stats['dropped'], 3)
        self.assertLess(elapsed, 1.0)
        self.assertFalse(self.worker.is_alive())
        self.assertTrue(self.sock.closed)
        self.assertFalse(self.forwarder._running)

    def test_invalid_rate_is_rejected_without_state_change(self):
        with self.assertRaises(ValueError):
            self.limiter.limit(self.host, Direction.BOTH, 0)
        self.assertIsNone(self.limiter.get_policy(self.host))
        self.assertFalse(self.host.limited)

    def test_replace_reapplies_policy_when_old_bucket_was_removed(self):
        self.limiter.limit(self.host, Direction.BOTH, 80000)
        new_host = Host('192.168.1.77', HOST_MAC, '')
        # Old order used by the reconnect callback: remove old -> add new -> replace.
        self.forwarder.remove_host(self.host)
        self.forwarder.add_host(new_host)
        self.limiter.replace(self.host, new_host)
        policy = self.limiter.get_policy(new_host)
        self.assertEqual(policy['mode'], 'limit')
        self.assertEqual(policy['direction'], Direction.BOTH)
        self.assertEqual(policy['rate'], 80000)
        self.assertTrue(new_host.limited)
        self.assertFalse(self.host.limited)

        # The new host's buckets must really enforce the migrated limit.
        self.forwarder._handle_packet(Ether(_upload(host_ip='192.168.1.77')))
        self.assertEqual(len(self.sock.sent), 0)

    def test_menu_reconnect_callback_migrates_policy_and_queued_frame(self):
        forwarder = self.forwarder
        limiter = self.limiter
        host = self.host
        limiter.limit(host, Direction.BOTH, 80000)

        class SpooferBridge(object):
            def __init__(self):
                self.removed = []
                self.added = []

            def remove(self, target, restore=True):
                self.removed.append((target, restore))
                forwarder.remove_host(target)
                target.spoofed = False

            def add(self, target):
                forwarder.add_host(target)
                target.spoofed = True
                self.added.append(target)

        class Watcher(object):
            def __init__(self):
                self.items = set()

            def add(self, target):
                self.items.add(target)

            def remove(self, target):
                self.items.discard(target)

        menu = MainMenu.__new__(MainMenu)
        menu.hosts = [host]
        menu.hosts_lock = threading.Lock()
        menu._shutting_down = threading.Event()
        menu.limiter = limiter
        menu.arp_spoofer = SpooferBridge()
        menu.host_watcher = Watcher()
        menu.bandwidth_monitor = BandwidthMonitor('dummy', 1, local_mac=LOCAL_MAC)
        menu.bandwidth_monitor.add(host)
        menu.arp_spoofer.add(host)
        menu.arp_spoofer.added.clear()
        menu.host_watcher.add(host)

        forwarder._handle_packet(Ether(_upload()))
        self.assertEqual(forwarder.get_stats()['delayed'], 1)

        new_host = Host('192.168.1.77', HOST_MAC, '')
        menu._reconnect_callback(host, new_host)

        self.assertEqual(menu.hosts, [new_host])
        self.assertEqual(menu.arp_spoofer.removed, [(host, False)])
        self.assertEqual(menu.arp_spoofer.added, [new_host])
        self.assertEqual(menu.host_watcher.items, {new_host})
        self.assertTrue(new_host.spoofed)
        self.assertTrue(new_host.limited)
        self.assertFalse(host.limited)
        self.assertEqual(limiter.get_policy(new_host)['direction'], Direction.BOTH)
        self.assertEqual(forwarder.get_stats()['dropped'], 0, 'queued frame was dropped during migration')
        forwarder._handle_packet(Ether(_upload(host_ip='192.168.1.77')))
        self.assertEqual(len(self.sock.sent), 0, 'migrated host was not actually shaped')


class TcLimiterTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.patchers = [
            mock.patch.object(core_mod, 'BIN_TC', 'tc'),
            mock.patch.object(core_mod, 'BIN_IPTABLES', 'iptables'),
            mock.patch.object(
                core_mod.shell, 'execute_suppressed',
                side_effect=lambda command, root=True: self.calls.append(command) or 0),
        ]
        for patcher in self.patchers:
            patcher.start()
        self.addCleanup(lambda: [patcher.stop() for patcher in reversed(self.patchers)])
        self.limiter = core_mod.TcLimiter('eth0')
        self.host = Host(HOST_IP, HOST_MAC, '')

    def test_partial_unlimit_only_removes_requested_direction(self):
        self.limiter.limit(self.host, Direction.BOTH, 800000)
        self.assertEqual(len(self.calls), 6)
        self.calls.clear()
        self.limiter.unlimit(self.host, Direction.OUTGOING)
        joined = '\n'.join(self.calls)
        self.assertIn('POSTROUTING', joined)
        self.assertNotIn('PREROUTING', joined)
        self.assertNotIn('FORWARD', joined)
        self.assertEqual(self.limiter.get_policy(self.host)['direction'], Direction.INCOMING)
        self.assertTrue(self.host.limited)

        self.calls.clear()
        self.limiter.unlimit(self.host, Direction.INCOMING)
        joined = '\n'.join(self.calls)
        self.assertIn('PREROUTING', joined)
        self.assertIsNone(self.limiter.get_policy(self.host))
        self.assertFalse(self.host.limited)

    def test_replace_removes_old_rules_and_installs_new_rules(self):
        self.limiter.limit(self.host, Direction.BOTH, 400000)
        new_host = Host('192.168.1.77', HOST_MAC, '')
        self.calls.clear()
        self.limiter.replace(self.host, new_host)
        joined = '\n'.join(self.calls)
        self.assertIsNone(self.limiter.get_policy(self.host))
        self.assertEqual(self.limiter.get_policy(new_host)['rate'], 400000)
        self.assertTrue(new_host.limited)
        self.assertFalse(self.host.limited)
        self.assertIn('POSTROUTING -s 192.168.1.50', joined)
        self.assertIn('PREROUTING -d 192.168.1.50', joined)
        self.assertIn('POSTROUTING -s 192.168.1.77', joined)
        self.assertIn('PREROUTING -d 192.168.1.77', joined)


class BandwidthMonitorTests(unittest.TestCase):
    def setUp(self):
        self.monitor = BandwidthMonitor('dummy', 1, local_mac=LOCAL_MAC)
        self.host = Host(HOST_IP, HOST_MAC, '')
        self.monitor.add(self.host)

    def tearDown(self):
        self.monitor.stop()

    def test_own_injected_frames_are_not_double_counted(self):
        up = _upload()
        down = _download()
        self.monitor._pkt_handler(Ether(up))
        # Re-injected frames have our local MAC as source and must not be counted again.
        forwarded_up = (Ether(src=LOCAL_MAC, dst=GATEWAY_MAC) /
                        IP(src=HOST_IP, dst='8.8.8.8') / UDP(sport=1, dport=2) / Raw(b'x' * 100))
        self.monitor._pkt_handler(forwarded_up)
        self.monitor._pkt_handler(Ether(down))
        forwarded_down = (Ether(src=LOCAL_MAC, dst=HOST_MAC) /
                          IP(src='8.8.8.8', dst=HOST_IP) / UDP(sport=2, dport=1) / Raw(b'x' * 100))
        self.monitor._pkt_handler(forwarded_down)
        unrelated = (Ether(src='dd:dd:dd:dd:dd:01', dst=LOCAL_MAC) /
                     IP(src='192.168.1.60', dst='8.8.8.8') / UDP(sport=1, dport=2))
        self.monitor._pkt_handler(unrelated)

        result = self.monitor.get(self.host)
        self.assertEqual(result.upload_total_count, 1)
        self.assertEqual(int(result.upload_total_size), len(up))
        self.assertEqual(result.download_total_count, 1)
        self.assertEqual(int(result.download_total_size), len(down))

    def test_get_returns_independent_cumulative_snapshots(self):
        self.monitor._pkt_handler(Ether(_upload(payload_len=100)))
        first = self.monitor.get(self.host)
        first_size = int(first.upload_total_size)
        self.monitor._pkt_handler(Ether(_upload(payload_len=100)))
        second = self.monitor.get(self.host)
        self.assertEqual(int(first.upload_total_size), first_size)
        self.assertGreater(int(second.upload_total_size), first_size)
        self.assertEqual(second.upload_total_count, 2)

    def test_ipv6_upload_learning_and_download_lookup(self):
        up6 = (Ether(src=HOST_MAC, dst=LOCAL_MAC) /
               IPv6(src='2408:8220::abcd', dst='2408:8220::1') / UDP(sport=1, dport=2) / Raw(b'x' * 50))
        down6 = (Ether(src=GATEWAY_MAC, dst=LOCAL_MAC) /
                 IPv6(src='2408:8220::1', dst='2408:8220::abcd') / UDP(sport=2, dport=1) / Raw(b'x' * 30))
        self.monitor._pkt_handler(up6)
        self.assertIn('2408:8220::abcd', self.host.v6addrs)
        self.monitor._pkt_handler(down6)
        result = self.monitor.get(self.host)
        self.assertEqual(result.upload_total_count, 1)
        self.assertEqual(result.download_total_count, 1)
        self.assertEqual(int(result.download_total_size), len(bytes(down6)))

    def test_secondary_ipv4_address_traffic_is_counted(self):
        alias_ip = '192.168.1.60'
        up_alias = (Ether(src=HOST_MAC, dst=LOCAL_MAC) /
                    IP(src=alias_ip, dst='8.8.8.8') / UDP(sport=1, dport=2) / Raw(b'x' * 40))
        down_alias = (Ether(src=GATEWAY_MAC, dst=LOCAL_MAC) /
                      IP(src='8.8.8.8', dst=alias_ip) / UDP(sport=2, dport=1) / Raw(b'x' * 20))
        self.monitor._pkt_handler(up_alias)
        self.monitor._pkt_handler(down_alias)
        result = self.monitor.get(self.host)
        self.assertEqual(result.upload_total_count, 1)
        self.assertEqual(result.download_total_count, 1)

    def test_replace_reindexes_host(self):
        self.monitor._pkt_handler(Ether(_upload(payload_len=100)))
        alias_ip = '192.168.1.60'
        self.monitor._pkt_handler(
            Ether(src=HOST_MAC, dst=LOCAL_MAC) /
            IP(src=alias_ip, dst='8.8.8.8') / UDP(sport=1, dport=2))
        old_size = int(self.monitor.get(self.host).upload_total_size)
        new_host = Host('192.168.1.77', HOST_MAC, '')
        new_host.v6addrs |= self.host.v6addrs
        self.monitor.replace(self.host, new_host)
        self.assertIsNone(self.monitor.get(self.host))
        self.monitor._pkt_handler(Ether(_download(host_ip='192.168.1.77', payload_len=60)))
        self.monitor._pkt_handler(
            Ether(src=GATEWAY_MAC, dst=LOCAL_MAC) /
            IP(src='8.8.8.8', dst=alias_ip) / UDP(sport=2, dport=1))
        result = self.monitor.get(new_host)
        self.assertEqual(int(result.upload_total_size), old_size)
        self.assertEqual(result.download_total_count, 2)

    def test_capture_starts_lazily_on_first_host(self):
        monitor = BandwidthMonitor('dummy', 1, local_mac=LOCAL_MAC)
        FakeSniffer.instances.clear()
        with mock.patch.object(core_mod, 'AsyncSniffer', FakeSniffer):
            monitor.start()
            self.assertIsNone(monitor._sniffer)
            monitor.add(Host(HOST_IP, HOST_MAC, ''))
            self.assertIsNotNone(monitor._sniffer)
            self.assertTrue(monitor._sniffer.running)
            monitor.stop()
        self.assertFalse(FakeSniffer.instances[-1].running)


class FakeForwarder(object):
    def __init__(self):
        self.started = 0
        self.stopped = 0

    def start(self):
        self.started += 1

    def stop(self):
        self.stopped += 1

    def add_host(self, host):
        pass

    def remove_host(self, host):
        pass


@unittest.skipUnless(core_mod.IS_WINDOWS, 'ARP/NDP restoration path is Windows-specific')
class SpooferLifecycleTests(unittest.TestCase):
    def test_stop_sends_restore_frames_before_closing_socket(self):
        forwarder = FakeForwarder()
        with mock.patch.object(core_mod, 'conf', types.SimpleNamespace(L2socket=FakeSocket)), \
                mock.patch.object(core_mod, 'AsyncSniffer', FakeSniffer), \
                mock.patch.object(net_mod, 'get_local_mac', return_value=LOCAL_MAC), \
                mock.patch.object(net_mod, 'get_gateway_linklocal', return_value=None):
            spoofer = ARPSpoofer('dummy', GATEWAY_IP, GATEWAY_MAC, forwarder=forwarder)
            spoofer.start()
            host = Host(HOST_IP, HOST_MAC, '')
            spoofer.add(host)
            sock = spoofer._sock
            self.assertGreater(len(sock.sent), 0, 'adding a host should send poison frames')
            sock.events.clear()

            started = time.monotonic()
            spoofer.stop()
            elapsed = time.monotonic() - started

        labels = [label for label, _ in sock.events]
        self.assertIn('send', labels)
        self.assertIn('close', labels)
        self.assertLess(labels.index('send'), labels.index('close'))
        restore_frames = [frame for label, frame in sock.events if label == 'send']
        self.assertGreaterEqual(len(restore_frames), 6, 'three ARP restore rounds for both peers')
        self.assertTrue(all(frame[0:6] == _mac_bytes('ff:ff:ff:ff:ff:ff') for frame in restore_frames))
        self.assertTrue(sock.closed)
        self.assertEqual(forwarder.stopped, 1)
        self.assertFalse(host.spoofed)
        self.assertFalse(spoofer._running)
        self.assertLess(elapsed, 1.5)

        spoofer.stop()
        self.assertTrue(sock.closed)

    def test_restore_failure_is_reported_and_can_be_retried_on_remove(self):
        forwarder = FakeForwarder()
        with mock.patch.object(core_mod, 'conf', types.SimpleNamespace(L2socket=FakeSocket)), \
                mock.patch.object(core_mod, 'AsyncSniffer', FakeSniffer), \
                mock.patch.object(net_mod, 'get_local_mac', return_value=LOCAL_MAC), \
                mock.patch.object(net_mod, 'get_gateway_linklocal', return_value=None):
            spoofer = ARPSpoofer('dummy', GATEWAY_IP, GATEWAY_MAC, forwarder=forwarder)
            spoofer.start()
            host = Host(HOST_IP, HOST_MAC, '')
            spoofer.add(host)
            sock = spoofer._sock

            sock.fail_send = True
            with self.assertRaises(RuntimeError):
                spoofer.remove(host)
            self.assertTrue(host.spoofed, 'failed restore must remain retryable')
            self.assertIn(host, spoofer._hosts)

            sock.fail_send = False
            spoofer.remove(host)
            self.assertFalse(host.spoofed)
            self.assertNotIn(host, spoofer._hosts)

            spoofer.add(host)
            sock.fail_send = True
            with self.assertRaises(RuntimeError):
                spoofer.stop()
            self.assertTrue(sock.closed, 'stop must still release resources after a failed restore')
            self.assertEqual(forwarder.stopped, 1)
            self.assertFalse(host.spoofed)


class HostWatcherTests(unittest.TestCase):
    def test_stop_wakes_interval_sleep_immediately(self):
        scanner = types.SimpleNamespace(scan_for_reconnects=lambda hosts, iprange: {})
        watcher = HostWatcher(scanner, lambda old, new: None)
        watcher.interval = 60
        watcher.start()
        first_thread = watcher._thread
        watcher.start()
        self.assertIs(watcher._thread, first_thread)
        time.sleep(0.02)
        started = time.monotonic()
        watcher.stop()
        self.assertLess(time.monotonic() - started, 0.5)
        self.assertFalse(watcher._running)
        self.assertIsNone(watcher._thread)

    def test_callback_failure_does_not_kill_watcher(self):
        old = Host(HOST_IP, HOST_MAC, '')

        class Scanner(object):
            def __init__(self):
                self.first = True

            def scan_for_reconnects(self, hosts, iprange):
                if self.first:
                    self.first = False
                    return {old: Host('192.168.1.77', HOST_MAC, '')}
                return {old: Host('192.168.1.88', HOST_MAC, '')}

        calls = []
        succeeded = threading.Event()

        def callback(old_host, new_host):
            calls.append(new_host.ip)
            if len(calls) == 1:
                raise RuntimeError('transient failure')
            if new_host.ip == '192.168.1.88':
                succeeded.set()

        watcher = HostWatcher(Scanner(), callback)
        watcher.interval = 0.01
        watcher.add(old)
        watcher.start()
        try:
            self.assertTrue(succeeded.wait(1.0), 'watcher died after callback failure')
        finally:
            watcher.stop()
        self.assertGreaterEqual(len(calls), 2)
        self.assertTrue(any(entry['new'].ip == '192.168.1.88' for entry in watcher.log_list))


class IdentityAndScanTests(unittest.TestCase):
    def test_deep_identify_runs_probes_concurrently(self):
        def delayed(result):
            def probe(ip, timeout=None):
                time.sleep(0.1)
                return result
            return probe

        original = hosts_mod.DEEP_PROBE
        try:
            hosts_mod.DEEP_PROBE = True
            with mock.patch.object(hosts_mod, 'ssdp_probe', delayed({'model': 'Model-X', 'name': 'Living Room'})), \
                    mock.patch.object(hosts_mod, 'mdns_probe', delayed({})), \
                    mock.patch.object(hosts_mod, 'http_probe', delayed({})), \
                    mock.patch.object(hosts_mod, 'ssh_probe', delayed('')), \
                    mock.patch.object(hosts_mod, 'tls_probe', delayed({})):
                host = Host('192.168.1.45', HOST_MAC, '')
                started = time.monotonic()
                hosts_mod.deep_identify(host)
                elapsed = time.monotonic() - started
            self.assertLess(elapsed, 0.35, 'probes should overlap instead of taking 5 x 0.1s')
            self.assertEqual(host.model, 'Model-X')
            self.assertEqual(host.name, 'Living Room')
        finally:
            hosts_mod.DEEP_PROBE = original

    def test_malformed_txt_record_does_not_read_past_rdata(self):
        # One TXT answer whose length byte claims 10 bytes but the record only
        # contains 2 payload bytes. The parser must stop at the RDATA boundary.
        record = (b'\x00' + struct.pack('>HHIH', 16, 1, 0, 3) + bytes([10]) + b'ab')
        packet = struct.pack('>HHHHHH', 0, 0x8400, 0, 1, 0, 0) + record
        records = hosts_mod.parse_dns_records(packet)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]['txt'], [])

    def test_windows_sweep_propagates_send_failure_and_stops_sniffer(self):
        FakeSniffer.instances.clear()
        scanner = HostScanner('dummy', ['192.168.1.2'])
        scanner.timeout = 0.01
        scanner.retries = 0
        with mock.patch.object(hosts_mod, 'AsyncSniffer', FakeSniffer), \
                mock.patch.object(hosts_mod, 'sendp', side_effect=OSError('send failed')):
            with self.assertRaises(OSError):
                scanner._sweep_windows(['192.168.1.2'], show_progress=False)
        self.assertEqual(len(FakeSniffer.instances), 1)
        self.assertFalse(FakeSniffer.instances[0].running)
        self.assertEqual(FakeSniffer.instances[0].stop_calls, 1)


class TemporaryDisconnectTests(unittest.TestCase):
    def _menu(self, host=None):
        menu = MainMenu.__new__(MainMenu)
        menu.gateway_ip = GATEWAY_IP
        menu.gateway_mac = GATEWAY_MAC
        menu.local_ip = LOCAL_IP
        menu.local_mac = LOCAL_MAC
        menu.hosts = [host] if host is not None else []
        menu.hosts_lock = threading.Lock()
        menu._temporary_blocks = {}
        menu._temporary_blocks_condition = threading.Condition(threading.RLock())
        menu._temporary_block_thread = None
        menu._temporary_retry_delay = 0.02
        menu._recovery_lock = threading.RLock()
        menu._shutting_down = threading.Event()

        class Spoofer(object):
            def add(self, target):
                target.spoofed = True

            def remove(self, target, restore=True):
                target.spoofed = False

        class Limiter(object):
            def block(self, target, direction):
                target.blocked = True
                target.limited = False

            def unlimit(self, target, direction):
                target.blocked = False
                target.limited = False

            def get_policy(self, target):
                if target.blocked:
                    return {'mode': 'block', 'rate': None, 'direction': Direction.BOTH}
                return None

        class Monitor(object):
            def __init__(self):
                self.removed = []

            def add(self, target):
                pass

            def remove(self, target):
                self.removed.append(target)

        class Watcher(object):
            def remove(self, target):
                pass

        menu.arp_spoofer = Spoofer()
        menu.limiter = Limiter()
        menu.bandwidth_monitor = Monitor()
        menu.host_watcher = Watcher()
        self.addCleanup(self._stop_menu, menu)
        return menu

    @staticmethod
    def _stop_menu(menu):
        menu._shutting_down.set()
        menu._stop_temporary_block_worker()

    @staticmethod
    def _wait_for(predicate, timeout=1.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.01)
        return predicate()

    def test_gateway_and_local_hosts_are_never_restricted(self):
        targets = [
            Host(GATEWAY_IP, GATEWAY_MAC, ''),
            Host(LOCAL_IP, LOCAL_MAC, ''),
            Host('224.0.0.1', 'dd:dd:dd:dd:dd:01', ''),
            Host('127.0.0.1', 'dd:dd:dd:dd:dd:02', ''),
        ]
        for host in targets:
            menu = self._menu(host)
            errors = []
            with mock.patch.object(IO, 'error', side_effect=errors.append):
                self.assertFalse(menu._apply_block(host, Direction.BOTH))
                self.assertFalse(menu._apply_limit(host, BitRate(512000), Direction.BOTH))
            self.assertFalse(host.blocked)
            self.assertFalse(host.limited)
            self.assertFalse(host.spoofed)
            self.assertEqual(len(errors), 2)

    def test_timed_block_expires_and_restores_without_menu_input(self):
        host = Host(HOST_IP, HOST_MAC, '')
        menu = self._menu(host)
        with mock.patch.object(IO, 'ok'), mock.patch.object(IO, 'error'):
            self.assertTrue(menu._apply_block(host, Direction.BOTH, temporary_seconds=0.05))
            self.assertTrue(host.blocked and host.spoofed)
            self.assertIn('定时断网中', menu._host_status_text(host))
            self.assertTrue(self._wait_for(lambda: not host.blocked and not host.spoofed))
        self.assertEqual(menu.bandwidth_monitor.removed, [host])
        self.assertNotIn(host, menu._temporary_blocks)

    def test_manual_release_cancels_pending_deadman_timer(self):
        host = Host(HOST_IP, HOST_MAC, '')
        menu = self._menu(host)
        with mock.patch.object(IO, 'ok'), mock.patch.object(IO, 'error'):
            self.assertTrue(menu._apply_block(host, Direction.BOTH, temporary_seconds=0.08))
            menu._free_host(host)
            self.assertNotIn(host, menu._temporary_blocks)
            time.sleep(0.12)
        self.assertEqual(len(menu.bandwidth_monitor.removed), 1)
        self.assertFalse(host.blocked or host.spoofed)

    def test_failed_automatic_recovery_is_retried(self):
        host = Host(HOST_IP, HOST_MAC, '')
        menu = self._menu(host)
        original_recovery = menu._free_host_core
        attempts = []

        def flaky_recovery(target):
            attempts.append(target)
            if len(attempts) == 1:
                raise RuntimeError('temporary restore failure')
            return original_recovery(target)

        menu._free_host_core = flaky_recovery
        with mock.patch.object(IO, 'ok'), mock.patch.object(IO, 'error'):
            self.assertTrue(menu._apply_block(host, Direction.BOTH, temporary_seconds=0.02))
            self.assertTrue(self._wait_for(lambda: not host.blocked and not host.spoofed))
        self.assertGreaterEqual(len(attempts), 2)
        self.assertNotIn(host, menu._temporary_blocks)

    def test_failed_manual_release_keeps_deadman_retry(self):
        host = Host(HOST_IP, HOST_MAC, '')
        menu = self._menu(host)
        original_recovery = menu._free_host_core
        attempts = []

        def flaky_recovery(target):
            attempts.append(target)
            if len(attempts) == 1:
                raise RuntimeError('manual restore failure')
            return original_recovery(target)

        menu._free_host_core = flaky_recovery
        with mock.patch.object(IO, 'ok'), mock.patch.object(IO, 'error'):
            self.assertTrue(menu._apply_block(host, Direction.BOTH, temporary_seconds=0.05))
            with self.assertRaises(RuntimeError):
                menu._free_host(host)
            self.assertIn(host, menu._temporary_blocks)
            self.assertTrue(self._wait_for(lambda: not host.blocked and not host.spoofed))
        self.assertGreaterEqual(len(attempts), 2)

    def test_partial_block_failure_is_rolled_back(self):
        host = Host(HOST_IP, HOST_MAC, '')
        menu = self._menu(host)

        def fail_after_policy_change(target, direction):
            target.blocked = True
            raise RuntimeError('data plane refused policy')

        menu.limiter.block = fail_after_policy_change
        with mock.patch.object(IO, 'error'):
            self.assertFalse(menu._apply_block(host, Direction.BOTH))
        self.assertFalse(host.blocked)
        self.assertFalse(host.spoofed)
        self.assertNotIn(host, menu._temporary_blocks)


class MenuShutdownTests(unittest.TestCase):
    def _bare_menu(self):
        menu = MainMenu.__new__(MainMenu)
        menu._active = True
        menu._interrupt_streak = 0
        menu._shutdown_complete = False
        menu._shutting_down = threading.Event()
        menu._lifecycle_lock = threading.RLock()
        menu.hosts = []
        menu.hosts_lock = threading.Lock()

        class Service(object):
            def __init__(self):
                self.stopped = 0

            def stop(self):
                self.stopped += 1

        class Limiter(object):
            def policy_hosts(self):
                return []

        menu.host_watcher = Service()
        menu.arp_spoofer = Service()
        menu.bandwidth_monitor = Service()
        menu.limiter = Limiter()
        return menu

    def test_double_ctrl_c_stops_every_service(self):
        menu = self._bare_menu()
        with mock.patch.object(IO, 'ok'), mock.patch.object(IO, 'print'), mock.patch.object(IO, 'spacer'):
            self.assertFalse(menu._handle_ctrl_c())
            self.assertEqual(menu.host_watcher.stopped, 0)
            self.assertEqual(menu.arp_spoofer.stopped, 0)
            self.assertEqual(menu.bandwidth_monitor.stopped, 0)

            self.assertTrue(menu._handle_ctrl_c())
            self.assertFalse(menu._active)
            self.assertEqual(menu.host_watcher.stopped, 1)
            self.assertEqual(menu.arp_spoofer.stopped, 1)
            self.assertEqual(menu.bandwidth_monitor.stopped, 1)

            menu.interrupt_handler(False)
            self.assertEqual(menu.host_watcher.stopped, 1)
            self.assertEqual(menu.arp_spoofer.stopped, 1)
            self.assertEqual(menu.bandwidth_monitor.stopped, 1)

    def test_add_rejects_same_ip_or_same_mac_duplicate(self):
        menu = self._bare_menu()
        menu.hosts = [Host(HOST_IP, HOST_MAC, '')]
        errors = []
        with mock.patch.object(IO, 'error', side_effect=errors.append), \
                mock.patch.object(menu_mod, 'resolve_identity') as resolve_identity:
            menu._add_handler(types.SimpleNamespace(ip=HOST_IP, mac='dd:dd:dd:dd:dd:01'))
            menu._add_handler(types.SimpleNamespace(ip='192.168.1.99', mac=HOST_MAC))
        self.assertEqual(len(menu.hosts), 1)
        self.assertEqual(len(errors), 2)
        self.assertTrue(all('已存在' in message for message in errors))
        resolve_identity.assert_not_called()

    def test_bounded_hosts_stops_before_materializing_huge_range(self):
        produced = []

        def huge_range():
            for value in range(10 ** 9):
                produced.append(value)
                yield value

        with self.assertRaises(ValueError):
            menu_mod._bounded_hosts(huge_range())
        self.assertEqual(len(produced), menu_mod.MAX_SCAN_HOSTS + 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
