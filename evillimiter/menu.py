# ==========================================================================
# 【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
# 在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
# 一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
# 分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
# ==========================================================================
"""交互菜单层（合并原 parser + menu + main_menu）。

包含：命令解析器（兼容旧命令）、CommandMenu 基类、MainMenu 序号式交互界面。
"""
import re
import time
import socket
import unicodedata
import threading
import collections
import math
import ipaddress

import netaddr
from terminaltables import SingleTable

from evillimiter.console import IO, BarChart, get_main_banner, IS_WINDOWS
from evillimiter import net as netutils
from evillimiter.net import BitRate, parse_bitrate
from evillimiter.hosts import Host, HostScanner, resolve_identity
from evillimiter.core import (
    Limiter, Direction, ARPSpoofer, BandwidthMonitor, HostWatcher, WindowsForwarder,
)


class CommandParser(object):
    """Small command tree parser: boolean flags, value flags and positional parameters."""

    def __init__(self):
        self._flags = {}       # identifier -> (result name, takes_value)
        self._parameters = []
        self._subparsers = {}  # identifier -> (parser, handler)

    def add_parameter(self, name):
        self._parameters.append(name)

    def add_flag(self, identifier, name):
        self._flags[identifier] = (name, False)

    def add_parameterized_flag(self, identifier, name):
        self._flags[identifier] = (name, True)

    def add_subparser(self, identifier, handler=None):
        subparser = CommandParser()
        self._subparsers[identifier] = (subparser, handler)
        return subparser

    def parse(self, command):
        if command and command[0] in self._subparsers:
            subparser, handler = self._subparsers[command[0]]
            result = subparser.parse(command[1:])
            if result is not None and handler is not None:
                handler(result)
            return result

        values = {name: False for name, takes_value in self._flags.values() if not takes_value}
        values.update({name: None for name, takes_value in self._flags.values() if takes_value})
        values.update({name: None for name in self._parameters})

        position = 0
        index = 0
        while index < len(command):
            token = command[index]
            flag = self._flags.get(token)
            if flag is not None:
                name, takes_value = flag
                if takes_value:
                    if index + 1 >= len(command):
                        IO.error('参数 {}{}{} 缺少取值'.format(
                            IO.Fore.LIGHTYELLOW_EX, token, IO.Style.RESET_ALL))
                        return
                    values[name] = command[index + 1]
                    index += 2
                else:
                    values[name] = True
                    index += 1
            elif position < len(self._parameters):
                values[self._parameters[position]] = token
                position += 1
                index += 1
            else:
                IO.error('未知命令：{}{}{}'.format(IO.Fore.LIGHTYELLOW_EX, token, IO.Style.RESET_ALL))
                return

        for name in self._parameters:
            if values[name] is None:
                IO.error('缺少参数：{}{}{}'.format(IO.Fore.LIGHTYELLOW_EX, name, IO.Style.RESET_ALL))
                return

        return collections.namedtuple('ParseResult', sorted(values))(**values)


class CommandMenu(object):
    def __init__(self):
        self.prompt = '>>> '
        self.parser = CommandParser()
        self._active = False

    def argument_handler(self, args):
        """
        Handles command-line arguments.
        """
        pass

    def interrupt_handler(self):
        """
        Handles a keyboard interrupt in the input loop.
        """
        self.stop()

    def start(self):
        """
        Starts the menu input loop.
        Commands will be processed and handled.
        """
        self._active = True

        while self._active:
            try:
                command = IO.input(self.prompt)
            except KeyboardInterrupt:
                self.interrupt_handler()
                break

            # split command by spaces and parse the arguments
            parsed_args = self.parser.parse(command.split())
            if parsed_args is not None:
                self.argument_handler(parsed_args)

    def stop(self):
        """
        Breaks the menu input loop
        """
        self._active = False


HEADER_STYLE = IO.Style.BRIGHT
HEADER_RESET = IO.Style.RESET_ALL
MAX_SCAN_HOSTS = 65536


def _bounded_hosts(addresses):
    hosts = []
    for address in addresses:
        if len(hosts) >= MAX_SCAN_HOSTS:
            raise ValueError('扫描范围过大（最多 {} 个地址）'.format(MAX_SCAN_HOSTS))
        hosts.append(address)
    return hosts

def _parse_rate_input(text):
    """把用户输入的速率文本解析为 BitRate；非法输入抛出带中文原因的 ValueError。"""
    return BitRate(parse_bitrate(text))

def _text_width(text):
    """按终端显示宽度计算字符串宽度（中文等全角字符占 2 列），忽略 ANSI 转义。"""
    text = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', text or '')
    w = 0
    for ch in text:
        w += 2 if unicodedata.east_asian_width(ch) in ('W', 'F') else 1
    return w

def _pad(text, width, align='left'):
    text = '' if text is None else str(text)
    gap = max(0, width - _text_width(text))
    if align == 'right':
        return ' ' * gap + text
    return text + ' ' * gap

def _header(text):
    return '{}{}{}'.format(HEADER_STYLE, text, HEADER_RESET)

class MainMenu(CommandMenu):
    def __init__(self, version, interface, gateway_ip, gateway_mac, netmask, show_help=True):
        super().__init__()
        self.prompt = '({}主菜单{}) >>> '.format(IO.Style.BRIGHT, IO.Style.RESET_ALL)
        self.parser.add_subparser('clear', self._clear_handler)

        hosts_parser = self.parser.add_subparser('hosts', self._hosts_handler)
        hosts_parser.add_flag('--force', 'force')

        scan_parser = self.parser.add_subparser('scan', self._scan_handler)
        scan_parser.add_parameterized_flag('--range', 'iprange')

        limit_parser = self.parser.add_subparser('limit', self._limit_handler)
        limit_parser.add_parameter('id')
        limit_parser.add_parameter('rate')
        limit_parser.add_flag('--upload', 'upload')
        limit_parser.add_flag('--download', 'download')

        block_parser = self.parser.add_subparser('block', self._block_handler)
        block_parser.add_parameter('id')
        block_parser.add_flag('--upload', 'upload')
        block_parser.add_flag('--download', 'download')

        disconnect_parser = self.parser.add_subparser('disconnect', self._disconnect_handler)
        disconnect_parser.add_parameter('id')
        disconnect_parser.add_parameterized_flag('--seconds', 'seconds')

        free_parser = self.parser.add_subparser('free', self._free_handler)
        free_parser.add_parameter('id')

        add_parser = self.parser.add_subparser('add', self._add_handler)
        add_parser.add_parameter('ip')
        add_parser.add_parameterized_flag('--mac', 'mac')

        monitor_parser = self.parser.add_subparser('monitor', self._monitor_handler)
        monitor_parser.add_parameterized_flag('--interval', 'interval')

        analyze_parser = self.parser.add_subparser('analyze', self._analyze_handler)
        analyze_parser.add_parameter('id')
        analyze_parser.add_parameterized_flag('--duration', 'duration')

        self.parser.add_subparser('stats', self._stats_handler)

        watch_parser = self.parser.add_subparser('watch', self._watch_handler)
        watch_add_parser = watch_parser.add_subparser('add', self._watch_add_handler)
        watch_add_parser.add_parameter('id')
        watch_remove_parser = watch_parser.add_subparser('remove', self._watch_remove_handler)
        watch_remove_parser.add_parameter('id')
        watch_set_parser = watch_parser.add_subparser('set', self._watch_set_handler)
        watch_set_parser.add_parameter('attribute')
        watch_set_parser.add_parameter('value')

        self.parser.add_subparser('help', self._help_handler)
        self.parser.add_subparser('?', self._help_handler)

        self.parser.add_subparser('quit', self._quit_handler)
        self.parser.add_subparser('exit', self._quit_handler)

        self.version = version          # application version
        self.interface = interface      # specified IPv4 interface
        self.gateway_ip = gateway_ip 
        self.gateway_mac = gateway_mac
        self.netmask = netmask
        try:
            self.local_ip = netutils.get_local_ip(interface) or '?'
        except Exception:
            self.local_ip = '?'
        self.link_brief = ''
        if IS_WINDOWS:
            try:
                self.link_brief = netutils.interface_brief(interface)
            except Exception:
                self.link_brief = ''
        self._interrupt_streak = 0
        self._shutdown_complete = False
        self._shutting_down = threading.Event()
        self._lifecycle_lock = threading.RLock()

        # range of IP address calculated from gateway IP and netmask
        self.iprange = _bounded_hosts(netaddr.IPNetwork('{}/{}'.format(self.gateway_ip, self.netmask)))

        # Windows: user-space relay + shaper (replaces kernel ip_forward / tc / iptables)
        self.forwarder = None
        self.link_tuning = {}
        self.local_mac = None
        if IS_WINDOWS:
            local_mac = netutils.get_local_mac(self.interface)
            if not local_mac:
                raise RuntimeError('无法解析网卡 {} 的本机 MAC 地址。'.format(self.interface))
            self.local_mac = local_mac

            # 按链路类型 / Wi-Fi 频段自适应整形参数（有线 / 2.4G / 5G / 6G）
            try:
                self.link_tuning = netutils.forwarder_tuning(self.interface)
            except Exception:
                self.link_tuning = {}

            self.forwarder = WindowsForwarder(
                self.interface,
                local_mac=local_mac,
                gateway_mac=self.gateway_mac,
                local_ip=netutils.get_local_ip(self.interface),
                **self.link_tuning
            )
        else:
            try:
                self.local_mac = netutils.get_local_mac(self.interface)
            except Exception:
                self.local_mac = None

        self.host_scanner = HostScanner(self.interface, self.iprange)
        self.arp_spoofer = ARPSpoofer(self.interface, self.gateway_ip, self.gateway_mac, forwarder=self.forwarder)
        self.limiter = Limiter(self.interface, forwarder=self.forwarder)
        self.bandwidth_monitor = BandwidthMonitor(self.interface, 1, local_mac=self.local_mac)
        self.host_watcher = HostWatcher(self.host_scanner, self._reconnect_callback)

        # 限时断网由独立线程恢复，不依赖当前菜单是否仍在处理输入。
        self._temporary_blocks = {}
        self._temporary_blocks_condition = threading.Condition(threading.RLock())
        self._temporary_block_thread = None
        self._temporary_retry_delay = 1.0
        self._recovery_lock = threading.RLock()

        # holds discovered hosts
        self.hosts = []
        self.hosts_lock = threading.Lock()

        if show_help:
            self._print_help_reminder()

        try:
            # start the spoof thread (and the relay/shaper on Windows)
            self.arp_spoofer.start()
            # the monitor starts capturing lazily on its first host
            self.bandwidth_monitor.start()
            # start the host watch thread
            self.host_watcher.start()
        except BaseException:
            self._shutdown(announce=False)
            raise

    def interrupt_handler(self, ctrl_c=True):
        """退出清理：停止后台线程并恢复所有被欺骗/限速设备的网络（幂等）。"""
        self._shutdown(announce=True, leading_blank=ctrl_c)

    def _shutdown(self, announce=True, leading_blank=False):
        with self._lifecycle_lock:
            if self._shutdown_complete:
                return
            self._shutting_down.set()
            if announce:
                if leading_blank:
                    IO.spacer()
                IO.ok('正在清理并恢复网络，请稍候...')

            errors = []
            # Stop the timed recovery worker before freeing hosts so both paths
            # cannot restore the same host concurrently during shutdown.
            try:
                self._stop_temporary_block_worker()
            except Exception as e:
                errors.append(('停止定时恢复线程', e))
            # Stop discovery first so a reconnect callback cannot re-add a host
            # while the rest of the stack is being torn down.
            for label, action in (
                ('停止重连监控线程', self.host_watcher.stop),
                ('停止欺骗线程', self.arp_spoofer.stop),
                ('停止监控线程', self.bandwidth_monitor.stop),
            ):
                try:
                    action()
                except Exception as e:
                    errors.append((label, e))

            # ARPSpoofer.stop() already restored any still-spoofed host; this
            # pass clears limiter/monitor/watcher state and retries failures.
            with self.hosts_lock:
                hosts = list(self.hosts)
            for host in hosts:
                self._free_host_safe(host)

            try:
                for host in self.limiter.policy_hosts():
                    self._free_host_safe(host)
            except Exception as e:
                errors.append(('清理残留限速策略', e))

            for label, error in errors:
                IO.error('{}失败：{}'.format(label, error))
            self._shutdown_complete = True

    # ================================================================== 序号式交互界面

    def start(self):
        """启动序号式交互界面（同时兼容旧命令输入）。

        主界面：显示设备表（1..N）与动作序号（N+1 重新扫描 / N+2 解除全部限速 / N+3 说明 / 0 退出）。
        Ctrl+C：一键解除全部限速并恢复网络（连续两次 Ctrl+C 退出程序）。
        """
        self._active = True
        self._interrupt_streak = 0

        # 启动后自动扫描一次，省去用户手动输入命令
        try:
            self._do_scan(None)
        except Exception as e:
            IO.error('自动扫描失败：{}（可选择重新扫描重试）'.format(e))

        while self._active:
            try:
                self._render_main()
                raw = IO.input('请输入序号: ')
            except KeyboardInterrupt:
                if self._handle_ctrl_c():
                    break
                continue
            except EOFError:
                self.interrupt_handler(False)
                break
            except Exception as e:
                IO.error('读取输入失败：{}'.format(e))
                continue

            choice = (raw or '').strip()
            self._interrupt_streak = 0
            if not choice:
                continue

            try:
                self._handle_main_choice(choice)
            except KeyboardInterrupt:
                if self._handle_ctrl_c():
                    break
            except EOFError:
                self.interrupt_handler(False)
                break
            except Exception as e:
                IO.error('操作失败：{}（已忽略，可继续操作）'.format(e))

    def _handle_ctrl_c(self):
        """Ctrl+C：解除全部限速并恢复网络。连续两次 Ctrl+C 则退出。返回 True 表示应退出。"""
        self._interrupt_streak += 1
        if self._interrupt_streak >= 2:
            IO.ok('已解除全部限速并恢复网络，正在退出程序...')
            self._shutdown(announce=False)
            self.stop()
            return True
        self._emergency_release_all(reason='Ctrl+C')
        IO.print('已解除全部限速并恢复网络。可继续输入序号操作；再按一次 Ctrl+C 退出程序。')
        return False

    def _emergency_release_all(self, reason=None):
        """解除所有设备的限速/阻断并恢复 ARP/NDP（幂等，逐个主机隔离异常）。"""
        IO.spacer()
        IO.ok('正在解除全部限速并恢复网络{}...'.format('（{}）'.format(reason) if reason else ''))
        with self.hosts_lock:
            hosts = list(self.hosts)

        released = 0
        for host in hosts:
            if self._is_host_managed(host):
                try:
                    self._free_host(host)
                    released += 1
                except Exception as e:
                    IO.error('恢复 {} 失败：{}'.format(host.ip, e))

        # 防御：清理 limiter 中可能残留、但不在 hosts 列表里的策略
        try:
            for host in self.limiter.policy_hosts():
                try:
                    self._free_host(host)
                    released += 1
                except Exception as e:
                    IO.error('清理残留策略失败：{}'.format(e))
        except Exception:
            pass

        if released:
            IO.ok('已解除 {} 台设备的限速/阻断，网络已恢复。'.format(released))
        else:
            IO.ok('当前没有设备处于限速或阻断状态，网络正常。')

    @staticmethod
    def _is_host_managed(host):
        return bool(host.spoofed or host.limited or host.blocked)

    def _free_host_safe(self, host):
        try:
            self._free_host(host)
            return True
        except Exception as e:
            try:
                IO.error('恢复 {} 时出错：{}'.format(host.ip, e))
            except Exception:
                pass
            return False

    def _host_status_text(self, host):
        info = self.limiter.get_policy(host)
        if info is None:
            return '未限制'
        direction = info.get('direction')
        text_direction = Direction.pretty_direction(direction) if direction is not None else '上传 / 下载'
        if info.get('mode') == 'block':
            remaining = self._temporary_block_remaining(host)
            if remaining is not None:
                return '定时断网中（约 {} 秒后自动恢复）'.format(max(1, math.ceil(remaining)))
            return '已阻断（{}）'.format(text_direction)
        if info.get('rate') is not None:
            return '限速中 {}（{}）'.format(BitRate(info.get('rate')), text_direction)
        return '未限制'

    def _render_main(self):
        with self.hosts_lock:
            hosts = list(self.hosts)
        n = len(hosts)

        IO.spacer()
        title = ' Evil Limiter v{} ｜ 网卡 {}'.format(self.version, self.interface)
        IO.print(_header(title))
        extra = ' 本机 {} ｜ 网关 {} ｜ 子网掩码 {}'.format(self.local_ip, self.gateway_ip, self.netmask)
        IO.print(extra)
        if self.link_brief:
            IO.print(' 链路 {}'.format(self.link_brief))
        IO.print('-' * 78)

        if n == 0:
            IO.print(' 未发现设备。请选择 {} 重新扫描局域网（确认已连接 Wi-Fi / 网线）。'.format(n + 1))
        else:
            headers = ['序号', 'IP 地址', '设备型号', 'MAC 地址', '状态']
            rows = [headers]
            for idx, host in enumerate(hosts, start=1):
                tag = ''
                if host.ip == self.gateway_ip:
                    tag = ' [网关]'
                elif host.ip == self.local_ip:
                    tag = ' [本机]'
                rows.append([
                    str(idx),
                    host.ip + tag,
                    host.display_model(),
                    host.mac,
                    self._host_status_text(host),
                ])
            widths = [max(_text_width(r[i]) for r in rows) for i in range(len(headers))]
            IO.print('  ' + '  '.join(_pad(headers[i], widths[i]) for i in range(len(headers))))
            IO.print('  ' + '  '.join('-' * widths[i] for i in range(len(headers))))
            for r in rows[1:]:
                IO.print('  ' + '  '.join(_pad(r[i], widths[i], 'right' if i == 0 else 'left') for i in range(len(headers))))

        IO.print('-' * 78)
        IO.print('  {}  重新扫描局域网'.format(n + 1))
        IO.print('  {}  解除全部限速并恢复网络（等同按 Ctrl+C）'.format(n + 2))
        IO.print('  {}  使用说明'.format(n + 3))
        IO.print('   0  退出程序（自动恢复所有设备的网络）')
        if n > 0:
            IO.print(' 提示：输入设备序号 1~{} 进入该设备操作面板；按 Ctrl+C 一键解除全部限速。'.format(n))
        else:
            IO.print(' 提示：按 Ctrl+C 可随时解除全部限速并恢复网络。')

    def _handle_main_choice(self, choice):
        with self.hosts_lock:
            hosts = list(self.hosts)
        n = len(hosts)
        if choice == '0':
            self._quit_handler(None)
            return
        if not choice.isdigit():
            # 兼容旧命令：非数字输入交给原命令解析器处理
            self._dispatch_legacy(choice)
            return
        num = int(choice)
        if 1 <= num <= n:
            self._device_panel(hosts[num - 1])
            return
        if num == n + 1:
            self._do_scan(None)
            return
        if num == n + 2:
            self._emergency_release_all()
            return
        if num == n + 3:
            self._help_handler(None)
            return
        IO.error('序号无效：{}（有效范围：0 或 1~{}）'.format(choice, n + 3))

    def _dispatch_legacy(self, line):
        tokens = line.split()
        if not tokens:
            return
        try:
            self.parser.parse(tokens)
        except Exception as e:
            IO.error('命令执行失败：{}'.format(e))

    def _device_panel(self, host):
        """设备操作面板：纯序号选择各种限速/阻断/恢复操作。"""
        while self._active:
            try:
                with self.hosts_lock:
                    if host not in self.hosts:
                        IO.error('该设备已不在列表中（可能已重新扫描），返回主菜单。')
                        return
                self._render_panel(host)
                raw = IO.input('请输入序号: ')
            except KeyboardInterrupt:
                if self._handle_ctrl_c():
                    return
                return
            except EOFError:
                self.interrupt_handler(False)
                self.stop()
                return
            except Exception as e:
                IO.error('读取输入失败：{}'.format(e))
                continue

            choice = (raw or '').strip()
            if not choice:
                continue

            try:
                if self._handle_panel_choice(host, choice) == 'back':
                    return
            except KeyboardInterrupt:
                self._handle_ctrl_c()
                return
            except Exception as e:
                IO.error('操作失败：{}（已忽略，可继续操作）'.format(e))

    def _render_panel(self, host):
        IO.spacer()
        IO.print(_header(' 设备 {} ｜ {}'.format(host.ip, host.display_model())))
        IO.print('-' * 78)
        IO.print(' 设备型号 : {}{}'.format(
            host.model or '未探测到具体型号（对方未开放识别服务）',
            '（来源：{}）'.format(host.model_source) if host.model_source else ''))
        IO.print(' 主机名   : {}'.format(host.name or '未解析到（对方未开启主机名/NetBIOS）'))
        IO.print(' 身份推测 : {}'.format(host.type_hint or '未知'))
        IO.print(' MAC 地址 : {}{}'.format(host.mac, '（随机/私有 MAC）' if getattr(host, 'mac_random', False) else ''))
        IO.print(' 厂商     : {}'.format(getattr(host, 'vendor', '') or '未知厂商'))
        IO.print(' IPv6     : {}'.format(host.pretty_v6(max_items=3)))
        if getattr(host, 'services', None):
            IO.print(' 开放服务 : {}'.format(', '.join(host.services[:8])))
        IO.print(' 当前状态 : {}'.format(self._host_status_text(host)))
        IO.print('-' * 78)
        IO.print('  1  一键限速 512kbit（上传 + 下载，常用默认）')
        IO.print('  2  一键限速 1mbit（上传 + 下载）')
        IO.print('  3  极限限速 5bit（几乎断网，用于验证限速生效）')
        IO.print('  4  自定义限速速率…（上传 + 下载）')
        IO.print('  5  持续断网（上传 + 下载全部禁止，需手动恢复）')
        IO.print('  6  解除该设备限速/阻断（恢复正常上网）')
        IO.print('  7  仅限制上传 512kbit')
        IO.print('  8  仅限制下载 512kbit')
        IO.print('  9  实时监控该设备带宽（按 Ctrl+C 返回）')
        IO.print(' 10  限时断网（10-300 秒，默认 60 秒，到期自动恢复）')
        IO.print('  0  返回主菜单')
        IO.print(' 提示：按 Ctrl+C 可一键解除全部限速并恢复网络。')

    def _handle_panel_choice(self, host, choice):
        if choice == '0':
            return 'back'
        if not choice.isdigit():
            IO.error('请输入序号（0-10）。')
            return
        num = int(choice)
        if num == 1:
            self._apply_limit(host, BitRate(512000), Direction.BOTH)
        elif num == 2:
            self._apply_limit(host, BitRate(1000000), Direction.BOTH)
        elif num == 3:
            self._apply_limit(host, BitRate(5), Direction.BOTH)
        elif num == 4:
            rate = self._prompt_rate()
            if rate is not None:
                self._apply_limit(host, rate, Direction.BOTH)
        elif num == 5:
            self._apply_block(host, Direction.BOTH)
        elif num == 6:
            if self._is_host_managed(host):
                if self._free_host_safe(host):
                    IO.ok('已解除 {}{}{} 的限速/阻断，网络已恢复。'.format(
                        IO.Fore.LIGHTYELLOW_EX, host.ip, IO.Style.RESET_ALL))
            else:
                IO.ok('{}{}{} 当前未受限，无需解除。'.format(
                    IO.Fore.LIGHTYELLOW_EX, host.ip, IO.Style.RESET_ALL))
        elif num == 7:
            self._apply_limit(host, BitRate(512000), Direction.OUTGOING)
        elif num == 8:
            self._apply_limit(host, BitRate(512000), Direction.INCOMING)
        elif num == 9:
            self._monitor_single_host(host)
        elif num == 10:
            seconds = self._prompt_disconnect_seconds()
            if seconds is not None:
                self._apply_block(host, Direction.BOTH, temporary_seconds=seconds)
        else:
            IO.error('序号无效：{}（有效范围 0-10）'.format(choice))

    def _prompt_rate(self):
        """交互式输入速率；直接回车取消。非法输入给出原因并重新询问。"""
        while True:
            try:
                text = IO.input('请输入速率（示例：100 = 100kbit、500kbit、1mbit、5bit；直接回车取消）: ')
            except (KeyboardInterrupt, EOFError):
                IO.print('')
                return None
            text = (text or '').strip()
            if not text:
                return None
            try:
                return _parse_rate_input(text)
            except ValueError as e:
                IO.error('速率无效：{}'.format(e))

    def _prompt_disconnect_seconds(self):
        """询问限时断网秒数；直接回车使用安全的 60 秒默认值。"""
        while True:
            try:
                text = IO.input('请输入断网秒数（10-300，直接回车默认 60 秒；输入 0 取消）: ')
            except (KeyboardInterrupt, EOFError):
                IO.print('')
                return None
            text = (text or '').strip()
            if not text:
                return 60
            if not text.isdigit():
                IO.error('秒数无效：请输入 10-300 之间的整数。')
                continue
            seconds = int(text)
            if seconds == 0:
                return None
            if 10 <= seconds <= 300:
                return seconds
            IO.error('秒数无效：请输入 10-300 之间的整数。')

    def _rollback_new_spoof(self, host, added_spoof):
        if added_spoof and not host.limited and not host.blocked:
            try:
                self.arp_spoofer.remove(host, restore=True)
            except Exception:
                pass

    def _rollback_restriction(self, host, added_spoof, direction):
        """Undo a partially applied limit/block before reporting the failure."""
        try:
            self.limiter.unlimit(host, direction)
        except Exception:
            pass
        self._rollback_new_spoof(host, added_spoof)

    def _restriction_block_reason(self, host):
        """Return why a host must never be restricted; empty means allowed."""
        ip = str(getattr(host, 'ip', '') or '')
        mac = str(getattr(host, 'mac', '') or '').lower()
        gateway_ip = str(getattr(self, 'gateway_ip', '') or '')
        gateway_mac = str(getattr(self, 'gateway_mac', '') or '').lower()
        local_ip = str(getattr(self, 'local_ip', '') or '')
        local_mac = str(getattr(self, 'local_mac', '') or '').lower()
        if (ip and ip == gateway_ip) or (mac and mac == gateway_mac):
            return '该设备是局域网网关，限制它会同时破坏本机和全部设备的联网'
        if (ip and ip == local_ip) or (mac and mac == local_mac):
            return '该设备是本机，限制它会切断本机的管理连接'
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return '该地址不是有效的设备地址'
        if (address.is_loopback or address.is_multicast or address.is_unspecified
                or address.is_reserved):
            return '该地址不是可管理的单播设备'
        return ''

    def _apply_limit(self, host, rate, direction):
        """对单台主机应用限速；失败时回滚本次新建的欺骗状态。"""
        reason = self._restriction_block_reason(host)
        if reason:
            IO.error('安全保护已拒绝限速：{}。'.format(reason))
            return False
        added_spoof = False
        try:
            if not host.spoofed:
                self.arp_spoofer.add(host)
                added_spoof = True
            self.limiter.limit(host, direction, rate)
            self.bandwidth_monitor.add(host)
            IO.ok('{}{}{} 的{} 已限速为 {}{}{}。'.format(
                IO.Fore.LIGHTYELLOW_EX, host.ip, IO.Style.RESET_ALL,
                Direction.pretty_direction(direction),
                IO.Fore.LIGHTRED_EX, rate, IO.Style.RESET_ALL))
            return True
        except Exception as e:
            self._rollback_restriction(host, added_spoof, direction)
            IO.error('限速失败：{}'.format(e))
            return False

    def _apply_block(self, host, direction, temporary_seconds=None):
        """阻断主机；temporary_seconds 非空时由独立恢复线程到期解除。"""
        reason = self._restriction_block_reason(host)
        if reason:
            IO.error('安全保护已拒绝断网：{}。'.format(reason))
            return False
        added_spoof = False
        try:
            if not host.spoofed:
                self.arp_spoofer.add(host)
                added_spoof = True
            self.limiter.block(host, direction)
            self.bandwidth_monitor.add(host)
        except Exception as e:
            self._rollback_restriction(host, added_spoof, direction)
            IO.error('阻断失败：{}'.format(e))
            return False

        if temporary_seconds is not None:
            try:
                self._schedule_temporary_block(host, temporary_seconds)
            except Exception as e:
                self._cancel_temporary_block(host)
                restored = self._free_host_safe(host)
                if restored:
                    IO.error('限时断网启动失败，网络已恢复：{}'.format(e))
                else:
                    IO.error('限时断网启动失败且自动恢复未完成，请立即按 Ctrl+C 并检查网络：{}'.format(e))
                return False
            IO.ok('{}{}{} 已进入限时断网（{} 秒，到期自动恢复）。'.format(
                IO.Fore.LIGHTYELLOW_EX, host.ip, IO.Style.RESET_ALL, temporary_seconds))
        else:
            IO.ok('{}{}{} 的{} 已阻断。'.format(
                IO.Fore.LIGHTYELLOW_EX, host.ip, IO.Style.RESET_ALL,
                Direction.pretty_direction(direction)))
        return True

    def _schedule_temporary_block(self, host, seconds):
        seconds = float(seconds)
        if seconds <= 0:
            raise ValueError('断网时长必须大于 0 秒')
        deadline = time.monotonic() + seconds
        with self._temporary_blocks_condition:
            if getattr(self, '_shutting_down', None) is not None and self._shutting_down.is_set():
                raise RuntimeError('程序正在退出，拒绝启动限时断网')
            # [original deadline, next release attempt, failure count]
            state = [deadline, deadline, 0]
            self._temporary_blocks[host] = state
            thread = getattr(self, '_temporary_block_thread', None)
            if thread is None or not thread.is_alive():
                thread = threading.Thread(
                    target=self._temporary_block_worker,
                    name='evillimiter-deadman-recovery', daemon=True)
                self._temporary_block_thread = thread
                thread.start()
            self._temporary_blocks_condition.notify_all()

    def _temporary_block_remaining(self, host):
        blocks = getattr(self, '_temporary_blocks', None)
        if blocks is None:
            return None
        with self._temporary_blocks_condition:
            state = blocks.get(host)
            if state is None:
                return None
            return max(0.0, state[0] - time.monotonic())

    def _cancel_temporary_block(self, host):
        blocks = getattr(self, '_temporary_blocks', None)
        if blocks is None:
            return
        with self._temporary_blocks_condition:
            blocks.pop(host, None)
            self._temporary_blocks_condition.notify_all()

    def _cancel_all_temporary_blocks(self):
        blocks = getattr(self, '_temporary_blocks', None)
        if blocks is None:
            return
        with self._temporary_blocks_condition:
            blocks.clear()
            self._temporary_blocks_condition.notify_all()

    def _move_temporary_block(self, old_host, new_host):
        blocks = getattr(self, '_temporary_blocks', None)
        if blocks is None:
            return
        with self._temporary_blocks_condition:
            state = blocks.pop(old_host, None)
            if state is not None and new_host not in blocks:
                blocks[new_host] = state
            self._temporary_blocks_condition.notify_all()

    def _stop_temporary_block_worker(self):
        condition = getattr(self, '_temporary_blocks_condition', None)
        if condition is None:
            return
        self._cancel_all_temporary_blocks()
        thread = getattr(self, '_temporary_block_thread', None)
        self._temporary_block_thread = None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)

    def _temporary_block_worker(self):
        """Dead-man recovery: expire timed blocks and retry failed restoration."""
        while not self._shutting_down.is_set():
            with self._temporary_blocks_condition:
                while not self._shutting_down.is_set():
                    if not self._temporary_blocks:
                        self._temporary_blocks_condition.wait(timeout=1.0)
                        continue
                    now = time.monotonic()
                    due = [(host, state) for host, state in self._temporary_blocks.items()
                           if state[1] <= now]
                    if due:
                        break
                    next_attempt = min(state[1] for state in self._temporary_blocks.values())
                    self._temporary_blocks_condition.wait(timeout=max(0.0, next_attempt - now))
                if self._shutting_down.is_set():
                    return

            for host, state in due:
                with self._temporary_blocks_condition:
                    if self._temporary_blocks.get(host) is not state:
                        continue
                try:
                    with self._recovery_lock:
                        with self._temporary_blocks_condition:
                            if self._temporary_blocks.get(host) is not state:
                                continue
                        self._free_host_core(host)
                except Exception as e:
                    with self._temporary_blocks_condition:
                        if self._temporary_blocks.get(host) is state:
                            first_failure = state[2] == 0
                            state[2] += 1
                            delay = min(5.0, self._temporary_retry_delay * state[2])
                            state[1] = time.monotonic() + delay
                            if first_failure:
                                try:
                                    IO.error('定时断网自动恢复 {} 失败，将自动重试：{}'.format(host.ip, e))
                                except Exception:
                                    pass
                    continue
                with self._temporary_blocks_condition:
                    if self._temporary_blocks.get(host) is not state:
                        continue
                    self._temporary_blocks.pop(host, None)
                IO.ok('定时断网已到期：{}{}{} 已自动恢复网络。'.format(
                    IO.Fore.LIGHTYELLOW_EX, host.ip, IO.Style.RESET_ALL))

    def _monitor_single_host(self, host):
        """单设备实时带宽监控，按 Ctrl+C（或出错）返回设备面板。"""
        try:
            if not host.spoofed:
                self.arp_spoofer.add(host)
            self.bandwidth_monitor.add(host)
        except Exception as e:
            IO.error('启动监控失败：{}'.format(e))
            return

        try:
            while True:
                result = self.bandwidth_monitor.get(host)
                if result is None:
                    IO.error('暂无该设备的流量数据（稍后再试）。')
                    return
                IO.clear()
                IO.print(get_main_banner(self.version))
                IO.print(_header(' 实时监控 ｜ {} ｜ {}'.format(host.ip, host.display_name())))
                IO.print('-' * 78)
                IO.print(' 当前状态 : {}'.format(self._host_status_text(host)))
                IO.print(' 上传速率 : {}    下载速率 : {}'.format(result.upload_rate, result.download_rate))
                IO.print(' 累计流量 : 上传 {}    下载 {}'.format(result.upload_total_size, result.download_total_size))
                IO.print(' 包数量   : 上传 {}    下载 {}'.format(result.upload_total_count, result.download_total_count))
                IO.print('-' * 78)
                IO.print(' 说明：↑ 上传，↓ 下载；按 Ctrl+C 返回设备操作面板。')
                time.sleep(0.5)
        except KeyboardInterrupt:
            IO.print('')
            IO.ok('已退出实时监控（限速策略保持不变）。')
            return

    # ------------------------------------------------------------------ 旧命令处理器（兼容保留）

    def _do_scan(self, iprange_arg=None):
        """（重新）扫描局域网；返回是否成功。会先恢复现有设备的网络再扫描。"""
        iprange = None
        if iprange_arg:
            iprange = self._parse_iprange(iprange_arg)
            if iprange is None:
                IO.error('IP 范围无效。')
                return False

        with self.hosts_lock:
            old_hosts = list(self.hosts)
        for host in old_hosts:
            self._free_host_safe(host)

        IO.spacer()
        IO.ok('正在扫描局域网并识别设备型号，请稍候...')
        try:
            hosts = self.host_scanner.scan(iprange)
        except KeyboardInterrupt:
            IO.error('扫描已中止。')
            return False
        except Exception as e:
            IO.error('扫描失败：{}'.format(e))
            with self.hosts_lock:
                self.hosts = []
            return False

        with self.hosts_lock:
            self.hosts = list(hosts)

        IO.ok('发现 {}{}{} 台主机。'.format(IO.Fore.LIGHTYELLOW_EX, len(hosts), IO.Style.RESET_ALL))
        IO.spacer()
        return True

    def _scan_handler(self, args):
        """
        Handles 'scan' command-line argument
        (Re)scans for hosts on the network
        """
        self._do_scan(args.iprange)

    def _hosts_handler(self, args):
        """
        Handles 'hosts' command-line argument
        Displays discovered hosts
        """
        table_data = [[
            _header('ID'),
            _header('IP 地址'),
            _header('MAC 地址'),
            _header('主机名'),
            _header('状态')
        ]]
        
        with self.hosts_lock:
            for host in self.hosts:
                table_data.append([
                    '{}{}{}'.format(IO.Fore.LIGHTYELLOW_EX, self._get_host_id(host, lock=False), IO.Style.RESET_ALL),
                    host.ip,
                    host.mac,
                    host.name or '',
                    host.pretty_status()
                ])

        table = SingleTable(table_data, '主机列表')

        if not args.force and not table.ok:
            IO.error('表格超出终端宽度，请调整窗口大小或字号，也可加 --force 强制显示。')
            return

        IO.spacer()
        IO.print(table.table)
        IO.spacer()

    def _limit_handler(self, args):
        """
        Handles 'limit' command-line argument
        Limits bandwith of host to specified rate
        """
        hosts = self._get_hosts_by_ids(args.id)
        if hosts is None or len(hosts) == 0:
            return

        try:
            rate = BitRate.from_rate_string(args.rate)
        except Exception:
            IO.error('限速速率无效（示例：200kbit、1mbit，单位支持 bit/kbit/mbit/gbit）。')
            return

        direction = self._parse_direction_args(args)

        for host in hosts:
            self._apply_limit(host, rate, direction)

    def _block_handler(self, args):
        """
        Handles 'block' command-line argument
        Blocks internet communication for host
        """
        hosts = self._get_hosts_by_ids(args.id)
        direction = self._parse_direction_args(args)

        if hosts is not None and len(hosts) > 0:
            for host in hosts:
                self._apply_block(host, direction)

    def _disconnect_handler(self, args):
        """命令行的限时断网入口；默认 60 秒，超过范围立即拒绝。"""
        hosts = self._get_hosts_by_ids(args.id)
        if hosts is None or len(hosts) == 0:
            return
        seconds = args.seconds or '60'
        if not seconds.isdigit() or not 10 <= int(seconds) <= 300:
            IO.error('断网时长无效：请输入 10-300 之间的整数秒。')
            return
        for host in hosts:
            self._apply_block(host, Direction.BOTH, temporary_seconds=int(seconds))

    def _free_handler(self, args):
        """
        Handles 'free' command-line argument
        Frees the host from all limitations
        """
        hosts = self._get_hosts_by_ids(args.id)
        if hosts is not None and len(hosts) > 0:
            for host in hosts:
                self._free_host(host)

    def _add_handler(self, args):
        """
        Handles 'add' command-line argument
        Adds custom host to host list
        """
        ip = args.ip
        if not netutils.validate_ip_address(ip):
            IO.error('IP 地址无效。')
            return

        if args.mac:
            mac = args.mac
            if not netutils.validate_mac_address(mac):
                IO.error('MAC 地址无效。')
                return
        else:
            mac = netutils.get_mac_by_ip(self.interface, ip)
            if mac is None:
                IO.error('无法解析 MAC 地址，请用 --mac 手动指定。')
                return

        with self.hosts_lock:
            if any(existing.ip == ip or existing.mac == mac.lower() for existing in self.hosts):
                IO.error('该主机已存在（IP 或 MAC 重复）。')
                return

        name = ''
        try:
            host_info = socket.gethostbyaddr(ip)
            name = '' if host_info is None else host_info[0]
        except (socket.herror, socket.gaierror, OSError):
            pass

        host = Host(ip, mac.lower(), name)
        try:
            resolve_identity(host)
        except Exception:
            pass

        with self.hosts_lock:
            if any(existing.ip == host.ip or existing.mac == host.mac for existing in self.hosts):
                IO.error('该主机已存在（IP 或 MAC 重复）。')
                return
            self.hosts.append(host)

        IO.ok('主机已添加。')

    def _monitor_handler(self, args):
        """
        Handles 'monitor' command-line argument
        Monitors hosts bandwidth usage
        """
        def get_bandwidth_results():
            with self.hosts_lock:
                return [x for x in [(y, self.bandwidth_monitor.get(y)) for y in self.hosts] if x[1] is not None]

        interval = 0.5  # in s
        if args.interval:
            if not args.interval.isdigit() or int(args.interval) <= 0:
                IO.error('刷新间隔无效（应为正整数毫秒，例如 500）。')
                return

            interval = int(args.interval) / 1000    # from ms to s

        if len(get_bandwidth_results()) == 0:
            IO.error('没有可监控的主机。')
            return

        # plain ANSI screen refresh (works on Windows and Linux, no curses needed)
        try:
            while True:
                host_results = get_bandwidth_results()
                if len(host_results) == 0:
                    IO.error('没有可监控的主机。')
                    return

                table_data = [[
                    _header('ID'),
                    _header('IP 地址'),
                    _header('主机名'),
                    _header('实时速率（每秒）'),
                    _header('累计流量'),
                    _header('包数'),
                ]]

                for host, result in host_results:
                    table_data.append([
                        '{}{}{}'.format(IO.Fore.LIGHTYELLOW_EX, self._get_host_id(host), IO.Style.RESET_ALL),
                        host.ip,
                        host.name or '',
                        '{}↑ {}↓'.format(result.upload_rate, result.download_rate),
                        '{}↑ {}↓'.format(result.upload_total_size, result.download_total_size),
                        '{}↑ {}↓'.format(result.upload_total_count, result.download_total_count),
                    ])

                table = SingleTable(table_data, '带宽监控')

                IO.clear()
                IO.print(table.table)
                IO.print('')
                IO.print('说明：↑ 上传，↓ 下载；按 Ctrl+C 退出监控。')

                time.sleep(interval)
        except KeyboardInterrupt:
            IO.print('')
            return

    def _analyze_handler(self, args):
        hosts = self._get_hosts_by_ids(args.id)
        if hosts is None or len(hosts) == 0:
            IO.error('没有可分析的主机。')
            return
        
        duration = 30 # in s
        if args.duration:
            if not args.duration.isdigit():
                IO.error('统计时长无效（应为秒数，例如 30）。')
                return

            duration = int(args.duration)

        hosts_to_be_freed = set()
        host_values = {}

        for host in hosts:
            if not host.spoofed:
                hosts_to_be_freed.add(host)

            self.arp_spoofer.add(host)
            self.bandwidth_monitor.add(host)

            host_result = self.bandwidth_monitor.get(host)
            host_values[host] = {}
            host_values[host]['prev'] = (host_result.upload_total_size, host_result.download_total_size)

        IO.ok('正在统计流量，持续 {} 秒...'.format(duration))
        time.sleep(duration)

        error_occurred = False
        for host in hosts:
            host_result = self.bandwidth_monitor.get(host)

            if host_result is None:
                # host reconnected during analysis
                IO.error('分析期间主机重连了，已中止。')
                error_occurred = True
            else:
                host_values[host]['current'] = (host_result.upload_total_size, host_result.download_total_size)

        IO.ok('正在清理...')
        for host in hosts_to_be_freed:
            self._free_host(host)

        if error_occurred:
            return

        upload_chart = BarChart(max_bar_length=29)
        download_chart = BarChart(max_bar_length=29)

        for host in hosts:
            upload_value = host_values[host]['current'][0] - host_values[host]['prev'][0]
            download_value = host_values[host]['current'][1] - host_values[host]['prev'][1]

            prefix = '{}{}{} ({}, {})'.format(
                IO.Fore.LIGHTYELLOW_EX, self._get_host_id(host), IO.Style.RESET_ALL,
                host.ip,
                host.name or ''
            )
            
            upload_chart.add_value(upload_value.value, prefix, upload_value)
            download_chart.add_value(download_value.value, prefix, download_value)

        upload_table = SingleTable([[upload_chart.get()]], '上传')
        download_table = SingleTable([[download_chart.get()]], '下载')

        upload_table.inner_heading_row_border = False
        download_table.inner_heading_row_border = False

        IO.spacer()
        IO.print(upload_table.table)
        IO.print(download_table.table)
        IO.spacer()

    def _stats_handler(self, args):
        """
        Handles 'stats' command-line argument
        Shows the live relay/shaper counters (Windows data plane)
        """
        if not IS_WINDOWS or self.forwarder is None:
            IO.error('统计命令仅在 Windows 版可用（Linux 版由内核 tc/iptables 限速）。')
            return

        stats = self.forwarder.get_stats()

        rows = [[
            _header('统计项'), _header('数值'), _header('说明')
        ]]
        rows.append(['已捕获', str(stats.get('seen', 0)), '被欺骗主机发往本机或从网关发往本机的包'])
        rows.append(['其中 IPv4', str(stats.get('ipv4', 0)), 'IPv4 包数'])
        rows.append(['其中 IPv6', str(stats.get('ipv6', 0)), 'IPv6 包数'])
        rows.append(['上行（捕获/转发/丢弃）', '{} / {} / {}'.format(
            stats.get('up_seen', 0), stats.get('up_forwarded', 0), stats.get('up_dropped', 0)), '主机 → 网关'])
        rows.append(['下行（捕获/转发/丢弃）', '{} / {} / {}'.format(
            stats.get('down_seen', 0), stats.get('down_forwarded', 0), stats.get('down_dropped', 0)), '网关 → 主机'])
        rows.append(['已转发', str(stats.get('forwarded', 0)), '按策略放行并成功重注入的包'])
        rows.append(['整形排队', str(stats.get('delayed', 0)), '因限速被延后发送的包'])
        rows.append(['已丢弃', str(stats.get('dropped', 0)), '因限速/阻断主动丢掉的包'])
        rows.append(['发送错误', str(stats.get('errors', 0)), '底层注入失败的包'])

        table = SingleTable(rows, '转发器统计（自启动以来累计）')

        IO.spacer()
        IO.print(table.table)
        IO.spacer()

        with self.hosts_lock:
            limited = [h for h in self.hosts if h.limited or h.blocked]

        if limited:
            policy_rows = [[
                _header('IP 地址'), _header('MAC 地址'), _header('状态'), _header('速率 / 方向')
            ]]
            for host in limited:
                info = self.limiter.get_policy(host) or {}
                rate = info.get('rate')
                direction = info.get('direction')
                if info.get('mode') == 'block':
                    state = '已阻断'
                    detail = Direction.pretty_direction(direction) if direction is not None else '-'
                else:
                    state = '限速中'
                    detail = '{} / {}'.format(BitRate(rate), Direction.pretty_direction(direction) if direction is not None else '-')
                policy_rows.append([host.ip, host.mac, state, detail])
            IO.print(SingleTable(policy_rows, '当前限速策略').table)
            IO.spacer()
        else:
            IO.print('当前没有处于限速或阻断状态的主机。')
            IO.spacer()

    def _watch_handler(self, args):
        if len(args) == 0:
            watch_table_data = [[
                _header('ID'),
                _header('IP 地址'),
                _header('MAC 地址')
            ]]

            set_table_data = [[
                _header('设置项'),
                _header('当前值')
            ]]

            hist_table_data = [[
                _header('ID'),
                _header('原 IP 地址'),
                _header('新 IP 地址'),
                _header('时间')
            ]]

            iprange = self.host_watcher.iprange
            interval = self.host_watcher.interval

            set_table_data.append([
                '{}range{}'.format(IO.Fore.LIGHTYELLOW_EX, IO.Style.RESET_ALL),
                '{} 个地址'.format(len(iprange)) if iprange is not None else '默认（整个子网）'
            ])

            set_table_data.append([
                '{}interval{}'.format(IO.Fore.LIGHTYELLOW_EX, IO.Style.RESET_ALL),
                '{} 秒'.format(interval)
            ])

            for host in self.host_watcher.hosts:
                watch_table_data.append([
                    '{}{}{}'.format(IO.Fore.LIGHTYELLOW_EX, self._get_host_id(host), IO.Style.RESET_ALL),
                    host.ip,
                    host.mac
                ])

            for recon in self.host_watcher.log_list:
                hist_table_data.append([
                    recon['old'].mac,
                    recon['old'].ip,
                    recon['new'].ip,
                    recon['time']
                ])

            watch_table = SingleTable(watch_table_data, '重连监控列表')
            set_table = SingleTable(set_table_data, '设置')
            hist_table = SingleTable(hist_table_data, '重连记录')

            IO.spacer()
            IO.print(watch_table.table)
            IO.spacer()
            IO.print(set_table.table)
            IO.spacer()
            IO.print(hist_table.table)
            IO.spacer()

    def _watch_add_handler(self, args):
        """
        Handles 'watch add' command-line argument
        Adds host to the reconnection watch list
        """
        hosts = self._get_hosts_by_ids(args.id)
        if hosts is None or len(hosts) == 0:
            return

        for host in hosts:
            self.host_watcher.add(host)

    def _watch_remove_handler(self, args):
        """
        Handles 'watch remove' command-line argument
        Removes host from the reconnection watch list
        """
        hosts = self._get_hosts_by_ids(args.id)
        if hosts is None or len(hosts) == 0:
            return

        for host in hosts:
            self.host_watcher.remove(host)

    def _watch_set_handler(self, args):
        """
        Handles 'watch set' command-line argument
        Modifies settings of the reconnection reconnection watcher
        """
        if args.attribute.lower() in ('range', 'iprange', 'ip_range'):
            iprange = self._parse_iprange(args.value)
            if iprange is not None:
                self.host_watcher.iprange = iprange
            else:
                IO.error('IP 范围无效。')
        elif args.attribute.lower() in ('interval'):
            if args.value.isdigit() and int(args.value) > 0:
                self.host_watcher.interval = int(args.value)
            else:
                IO.error('间隔无效（应为正整数秒）。')
        else:
            IO.error('{}{}{} 不是有效的设置项（可用：range、interval）。'.format(IO.Fore.LIGHTYELLOW_EX, args.attribute, IO.Style.RESET_ALL))

    def _reconnect_callback(self, old_host, new_host):
        """把限速/监控状态从旧 IP 迁移到重连后的同一设备。"""
        if self._shutting_down.is_set():
            return
        with self.hosts_lock:
            if old_host not in self.hosts:
                return
            self.hosts[self.hosts.index(old_host)] = new_host

        self._move_temporary_block(old_host, new_host)

        # Migrate policies first so queued frames and shaper modes move with
        # the host before the spoofer removes its old bookkeeping.
        self.limiter.replace(old_host, new_host)

        self.arp_spoofer.remove(old_host, restore=False)
        self.arp_spoofer.add(new_host)

        self.host_watcher.remove(old_host)
        self.host_watcher.add(new_host)

        self.bandwidth_monitor.replace(old_host, new_host)

    def _clear_handler(self, args):
        """
        Handler for the 'clear' command-line argument
        Clears the terminal window and re-prints the banner
        """
        IO.clear()
        IO.print(get_main_banner(self.version))
        self._print_help_reminder()

    def _help_handler(self, args):
        """
        Handles 'help' command-line argument
        Prints help message including commands and usage
        """
        IO.print(
            """
{y}【推荐用法：只用输入序号】{r}
    程序启动后会自动扫描局域网并显示设备表：
      1 ~ N        设备序号：直接输入序号进入该设备的操作面板
      N+1          重新扫描局域网
      N+2          解除全部限速并恢复网络（等同按 Ctrl+C）
      N+3          显示本说明
      0            退出程序（自动恢复所有设备的网络）
    设备操作面板（输入序号即可，无需命令）：
      1 一键限速 512kbit        2 一键限速 1mbit         3 极限限速 5bit
      4 自定义限速速率          5 持续断网（手动恢复）   6 解除限速/阻断
      7 仅限上传 512kbit        8 仅限下载 512kbit       9 实时监控带宽
     10 限时断网（10-300 秒，默认 60 秒，到期自动恢复）
      0 返回主菜单
{y}【快捷键】{r}
    Ctrl+C         一键解除全部限速并恢复网络（不会退出程序；连续两次 Ctrl+C 退出）
    说明：设备表展示 序号 / IP 地址（含 [网关] [本机] 标注）/ 设备型号 / MAC / 状态。
          设备型号由 UPnP、mDNS(AirPlay/GoogleCast/打印机/HomeKit)、HTTP 管理页标题、
          SSH banner、反向 DNS、NetBIOS、厂商 OUI 综合探测；面板中可查看型号来源、主机名、
          厂商、IPv6 与开放服务。

{y}【以下旧命令仍然兼容，可直接输入】{r}

{y}【扫描】scan (--range [IP 范围]){r}
    扫描局域网内在线主机（第一步通常先执行它），用于发现可限速的目标设备。
    示例：scan
          scan --range 192.168.178.1-192.168.178.50
          scan --range 192.168.178.1/24

{y}【列表】hosts (--force){r}
    列出所有已扫描到的主机及对应 ID（含 IP、MAC、主机名、状态）。

{y}【限速】limit [ID1,ID2,...] [速率] (--upload) (--download){r}
    限制主机的带宽；不加 --upload / --download 时同时限制上传和下载。
    速率单位：bit、kbit、mbit、gbit（Windows 版同时对 IPv4 与 IPv6 流量生效）。
    示例：limit 4 100kbit
          limit 2,3,4 1gbit --download
          limit all 200kbit --upload
          limit 3 5bit                （极低速率，用于验证限速确实生效）

{y}【阻断】block [ID1,ID2,...] (--upload) (--download){r}
    持续阻断主机的网络连接，直到手动执行 free、按 Ctrl+C 或退出程序。
    示例：block 3,2
          block all --upload

{y}【限时断网】disconnect [ID1,ID2,...] (--seconds 10-300){r}
    暂时断开主机网络，独立恢复线程到期后自动解除；默认 60 秒，最长 300 秒。
    程序会拒绝把本机或局域网网关作为目标，恢复失败时每秒重试。
    示例：disconnect 3
          disconnect 2,4 --seconds 120

{y}【解封】free [ID1,ID2,...]{r}
    解除主机的限速与阻断，恢复自由上网。
    示例：free 3
          free all

{y}【添加】add [IP] (--mac [MAC]){r}
    手动添加主机到列表；MAC 会自动解析，也可用 --mac 手动指定。
    示例：add 192.168.178.24
          add 192.168.1.50 --mac aa:bb:cc:dd:ee:ff

{y}【监控】monitor (--interval [毫秒]){r}
    实时查看被限速主机的带宽使用情况（按 Ctrl+C 退出监控）。
    示例：monitor --interval 600

{y}【分析】analyze [ID1,ID2,...] (--duration [秒]){r}
    不限速，只统计一段时间内各主机的流量占比。
    示例：analyze 2,3 --duration 120

{y}【统计】stats{r}
    查看 Windows 转发器的实时计数（已捕获 / IPv4 / IPv6 / 已转发 / 整形排队 / 已丢弃 / 错误）
    以及当前所有限速、阻断策略。用来确认限速确实作用在真实流量上。
    示例：stats

{y}【重连监控】watch{r}
    主机重连换 IP 后，自动把限速规则迁移到新 IP。
    用法：watch                              查看重连监控状态
          watch add [ID1,ID2,...]            加入重连监控（例：watch add 3,4）
          watch remove [ID1,ID2,...]         移出重连监控（例：watch remove all）
          watch set range [IP 范围]          设置重连扫描范围
          watch set interval [秒]            设置扫描间隔（例：watch set interval 120）

{y}【其他】{r}
    clear / cls   清屏并重新显示标题
    help / ?      显示本帮助
    quit / exit   退出程序（自动恢复被欺骗设备的网络）

{y}提示：{r}ID 也可以直接写 IP 或 MAC；写 all 表示全部主机。
            """.format(y=IO.Fore.LIGHTYELLOW_EX, r=IO.Style.RESET_ALL)
        )
    def _quit_handler(self, args):
        self.interrupt_handler(False)
        self.stop()

    def _get_host_id(self, host, lock=True):
        ret = None

        if lock:
            self.hosts_lock.acquire()
        try:
            for i, host_ in enumerate(self.hosts):
                if host_ == host:
                    ret = i
                    break
        finally:
            if lock:
                self.hosts_lock.release()

        return ret

    def _print_help_reminder(self):
        IO.print('提示：直接输入 {Y}序号{R} 即可操作（如设备序号 / 0 退出），按 {Y}Ctrl+C{R} 一键解除全部限速；输入 {Y}help{R} 查看完整说明。'.format(
            Y=IO.Fore.LIGHTYELLOW_EX, R=IO.Style.RESET_ALL))

    def _get_hosts_by_ids(self, ids_string):
        if ids_string == 'all':
            with self.hosts_lock:
                return self.hosts.copy()

        ids = ids_string.split(',')
        hosts = set()

        with self.hosts_lock:
            for id_ in ids:
                is_mac = netutils.validate_mac_address(id_)
                is_ip = netutils.validate_ip_address(id_)
                is_id_ = id_.isdigit()

                if not is_mac and not is_ip and not is_id_:
                    IO.error('无效的标识：\'{}\'（应为 ID、IP 地址、MAC 地址或 all）。'.format(ids_string))
                    return

                if is_mac or is_ip:
                    found = False
                    for host in self.hosts:
                        if host.mac == id_.lower() or host.ip == id_:
                            found = True
                            hosts.add(host)
                            break
                    if not found:
                        IO.error('找不到匹配 {}{}{} 的主机（可先执行 scan 或 add）。'.format(IO.Fore.LIGHTYELLOW_EX, id_, IO.Style.RESET_ALL))
                        return
                else:
                    id_ = int(id_)
                    if len(self.hosts) == 0 or id_ not in range(len(self.hosts)):
                        IO.error('没有 ID 为 {}{}{} 的主机（先执行 hosts 查看 ID）。'.format(IO.Fore.LIGHTYELLOW_EX, id_, IO.Style.RESET_ALL))
                        return
                    hosts.add(self.hosts[id_])

        return hosts

    def _parse_direction_args(self, args):
        direction = Direction.NONE

        if args.upload:
            direction |= Direction.OUTGOING
        if args.download:
            direction |= Direction.INCOMING

        return Direction.BOTH if direction == Direction.NONE else direction

    def _parse_iprange(self, range):
        try:
            if '-' in range:
                return _bounded_hosts(netaddr.iter_iprange(*range.split('-')))
            return _bounded_hosts(netaddr.IPNetwork(range))
        except Exception:
            return

    def _free_host_core(self, host):
        """停止欺骗、清除限速/监控/重连状态；调用方负责串行化和定时器清理。"""
        errors = []
        if host.spoofed:
            try:
                self.arp_spoofer.remove(host, restore=True)
            except Exception as e:
                errors.append(('恢复 ARP/NDP', e))
        for label, action in (
            ('解除限速策略', lambda: self.limiter.unlimit(host, Direction.BOTH)),
            ('移除流量监控', lambda: self.bandwidth_monitor.remove(host)),
            ('移除重连监控', lambda: self.host_watcher.remove(host)),
        ):
            try:
                action()
            except Exception as e:
                errors.append((label, e))
        if errors:
            detail = '；'.join('{}: {}'.format(label, error) for label, error in errors)
            raise RuntimeError(detail)

    def _free_host(self, host):
        """手动解除入口：恢复成功后才取消倒计时，失败时保留自动重试。"""
        recovery_lock = getattr(self, '_recovery_lock', None)
        if recovery_lock is None:
            result = self._free_host_core(host)
            self._cancel_temporary_block(host)
            return result
        with recovery_lock:
            result = self._free_host_core(host)
            self._cancel_temporary_block(host)
            return result
