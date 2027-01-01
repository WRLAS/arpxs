# ==========================================================================
# 【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
# 在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
# 一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
# 分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
# ==========================================================================
import sys
import argparse
import platform
import collections

import evillimiter.net as netutils
from evillimiter import __version__, __description__
from evillimiter.menu import MainMenu
from evillimiter.console import IO, get_main_banner


InitialArguments = collections.namedtuple('InitialArguments', 'interface, gateway_ip, netmask, gateway_mac')


def get_version():
    return __version__


def get_description():
    return __description__


def is_privileged():
    if is_windows():
        return netutils.is_admin()
    return os.geteuid() == 0


def is_linux():
    return platform.system() == 'Linux'


def is_windows():
    return platform.system() == 'Windows'


def parse_arguments():
    """
    Parses the main command-line arguments (sys.argv)
    using argparse
    """
    parser = argparse.ArgumentParser(description='监控、分析并限制局域网内设备的带宽', add_help=False)
    parser._optionals.title = '选项'
    parser.add_argument('-h', '--help', action='help', default=argparse.SUPPRESS, help='显示本帮助信息并退出。')
    parser.add_argument('-i', '--interface', help='连接目标网络的网卡：友好名（如 WLAN、以太网）、描述关键词、GUID 或 NPF 路径；不指定则自动识别。')
    parser.add_argument('-g', '--gateway-ip', dest='gateway_ip', help='默认网关 IP 地址；不指定则自动识别。')
    parser.add_argument('-m', '--gateway-mac', dest='gateway_mac', help='网关 MAC 地址；不指定则自动识别。')
    parser.add_argument('-n', '--netmask', help='子网掩码；不指定则自动识别。')
    parser.add_argument('-f', '--flush', action='store_true', help='清空现有 iptables（防火墙）与 tc（流量控制）配置。')
    parser.add_argument('--list-interfaces', dest='list_interfaces', action='store_true', help='列出本机所有网卡（名称、类型、Wi-Fi 频段、MAC、IPv4 等）后退出。')
    parser.add_argument('--colorless', action='store_true', help='关闭彩色输出。')
    parser.add_argument('--web', action='store_true', help='启动本机网页控制台（仅监听 127.0.0.1）。')
    parser.add_argument('--native', action='store_true', help='启动原生桌面窗口控制台（使用 WebView2）。')
    parser.add_argument('--no-browser', action='store_true', help='网页模式下不自动打开浏览器。')
    parser.add_argument('--port', type=int, default=0, help='网页模式监听端口（默认自动选择空闲端口）。')

    return parser.parse_args()


def process_arguments(args):
    """
    Processes the specified command-line arguments, adds them to a named tuple
    and returns.
    Executes actions specified in the command line, e.g. flush network settings
    """
    if args.interface is None:
        interface = netutils.get_default_interface()
        if interface is None:
            IO.error('无法自动解析默认网卡，请手动指定（-i）。')
            return
    else:
        interface = netutils.resolve_interface(args.interface)
        if interface is None:
            IO.error('网卡 {}{}{} 不存在，或匹配到多个网卡（请写全名称）。'.format(IO.Fore.LIGHTYELLOW_EX, args.interface, IO.Style.RESET_ALL))
            IO.print('     可用 --list-interfaces 查看全部网卡名称。')
            return

    if is_windows():
        kind = netutils.interface_kind(interface)
        if kind in ('虚拟', '回环'):
            IO.error('所选网卡 {}{}{} 是{}网卡，无法用于局域网限速；请选择物理有线/无线网卡（--list-interfaces 可查看）。'.format(
                IO.Fore.LIGHTYELLOW_EX, interface, IO.Style.RESET_ALL, kind))
            return
        local_ipv4 = netutils.get_local_ip(interface)
        if not local_ipv4 or local_ipv4.startswith('169.254.'):
            IO.error('网卡 {}{}{} 未连接或未获取到 IPv4 地址，请检查网络连接（有线/Wi-Fi 频段）。'.format(
                IO.Fore.LIGHTYELLOW_EX, interface, IO.Style.RESET_ALL))
            return
        IO.ok('网卡：{}{}{}（{}）'.format(IO.Fore.LIGHTYELLOW_EX, interface, IO.Style.RESET_ALL,
                                     netutils.interface_brief(interface)))
    else:
        IO.ok('网卡：{}{}{}'.format(IO.Fore.LIGHTYELLOW_EX, interface, IO.Style.RESET_ALL))

    if args.gateway_ip is None:
        gateway_ip = netutils.get_default_gateway()
        if gateway_ip is None:
            IO.error('无法自动解析默认网关地址，请手动指定（-g）。')
            return
    else:
        gateway_ip = args.gateway_ip
        if not netutils.validate_ip_address(gateway_ip):
            IO.error('网关 IP 地址格式无效。')
            return

    IO.ok('网关 IP：{}{}{}'.format(IO.Fore.LIGHTYELLOW_EX, gateway_ip, IO.Style.RESET_ALL))

    if args.gateway_mac is None:
        gateway_mac = netutils.get_mac_by_ip(interface, gateway_ip)
        if gateway_mac is None:
            IO.error('无法解析网关 MAC 地址。')
            return
    else:
        if netutils.validate_mac_address(args.gateway_mac):
            gateway_mac = args.gateway_mac.lower()
        else:
            IO.error('网关 MAC 地址格式无效。')
            return

    IO.ok('网关 MAC：{}{}{}'.format(IO.Fore.LIGHTYELLOW_EX, gateway_mac, IO.Style.RESET_ALL))

    if args.netmask is None:
        netmask = netutils.get_default_netmask(interface)
        if netmask is None:
            IO.error('无法解析子网掩码，请手动指定（-n）。')
            return
    else:
        netmask = args.netmask

    IO.ok('子网掩码：{}{}{}'.format(IO.Fore.LIGHTYELLOW_EX, netmask, IO.Style.RESET_ALL))

    if is_windows():
        local_mac = netutils.get_local_mac(interface)
        if local_mac is None:
            IO.error('无法解析网卡 {} 的本机 MAC 地址。'.format(interface))
            return

    if args.flush:
        netutils.flush_network_settings(interface)
        IO.spacer()
        IO.ok('已刷新网络设置')

    return InitialArguments(interface=interface, gateway_ip=gateway_ip, gateway_mac=gateway_mac, netmask=netmask)


def initialize(interface):
    """
    Sets up requirements, e.g. IP-Forwarding, 3rd party applications
    """
    if not netutils.create_qdisc_root(interface):
        IO.spacer()
        IO.error('无法创建 qdisc 根句柄，请尝试刷新网络设置（--flush）。')
        return False

    if not netutils.enable_ip_forwarding():
        netutils.delete_qdisc_root(interface)
        IO.spacer()
        IO.error('无法开启 IP 转发。')
        return False

    return True


def cleanup(interface):
    """
    Resets what has been initialized
    """
    netutils.delete_qdisc_root(interface)
    netutils.disable_ip_forwarding()


def run():
    """
    Main entry point of the application
    Returns process exit code: 0 on normal exit, 1 on error.
    """
    version = get_version()
    args = parse_arguments()

    if not 0 <= args.port <= 65535:
        IO.error('端口必须在 0–65535 之间。')
        return 1

    # process_arguments() replaces args with a small InitialArguments tuple.
    launch_mode = {'web': args.web, 'native': args.native, 'no_browser': args.no_browser,
                   'port': args.port}

    IO.initialize(args.colorless)
    IO.print(get_main_banner(version))

    if not (is_linux() or is_windows()):
        IO.error('仅支持在 Linux 或 Windows 系统上运行。')
        return 1

    if getattr(args, 'list_interfaces', False) and is_windows():
        IO.print('本机网卡列表（[默认] 表示当前默认路由使用的网卡）：')
        for line in netutils.format_interfaces_table():
            IO.print('  ' + line)
        IO.print('')
        IO.print('提示：用 -i 指定网卡，例如 -i WLAN、-i 以太网 或 -i "Realtek"。')
        return 0

    if not is_privileged():
        IO.error('请以 root 身份运行。' if is_linux() else '请以管理员身份运行。')
        return 1

    if is_windows() and not netutils.pcap_available():
        IO.spacer()
        IO.error('Npcap 未安装或加载失败。')
        IO.print('     Windows 需要 Npcap 才能抓取和发送以太网帧。')
        IO.print('     请以管理员身份运行一次 install_windows.bat，或从 https://npcap.com 下载安装。')
        return 1

    args = process_arguments(args)

    if args is None:
        return 1

    if initialize(args.interface):
        IO.spacer()
        menu = None
        try:
            menu = MainMenu(version, args.interface, args.gateway_ip, args.gateway_mac, args.netmask,
                            show_help=not (launch_mode['web'] or launch_mode['native']))
            if launch_mode['native']:
                from evillimiter.webui import serve_native
                serve_native(menu, port=launch_mode['port'])
            elif launch_mode['web']:
                from evillimiter.webui import serve as serve_web
                serve_web(menu, open_browser=not launch_mode['no_browser'], port=launch_mode['port'])
            else:
                menu.start()
        except Exception as e:
            IO.error('运行失败：{}'.format(e))
            return 1
        finally:
            if menu is not None:
                try:
                    menu.interrupt_handler(False)
                except Exception as e:
                    IO.error('退出恢复失败，请检查网络后重试：{}'.format(e))
            cleanup(args.interface)
        return 0

    return 1


if __name__ == '__main__':
    try:
        sys.exit(run())
    except KeyboardInterrupt:
        sys.exit(0)
    except Exception:
        import traceback
        traceback.print_exc()
        sys.exit(1)
