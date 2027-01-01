# ==========================================================================
# 【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
# 在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
# 一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
# 分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
# ==========================================================================
"""主机层（合并原 host + identify + scan，并新增设备型号深度探测）。

职责：
  * Host 主机模型；
  * 设备身份识别：反向 DNS、NetBIOS、常见 OUI 厂商、随机 MAC 判断；
  * 具体型号探测：UPnP/SSDP 设备描述、mDNS/AirPlay/GoogleCast TXT、
    HTTP 管理页标题/Server 头、SSH banner；
  * ARP 扫描（Windows 批量发包 / POSIX srp1），并带同会话身份缓存。
"""
import re
import socket
import struct
import platform
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from netaddr import IPAddress
from scapy.all import srp1, ARP, Ether, AsyncSniffer, sendp  # pylint: disable=no-name-in-module
from tqdm import tqdm

from evillimiter.console import IO, BROADCAST
from evillimiter import net
from evillimiter.net import eui64_link_local as _net_eui64_link_local, normalize_mac

IS_WINDOWS = platform.system() == 'Windows'


def eui64_link_local(mac):
    """Backward-compatible wrapper: hosts used to return '' for an invalid MAC."""
    return _net_eui64_link_local(mac) or ''


class Host(object):
    def __init__(self, ip, mac, name):
        self.ip = ip
        normalized = normalize_mac(mac)
        if normalized:
            self.mac = ':'.join(normalized[i:i + 2] for i in range(0, 12, 2))
        else:
            self.mac = (mac or '').lower()
        self.name = name or ''
        self.spoofed = False
        self.limited = False
        self.blocked = False
        self.watched = False
        # IPv6 addresses of this host (link-local / global), learned or
        # derived from the MAC (EUI-64); used for NDP spoofing & forwarding
        self.v6addrs = set()
        ll = eui64_link_local(mac)
        if ll:
            self.v6addrs.add(ll)
        # identity info filled by resolve_identity()
        self.vendor = ''
        self.type_hint = ''
        self.mac_random = False
        # 具体型号（UPnP/mDNS/HTTP/SSH 探测结果）及来源，如 'TP-Link TL-WDR7650' / 'UPnP'
        self.model = ''
        self.model_source = ''
        self.services = []

    def __eq__(self, other):
        if not isinstance(other, Host):
            return NotImplemented
        return self.ip == other.ip and self.mac == other.mac

    def __hash__(self):
        return hash((self.ip, self.mac))

    def pretty_status(self):
        if self.limited:
            return '{}限速中{}'.format(IO.Fore.LIGHTRED_EX, IO.Style.RESET_ALL)
        elif self.blocked:
            return '{}已阻断{}'.format(IO.Fore.RED, IO.Style.RESET_ALL)
        else:
            return '未限制'

    def display_model(self):
        """设备型号列：优先具体型号（UPnP/mDNS/HTTP/SSH），其次主机名，再其次厂商。"""
        if self.model:
            return self.model
        if self.name:
            if self.type_hint and self.type_hint not in self.name:
                return '{}（{}）'.format(self.name, self.type_hint)
            return self.name
        if self.type_hint:
            if self.mac_random or '推测' in self.type_hint or '未知' in self.type_hint:
                return self.type_hint
            if self.vendor:
                return '{} {}（未公开型号）'.format(self.vendor, self.type_hint)
            return '{}（未公开型号）'.format(self.type_hint)
        if self.vendor and not self.mac_random:
            return '{} 设备'.format(self.vendor)
        if self.mac_random:
            return '未知机型（随机 MAC）'
        return '未知设备'

    def display_name(self):
        """设备名称/身份组合，用于面板显示。"""
        parts = []
        if self.model:
            parts.append(self.model)
        if self.name and self.name not in parts:
            parts.append(self.name)
        hint = self.type_hint or (self.vendor if not self.mac_random else '') or ('随机 MAC' if self.mac_random else '')
        if hint and not any(hint in p for p in parts):
            parts.append(hint)
        return ' / '.join(parts) if parts else '未知设备'

    def pretty_v6(self, max_items=2):
        addrs = []
        try:
            addrs = sorted(a for a in self.v6addrs if a)
        except Exception:
            addrs = []
        if not addrs:
            return '-'
        shown = addrs[:max_items]
        text = ', '.join(shown)
        if len(addrs) > max_items:
            text += ' 等{}个'.format(len(addrs))
        return text


# 常见 OUI（MAC 前三字节，大写十六进制）到厂商，尽力识别；未收录的会显示“未知厂商”。
# 只收录较有把握的条目，避免张冠李戴。
OUI_VENDORS = {
    # 虚拟化
    '000C29': 'VMware', '005056': 'VMware', '000569': 'VMware', '001C14': 'VMware',
    '080027': 'VirtualBox', '00155D': 'Hyper-V（微软虚拟网卡）',
    # 开发板
    'B827EB': 'Raspberry Pi（树莓派）', 'DCA632': 'Raspberry Pi（树莓派）', 'E45F01': 'Raspberry Pi（树莓派）',
    # 网卡 / 芯片
    '000C43': 'MediaTek（联发科）', '00E04C': 'Realtek（瑞昱）',
    '7C7A91': 'Intel（英特尔）', 'F81654': 'Intel（英特尔）',
    # 手机 / 平板 / 电脑厂商
    '00E0FC': 'Huawei（华为）', '4C1FCC': 'Huawei（华为）',
    '04CAED': 'Huawei（华为）', 'EC551C': 'Huawei（华为）',
    '640980': 'Xiaomi（小米）', '286C07': 'Xiaomi（小米）', '7811DC': 'Xiaomi（小米）',
    'BC20A4': 'Samsung（三星）', 'F025B7': 'Samsung（三星）',
    'F4F5D8': 'Google（谷歌）',
    # 路由器 / 网络设备
    '50C7BF': 'TP-Link（普联）', 'B04E26': 'TP-Link（普联）',
    '788A20': 'Ubiquiti（优倍快）', 'F492BF': 'Ubiquiti（优倍快）',
    '5CAAFD': 'Sonos（音响）',
    # 物联网 / 智能家居
    '240AC4': 'Espressif（乐鑫，常见于智能家居）',
    '30AEA4': 'Espressif（乐鑫，常见于智能家居）',
    '84CCA8': 'Espressif（乐鑫，常见于智能家居）',
    '7C9EBD': 'Espressif（乐鑫，常见于智能家居）',
}

_ROUTER_BRANDS = ('tp-link', '普联', 'ubiquiti', 'netgear', 'd-link', 'cisco', '思科', 'mikrotik', 'asus', '华硕', 'h3c')
_PC_BRANDS = ('intel', '英特尔', 'realtek', '瑞昱', 'mediatek', '联发科', 'dell', '戴尔',
              'hp', 'lenovo', '联想', 'microsoft', '微软')

def oui_of(mac):
    norm = normalize_mac(mac)
    return norm[:6].upper() if norm else ''

def is_locally_administered(mac):
    """MAC 第一字节的 bit1 为 1 表示本地管理地址（手机隐私随机 MAC、虚拟网卡常用）。"""
    norm = normalize_mac(mac)
    if not norm:
        return False
    try:
        return bool(int(norm[:2], 16) & 0x02)
    except ValueError:
        return False

def is_multicast(mac):
    norm = normalize_mac(mac)
    if not norm:
        return False
    try:
        return bool(int(norm[:2], 16) & 0x01)
    except ValueError:
        return False

def lookup_vendor(mac):
    """返回 (厂商名, 是否随机/私有 MAC)。"""
    norm = normalize_mac(mac)
    if not norm:
        return '', False
    if is_multicast(norm):
        return '组播/广播地址', False
    random_mac = is_locally_administered(norm)
    vendor = OUI_VENDORS.get(norm[:6].upper(), '')
    if random_mac:
        # 本地管理地址：OUI 表没有意义（手机隐私地址会随机变化）
        return '', True
    return vendor, False

def netbios_name(ip, timeout=0.6):
    """向目标发送 NetBIOS 节点状态查询（UDP 137），拿到 Windows 电脑名；失败返回 ''。"""
    if not ip or not net.validate_ip_address(ip):
        return ''
    sock = None
    try:
        # NBSTAT 通配名 '*\0...' 的首层编码：0x20 + 'CK' + 30 个 'A'
        qname = b'\x20' + b'CK' + b'A' * 30 + b'\x00'
        txid = 0x4E42
        packet = struct.pack('>HHHHHH', txid, 0x0000, 1, 0, 0, 0) + qname + struct.pack('>HH', 0x0021, 0x0001)

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(packet, (ip, 137))
        data, _ = sock.recvfrom(1024)
        return parse_nbstat_response(data)
    except Exception:
        return ''
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

def parse_nbstat_response(data):
    """解析 NBSTAT 应答，返回第一台工作站名；畸形报文返回 ''。"""
    try:
        if not data or len(data) < 12 + 34 + 4 + 10 + 1:
            return ''
        off = 12
        # 跳过问题区：0x20 开头 32 字节名字 + 终止 0x00 + type/class 4 字节
        if data[off] == 0x20:
            if off + 38 > len(data):
                return ''
            off += 38
        else:
            # 有些实现应答不带问题区，直接是回答
            pass
        # 回答区名字：通常是 2 字节压缩指针 0xC0 0x0C
        if off + 2 > len(data):
            return ''
        if data[off] & 0xC0 == 0xC0:
            off += 2
        else:
            while off < len(data) and data[off] != 0:
                if data[off] & 0xC0 == 0xC0:
                    off += 2
                    break
                off += data[off] + 1
            off += 1
        if off + 10 > len(data):
            return ''
        rtype, rclass, ttl, rdlen = struct.unpack('>HHIH', data[off:off + 10])
        off += 10
        if rtype != 0x0021 or rdlen < 1 or off + rdlen > len(data):
            return ''
        num_names = data[off]
        off += 1
        best = ''
        for _ in range(min(num_names, 32)):
            if off + 18 > len(data):
                break
            name_len = data[off]
            raw = data[off + 1:off + 1 + min(name_len, 15)]
            flags = struct.unpack('>H', data[off + 16:off + 18])[0]
            off += 18
            try:
                name = raw.decode('ascii', errors='ignore').strip()
            except Exception:
                name = ''
            if name and not best:
                best = name
            # 最高位为 1 表示组名；为 0 表示唯一工作站名
            if name and (flags & 0x8000) == 0:
                return name
        return best
    except Exception:
        return ''

def reverse_dns(ip):
    try:
        info = socket.gethostbyaddr(ip)
        if info and info[0]:
            name = info[0].strip()
            low = name.lower()
            # 纯 IP 形式 / 路由器 DNS 的占位名（bogon 等）没有意义，直接丢弃
            junk = ('bogon', 'localhost', 'localdomain', 'unknown', '-', '')
            if (name and name != ip and not re.match(r'^[0-9.]+$', name)
                    and low not in junk and 'bogon' not in low
                    and not low.endswith('.in-addr.arpa')):
                return name[:64]
    except Exception:
        pass
    return ''

def guess_device_type(vendor, name='', random_mac=False):
    """根据主机名 / 厂商 / MAC 特征粗略推测设备类型。"""
    text = '{} {}'.format(vendor or '', name or '').lower()
    if any(k in text for k in ('iphone', 'ipad', 'android', 'phone', '手机', '平板')):
        return '手机/平板'
    if any(k in text for k in ('router', 'gateway', 'openwrt', 'routerlogin', '路由')):
        return '路由器'
    if any(k in text for k in ('desktop', 'laptop', 'notebook', 'thinkpad', 'windows', 'pc-', '电脑')):
        return '电脑'
    if any(k in text for k in _ROUTER_BRANDS):
        return '路由器/网络设备'
    # 注意：华为、小米等厂商同时生产手机和路由器/光猫，仅凭厂商不能断定是手机，避免误判
    if 'raspberry' in text:
        return '开发板'
    if 'esp' in text or 'espressif' in text:
        return '智能家居/物联网设备'
    if any(k in text for k in ('vmware', 'virtualbox', 'hyper-v')):
        return '虚拟机'
    if any(k in text for k in _PC_BRANDS):
        return '电脑/网卡'
    if random_mac:
        return '手机/平板（随机 MAC，推测）'
    return ''

def resolve_identity(host):
    """补全 host 的 name / vendor / type_hint / v6addrs；任何异常都不外抛。"""
    try:
        if not getattr(host, 'name', ''):
            host.name = reverse_dns(host.ip)
        if not getattr(host, 'name', ''):
            host.name = netbios_name(host.ip)
    except Exception:
        pass
    try:
        vendor, random_mac = lookup_vendor(host.mac)
        host.mac_random = random_mac
        host.vendor = vendor if vendor else ('随机/私有 MAC（手机常见）' if random_mac else '')
        host.type_hint = guess_device_type(vendor, getattr(host, 'name', ''), random_mac)
    except Exception:
        pass
    try:
        ll = eui64_link_local(host.mac)
        if ll and hasattr(host, 'v6addrs'):
            host.v6addrs.add(ll)
    except Exception:
        pass
    if DEEP_PROBE:
        try:
            deep_identify(host)
        except Exception:
            pass
    return host



class HostScanner(object):
    def __init__(self, interface, iprange):
        self.interface = interface
        self.iprange = iprange

        self.max_workers = 75   # max. amount of threads
        self.retries = 0        # ARP retry
        self.timeout = 2.5      # time in s to wait for an answer
        # mac -> 身份/型号快照（同一次运行内重扫直接复用）
        self._identity_cache = {}

    def scan(self, iprange=None):
        iprange = self.iprange if iprange is None else iprange

        if IS_WINDOWS:
            hosts = self._sweep_windows(iprange)
        else:
            hosts = self._sweep_posix(iprange)

        self._resolve_hostnames(hosts)
        return hosts

    def scan_for_reconnects(self, hosts, iprange=None):
        iprange = [str(x) for x in (self.iprange if iprange is None else iprange)]

        if IS_WINDOWS:
            scanned_hosts = self._sweep_windows(iprange, show_progress=False)
        else:
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                scanned_hosts = []
                for host in executor.map(self._sweep, iprange):
                    if host is not None:
                        scanned_hosts.append(host)

        return self._match_reconnects(hosts, scanned_hosts)

    def _match_reconnects(self, hosts, scanned_hosts):
        scanned_by_mac = {host.mac: host for host in scanned_hosts}
        reconnected_hosts = {}
        for host in hosts:
            scanned = scanned_by_mac.get(host.mac)
            if scanned is None or scanned.ip == host.ip:
                continue
            scanned.name = host.name
            scanned.vendor = getattr(host, 'vendor', '')
            scanned.type_hint = getattr(host, 'type_hint', '')
            scanned.mac_random = getattr(host, 'mac_random', False)
            scanned.model = getattr(host, 'model', '')
            scanned.model_source = getattr(host, 'model_source', '')
            scanned.services = list(getattr(host, 'services', []) or [])
            scanned.v6addrs |= set(getattr(host, 'v6addrs', set()) or set())
            reconnected_hosts[host] = scanned
        return reconnected_hosts

    # ------------------------------------------------------------------ posix (scapy srp1 per host)

    def _sweep_posix(self, iprange):
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            hosts = []
            iprange = [str(x) for x in iprange]
            iterator = tqdm(
                iterable=executor.map(self._sweep, iprange),
                total=len(iprange),
                ncols=45,
                bar_format='{percentage:3.0f}% |{bar}| {n_fmt}/{total_fmt}'
            )

            try:
                for host in iterator:
                    if host is not None:
                        hosts.append(host)
            except KeyboardInterrupt:
                iterator.close()
                IO.ok('已中止，正在收尾...')

            return hosts

    def _sweep(self, ip):
        """
        Sends ARP packet and listens for answer,
        if present the host is online
        """
        packet = Ether(dst=BROADCAST) / ARP(op=1, pdst=ip)
        answer = srp1(packet, retry=self.retries, timeout=self.timeout, verbose=0, iface=self.interface)

        if answer is not None and ARP in answer:
            return Host(ip, answer[ARP].hwsrc.lower(), '')

    # ------------------------------------------------------------------ windows (single bulk ARP sweep)

    def _sweep_windows(self, iprange, show_progress=True):
        """
        Windows/Npcap version: one shared capture handle receives the ARP
        replies while all ARP requests are sent in bulk.  This avoids opening
        hundreds of pcap handles (one per sr1 call), which is both slow and
        prone to handle exhaustion on Windows.
        """
        targets = [str(x) for x in iprange]
        target_set = set(targets)
        replies = {}
        lock = threading.Lock()
        all_replied = threading.Event()

        def on_arp(pkt):
            arp = pkt.getlayer(ARP)
            if arp is None or arp.op != 2 or arp.psrc not in target_set:
                return
            with lock:
                if arp.psrc not in replies:
                    replies[arp.psrc] = arp.hwsrc.lower()
                if len(replies) >= len(targets):
                    all_replied.set()

        sniffer = AsyncSniffer(
            iface=self.interface, filter='arp', prn=on_arp, store=False, promisc=False)
        sniffer.start()

        bar = None
        if show_progress:
            bar = tqdm(total=len(targets), ncols=45, bar_format='{percentage:3.0f}% |{bar}| {n_fmt}/{total_fmt}')

        try:
            for _ in range(self.retries + 1):
                with lock:
                    pending = [ip for ip in targets if ip not in replies]
                if not pending:
                    break

                packets = self._build_arp_requests(pending)
                sendp(packets, iface=self.interface, verbose=0)
                all_replied.wait(self.timeout)

                with lock:
                    count = len(replies)
                if bar is not None and count > bar.n:
                    bar.update(count - bar.n)
        finally:
            try:
                sniffer.stop()
            except Exception:
                pass
            if bar is not None:
                bar.close()

        with lock:
            items = list(replies.items())

        items.sort(key=lambda kv: IPAddress(kv[0]))
        return [Host(ip, mac, '') for ip, mac in items]

    def _build_arp_requests(self, ips):
        local_ip = None
        try:
            local_ip = net.get_local_ip(self.interface)
        except Exception:
            local_ip = None

        packets = []
        for ip in ips:
            if local_ip:
                arp = ARP(op=1, psrc=local_ip, pdst=ip)
            else:
                arp = ARP(op=1, pdst=ip)
            packets.append(Ether(dst=BROADCAST) / arp)

        return packets

    # ------------------------------------------------------------------ shared helpers

    def _resolve_hostnames(self, hosts):
        """
        补全设备身份信息与具体型号；同一次运行内按 MAC 缓存结果，
        重扫时直接复用（避免重复探测拖慢扫描）。
        单个设备解析失败不影响其他设备。
        """
        if not hosts:
            return
        cache = getattr(self, '_identity_cache', None)
        if cache is None:
            cache = self._identity_cache = {}

        def resolve(host):
            try:
                key = (host.mac or '').lower()
                cached = cache.get(key)
                if cached and (time.monotonic() - cached.get('ts', 0)) < 1800:
                    _apply_cached_identity(host, cached)
                    return
                resolve_identity(host)
                cache[key] = _snapshot_identity(host)
            except Exception:
                pass

        if IS_WINDOWS:
            # reverse lookups on Windows can block for a second each; run them in parallel
            with ThreadPoolExecutor(max_workers=min(32, len(hosts))) as executor:
                list(executor.map(resolve, hosts))
        else:
            for host in hosts:
                resolve(host)


def _snapshot_identity(host):
    return {
        'ts': time.monotonic(),
        'name': host.name,
        'vendor': host.vendor,
        'type_hint': host.type_hint,
        'mac_random': host.mac_random,
        'model': getattr(host, 'model', ''),
        'model_source': getattr(host, 'model_source', ''),
        'services': list(getattr(host, 'services', []) or []),
        'v6addrs': set(getattr(host, 'v6addrs', set()) or set()),
    }


def _apply_cached_identity(host, cached):
    host.name = cached.get('name', '')
    host.vendor = cached.get('vendor', '')
    host.type_hint = cached.get('type_hint', '')
    host.mac_random = cached.get('mac_random', False)
    host.model = cached.get('model', '')
    host.model_source = cached.get('model_source', '')
    host.services = list(cached.get('services', []) or [])
    try:
        host.v6addrs |= set(cached.get('v6addrs', set()) or set())
    except Exception:
        pass


# ====================================================================== 具体型号深度探测
#
# 目标：不只显示“手机/平板”这类模糊猜测，尽量给出具体型号，例如：
#   * 路由器 / 电视 / 音箱 / 智能家居：UPnP(SSDP) 设备描述 XML 的
#     manufacturer + modelName + modelNumber（最准确）
#   * 苹果设备 / Chromecast / 打印机 / HomeKit：mDNS TXT 里的 model / am / md / usb_MDL
#   * 有 Web 管理页的设备：HTTP <title>（路由器页面常直接写型号）与 Server 头
#   * Linux / NAS / 开发板：SSH banner（系统与 OpenSSH 版本）
#   * 电脑：反向 DNS / NetBIOS 电脑名 + 厂商 OUI
# 探测全部带超时与大小上限，任何异常只返回空结果，绝不影响扫描。

DEEP_PROBE = True           # 测试可关闭
_SSDP_ADDR = ('239.255.255.250', 1900)
_MDNS_ADDR = ('224.0.0.251', 5353)
_HTTP_MAX = 8192
_UPNP_MAX = 32768

_MDNS_SERVICES = (
    '_device-info._tcp.local',      # Apple: TXT model=iPhone15,2 / MacBookPro18,3
    '_airplay._tcp.local',          # AirPlay 设备 model / fn
    '_raop._tcp.local',             # AirPlay 音频 am=型号
    '_googlecast._tcp.local',       # Chromecast / Google TV / Nest: md=型号, fn=名称
    '_amzn-wplay._tcp.local',       # Fire TV / Echo
    '_hap._tcp.local',              # HomeKit: md=型号
    '_ipp._tcp.local',              # 打印机: ty= / usb_MDL=
    '_printer._tcp.local',
    '_http._tcp.local',
    '_workstation._tcp.local',
    '_smb._tcp.local',
    '_androidtvremote2._tcp.local',
    '_viziocast._tcp.local',
)


def _recv_all(sock, limit, timeout):
    sock.settimeout(timeout)
    chunks = []
    total = 0
    while total < limit:
        try:
            data = sock.recv(min(2048, limit - total))
        except (socket.timeout, TimeoutError, OSError):
            break
        if not data:
            break
        chunks.append(data)
        total += len(data)
    return b''.join(chunks)


def _http_get_bytes(ip, port, path='/', timeout=0.6, use_tls=False, limit=_HTTP_MAX):
    """最小 HTTP/HTTPS GET，返回 (headers_dict, body_bytes)；失败返回 ({}, b'')。"""
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        if use_tls:
            import ssl
            ctx = ssl._create_unverified_context()
            sock = ctx.wrap_socket(sock, server_hostname=ip)
        req = ('GET {} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: Mozilla/5.0\r\n'
               'Accept: */*\r\nConnection: close\r\n\r\n').format(path, ip, port)
        sock.sendall(req.encode('ascii', 'ignore'))
        data = _recv_all(sock, limit, timeout)
    except Exception:
        return {}, b''
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    if not data:
        return {}, b''
    head, _, body = data.partition(b'\r\n\r\n')
    headers = {}
    lines = head.decode('latin-1', 'replace').split('\r\n')
    status = lines[0] if lines else ''
    for line in lines[1:]:
        if ':' in line:
            k, v = line.split(':', 1)
            headers[k.strip().lower()] = v.strip()
    headers['_status'] = status
    return headers, body


_HTTP_GENERIC_TITLES = ('login', 'log in', 'index', 'home', 'welcome', 'router', '404', 'error',
                        '登录', '首页', '管理', '欢迎')


def http_probe(ip, timeout=0.5):
    """探测 Web 管理页：返回 {'server','title','port','hint'}（可能为空 dict）。"""
    for port, tls in ((80, False), (8080, False), (443, True)):
        headers, body = _http_get_bytes(ip, port, '/', timeout=timeout, use_tls=tls, limit=_HTTP_MAX)
        if not headers:
            continue
        server = headers.get('server', '')
        title = ''
        hint = ''
        if body:
            text = body.decode('utf-8', 'ignore')
            m = re.search(r'<title[^>]*>(.*?)</title>', text, re.I | re.S)
            if m:
                title = re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', m.group(1))).strip()
            low = text.lower()
            if '光功率' in text or '线路协议' in text or 'optical' in low:
                hint = '光猫/光网络设备'
            elif any(k in low for k in ('password', 'password', '登录', 'login')):
                hint = '网络设备（带 Web 管理页）'
        if server or title or hint:
            return {'server': server[:80], 'title': title[:80], 'port': port, 'hint': hint}
    return {}


def ssh_probe(ip, timeout=0.4):
    """读取 SSH banner（如 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6'）。"""
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, 22))
        data = _recv_all(sock, 512, timeout)
        text = data.decode('latin-1', 'ignore').strip().splitlines()
        for line in text:
            if line.startswith('SSH-'):
                return line.strip()[:120]
    except Exception:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return ''


def _parse_http_response_headers(raw):
    text = raw.decode('latin-1', 'ignore')
    out = {}
    for line in text.split('\r\n')[1:]:
        if ':' in line:
            k, v = line.split(':', 1)
            out[k.strip().lower()] = v.strip()
    return out


def _upnp_model_from_xml(xml_bytes):
    """从 UPnP device description XML 提取厂商/型号/名称/类型。"""
    try:
        import xml.etree.ElementTree as ET
        root = ET.fromstring(xml_bytes)
    except Exception:
        # 截断的 XML：退化为正则提取
        text = xml_bytes.decode('utf-8', 'ignore')
        def grab(tag):
            m = re.search(r'<[^>]*{}[^>]*>(.*?)</[^>]*{}>'.format(tag, tag), text, re.I | re.S)
            return re.sub(r'\s+', ' ', m.group(1)).strip() if m else ''
        res = {'manufacturer': grab('manufacturer'), 'model_name': grab('modelName'),
               'model_number': grab('modelNumber'), 'friendly_name': grab('friendlyName'),
               'device_type': grab('deviceType')}
        return res if any(res.values()) else {}

    found = {}

    def walk(el):
        for node in el.iter():
            tag = node.tag.split('}')[-1].lower()
            text = (node.text or '').strip()
            if not text:
                continue
            if tag in ('manufacturer', 'modelname', 'modelnumber', 'friendlyname', 'devicetype', 'modeldescription'):
                found.setdefault(tag, text[:100])

    walk(root)
    return {
        'manufacturer': found.get('manufacturer', ''),
        'model_name': found.get('modelname', ''),
        'model_number': found.get('modelnumber', ''),
        'friendly_name': found.get('friendlyname', ''),
        'device_type': found.get('devicetype', ''),
        'model_description': found.get('modeldescription', ''),
    }


def _compose_model(manufacturer, *models):
    """组合 厂商 + 型号，去重并保持简短。"""
    manufacturer = re.sub(r'\s+', ' ', manufacturer or '').strip()
    vals = []
    for m in models:
        m = re.sub(r'\s+', ' ', m or '').strip()
        if m and m not in vals:
            vals.append(m)
    # 型号里已包含厂商名时不再重复厂商
    joined = ' '.join(vals)
    low = joined.lower()
    parts = []
    if manufacturer and manufacturer.lower() not in low:
        parts.append(manufacturer)
    parts.extend(vals)
    text = ' '.join(parts).strip()
    return text[:80]


def ssdp_probe(ip, timeout=0.5):
    """UPnP/SSDP 探测：返回 {'model','name','manufacturer','device_type','server'} 或 {}。"""
    sock = None
    try:
        msg = ('M-SEARCH * HTTP/1.1\r\n'
               'HOST: 239.255.255.250:1900\r\n'
               'MAN: "ssdp:discover"\r\n'
               'MX: 1\r\n'
               'ST: ssdp:all\r\n\r\n').encode('ascii')
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.15)
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        except Exception:
            pass
        try:
            sock.sendto(msg, _SSDP_ADDR)
        except Exception:
            pass
        try:
            sock.sendto(msg, (ip, 1900))
        except Exception:
            pass

        deadline = time.time() + timeout
        locations = []
        servers = []
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(2048)
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                # Windows 上向关闭的 UDP 端口单播会收到 WSAECONNRESET，继续等其它响应
                continue
            if addr[0] != ip:
                continue
            headers = _parse_http_response_headers(data)
            loc = headers.get('location', '')
            if loc and loc not in locations:
                locations.append(loc)
            srv = headers.get('server', '')
            if srv and srv not in servers:
                servers.append(srv)
    except Exception:
        locations, servers = [], []
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    best = {}
    for loc in locations[:4]:
        try:
            from urllib.parse import urlsplit
            u = urlsplit(loc)
            if u.hostname != ip:
                continue
            port = u.port or 80
            path = u.path or '/'
            if u.query:
                path += '?' + u.query
            headers, body = _http_get_bytes(ip, port, path, timeout=0.5, limit=_UPNP_MAX)
            if not body:
                continue
            info = _upnp_model_from_xml(body)
            if not info:
                continue
            model = _compose_model(info.get('manufacturer'), info.get('model_name'), info.get('model_number'))
            if model:
                best = {
                    'model': model,
                    'name': info.get('friendly_name', ''),
                    'manufacturer': info.get('manufacturer', ''),
                    'device_type': info.get('device_type', ''),
                    'server': servers[0] if servers else '',
                }
                break
        except Exception:
            continue
    return best


# ---------------------------------------------------------------------- mDNS

def _dns_encode_name(name):
    out = b''
    for label in name.rstrip('.').split('.'):
        b = label.encode('utf-8', 'ignore')[:63]
        out += bytes([len(b)]) + b
    return out + b'\x00'


def _dns_read_name(data, off):
    labels = []
    jumped = False
    orig = off
    guard = 0
    while True:
        guard += 1
        if guard > 64 or off >= len(data):
            break
        length = data[off]
        if length == 0:
            off += 1
            break
        if (length & 0xC0) == 0xC0:
            if off + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[off + 1]
            if not jumped:
                orig = off + 2
                jumped = True
            off = ptr
            continue
        off += 1
        labels.append(data[off:off + length].decode('utf-8', 'replace'))
        off += length
    return '.'.join(labels), (orig if jumped else off)


def parse_dns_records(data):
    """解析 DNS/mDNS 响应，返回记录列表 [{name,type,target/txt/srv...}]；畸形报文返回 []。"""
    try:
        if not data or len(data) < 12:
            return []
        qd, an, ns, ar = struct.unpack('>HHHH', data[4:12])
        off = 12
        for _ in range(min(qd, 64)):
            _, off = _dns_read_name(data, off)
            off += 4
            if off > len(data):
                return []
        records = []
        for _ in range(min(an + ns + ar, 256)):
            name, off = _dns_read_name(data, off)
            if off + 10 > len(data):
                break
            rtype, rclass, ttl, rdlen = struct.unpack('>HHIH', data[off:off + 10])
            off += 10
            if off + rdlen > len(data):
                break
            rec = {'name': name, 'type': rtype}
            if rtype == 12:      # PTR
                rec['target'], _ = _dns_read_name(data, off)
            elif rtype == 33 and rdlen >= 6:   # SRV
                pr, w, port = struct.unpack('>HHH', data[off:off + 6])
                tgt, _ = _dns_read_name(data, off + 6)
                rec.update(priority=pr, weight=w, port=port, target=tgt)
            elif rtype == 16:    # TXT
                vals = []
                idx = off
                end = off + rdlen
                while idx < end:
                    ln = data[idx]
                    idx += 1
                    if idx + ln > end:
                        break
                    vals.append(data[idx:idx + ln].decode('utf-8', 'replace'))
                    idx += ln
                rec['txt'] = vals
            off += rdlen
            records.append(rec)
        return records
    except Exception:
        return []


def _mdns_extract(records):
    txt = {}
    instances = []
    services = []
    for rec in records:
        if 'txt' in rec:
            for item in rec['txt']:
                k, sep, v = item.partition('=')
                if sep:
                    txt.setdefault(k.strip().lower(), v.strip())
        if rec['type'] == 12 and rec.get('target'):
            instances.append(rec['target'])
        if rec['type'] == 33 and rec.get('target'):
            instances.append(rec['target'])
        nm = rec.get('name', '')
        if '._' in nm:
            svc = nm.split('._', 1)[1].split('.')[0]
            if svc and svc not in services:
                services.append(svc)

    friendly = txt.get('fn') or txt.get('name') or ''
    if not friendly:
        for inst in instances:
            head = inst.split('._')[0].strip()
            if head and not head.startswith('_'):
                friendly = head
                break
    model = ''
    for key in ('model', 'am', 'md', 'product', 'usb_mdl', 'ty', 'modelname', 'model_name'):
        val = txt.get(key, '')
        if val and val.lower() not in ('1', '0', 'true', 'false'):
            model = val
            break
    manufacturer = txt.get('usb_mfg', '') or txt.get('manufacturer', '')
    if '._googlecast' in ' '.join(instances) and txt.get('md'):
        model = txt['md']
    return {'model': model[:80], 'name': friendly[:60], 'manufacturer': manufacturer[:60], 'services': services}


def mdns_probe(ip, timeout=0.6):
    """mDNS 查询（组播+单播），提取 Apple/GoogleCast/打印机/HomeKit 的型号 TXT。"""
    sock = None
    try:
        q = struct.pack('>HHHHHH', 0, 0, len(_MDNS_SERVICES), 0, 0, 0)
        for svc in _MDNS_SERVICES:
            q += _dns_encode_name(svc) + struct.pack('>HH', 12, 1)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.12)
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        except Exception:
            pass
        try:
            sock.sendto(q, _MDNS_ADDR)
        except Exception:
            pass
        try:
            sock.sendto(q, (ip, 5353))
        except Exception:
            pass

        records = []
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                continue
            if addr[0] != ip:
                continue
            records.extend(parse_dns_records(data))
    except Exception:
        records = []
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    if not records:
        return {}
    info = _mdns_extract(records)
    info['source'] = 'mDNS'
    return info if (info.get('model') or info.get('name') or info.get('services')) else {}


_TLS_VENDORS = (
    ('huawei', 'Huawei（华为）'), ('zte', 'ZTE（中兴）'), ('tp-link', 'TP-Link（普联）'),
    ('tplink', 'TP-Link（普联）'), ('xiaomi', 'Xiaomi（小米）'), ('hikvision', '海康威视（Hikvision）'),
    ('dahua', '大华（Dahua）'), ('ruijie', '锐捷（Ruijie）'), ('h3c', 'H3C（新华三）'),
    ('new h3c', 'H3C（新华三）'), ('cisco', 'Cisco（思科）'), ('netgear', 'NETGEAR'),
    ('synology', 'Synology（群晖）'), ('mikrotik', 'MikroTik'), ('ubiquiti', 'Ubiquiti（优倍快）'),
    ('tenda', 'Tenda（腾达）'), ('mercury', 'Mercury（水星）'), ('fast', 'FAST（迅捷）'),
    ('totolink', 'TOTOLINK'), ('aruba', 'Aruba'), ('ruckus', 'Ruckus'),
)


def _tls_info_from_strings(text):
    """从证书可读字符串里提取厂商 / 设备类型线索，返回 {'vendor','type_hint'}。"""
    low = (text or '').lower()
    out = {'vendor': '', 'type_hint': ''}
    for key, vendor in _TLS_VENDORS:
        if key in low:
            out['vendor'] = vendor
            break
    if 'optical' in low and ('home network' in low or 'ont' in low or 'onu' in low):
        out['type_hint'] = '光猫/光网络设备'
    elif 'huawei' in low and 'optical' in low:
        out['type_hint'] = '光猫/光网络设备'
    elif 'synology' in low:
        out['type_hint'] = 'NAS'
    elif any(k in low for k in ('hikvision', 'dahua', 'ip camera', 'ipc')):
        out['type_hint'] = '网络摄像头'
    return out


def tls_probe(ip, timeout=0.8):
    """读取 443 端口的 TLS 证书，用于识别厂商（证书里常有厂商/产品线名称）。"""
    sock = None
    try:
        import ssl
        ctx = ssl._create_unverified_context()
        sock = socket.create_connection((ip, 443), timeout=timeout)
        with ctx.wrap_socket(sock, server_hostname=ip) as ss:
            der = ss.getpeercert(binary_form=True) or b''
        sock = None
        strings = re.findall(rb'[ -~]{4,}', der)
        return _tls_info_from_strings(' '.join(s.decode('latin-1', 'ignore') for s in strings))
    except Exception:
        return {'vendor': '', 'type_hint': ''}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


# ---------------------------------------------------------------------- 汇总

def _ssh_description(banner):
    """把 SSH banner 转成系统描述：'Ubuntu 22.04（OpenSSH 8.9p1）'。"""
    if not banner:
        return ''
    software = ''
    m = re.search(r'OpenSSH[_-]([\w.]+)', banner)
    if m:
        software = 'OpenSSH ' + m.group(1)
    elif 'dropbear' in banner.lower():
        software = 'Dropbear SSH'
    distro = ''
    for pat in (r'(Ubuntu[-\s]?[\w.]*)', r'(Debian[-\s]?[\w.]*)', r'(Raspbian[-\s]?[\w.]*)',
                r'(FreeBSD[\s\w.]*)', r'(openwrt[\w.]*)', r'(Alpine[-\s]?[\w.]*)', r'(CentOS[-\s]?[\w.]*)'):
        m2 = re.search(pat, banner, re.I)
        if m2:
            distro = m2.group(1).strip()
            break
    if distro and software:
        return '{}（{}）'.format(distro.replace('-', ' '), software)
    if distro:
        return distro
    if software:
        return 'Linux/Unix（{}）'.format(software)
    return ''


def _type_from_upnp(device_type):
    dt = (device_type or '').lower()
    if 'internetgatewaydevice' in dt or 'wanconnectiondevice' in dt:
        return '路由器'
    if 'mediarenderer' in dt:
        return '电视/音箱/投屏设备'
    if 'mediaserver' in dt:
        return 'NAS/媒体服务器'
    if 'printer' in dt:
        return '打印机'
    if 'basic' in dt or 'rootdevice' in dt:
        return ''
    return ''


def _type_from_services(services):
    svcs = ' '.join(services or ()).lower()
    if 'googlecast' in svcs or 'viziocast' in svcs:
        return '电视盒子/智能音箱（Google Cast）'
    if 'airplay' in svcs or 'raop' in svcs or 'device-info' in svcs:
        return '苹果设备/音箱（AirPlay）'
    if 'ipp' in svcs or 'printer' in svcs:
        return '打印机'
    if 'hap' in svcs:
        return '智能家居（HomeKit）'
    if 'amzn-wplay' in svcs:
        return 'Fire TV / Echo'
    if 'androidtvremote2' in svcs:
        return 'Android TV'
    if 'smb' in svcs or 'workstation' in svcs:
        return '电脑'
    return ''


def deep_identify(host):
    """在基础身份之上做具体型号探测；任何失败都静默忽略。"""
    if not DEEP_PROBE or not getattr(host, 'ip', None):
        return host
    probes = (
        ('upnp', ssdp_probe, {}),
        ('mdns', mdns_probe, {}),
        ('http', http_probe, {}),
        ('ssh', ssh_probe, ''),
        ('tls', tls_probe, {}),
    )
    results = {}
    with ThreadPoolExecutor(max_workers=len(probes), thread_name_prefix='probe') as executor:
        futures = {
            executor.submit(probe, host.ip): (key, default)
            for key, probe, default in probes
        }
        for future, (key, default) in futures.items():
            try:
                results[key] = future.result() or default
            except Exception:
                results[key] = default

    upnp = results['upnp']
    mdns = results['mdns']
    http = results['http']
    ssh = results['ssh']
    tls = results['tls']

    services = list(mdns.get('services') or [])
    host.services = services

    # 1) 具体型号：UPnP > mDNS > HTTP 标题 > SSH 系统描述
    model = ''
    source = ''
    if upnp.get('model'):
        model, source = upnp['model'], 'UPnP'
    elif mdns.get('model'):
        model, source = mdns['model'], 'mDNS'
        if mdns.get('manufacturer') and mdns['manufacturer'].lower() not in model.lower():
            model = '{} {}'.format(mdns['manufacturer'], model)
    elif http.get('title'):
        title = http['title'].strip()
        # 过滤通用标题，只有像型号/设备名的才采用
        if title and title.lower() not in _HTTP_GENERIC_TITLES and 2 < len(title) <= 60:
            model, source = title, 'HTTP'
    elif ssh:
        desc = _ssh_description(ssh)
        if desc:
            model, source = desc, 'SSH'

    if model:
        host.model = model[:80]
        host.model_source = source

    # 2) 名称：UPnP friendlyName / mDNS friendly name 作为主机名补充
    friendly = upnp.get('name') or mdns.get('name') or ''
    if friendly and not host.name:
        host.name = friendly[:60]

    # 3) 厂商补充
    manufacturer = upnp.get('manufacturer') or mdns.get('manufacturer') or tls.get('vendor') or ''
    if manufacturer and (not host.vendor or host.vendor.startswith('随机')):
        if not host.mac_random:
            host.vendor = manufacturer[:60]
        elif tls.get('vendor'):
            # 随机 MAC 无法查 OUI，但 TLS 证书里的厂商是设备自己出示的，可信
            host.vendor = tls['vendor'][:60]

    # 4) 类型：UPnP deviceType / mDNS 服务 / Web 页面特征 / TLS 证书产品线
    hint = (_type_from_upnp(upnp.get('device_type'))
            or _type_from_services(services)
            or tls.get('type_hint')
            or http.get('hint')
            or '')
    if hint and hint != host.type_hint:
        host.type_hint = hint
    return host
