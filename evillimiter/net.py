# ==========================================================================
# 【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
# 在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
# 一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
# 分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
# ==========================================================================
"""网络基础层（合并原 winnet + utils）。

网卡/网关/掩码/本机 IP·MAC 解析、Wi-Fi 频段识别、接口枚举与模糊匹配、
链路自适应整形参数、网卡级配置（qdisc/IP 转发），以及速率/流量单位与校验工具。
"""
import ctypes
import ipaddress
import locale
import os
import re
import socket
import struct
import subprocess
import platform

from scapy.all import ARP, Ether, srp1  # pylint: disable=no-name-in-module

from evillimiter.console import (
    execute_suppressed,
    BIN_TC, BIN_IPTABLES, BIN_SYSCTL, IP_FORWARD_LOC,
)


IS_WINDOWS = platform.system() == 'Windows'

_NPF_PREFIX = '\\Device\\NPF_'
_CREATE_NO_WINDOW = 0x08000000

# 虚拟网卡 / 非物理链路的关键词（小写匹配 名称 + 描述 + 驱动信息）
_VIRTUAL_KEYWORDS = (
    'hyper-v', 'vethernet', 'vmware', 'virtualbox', 'virtual ethernet',
    'wi-fi direct', 'wan miniport', 'tap-windows', 'tap-win32', 'openvpn',
    'wintun', 'wireguard', 'tailscale', 'zerotier', 'bluetooth', 'loopback',
    'pseudo-interface', 'kernel debug', 'teredo', 'isatap', '6to4', 'docker',
    'npcap loopback', 'virtual adapter', 'virtual switch', 'microsoft km-test',
    'ras async', 'pppoe', 'l2tp', 'sstp', 'ikev2', 'sangfor', 'easyconnect',
)

def is_admin():
    """
    Returns True if the current process runs elevated (Administrator).
    """
    if not IS_WINDOWS:
        return os.geteuid() == 0
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False

def pcap_available():
    """
    Returns True if scapy can use a packet capture driver (Npcap / WinPcap).
    Without it scapy falls back to a layer-3 raw socket which cannot send or
    receive Ethernet frames (ARP spoofing / relaying would not work).
    """
    try:
        from scapy.all import conf
    except Exception:
        return False

    if not getattr(conf, 'use_pcap', False):
        return False

    return type(conf.L2socket).__name__ != '_NotAvailableSocket'

def _iface_table():
    from scapy.all import conf
    return conf.ifaces

def _canonical_name(obj):
    for key, value in _iface_table().items():
        if value is obj:
            return key
    return getattr(obj, 'network_name', None) or getattr(obj, 'guid', None)

def _find_iface_obj_exact(interface):
    """
    Exact lookup by NPF device name, friendly name, GUID or description.
    """
    if not interface:
        return None

    table = _iface_table()

    # direct hit on the NPF device name (scapy's canonical name on Windows)
    try:
        obj = table.get(interface)
    except Exception:
        obj = None
    if obj is not None:
        return obj

    needle = interface.strip()
    bare = needle
    if bare.upper().startswith(_NPF_PREFIX.upper()):
        bare = bare[len(_NPF_PREFIX):]
    bare = bare.strip('{}').lower()

    for key, obj in table.items():
        guid = (getattr(obj, 'guid', '') or '').strip('{}').lower()
        name = (getattr(obj, 'name', '') or '').strip().lower()
        desc = (getattr(obj, 'description', '') or '').strip().lower()
        if guid and (guid == bare or key.lower() == needle.lower()):
            return obj
        if name == needle.lower() or key.lower() == needle.lower() or (desc and desc == needle.lower()):
            return obj

    return None

def _find_iface_obj_fuzzy(interface):
    """
    Unique substring lookup on friendly name / description, e.g. 'WLAN',
    '以太网', 'MediaTek', 'Realtek'. Returns None if ambiguous.
    """
    needle = (interface or '').strip().lower()
    if not needle:
        return None
    matches = []
    for key, obj in _iface_table().items():
        name = (getattr(obj, 'name', '') or '').lower()
        desc = (getattr(obj, 'description', '') or '').lower()
        if needle in name or needle in desc:
            matches.append(obj)
    if len(matches) == 1:
        return matches[0]
    # prefer physical adapters when several (e.g. "wi-fi" matches direct virtual adapters too)
    physical = [o for o in matches if not _is_virtual_obj(o)]
    if len(physical) == 1:
        return physical[0]
    return None

def _find_iface_obj(interface):
    """
    Returns scapy's interface object for a NPF device name, GUID, friendly name,
    description or a unique substring of them.
    """
    obj = _find_iface_obj_exact(interface)
    if obj is not None:
        return obj
    return _find_iface_obj_fuzzy(interface)

def resolve_interface(name):
    """
    Maps a user supplied interface (friendly name like 'WLAN', '以太网', a
    description keyword, a GUID or an NPF device path) to scapy's canonical
    interface name. Returns None if the interface does not exist / is ambiguous.
    """
    obj = _find_iface_obj(name)
    if obj is None:
        return None
    return _canonical_name(obj)

# ---------------------------------------------------------------------- 多网卡 / 多频段 支持

def _is_virtual_obj(obj):
    name = (getattr(obj, 'name', '') or '').lower()
    desc = (getattr(obj, 'description', '') or '').lower()
    blob = name + ' ' + desc
    if any(k in blob for k in _VIRTUAL_KEYWORDS):
        return True
    try:
        if int(getattr(obj, 'type', 0) or 0) == 24:
            return True
    except Exception:
        pass
    return False

def interface_kind(interface):
    """
    Classifies an interface: '无线' | '有线' | '虚拟' | '回环' | '其他'
    """
    obj = interface if not isinstance(interface, str) else _find_iface_obj(interface)
    if obj is None:
        return '其他'

    name = (getattr(obj, 'name', '') or '').lower()
    desc = (getattr(obj, 'description', '') or '').lower()
    blob = name + ' ' + desc

    if int(getattr(obj, 'type', 0) or 0) == 24 or 'loopback' in blob or '回环' in blob:
        return '回环'
    if _is_virtual_obj(obj):
        return '虚拟'
    if (int(getattr(obj, 'type', 0) or 0) == 71
            or 'wi-fi' in blob or 'wifi' in blob or 'wireless' in blob
            or 'wlan' in blob or '802.11' in blob or '无线' in blob):
        return '无线'
    if int(getattr(obj, 'type', 0) or 0) == 6:
        return '有线'
    return '其他'

_wifi_info_cache = {}

def _decode_console(raw):
    if not raw:
        return ''
    for enc in ('utf-8', locale.getpreferredencoding(False) or 'mbcs', 'gbk', 'mbcs'):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode('utf-8', errors='replace')

def get_wifi_info(interface):
    """
    Returns details about the Wi-Fi connection on the given adapter by parsing
    'netsh wlan show interfaces' (compatible with English and Chinese Windows):
    {'ssid', 'band' ('2.4GHz'|'5GHz'|'6GHz'|None), 'channel', 'radio',
     'rx_rate', 'tx_rate', 'signal', 'state'}
    Returns None if the adapter is not wireless or has no active connection.
    """
    obj = interface if not isinstance(interface, str) else _find_iface_obj(interface)
    if obj is None or interface_kind(obj) != '无线':
        return None

    key = _canonical_name(obj)
    cached = _wifi_info_cache.get(key)
    if cached is not None:
        return cached if cached != {} else None

    info = None
    try:
        proc = subprocess.run(
            ['netsh', 'wlan', 'show', 'interfaces'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=5, creationflags=_CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL,
        )
        text = _decode_console(proc.stdout)
        info = _parse_netsh_wlan(text, getattr(obj, 'name', '') or '', str(getattr(obj, 'guid', '') or ''))
    except Exception:
        info = None

    _wifi_info_cache[key] = info if info is not None else {}
    return info

_BAND_KEYS = ('band', '频段', '波段')
_CHANNEL_KEYS = ('channel', '通道', '信道')
_RADIO_KEYS = ('radio type', '无线电类型')
_RX_KEYS = ('receive rate (mbps)', '接收速率')
_TX_KEYS = ('transmit rate (mbps)', '传输速率', '发送速率')
_SIGNAL_KEYS = ('signal', '信号')
_SSID_KEYS = ('ssid',)
_STATE_KEYS = ('state', '状态')

def _first_value(block, keys):
    for k, v in block.items():
        kl = k.strip().lower()
        for want in keys:
            if kl == want or kl.startswith(want):
                return v.strip()
    return None

def _normalize_band(band_str, channel):
    if band_str:
        s = band_str.lower().replace(' ', '')
        if s.startswith('6') or '6ghz' in s or '6g' in s:
            return '6GHz'
        if s.startswith('5') or '5ghz' in s or '5g' in s:
            return '5GHz'
        if s.startswith('2') or '2.4' in s or '2g' in s:
            return '2.4GHz'
    if channel is not None:
        if 1 <= channel <= 14:
            return '2.4GHz'
        if 36 <= channel <= 177:
            return '5GHz'
        if channel > 177:
            return '6GHz'
    return None

def _parse_netsh_wlan(text, iface_name, iface_guid):
    """
    Parses 'netsh wlan show interfaces' output into per-adapter blocks.
    Works with English ('Band : 5 GHz') and Chinese ('频段 : 5 GHz') output.
    """
    blocks = []
    current = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            if current:
                blocks.append(current)
                current = {}
            continue
        if ':' not in stripped:
            continue
        k, v = stripped.split(':', 1)
        current[k.strip()] = v.strip()
    if current:
        blocks.append(current)

    want_name = (iface_name or '').strip().lower()
    want_guid = (iface_guid or '').strip('{}').lower()

    picked = None
    for block in blocks:
        name = (block.get('Name') or block.get('名称') or '').strip().lower()
        guid = (block.get('GUID') or '').strip().strip('{}').lower()
        if (want_name and name == want_name) or (want_guid and guid == want_guid):
            picked = block
            break
    if picked is None:
        return None

    ssid = _first_value(picked, _SSID_KEYS)
    state = _first_value(picked, _STATE_KEYS)
    band_raw = _first_value(picked, _BAND_KEYS)
    chan_raw = _first_value(picked, _CHANNEL_KEYS)
    radio = _first_value(picked, _RADIO_KEYS)
    rx = _first_value(picked, _RX_KEYS)
    tx = _first_value(picked, _TX_KEYS)
    signal = _first_value(picked, _SIGNAL_KEYS)

    channel = None
    if chan_raw:
        m = re.search(r'(\d+)', chan_raw)
        if m:
            channel = int(m.group(1))

    def _num(s):
        if not s:
            return None
        m = re.search(r'(\d+(?:\.\d+)?)', s)
        return float(m.group(1)) if m else None

    info = {
        'ssid': ssid,
        'state': state,
        'band': _normalize_band(band_raw, channel),
        'channel': channel,
        'radio': radio,
        'rx_rate': _num(rx),
        'tx_rate': _num(tx),
        'signal': signal,
    }
    if not any([ssid, band_raw, radio, state]):
        return None
    return info

def interface_brief(interface):
    """
    Short human readable description of an adapter for startup messages:
    e.g. '无线 Wi-Fi（5 GHz / 802.11ax / 连接速率 2402 Mbps / SSID Office-WiFi）'
    """
    obj = interface if not isinstance(interface, str) else _find_iface_obj(interface)
    if obj is None:
        return ''

    kind = interface_kind(obj)
    desc = (getattr(obj, 'description', '') or '').strip()

    if kind == '无线':
        info = get_wifi_info(obj)
        parts = ['无线 Wi-Fi']
        if info:
            if info.get('band'):
                parts.append(info['band'])
            if info.get('radio'):
                parts.append(info['radio'])
            if info.get('rx_rate'):
                parts.append('{} Mbps'.format(int(info['rx_rate'])))
            if info.get('ssid'):
                parts.append('SSID ' + info['ssid'])
            if info.get('state'):
                parts.append(info['state'])
        if desc:
            parts.append(desc)
        return ' / '.join(parts)
    if kind == '有线':
        return '有线以太网' + (('（{}）'.format(desc)) if desc else '')
    if kind == '虚拟':
        return '虚拟网卡' + (('（{}）'.format(desc)) if desc else '')
    if kind == '回环':
        return '回环网卡'
    return desc or kind

def forwarder_tuning(interface):
    """
    Shaper parameters adapted to the link type / Wi-Fi band:

      * 有线:            RTT 稳定，队列更短、延迟上限更小
      * 2.4 GHz Wi-Fi:   空口慢、丢包多，放宽突发与排队延迟，减小队列
      * 5 / 6 GHz Wi-Fi: 空口快、可承载大突发，队列放大到 1 MB
    """
    kind = interface_kind(interface)
    if kind == '无线':
        info = get_wifi_info(interface) or {}
        band = info.get('band')
        if band == '2.4GHz':
            return {'max_delay': 1.5, 'burst_time': 0.05, 'max_queue_bytes': 256 * 1024}
        if band in ('5GHz', '6GHz'):
            return {'max_delay': 1.0, 'burst_time': 0.03, 'max_queue_bytes': 1024 * 1024}
        return {'max_delay': 1.2, 'burst_time': 0.04, 'max_queue_bytes': 512 * 1024}
    if kind == '有线':
        return {'max_delay': 0.8, 'burst_time': 0.02, 'max_queue_bytes': 512 * 1024}
    return {}

def list_interfaces():
    """
    Returns a list of dicts describing every adapter scapy/Npcap knows about,
    sorted with the default-route adapter & physical adapters first.
    """
    from scapy.all import conf as _conf
    default_iface = get_default_interface()
    result = []
    for key, obj in _iface_table().items():
        try:
            ips4 = list(obj.ips[4]) if getattr(obj, 'ips', None) else []
        except Exception:
            ips4 = []
        try:
            ips6 = list(obj.ips[6]) if getattr(obj, 'ips', None) else []
        except Exception:
            ips6 = []
        kind = interface_kind(obj)
        item = {
            'canonical': _canonical_name(obj),
            'name': getattr(obj, 'name', '') or '',
            'description': getattr(obj, 'description', '') or '',
            'guid': str(getattr(obj, 'guid', '') or '').strip('{}'),
            'mac': (getattr(obj, 'mac', '') or '').lower(),
            'ipv4': ips4,
            'ipv6_count': len(ips6),
            'kind': kind,
            'default': (key == default_iface),
        }
        if kind == '无线':
            item['wifi'] = get_wifi_info(obj) or {}
        result.append(item)

    order = {'默认': 0, '有线': 1, '无线': 1, '虚拟': 2, '回环': 3, '其他': 2}
    result.sort(key=lambda x: (0 if x['default'] else 1, order.get(x['kind'], 2), x['name']))
    return result

def format_interfaces_table():
    """
    Formats list_interfaces() into printable text lines (used by
    --list-interfaces).
    """
    lines = []
    for item in list_interfaces():
        tag = '[默认] ' if item['default'] else '       '
        ipv4 = ', '.join(item['ipv4']) if item['ipv4'] else '无 IPv4'
        if item['kind'] == '无线':
            w = item.get('wifi') or {}
            wifi_txt = ''
            if w:
                wifi_txt = ' | Wi-Fi：{} {} SSID={} 速率={}Mbps'.format(
                    w.get('band') or '频段?',
                    w.get('radio') or '',
                    w.get('ssid') or '-',
                    int(w['rx_rate']) if w.get('rx_rate') else '?',
                )
            elif item['ipv4']:
                wifi_txt = ' | Wi-Fi：未连接/无信号'
            desc_part = ' | ' + item['description']
        else:
            desc_part = ' | ' + item['description'] if item['description'] else ''
            wifi_txt = ''
        lines.append('{}[{}] 名称={} | 类型={} | MAC={} | IPv4={}{}{} | 设备={}'.format(
            tag, item['canonical'], item['name'], item['kind'],
            item['mac'] or '-', ipv4, wifi_txt, desc_part, item['guid'] or '-'))
    return lines

def exists_interface(interface):
    return resolve_interface(interface) is not None

_default_route_cache = {}

def get_default_route():
    """
    Returns (interface, local_ip, gateway_ip) of the IPv4 default route or None.
    """
    try:
        from scapy.all import conf
        iface, local_ip, gateway_ip = conf.route.route('0.0.0.0')
    except Exception:
        return None

    if not iface or not gateway_ip or gateway_ip == '0.0.0.0':
        return None
    if local_ip == '0.0.0.0' or local_ip.startswith('127.'):
        return None

    return iface, local_ip, gateway_ip

def get_default_interface():
    route = get_default_route()
    if route is None:
        return None
    return route[0]

def get_default_gateway():
    route = get_default_route()
    if route is None:
        return None
    return route[2]

def get_local_ip(interface):
    route = get_default_route()
    if route is not None and route[0] == interface:
        return route[1]

    from scapy.all import conf
    for net, mask, gw, iface, addr, metric in conf.route.routes:
        if iface == interface and addr and addr != '0.0.0.0':
            return addr
    return None

def get_default_netmask(interface):
    """
    Derives the IPv4 netmask of the given interface from the routing table.
    """
    try:
        from scapy.all import conf
        routes = conf.route.routes
    except Exception:
        return None

    local_ips = set()
    for net, mask, gw, iface, addr, metric in routes:
        if iface == interface and addr and addr != '0.0.0.0':
            local_ips.add(addr)

    if not local_ips:
        return None

    best_prefix = -1
    best_mask = None

    for net, mask, gw, iface, addr, metric in routes:
        if iface != interface or addr not in local_ips:
            continue
        if mask in (0, 0xFFFFFFFF):
            continue
        if net == 0:
            continue
        addr_int = struct.unpack('>I', socket.inet_aton(addr))[0]
        if (addr_int & mask) != net:
            continue
        prefix = bin(mask).count('1')
        if prefix > best_prefix:
            best_prefix = prefix
            best_mask = mask

    if best_mask is None:
        return None

    return socket.inet_ntoa(struct.pack('>I', best_mask))

def get_local_mac(interface):
    """
    Returns the hardware address of the local interface (lower case, colon separated).
    """
    obj = _find_iface_obj(interface)
    if obj is None:
        return None
    mac = (getattr(obj, 'mac', '') or '').strip().lower()
    if not mac:
        return None
    return mac

def get_gateway_linklocal(interface):
    """
    Returns the IPv6 link-local address of the default router (e.g. fe80::1)
    for the given interface, or None if IPv6 is not available.
    """
    try:
        from scapy.all import conf
        routes = conf.route6.routes
    except Exception:
        return None

    for entry in routes:
        try:
            net, mask, gw, iface = entry[0], entry[1], entry[2], entry[3]
        except Exception:
            continue
        if mask == 0 and gw and gw != '::' and (interface is None or iface == interface):
            gw_s = str(gw)
            if gw_s.lower().startswith('fe80'):
                return gw_s.lower()

    # fallback: IPv6 may be disabled on this interface/router
    return None

_MAC_COLON_RE = re.compile(r'^([0-9a-f]{2}:){5}[0-9a-f]{2}$', re.I)
_MAC_FORMATS_RE = re.compile(r'^([0-9a-f]{2}[:.-]){5}[0-9a-f]{2}$', re.I)
_MAC_PLAIN_RE = re.compile(r'^[0-9a-f]{12}$', re.I)


def normalize_mac(mac):
    """Return 12 lowercase hex digits, or '' for an invalid address."""
    if not isinstance(mac, str):
        return ''
    value = mac.strip().lower()
    if _MAC_PLAIN_RE.match(value):
        return value
    if _MAC_FORMATS_RE.match(value):
        return re.sub(r'[^0-9a-f]', '', value)
    return ''


def mac_to_bytes(mac):
    normalized = normalize_mac(mac)
    if not normalized:
        raise ValueError('invalid MAC address: {!r}'.format(mac))
    return bytes.fromhex(normalized)


def eui64_link_local(mac):
    """Derive the canonical EUI-64 IPv6 link-local address from a MAC."""
    normalized = normalize_mac(mac)
    if not normalized:
        return None
    raw = bytearray.fromhex(normalized)
    raw[0] ^= 0x02
    iid = bytes([raw[0], raw[1], raw[2], 0xff, 0xfe, raw[3], raw[4], raw[5]])
    address = ipaddress.IPv6Address(b'\xfe\x80' + b'\x00' * 6 + iid)
    return str(address)

# ---------------------------------------------------------------------- Windows 简化实现

if IS_WINDOWS:
    def flush_network_settings(interface):
        """Windows 不创建持久化防火墙/qdisc 规则，无需刷新。"""
        return True

    def create_qdisc_root(interface):
        """Windows 无 tc，流量整形由用户态转发器完成。"""
        return True

    def delete_qdisc_root(interface):
        return 0

    def enable_ip_forwarding():
        """Windows 不启用系统 IP 转发：由用户态转发器自行中继并整形。"""
        return True

    def disable_ip_forwarding():
        return True

else:
    # -------------------------------------------------------------- POSIX (Linux) 实现
    import netifaces

    def get_default_interface():
        gateways = netifaces.gateways()
        if 'default' in gateways and netifaces.AF_INET in gateways['default']:
            return gateways['default'][netifaces.AF_INET][1]

    def get_default_gateway():
        gateways = netifaces.gateways()
        if 'default' in gateways and netifaces.AF_INET in gateways['default']:
            return gateways['default'][netifaces.AF_INET][0]

    def get_default_netmask(interface):
        ifaddrs = netifaces.ifaddresses(interface)
        if netifaces.AF_INET in ifaddrs:
            return ifaddrs[netifaces.AF_INET][0].get('netmask')

    def get_local_ip(interface):
        ifaddrs = netifaces.ifaddresses(interface)
        if netifaces.AF_INET in ifaddrs:
            return ifaddrs[netifaces.AF_INET][0].get('addr')

    def get_local_mac(interface):
        ifaddrs = netifaces.ifaddresses(interface)
        if netifaces.AF_LINK in ifaddrs:
            return ifaddrs[netifaces.AF_LINK][0].get('addr')

    def exists_interface(interface):
        return interface in netifaces.interfaces()

    def resolve_interface(interface):
        return interface if exists_interface(interface) else None

    def pcap_available():
        return True

    def flush_network_settings(interface):
        execute_suppressed('{} -P INPUT ACCEPT'.format(BIN_IPTABLES))
        execute_suppressed('{} -P OUTPUT ACCEPT'.format(BIN_IPTABLES))
        execute_suppressed('{} -P FORWARD ACCEPT'.format(BIN_IPTABLES))
        execute_suppressed('{} -t mangle -F'.format(BIN_IPTABLES))
        execute_suppressed('{} -t nat -F'.format(BIN_IPTABLES))
        execute_suppressed('{} -F'.format(BIN_IPTABLES))
        execute_suppressed('{} -X'.format(BIN_IPTABLES))
        execute_suppressed('{} qdisc del dev {} root'.format(BIN_TC, interface))

    def create_qdisc_root(interface):
        return execute_suppressed('{} qdisc add dev {} root handle 1:0 htb'.format(BIN_TC, interface)) == 0

    def delete_qdisc_root(interface):
        return execute_suppressed('{} qdisc del dev {} root handle 1:0 htb'.format(BIN_TC, interface))

    def enable_ip_forwarding():
        return execute_suppressed('{} -w {}=1'.format(BIN_SYSCTL, IP_FORWARD_LOC)) == 0

    def disable_ip_forwarding():
        return execute_suppressed('{} -w {}=0'.format(BIN_SYSCTL, IP_FORWARD_LOC)) == 0


def get_mac_by_ip(interface, address):
    """
    Resolves hardware address from IP by sending ARP request
    and receiving ARP response
    """
    # ARP packet with operation 1 (who-is), wrapped in an Ethernet frame (srp1 works on both Linux and Windows)
    packet = Ether(dst='ff:ff:ff:ff:ff:ff') / ARP(op=1, pdst=address)
    response = srp1(packet, timeout=3, verbose=0, iface=interface)

    if response is not None and ARP in response:
        return response[ARP].hwsrc

def validate_ip_address(ip):
    try:
        ipaddress.IPv4Address(ip)
        return True
    except (ipaddress.AddressValueError, ValueError, TypeError):
        return False


def validate_mac_address(mac):
    return isinstance(mac, str) and _MAC_COLON_RE.match(mac) is not None


class ValueConverter:
    @staticmethod
    def byte_to_bit(v):
        return v * 8


_RATE_VALUES_RE = re.compile(r'^\s*(\d+(?:\.\d+)?)\s*([a-zA-Z\u4e00-\u9fff]*)\s*$')
_RATE_UNITS = {
    '': 1000, 'bit': 1, '比特': 1, 'b': 1,
    'k': 1000, 'kb': 1000, 'kbit': 1000, 'k比特': 1000, '千比特': 1000,
    'm': 1000 ** 2, 'mb': 1000 ** 2, 'mbit': 1000 ** 2, 'm比特': 1000 ** 2, '兆比特': 1000 ** 2,
    'g': 1000 ** 3, 'gb': 1000 ** 3, 'gbit': 1000 ** 3, 'g比特': 1000 ** 3, '吉比特': 1000 ** 3,
}
MAX_RATE_BPS = 10 * 1000 ** 3


def parse_bitrate(text):
    """Parse user input into bits per second; plain numbers default to kbit."""
    if text is None:
        raise ValueError('速率为空')
    match = _RATE_VALUES_RE.match(str(text).strip())
    if not match:
        raise ValueError('格式无效（示例：100、500kbit、1mbit、5bit）')
    unit = match.group(2).lower()
    if unit not in _RATE_UNITS:
        raise ValueError('单位无效（可用：bit、kbit、mbit、gbit，或简写 k/m/g）')
    bps = int(float(match.group(1)) * _RATE_UNITS[unit])
    if bps <= 0:
        raise ValueError('速率必须大于 0')
    if bps > MAX_RATE_BPS:
        raise ValueError('速率过大（上限 10gbit）')
    return bps


def _format_scaled(value, base, units):
    number = float(value)
    index = 0
    while abs(number) >= base and index < len(units) - 1:
        number /= base
        index += 1
    return '{}{}'.format(int(number), units[index])


def _format_value(value, fmt, base, units):
    text = _format_scaled(value, base, units)
    match = re.match(r'-?\d+', text)
    number = int(match.group(0))
    return '{}{}'.format(fmt % number, text[match.end():])


class BitRate(object):
    _UNITS = ('bit', 'kbit', 'mbit', 'gbit', 'tbit')

    def __init__(self, rate=0):
        self.rate = rate

    def __repr__(self):
        return self.__str__()

    def __str__(self):
        return _format_scaled(self.rate, 1000, self._UNITS)

    def __mul__(self, other):
        if isinstance(other, BitRate):
            return BitRate(int(self.rate * other.rate))
        return BitRate(int(self.rate * other))

    def fmt(self, fmt):
        return _format_value(self.rate, fmt, 1000, self._UNITS)

    @classmethod
    def from_rate_string(cls, rate_string):
        return cls(parse_bitrate(rate_string))

    @staticmethod
    def _bit_value(rate_string):
        return parse_bitrate(rate_string)


class ByteValue(object):
    _UNITS = ('b', 'kb', 'mb', 'gb', 'tb', 'pb')

    def __init__(self, value=0):
        self.value = value

    def __repr__(self):
        return self.__str__()

    def __str__(self):
        return _format_scaled(self.value, 1024, self._UNITS)

    def __int__(self):
        return self.value

    def __add__(self, other):
        if isinstance(other, ByteValue):
            return ByteValue(int(self.value + other.value))
        return ByteValue(int(self.value + other))

    def __sub__(self, other):
        if isinstance(other, ByteValue):
            return ByteValue(int(self.value - other.value))
        return ByteValue(int(self.value - other))

    def __mul__(self, other):
        if isinstance(other, ByteValue):
            return ByteValue(int(self.value * other.value))
        return ByteValue(int(self.value * other))

    def __ge__(self, other):
        if isinstance(other, ByteValue):
            return self.value >= other.value
        return self.value >= other

    def fmt(self, fmt):
        return _format_value(self.value, fmt, 1024, self._UNITS)

    @classmethod
    def from_byte_string(cls, byte_string):
        return cls(ByteValue._byte_value(byte_string))

    @staticmethod
    def _byte_value(byte_string):
        match = _RATE_VALUES_RE.match(str(byte_string).strip())
        if not match:
            raise ValueError('Invalid byte string')
        factor = {
            'b': 1, 'kb': 1024, 'mb': 1024 ** 2,
            'gb': 1024 ** 3, 'tb': 1024 ** 4, 'pb': 1024 ** 5,
        }.get(match.group(2).lower())
        if factor is None:
            raise ValueError('Invalid byte string')
        return int(float(match.group(1)) * factor)
