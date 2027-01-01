# ==========================================================================
# 【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
# 在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
# 一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
# 分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
# ==========================================================================
"""Offline checks for the loopback web UI and its deliberately small API."""
import http.client
import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from evillimiter.core import Direction
from evillimiter import webui
from evillimiter.webui import WebBridge, make_server, serve_native


class Host(object):
    def __init__(self, ip, mac, model):
        self.ip = ip
        self.mac = mac
        self.model = model
        self.name = 'private-hostname'
        self.type_hint = '设备'
        self.vendor = 'private-vendor'


class Limiter(object):
    def __init__(self, policies):
        self.policies = policies

    def get_policy(self, host):
        return self.policies.get(host)


class FakeMenu(object):
    version = 'test'
    interface = 'WLAN'
    gateway_ip = '192.168.1.1'
    local_ip = '192.168.1.9'

    def __init__(self):
        self.hosts = [Host('192.168.1.1', 'aa:aa:aa:aa:aa:01', 'Gateway'),
                      Host('192.168.1.50', 'bb:bb:bb:bb:bb:02', 'Phone')]
        self.hosts_lock = threading.Lock()
        self.limiter = Limiter({self.hosts[1]: {'mode': 'limit', 'rate': 512000, 'direction': Direction.BOTH}})
        self.calls = []
        self.scan_started = threading.Event()
        self.scan_release = threading.Event()

    def _temporary_block_remaining(self, host):
        return None

    def _do_scan(self, _arg):
        self.calls.append(('scan',))
        self.scan_started.set()
        self.scan_release.wait(2)

    def _apply_limit(self, host, rate, direction):
        self.calls.append(('limit', host.ip, str(rate), direction))
        return True

    def _apply_block(self, host, direction, temporary_seconds=None):
        self.calls.append(('block', host.ip, direction, temporary_seconds))
        return True

    def _free_host(self, host):
        self.calls.append(('free', host.ip))

    def _emergency_release_all(self, reason=None):
        self.calls.append(('free_all', reason))


def request(port, method, path, token=None, body=None, host=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    headers = {'Host': host or '127.0.0.1:%d' % port}
    if token:
        headers['X-Evil-Token'] = token
    if body is not None:
        headers['Content-Type'] = 'application/json'
        body = json.dumps(body)
    conn.request(method, path, body=body, headers=headers)
    response = conn.getresponse()
    data = response.read()
    result = response.status, dict(response.getheaders()), data
    conn.close()
    return result


def main():
    menu = FakeMenu()
    original_kind = webui.netutils.interface_kind
    webui.netutils.interface_kind = lambda _interface: '无线'
    try:
        assert WebBridge(menu).snapshot()['k'] == 'wifi'
    finally:
        webui.netutils.interface_kind = original_kind
    bridge = WebBridge(menu)
    state = bridge.snapshot()
    assert set(state) == {'v', 'k', 'b', 'q', 'd'}
    assert state['d'][1] == [2, 'Phone', '192.168.1.50', 'limit', '512kbit', 'b', '']
    raw = json.dumps(state, ensure_ascii=False, separators=(',', ':'))
    assert 'bb:bb:bb:bb:bb:02' not in raw
    assert 'private-vendor' not in raw and 'private-hostname' not in raw
    assert len(raw.encode('utf-8')) < 250

    server = make_server(bridge, port=0, token='offline-token')
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_port
    try:
        status, headers, body = request(port, 'GET', '/')
        assert status == 200 and b'__EVIL_TOKEN__' not in body and b'offline-token' in body
        assert "connect-src 'self'" in headers['Content-Security-Policy']

        assert request(port, 'GET', '/api/state')[0] == 403
        assert request(port, 'GET', '/api/state', host='evil.example:%d' % port)[0] == 403
        status, _, body = request(port, 'GET', '/api/state', token='offline-token')
        assert status == 200 and set(json.loads(body)) == {'v', 'k', 'b', 'q', 'd'}

        status, _, _ = request(port, 'POST', '/api/action', token='offline-token',
                               body={'a': 'limit', 'id': 2, 'r': '123xyz', 'd': 'b'})
        assert status == 409 and not menu.calls

        status, _, _ = request(port, 'POST', '/api/action', token='offline-token',
                               body={'a': 'limit', 'id': 2, 'r': '1mbit', 'd': 'd'})
        assert status == 200
        assert menu.calls[-1] == ('limit', '192.168.1.50', '1mbit', Direction.INCOMING)

        status, _, _ = request(port, 'POST', '/api/action', token='offline-token',
                               body={'a': 'block', 'id': 2, 'd': 'b', 's': 60})
        assert status == 200 and menu.calls[-1][-1] == 60

        status, _, _ = request(port, 'POST', '/api/action', token='offline-token',
                               body={'a': 'free', 'id': 2})
        assert status == 200 and menu.calls[-1] == ('free', '192.168.1.50')
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)

    scan_menu = FakeMenu()
    scan_bridge = WebBridge(scan_menu)
    assert scan_bridge.act({'a': 'scan'}) == {'ok': True}
    assert scan_menu.scan_started.wait(1)
    assert scan_bridge.snapshot()['b'] == 'scan'
    assert scan_bridge.act({'a': 'free_all'}) == {'ok': False, 'e': 'busy'}
    scan_menu.scan_release.set()
    deadline = time.time() + 2
    while scan_bridge.snapshot()['b'] and time.time() < deadline:
        time.sleep(0.01)
    assert scan_bridge.snapshot()['b'] == '' and scan_bridge.snapshot()['q'] == 1

    js_path = os.path.join(os.path.dirname(__file__), '..', 'evillimiter', 'web', 'app.js')
    with open(js_path, 'r', encoding='utf-8') as stream:
        assert 'innerHTML' not in stream.read()

    native_menu = FakeMenu()
    captured = {}

    class FakeWebView(object):
        @staticmethod
        def create_window(title, url, **options):
            captured.update(title=title, url=url, options=options)

        @staticmethod
        def start(**options):
            captured['start'] = options
            parsed = captured['url'].split(':')
            status, _, _ = request(int(parsed[2].split('/')[0]), 'GET', '/')
            assert status == 200

    original_finder = webui._single_instance_url
    original_module = sys.modules.get('webview')
    sys.modules['webview'] = FakeWebView
    webui._single_instance_url = lambda _port: None
    try:
        assert serve_native(native_menu) == 0
    finally:
        webui._single_instance_url = original_finder
        if original_module is None:
            sys.modules.pop('webview', None)
        else:
            sys.modules['webview'] = original_module
    assert captured['title'] == '限速控制台' and captured['start']['gui'] == 'edgechromium'
    assert captured['options']['width'] == 1040 and captured['options']['min_size'] == (720, 580)
    print('ALL WEB UI OFFLINE TESTS PASSED')


if __name__ == '__main__':
    main()
