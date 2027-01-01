# ==========================================================================
# 【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
# 在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
# 一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
# 分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
# ==========================================================================
"""Small loopback-only web control panel for the Windows desktop build."""
import json
import math
import os
import secrets
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from evillimiter.core import Direction
from evillimiter import net as netutils
from evillimiter.menu import _parse_rate_input
from evillimiter.net import BitRate


_WEB_DIR = Path(__file__).resolve().parent / 'web'
_MAX_BODY = 2048
_MAX_NAME = 18
_DIRECTIONS = {'u': Direction.OUTGOING, 'd': Direction.INCOMING, 'b': Direction.BOTH}


def _short_name(menu, host):
    if host.ip == menu.gateway_ip:
        return '局域网网关'
    if host.ip == getattr(menu, 'local_ip', None):
        return '这台电脑'
    value = getattr(host, 'model', '') or getattr(host, 'name', '') or getattr(host, 'type_hint', '') \
        or getattr(host, 'vendor', '') or '未知设备'
    value = ' '.join(str(value).split())
    return value if len(value) <= _MAX_NAME else value[:_MAX_NAME - 1] + '…'


class WebBridge(object):
    """Adapts the existing menu backend to a deliberately tiny frontend API."""

    def __init__(self, menu):
        self.menu = menu
        self._busy_lock = threading.Lock()
        self._busy = ''
        self._scan_attempted = False

    def snapshot(self):
        with self.menu.hosts_lock:
            hosts = list(self.menu.hosts)
        rows = []
        for index, host in enumerate(hosts, start=1):
            state, detail, direction = self._host_state(host)
            tag = 'g' if host.ip == self.menu.gateway_ip else ('l' if host.ip == getattr(self.menu, 'local_ip', None) else '')
            rows.append([index, _short_name(self.menu, host), host.ip, state, detail, direction, tag])
        interface = str(getattr(self.menu, 'interface', ''))
        try:
            wifi = '无线' in netutils.interface_kind(interface)
        except Exception:
            wifi = '无线' in interface or 'WLAN' in interface
        kind = 'wifi' if wifi else 'lan'
        return {
            'v': str(getattr(self.menu, 'version', '')),
            'k': kind,
            'b': self._busy,
            'q': 1 if self._scan_attempted else 0,
            'd': rows,
        }

    def _host_state(self, host):
        info = self.menu.limiter.get_policy(host)
        if not info:
            return 'free', '', ''
        direction = {Direction.OUTGOING: 'u', Direction.INCOMING: 'd', Direction.BOTH: 'b'}.get(info.get('direction'), 'b')
        if info.get('mode') == 'block':
            remaining = self.menu._temporary_block_remaining(host)
            if remaining is not None:
                return 'temp', str(max(1, math.ceil(remaining))), direction
            return 'block', '', direction
        rate = info.get('rate')
        return ('limit', str(BitRate(rate)), direction) if rate is not None else ('free', '', '')

    def _claim(self, code):
        with self._busy_lock:
            if self._busy:
                return False
            self._busy = code
            return True

    def _release(self):
        with self._busy_lock:
            self._busy = ''

    def _scan_worker(self):
        try:
            self.menu._do_scan(None)
        except Exception:
            pass
        finally:
            self._scan_attempted = True
            self._release()

    def _start_scan(self):
        if not self._claim('scan'):
            return {'ok': False, 'e': 'busy'}
        self._scan_attempted = True
        threading.Thread(target=self._scan_worker, name='web-scan', daemon=True).start()
        return {'ok': True}

    def _find_host(self, device_id):
        if isinstance(device_id, bool) or not isinstance(device_id, int) or device_id < 1:
            return None
        with self.menu.hosts_lock:
            hosts = list(self.menu.hosts)
        return hosts[device_id - 1] if device_id <= len(hosts) else None

    def act(self, payload):
        if not isinstance(payload, dict):
            return {'ok': False, 'e': 'request'}
        action = payload.get('a')
        if action == 'scan':
            return self._start_scan()
        if action == 'quit':
            return {'ok': True, 'quit': True}
        if action not in ('limit', 'block', 'free', 'free_all'):
            return {'ok': False, 'e': 'request'}
        if action == 'free_all':
            if not self._claim('free_all'):
                return {'ok': False, 'e': 'busy'}
            try:
                self.menu._emergency_release_all(reason='网页')
                return {'ok': True}
            except Exception:
                return {'ok': False, 'e': 'failed'}
            finally:
                self._release()

        host = self._find_host(payload.get('id'))
        if host is None:
            return {'ok': False, 'e': 'device'}
        if not self._claim(action):
            return {'ok': False, 'e': 'busy'}
        try:
            if action == 'free':
                self.menu._free_host(host)
                return {'ok': True}
            direction = _DIRECTIONS.get(payload.get('d', 'b'))
            if direction is None:
                return {'ok': False, 'e': 'request'}
            if action == 'limit':
                text = payload.get('r')
                if not isinstance(text, str) or len(text) > 24:
                    return {'ok': False, 'e': 'rate'}
                try:
                    rate = _parse_rate_input(text.strip())
                except ValueError:
                    return {'ok': False, 'e': 'rate'}
                ok = self.menu._apply_limit(host, rate, direction)
            else:
                seconds = payload.get('s')
                if seconds in (None, ''):
                    ok = self.menu._apply_block(host, direction)
                elif isinstance(seconds, bool) or not isinstance(seconds, int) or not 10 <= seconds <= 300:
                    return {'ok': False, 'e': 'seconds'}
                else:
                    ok = self.menu._apply_block(host, direction, temporary_seconds=seconds)
            return {'ok': bool(ok)} if ok else {'ok': False, 'e': 'blocked'}
        except Exception:
            return {'ok': False, 'e': 'failed'}
        finally:
            self._release()


class WebServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_server(bridge, port=0, token=None):
    token = token or secrets.token_urlsafe(24)
    assets = {
        '/': ('index.html', 'text/html; charset=utf-8'),
        '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
        '/style.css': ('style.css', 'text/css; charset=utf-8'),
    }
    loaded = {route: ((_WEB_DIR / name).read_bytes(), ctype) for route, (name, ctype) in assets.items()}
    last_seen = {'value': time.monotonic()}

    class Handler(BaseHTTPRequestHandler):
        server_version = 'EvilLimiterLocal'
        sys_version = ''

        def log_message(self, fmt, *args):
            return

        def _allowed_host(self):
            ports = {str(self.server.server_port)}
            return self.headers.get('Host', '') in {'127.0.0.1:' + p for p in ports} | {'localhost:' + p for p in ports}

        def _headers(self, ctype, length, cache='no-store'):
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(length))
            self.send_header('Cache-Control', cache)
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

        def _send(self, status, body, ctype='application/json; charset=utf-8'):
            self.send_response(status)
            self._headers(ctype, len(body))
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status, value):
            self._send(status, json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))

        def _token_ok(self):
            supplied = self.headers.get('X-Evil-Token', '')
            return bool(supplied) and secrets.compare_digest(supplied, token)

        def do_GET(self):
            last_seen['value'] = time.monotonic()
            if not self._allowed_host():
                self._json(403, {'ok': False, 'e': 'host'})
                return
            route = urlsplit(self.path).path
            if route == '/api/state':
                if not self._token_ok():
                    self._json(403, {'ok': False, 'e': 'token'})
                    return
                self._json(200, bridge.snapshot())
                return
            item = loaded.get(route)
            if item is None:
                self._json(404, {'ok': False, 'e': 'not_found'})
                return
            body, ctype = item
            if route == '/':
                body = body.replace(b'__EVIL_TOKEN__', token.encode('ascii'))
            self._send(200, body, ctype)

        def do_POST(self):
            last_seen['value'] = time.monotonic()
            if not self._allowed_host():
                self._json(403, {'ok': False, 'e': 'host'})
                return
            if urlsplit(self.path).path != '/api/action' or not self._token_ok():
                self._json(403 if urlsplit(self.path).path == '/api/action' else 404, {'ok': False, 'e': 'token' if urlsplit(self.path).path == '/api/action' else 'not_found'})
                return
            if not self.headers.get('Content-Type', '').lower().startswith('application/json'):
                self._json(415, {'ok': False, 'e': 'request'})
                return
            try:
                length = int(self.headers.get('Content-Length', '0'))
            except ValueError:
                length = -1
            if length < 1 or length > _MAX_BODY:
                self._json(400, {'ok': False, 'e': 'request'})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode('utf-8'))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._json(400, {'ok': False, 'e': 'request'})
                return
            result = bridge.act(payload)
            self._json(200 if result.get('ok') else 409, {'ok': result.get('ok', False), **({'e': result['e']} if 'e' in result else {})})
            if result.get('quit'):
                threading.Thread(target=self.server.shutdown, daemon=True).start()

    server = WebServer(('127.0.0.1', port), Handler)
    server.bridge = bridge
    server.token = token
    server.last_seen = last_seen
    return server


def _watch_idle(server, timeout, stop):
    while not stop.wait(5.0):
        if timeout and time.monotonic() - server.last_seen['value'] > timeout:
            server.shutdown()
            return


def _single_instance_url(port):
    """Return an existing control URL, or reserve this process as the only panel."""
    if os.name != 'nt':
        return None
    import ctypes
    import tempfile
    kernel = ctypes.windll.kernel32
    kernel.CreateMutexW.restype = ctypes.c_void_p
    handle = kernel.CreateMutexW(None, False, 'Local\\EvilLimiterWebUI')
    if not handle:
        return None
    _single_instance_url.handle = handle
    if kernel.GetLastError() == 183:
        path = Path(tempfile.gettempdir()) / 'EvilLimiter-web-url.txt'
        try:
            return path.read_text(encoding='ascii').strip()
        except OSError:
            return 'http://127.0.0.1/'
    return None


def _save_url(url):
    if os.name != 'nt':
        return None
    import tempfile
    path = Path(tempfile.gettempdir()) / 'EvilLimiter-web-url.txt'
    path.write_text(url, encoding='ascii')
    return path


def _native_message(text):
    if os.name == 'nt':
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, text, '限速控制台', 0x40)


def serve_native(menu, port=0):
    """Show the local panel in a native WebView2 desktop window."""
    existing = _single_instance_url(port)
    if existing:
        _native_message('限速控制台已经在运行，请在任务栏切换回现有窗口。')
        return 0
    bridge = WebBridge(menu)
    server = make_server(bridge, port=port)
    url = 'http://127.0.0.1:{}/'.format(server.server_port)
    url_file = _save_url(url)
    threading.Thread(target=server.serve_forever, name='native-ui-server', daemon=True).start()
    try:
        try:
            import webview
        except ImportError as exc:
            raise RuntimeError('缺少原生窗口组件 pywebview') from exc
        webview.create_window(
            '限速控制台', url, width=1040, height=760, min_size=(720, 580),
            background_color='#f5f5f3', text_select=True,
        )
        try:
            webview.start(gui='edgechromium', icon=str(_WEB_DIR / 'app.ico'))
        except Exception as exc:
            raise RuntimeError('无法启动原生窗口，请确认已安装 Microsoft Edge WebView2 Runtime') from exc
    finally:
        server.shutdown()
        server.server_close()
        if url_file is not None:
            try:
                url_file.unlink()
            except OSError:
                pass
    return 0


def serve(menu, open_browser=True, port=0, idle_timeout=120):
    existing = _single_instance_url(port)
    if existing:
        if open_browser:
            webbrowser.open(existing)
        return 0
    bridge = WebBridge(menu)
    server = make_server(bridge, port=port)
    url = 'http://127.0.0.1:{}/'.format(server.server_port)
    url_file = _save_url(url)
    stop = threading.Event()
    threading.Thread(target=server.serve_forever, name='web-ui', daemon=True).start()
    if open_browser:
        webbrowser.open(url)
    threading.Thread(target=_watch_idle, args=(server, idle_timeout, stop), name='web-deadman', daemon=True).start()
    try:
        while not stop.wait(0.5):
            if not any(t.name == 'web-ui' and t.is_alive() for t in threading.enumerate()):
                break
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.shutdown()
        server.server_close()
        if url_file is not None:
            try:
                url_file.unlink()
            except OSError:
                pass
    return 0
