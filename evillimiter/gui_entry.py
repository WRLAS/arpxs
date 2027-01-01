"""Windowed entry point used by the Windows installer."""
import ctypes
import os
import sys
import tempfile
import time
import traceback

from evillimiter.evillimiter import run


_log_stream = None


def _open_log():
    base = os.environ.get('LOCALAPPDATA') or tempfile.gettempdir()
    folder = os.path.join(base, 'EvilLimiter')
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, 'app.log')
    stream = open(path, 'a', encoding='utf-8', buffering=1)
    stream.write('\n[{}] starting\n'.format(time.strftime('%Y-%m-%d %H:%M:%S')))
    return path, stream


def _show_error(text):
    if sys.platform == 'win32':
        ctypes.windll.user32.MessageBoxW(None, text, '限速控制台', 0x10)


if __name__ == '__main__':
    _log_path, _log_stream = _open_log()
    sys.stdout = _log_stream
    sys.stderr = _log_stream
    if '--native' not in sys.argv:
        sys.argv.append('--native')
    if '--colorless' not in sys.argv:
        sys.argv.append('--colorless')
    try:
        code = run()
    except Exception:
        traceback.print_exc()
        _show_error('启动失败。请确认已安装 Npcap、网络已连接，并重试。\n\n日志：' + _log_path)
        code = 1
    if code:
        _log_stream.write('exit code: {}\n'.format(code))
        _show_error('启动失败。请确认已安装 Npcap、网络已连接，并重试。\n\n日志：' + _log_path)
    else:
        _log_stream.write('closed normally\n')
    sys.exit(code)
