# ==========================================================================
# 【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
# 在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
# 一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
# 分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
# ==========================================================================
"""终端输出与控制台工具（合并原 console 包与 globals）。

包含：跨平台 shell 执行、彩色 IO、启动横幅、柱状图、全局常量。
"""
import os
import re
import sys
import shutil
import subprocess
import platform

import colorama

IS_WINDOWS = platform.system() == 'Windows'

def _wrap(command, root):
    if IS_WINDOWS:
        return command
    return 'sudo ' + command if root else command

def execute(command, root=True):
    return subprocess.call(_wrap(command, root), shell=True)

def execute_suppressed(command, root=True):
    return subprocess.call(_wrap(command, root), shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def output(command, root=True):
    return subprocess.check_output(_wrap(command, root), shell=True).decode('utf-8', errors='replace')

def output_suppressed(command, root=True):
    return subprocess.check_output(_wrap(command, root), shell=True, stderr=subprocess.DEVNULL).decode('utf-8', errors='replace')

def locate_bin(name):
    if IS_WINDOWS:
        path = shutil.which(name)
        if path is None:
            IO.error('missing util: {}, check your PATH'.format(name))
        return path

    try:
        return output_suppressed('which {}'.format(name)).replace('\n', '')
    except subprocess.CalledProcessError:
        IO.error('missing util: {}, check your PATH'.format(name))

class IO(object):
    _ANSI_CSI_RE = re.compile(r'\x1b\[[0-9;?]*[ -/]*[@-~]')

    Back = colorama.Back
    Fore = colorama.Fore
    Style = colorama.Style

    colorless = False

    @staticmethod
    def initialize(colorless=False):
        """
        Initializes console input and output.
        """
        IO.colorless = colorless

        # never crash on characters the console encoding cannot represent
        # (banner / arrows / box drawing on legacy code pages)
        for stream in (sys.stdout, sys.stderr):
            if stream is None:
                continue
            try:
                stream.reconfigure(errors='replace')
            except Exception:
                pass

        if not colorless and sys.stdout is not None:
            colorama.init(autoreset=True)

    @staticmethod
    def print(text, end='\n', flush=False):
        """
        Writes a given string to the console.
        """
        # Windowed installer builds have no console stream.
        if sys.stdout is None:
            return
        if IO.colorless:
            text = IO._remove_colors(text)

        print(text, end=end, flush=flush)

    @staticmethod
    def ok(text, end='\n'):
        """
        Print a success status message
        """
        IO.print('{}OK{}   {}'.format(IO.Style.BRIGHT + IO.Fore.LIGHTGREEN_EX, IO.Style.RESET_ALL, text), end=end)

    @staticmethod
    def error(text):
        """
        Print an error status message
        """
        IO.print('{}ERR{}  {}'.format(IO.Style.BRIGHT + IO.Fore.LIGHTRED_EX, IO.Style.RESET_ALL, text))

    @staticmethod
    def spacer():
        """
        Prints a blank line for attraction purposes
        """
        IO.print('')

    @staticmethod
    def input(prompt):
        """
        Prompts the user for input.
        """
        if IO.colorless:
            prompt = IO._remove_colors(prompt)

        return input(prompt)

    @staticmethod
    def clear():
        """
        Clears the terminal screen
        """
        if IO.colorless:
            os.system('cls' if os.name == 'nt' else 'clear')
            return

        if os.name == 'nt':
            sys.stdout.write('\033[2J\033[3J\033[H')
            sys.stdout.flush()
        else:
            execute('clear')

    @staticmethod
    def _remove_colors(text):
        return IO._ANSI_CSI_RE.sub('', text)

_MAIN_BANNER = r"""{}
███████╗██╗   ██╗██╗██╗       ██╗     ██╗███╗   ███╗██╗████████╗███████╗██████╗ 
██╔════╝██║   ██║██║██║       ██║     ██║████╗ ████║██║╚══██╔══╝██╔════╝██╔══██╗
█████╗  ██║   ██║██║██║       ██║     ██║██╔████╔██║██║   ██║   █████╗  ██████╔╝
██╔══╝  ╚██╗ ██╔╝██║██║       ██║     ██║██║╚██╔╝██║██║   ██║   ██╔══╝  ██╔══██╗
███████╗ ╚████╔╝ ██║███████╗  ███████╗██║██║ ╚═╝ ██║██║   ██║   ███████╗██║  ██║
╚══════╝  ╚═══╝  ╚═╝╚══════╝  ╚══════╝╚═╝╚═╝     ╚═╝╚═╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
                {}by bitbrute  ~  限制局域网内设备的带宽 :3
                                    v[_V_]

""".format(IO.Fore.LIGHTRED_EX, IO.Style.RESET_ALL + IO.Style.BRIGHT)

def get_main_banner(version):
    return _MAIN_BANNER.replace('[_V_]', version)

class BarChart(object):
    def __init__(self, draw_char='▇', max_bar_length=30):
        self.draw_char = draw_char
        self.max_bar_length = max_bar_length
        
        self._data = []

    def add_value(self, value, prefix, suffix=''):
        self._data.append({ 'value': value, 'prefix': prefix, 'suffix': suffix })

    def get(self, reverse=False):
        if not self._data:
            return ''

        self._data.sort(reverse=reverse, key=lambda x: x['value'])
        max_value = self._data[0]['value'] if reverse else self._data[-1]['value']
        max_prefix_length = max(len(x['prefix']) for x in self._data) + 1

        lines = []
        for item in self._data:
            bar_length = 0 if max_value == 0 else round(item['value'] * self.max_bar_length / max_value)
            lines.append('{}{}: {} {}'.format(
                item['prefix'],
                ' ' * (max_prefix_length - len(item['prefix'])),
                self.draw_char * bar_length,
                item['suffix'],
            ))
        return '\n'.join(lines)

BROADCAST = 'ff:ff:ff:ff:ff:ff'

SYSTEM = platform.system()
IS_WINDOWS = SYSTEM == 'Windows'
IS_LINUX = SYSTEM == 'Linux'

if IS_LINUX:
    BIN_TC = locate_bin('tc')
    BIN_IPTABLES = locate_bin('iptables')
    BIN_SYSCTL = locate_bin('sysctl')
    IP_FORWARD_LOC = 'net.ipv4.ip_forward'
else:
    # Windows has no tc / iptables / sysctl: traffic shaping is done in user space
    BIN_TC = None
    BIN_IPTABLES = None
    BIN_SYSCTL = None
    IP_FORWARD_LOC = None
