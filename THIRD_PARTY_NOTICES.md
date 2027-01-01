# 第三方组件与许可

本项目包含或使用以下第三方组件。各组件版权归原作者所有；如本页摘要与组件随附许可证不一致，以原许可证为准。

| 组件 | 用途 | 许可证 |
| --- | --- | --- |
| [Scapy](https://scapy.net/) | 数据帧构造、发送与捕获 | GPL-2.0-only |
| [pywebview](https://pywebview.flowrl.com/) | WebView2 原生窗口 | BSD-3-Clause |
| [pythonnet](https://pythonnet.github.io/) | .NET / WinForms 互操作 | MIT |
| [Colorama](https://github.com/tartley/colorama) | 终端颜色兼容 | BSD-3-Clause |
| [netaddr](https://github.com/netaddr/netaddr) | IP 网络计算 | BSD-3-Clause |
| [tqdm](https://github.com/tqdm/tqdm) | 扫描进度显示 | MPL-2.0 / MIT |
| [terminaltables](https://github.com/matthewdeanmartin/terminaltables) | 终端表格 | MIT |
| [PyInstaller](https://pyinstaller.org/) | 生成 Windows 可执行文件 | GPL-2.0-or-later，附可执行文件分发例外 |
| [Python](https://www.python.org/) | 运行时 | PSF License |
| [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/) | 本机渲染组件 | 由 Microsoft 提供的许可条款 |
| [Npcap](https://npcap.com/) | Windows 数据包捕获驱动 | Nmap Software LLC 的 Npcap 许可；本项目安装包不直接再分发免费版 |

## Scapy 与 GPL

发布的可执行文件包含 Scapy。Scapy 的完整 GPL-2.0 许可证文本位于 [licenses/SCAPY-GPL-2.0.txt](licenses/SCAPY-GPL-2.0.txt)。本仓库公开提供本项目源代码、构建脚本和依赖清单，以便获取和重建包含 Scapy 的对应程序。

`LICENSE-EULA.txt` 不限制任何用户依据 GPL 或其他自由软件许可证享有的权利；就存在冲突的部分，以相应第三方许可证为准。

## Npcap 与 WebView2

Release 中的安装器不包含 Npcap 免费安装程序。目标电脑缺少 Npcap 时，安装器从官方地址下载并核对固定 SHA-256，然后启动官方安装界面。WebView2 同样由微软官方在线引导程序安装。两者均受各自厂商条款约束。

## 原项目

本 Windows 版本基于 [bitbrute/evillimiter](https://github.com/bitbrute/evillimiter) 的 1.5.0 源码演进。原项目和保留部分的 MIT 许可证见 [LICENSE](LICENSE)。
