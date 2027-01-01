# 限速控制台 — Evil Limiter Windows Native

面向已授权局域网的 Windows 桌面限速与网络恢复工具。程序使用原生 WebView2 窗口显示简洁设备列表，可在本机扫描设备、限制上传或下载速率、临时断网、持续阻断并恢复网络。

> [!CAUTION]
> 仅可管理你拥有或已经获得明确授权的网络和设备。软件需要管理员权限，会修改 ARP/NDP 邻居行为、转发路径和流量策略；错误使用可能中断自己或他人的网络。严禁用于未经授权的干扰、拒绝服务、流量劫持或其他违法活动。安装、部署或使用即表示同意 [最终用户许可与免责协议](LICENSE-EULA.txt)。在适用法律允许的最大范围内，安装本软件、使用本项目源代码或衍生作品所产生的一切后果由使用者自行承担，与本项目无关。

更详细的 Windows 移植说明、设备识别原理与验证记录见 [README-Windows.md](README-Windows.md)。

![限速控制台主窗口](docs/images/main-window.png)

## 功能

- **原生桌面窗口**：通过 WebView2/WinForms 在桌面窗口中运行，不调用外部浏览器。
- **设备发现**：扫描同一局域网内的设备，并综合 OUI、UPnP/SSDP、mDNS、HTTP、SSH 和 TLS 线索辅助识别设备。
- **双向限速**：对上传、下载或两个方向设置固定速率，支持 `bit`、`kbit`、`mbit`、`gbit`。
- **临时断网**：设置 10–300 秒后自动恢复。
- **持续阻断与恢复**：在获得授权的前提下持续阻断目标，并可单台或全部恢复。
- **保护网关与本机**：网关和本机默认不能作为限速或阻断目标。
- **最小化前端数据**：桌面页面只接收序号、简称、IP、状态、速率和方向，不接收原始抓包、MAC、厂商来源或完整流量明细。
- **本机安全接口**：内部 HTTP 服务只监听 `127.0.0.1`，使用每次启动生成的随机令牌、Host 校验、固定操作白名单和严格 CSP。
- **恢复优先**：关闭窗口、解除策略、临时断网到期和异常回滚都会清理已应用的策略与邻居信息。

![设备操作面板](docs/images/device-panel.png)

## 下载与安装

从仓库的 **Releases** 页面下载 `EvilLimiter-1.5.0-Setup.exe` 和 `SHA256SUMS.txt`。

安装包是单文件在线安装器：

1. 安装程序显示完整的许可和免责协议；继续安装视为同意。
2. 已包含程序本体、Python 运行环境、Scapy、pywebview 和终端依赖，目标电脑不需要预装 Python。
3. 缺少 Microsoft Edge WebView2 Runtime 时，安装器从微软官方地址下载引导程序、校验固定 SHA-256 并静默安装。
4. 缺少 Npcap 时，安装器从 Npcap 官方地址下载安装程序、校验固定 SHA-256，然后打开官方界面由用户完成安装。Npcap 免费版不随本项目直接再分发。
5. 安装器创建公共桌面和开始菜单快捷方式，并登记 Windows 卸载项。

首次安装需要网络。安装包当前没有商业代码签名，Windows 可能显示“未知发布者”或 SmartScreen 提示；请先核对 Release 页面提供的 SHA-256。

## 系统要求

| 项目 | 要求 |
| --- | --- |
| 系统 | Windows 10 1809 或更高版本、Windows 11，64 位 |
| 权限 | 管理员权限；每次启动可能触发 UAC |
| 网络 | 本机与目标设备处于同一 IPv4 子网和二层广播域 |
| 运行时 | 安装器会在缺失时安装 WebView2 和 Npcap |
| 网络环境 | 无线、有线均可；不同频段或隔离的客户端网络可能互相不可达 |

## 使用方法

1. 从桌面“限速控制台”快捷方式启动并同意 UAC。
2. 程序启动后自动扫描当前局域网。不要选择网关、本机或未经授权的设备。
3. 点击目标设备右侧的“调整”。
4. 选择速率预设或输入自定义速率，再选择上传和下载、仅上传或仅下载。
5. 需要暂缓设备联网时，可设置 10–300 秒的临时断网；到期后程序自动恢复。
6. 点击“恢复这台设备”或顶部“全部恢复”可立即撤销策略。关闭窗口也会进入恢复清理流程。

强制结束进程、断电、蓝屏、休眠唤醒、网卡切换和驱动异常可能阻止自动清理。操作前应确保你能重新启用网卡、重连网络或重启路由器和目标设备。

## 隐私

- 没有账号、云同步、广告或遥测。
- 设备发现、身份线索和流量计数只在本机处理，不上传到项目服务器。
- 桌面页面只获取操作必需的最小字段。
- 启动和故障日志保存在 `%LOCALAPPDATA%\EvilLimiter\app.log`。
- 安装器仅从微软和 Npcap 官方地址下载缺失的运行时。

完整说明见 [PRIVACY.md](PRIVACY.md)。提交 Issue、截图或日志前，请移除 SSID、MAC、主机名、公网地址和其他敏感信息。

## 从源码运行

需要 Python 3.13、管理员权限和 Npcap。

```powershell
python -m pip install -r requirements.txt
python -m evillimiter.evillimiter --native
```

`--native` 打开原生桌面窗口；`--web` 仅保留为浏览器调试模式；不加参数时进入原有终端控制台。

## 构建 Windows 安装包

构建环境需要 Python、PyInstaller 和 Inno Setup 7。

```powershell
python -m pip install -r requirements.txt "pyinstaller==6.22.3"
.\build_windows.ps1
```

输出文件：

- `dist\EvilLimiter.exe`：包含 Python 和依赖的单文件程序。
- `dist\EvilLimiter-1.5.0-Setup.exe`：创建桌面快捷方式的在线安装器。

构建脚本也会输出 SHA-256。仓库的 `.github/workflows/windows-release.yml` 会在推送 `v*` 标签时运行离线测试、构建安装器并创建 GitHub Release。

## 验证

当前版本已执行以下验证：

- 转发器、限速器、IPv6、队列、失败回滚和定时恢复离线测试通过。
- 原生窗口、轻量 API、随机令牌、Host 校验和字段白名单测试通过。
- 安装器编译、静默升级安装、桌面快捷方式、安装文件一致性和原生窗口启动通过。
- 在明确授权的测试设备上完成真实限速与恢复：限速阶段捕获的 147 个帧全部丢弃，释放后 120 个帧恢复转发，恢复邻居信息后目标侧残留上行帧为 0，网关和目标设备均可继续 Ping。

脱敏后的测试数据见 [tests/live_limit_result.json](tests/live_limit_result.json)。

## 已知限制

- 限速位于用户态转发和排队层，实际吞吐会受网卡、Wi-Fi、驱动、电源管理、IPv6 邻居学习和并发流量影响；不保证所有协议和软件都达到精确数值。
- 尚未覆盖所有 Windows 网卡、USB 网卡、虚拟机、移动热点、企业 802.1X、客户端隔离、组播和加密管理流量。
- 自动恢复不是断电或强制终止情况下的安全保证。
- 安装器在线处理缺失运行时；完全离线场景需要另行提供合法的 Npcap OEM 再分发安装包。
- Release 当前没有 Authenticode 商业签名。

## 第三方组件与许可

本项目源代码沿用原项目的 MIT 许可证，见 [LICENSE](LICENSE)。可执行文件包含 Scapy GPL-2.0 等第三方组件；完整说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 和 [licenses/SCAPY-GPL-2.0.txt](licenses/SCAPY-GPL-2.0.txt)。

安装和使用前必须阅读 [LICENSE-EULA.txt](LICENSE-EULA.txt) 与 [DISCLAIMER.md](DISCLAIMER.md)。安全问题请按 [SECURITY.md](SECURITY.md) 私下报告。
