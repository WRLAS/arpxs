# Evil Limiter 1.5.0 — Windows 移植版（精简重构 · 具体型号识别版）

原版 Evil Limiter 只能在 Linux 上运行（依赖 `tc`、`iptables`、`sysctl`、`netifaces`、`curses`）。
本目录是在原版 1.5.0 源码基础上的 **Windows 10/11 原生可运行版本**：内核数据面（ARP/NDP 欺骗 + 流量整形）改为纯用户态实现，界面、帮助、提示、表格全部汉化为中文。

> 免责提示：仅限已授权网络使用；在适用法律允许的最大范围内，安装、使用本软件或使用本项目源代码所产生的一切后果由使用者自行承担，与本项目无关。详见 [DISCLAIMER.md](DISCLAIMER.md) 与 [LICENSE-EULA.txt](LICENSE-EULA.txt)。

本轮重构做了三件事：

1. **精简合并**：原版 18 个 Python 文件合并为 **6 个模块**（`console / net / hosts / core / menu / evillimiter`），删除空的子包层级，导入关系一目了然；
2. **具体型号识别**：扫描时主动探测每台设备的真实型号（UPnP/SSDP、mDNS、Web 页面标题、SSH banner、TLS 证书、OUI 厂商），设备表和操作面板直接显示型号而不是笼统的“手机/平板”；
3. **交互与防御性**：仍然是“只输序号”的菜单，但输入校验、异常隔离、资源清理、扫描缓存全部加固，任何探测/网络失败都不会让程序崩溃。

## 一、运行要求

| 项目 | 要求 |
| --- | --- |
| 系统 | Windows 10 / 11（64 位） |
| Python | 3.9 及以上（本机 3.13.15 实测通过），需在 PATH 中 |
| 权限 | **管理员**（`evillimiter.bat` 会自动弹出 UAC 提权） |
| 抓包驱动 | **Npcap**（scapy 在 Windows 上收发以太网帧必需） |
| 网络 | 与目标设备处于**同一 IPv4 子网 / 同一 Wi-Fi 广播域** |

## 二、快速开始

### 安装版（原生桌面窗口）

1. 运行 `dist\EvilLimiter-1.5.0-Setup.exe`。安装完成后，桌面和开始菜单会出现“限速控制台”快捷方式。
2. 双击快捷方式并同意 UAC。程序会打开原生 WebView2 窗口，不再调用外部浏览器。
3. 选择设备后，可设置上传/下载限速、临时断网、持续阻断或恢复。窗口关闭时自动恢复本次管理的网络策略。
4. 界面只接收设备序号、简称、IP、状态、速率和方向，不向窗口传入 MAC、厂商、主机名来源或流量原始数据。内部接口只监听 `127.0.0.1`，并要求每次启动生成的随机令牌。

安装器采用单文件在线安装模式：缺少 Microsoft Edge WebView2 Runtime 时自动下载官方引导程序、校验固定 SHA-256 并静默安装；缺少 Npcap 时下载官方安装包、校验固定 SHA-256，然后打开官方安装界面。首次安装需要网络；不会把 Npcap 免费版直接打包再分发。源码调试仍可使用管理员终端运行 `python -m evillimiter.evillimiter --native`；`--web` 保留为浏览器调试模式。

### 源码控制台

1. **一次性安装**：双击 `install_windows.bat`（pip 依赖 + Npcap）。
2. **启动程序**：双击 `evillimiter.bat`（自动请求管理员权限并进入交互式控制台）；也可在管理员终端运行 `python -m evillimiter.evillimiter`。
3. **只用输入序号操作**（启动后自动扫描并识别设备型号）：

```
══════════════════════════════════════════════════════════════════════
 Evil Limiter v1.5.0 ｜ 网卡 WLAN
 本机 192.168.1.20 ｜ 网关 192.168.1.1 ｜ 子网掩码 255.255.255.0
 链路 无线 Wi-Fi / 5GHz / 802.11ax / 2402 Mbps / SSID Example-WiFi
──────────────────────────────────────────────────────────────────────
  序号  IP 地址         设备型号                                    MAC 地址          状态
  ----  --------------  ------------------------------------------  ----------------  --------
     1  192.168.1.1 [网关]  Huawei（华为） 光猫/光网络设备（未公开型号）  04:ca:ed:...      未限制
     2  192.168.1.20 [本机]  EXAMPLE-PC（电脑）                     02:00:00:...      未限制
     3  192.168.1.50      手机/平板（随机 MAC，推测）                02:00:00:...      未限制
──────────────────────────────────────────────────────────────────────
  4  重新扫描局域网
  5  解除全部限速并恢复网络（等同按 Ctrl+C）
  6  使用说明
  0  退出程序（自动恢复所有设备的网络）
请输入序号:
```

在主界面输入 **设备序号** 进入该设备的操作面板（同样只输序号）：

```
  设备型号：Huawei（华为） 光猫/光网络设备（未公开型号）（来源：TLS/Web/厂商库）
  主机名：-
  身份推测：光猫/光网络设备
  MAC 地址：02:00:00:00:00:01
  厂商：Huawei（华为）
  IPv6：fe80::...
  开放服务：HTTP:80, HTTPS:443
  当前状态：未限制

  1  一键限速 512kbit（上传 + 下载，常用默认）
  2  一键限速 1mbit（上传 + 下载）
  3  极限限速 5bit（几乎断网，用于验证限速生效）
  4  自定义限速速率…（上传 + 下载；支持 100、500kbit、1mbit、5bit、1.5mbit）
  5  持续断网（上传 + 下载全部禁止，需手动恢复）
  6  解除该设备限速/阻断（恢复正常上网）
  7  仅限制上传 512kbit
  8  仅限制下载 512kbit
  9  实时监控该设备带宽（按 Ctrl+C 返回）
 10  限时断网（10-300 秒，默认 60 秒，到期自动恢复）
  0  返回主菜单
```

**快捷键**：任意时刻按 **Ctrl+C** → 立即解除全部限速/阻断并恢复网络（不退出，可继续操作）；**连续按两次 Ctrl+C** 退出。主界面序号 `0` 也可退出。在主界面，动作序号随设备数量顺延：设备 1~N，`N+1` 重新扫描、`N+2` 解除全部限速、`N+3` 使用说明、`0` 退出。

4. **旧命令仍兼容**（非数字输入交给原命令解析器）：`scan / hosts / limit 0 200kbit / block 0 / disconnect 0 --seconds 60 / free 0 / monitor / analyze / watch / stats / help / ? / quit`。
5. **命令行参数**：`-i` 指定网卡（友好名 `WLAN`、GUID、NPF 路径或描述关键词）、`-g` 网关 IP、`-m` 网关 MAC、`-n` 子网掩码、`-f`、`--list-interfaces`、`--colorless`。

### 设备型号 / 主机名 / 厂商识别（`evillimiter/hosts.py`）

每次扫描后并行补全每台设备的信息；设备表显示 **设备型号** 一列，操作面板显示完整详情（含来源）：

| 信息 | 探测来源 | 说明 |
| --- | --- | --- |
| **具体型号** | ① UPnP/SSDP：向 `239.255.255.250:1900` 发 M-SEARCH 并抓取设备描述 XML（friendlyName / manufacturer / modelName / modelNumber / deviceType） | 路由器、智能电视、音箱、打印机最常公开型号 |
| | ② mDNS：查询 `_device-info / _airplay / _raop / _googlecast / _amzn-wplay / _hap / _ipp / _printer / _http / _workstation / _smb / _androidtvremote2 / _viziocast` 的 TXT 记录 | 苹果设备（`model=iPhone15,2` 等）、Chromecast、AirPlay 音箱、打印机 |
| | ③ HTTP：读取 80/8080/443 的 `<title>`（过滤“登录/首页/管理”等通用词）与 `Server` 头 | 路由器/摄像头管理页标题常直接带型号 |
| | ④ SSH：22 端口 banner | OpenWrt / Ubuntu / Raspberry Pi 等 Linux 设备转为系统描述 |
| | ⑤ TLS 证书：443 端口证书可读字符串 | 识别厂商与产品线（如华为光网络 → 光猫/光网络设备、群晖 → NAS、海康/大华 → 摄像头） |
| | ⑥ Web 页面特征 | 无标题页面识别“登录框/光功率/线路协议”等特征给出类型提示 |
| 主机名 | 反向 DNS、NetBIOS NBSTAT、UPnP friendlyName、mDNS 实例名 | 过滤 `bogon`、`localhost` 等占位名 |
| 厂商 | 内置常见 OUI 表（含华为 04:CA:ED / EC:55:1C 等）；随机 MAC 另行标注 | 随机 MAC 无法查 OUI，但接受 TLS 证书里的厂商 |
| 身份推测 | 主机名 + 厂商 + MAC 特征 + 探测服务 | 手机/平板、电脑、路由器/网络设备、光猫、打印机、NAS、电视盒子等 |

**显示优先级**（`Host.display_model()`）：探测到的具体型号 → 主机名（附类型）→ 厂商 + 类型（标“未公开型号”）→ 厂商设备 → 随机 MAC 推测。没有线索时不会编造型号，而是如实标“未公开型号”，面板同时给出“来源”。

身份信息带 **同会话缓存**（按 MAC 缓存 1800 秒）：重新扫描时同一设备直接复用已探测结果，不再重复发包。

**示例扫描结果（已脱敏）**：

| IP | MAC | 显示设备型号 |
| --- | --- | --- |
| 192.168.1.1 [网关] | 02:00:00:00:00:01 | Example Gateway |
| 192.168.1.2 | 04:ca:ed:00:00:04 | Huawei（华为） 光猫/光网络设备（未公开型号） |
| 192.168.1.20 [本机] | 02:00:00:00:00:02 | EXAMPLE-PC（电脑） |
| 192.168.1.50 | 02:00:00:00:00:03 | 手机/平板（随机 MAC，推测） |

### 防御性设计

- **输入校验**：空输入忽略并重绘；非法序号提示有效范围；自定义速率非法时给出中文原因并重新询问；`--range` 非法范围拦截；旧命令参数不足给出中文提示。
- **异常隔离**：扫描、欺骗、限速、阻断、解除、监控、每个型号探测函数都单独 `try/except`，失败只提示或静默忽略；单台设备恢复失败不影响其他设备。
- **探测安全**：SSDP/mDNS 只接受目标 IP 的响应；DNS 名称解析带指针循环防护与长度上限；XML 解析失败退化为正则；HTTP 响应限制 8KB / UPnP XML 32KB；所有 socket 在 `finally` 中关闭；Windows 上 UDP `WSAECONNRESET` 不会中断监听。
- **幂等清理**：解除限速 / Ctrl+C / 退出都会逐个设备恢复 ARP/NDP 并清理 limiter 残留策略，停掉欺骗与监控线程；退出后重复调用无害。
- **扫描安全**：重扫前先恢复旧设备网络；扫描中 Ctrl+C 安全收尾；面板检查设备是否仍在列表中，旧面板自动退出。
- **限时断网恢复路径**：设备面板序号 `10` 或 `disconnect <ID> --seconds <10-300>` 会启动独立恢复线程，到期即解除策略和 ARP/NDP 欺骗，不依赖菜单是否仍在处理输入；恢复失败会自动重试。手动 `free`、单次 Ctrl+C、重新扫描、退出和主机重连都会取消、执行或迁移对应倒计时。
- **误操作保护**：本机和局域网网关禁止限速或阻断；限时断网最长 300 秒。程序异常从主循环退出时，入口的 `finally` 仍会调用清理流程。

## 三、Windows 适配说明

| 原版（Linux） | Windows 版实现（`net.py` / `core.py`） |
| --- | --- |
| `os.geteuid() == 0` | `ctypes.windll.shell32.IsUserAnAdmin()` |
| `netifaces` 解析网卡 | scappy Windows 接口表 + 路由表解析 |
| `tc htb` + `iptables` 限速 | 用户态转发器 `WindowsForwarder` + 每方向漏桶 `_Shaper` |
| `Limiter`（tc/iptables） | `WindowsLimiter` 接口一致（limit/block/unlimit/replace），Linux 仍走 `TcLimiter` |
| `curses` monitor | ANSI 清屏 + 表格刷新 |
| `sudo/which/clear` | Windows 不加 sudo，`shutil.which`，ANSI 清屏 |
| `globals.py` 导入即找 tc/iptables | 仅 Linux 定位 |
| `sr1(ARP(...))` 兼容问题 | 统一 `srp1(Ether(...)/ARP(...))` |
| 75 线程每主机一个抓包句柄 | 单抓包句柄批量 ARP + 统一收集应答，反向解析并行化 |

### Windows 数据面

1. **ARP + IPv6 NDP 欺骗**：每秒重发；主动应答目标的 ARP/NS 请求；真实网关 RA/NA 到来时立即重新投毒；退出/`free` 时发送正确 ARP/NA 恢复映射。
2. **抓包转发**（Npcap，`ip or ip6`）：上行改写源 MAC 重注入网关，下行改写目的 MAC 重注入主机；IPv4 按 IP、IPv6 按 MAC+学习地址匹配；IPv4/IPv6 共用同一漏桶。
3. **整形策略**：`pass` 直接转发、`limit` 漏桶虚拟时钟排队（超 max_delay / max_queue_bytes 丢弃）、`block` 全丢。极低速率（如 5 bit/s）下每帧发送时间远超延迟上限，全部丢弃，等价真实带宽 ≤ 5 bit/s。
4. **统计**：`stats` 查看已捕获/IPv4/IPv6/上行·下行捕获·转发·丢弃/整形排队/错误。

### 多网卡与多频段支持（2.4 / 5 / 6 GHz Wi-Fi、有线）

- `-i` 支持友好名、描述关键词、GUID、NPF 路径；`--list-interfaces` 列出全部适配器并标注 `[默认]`、类型（有线/无线/虚拟/回环）、Wi-Fi 频段/协议/速率/SSID，过滤/标注虚拟网卡。
- 虚拟/回环/未连接网卡启动时中文报错拦截。
- 解析中英文 `netsh wlan show interfaces`，识别 2.4/5/6 GHz、802.11 协议、连接速率、SSID。
- 按链路自适应整形参数（`net.forwarder_tuning`）：

  | 链路 | max_delay | burst_time | max_queue_bytes |
  | --- | --- | --- | --- |
  | 有线以太网 | 0.8 s | 20 ms | 512 KB |
  | Wi-Fi 2.4 GHz | 1.5 s | 50 ms | 256 KB |
  | Wi-Fi 5 GHz | 1.0 s | 30 ms | 1 MB |
  | Wi-Fi 6 GHz | 1.0 s | 30 ms | 1 MB |
  | 未知/虚拟 | 1.0 s | 30 ms | 512 KB |

- Npcap 在 Wi-Fi 上统一提供以太网仿真帧，2.4/5/6 GHz 共用同一套转发/欺骗代码路径；多网卡默认取默认路由网卡。

## 四、目录结构（精简后）

```
evillimiter-1.5.0-windows/
├─ evillimiter.bat              Windows 启动器（UTF-8 无 BOM，调用 launcher.ps1）
├─ launcher.ps1                 UAC 提权、定位 Python、启动中文控制台
├─ install_windows.bat          一次性安装：pip 依赖 + Npcap
├─ requirements.txt             依赖清单（不含 netifaces）
├─ README-Windows.md            本文件
├─ tests/
│   ├─ test_forwarder_offline.py   转发/限速/封禁/解封 + IPv6 + 5bit 离线自测
│   ├─ test_menu_offline.py        旧命令全流程离线集成测试
│   ├─ test_interactive_offline.py 序号交互 + 型号识别离线测试
│   ├─ test_reliability_offline.py 并发/队列/恢复/策略/监控回归测试（unittest）
│   ├─ live_limit_test.py          真实局域网实测脚本
│   └─ live_limit_result.json      已脱敏的限速 5bit 实测记录
├─ setup.py
└─ evillimiter/
   ├─ __init__.py         版本号与描述
   ├─ console.py          IO 输出/输入、清屏、主横幅、BarChart、全局常量、子进程/查找二进制
   ├─ net.py              网卡/网关/掩码/MAC 解析、权限与 Npcap 检查、接口枚举与匹配、Wi-Fi 频段识别、转发器调参、EUI-64、单位换算
   ├─ hosts.py            Host 模型、设备显示逻辑、OUI/随机 MAC、rDNS/NetBIOS、具体型号探测（UPnP/mDNS/HTTP/SSH/TLS）、扫描器与缓存
   ├─ core.py             WindowsForwarder、_Shaper、WindowsLimiter/TcLimiter/Limiter、ARPSpoofer（ARP+NDP）、BandwidthMonitor、HostWatcher
   ├─ menu.py             序号主界面、设备面板、旧命令解析器、速率解析
   └─ evillimiter.py      程序入口：参数、管理员/Npcap 检查、--list-interfaces、启动菜单
```

原 `common/`、`console/`、`menus/`、`networking/` 子目录已全部合并删除；对外的旧导入路径不再保留（测试已同步更新）。

## 五、验证情况（Windows 11 + WLAN 5GHz/802.11ax + Python 3.13.15 + Npcap 1.90）

- **离线测试全部通过**（本轮重构后重跑）：
  - `python tests\test_forwarder_offline.py`：IPv4/IPv6 改写与透传、封禁、800 kbit 限速 ≈ 837 kbit/s、5 bit/s 全部丢弃、解封、重连迁移 → `ALL TESTS PASSED`。
  - `python tests\test_menu_offline.py`：旧命令全流程 → `ALL MENU TESTS PASSED`。
  - `python tests\test_interactive_offline.py`：序号主界面/设备面板 1~10 项、自定义速率校验、Ctrl+C 两条路径、退出恢复；以及速率解析、OUI/随机 MAC、EUI-64、NBSTAT、UPnP XML、mDNS 报文解析与 TXT、HTTP/SSH/TLS 线索、deep_identify 合成、display_model 优先级 → `ALL INTERACTIVE TESTS PASSED`。
- **真实扫描**（本轮重构 + 型号探测后实测，约 7 秒扫完 5 台设备）：网关与 192.168.1.2 识别为 `Huawei（华为） 光猫/光网络设备（未公开型号）`（OUI + TLS 证书 `Huawei Optical Home Network` 双重佐证），本机识别为 `EXAMPLE-PC（电脑）`，随机 MAC 手机如实显示 `手机/平板（随机 MAC，推测）`。两台华为光猫的管理页 `<title>` 为空且未开放 UPnP/mDNS，因此没有可公开的具体型号，程序如实标注而不是猜测。
- **第二轮深度重构后的离线回归**（2026-12-31）：
  - `python -m unittest tests.test_reliability_offline -v`：32 项全部通过，覆盖方向策略切换、重连回调迁移策略与排队帧、解除限速队列冲刷、阻断/停止丢包计数、监控去重与 IPv6/辅助 IPv4 地址、恢复帧先于关套接字及失败上报、线程及时停止、探测并发、大网段截断、重复主机拦截、TcLimiter 命令状态、双击 Ctrl+C 全量清理。
  - 限时断网加固后的离线回归（2027-01-01）：`python -m unittest tests.test_reliability_offline -v` 共 38 项全部通过，新增覆盖本机/网关拒绝、独立线程到期恢复、手动解除取消倒计时、失败时保留自动重试、应用策略半途失败回滚；另外三组离线全流程测试也全部通过。
  - 离线微基准（原版备份对比重构版）：250 主机下 4000 包带宽统计 987.2 ms → 605.8 ms；空载调度 0.6 s 进程 CPU 15.6 ms → 0 ms；5 个各 100 ms 的识别探测 501.3 ms → 102.0 ms；3000 帧透传 438.3 ms → 447.6 ms（同量级，无明显回归）。数值为单机单次离线测量，不是实网吞吐承诺。
- **真实限速实测**（必须显式传入已授权目标：`tests/live_limit_test.py --target <authorized-device-ip> --rate 5bit`；已脱敏结果见 `tests/live_limit_result.json`）：
  - 基线不限速：捕获 501 帧全部转发（IPv4 63 / IPv6 438；上行 425 / 下行 76）；
  - `limit 5bit` 后：捕获 403 帧全部丢弃、转发 0；
  - `free` 后：310 帧全部恢复转发；
  - 停止欺骗恢复 ARP/NA 后目标流量不再经过本机，网络恢复正常。
- 多网卡/多频段：`--list-interfaces` 正确列出 11 个适配器并分类；2.4/5/6 GHz 中文/英文 netsh 输出解析测试通过。

## 六、界面汉化说明

| 位置 | 汉化后的内容 |
| --- | --- |
| 启动横幅 | 中文标题与提示 |
| `-h` | 选项说明全部中文（网卡、网关 IP、网关 MAC、子网掩码、列出网卡、关闭彩色等） |
| `--list-interfaces` | 中文表头：类型（有线/无线/虚拟/回环）、MAC、IPv4、Wi-Fi 频段/协议/速率/SSID |
| 交互提示符 | `请输入序号: `；主界面顶部提示直接输序号、Ctrl+C 一键解除 |
| 序号主界面 | 设备表（序号 / IP 地址（含 [网关]/[本机]）/ 设备型号 / MAC 地址 / 状态）+ 动作序号 |
| 设备操作面板 | 设备型号（来源）/ 主机名 / 身份推测 / MAC / 厂商 / IPv6 / 开放服务 / 当前状态 + 1~9 操作项 |
| `help` / `?` | 顶部【只用输入序号】【快捷键】说明 + 中文分节旧命令说明 |
| 表格 | 主机列表、带宽监控、转发器统计、当前限速策略、重连监控列表、上传/下载流量图 |
| 错误提示 | 未知命令、缺少参数、IP 范围无效、序号无效、速率无效（附示例）等 |

## 七、注意事项与限制

- 支持 **IPv4 + IPv6**（ARP + NDP 欺骗），共用限速桶；IPv6 下行依赖路由器接受伪造 NA，个别路由器不接受时上行仍被严格限速。
- 需要与目标同一子网；路由器开启 **AP 隔离** 时无效（与频段无关）。
- 必须选择物理网卡；虚拟网卡与未连接网卡会被拦截。
- 极低速率（如 `5bit`）下所有帧被丢弃、转发归零，是“真实带宽 ≤ 5 bit/s”的正确表现，可用 `stats` 确认捕获/丢弃在涨、转发为 0。
- 目标启用 ARP 防护 / 静态 ARP 绑定时限速不生效。
- 必须**管理员**运行；未装 Npcap 直接提示退出。
- 双击 `evillimiter.bat` 后原窗口关闭、UAC 点“是”后在新管理员窗口运行；出错时窗口停留并提示按回车退出，不会闪退。
- 正常退出（`0`、`quit`、连续两次 Ctrl+C）自动恢复 ARP/NDP；按一次 Ctrl+C 仅解除限速不退出。
- 限时断网提供进程内自动恢复和失败重试，但无法对进程被强杀、系统蓝屏或突然断电作“绝对安全”保证。这类情况可能留下旧 ARP/NDP 映射，需等待设备/路由器缓存超时，或在目标设备重新连接网络。
- **型号识别是尽力而为**：打开 UPnP 的路由器、苹果/GoogleCast 设备通常能拿到精确型号；Android 手机多用随机 MAC 且不响应 mDNS/UPnP，此时无任何公开线索，程序如实显示“手机/平板（随机 MAC，推测）”或“厂商 + 类型（未公开型号）”，不编造型号。仍可凭 IP / MAC / IPv6 区分设备。
- 仅在自己拥有管理权的局域网内使用。
