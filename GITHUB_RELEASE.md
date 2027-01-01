# GitHub 发布配置

本文件记录仓库公开时使用的发布配置和检查项，供维护者参考。

## 仓库信息

- 仓库名：`arpxs`
- 完整仓库：`WRLAS/arpxs`
- 可见性：Public
- 简介：`Windows native desktop bandwidth limiter for authorized LANs with minimal UI, installer, restore safeguards and clear risk disclosure.`
- Topics：`windows`、`winforms`、`webview2`、`python`、`network`、`bandwidth-control`、`lan`、`desktop-app`、`pyinstaller`、`inno-setup`
- 默认分支：`main`
- 仓库主页：启用 Issues，保留 Discussions 可选；Security 中启用 Private vulnerability reporting。

## 发布标签

- 标签：`v1.5.0-win.1`
- Release 标题：`限速控制台 1.5.0 — Windows Native`
- Release 正文模板：[.github/release-body.md](.github/release-body.md)
- 预发布：否

## Release 资产

1. `EvilLimiter-1.5.0-Setup.exe`
2. `SHA256SUMS.txt`
3. `LICENSE-EULA.txt`

不要额外上传真实的 `app.log`、原始实网日志、Npcap OEM 文件、代码签名证书、访问令牌或未脱敏截图。

本地可生成只包含仓库跟踪文件的源码压缩包 `dist\EvilLimiter-1.5.0-source.zip`；GitHub 标签页面也会自动提供官方源码归档。

## 自动构建

`.github/workflows/windows-release.yml` 在以下情况运行：

- 手动执行 `workflow_dispatch`：测试并构建，上传 Actions artifact，不创建 Release。
- 推送匹配 `v*` 的标签：执行同样测试和构建，并使用仓库内置 `GITHUB_TOKEN` 创建或更新 Release。

工作流权限只需要 `contents: write`。不需要把个人 GitHub Token 写入仓库 Secrets。

## 发布顺序

1. 使用 GitHub CLI 登录并创建公开仓库 `WRLAS/arpxs`（默认分支 `main`）。
2. 推送 `main` 分支源码；`build/`、`dist/`、缓存、日志与本地虚拟环境由 `.gitignore` 排除。
3. 核对 README 中的截图以及 [DISCLAIMER.md](DISCLAIMER.md)、[LICENSE-EULA.txt](LICENSE-EULA.txt)、[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)、[PRIVACY.md](PRIVACY.md)。
4. 创建 `v1.5.0-win.1` 标签与 Release，上传安装包、`SHA256SUMS.txt` 和 `LICENSE-EULA.txt`；推送 `v*` 标签也会触发工作流自动构建并刷新 Release 资产。
5. 核对 Release 的安装包、`SHA256SUMS.txt`、许可协议和正文。
6. 用另一台干净的 Windows 10/11 虚拟机验证 WebView2、Npcap、快捷方式和卸载，再把 Release 标记为正式版本。
