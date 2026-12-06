# NodeScope · 节点透镜

[English](README_EN.md) · [AI 使用指南](AGENTS.md) · [检测口径](docs/behavior.md) · [来源](docs/references.md) · [贡献](CONTRIBUTING.md)

[![Tests](https://github.com/tasuma-qwq/nodescope/actions/workflows/tests.yml/badge.svg)](https://github.com/tasuma-qwq/nodescope/actions/workflows/tests.yml)

**把链接丢给 AI 自动测 · 或双击打开面板粘贴订阅链接即测。**

内置**「🟢 日常可用测试（宽松标准，普通机场节点不再满屏爆红）」**与**「🟣 Claude 严选专栏（单 IP 初筛 + 同 `/24` 邻居连坐 + RDAP + 跨库时区 + 五站终审）」**双栏体系。所有配置、凭据与历史仅保存在本机。

基于 [tombcato/clash-ip-checker](https://github.com/tombcato/clash-ip-checker) 的衍生项目，保留上游署名与许可。

## 三种最短使用方式

### 1. 普通用户开箱即用（免配环境，粘贴订阅链接即测）

- **没装 Python / 没装 Clash 的小白用户**：直接前往仓库右侧 **Releases** 下载 **`NodeScope-Windows-x64.zip`**（由 GitHub Actions 自动打包，内置 Python 运行时与官方 `mihomo.exe` 内核），解压后双击 **`NodeScope.exe`** 即可弹出面板，粘贴订阅链接一键检测。
- **本机已装 Python 3.10+ 的用户**：下载源码 ZIP 或 `git clone` 后，直接双击根目录 **`启动可视化面板.cmd`**（英文入口 `start-ui.cmd`）：
  - 首次自动建立 `.venv` 并安装轻量依赖（默认源较慢时自动切换清华镜像），自动以独立桌面窗口打开面板；
  - 顶部直接粘贴任意订阅链接（支持 Clash YAML 与 Base64 / `ss` / `vmess` / `vless` / `trojan` / `hy2` / `tuic` / `socks5`），默认在**隔离态临时内核**中并发检测，**不中断本机正在使用的代理或 TUN**。

### 2. 直接丢给 AI（Claude Code / Codex / Cursor 等）

把仓库目录或链接发给 AI，附上订阅链接或候选 IP 即可。根目录内置 [AGENTS.md](AGENTS.md) 与 [CLAUDE.md](CLAUDE.md)，AI 会自动运行非交互式命令并输出脱敏报告：

```powershell
# 免代理直接初筛候选静态家宽 IP（Claude 严选 9 项红线）
.\start.cmd --ip 8.8.8.8 --json exports/ip_preflight.json

# 传入订阅链接，隔离内核同时输出「日常可用」与「Claude 严选」双栏报告
$env:NODESCOPE_SUB_URL = "https://example.com/subscribe?token=..."
.\start.cmd --ai --mode both --json exports/ai_report.json

# 零 Python 依赖的 Windows PowerShell 单 IP 初筛脚本
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/claude_ip_preflight.ps1 -IP 8.8.8.8
```

### 3. 本机 Clash Verge 一键命令行检测

打开 Clash Verge Rev 选中要测的订阅，双击根目录 **`一键检测当前订阅.cmd`**（同 `start.cmd`），无需打开网页即可完成检测并生成带数字标注的本地同步订阅（固定更新地址 `127.0.0.1:57520`）。也支持按地区快速找节点：

```powershell
.\start.cmd --find 新加坡
.\start.cmd --find SG --top 5 --refresh
```

## 为什么要分「日常测试」和「Claude 严选」两栏？

- **🟢 日常可用测试（默认）**：普通机场天然以机房 IP、广播 IP、多人共享为主。只要节点连通、未命中 DNSBL 黑名单、非 Tor 且污染度 `<= 85%`，日常栏即评为 `🟢 日常顺畅`（`<= 65%`）或 `🟡 日常可用`（`65%~85%`），彻底解决以往“机场节点全部爆红”的误报焦虑。
- **🟣 Claude 严选专栏**：专门针对 Claude 账号注册与长期防封，提供**单颗候选静态 IP 免代理初筛框**及**订阅节点深度复核**，严格核验：
  1. `ipinfo.io`（`Anycast=false` / `Privacy=false` / `AS Type=ISP`）
  2. `ip-api.com` 目标及 **同 `/24` + 相邻 `/24` 邻居连坐抽检**（防商业代理池整段连坐）
  3. `ipapi.is`（`proxy/vpn/datacenter/tor/abuser` 与 ASN/Company 类型）
  4. **RDAP 底层网段归属**（识别 `1990s/LEGACY` 遗留段套壳广播）
  5. **跨库时区一致性**（跨 2 小时及以上分裂直接一票否决）
  6. 五站公开证据（Scamalytics `< 15`、IP2Location、IPPure 原生住宅 `< 25%`、Net.Coffee 信任分）+ Claude 支持地区核验（拦截 `CN/HK/MO/RU` 等），并附 5 站人工终审直达链接。

> 注意：IP 质量、页面可达和地区码不等于账号资格或真实模型可用性，详见 [检测口径](docs/behavior.md) 与 [来源接入口径](docs/tutorial-quality-sources.md)。

## 数据隐私与开发验证

运行时密钥、订阅链接与节点密码仅保留在本机，`exports/`、`history/`、`config.yaml`、`.env` 已在 Git 忽略（切勿公开分享 `exports/` 中含真实凭据的 YAML）。

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python scripts/check_release.py
```

自动发布免装版：推送 `v*` 标签（如 `git tag v0.2.0 && git push origin v0.2.0`）或在 GitHub Actions 点击 **Build Windows Portable Exe → Run workflow**，即可自动构建并发布 `NodeScope-Windows-x64.zip`。

## 来源与许可

直接基础为 `tombcato/clash-ip-checker`（GPL-3.0），已有探针参考 `lmc999/RegionRestrictionCheck` 和 `xykt/IPQuality`（AGPL-3.0）。组合分发采用 **AGPL-3.0**，原 GPL 部分许可保留在 [LICENSES/GPL-3.0.txt](LICENSES/GPL-3.0.txt)。见 [LICENSE](LICENSE) 与 [第三方说明](THIRD_PARTY_NOTICES.md)。
