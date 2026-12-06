# NodeScope

[简体中文](README.md) · [Agent Guide](AGENTS.md) · [Behavior](docs/behavior.md) · [Attribution](THIRD_PARTY_NOTICES.md)

**Hand the repo to an AI agent · double-click `启动可视化面板.cmd` (`start-ui.cmd`) · or download the standalone `NodeScope-Windows-x64.zip` from GitHub Releases.**

NodeScope separates **🟢 Daily Usability Mode** (lenient grading so typical shared/datacenter airport nodes do not all turn red) from the dedicated **🟣 Claude Strict Screening Tab** (standalone candidate IP preflight, `/24` neighbor contamination batch checks, `ipapi.is`, RDAP legacy-block detection, cross-DB timezone drift, and 5-site verification links). Derived from [tombcato/clash-ip-checker](https://github.com/tombcato/clash-ip-checker).

## Quick Start

1. **Zero-install Windows Release**: Download `NodeScope-Windows-x64.zip` from **GitHub Releases** (built via `.github/workflows/release.yml` with bundled Python runtime and official `mihomo.exe`), extract, double-click **`NodeScope.exe`**, and paste any subscription URL (`ss`/`vmess`/`vless`/`trojan`/`hy2`/`tuic`/`socks5`/Clash YAML) or candidate IP.
2. **From source (Python 3.10+)**:
   - Visual panel: double-click **`start-ui.cmd`** (`启动可视化面板.cmd`).
   - Active Clash Verge terminal check: double-click **`start.cmd`** (`一键检测当前订阅.cmd`).
3. **AI-agent workflow (`AGENTS.md`)**:
   ```powershell
   .\start.cmd --ip 8.8.8.8 --json exports/ip_preflight.json
   $env:NODESCOPE_SUB_URL = "https://example.com/subscribe?token=..."
   .\start.cmd --ai --mode both --json exports/ai_report.json
   ```

## Privacy and Development

Exported YAML contains proxy credentials; do not share it. Configuration, `.env`, exports, history, logs and environments are gitignored.

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python scripts/check_release.py
```

## License

AGPL-3.0 combined work; original GPL-3.0 portions retain their license in [LICENSES/GPL-3.0.txt](LICENSES/GPL-3.0.txt). See [LICENSE](LICENSE) and [notices](THIRD_PARTY_NOTICES.md).
