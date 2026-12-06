# CLAUDE.md

See [`AGENTS.md`](AGENTS.md) for non-interactive AI workflows (candidate IP preflight, subscription URL isolated check, active Clash Verge check) and privacy boundaries.

Quick entrypoints:
- Candidate static IP for Claude: `.\start.cmd --ip <IPv4> --json exports/ip_preflight.json`
- Subscription URL (isolated Mihomo): `$env:NODESCOPE_SUB_URL="<URL>"; .\start.cmd --ai --mode both --json exports/ai_report.json`
- Visual panel (source): double-click `启动可视化面板.cmd` (`start-ui.cmd`)
