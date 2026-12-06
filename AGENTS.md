# NodeScope Agent Instructions

Use this guide when a user hands you this repository to inspect a proxy subscription URL, a candidate static residential IP for Claude, or their local Clash Verge subscription.

## Choose Your Branch

1. **User provides a candidate static IP (e.g. for Claude Pro/Max/Desktop/Code)**:
   - Run standalone preflight (no proxy or Clash required):
     ```powershell
     .\start.cmd --ip <IPv4> --json exports/ip_preflight.json
     ```
     Or zero-Python PowerShell on Windows:
     ```powershell
     powershell -NoProfile -ExecutionPolicy Bypass -File scripts/claude_ip_preflight.ps1 -IP <IPv4> -Json
     ```
   - Optional local blocklist CIDRs: append `--block-cidr <CIDR>` (never hardcode user CIDRs into tracked files).
   - **Done when**: you report the verdict (`初筛通过` / `需人工复核` / `一票否决`), `/24` neighbor contamination ratio, cross-DB timezone comparison, RDAP ownership/legacy warning, and the 5 direct verification links (`ipinfo.io`, `Scamalytics`, `IP2Location`, `IPPure`, `Net.Coffee Claude`).

2. **User provides a subscription URL (Clash YAML or V2Ray Base64 / share links)**:
   - Pass the URL via environment variable `NODESCOPE_SUB_URL` (keeps secret tokens out of shell history):
     ```powershell
     $env:NODESCOPE_SUB_URL = "<SUBSCRIPTION_URL>"
     .\start.cmd --ai --mode both --json exports/ai_report.json
     ```
     Optional flags: `--mode daily` (fast lenient everyday check), `--mode claude` (strict Claude residential screening), `--region 新加坡`, `--unlock`.
   - Runs in an isolated loopback-only (`tun.enable: false`) Mihomo child process without touching the user's active Clash Verge profile.
   - **Done when**: you summarize **日常可用（宽松标准）** separately from **Claude 严选（防封红线）** so shared datacenter/airport nodes are graded fairly for daily use while Claude candidates strictly enforce residential ISP, `/24` neighbor cleanliness, timezone consistency, and supported regions.

3. **User asks to check their active Clash Verge subscription (non-interactive)**:
   - Run:
     ```powershell
     .\start.cmd --current --mode both --json exports/current_report.json
     ```
   - **Done when**: daily top nodes and Claude screening summary are both reported without interactive prompts or GUI popups.

4. **User wants to open the visual panel themselves**:
   - From source / ZIP checkout: double-click **`启动可视化面板.cmd`** (`start-ui.cmd`).
   - Without Python installed on Windows: download **`NodeScope-Windows-x64.zip`** from GitHub Releases and double-click `NodeScope.exe`.

## Privacy and Output Rules

- Redact subscription URLs in replies (`https://host/***`); omit tokens, query strings, proxy passwords, UUIDs, and `exports/*.yaml` raw contents.
- Distinguish **日常可用标准** (`日常顺畅` / `日常可用` / `节点异常`, lenient for airport datacenter nodes) from **Claude 严选标准** (`初筛通过` / `需人工复核` / `一票否决`, strict residential anti-ban gate).
- Read [`docs/behavior.md`](docs/behavior.md) only when explaining detailed scoring formulas, DNSBL coverage rules, or release/privacy boundaries.
