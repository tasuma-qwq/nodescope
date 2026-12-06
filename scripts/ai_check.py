"""Non-interactive AI-friendly CLI entrypoint for NodeScope.

Supports three direct workflows without interactive prompts or GUI popups:
  1. Candidate static IP preflight (no proxy required):
     python scripts/ai_check.py --ip 8.8.8.8 [--json exports/ip.json]
  2. Subscription URL inspection (isolated loopback Mihomo, zero disruption):
     python scripts/ai_check.py --url "https://..." --mode both [--json exports/sub.json]
     (or set NODESCOPE_SUB_URL env var to keep secret URLs out of argv)
  3. Active Clash Verge subscription check:
     python scripts/ai_check.py --current --mode both [--json exports/current.json]

Shares core/batch_runner.py with the Web UI so results are 100% identical.
Depends only on stdlib + requirements-cli.txt (never imports fastapi/pydantic).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.console import configure_unicode_output

configure_unicode_output()

from core.batch_runner import (
    enrich_nodes_for_claude,
    load_local_blocked_cidrs,
    run_listener_batches,
)
from core.claude_purity import ClaudePurityChecker
from core.ephemeral_mihomo import EphemeralMihomoRunner, find_mihomo_binary
from core.ip_checker import IPChecker
from core.node_recommendations import name_matches_region, normalize_region, observed_region
from core.privacy import public_data
from core.sub_fetcher import fetch_and_parse_subscription, parse_subscription_payload

DEFAULT_SKIP_KEYWORDS = (
    "剩余", "重置", "到期", "有效期", "官网", "网址", "更新", "公告", "建议",
    "expire", "traffic", "sync", "remain", "official", "网站",
)


def _is_status_node(name: str) -> bool:
    low = str(name or "").lower()
    return any(kw in low for kw in DEFAULT_SKIP_KEYWORDS)


async def run_ip_preflight(ips: List[str], cidrs: List[str]) -> Dict[str, Any]:
    checker = ClaudePurityChecker()
    reports = [await checker.check_standalone_ip(ip, blocked_cidrs=cidrs) for ip in ips]
    return {"kind": "ip_preflight", "results": reports}


async def run_subscription_nodes(
    data: Dict[str, Any],
    *,
    mode: str,
    region_code: Optional[str],
    unlock: bool,
    cidrs: List[str],
    source_label: str,
) -> Dict[str, Any]:
    all_proxies = [p for p in (data.get("proxies") or []) if isinstance(p, dict) and p.get("name")]
    candidates = [p for p in all_proxies if not _is_status_node(p["name"])]
    if not candidates:
        raise RuntimeError("订阅中没有可检测的代理节点")

    targets = candidates
    if region_code:
        targets = [p for p in candidates if name_matches_region(p["name"], region_code)]
        if not targets:
            msg = f"未找到匹配目标地区（{region_code}）的候选节点（0 个匹配）"
            return {
                "kind": "subscription_check",
                "source": source_label,
                "mode": mode,
                "region": region_code,
                "message": msg,
                "total": 0,
                "daily_summary": {"good": 0, "usable": 0, "bad": 0},
                "claude_summary": {"pass": 0, "warn": 0, "veto": 0, "unknown": 0},
                "nodes": [],
            }

    binary = find_mihomo_binary()
    if binary is None:
        raise RuntimeError("未找到本机 mihomo / verge-mihomo 内核，请安装 Clash Verge 或放置 mihomo.exe")

    checker = IPChecker(headless=True)
    target_names = [p["name"] for p in targets]
    config = {
        "fallback": True,
        "enable_multi_source": True,
        "dnsbl_enabled": True,
        "dns_leak_enabled": False,
        "unlock_enabled": unlock,
        "ipv6_enabled": False,
        "blocked_cidrs": cidrs,
    }

    proxy_groups = data.get("proxy-groups") if isinstance(data.get("proxy-groups"), list) else None
    async with EphemeralMihomoRunner(
        all_proxies,
        target_names,
        proxy_groups=proxy_groups,
        binary=binary,
    ) as runner:
        records = await run_listener_batches(
            targets, runner.port_by_name, runner.controller, checker, config
        )
        if mode in {"claude", "both"}:
            await enrich_nodes_for_claude(
                records, port_by_name=runner.port_by_name, blocked_cidrs=cidrs
            )

    region_message = ""
    if region_code:
        checked_before = len(records)
        records = [r for r in records if observed_region(r) == region_code]
        if not records:
            region_message = (
                f"已实测 {checked_before} 个候选节点，但实测出口地区均不匹配 {region_code}（0 个匹配）"
            )

    daily_summary = {
        "good": sum(1 for r in records if r["daily_grade"]["daily_status"] == "good"),
        "usable": sum(1 for r in records if r["daily_grade"]["daily_status"] == "usable"),
        "bad": sum(1 for r in records if r["daily_grade"]["daily_status"] == "bad"),
    }
    claude_summary = {
        "pass": sum(1 for r in records if r["claude_audit"]["verdict"] == "pass"),
        "warn": sum(1 for r in records if r["claude_audit"]["verdict"] == "warn"),
        "veto": sum(1 for r in records if r["claude_audit"]["verdict"] == "veto"),
        "unknown": sum(1 for r in records if r["claude_audit"]["verdict"] == "unknown"),
    }
    out: Dict[str, Any] = {
        "kind": "subscription_check",
        "source": source_label,
        "mode": mode,
        "total": len(records),
        "daily_summary": daily_summary,
        "claude_summary": claude_summary,
        "nodes": public_data(records),
    }
    if region_code:
        out["region"] = region_code
    if region_message:
        out["message"] = region_message
    return out


def format_markdown_report(payload: Dict[str, Any]) -> str:
    lines: List[str] = []
    if payload.get("kind") == "ip_preflight":
        lines.append("# NodeScope · Claude 候选静态 IP 严选初筛报告")
        for item in payload.get("results") or []:
            lines.append("")
            lines.append(f"## {item['ip']} — {item['label']}")
            lines.append(f"- 同 `/24` 邻居抽检：{item['neighbor_summary']['text']}")
            lines.append(f"- 跨库时区一致性：{item['timezone_text']}")
            rdap = item.get("rdap_summary") or {}
            if rdap.get("range") or rdap.get("name"):
                lines.append(f"- RDAP 归属：{rdap.get('range', '')} | {rdap.get('name', '')} | {rdap.get('entities', '')}")
            if item.get("veto_reasons"):
                lines.append("- **一票否决原因**：")
                for reason in item["veto_reasons"]:
                    lines.append(f"  - {reason}")
            if item.get("warnings"):
                lines.append("- **需重点复核**：")
                for warn in item["warnings"]:
                    lines.append(f"  - {warn}")
            links = item.get("review_links") or {}
            if links:
                lines.append("- **必测 5 大网站终审链接**：")
                for k, v in links.items():
                    lines.append(f"  - {k}: {v}")
        return "\n".join(lines)

    mode = payload.get("mode", "both")
    lines.append(f"# NodeScope 检测报告（来源：{payload.get('source', 'subscription')}）")
    lines.append(f"- 总节点数：{payload.get('total', 0)}")
    if payload.get("region"):
        lines.append(f"- 目标地区筛选：{payload['region']}")
    if payload.get("message"):
        lines.append(f"- **筛选提示**：{payload['message']}")
    ds = payload.get("daily_summary") or {}
    lines.append(
        f"- **日常可用统计（宽松标准）**：🟢 顺畅 {ds.get('good', 0)} · 🟡 可用 {ds.get('usable', 0)} · 🔴 异常 {ds.get('bad', 0)}"
    )
    if mode in {"claude", "both"}:
        cs = payload.get("claude_summary") or {}
        lines.append(
            f"- **Claude 严选统计（防封标准）**：✅ 初筛通过 {cs.get('pass', 0)} · ⚠️ 需人工复核 {cs.get('warn', 0)} · ❌ 一票否决 {cs.get('veto', 0)}"
        )

    nodes = payload.get("nodes") or []
    good_nodes = [n for n in nodes if n["daily_grade"]["daily_status"] in {"good", "usable"}]
    good_nodes.sort(key=lambda n: (0 if n["daily_grade"]["daily_status"] == "good" else 1, n.get("delay_ms") or 99999))
    if good_nodes:
        lines.append("\n## 日常可用推荐（前 10 个）")
        for n in good_nodes[:10]:
            delay = f"{n['delay_ms']}ms" if n.get("delay_ms") else "未测"
            lines.append(
                f"- {n['original_name']} | {n.get('geo') or '未知地区'} | 延迟 {delay} | 污染 {n.get('pure_score')} | {n['daily_grade']['daily_label']}"
            )

    if mode in {"claude", "both"}:
        claude_candidates = [n for n in nodes if n["claude_audit"]["verdict"] in {"pass", "warn"}]
        lines.append("\n## Claude 严选候选")
        if claude_candidates:
            for n in claude_candidates:
                ca = n["claude_audit"]
                lines.append(
                    f"- {n['original_name']} ({n.get('ip')}, {n.get('geo')}) — {ca['label']} | 邻居: {ca['neighbor_summary']['text']} | 时区: {ca['timezone_text']}"
                )
        else:
            lines.append("- 本次订阅暂无通过 Claude 严选红线的节点（普通机场共享节点属预期结果，建议改用独享静态原生家宽 IP）。")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="NodeScope AI 非交互式检测入口：支持订阅链接、候选静态 IP 严选或本机 Clash Verge 订阅。"
    )
    parser.add_argument("--ip", nargs="+", help="直接初筛一个或多个候选静态 IPv4（免代理，执行完整 Claude 严选核验）")
    parser.add_argument("--url", help="机场/Clash 订阅链接（也可用环境变量 NODESCOPE_SUB_URL 传入以防命令行历史残留）")
    parser.add_argument("--sub-file", help="本地订阅文件路径（Clash YAML 或 Base64/节点链接文本）")
    parser.add_argument("--current", action="store_true", help="读取本机 Clash Verge 当前选中订阅（隔离内核不断流）")
    parser.add_argument("--mode", choices=("daily", "claude", "both"), default="both", help="检测标准：daily（日常宽松）、claude（严选）、both（双栏汇总，默认）")
    parser.add_argument("--region", help="仅检测/筛选指定地区，例如 新加坡 / JP / US")
    parser.add_argument("--unlock", action="store_true", help="附带 GPT/Gemini/Claude/Netflix/YouTube 端点探测")
    parser.add_argument("--block-cidr", action="append", default=[], help="追加本地自定义屏蔽网段（可多次传入）")
    parser.add_argument("--json", dest="json_path", help="将脱敏后的结构化 JSON 结果写入指定文件")
    parser.add_argument("--ai", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--claude", action="store_true", help="等同于 --mode claude")
    return parser


async def _run_async(args: argparse.Namespace) -> int:
    cidrs = load_local_blocked_cidrs(args.block_cidr)
    mode = "claude" if args.claude else args.mode
    region_code = None
    if args.region:
        region_code = normalize_region(args.region)
        if region_code is None:
            raise ValueError(f"未识别地区：{args.region}")

    sub_url = args.url or os.environ.get("NODESCOPE_SUB_URL", "").strip()
    if args.ip:
        payload = await run_ip_preflight(args.ip, cidrs)
    elif sub_url:
        fetched = await fetch_and_parse_subscription(sub_url)
        payload = await run_subscription_nodes(
            fetched["data"],
            mode=mode,
            region_code=region_code,
            unlock=args.unlock,
            cidrs=cidrs,
            source_label=fetched["redacted_url"],
        )
    elif args.sub_file:
        raw_text = Path(args.sub_file).read_text(encoding="utf-8")
        data = parse_subscription_payload(raw_text)
        payload = await run_subscription_nodes(
            data,
            mode=mode,
            region_code=region_code,
            unlock=args.unlock,
            cidrs=cidrs,
            source_label=Path(args.sub_file).name,
        )
    elif args.current:
        from one_click_check import current_profile_path, load_yaml

        profile_path, profile_name, _item = current_profile_path()
        data = load_yaml(profile_path)
        payload = await run_subscription_nodes(
            data,
            mode=mode,
            region_code=region_code,
            unlock=args.unlock,
            cidrs=cidrs,
            source_label=f"Clash Verge ({profile_name})",
        )
    else:
        raise ValueError("请指定 --ip <IP>、--url <订阅链接>、--sub-file <文件> 或 --current（详见 --help）")

    if args.json_path:
        out_path = Path(args.json_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(format_markdown_report(payload))
    if args.json_path:
        print(f"\n脱敏 JSON 报告已保存：{args.json_path}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
    try:
        return asyncio.run(_run_async(args))
    except Exception as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
