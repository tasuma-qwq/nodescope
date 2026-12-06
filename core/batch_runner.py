"""Canonical node record builder and listener-batch execution engine.

Shared across the Web/Desktop UI (routers/api.py) and non-interactive AI CLI
(scripts/ai_check.py) so every entrypoint produces identical scores, daily
grades and Claude strict verdicts.

Depends only on stdlib + CLI core modules (never imports fastapi or pydantic).
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Callable, Dict, Iterable, List, Optional

from core.claude_purity import ClaudePurityChecker, evaluate_claude_audit
from core.daily_grade import compute_daily_grade
from core.labels import FAIL_LABEL, format_data_label, strip_existing_label
from core.parallel import plan_batches
from core.risk_score import compute_risk_score
from core.sub_fetcher import redact_subscription_url
from utils.config_loader import load_config

MAX_ERROR_MESSAGE_LEN = 240

_PROXY_URI_RE = re.compile(
    r"(?:vmess|vless|trojan|ss|ssr|hysteria2|hy2|tuic|socks5h?|socks4a?|socks)://[^\s'\"<>]+",
    re.IGNORECASE,
)
_HTTP_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_SECRET_KV_RE = re.compile(
    r"\b(token|secret|password|passwd|pwd|api[_-]?key|authorization|bearer)(\s*[=:]\s*)([^\s,;'\"&]+)",
    re.IGNORECASE,
)


def sanitize_error_message(err: Any) -> str:
    """Redact URLs, proxy share links and credentials from error messages and truncate."""
    if err is None:
        return ""
    text = re.sub(r"[\r\n\t]+", " ", str(err)).strip()
    if not text:
        return ""

    text = _PROXY_URI_RE.sub("<redacted-proxy-uri>", text)

    def _replace_http_url(match: re.Match[str]) -> str:
        raw_url = match.group(0)
        trailing = ""
        while raw_url and raw_url[-1] in "),.;]":
            trailing = raw_url[-1] + trailing
            raw_url = raw_url[:-1]
        return redact_subscription_url(raw_url) + trailing

    text = _HTTP_URL_RE.sub(_replace_http_url, text)
    text = _SECRET_KV_RE.sub(r"\1\2***", text)

    if len(text) > MAX_ERROR_MESSAGE_LEN:
        text = text[: MAX_ERROR_MESSAGE_LEN - 3] + "..."
    return text


def parse_zones(value: Any) -> Optional[List[str]]:
    """Normalize comma-separated string or list of DNSBL zones."""
    if isinstance(value, list):
        parsed = [str(z).strip() for z in value if str(z).strip()]
        return parsed or None
    if isinstance(value, str):
        parsed = [z.strip() for z in value.split(",") if z.strip()]
        return parsed or None
    return None


def load_local_blocked_cidrs(extra: Optional[Iterable[str]] = None) -> List[str]:
    """Load optional user-configured Claude blocked CIDRs from local config.yaml."""
    cidrs: List[str] = []
    try:
        cfg = load_config("config.yaml") or {}
        raw = cfg.get("claude_blocked_cidrs")
        if isinstance(raw, list):
            cidrs.extend(str(item).strip() for item in raw if str(item).strip())
        elif isinstance(raw, str) and raw.strip():
            cidrs.extend(part.strip() for part in raw.split(",") if part.strip())
    except Exception:
        pass
    if extra:
        cidrs.extend(str(item).strip() for item in extra if str(item).strip())
    return list(dict.fromkeys(cidrs))


def build_failed_node_data(
    index: int,
    name: str,
    proxy: Optional[Dict[str, Any]] = None,
    error: Any = None,
) -> Dict[str, Any]:
    """Build canonical failed node dict matching Web & CLI expectations."""
    base = strip_existing_label(name) or name
    node_data: Dict[str, Any] = {
        "id": index,
        "original_name": base,
        "name": f"{base}{FAIL_LABEL}",
        "ip": "❓",
        "pure_score": "❓",
        "geo": "",
        "isp": "",
        "asn": "",
        "ip_type": "",
        "multi_native": "",
        "multi_native_reason": "",
        "multi_sources": [],
        "ipqs_fraud_score": None,
        "ipqs_veto": False,
        "abuse_score": None,
        "dnsbl_hits": [],
        "dnsbl_blacklisted": False,
        "dns_leak": None,
        "dns_leak_state": "unknown",
        "dns_ip": "",
        "unlock_summary": "",
        "ipv6": "",
        "delay_ms": None,
        "risk_score": None,
        "risk_level": "未知",
        "status": "❌ 失败",
        "proxy_config": proxy if proxy is not None else {},
    }
    if error is not None:
        cleaned_err = sanitize_error_message(error)
        if cleaned_err:
            node_data["error"] = cleaned_err
    node_data["daily_grade"] = compute_daily_grade(node_data)
    node_data["claude_audit"] = evaluate_claude_audit("", node=node_data)
    return node_data


def build_node_data(
    index: int,
    name: str,
    proxy: Optional[Dict[str, Any]],
    result: Any,
    *,
    delay_ms: Optional[int] = None,
    blocked_cidrs: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Build canonical measured node dict with risk_score, daily_grade & claude_audit."""
    if (
        not isinstance(result, dict)
        or result.get("ip") in (None, "", "❓")
        or result.get("source") == "failed"
    ):
        err = result.get("error") if isinstance(result, dict) and result.get("error") else "检测源未返回有效结果"
        failed = build_failed_node_data(index, name, proxy, err)
        if isinstance(delay_ms, int):
            failed["delay_ms"] = delay_ms
        return failed

    risk = compute_risk_score(result)
    base = strip_existing_label(name) or name
    cidrs = list(blocked_cidrs) if blocked_cidrs is not None else load_local_blocked_cidrs()
    node: Dict[str, Any] = {
        "id": index,
        "original_name": base,
        "name": f"{base}{format_data_label(result)}",
        "ip": result.get("ip", "❓"),
        "pure_score": result.get("pure_score", "❓"),
        "risk": result.get("pure_score", "❓"),
        "bot": result.get("bot_score", "N/A"),
        "shared": result.get("shared_users", "N/A"),
        "type": result.get("ip_attr", "❓"),
        "native": result.get("ip_src", "❓"),
        "source": result.get("source", "unknown"),
        "status": "✅" if result.get("source") == "ping0" else "⚠️ 降级",
        "geo": result.get("geo", ""),
        "isp": result.get("isp", ""),
        "asn": result.get("asn", ""),
        "ip_type": result.get("ip_type", ""),
        "multi_native": result.get("multi_native", ""),
        "multi_native_reason": result.get("multi_native_reason", ""),
        "multi_sources": result.get("multi_sources", []),
        "quality_sources": result.get("quality_sources", []),
        "quality_risk": result.get("quality_risk", ""),
        "quality_type": result.get("quality_type", ""),
        "ipqs_fraud_score": result.get("ipqs_fraud_score"),
        "ipqs_veto": result.get("ipqs_veto", False),
        "abuse_score": result.get("abuse_score"),
        "dnsbl_hits": result.get("dnsbl_hits", []),
        "dnsbl_blacklisted": result.get("dnsbl_blacklisted", False),
        "dnsbl_status": result.get("dnsbl_status", "unknown"),
        "dnsbl_checked_zones": result.get("dnsbl_checked_zones", []),
        "is_tor": result.get("is_tor"),
        "is_datacenter": result.get("is_datacenter"),
        "dns_leak": result.get("dns_leak"),
        "dns_leak_state": result.get("dns_leak_state", "unknown"),
        "dns_ip": result.get("dns_ip", ""),
        "unlock_summary": result.get("unlock_summary", ""),
        "unlock": result.get("unlock", {}),
        "ipv6": result.get("ipv6") or "",
        "delay_ms": delay_ms if isinstance(delay_ms, int) else None,
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "proxy_config": proxy if proxy is not None else {},
    }
    if result.get("error"):
        cleaned_err = sanitize_error_message(result.get("error"))
        if cleaned_err:
            node["error"] = cleaned_err
    node["daily_grade"] = compute_daily_grade(node)
    node["claude_audit"] = evaluate_claude_audit(
        node.get("ip"), node=node, blocked_cidrs=cidrs
    )
    return node


async def gather_cancellable(
    coros: Iterable[Any],
    should_continue: Optional[Callable[[], bool]] = None,
) -> List[Any]:
    """Run coroutines concurrently, cancelling remaining ones when should_continue() is False."""
    tasks = [asyncio.ensure_future(c) for c in coros]
    pending = set(tasks)
    check = should_continue or (lambda: True)
    try:
        while pending:
            _done, pending = await asyncio.wait(
                pending, timeout=0.2, return_when=asyncio.FIRST_COMPLETED
            )
            if pending and not check():
                break
    finally:
        stragglers = [t for t in tasks if not t.done()]
        for t in stragglers:
            t.cancel()
        if stragglers:
            await asyncio.wait(stragglers)

    results: List[Any] = []
    for t in tasks:
        if t.cancelled():
            results.append(asyncio.CancelledError())
        elif t.exception() is not None:
            results.append(t.exception())
        else:
            results.append(t.result())
    return results


async def run_listener_batches(
    proxies: List[Dict[str, Any]],
    port_by_name: Dict[str, int],
    controller: Any,
    checker: Any,
    config: Dict[str, Any],
    *,
    should_continue: Optional[Callable[[], bool]] = None,
    on_node_done: Optional[Callable[[int, Dict[str, Any], int], None]] = None,
) -> List[Dict[str, Any]]:
    """Run batch-concurrent IP checks + latency tests across local Mihomo listeners."""
    try:
        local_cfg = load_config("config.yaml") or {}
    except Exception:
        local_cfg = {}

    raw_source = str(config.get("source") or local_cfg.get("source") or "ping0").strip().lower()
    source = raw_source if raw_source in {"ping0", "ippure"} else "ping0"
    fallback = config.get("fallback", True)
    cidrs = load_local_blocked_cidrs(config.get("blocked_cidrs"))
    check_alive = should_continue or (lambda: True)

    key_names = ("abuseipdb_key", "ip2location_key", "ipqs_key")
    provided_keys = {k: str(config.get(k) or "").strip() for k in key_names}
    if any(provided_keys.values()):
        api_keys_arg: Optional[Dict[str, str]] = {
            k: provided_keys[k] or str(local_cfg.get(k) or "").strip()
            for k in key_names
        }
    else:
        api_keys_arg = None

    names = [p.get("name", "") for p in proxies]
    batches = plan_batches(names)
    collected: List[Dict[str, Any]] = []
    checked_count = 0
    offset = 0

    for batch_names in batches:
        if not check_alive():
            break
        batch_items = [
            (offset + j, name, port_by_name[name], proxies[offset + j])
            for j, name in enumerate(batch_names)
        ]
        offset += len(batch_names)

        coros = [
            checker.check_fast(
                f"http://127.0.0.1:{port}",
                source=source,
                document_sources=True,
                fallback=fallback,
                enable_multi=config.get("enable_multi_source", True),
                api_keys=api_keys_arg,
                dnsbl_enabled=config.get("dnsbl_enabled", True),
                dnsbl_zones=parse_zones(config.get("dnsbl_zones") or config.get("dnsbl_zones_str", "")),
                dns_leak_enabled=config.get("dns_leak_enabled", False),
                unlock_enabled=config.get("unlock_enabled", False),
                ipv6_enabled=config.get("ipv6_enabled", False),
            )
            for _i, _name, port, _proxy in batch_items
        ]
        results = await gather_cancellable(coros, check_alive)

        delay_by_name: Dict[str, Optional[int]] = {}
        if check_alive() and controller is not None and hasattr(controller, "get_delay"):
            delay_results = await asyncio.gather(
                *(controller.get_delay(name) for _i, name, _port, _proxy in batch_items),
                return_exceptions=True,
            )
            delay_by_name = {
                name: (d if isinstance(d, int) else None)
                for (_i, name, _port, _proxy), d in zip(batch_items, delay_results)
            }

        for (i, name, _port, proxy), result in zip(batch_items, results):
            if isinstance(result, asyncio.CancelledError):
                continue
            delay_ms = delay_by_name.get(name)
            if isinstance(result, Exception):
                node_data = build_failed_node_data(i, name, proxy, result)
                node_data["delay_ms"] = delay_ms
            else:
                try:
                    node_data = build_node_data(
                        i, name, proxy, result, delay_ms=delay_ms, blocked_cidrs=cidrs
                    )
                except Exception as exc:
                    node_data = build_failed_node_data(i, name, proxy, exc)
            collected.append(node_data)
            checked_count += 1
            if on_node_done is not None:
                on_node_done(i, node_data, checked_count)

    return collected


async def enrich_nodes_for_claude(
    nodes: List[Dict[str, Any]],
    *,
    port_by_name: Optional[Dict[str, int]] = None,
    blocked_cidrs: Optional[Iterable[str]] = None,
    on_node_update: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> List[Dict[str, Any]]:
    """Run deep Claude screening (/24 neighbors, ipapi.is, RDAP, timezone, trace)."""
    checker = ClaudePurityChecker()
    cidrs = load_local_blocked_cidrs(blocked_cidrs)
    await checker.audit_nodes(nodes, port_by_name=port_by_name, blocked_cidrs=cidrs)
    if on_node_update is not None:
        for node in nodes:
            on_node_update(node)
    return nodes
