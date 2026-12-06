"""Evidence-based, local country search over checked Clash nodes.

Names select candidates; observed egress geography decides recommendations.
The small cache contains diagnostic fields only, never proxy configurations.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
from typing import Any

from .labels import strip_existing_label
from .risk_score import compute_risk_score


CACHE_MAX_AGE_HOURS = 6
REGIONS = {
    "SG": ("新加坡", "singapore", "sgp", "🇸🇬"),
    "JP": ("日本", "japan", "jpn", "🇯🇵"),
    "US": ("美国", "美國", "united states", "usa", "🇺🇸"),
    "HK": ("香港", "hong kong", "hkg", "🇭🇰"),
    "TW": ("台湾", "台灣", "taiwan", "twn", "🇹🇼"),
    "KR": ("韩国", "韓國", "south korea", "korea", "kor", "🇰🇷"),
    "MY": ("马来西亚", "馬來西亞", "malaysia", "mys", "🇲🇾"),
    "TH": ("泰国", "泰國", "thailand", "tha", "🇹🇭"),
    "GB": ("英国", "英國", "united kingdom", "britain", "uk", "gbr", "🇬🇧"),
    "DE": ("德国", "德國", "germany", "deu", "🇩🇪"),
    "FR": ("法国", "法國", "france", "fra", "🇫🇷"),
    "NL": ("荷兰", "荷蘭", "netherlands", "nld", "🇳🇱"),
    "CA": ("加拿大", "canada", "can", "🇨🇦"),
    "AU": ("澳大利亚", "澳大利亞", "澳洲", "australia", "aus", "🇦🇺"),
    "IN": ("印度", "india", "ind", "🇮🇳"),
    "VN": ("越南", "vietnam", "vnm", "🇻🇳"),
    "PH": ("菲律宾", "菲律賓", "philippines", "phl", "🇵🇭"),
    "TR": ("土耳其", "turkey", "turkiye", "tur", "🇹🇷"),
    "AR": ("阿根廷", "argentina", "arg", "🇦🇷"),
    "MO": ("澳门", "澳門", "macao", "macau", "mac", "🇲🇴"),
    "RU": ("俄罗斯", "俄羅斯", "russia", "rus", "🇷🇺"),
}
# Enough evidence to rerun the same ranking; no server/password/proxy_config.
CACHE_FIELDS = frozenset({
    "quality_sources", "quality_risk", "quality_type",
    "daily_grade", "claude_audit",
    "ip", "source", "pure_score", "geo", "ip_type", "ip_attr",
    "ip_src", "native", "multi_native", "multi_sources", "multi_errors",
    "dnsbl_blacklisted", "dnsbl_hits", "ipqs_veto", "is_tor",
    "dnsbl_status", "dnsbl_checked_zones", "dnsbl_unknown_zones",
    "is_datacenter", "is_proxy_votes", "is_vpn_votes", "abuse_score",
    "ipqs_fraud_score", "_delay",
})


def normalize_region(query: str) -> str | None:
    text = str(query or "").strip().casefold()
    for code, aliases in REGIONS.items():
        if text in (code.casefold(), *aliases):
            return code
    return None


def _contains_alias(text: str, alias: str) -> bool:
    if alias.isascii():
        # Chinese next to an English country code is allowed; AUS != US.
        return re.search(r"(?<![a-z])" + re.escape(alias) + r"(?![a-z])", text) is not None
    return alias in text


def name_matches_region(name: str, region: str) -> bool:
    code = normalize_region(region)
    if code is None:
        return False
    text = str(name or "").casefold()
    return any(_contains_alias(text, alias) for alias in (code.casefold(), *REGIONS[code]))


def observed_region(result: dict) -> str | None:
    text = str(result.get("geo") or "").strip()
    if text.upper() in REGIONS:
        return text.upper()
    # The enrichment layer emits "city, ISO2". Do not infer a country from
    # city names or from the node's subscription label.
    tokens = [part.strip() for part in re.split(r"[,/|;]", text) if part.strip()]
    if len(tokens) > 1 and tokens[-1].upper() in REGIONS:
        return tokens[-1].upper()
    return None


def _number(value: Any, *, percent: bool = False) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        text = str(value).strip()
        if percent:
            text = text.removesuffix("%").strip()
        number = float(text)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def recommend_nodes(results: dict, region: str, limit: int = 3) -> dict:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 10:
        raise ValueError("limit must be between 1 and 10")
    code = normalize_region(region)
    if code is None:
        raise ValueError("unsupported region")
    excluded: dict[str, int] = {}
    accepted = []

    def reject(reason: str) -> None:
        excluded[reason] = excluded.get(reason, 0) + 1

    for name, result in results.items():
        if not isinstance(result, dict) or result.get("source") not in {"ping0", "ippure"}:
            reject("检测失败或缺少纯净度来源")
            continue
        try:
            ip = ipaddress.ip_address(str(result.get("ip") or ""))
            if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_private:
                raise ValueError("not a public egress")
        except ValueError:
            reject("出口 IP 无效")
            continue
        country = observed_region(result)
        if country is None:
            reject("实际出口地区未测定")
            continue
        if country != code:
            reject("实际出口地区不符")
            continue
        pure = _number(result.get("pure_score"), percent=True)
        if pure is None or not 0 <= pure <= 100:
            reject("污染度未测定或无效")
            continue
        if pure > 20:
            reject("污染度超过 20%")
            continue
        sources = result.get("multi_sources")
        if not isinstance(sources, list) or "dnsbl" not in sources:
            reject("黑名单检测未完成")
            continue
        checked_zones = result.get("dnsbl_checked_zones")
        checked_zones = {zone for zone in checked_zones if isinstance(zone, str) and zone} if isinstance(checked_zones, list) else set()
        if result.get("dnsbl_status") != "clear" or len(checked_zones) < 2:
            reject("黑名单有效查询不足或有命中")
            continue
        if result.get("dnsbl_blacklisted") is not False:
            reject("黑名单命中或状态未知")
            continue
        if result.get("is_tor") is True or result.get("ipqs_veto") is True:
            reject("存在高风险标记")
            continue
        high_risk = False
        for field in ("abuse_score", "ipqs_fraud_score"):
            score = _number(result.get(field))
            if score is not None and score >= 50:
                high_risk = True
        if high_risk:
            reject("补充风险评分偏高")
            continue
        quality_rows = result.get("quality_sources")
        quality_rows = quality_rows if isinstance(quality_rows, list) else []
        if any(
            isinstance(row, dict) and (
                (score_value := _number(row.get("risk_score"))) is not None and score_value >= 50
            ) for row in quality_rows
        ):
            reject("文档检测源报告高风险")
            continue
        risk = compute_risk_score(result)["risk_score"]
        if risk is None or risk > 30:
            reject("综合风险超过 30")
            continue
        delay = _number(result.get("_delay"))
        delay = delay if delay is not None and delay > 0 else None
        reasons = [f"实测出口 {REGIONS[code][0]}", f"污染度 {pure:g}%", f"综合风险 {risk}", f"{len(set(checked_zones))} 个 DNSBL 源未命中"]
        kind = str(result.get("ip_type") or result.get("ip_attr") or "")
        if kind and kind not in {"未知", "❓"}:
            reasons.append(kind)
        accepted.append({
            "name": str(name), "ip": str(ip), "pure_score": pure,
            "risk_score": risk, "delay_ms": delay, "reasons": reasons,
        })
    accepted.sort(key=lambda row: (
        row["risk_score"], row["pure_score"],
        row["delay_ms"] if row["delay_ms"] is not None else math.inf,
        row["name"],
    ))
    selected, seen = [], set()
    for row in accepted:
        if row["ip"] in seen:
            reject("与更优节点共用出口 IP")
            continue
        seen.add(row["ip"])
        if len(selected) < limit:
            selected.append(row)
    return {"recommendations": selected, "excluded": excluded, "checked_count": len(results)}


def profile_fingerprint(proxies: list[dict]) -> str:
    sanitized_names = []
    for proxy in proxies:
        row = dict(proxy)
        row["name"] = strip_existing_label(str(row.get("name") or ""))
        sanitized_names.append(json.dumps(row, sort_keys=True, ensure_ascii=False, default=str))
    return hashlib.sha256("\n".join(sorted(sanitized_names)).encode("utf-8")).hexdigest()


def load_cached_results(path: Path, fingerprint: str, names: list[str], *, now=None) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("schema_version") != 2 or data.get("profile_fingerprint") != fingerprint:
            return None
        entries = data["nodes"]
        current = now or datetime.now(timezone.utc)
        selected = {}
        for name in names:
            entry = entries[name]
            raw_checked_at = str(entry["checked_at"])
            if raw_checked_at.endswith(("Z", "z")):
                raw_checked_at = raw_checked_at[:-1] + "+00:00"
            checked = datetime.fromisoformat(raw_checked_at)
            if checked.tzinfo is None:
                return None
            age = (current - checked).total_seconds()
            if not 0 <= age <= CACHE_MAX_AGE_HOURS * 3600:
                return None
            selected[name] = entry["result"]
        return {"results": selected, "checked_at": min(entries[name]["checked_at"] for name in names)}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def save_cached_results(path: Path, fingerprint: str, results: dict) -> None:
    checked = datetime.now(timezone.utc).isoformat()
    data = {"schema_version": 2, "profile_fingerprint": fingerprint, "nodes": {}}
    try:
        previous = json.loads(path.read_text(encoding="utf-8"))
        if previous.get("schema_version") == 2 and previous.get("profile_fingerprint") == fingerprint and isinstance(previous.get("nodes"), dict):
            data["nodes"] = previous["nodes"]
    except (OSError, ValueError, AttributeError):
        pass
    for name, result in results.items():
        data["nodes"][name] = {
            "checked_at": checked,
            "result": {key: value for key, value in result.items() if key in CACHE_FIELDS},
        }
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    try:
        with temp.open("w", encoding="utf-8") as stream:
            json.dump(data, stream, ensure_ascii=False, allow_nan=False)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def format_recommendations(report: dict, region: str, checked_at: str) -> str:
    lines = [f"\n—— {REGIONS[region][0]}低风险节点推荐 ——", f"检测时间：{checked_at}",
             "标准：实测地区匹配、污染度≤20%、综合风险≤30、至少 2 个 DNSBL 源有效查询且未命中；每个出口 IP 只选一条。"]
    for index, row in enumerate(report["recommendations"], 1):
        delay = f" | 延迟 {row['delay_ms']:g} ms" if row["delay_ms"] is not None else " | 延迟未测定"
        lines += [f"{index}. {row['name']}", "   " + " | ".join(row["reasons"]) + delay]
    if not report["recommendations"]:
        lines.append("本次没有证据充分且符合标准的节点。可以尝试其他地区，或使用 --refresh 重新检测。")
    if report["excluded"]:
        lines.append("未入选：" + "；".join(f"{reason} {count} 个" for reason, count in report["excluded"].items()))
    lines.append("IP 信誉会变化；这是检测来源当前给出的低风险候选，不保证所有网站或账号都可用。")
    return "\n".join(lines)
