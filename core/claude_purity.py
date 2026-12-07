"""Strict IP purity and residential screening tailored for Claude usage.

Combines:
- ipinfo.io basic attributes (anycast, privacy, ASN type, timezone)
- ip-api.com target + /24 & adjacent /24 neighbor contamination sampling
- ipapi.is cross-DB flags (proxy/vpn/datacenter/tor/abuser) & ASN/company types
- RDAP registry ownership / 1990s LEGACY block heuristics
- Cross-DB timezone drift detection (flags multi-hour coast-to-coast splits)
- Optional live claude.ai/cdn-cgi/trace consistency & supported-region check
- Integration with the 5 public quality sources (IPPure, IPinfo, Scamalytics,
  IP2Location, Net.Coffee)

Never hardcodes private IPs or user-specific blocklists; local custom CIDRs can
be passed at runtime or configured via local gitignored config.yaml.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import ipaddress
import math
import re
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Optional, Tuple

import aiohttp

from core.daily_grade import compute_daily_grade

UNSUPPORTED_CLAUDE_REGIONS = frozenset(
    {"CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"}
)

# Canonicalize historical / regional IANA timezone aliases so identical zones
# (e.g. Asia/Calcutta vs Asia/Kolkata, US/Eastern vs America/New_York) never
# trigger false cross-DB split warnings.
IANA_TZ_ALIASES: Dict[str, str] = {
    "Asia/Calcutta": "Asia/Kolkata",
    "Asia/Saigon": "Asia/Ho_Chi_Minh",
    "Asia/Katmandu": "Asia/Kathmandu",
    "Asia/Rangoon": "Asia/Yangon",
    "Asia/Ulan_Bator": "Asia/Ulaanbaatar",
    "Asia/Chongqing": "Asia/Shanghai",
    "Asia/Chungking": "Asia/Shanghai",
    "Asia/Harbin": "Asia/Shanghai",
    "Asia/Urumqi": "Asia/Shanghai",
    "PRC": "Asia/Shanghai",
    "Asia/Macao": "Asia/Macau",
    "Asia/Tel_Aviv": "Asia/Jerusalem",
    "Asia/Ashkhabad": "Asia/Ashgabat",
    "Asia/Dacca": "Asia/Dhaka",
    "Asia/Thimbu": "Asia/Thimphu",
    "Hongkong": "Asia/Hong_Kong",
    "Singapore": "Asia/Singapore",
    "ROC": "Asia/Taipei",
    "Japan": "Asia/Tokyo",
    "ROK": "Asia/Seoul",
    "Europe/Kiev": "Europe/Kyiv",
    "Europe/Uzhgorod": "Europe/Kyiv",
    "Europe/Zaporozhye": "Europe/Kyiv",
    "Europe/Tiraspol": "Europe/Chisinau",
    "US/Eastern": "America/New_York",
    "America/Indianapolis": "America/Indiana/Indianapolis",
    "America/Louisville": "America/Kentucky/Louisville",
    "US/Central": "America/Chicago",
    "US/Mountain": "America/Denver",
    "US/Arizona": "America/Phoenix",
    "US/Pacific": "America/Los_Angeles",
    "US/Alaska": "America/Anchorage",
    "US/Hawaii": "Pacific/Honolulu",
    "Canada/Eastern": "America/Toronto",
    "Canada/Central": "America/Winnipeg",
    "Canada/Mountain": "America/Edmonton",
    "Canada/Pacific": "America/Vancouver",
    "Canada/Atlantic": "America/Halifax",
    "Canada/Newfoundland": "America/St_Johns",
    "Australia/ACT": "Australia/Sydney",
    "Australia/NSW": "Australia/Sydney",
    "Australia/Victoria": "Australia/Melbourne",
    "Australia/Queensland": "Australia/Brisbane",
    "Australia/South": "Australia/Adelaide",
    "Australia/West": "Australia/Perth",
    "Australia/North": "Australia/Darwin",
    "Australia/Tasmania": "Australia/Hobart",
    "Etc/UTC": "UTC",
    "Etc/GMT": "UTC",
    "Etc/GMT+0": "UTC",
    "Etc/GMT-0": "UTC",
    "GMT": "UTC",
    "GMT0": "UTC",
}

# Built-in standard (non-DST) UTC offset fallback (hours) so cross-DB timezone
# drift works deterministically on Windows even if optional `tzdata` is absent.
COMMON_TZ_OFFSETS: Dict[str, float] = {
    "UTC": 0.0,
    "Europe/London": 0.0,
    "Europe/Dublin": 0.0,
    "Europe/Lisbon": 0.0,
    "Europe/Paris": 1.0,
    "Europe/Berlin": 1.0,
    "Europe/Amsterdam": 1.0,
    "Europe/Zurich": 1.0,
    "Europe/Madrid": 1.0,
    "Europe/Rome": 1.0,
    "Europe/Stockholm": 1.0,
    "Europe/Warsaw": 1.0,
    "Europe/Vienna": 1.0,
    "Europe/Prague": 1.0,
    "Europe/Brussels": 1.0,
    "Europe/Helsinki": 2.0,
    "Europe/Athens": 2.0,
    "Europe/Bucharest": 2.0,
    "Europe/Kyiv": 2.0,
    "Europe/Chisinau": 2.0,
    "Asia/Jerusalem": 2.0,
    "Europe/Istanbul": 3.0,
    "Europe/Moscow": 3.0,
    "Asia/Riyadh": 3.0,
    "Asia/Dubai": 4.0,
    "Asia/Tashkent": 5.0,
    "Asia/Almaty": 5.0,
    "Asia/Karachi": 5.0,
    "Asia/Yekaterinburg": 5.0,
    "Asia/Kolkata": 5.5,
    "Asia/Colombo": 5.5,
    "Asia/Kathmandu": 5.75,
    "Asia/Dhaka": 6.0,
    "Asia/Yangon": 6.5,
    "Asia/Bangkok": 7.0,
    "Asia/Ho_Chi_Minh": 7.0,
    "Asia/Jakarta": 7.0,
    "Asia/Novosibirsk": 7.0,
    "Asia/Singapore": 8.0,
    "Asia/Kuala_Lumpur": 8.0,
    "Asia/Manila": 8.0,
    "Asia/Taipei": 8.0,
    "Asia/Hong_Kong": 8.0,
    "Asia/Shanghai": 8.0,
    "Asia/Macau": 8.0,
    "Asia/Ulaanbaatar": 8.0,
    "Asia/Tokyo": 9.0,
    "Asia/Seoul": 9.0,
    "Australia/Perth": 8.0,
    "Australia/Adelaide": 9.5,
    "Australia/Darwin": 9.5,
    "Australia/Sydney": 10.0,
    "Australia/Melbourne": 10.0,
    "Australia/Brisbane": 10.0,
    "Australia/Hobart": 10.0,
    "Asia/Vladivostok": 10.0,
    "Pacific/Auckland": 12.0,
    "America/St_Johns": -3.5,
    "America/Halifax": -4.0,
    "America/Toronto": -5.0,
    "America/New_York": -5.0,
    "America/Detroit": -5.0,
    "America/Indiana/Indianapolis": -5.0,
    "America/Kentucky/Louisville": -5.0,
    "America/Kentucky/Monticello": -5.0,
    "America/Chicago": -6.0,
    "America/Mexico_City": -6.0,
    "America/Winnipeg": -6.0,
    "America/Denver": -7.0,
    "America/Phoenix": -7.0,
    "America/Edmonton": -7.0,
    "America/Boise": -7.0,
    "America/Los_Angeles": -8.0,
    "America/Vancouver": -8.0,
    "America/Anchorage": -9.0,
    "Pacific/Honolulu": -10.0,
    "America/Sao_Paulo": -3.0,
    "America/Argentina/Buenos_Aires": -3.0,
}

_TRACE_LINE_RE = re.compile(r"^([a-zA-Z0-9_-]+)=(.*)$")
_LEGACY_RE = re.compile(r"(?:^|[^0-9])199\d(?![0-9])|LEGACY", re.IGNORECASE)
_IPAPI_IS_RISK_KEYS = ("is_proxy", "is_vpn", "is_datacenter", "is_tor")


def canonicalize_timezone(tz_name: Any) -> str:
    name = str(tz_name or "").strip()
    if not name:
        return ""
    return IANA_TZ_ALIASES.get(name, name)


def _is_valid_ipapi_is(data: Any) -> bool:
    if not isinstance(data, dict) or not data:
        return False
    if data.get("error") or str(data.get("status") or "").lower() == "error":
        return False
    return any(isinstance(data.get(k), bool) for k in _IPAPI_IS_RISK_KEYS)


def is_public_ipv4(ip: Any) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip or "").strip())
        return addr.version == 4 and addr.is_global
    except (ValueError, TypeError):
        return False


def build_neighbor_ips(ip: str) -> List[str]:
    """Return target IP plus same-/24 and adjacent-/24 neighbor probes."""
    if not is_public_ipv4(ip):
        return []
    octets = [int(part) for part in str(ip).strip().split(".")]
    prefix24 = f"{octets[0]}.{octets[1]}.{octets[2]}"
    host = octets[3]
    candidates = [1, host - 2, host - 1, host, host + 1, host + 2, 254]
    seen = set()
    batch: List[str] = []
    for num in candidates:
        if 1 <= num <= 254 and num not in seen:
            seen.add(num)
            batch.append(f"{prefix24}.{num}")
    if octets[2] < 255:
        adj = f"{octets[0]}.{octets[1]}.{octets[2] + 1}.1"
        if adj not in batch:
            batch.append(adj)
    return batch


def build_review_links(ip: str) -> Dict[str, str]:
    clean = str(ip or "").strip()
    if not is_public_ipv4(clean):
        return {
            "ipinfo": "https://ipinfo.io/",
            "scamalytics": "https://scamalytics.com/ip",
            "ip2location": "https://www.ip2location.com/",
            "ippure": "https://ippure.com/",
            "netcoffee_claude": "https://ip.net.coffee/claude/",
        }
    return {
        "ipinfo": f"https://ipinfo.io/{clean}",
        "scamalytics": f"https://scamalytics.com/ip/{clean}",
        "ip2location": f"https://www.ip2location.com/{clean}",
        "ippure": "https://ippure.com/",
        "netcoffee_claude": "https://ip.net.coffee/claude/",
    }


def ip_in_cidrs(ip: str, cidrs: Optional[Iterable[str]]) -> Optional[str]:
    if not cidrs or not is_public_ipv4(ip):
        return None
    addr = ipaddress.ip_address(ip.strip())
    for item in cidrs:
        text = str(item or "").strip()
        if not text:
            continue
        try:
            net = ipaddress.ip_network(text, strict=False)
            if addr in net:
                return str(net)
        except ValueError:
            continue
    return None


def _tz_offset_hours(tz_name: str) -> Optional[float]:
    canon = canonicalize_timezone(tz_name)
    if not canon:
        return None
    if canon == "Europe/Dublin":
        return 0.0
    try:
        from zoneinfo import ZoneInfo

        zi = ZoneInfo(canon)
        dt = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc).astimezone(zi)
        utc_off = dt.utcoffset()
        dst_off = dt.dst() or timedelta(0)
        if utc_off is not None:
            if dst_off < timedelta(0):
                std_off = utc_off
            else:
                std_off = utc_off - dst_off
            return round(std_off.total_seconds() / 3600.0, 2)
    except Exception:
        pass
    if canon in COMMON_TZ_OFFSETS:
        return COMMON_TZ_OFFSETS[canon]
    return None


def timezone_drift_hours(timezones: Dict[str, str]) -> Optional[float]:
    offsets = []
    for tz_name in (timezones or {}).values():
        off = _tz_offset_hours(tz_name)
        if off is not None:
            offsets.append(off)
    if len(offsets) < 2:
        return None
    return round(max(offsets) - min(offsets), 2)


def _extract_country_code(geo: Any) -> Optional[str]:
    text = str(geo or "").strip()
    if not text:
        return None
    if len(text) == 2 and text.isalpha():
        return text.upper()
    parts = [p.strip() for p in re.split(r"[,/|;]", text) if p.strip()]
    if parts and len(parts[-1]) == 2 and parts[-1].isalpha():
        return parts[-1].upper()
    return None


def _parse_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(str(value).strip().rstrip("%").strip())
        return num if math.isfinite(num) else None
    except (TypeError, ValueError):
        return None


def parse_cdn_cgi_trace(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in str(text or "").splitlines():
        match = _TRACE_LINE_RE.match(line.strip())
        if match and match.group(1) in {"ip", "loc", "colo", "warp", "http", "tls"}:
            out[match.group(1)] = match.group(2).strip()
    return out


def _extract_rdap_summary(rdap_data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    empty = {
        "range": "",
        "handle": "",
        "name": "",
        "entities": "",
        "registration": "",
        "last_changed": "",
        "legacy_suspect": False,
    }
    if not isinstance(rdap_data, dict):
        return empty
    start = str(rdap_data.get("startAddress") or "").strip()
    end = str(rdap_data.get("endAddress") or "").strip()
    handle = str(rdap_data.get("handle") or "").strip()
    name = str(rdap_data.get("name") or "").strip()

    reg_date = ""
    chg_date = ""
    for ev in rdap_data.get("events") or []:
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("eventAction") or "").lower()
        date_str = str(ev.get("eventDate") or "")
        if action == "registration" and not reg_date:
            reg_date = date_str
        elif action == "last changed" and not chg_date:
            chg_date = date_str

    entities: List[str] = []

    def _collect_entities(ent_list: Any) -> None:
        if not isinstance(ent_list, list):
            return
        for ent in ent_list:
            if not isinstance(ent, dict):
                continue
            found_fn = False
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for field in vcard[1]:
                    if (
                        isinstance(field, list)
                        and len(field) >= 4
                        and str(field[0]).lower() == "fn"
                        and field[3]
                    ):
                        fn = str(field[3]).strip()
                        if fn:
                            found_fn = True
                            if fn not in entities:
                                entities.append(fn)
            if not found_fn:
                ent_handle = str(ent.get("handle") or "").strip()
                if ent_handle and ent_handle not in entities:
                    entities.append(ent_handle)
            _collect_entities(ent.get("entities"))

    _collect_entities(rdap_data.get("entities"))
    entities_joined = "; ".join(entities)
    legacy = bool(
        (reg_date and re.match(r"^199\d(?![0-9])", reg_date))
        or (name and _LEGACY_RE.search(name))
        or (entities_joined and _LEGACY_RE.search(entities_joined))
    )
    return {
        "range": f"{start} - {end}" if start and end else "",
        "handle": handle,
        "name": name,
        "entities": entities_joined,
        "registration": reg_date,
        "last_changed": chg_date,
        "legacy_suspect": legacy,
    }


def evaluate_claude_audit(
    ip: Any,
    *,
    node: Optional[Dict[str, Any]] = None,
    ipinfo_data: Optional[Dict[str, Any]] = None,
    ipapi_batch: Optional[List[Dict[str, Any]]] = None,
    ipapi_is_data: Optional[Dict[str, Any]] = None,
    rdap_data: Optional[Dict[str, Any]] = None,
    claude_trace: Optional[Dict[str, Any]] = None,
    blocked_cidrs: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Deterministically evaluate Claude suitability from passive & deep evidence.

    Never raises.
    """
    clean_ip = str(ip or "").strip()
    valid_ip = is_public_ipv4(clean_ip)
    review_links = build_review_links(clean_ip)
    veto_reasons: List[str] = []
    warnings: List[str] = []
    timezones: Dict[str, str] = {}

    def add_veto(msg: str) -> None:
        if msg and msg not in veto_reasons:
            veto_reasons.append(msg)

    def add_warn(msg: str) -> None:
        if msg and msg not in warnings:
            warnings.append(msg)

    if not valid_ip:
        return {
            "ip": clean_ip if clean_ip and clean_ip not in {"❓", "..."} else "",
            "verdict": "unknown",
            "label": "❔ 待检测",
            "deep_checked": False,
            "veto_reasons": [],
            "warnings": ["尚未取得有效公网 IPv4 出口"],
            "neighbor_summary": {"total": 0, "proxy": 0, "hosting": 0, "text": "未测定"},
            "timezones": {},
            "timezone_consistent": None,
            "timezone_drift_hours": None,
            "timezone_text": "未测定",
            "rdap_summary": _extract_rdap_summary(None),
            "ipapi_is_summary": {"asn": "", "company": "", "flags": {}},
            "claude_endpoint": {"trace_ip": "", "trace_loc": "", "ip_match": None, "unlock_status": ""},
            "review_links": review_links,
        }

    any_deep_input = any(
        item is not None for item in (ipinfo_data, ipapi_batch, ipapi_is_data, rdap_data)
    )

    # 1. Local user-configured blocklist CIDRs (optional, never hardcoded)
    hit_cidr = ip_in_cidrs(clean_ip, blocked_cidrs)
    if hit_cidr:
        add_veto(f"命中本地自定义屏蔽网段 {hit_cidr}")

    # 2. Passive signals from existing node check (geo, type, quality_sources, unlock)
    country_code = None
    unlock_status = ""
    if isinstance(node, dict):
        country_code = _extract_country_code(node.get("geo"))
        unlock = node.get("unlock")
        if isinstance(unlock, dict) and isinstance(unlock.get("claude"), dict):
            unlock_status = str(unlock["claude"].get("status") or "")
            if unlock_status == "no":
                add_veto("claude.ai 实测提示当前地区不支持访问")

        if node.get("dnsbl_blacklisted") is True:
            add_veto("命中 DNSBL 公开黑名单")
        if node.get("is_tor") is True:
            add_veto("出口为 Tor 节点")
        if node.get("is_datacenter") is True:
            add_veto("出口被识别为数据中心/机房属性（非家庭住宅 ISP）")
        if str(node.get("type") or "") in {"机房", "数据中心"} or str(node.get("ip_type") or "") in {"机房", "数据中心"}:
            add_veto("主数据源标记为机房/数据中心 IP")

        pure = _parse_float(node.get("pure_score"))
        if pure is not None:
            if pure >= 25:
                add_veto(f"主纯净度污染分偏高（{pure:g}% >= 25%）")
            elif pure >= 15:
                add_warn(f"主纯净度污染分略高（{pure:g}%，建议 < 15%）")

        for bfield in ("multi_native", "ip_src", "native"):
            if "广播" in str(node.get(bfield) or ""):
                add_warn("主检测提示广播 IP，需重点核验原生归属与跨库地理一致性")
                break

        for row in node.get("quality_sources") or []:
            if not isinstance(row, dict):
                continue
            src = str(row.get("source") or "").lower()
            rscore = _parse_float(row.get("risk_score"))
            tscore = _parse_float(row.get("trust_score"))
            itype = str(row.get("ip_type") or "")
            asn_type = str(row.get("asn_type") or "").lower()
            if src == "scamalytics" and rscore is not None:
                if rscore >= 15:
                    add_veto(f"Scamalytics 欺诈分 {rscore:g} >= 15（Claude 红线要求 < 15）")
                elif rscore > 10:
                    add_warn(f"Scamalytics 欺诈分 {rscore:g}（建议 <= 10 更稳妥）")
            elif src == "ip2location":
                if rscore is not None and rscore >= 50:
                    add_veto(f"IP2Location 风险分 {rscore:g} >= 50")
                if itype == "数据中心":
                    add_veto("IP2Location 判定为数据中心（DCH）")
                elif "数据中心" in str(row.get("asn_type") or ""):
                    add_warn("IP2Location 显示 Usage Type 为 ISP，但底层 AS Usage Type 为数据中心/托管（DCH）")
            elif src == "ippure":
                if rscore is not None and rscore >= 25:
                    add_veto(f"IPPure 风险分 {rscore:g} >= 25")
                if itype == "数据中心":
                    add_veto("IPPure 判定为非住宅/机房 IP")
            elif src == "netcoffee":
                if itype == "数据中心" or asn_type == "hosting":
                    add_veto("Net.Coffee 判定为数据中心 / hosting ASN")
                if tscore is not None and tscore < 60:
                    add_warn(f"Net.Coffee 信任分偏低（{tscore:g}/100）")

    # 3. Claude endpoint trace (when tested via proxy node)
    trace_ip = ""
    trace_loc = ""
    ip_match: Optional[bool] = None
    if isinstance(claude_trace, dict):
        trace_ip = str(claude_trace.get("ip") or "").strip()
        trace_loc = str(claude_trace.get("loc") or "").strip().upper()
        if trace_ip and is_public_ipv4(trace_ip):
            ip_match = trace_ip == clean_ip
            if not ip_match:
                add_veto(f"claude.ai 实测出口 IP（{trace_ip}）与检测 IP（{clean_ip}）不一致")
        if trace_loc and trace_loc in UNSUPPORTED_CLAUDE_REGIONS:
            add_veto(f"claude.ai 识别出口地区为不支持区域（{trace_loc}）")
        if trace_loc and not country_code:
            country_code = trace_loc

    # 4. ipinfo.io checks
    deep_signals = 0
    if isinstance(ipinfo_data, dict) and ipinfo_data and not ipinfo_data.get("error"):
        deep_signals += 1
        if ipinfo_data.get("anycast") is True:
            add_veto("ipinfo.io 返回 anycast=true（必须为 false）")
        priv = ipinfo_data.get("privacy")
        if isinstance(priv, dict):
            flagged = [k for k in ("vpn", "proxy", "tor", "hosting", "relay") if priv.get(k) is True]
            if flagged:
                add_veto(f"ipinfo.io Privacy 标红：{', '.join(flagged)}")
        tz = str(ipinfo_data.get("timezone") or "").strip()
        if tz:
            timezones["ipinfo"] = tz
        cc = str(ipinfo_data.get("country") or "").strip().upper()
        if cc and not country_code:
            country_code = cc

    # 5. ip-api.com target + /24 neighbor batch check
    neighbor_total = 0
    neighbor_proxy = 0
    neighbor_hosting = 0
    ipapi_target_ok = False
    if isinstance(ipapi_batch, list) and ipapi_batch:
        for entry in ipapi_batch:
            if not isinstance(entry, dict) or entry.get("status") != "success":
                continue
            q = str(entry.get("query") or "").strip()
            is_proxy = entry.get("proxy") is True
            is_hosting = entry.get("hosting") is True
            if q == clean_ip:
                ipapi_target_ok = True
                tz = str(entry.get("timezone") or "").strip()
                if tz:
                    timezones["ip-api"] = tz
                cc = str(entry.get("countryCode") or "").strip().upper()
                if cc and not country_code:
                    country_code = cc
                if is_proxy:
                    add_veto("ip-api.com 目标 IP 标红 proxy=true")
                if is_hosting:
                    add_veto("ip-api.com 目标 IP 标红 hosting=true（机房属性）")
            else:
                neighbor_total += 1
                if is_proxy:
                    neighbor_proxy += 1
                if is_hosting:
                    neighbor_hosting += 1

        if ipapi_target_ok:
            deep_signals += 1

        if neighbor_total > 0:
            threshold = math.ceil(neighbor_total / 2)
            if neighbor_total >= 3 and neighbor_proxy >= threshold:
                add_veto(
                    f"同 /24 及相邻段邻居大面积 proxy=true（{neighbor_proxy}/{neighbor_total}），疑似商业代理池整段污染"
                )
            elif neighbor_proxy > 0:
                add_warn(
                    f"同段发现少量邻居 proxy=true（{neighbor_proxy}/{neighbor_total}），请严审 IP2Location 与 IPPure"
                )
            if neighbor_total >= 3 and neighbor_hosting >= threshold:
                add_veto(
                    f"同 /24 及相邻段邻居大面积 hosting=true（{neighbor_hosting}/{neighbor_total}），疑似机房段"
                )

    # 6. ipapi.is cross-DB checks
    ipapi_is_summary: Dict[str, Any] = {"asn": "", "company": "", "flags": {}}
    ipapi_is_ok = _is_valid_ipapi_is(ipapi_is_data)
    if isinstance(ipapi_is_data, dict) and ipapi_is_data:
        if ipapi_is_data.get("error") or str(ipapi_is_data.get("status") or "").lower() == "error":
            add_warn("ipapi.is 接口限流或返回错误，缺少跨库代理/机房风控核验")
        else:
            if ipapi_is_ok:
                deep_signals += 1
            asn_obj = ipapi_is_data.get("asn")
            if isinstance(asn_obj, dict):
                asn_num = asn_obj.get("asn")
                asn_org = asn_obj.get("org") or ""
                asn_kind = str(asn_obj.get("type") or "").lower()
                ipapi_is_summary["asn"] = f"AS{asn_num} ({asn_org}) [{asn_kind}]" if asn_num else str(asn_org)
                if asn_kind and asn_kind != "isp":
                    add_warn(f"ipapi.is 显示 ASN 类型为 '{asn_kind}' 而非 'isp'")
            elif isinstance(asn_obj, str):
                ipapi_is_summary["asn"] = asn_obj

            comp_obj = ipapi_is_data.get("company")
            if isinstance(comp_obj, dict):
                comp_name = comp_obj.get("name") or ""
                comp_kind = str(comp_obj.get("type") or "").lower()
                ipapi_is_summary["company"] = f"{comp_name} [{comp_kind}]" if comp_kind else str(comp_name)
                if comp_kind and comp_kind not in {"isp", "business"}:
                    add_warn(f"ipapi.is 显示 Company 类型为 '{comp_kind}'（警惕 hosting/proxy 归属）")
            elif isinstance(comp_obj, str):
                ipapi_is_summary["company"] = comp_obj

            loc = ipapi_is_data.get("location") if isinstance(ipapi_is_data.get("location"), dict) else {}
            tz = str(loc.get("timezone") or ipapi_is_data.get("timezone") or "").strip()
            if tz:
                timezones["ipapi.is"] = tz
            cc = str(loc.get("country_code") or ipapi_is_data.get("country") or "").strip().upper()
            if cc and not country_code:
                country_code = cc

            flags = {}
            for key in ("is_proxy", "is_vpn", "is_datacenter", "is_tor", "is_abuser", "is_crawler"):
                if key in ipapi_is_data and isinstance(ipapi_is_data.get(key), bool):
                    flags[key] = ipapi_is_data[key]
            ipapi_is_summary["flags"] = flags
            if flags.get("is_proxy"):
                add_veto("ipapi.is 标红 is_proxy=true")
            if flags.get("is_vpn"):
                add_veto("ipapi.is 标红 is_vpn=true")
            if flags.get("is_datacenter"):
                add_veto("ipapi.is 标红 is_datacenter=true")
            if flags.get("is_tor"):
                add_veto("ipapi.is 标红 is_tor=true")
            if flags.get("is_abuser"):
                add_warn("ipapi.is 标红 is_abuser=true（存在历史滥用记录）")

    # 7. Country support check (from geo / ipinfo / ip-api / ipapi.is)
    if country_code and country_code in UNSUPPORTED_CLAUDE_REGIONS:
        add_veto(f"出口国家/地区 {country_code} 不在 Claude 支持范围内")

    # 8. RDAP ownership / legacy block check
    rdap_summary = _extract_rdap_summary(rdap_data)
    if rdap_summary["handle"] or rdap_summary["range"] or rdap_summary["name"]:
        deep_signals += 1
        if rdap_summary["legacy_suspect"]:
            add_warn(
                f"RDAP 命中 1990s/LEGACY 遗留段特征（{rdap_summary['name'] or rdap_summary['handle']}），请核对底层实体与广播 ASN 是否同属正规 ISP，警惕套壳广播"
            )

    # 9. Cross-DB timezone consistency (canonicalized IANA aliases + standard non-DST offset)
    unique_raw_tz = list(dict.fromkeys(v for v in timezones.values() if v))
    unique_canon_tz = list(dict.fromkeys(canonicalize_timezone(v) for v in timezones.values() if v))
    tz_consistent: Optional[bool] = None
    drift = timezone_drift_hours(timezones) if len(timezones) >= 2 else None
    if len(timezones) < 2:
        tz_consistent = None
        if len(unique_raw_tz) == 1:
            timezone_text = f"单源待复核 ({unique_raw_tz[0]})"
            add_warn(f"仅单数据源返回时区（{unique_raw_tz[0]}），跨库时区一致性样本不足（需 >= 2 个数据源）")
        else:
            timezone_text = "未测定"
            if any_deep_input:
                add_warn("跨库时区未测定（有效时区数据源不足 2 个）")
    elif len(unique_canon_tz) == 1:
        tz_consistent = True
        timezone_text = f"一致 ({unique_canon_tz[0]})"
    else:
        tz_consistent = False
        joined = " vs ".join(unique_raw_tz)
        if drift is not None and drift >= 2.0:
            timezone_text = f"严重分裂 {drift:g}h ({joined})"
            add_veto(f"跨库时区严重分裂 {drift:g} 小时（{joined}），疑似跨区广播/定位漂移")
        else:
            timezone_text = f"存在差异 ({joined})"
            add_warn(f"跨库时区存在差异（{joined}），请人工核对地理位置一致性")

    if neighbor_total > 0:
        if neighbor_proxy > 0 or neighbor_hosting > 0:
            neighbor_text = f"proxy {neighbor_proxy}/{neighbor_total} · hosting {neighbor_hosting}/{neighbor_total}"
        else:
            neighbor_text = f"0/{neighbor_total} 全绿"
    else:
        neighbor_text = "未抽检"

    # Require BOTH target-inclusive ip-api batch AND valid ipapi.is risk flags for deep_checked / pass!
    deep_checked = bool(ipapi_target_ok and ipapi_is_ok)
    if any_deep_input:
        if not ipapi_target_ok:
            add_warn("ip-api.com 目标及同 /24 邻居风控数据缺失（可能触发 429 限流或超时），严禁直接判为通过")
        elif neighbor_total == 0:
            add_warn("同 /24 邻居抽检样本为空，需补充复核同段污染情况")
        if not ipapi_is_ok:
            add_warn("ipapi.is 跨库风控字段缺失或限流，尚未完成机房/代理标记核验")

    if veto_reasons:
        verdict = "veto"
        label = "❌ 一票否决"
    elif deep_checked:
        if warnings:
            verdict = "warn"
            label = "⚠️ 需人工复核"
        else:
            verdict = "pass"
            label = "✅ 初筛通过"
    elif deep_signals > 0 or (
        isinstance(ipapi_is_data, dict) and bool(ipapi_is_data)
    ):
        verdict = "warn"
        label = "⚠️ 需人工复核"
    else:
        verdict = "unknown"
        label = "❔ 待深度复核"
        add_warn("尚未执行同 /24 邻居连坐、RDAP 与跨库时区深度复核")

    return {
        "ip": clean_ip,
        "verdict": verdict,
        "label": label,
        "deep_checked": deep_checked,
        "veto_reasons": veto_reasons,
        "warnings": warnings,
        "neighbor_summary": {
            "total": neighbor_total,
            "proxy": neighbor_proxy,
            "hosting": neighbor_hosting,
            "text": neighbor_text,
        },
        "timezones": timezones,
        "timezone_consistent": tz_consistent,
        "timezone_drift_hours": drift,
        "timezone_text": timezone_text,
        "rdap_summary": rdap_summary,
        "ipapi_is_summary": ipapi_is_summary,
        "claude_endpoint": {
            "trace_ip": trace_ip,
            "trace_loc": trace_loc,
            "ip_match": ip_match,
            "unlock_status": unlock_status,
        },
        "review_links": review_links,
    }


def _attach_standalone_purity_fields(
    audit: Dict[str, Any],
    clean_ip: str,
    raw: Dict[str, Any],
    quality_rows: List[Dict[str, Any]],
    dnsbl_res: Optional[Dict[str, Any]],
) -> None:
    """Enrich standalone IP audit response with purity score, ISP/ASN, native/type & daily_grade."""
    ipapi_batch = raw.get("ipapi_batch") if isinstance(raw.get("ipapi_batch"), list) else []
    target_row = next(
        (
            r
            for r in ipapi_batch
            if isinstance(r, dict)
            and r.get("status") == "success"
            and str(r.get("query") or "").strip() == clean_ip
        ),
        {},
    )
    ipinfo = raw.get("ipinfo") if isinstance(raw.get("ipinfo"), dict) else {}
    ipapi_is = raw.get("ipapi_is") if isinstance(raw.get("ipapi_is"), dict) else {}
    loc_is = ipapi_is.get("location") if isinstance(ipapi_is.get("location"), dict) else {}
    asn_is = ipapi_is.get("asn") if isinstance(ipapi_is.get("asn"), dict) else {}
    comp_is = ipapi_is.get("company") if isinstance(ipapi_is.get("company"), dict) else {}

    city = str(target_row.get("city") or ipinfo.get("city") or loc_is.get("city") or "").strip()
    cc = str(
        target_row.get("countryCode") or ipinfo.get("country") or loc_is.get("country_code") or ""
    ).strip().upper()
    geo = f"{city}, {cc}" if (city and cc) else (cc or city)

    raw_as = str(target_row.get("as") or ipinfo.get("org") or "").strip()
    asn = (
        f"AS{asn_is['asn']}"
        if asn_is.get("asn")
        else (raw_as.split()[0] if raw_as.upper().startswith("AS") else "")
    )
    isp = str(target_row.get("isp") or comp_is.get("name") or asn_is.get("org") or "").strip()
    if not isp and raw_as:
        parts = raw_as.split()
        isp = " ".join(parts[1:]) if (raw_as.upper().startswith("AS") and len(parts) > 1) else raw_as

    pure_num: Optional[float] = None
    for preferred in ("scamalytics", "ip2location", "ippure"):
        match_row = next(
            (r for r in quality_rows if isinstance(r, dict) and r.get("source") == preferred),
            None,
        )
        if match_row is not None:
            val = _parse_float(match_row.get("risk_score"))
            if val is not None:
                pure_num = val
                break
    if pure_num is None:
        nc_row = next(
            (r for r in quality_rows if isinstance(r, dict) and r.get("source") == "netcoffee"),
            None,
        )
        if nc_row is not None:
            tval = _parse_float(nc_row.get("trust_score"))
            if tval is not None:
                pure_num = max(0.0, min(100.0, 100.0 - tval))
    pure_score = f"{round(pure_num)}%" if pure_num is not None else ""

    is_dc = (
        ipapi_is.get("is_datacenter") is True
        or target_row.get("hosting") is True
        or str(asn_is.get("type") or "").lower() == "hosting"
        or str(comp_is.get("type") or "").lower() == "hosting"
        or any(str(r.get("ip_type") or "") == "数据中心" for r in quality_rows if isinstance(r, dict))
    )
    is_mob = target_row.get("mobile") is True or any(
        "移动" in str(r.get("ip_type") or "") for r in quality_rows if isinstance(r, dict)
    )
    is_res = any(
        str(r.get("ip_type") or "") == "住宅" for r in quality_rows if isinstance(r, dict)
    ) or (str(asn_is.get("type") or "").lower() == "isp" and ipapi_is.get("is_datacenter") is False)
    ip_attr = "机房" if is_dc else ("移动" if is_mob else ("住宅" if is_res else ""))

    ccs = {
        str(c).strip().upper()
        for c in (target_row.get("countryCode"), ipinfo.get("country"), loc_is.get("country_code"))
        if c and str(c).strip()
    }
    if (
        ipinfo.get("anycast") is True
        or len(ccs) > 1
        or audit.get("timezone_consistent") is False
    ):
        ip_src = "广播"
    elif len(ccs) == 1 and (audit.get("timezone_consistent") is True or audit.get("deep_checked") is True):
        ip_src = "原生"
    else:
        ip_src = ""

    dnsbl_hits = list((dnsbl_res or {}).get("hits") or [])
    dnsbl_blacklisted = bool(dnsbl_hits)
    dnsbl_status = str(
        (dnsbl_res or {}).get("status")
        or ("clear" if (dnsbl_res is not None and not dnsbl_blacklisted) else "unknown")
    )
    dnsbl_checked_zones = list((dnsbl_res or {}).get("checked_zones") or [])

    has_signal = bool(pure_score or geo or audit.get("deep_checked") or quality_rows)
    daily_probe = {
        "ip": clean_ip,
        "source": "ippure" if has_signal else "",
        "pure_score": pure_score or ("5%" if has_signal and not dnsbl_blacklisted else ""),
        "dnsbl_blacklisted": dnsbl_blacklisted,
        "is_datacenter": is_dc,
        "quality_sources": quality_rows,
    }
    audit.update(
        {
            "geo": geo,
            "isp": isp,
            "asn": asn,
            "pure_score": pure_score,
            "ip_attr": ip_attr,
            "type": ip_attr,
            "ip_src": ip_src,
            "native": ip_src,
            "is_datacenter": is_dc,
            "dnsbl_hits": dnsbl_hits,
            "dnsbl_blacklisted": dnsbl_blacklisted,
            "dnsbl_status": dnsbl_status,
            "dnsbl_checked_zones": dnsbl_checked_zones,
            "daily_grade": compute_daily_grade(daily_probe),
        }
    )


Requester = Callable[..., Awaitable[Tuple[int, Any]]]


class ClaudePurityChecker:
    """Async collector for deep Claude IP preflight with IP-level deduplication."""

    def __init__(
        self,
        *,
        requester: Optional[Requester] = None,
        max_concurrency: int = 4,
        max_retries: int = 2,
        retry_base_delay: float = 0.25,
        chunk_delay: float = 0.2,
    ):
        self._requester = requester
        self._slots = asyncio.Semaphore(max(1, int(max_concurrency)))
        self._max_retries = max(0, int(max_retries))
        self._retry_base_delay = max(0.0, float(retry_base_delay))
        self._chunk_delay = max(0.0, float(chunk_delay))
        self._raw_cache: Dict[str, Dict[str, Any]] = {}

    def clear_cache(self) -> None:
        self._raw_cache.clear()

    async def _request(
        self,
        method: str,
        url: str,
        *,
        json_body: Any = None,
        expect_json: bool = True,
        proxy: Optional[str] = None,
        timeout: float = 10.0,
    ) -> Tuple[int, Any]:
        if self._requester is not None:
            try:
                return await self._requester(
                    method, url, json_body=json_body, expect_json=expect_json, proxy=proxy, timeout=timeout
                )
            except Exception:
                return 0, None
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
            ),
            "Accept": "application/json,text/plain,*/*",
        }
        client_timeout = aiohttp.ClientTimeout(total=timeout)
        try:
            async with aiohttp.ClientSession(timeout=client_timeout) as session:
                async with session.request(
                    method, url, json=json_body, headers=headers, proxy=proxy
                ) as resp:
                    if expect_json:
                        try:
                            data = await resp.json(content_type=None)
                        except Exception:
                            data = None
                    else:
                        data = await resp.text(errors="ignore")
                    return resp.status, data
        except Exception:
            return 0, None

    async def _request_with_retry(
        self,
        method: str,
        url: str,
        *,
        json_body: Any = None,
        expect_json: bool = True,
        proxy: Optional[str] = None,
        timeout: float = 10.0,
        retry_on_error_payload: bool = False,
    ) -> Tuple[int, Any]:
        status, data = 0, None
        for attempt in range(self._max_retries + 1):
            async with self._slots:
                status, data = await self._request(
                    method,
                    url,
                    json_body=json_body,
                    expect_json=expect_json,
                    proxy=proxy,
                    timeout=timeout,
                )
            transient_http = status in {0, 429, 500, 502, 503, 504}
            payload_limited = (
                retry_on_error_payload
                and status == 200
                and isinstance(data, dict)
                and bool(data.get("error") or str(data.get("status") or "").lower() == "error")
            )
            if not (transient_http or payload_limited):
                return status, data
            if attempt < self._max_retries and self._retry_base_delay > 0:
                await asyncio.sleep(self._retry_base_delay * (2**attempt))
        return status, data

    async def _fetch_ipinfo(self, ip: str) -> Optional[Dict[str, Any]]:
        status, data = await self._request_with_retry(
            "GET",
            f"https://ipinfo.io/{ip}/json",
            timeout=8.0,
            retry_on_error_payload=True,
        )
        if status == 200 and isinstance(data, dict) and data and not data.get("error"):
            return data
        return None

    async def _fetch_ipapi_is(self, ip: str) -> Optional[Dict[str, Any]]:
        status, data = await self._request_with_retry(
            "GET",
            f"https://api.ipapi.is/?q={ip}",
            timeout=10.0,
            retry_on_error_payload=True,
        )
        if status != 200 or not isinstance(data, dict) or not data or data.get("error"):
            return None
        if _is_valid_ipapi_is(data):
            return data

        # Free-tier api.ipapi.is (2026+) omits boolean risk flags (`is_proxy` /
        # `is_datacenter`) while returning valid ASN/company/timezone metadata.
        # Backfill verified boolean flags from Net.Coffee's public IP lookup API.
        merged = dict(data)
        nc_status, nc = await self._request_with_retry(
            "GET",
            f"https://ip.net.coffee/api/ip/lookup/{ip}",
            timeout=8.0,
        )
        if (
            nc_status == 200
            and isinstance(nc, dict)
            and str(nc.get("ip") or "").strip() == ip
            and _is_valid_ipapi_is(nc)
        ):
            for flag_key in ("is_proxy", "is_vpn", "is_datacenter", "is_tor", "is_abuser", "is_crawler"):
                if isinstance(nc.get(flag_key), bool):
                    merged[flag_key] = nc[flag_key]
            comp_type = str(nc.get("company_type") or "").strip().lower()
            comp_name = str(nc.get("company_name") or (merged.get("company") if isinstance(merged.get("company"), str) else "") or "").strip()
            if comp_type and not isinstance(merged.get("company"), dict):
                merged["company"] = {"name": comp_name, "type": comp_type}
            asn_kind = str(nc.get("asn_kind") or "").strip().lower()
            if asn_kind and not isinstance(merged.get("asn"), dict):
                raw_asn = nc.get("asn")
                asn_org = str(nc.get("asOrganization") or (merged.get("asn") if isinstance(merged.get("asn"), str) else "") or "").strip()
                merged["asn"] = {
                    "asn": raw_asn if isinstance(raw_asn, int) else None,
                    "org": asn_org,
                    "type": "isp" if asn_kind == "residential" else asn_kind,
                }
        return merged if _is_valid_ipapi_is(merged) else data

    async def _fetch_rdap(self, ip: str) -> Optional[Dict[str, Any]]:
        for url in (
            f"https://rdap.org/ip/{ip}",
            f"https://rdap.arin.net/registry/ip/{ip}",
        ):
            status, data = await self._request_with_retry("GET", url, timeout=10.0)
            if status == 200 and isinstance(data, dict) and data and not data.get("error"):
                return data
        return None

    async def _fetch_ipapi_batch_raw(self, ips: List[str]) -> Dict[str, Dict[str, Any]]:
        """Query ip-api.com/batch in paced chunks of <= 96 IPs with 429/timeout retry."""
        out: Dict[str, Dict[str, Any]] = {}
        unique = list(dict.fromkeys(ip for ip in ips if is_public_ipv4(ip)))
        if not unique:
            return out
        url = (
            "http://ip-api.com/batch"
            "?fields=status,message,query,countryCode,regionName,city,timezone,isp,org,as,mobile,proxy,hosting"
        )
        for i in range(0, len(unique), 96):
            if i > 0 and self._chunk_delay > 0:
                await asyncio.sleep(self._chunk_delay)
            chunk = unique[i : i + 96]
            payload = [{"query": addr} for addr in chunk]
            status, data = await self._request_with_retry(
                "POST", url, json_body=payload, timeout=12.0
            )
            if status == 200 and isinstance(data, list):
                for row in data:
                    if isinstance(row, dict) and row.get("query"):
                        out[str(row["query"]).strip()] = row
        return out

    async def fetch_claude_trace(self, proxy: Optional[str] = None) -> Optional[Dict[str, str]]:
        status, text = await self._request(
            "GET",
            "https://claude.ai/cdn-cgi/trace",
            expect_json=False,
            proxy=proxy,
            timeout=8.0,
        )
        if status == 200 and isinstance(text, str):
            parsed = parse_cdn_cgi_trace(text)
            return parsed or None
        return None

    async def collect_raw_for_ips(self, ips: Iterable[str]) -> Dict[str, Dict[str, Any]]:
        """Collect ipinfo, ip-api neighbor batches, ipapi.is and RDAP for unique IPs.

        Never persists failed None / [] / {"error": ...} payloads in `_raw_cache`.
        """
        targets = list(dict.fromkeys(str(ip).strip() for ip in ips if is_public_ipv4(ip)))
        result_map: Dict[str, Dict[str, Any]] = {
            ip: self._raw_cache[ip] for ip in targets if ip in self._raw_cache
        }
        missing = [ip for ip in targets if ip not in self._raw_cache]
        if missing:
            all_neighbor_ips: List[str] = []
            neighbors_by_ip: Dict[str, List[str]] = {}
            for ip in missing:
                nbrs = build_neighbor_ips(ip)
                neighbors_by_ip[ip] = nbrs
                all_neighbor_ips.extend(nbrs)

            batch_task = asyncio.create_task(self._fetch_ipapi_batch_raw(all_neighbor_ips))

            async def fetch_per_ip(ip: str):
                info, ipapi_is, rdap = await asyncio.gather(
                    self._fetch_ipinfo(ip),
                    self._fetch_ipapi_is(ip),
                    self._fetch_rdap(ip),
                )
                return ip, info, ipapi_is, rdap

            per_ip_results = await asyncio.gather(*(fetch_per_ip(ip) for ip in missing))
            batch_map = await batch_task

            for ip, info, ipapi_is, rdap in per_ip_results:
                ipapi_rows = [
                    batch_map[addr] for addr in neighbors_by_ip[ip] if addr in batch_map
                ]
                entry = {
                    "ipinfo": info,
                    "ipapi_batch": ipapi_rows,
                    "ipapi_is": ipapi_is,
                    "rdap": rdap,
                }
                result_map[ip] = entry

                has_target_batch = bool(
                    ipapi_rows
                    and any(
                        isinstance(r, dict)
                        and r.get("status") == "success"
                        and str(r.get("query") or "").strip() == ip
                        for r in ipapi_rows
                    )
                )
                if (
                    isinstance(info, dict)
                    and info
                    and has_target_batch
                    and _is_valid_ipapi_is(ipapi_is)
                    and isinstance(rdap, dict)
                    and rdap
                ):
                    self._raw_cache[ip] = entry
        return result_map

    async def check_standalone_ip(
        self,
        ip: str,
        *,
        blocked_cidrs: Optional[Iterable[str]] = None,
        include_quality_sources: bool = True,
    ) -> Dict[str, Any]:
        """Run complete standalone preflight for a candidate static IP (no proxy needed)."""
        clean_ip = str(ip or "").strip()
        if not is_public_ipv4(clean_ip):
            raise ValueError("请输入合法的公网 IPv4 地址")

        raw_map = await self.collect_raw_for_ips([clean_ip])
        raw = raw_map.get(clean_ip, {})

        quality_rows: List[Dict[str, Any]] = []
        dnsbl_res: Optional[Dict[str, Any]] = None
        if include_quality_sources and self._requester is None:
            try:
                from core.sources.dnsbl import DEFAULT_ZONES, DNSBLSource
                from core.sources.document_quality import DocumentQualitySources

                dq = DocumentQualitySources()

                async def _lookup(src: str):
                    try:
                        return await asyncio.to_thread(dq._lookup, src, clean_ip, None)
                    except Exception:
                        return None

                async def _check_dnsbl():
                    try:
                        return await asyncio.wait_for(
                            DNSBLSource(list(DEFAULT_ZONES)).check(clean_ip), timeout=5.0
                        )
                    except Exception:
                        return None

                dq_task = asyncio.gather(
                    *(_lookup(s) for s in ("ipinfo", "scamalytics", "ip2location", "netcoffee"))
                )
                fetched, dnsbl_res = await asyncio.gather(dq_task, _check_dnsbl())
                quality_rows = [r for r in fetched if isinstance(r, dict)]
            except Exception:
                quality_rows = []

        dnsbl_hits = list((dnsbl_res or {}).get("hits") or [])
        dnsbl_blacklisted = bool(dnsbl_hits)
        pseudo_node: Optional[Dict[str, Any]] = None
        if quality_rows or dnsbl_blacklisted:
            pseudo_node = {"quality_sources": quality_rows}
            if dnsbl_blacklisted:
                pseudo_node["dnsbl_blacklisted"] = True

        audit = evaluate_claude_audit(
            clean_ip,
            node=pseudo_node,
            ipinfo_data=raw.get("ipinfo"),
            ipapi_batch=raw.get("ipapi_batch"),
            ipapi_is_data=raw.get("ipapi_is"),
            rdap_data=raw.get("rdap"),
            blocked_cidrs=blocked_cidrs,
        )
        audit["quality_sources"] = quality_rows
        _attach_standalone_purity_fields(audit, clean_ip, raw, quality_rows, dnsbl_res)
        return audit

    async def audit_nodes(
        self,
        nodes: List[Dict[str, Any]],
        *,
        port_by_name: Optional[Dict[str, int]] = None,
        blocked_cidrs: Optional[Iterable[str]] = None,
        skip_unsupported_regions: bool = True,
    ) -> List[Dict[str, Any]]:
        """Enrich measured subscription nodes with deep Claude audit evidence."""
        eligible_ips: List[str] = []
        for node in nodes:
            if not isinstance(node, dict):
                continue
            ip = str(node.get("ip") or "").strip()
            if not is_public_ipv4(ip):
                continue
            cc = _extract_country_code(node.get("geo"))
            if skip_unsupported_regions and cc in UNSUPPORTED_CLAUDE_REGIONS:
                continue
            eligible_ips.append(ip)

        raw_map = await self.collect_raw_for_ips(eligible_ips)

        trace_by_index: Dict[int, Optional[Dict[str, str]]] = {}
        if port_by_name:
            async def _probe_trace(idx: int, proxy_url: str):
                async with self._slots:
                    return idx, await self.fetch_claude_trace(proxy=proxy_url)

            trace_tasks = []
            for idx, node in enumerate(nodes):
                if not isinstance(node, dict):
                    continue
                proxy_cfg = node.get("proxy_config")
                cfg_name = str(proxy_cfg.get("name") or "") if isinstance(proxy_cfg, dict) else ""
                orig_name = str(node.get("original_name") or "")
                cur_name = str(node.get("name") or "")
                port = None
                for candidate_name in (cfg_name, orig_name, cur_name):
                    if candidate_name and candidate_name in port_by_name:
                        port = port_by_name[candidate_name]
                        break
                if port and is_public_ipv4(node.get("ip")):
                    trace_tasks.append(_probe_trace(idx, f"http://127.0.0.1:{port}"))
            if trace_tasks:
                for idx, trace_res in await asyncio.gather(*trace_tasks):
                    trace_by_index[idx] = trace_res

        updated: List[Dict[str, Any]] = []
        for idx, node in enumerate(nodes):
            if not isinstance(node, dict):
                continue
            ip = str(node.get("ip") or "").strip()
            raw = raw_map.get(ip, {})
            audit = evaluate_claude_audit(
                ip,
                node=node,
                ipinfo_data=raw.get("ipinfo"),
                ipapi_batch=raw.get("ipapi_batch"),
                ipapi_is_data=raw.get("ipapi_is"),
                rdap_data=raw.get("rdap"),
                claude_trace=trace_by_index.get(idx),
                blocked_cidrs=blocked_cidrs,
            )
            node["claude_audit"] = audit
            updated.append(node)
        return updated
