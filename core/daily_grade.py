"""Lenient everyday usability grading for shared proxy / airport nodes.

Separate from strict anti-ban / Claude residential screening: datacenter IPs,
broadcast routing and typical airport shared pools are expected in daily use
and should not turn the entire subscription red.
"""
from __future__ import annotations

import ipaddress
import math
from typing import Any, Dict, Optional

_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")

_MISSING = {
    "",
    "?",
    "❓",
    "...",
    "n/a",
    "na",
    "unknown",
    "未知",
    "—",
    "-",
    "error",
    "none",
    "null",
}


def _parse_number(value: Any, *, max_value: float = 100.0) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        num = float(value)
    else:
        text = str(value).strip().rstrip("%").strip()
        if not text or text.lower() in _MISSING:
            return None
        try:
            num = float(text)
        except (TypeError, ValueError):
            return None
    if not math.isfinite(num) or num < 0 or num > max_value:
        return None
    return num


def _is_true(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value == 1:
        return True
    if isinstance(value, str) and value.strip().lower() in ("true", "yes", "1"):
        return True
    return False


def _valid_ip(value: Any) -> bool:
    if not value or isinstance(value, bool):
        return False
    text = str(value).strip()
    if not text or text.lower() in _MISSING:
        return False
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if addr.version == 4 and addr in _FAKE_IP_NET:
        return False
    return bool(
        addr.is_global
        and not addr.is_loopback
        and not addr.is_private
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def compute_daily_grade(node: Any) -> Dict[str, str]:
    """Classify a node for lenient everyday browsing / streaming usage.

    Returns {"daily_status": "good"|"usable"|"bad"|"pending"|"unknown",
             "daily_label": str, "daily_note": str}. Never raises.
    """
    try:
        if not isinstance(node, dict):
            return {
                "daily_status": "unknown",
                "daily_label": "待测定",
                "daily_note": "缺少有效检测数据",
            }

        status = str(node.get("status") or "")
        source = str(node.get("source") or "").strip().lower()
        error_text = str(node.get("error") or "").strip()
        ip_ok = _valid_ip(node.get("ip"))

        if status == "pending":
            return {
                "daily_status": "pending",
                "daily_label": "检测中",
                "daily_note": "等待检测结果",
            }

        if (
            status.startswith("❌")
            or source in {"failed", "timeout", "error"}
            or not ip_ok
        ):
            return {
                "daily_status": "bad",
                "daily_label": "节点异常",
                "daily_note": "节点不可达或出口非有效公网地址",
            }

        if _is_true(node.get("dnsbl_blacklisted")) or _is_true(node.get("is_tor")):
            return {
                "daily_status": "bad",
                "daily_label": "节点异常",
                "daily_note": "命中公开黑名单或 Tor 出口，日常建议避开",
            }

        pure = _parse_number(node.get("pure_score"))
        if pure is None:
            pure = _parse_number(node.get("risk"))
        abuse = _parse_number(node.get("abuse_score"))
        ipqs = _parse_number(node.get("ipqs_fraud_score"))
        ipqs_veto = _is_true(node.get("ipqs_veto"))
        delay = _parse_number(node.get("delay_ms"), max_value=3_600_000.0)
        if delay is None:
            delay = _parse_number(node.get("_delay"), max_value=3_600_000.0)

        if (
            (pure is not None and pure > 85)
            or ipqs_veto
            or (ipqs is not None and ipqs >= 90)
            or (abuse is not None and abuse >= 90)
        ):
            return {
                "daily_status": "bad",
                "daily_label": "节点异常",
                "daily_note": "出口污染度或欺诈风险过高，易频繁触发验证码或拦截",
            }

        if error_text and pure is None and abuse is None and ipqs is None:
            return {
                "daily_status": "unknown",
                "daily_label": "待测定",
                "daily_note": "已获取出口 IP，但信誉源检测异常，建议重新检测",
            }

        if (
            (pure is not None and pure > 65)
            or (abuse is not None and abuse >= 60)
            or (ipqs is not None and ipqs >= 75)
            or (delay is not None and delay >= 800)
        ):
            return {
                "daily_status": "usable",
                "daily_label": "日常可用",
                "daily_note": "多人共享或延迟偏高，普通网页与视频正常可用",
            }

        has_score_signal = (
            pure is not None
            or abuse is not None
            or ipqs is not None
        )
        if not error_text and (pure is not None or (source in {"ping0", "ippure"} and has_score_signal)):
            return {
                "daily_status": "good",
                "daily_label": "日常顺畅",
                "daily_note": "连通正常；机房/共享属机场常态，适合日常浏览与常规使用",
            }

        return {
            "daily_status": "unknown",
            "daily_label": "待测定",
            "daily_note": "暂无足够日常可用性证据",
        }
    except Exception:
        return {
            "daily_status": "unknown",
            "daily_label": "待测定",
            "daily_note": "评估异常，请重新检测",
        }
