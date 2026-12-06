"""Offline unit tests for lenient daily grading and strict Claude IP screening.

Uses public DNS / RFC 5737 synthetic test addresses only (zero personal IPs).
"""
from __future__ import annotations

import asyncio

import pytest

from core.claude_purity import (
    ClaudePurityChecker,
    build_neighbor_ips,
    canonicalize_timezone,
    evaluate_claude_audit,
    timezone_drift_hours,
)
from core.daily_grade import compute_daily_grade


def test_daily_grade_keeps_typical_airport_datacenter_nodes_green():
    airport_node = {
        "ip": "8.8.8.8",
        "source": "ippure",
        "status": "⚠️ 降级",
        "pure_score": "48%",
        "is_datacenter": True,
        "multi_native": "广播",
        "dnsbl_blacklisted": False,
        "is_tor": False,
        "quality_sources": [
            {"source": "scamalytics", "risk_score": 60, "ip_type": "数据中心"},
            {"source": "ip2location", "risk_score": 70, "ip_type": "数据中心"},
        ],
        "delay_ms": 120,
    }
    grade = compute_daily_grade(airport_node)
    assert grade["daily_status"] == "good"
    assert grade["daily_label"] == "日常顺畅"


def test_daily_grade_marks_shared_or_slow_nodes_usable_not_red():
    node = {
        "ip": "8.8.4.21",
        "source": "ping0",
        "status": "✅",
        "pure_score": "72%",
        "dnsbl_blacklisted": False,
        "delay_ms": 180,
    }
    grade = compute_daily_grade(node)
    assert grade["daily_status"] == "usable"
    assert grade["daily_label"] == "日常可用"

    slow_node = {
        "ip": "8.8.4.22",
        "source": "ping0",
        "status": "✅",
        "pure_score": "15%",
        "delay_ms": 950,
    }
    assert compute_daily_grade(slow_node)["daily_status"] == "usable"


@pytest.mark.parametrize(
    "bad_node",
    [
        {"ip": "❓", "source": "failed", "status": "❌ 失败"},
        {"ip": "127.0.0.1", "source": "ippure", "pure_score": "5%"},
        {"ip": "192.168.1.1", "source": "ippure", "pure_score": "5%"},
        {"ip": "198.18.0.1", "source": "ippure", "pure_score": "5%"},
        {"ip": "198.51.100.20", "source": "ippure", "pure_score": "5%"},
        {"ip": "Failed", "source": "ippure", "pure_score": "5%"},
        {"ip": "8.8.4.23", "source": "ippure", "dnsbl_blacklisted": True},
        {"ip": "8.8.4.24", "source": "ippure", "is_tor": True},
        {"ip": "8.8.4.25", "source": "ippure", "pure_score": "90%"},
        {"ip": "8.8.4.26", "source": "ippure", "pure_score": "10%", "ipqs_veto": True},
        {"ip": "8.8.4.27", "source": "ippure", "pure_score": "10%", "ipqs_fraud_score": 92},
        {"ip": "8.8.4.28", "source": "ippure", "pure_score": "10%", "abuse_score": 95},
    ],
)
def test_daily_grade_only_turns_red_when_truly_broken_or_severe(bad_node):
    grade = compute_daily_grade(bad_node)
    assert grade["daily_status"] == "bad"
    assert grade["daily_label"] == "节点异常"


def test_daily_grade_returns_unknown_when_ip_valid_but_error_or_no_scores():
    err_node = {
        "ip": "8.8.8.8",
        "source": "simple",
        "pure_score": "❓",
        "error": "Playwright check failed",
    }
    assert compute_daily_grade(err_node)["daily_status"] == "unknown"

    bare_node = {"ip": "1.1.1.1"}
    assert compute_daily_grade(bare_node)["daily_status"] == "unknown"


def test_build_neighbor_ips_generates_same_and_adjacent_slash24_probes():
    probes = build_neighbor_ips("8.8.4.50")
    assert probes == [
        "8.8.4.1",
        "8.8.4.48",
        "8.8.4.49",
        "8.8.4.50",
        "8.8.4.51",
        "8.8.4.52",
        "8.8.4.254",
        "8.8.5.1",
    ]
    assert build_neighbor_ips("127.0.0.1") == []
    assert build_neighbor_ips("not-an-ip") == []


def test_claude_audit_clean_residential_isp_passes():
    ip = "8.8.4.4"
    neighbors = [
        {"status": "success", "query": addr, "countryCode": "US", "timezone": "America/New_York", "proxy": False, "hosting": False}
        for addr in build_neighbor_ips(ip)
    ]
    report = evaluate_claude_audit(
        ip,
        node={
            "geo": "Boston, US",
            "pure_score": "5%",
            "is_datacenter": False,
            "dnsbl_blacklisted": False,
            "quality_sources": [{"source": "scamalytics", "risk_score": 5}],
        },
        ipinfo_data={"country": "US", "timezone": "America/New_York", "anycast": False},
        ipapi_batch=neighbors,
        ipapi_is_data={
            "asn": {"asn": 64512, "org": "Example Fiber ISP", "type": "isp"},
            "company": {"name": "Example Fiber ISP", "type": "isp"},
            "location": {"country_code": "US", "timezone": "America/New_York"},
            "is_proxy": False,
            "is_vpn": False,
            "is_datacenter": False,
            "is_tor": False,
            "is_abuser": False,
            "is_crawler": False,
        },
        rdap_data={
            "startAddress": "8.8.4.0",
            "endAddress": "8.8.4.255",
            "handle": "NET-EXAMPLE-1",
            "name": "EXAMPLE-ISP-BLOCK",
            "events": [{"eventAction": "registration", "eventDate": "2015-03-01T00:00:00Z"}],
            "entities": [{"vcardArray": ["vcard", [["fn", {}, "text", "Example Fiber ISP"]]]}],
        },
    )
    assert report["verdict"] == "pass"
    assert report["deep_checked"] is True
    assert report["veto_reasons"] == []
    assert report["warnings"] == []
    assert report["timezone_consistent"] is True
    assert report["neighbor_summary"]["proxy"] == 0
    assert "scamalytics" in report["review_links"]


def test_claude_audit_never_passes_when_ipapi_or_ipapi_is_rate_limited():
    ip = "8.8.4.41"
    report = evaluate_claude_audit(
        ip,
        ipinfo_data={"country": "US", "timezone": "America/New_York", "anycast": False},
        ipapi_batch=[],
        ipapi_is_data={"error": "Too many requests"},
        rdap_data={
            "startAddress": "8.8.4.0",
            "endAddress": "8.8.4.255",
            "handle": "NET-DC-1",
            "name": "CLEAN-LOOKING-RDAP",
        },
    )
    assert report["deep_checked"] is False
    assert report["verdict"] != "pass"
    assert report["timezone_consistent"] is None
    assert any("ip-api.com" in w for w in report["warnings"])
    assert any("ipapi.is" in w for w in report["warnings"])
    assert any("单数据源返回时区" in w for w in report["warnings"])


def test_claude_audit_southern_hemisphere_dst_and_iana_aliases_do_not_false_veto():
    # Australia/Adelaide (UTC+9:30 standard, +10:30 summer DST) vs Australia/Perth (UTC+8:00)
    # Standard drift is 1.5h (< 2.0h), so it must warn, NEVER false-veto!
    drift_au = timezone_drift_hours({"ipinfo": "Australia/Adelaide", "ip-api": "Australia/Perth"})
    assert drift_au == 1.5
    au_report = evaluate_claude_audit(
        "1.1.1.1",
        ipinfo_data={"country": "AU", "timezone": "Australia/Adelaide"},
        ipapi_batch=[
            {"status": "success", "query": addr, "countryCode": "AU", "timezone": "Australia/Perth", "proxy": False, "hosting": False}
            for addr in build_neighbor_ips("1.1.1.1")
        ],
        ipapi_is_data={
            "location": {"country_code": "AU", "timezone": "Australia/Adelaide"},
            "is_proxy": False,
            "is_vpn": False,
            "is_datacenter": False,
            "is_tor": False,
        },
    )
    assert au_report["verdict"] == "warn"
    assert not any("跨库时区严重分裂" in r for r in au_report["veto_reasons"])

    # Historical IANA aliases should canonicalize cleanly with 0 drift and timezone_consistent=True.
    assert canonicalize_timezone("Asia/Calcutta") == "Asia/Kolkata"
    assert canonicalize_timezone("Asia/Saigon") == "Asia/Ho_Chi_Minh"
    assert canonicalize_timezone("Europe/Kiev") == "Europe/Kyiv"
    assert canonicalize_timezone("US/Eastern") == "America/New_York"

    alias_report = evaluate_claude_audit(
        "8.8.4.42",
        ipinfo_data={"country": "US", "timezone": "US/Eastern"},
        ipapi_batch=[
            {"status": "success", "query": addr, "countryCode": "US", "timezone": "America/New_York", "proxy": False, "hosting": False}
            for addr in build_neighbor_ips("8.8.4.42")
        ],
        ipapi_is_data={
            "asn": {"asn": 64512, "org": "ISP", "type": "isp"},
            "company": {"name": "ISP", "type": "isp"},
            "location": {"country_code": "US", "timezone": "America/New_York"},
            "is_proxy": False,
            "is_vpn": False,
            "is_datacenter": False,
            "is_tor": False,
        },
    )
    assert alias_report["timezone_consistent"] is True
    assert alias_report["verdict"] == "pass"


def test_claude_audit_vetoes_neighbor_pool_contamination_even_if_target_clean():
    ip = "8.8.4.40"
    probes = build_neighbor_ips(ip)
    batch = []
    for addr in probes:
        is_target = addr == ip
        batch.append({
            "status": "success",
            "query": addr,
            "countryCode": "US",
            "timezone": "America/New_York",
            "proxy": False if is_target else True,
            "hosting": False,
        })
    report = evaluate_claude_audit(ip, ipapi_batch=batch, ipinfo_data={"timezone": "America/New_York"})
    assert report["verdict"] == "veto"
    assert any("邻居大面积 proxy=true" in r for r in report["veto_reasons"])


def test_claude_audit_vetoes_cross_coast_timezone_split():
    drift = timezone_drift_hours({"ipinfo": "America/New_York", "ip-api": "America/Los_Angeles"})
    assert drift == 3.0
    report = evaluate_claude_audit(
        "8.8.4.50",
        ipinfo_data={"country": "US", "timezone": "America/New_York"},
        ipapi_is_data={
            "location": {"country_code": "US", "timezone": "America/Los_Angeles"},
            "is_proxy": False,
            "is_vpn": False,
            "is_datacenter": False,
            "is_tor": False,
        },
    )
    assert report["verdict"] == "veto"
    assert report["timezone_consistent"] is False
    assert any("跨库时区严重分裂" in r for r in report["veto_reasons"])


def test_claude_audit_warns_on_1990s_legacy_rdap_and_spares_modern_6digit_asn():
    legacy = evaluate_claude_audit(
        "8.8.4.60",
        ipinfo_data={"country": "US", "timezone": "America/New_York"},
        rdap_data={
            "startAddress": "8.8.4.0",
            "endAddress": "8.8.4.255",
            "handle": "NET-LEGACY",
            "name": "ORG-LEGACY-1994",
            "events": [{"eventAction": "registration", "eventDate": "1994-01-06T00:00:00Z"}],
            "entities": [
                {
                    "handle": "ORG-TOP",
                    "entities": [{"vcardArray": ["vcard", [["fn", {}, "text", "Nested Abuse Team"]]]}],
                }
            ],
        },
    )
    assert legacy["rdap_summary"]["legacy_suspect"] is True
    assert "ORG-TOP" in legacy["rdap_summary"]["entities"]
    assert "Nested Abuse Team" in legacy["rdap_summary"]["entities"]
    assert any("1990s/LEGACY" in w for w in legacy["warnings"])

    modern_asn = evaluate_claude_audit(
        "8.8.4.62",
        ipinfo_data={"country": "US", "timezone": "America/New_York"},
        rdap_data={
            "startAddress": "8.8.4.0",
            "endAddress": "8.8.4.255",
            "handle": "NET-MODERN",
            "name": "AS199524-FIBER",
            "events": [{"eventAction": "registration", "eventDate": "2021-05-01T00:00:00Z"}],
            "entities": [{"handle": "RIPE-MNT"}],
        },
    )
    assert modern_asn["rdap_summary"]["legacy_suspect"] is False
    assert modern_asn["rdap_summary"]["entities"] == "RIPE-MNT"

    hk_node = evaluate_claude_audit(
        "8.8.4.61",
        node={"geo": "Hong Kong, HK", "quality_sources": [{"source": "scamalytics", "risk_score": 27}]},
    )
    assert hk_node["verdict"] == "veto"
    assert any("HK" in r for r in hk_node["veto_reasons"])
    assert any("Scamalytics" in r for r in hk_node["veto_reasons"])


def test_claude_audit_custom_blocked_cidrs_and_async_checker():
    ip = "8.8.4.70"

    async def fake_requester(method, url, *, json_body=None, expect_json=True, proxy=None, timeout=10.0):
        if "ipinfo.io" in url:
            return 200, {"ip": ip, "country": "US", "timezone": "America/New_York", "anycast": False}
        if "ip-api.com/batch" in url:
            return 200, [
                {"status": "success", "query": item["query"], "countryCode": "US", "timezone": "America/New_York", "proxy": False, "hosting": False}
                for item in (json_body or [])
            ]
        if "api.ipapi.is" in url:
            return 200, {"location": {"country_code": "US", "timezone": "America/New_York"}, "is_proxy": False, "is_vpn": False, "is_datacenter": False, "is_tor": False}
        if "rdap.org" in url:
            return 200, {"startAddress": "8.8.4.0", "endAddress": "8.8.4.255", "handle": "NET-1", "name": "CLEAN-ISP"}
        return 404, None

    checker = ClaudePurityChecker(requester=fake_requester, retry_base_delay=0.0, chunk_delay=0.0)
    clean_res = asyncio.run(checker.check_standalone_ip(ip, include_quality_sources=False))
    assert clean_res["verdict"] == "pass"

    blocked_res = asyncio.run(
        checker.check_standalone_ip(ip, blocked_cidrs=["8.8.4.0/24"], include_quality_sources=False)
    )
    assert blocked_res["verdict"] == "veto"
    assert any("8.8.4.0/24" in r for r in blocked_res["veto_reasons"])
