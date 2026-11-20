"""Safety and ranking tests for evidence-based node recommendations."""
from __future__ import annotations

import json
import math

import pytest

from core.node_recommendations import (
    name_matches_region,
    normalize_region,
    recommend_nodes,
)


def _result(
    *,
    ip: str = "8.8.8.8",
    geo: str = "Singapore, SG",
    pure_score=4,
    source: str = "ping0",
    delay=40,
    **extra,
):
    result = {
        "ip": ip,
        "source": source,
        "pure_score": pure_score,
        "geo": geo,
        "multi_sources": ["dnsbl"],
        "dnsbl_blacklisted": False,
        "dnsbl_status": "clear",
        "dnsbl_checked_zones": ["zone-a", "zone-b"],
        "multi_errors": [],
        "ipqs_veto": False,
        "is_tor": False,
        "_delay": delay,
    }
    result.update(extra)
    return result


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("新加坡", "SG"),
        ("Singapore", "SG"),
        ("sg", "SG"),
        ("SGP", "SG"),
        ("🇸🇬", "SG"),
        ("日本", "JP"),
        ("JP", "JP"),
        ("JPN", "JP"),
    ],
)
def test_normalize_region_accepts_localized_names_codes_and_flags(query, expected):
    assert normalize_region(query) == expected


def test_region_name_matching_uses_region_tokens_without_country_code_substrings():
    assert name_matches_region("🇸🇬 新加坡高速", "SG")
    assert name_matches_region("Singapore Premium", "SG")
    assert name_matches_region("JP Tokyo", "JP")
    assert name_matches_region("日本-东京", "JP")
    assert not name_matches_region("AUS-Residential", "US")
    assert not name_matches_region("Tokyo-JP", "SG")


def test_candidate_name_cannot_override_measured_geo():
    rows = {
        "🇸🇬 Singapore label but actually US": _result(geo="Los Angeles, US"),
        "Singapore measured": _result(ip="1.1.1.1", geo="Singapore, SG"),
    }
    out = recommend_nodes(rows, "SG")
    names = [item["name"] for item in out["recommendations"]]
    assert "🇸🇬 Singapore label but actually US" not in names
    assert names == ["Singapore measured"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"geo": ""},
        {"geo": "Singapore"},  # city/name without a country code is ambiguous
        {"pure_score": "?"},
        {"multi_sources": []},
        {"multi_sources": ["ipapi"], "dnsbl_blacklisted": False},
        {"dnsbl_blacklisted": None},
        {"dnsbl_status": None},
        {"dnsbl_status": "unknown"},
        {"dnsbl_checked_zones": ["zone-a"]},
        {"dnsbl_checked_zones": []},
    ],
)
def test_missing_required_evidence_abstains(overrides):
    out = recommend_nodes({"SG candidate": _result(**overrides)}, "SG")
    assert out["recommendations"] == []
    assert out["checked_count"] == 1


@pytest.mark.parametrize("score", [-0.1, 20.1, math.nan, math.inf, -math.inf, True, False])
def test_invalid_or_out_of_range_pure_score_is_not_recommended(score):
    out = recommend_nodes({"SG node": _result(pure_score=score)}, "SG")
    assert out["recommendations"] == []


@pytest.mark.parametrize("source", ["", "failed", "ipapi", "browser"])
def test_source_must_be_a_purity_measurement(source):
    out = recommend_nodes({"SG node": _result(source=source)}, "SG")
    assert out["recommendations"] == []


def test_invalid_ip_and_unknown_risk_are_not_recommended():
    rows = {
        "bad IP": _result(ip="❓"),
        "no risk evidence": _result(pure_score=None),
    }
    out = recommend_nodes(rows, "SG")
    assert out["recommendations"] == []


def test_dnsbl_hit_and_high_risk_score_are_excluded():
    rows = {
        "blacklisted": _result(ip="9.9.9.9", dnsbl_blacklisted=True),
        "risk over limit": _result(
            ip="208.67.222.222", pure_score=0, is_datacenter=True, is_proxy_votes=2
        ),
    }
    out = recommend_nodes(rows, "SG")
    assert out["recommendations"] == []
    assert out["excluded"]


@pytest.mark.parametrize("flag", ["is_tor", "ipqs_veto"])
def test_veto_flags_exclude_even_when_risk_score_alone_would_pass(flag):
    out = recommend_nodes({"SG node": _result(pure_score=0, **{flag: True})}, "SG")
    assert out["recommendations"] == []


@pytest.mark.parametrize("field", ["abuse_score", "ipqs_fraud_score"])
def test_measured_abuse_or_fraud_score_at_threshold_excludes(field):
    out = recommend_nodes({"SG node": _result(**{field: 50})}, "SG")
    assert out["recommendations"] == []


def test_deduplicates_same_exit_ip_and_orders_by_risk_purity_then_delay():
    rows = {
        "higher risk last": _result(ip="8.8.4.4", pure_score=20, delay=1, is_datacenter=True),
        "slow but clean": _result(ip="1.1.1.1", pure_score=4, delay=90),
        "fast clean": _result(ip="8.8.8.8", pure_score=4, delay=15),
        "duplicate exit": _result(ip="9.9.9.9", pure_score=0, delay=1),
        "missing delay": _result(ip="208.67.222.222", pure_score=4, delay=None),
    }
    out = recommend_nodes(rows, "SG", limit=10)
    items = out["recommendations"]
    assert [item["name"] for item in items] == [
        "duplicate exit",
        "fast clean",
        "slow but clean",
        "missing delay",
        "higher risk last",
    ]
    assert len({item["ip"] for item in items}) == len(items)
    assert items[0]["pure_score"] == 0
    assert isinstance(items[0]["pure_score"], (int, float))
    assert items[0]["delay_ms"] == 1
    assert items[-2]["delay_ms"] is None
    assert isinstance(items[0]["risk_score"], int)
    assert isinstance(items[0]["reasons"], list)


def test_same_ip_competitors_keep_only_the_lower_risk_candidate():
    rows = {
        "lower risk candidate": _result(ip="9.9.9.9", pure_score=2, delay=80),
        "higher risk same exit": _result(ip="9.9.9.9", pure_score=10, delay=5),
    }
    items = recommend_nodes(rows, "SG")["recommendations"]
    assert [item["name"] for item in items] == ["lower risk candidate"]


@pytest.mark.parametrize("delay", [0, -1, math.nan, math.inf, "not-a-delay"])
def test_invalid_delay_sorts_after_valid_delay_and_is_reported_missing(delay):
    rows = {
        "invalid delay": _result(ip="8.8.4.4", delay=delay),
        "valid delay": _result(ip="1.1.1.1", delay=100),
    }
    items = recommend_nodes(rows, "SG")["recommendations"]
    assert [item["name"] for item in items] == ["valid delay", "invalid delay"]
    assert items[1]["delay_ms"] is None


@pytest.mark.parametrize("limit", [0, -1, 11, 100])
def test_limit_outside_supported_range_raises(limit):
    with pytest.raises(ValueError):
        recommend_nodes({}, "SG", limit=limit)


def test_no_qualified_nodes_returns_empty_recommendations():
    out = recommend_nodes({"wrong geo": _result(geo="Tokyo, JP")}, "SG")
    assert out["recommendations"] == []
    assert out["checked_count"] == 1


def test_recommendation_output_does_not_echo_proxy_configuration_or_secrets():
    secret = "TEST-ONLY-PROXY-PASSWORD"
    rows = {
        "SG node": _result(
            proxy_config={"password": secret, "server": "private.example"},
            original_yaml=f"password: {secret}",
        )
    }
    serialized = json.dumps(recommend_nodes(rows, "SG"), ensure_ascii=False)
    assert secret not in serialized
    assert "proxy_config" not in serialized
    assert "private.example" not in serialized
