"""Offline tests for DNSBL answer classification and coverage semantics."""
from __future__ import annotations

import asyncio

import pytest

from core.sources import dnsbl
from core.sources.dnsbl import DNSBLSource


def _run_check(source: DNSBLSource):
    return asyncio.run(source.check("8.8.8.8"))


def test_all_timeout_results_are_unknown_and_have_no_successful_coverage(monkeypatch):
    source = DNSBLSource(zones=["one.test", "two.test", "three.test"])

    def timeout(_reversed_ip, _zone):
        return None, "timeout", "unknown"

    monkeypatch.setattr(source, "_query_zone", timeout)
    result = _run_check(source)

    assert result == {
        "hits": [],
        "reasons": {},
        "status": "unknown",
        "checked_zones": [],
        "unknown_zones": ["one.test", "two.test", "three.test"],
    }


def test_two_clear_zones_plus_unknown_meet_clear_coverage(monkeypatch):
    source = DNSBLSource(zones=["clear-a.test", "clear-b.test", "timeout.test"])
    outcomes = {
        "clear-a.test": (None, None, "clear"),
        "clear-b.test": (None, None, "clear"),
        "timeout.test": (None, "timeout", "unknown"),
    }
    monkeypatch.setattr(source, "_query_zone", lambda _ip, zone: outcomes[zone])

    result = _run_check(source)

    assert result["status"] == "clear"
    assert result["checked_zones"] == ["clear-a.test", "clear-b.test"]
    assert result["unknown_zones"] == ["timeout.test"]
    assert result["hits"] == []


def test_one_clear_zone_is_insufficient_for_clear_status(monkeypatch):
    source = DNSBLSource(zones=["clear.test", "unknown.test"])
    outcomes = {
        "clear.test": (None, None, "clear"),
        "unknown.test": (None, "resolver failure", "unknown"),
    }
    monkeypatch.setattr(source, "_query_zone", lambda _ip, zone: outcomes[zone])

    result = _run_check(source)

    assert result["status"] == "unknown"
    assert result["checked_zones"] == ["clear.test"]
    assert result["unknown_zones"] == ["unknown.test"]


def test_any_listing_hit_takes_priority_over_clear_coverage(monkeypatch):
    source = DNSBLSource(zones=["clear-a.test", "clear-b.test", "listed.test"])
    outcomes = {
        "clear-a.test": (None, None, "clear"),
        "clear-b.test": (None, None, "clear"),
        "listed.test": ("listed.test", "test listing", "hit"),
    }
    monkeypatch.setattr(source, "_query_zone", lambda _ip, zone: outcomes[zone])

    result = _run_check(source)

    assert result["status"] == "hit"
    assert result["hits"] == ["listed.test"]
    assert result["reasons"] == {"listed.test": "test listing"}
    assert result["checked_zones"] == ["clear-a.test", "clear-b.test", "listed.test"]


def test_blocked_resolver_answer_is_unknown_not_clear(monkeypatch):
    class Answer:
        def to_text(self):
            return "127.255.255.1"

    class Resolver:
        timeout = None
        lifetime = None

        def resolve(self, _query, record_type):
            assert record_type == "A"
            return [Answer()]

    monkeypatch.setattr(dnsbl.dns.resolver, "Resolver", Resolver)
    source = DNSBLSource(zones=["blocked.test"])

    result = _run_check(source)

    assert result["hits"] == []
    assert result["status"] == "unknown"
    assert result["checked_zones"] == []
    assert result["unknown_zones"] == ["blocked.test"]


def test_fake_ip_hijack_falls_back_to_doh_for_true_clear_and_hit(monkeypatch):
    class FakeIpAnswer:
        def to_text(self):
            return "198.18.1.114"

    class FakeIpResolver:
        timeout = None
        lifetime = None

        def resolve(self, _query, record_type):
            assert record_type == "A"
            return [FakeIpAnswer()]

    monkeypatch.setattr(dnsbl.dns.resolver, "Resolver", FakeIpResolver)
    source = DNSBLSource(zones=["clear-doh.test", "hit-doh.test", "blocked-doh.test"])

    def fake_doh_json(qname, qtype):
        if qname.endswith("clear-doh.test"):
            return {"Status": 3}
        if qname.endswith("hit-doh.test"):
            if qtype == "A":
                return {"Status": 0, "Answer": [{"type": 1, "data": "127.0.0.2"}]}
            return {"Status": 0, "Answer": [{"type": 16, "data": '"Listed on SBL"'}]}
        return {"Status": 0, "Answer": [{"type": 1, "data": "127.255.255.254"}]}

    monkeypatch.setattr(source, "_doh_json", fake_doh_json)
    result = _run_check(source)

    assert result["status"] == "hit"
    assert result["hits"] == ["hit-doh.test"]
    assert result["reasons"] == {"hit-doh.test": "Listed on SBL"}
    assert result["checked_zones"] == ["clear-doh.test", "hit-doh.test"]
    assert result["unknown_zones"] == ["blocked-doh.test"]
