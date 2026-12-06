"""Tutorial source evidence stays distinct, IP-bound, and conservative."""
import asyncio

import pytest

from core.sources.document_quality import DocumentQualitySources, SITES, parse_result, quality_summary
from core.ip_checker import IPChecker

IP = "8.8.8.8"


def test_scamalytics_and_ip2location_parse_type_and_zero_score_without_mixing_direction():
    scam = '<h1>8.8.8.8 Fraud Risk</h1><div>Fraud Score: 0</div><table><tr><th>Datacenter</th><td><div>Yes</div></td></tr></table>'
    location = '<table><tr><th><strong>IP Address</strong></th><td>8.8.8.8</td></tr><tr><th>Usage Type</th><td>(DCH) Data Center/Web Hosting/Transit</td></tr><tr><th>Fraud Score</th><td>15</td></tr></table>'
    for source, body, risk in (("scamalytics", scam, 0), ("ip2location", location, 15)):
        row = parse_result(source, IP, body)
        assert row["risk_score"] == risk
        assert row["ip_type"] == "数据中心"
        assert row["status"] == "ok"
        assert parse_result(source, "1.1.1.1", body)["status"] == "unknown"


def test_coffee_trust_is_not_inverted_or_called_pollution():
    row = parse_result("netcoffee", IP, {"ip": IP, "trust_score": 85, "isResidential": True})
    assert row["risk_score"] is None
    assert row["trust_score"] == 85
    assert "信任85/100↑" in quality_summary([row])["quality_risk"]
    assert row["source_view"] == "ip-score"
    assert row["url"] == f"https://ip.net.coffee/ip/{IP}"


def test_netcoffee_ip_score_page_response_matches_residential_example():
    row = parse_result("netcoffee", "198.51.100.237", {
        "ip": "198.51.100.237", "trust_score": 100, "isResidential": True,
        "is_datacenter": False, "company_type": "isp", "asn_kind": "residential",
    })
    assert row["status"] == "ok" and row["trust_score"] == 100
    assert row["ip_type"] == "住宅" and row["asn_type"] == "residential"
    assert row["risk_score"] is None


def test_netcoffee_queries_ip_score_endpoint_not_claude_endpoint(monkeypatch):
    import core.sources.document_quality as module
    urls = []

    class FakeSession:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def get(self, url):
            urls.append(url)
            class Response:
                status_code = 200
                def json(self): return {"ip": IP, "trust_score": 100, "isResidential": True}
            return Response()

    monkeypatch.setattr(module, "Session", FakeSession)
    row = DocumentQualitySources._lookup("netcoffee", IP, None)
    assert urls == [f"https://ip.net.coffee/api/ip/lookup/{IP}"]
    assert row["trust_score"] == 100 and row["ip_type"] == "住宅"


def test_ipinfo_org_does_not_imply_a_residential_type_or_zero_risk():
    row = parse_result("ipinfo", IP, {"ip": IP, "org": "AS123 ISP Ltd"})
    assert row["status"] == "partial"
    assert row["risk_score"] is None and row["ip_type"] is None
    typed = parse_result("ipinfo", IP, {"ip": IP, "asn": {"type": "isp"}})
    assert typed["ip_type"] == "ISP 网络（未证实住宅）"
    assert parse_result("ippure", IP, {"ip": IP, "isResidential": False})["ip_type"] == "非住宅（未细分）"


def test_ipinfo_public_page_type_needs_the_requested_ip_in_title():
    page = '<title>8.8.8.8 | Mountain View, AS15169 | IPinfo</title><table><tr><td>AS Type</td><td>Hosting</td></tr></table>'
    row = parse_result("ipinfo", IP, page)
    assert row["status"] == "ok" and row["ip_type"] == "数据中心"
    assert row["risk_score"] is None
    assert parse_result("ipinfo", "1.1.1.1", page)["ip_type"] is None


@pytest.mark.parametrize("value", [True, False, -1, 101, float("nan"), float("inf"), "unavailable"])
def test_invalid_score_is_never_clean_zero(value):
    row = parse_result("ippure", IP, {"ip": IP, "fraudScore": value})
    assert row["risk_score"] is None


def test_challenge_and_different_ip_are_unknown():
    assert parse_result("scamalytics", IP, '<html>Verify you are human</html>')["status"] == "unknown"
    assert parse_result("netcoffee", IP, {"ip": "1.1.1.1", "trust_score": 100})["trust_score"] is None


def test_public_queries_are_deduplicated_for_shared_egress_and_always_list_all_sites(monkeypatch):
    async def scenario():
        source = DocumentQualitySources()
        calls = []

        def lookup(name, ip, proxy):
            calls.append(name)
            return parse_result(name, ip, {})

        monkeypatch.setattr(source, "_lookup", lookup)
        primary = {"source": "ippure", "ip": IP, "pure_score": "5%", "ip_attr": "住宅"}
        first, second = await asyncio.gather(
            source.check(IP, None, primary, None), source.check(IP, None, primary, None)
        )
        assert {row["source"] for row in first} == set(SITES)
        assert len(calls) == 4
        assert first == second
        assert first[0]["risk_score"] == 5
        await source.check(IP, None, primary, None)
        assert len(calls) == 4

    asyncio.run(scenario())


def test_fast_production_option_attaches_evidence_without_replacing_primary_score(monkeypatch):
    checker = IPChecker()

    async def base(*args):
        return {"ip": IP, "pure_score": "8%", "source": "ippure"}

    async def checks(*args):
        return [parse_result("netcoffee", IP, {"ip": IP, "trust_score": 77})]

    monkeypatch.setattr(checker, "_check_fast_impl", base)
    monkeypatch.setattr(checker.document_quality, "check", checks)
    result = asyncio.run(checker.check_fast(enable_multi=False, dns_leak_enabled=False, document_sources=True))
    assert result["pure_score"] == "8%"
    assert result["quality_sources"][0]["trust_score"] == 77
    assert "信任77/100↑" in result["quality_risk"]


def test_missing_ippure_type_fields_remain_unknown(monkeypatch):
    import core.sources.ippure as module

    class FakeSession:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def get(self, url):
            class Response:
                status_code = 200

                def json(self):
                    return {"ip": IP, "fraudScore": 8}
            return Response()

    monkeypatch.setattr(module, "Session", FakeSession)
    result = module.IPPureSource()._check_sync()
    assert result["ip_attr"] == "❓" and result["ip_src"] == "❓"


def test_one_provider_failure_is_isolated_and_does_not_expose_raw_exception(monkeypatch):
    async def scenario():
        source = DocumentQualitySources()

        def failing_lookup(*args):
            raise RuntimeError("TEST-ONLY-PRIVATE-CREDENTIAL")

        monkeypatch.setattr(source, "_lookup", failing_lookup)
        rows = await source.check(IP, None, {"source": "ippure", "ip": IP, "pure_score": "8%"}, None)
        assert rows[0]["risk_score"] == 8
        assert all(row["risk_score"] is None for row in rows[1:])
        assert len(rows) == 5 and "TEST-ONLY-PRIVATE-CREDENTIAL" not in str(rows)

    asyncio.run(scenario())


def test_web_and_history_keep_source_evidence_without_proxy_configuration():
    import routers.api as api
    from core.history import _extract_nodes
    from core.privacy import public_data

    rows = [parse_result("netcoffee", IP, {"ip": IP, "trust_score": 70})]
    node = api._make_node_data(0, "Demo", {"password": "TEST-ONLY-PROXY"}, {
        "ip": IP, "source": "ippure", "pure_score": "8%", "quality_sources": rows,
        "dnsbl_status": "clear", "dnsbl_checked_zones": ["one", "two"], "is_tor": False,
        **quality_summary(rows),
    })
    assert public_data(node)["quality_sources"] == rows
    assert public_data(node)["dnsbl_status"] == "clear"
    assert public_data(node)["dnsbl_checked_zones"] == ["one", "two"]
    assert "TEST-ONLY-PROXY" not in str(public_data(node))
    assert _extract_nodes([node])[0]["quality_sources"] == rows
