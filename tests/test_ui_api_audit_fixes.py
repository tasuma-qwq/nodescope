"""Comprehensive offline regression tests for Web API, lifecycle locks, isolated recheck & privacy."""
from __future__ import annotations

import asyncio
import json
import shutil
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

import routers.api as api
import web
from core.privacy import public_data
from schemas import ClaudeAuditNodesRequest, RecheckRequest, SubscriptionUrlRequest
from state import AppState
from tests.fakes import DEMO_YAML, DemoChecker, DemoController

SECRET_TOKEN = "SYNTHETIC-SECRET-TOKEN-42"
PRIVATE_GROUP = "CORP-INTERNAL-SELECTOR-GROUP"


def _make_measured_node(node_id: int = 0, name: str = "HK 01", *, deep_checked: bool = False):
    node = api._make_node_data(
        node_id,
        name,
        {
            "name": name,
            "type": "ss",
            "server": "198.51.100.10",
            "port": 443,
            "cipher": "aes-128-gcm",
            "password": "synthetic-node-password",
        },
        {
            "ip": "8.8.8.8",
            "source": "ippure",
            "pure_score": "5%",
            "ip_attr": "住宅",
            "ip_src": "原生",
            "geo": "Los Angeles, US",
            "isp": "Example ISP",
            "asn": "AS15169",
        },
        delay_ms=120,
    )
    if deep_checked:
        node["claude_audit"]["deep_checked"] = True
        node["claude_audit"]["verdict"] = "pass"
        node["claude_audit"]["label"] = "✅ 初筛通过"
    return node


def test_recheck_url_subscription_uses_ephemeral_never_live_clash_and_preserves_delay_and_claude_deep(monkeypatch):
    app_state = AppState()
    app_state.checker = SimpleNamespace(
        headless=True,
        clear_cache=lambda: None,
        stop=lambda: asyncio.sleep(0),
        check_fast=lambda *a, **kw: asyncio.sleep(
            0,
            result={
                "ip": "8.8.4.4",
                "source": "ippure",
                "pure_score": "6%",
                "ip_attr": "住宅",
                "ip_src": "原生",
                "geo": "Seattle, US",
            },
        ),
    )
    app_state.nodes = [_make_measured_node(0, "US Static 01", deep_checked=True)]
    app_state.original_yaml = {
        "proxies": [app_state.nodes[0]["proxy_config"]],
        "proxy-groups": [{"name": "Proxy", "type": "select", "proxies": ["US Static 01"]}],
    }
    app_state.run_config = {"_url_subscription": True, "fast_mode": True}

    def forbid_live_clash(*args, **kwargs):
        raise AssertionError("URL subscription recheck must NEVER instantiate live ClashController")

    runner_calls = []

    class FakeEphemeralRunner:
        def __init__(self, all_proxies, target_names, *, binary=None, proxy_groups=None):
            runner_calls.append({
                "proxies": [p["name"] for p in all_proxies],
                "targets": list(target_names),
                "proxy_groups": proxy_groups,
            })
            self.port_by_name = {target_names[0]: 45678}
            self.controller = SimpleNamespace(get_delay=lambda _name: asyncio.sleep(0, result=920))

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return None

    enriched_calls = []

    async def fake_enrich(nodes, *, port_by_name=None, blocked_cidrs=None, app_state=None):
        enriched_calls.append(dict(port_by_name or {}))
        for n in nodes:
            n["claude_audit"] = {
                "ip": n["ip"],
                "verdict": "pass",
                "label": "✅ 初筛通过",
                "deep_checked": True,
                "veto_reasons": [],
                "warnings": [],
            }
        return nodes

    monkeypatch.setattr(api, "state", app_state)
    monkeypatch.setattr(web, "state", app_state)
    monkeypatch.setattr(api, "ClashController", forbid_live_clash)
    monkeypatch.setattr(api, "EphemeralMihomoRunner", FakeEphemeralRunner)
    monkeypatch.setattr(api, "_enrich_claude_nodes", fake_enrich)

    with TestClient(web.app, base_url="http://127.0.0.1:8080") as client:
        resp = client.post("/api/nodes/0/recheck", json={"config": {"fast_mode": True}})

    assert resp.status_code == 200
    body = resp.json()["node"]
    assert runner_calls and runner_calls[0]["targets"] == ["US Static 01"]
    assert runner_calls[0]["proxy_groups"] == [{"name": "Proxy", "type": "select", "proxies": ["US Static 01"]}]
    # High latency >= 800ms must downgrade daily_grade to 'usable', not 'good'
    assert body["delay_ms"] == 920
    assert body["daily_grade"]["daily_status"] == "usable"
    # Deep Claude audit must be refreshed rather than wiped
    assert enriched_calls == [{"US Static 01": 45678}]
    assert body["claude_audit"]["deep_checked"] is True
    assert "proxy_config" not in body


def test_recheck_pasted_yaml_with_same_node_name_does_not_hijack_live_clash(monkeypatch):
    app_state = AppState()
    app_state.checker = DemoChecker()
    n0 = _make_measured_node(0, "HK 01")
    n1 = _make_measured_node(1, "External Only 02")
    app_state.nodes = [n0, n1]
    app_state.original_yaml = {
        "proxies": [n0["proxy_config"], n1["proxy_config"]],
    }
    app_state.run_config = {"fast_mode": True}

    class LiveClashDifferentSub:
        def __init__(self, *args):
            pass

        async def get_configs(self):
            return {"mode": "rule"}

        async def get_proxies(self):
            # Live Clash happens to have a node named 'HK 01', but NOT 'External Only 02'!
            return {
                "GLOBAL": {"type": "Selector", "now": PRIVATE_GROUP, "all": [PRIVATE_GROUP]},
                PRIVATE_GROUP: {"type": "Selector", "now": "HK 01", "all": ["HK 01"]},
                "HK 01": {"type": "ss"},
            }

        async def set_mode(self, mode):
            raise AssertionError("Must NEVER switch live Clash mode for unactivated pasted YAML")

        async def switch_proxy(self, group, name):
            raise AssertionError("Must NEVER switch live Clash proxy for unactivated pasted YAML")

    ephemeral_used = []

    class FakeEphemeralRunner:
        def __init__(self, all_proxies, target_names, **kwargs):
            ephemeral_used.append(list(target_names))
            self.port_by_name = {target_names[0]: 45679}
            self.controller = SimpleNamespace(get_delay=lambda _name: asyncio.sleep(0, result=110))

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return None

    monkeypatch.setattr(api, "state", app_state)
    monkeypatch.setattr(web, "state", app_state)
    monkeypatch.setattr(api, "ClashController", LiveClashDifferentSub)
    monkeypatch.setattr(api, "EphemeralMihomoRunner", FakeEphemeralRunner)

    with TestClient(web.app, base_url="http://127.0.0.1:8080") as client:
        resp = client.post("/api/nodes/0/recheck", json={"config": {"fast_mode": True}})

    assert resp.status_code == 200
    assert ephemeral_used == [["HK 01"]]


def test_recheck_operational_errors_never_return_500_or_leak_group_names(monkeypatch):
    app_state = AppState()
    app_state.checker = DemoChecker()
    app_state.nodes = [_make_measured_node(0, "Missing Node")]
    app_state.run_config = {
        "_current_subscription": True,
        "clash_api_url": "http://127.0.0.1:19097",
        "clash_api_secret": SECRET_TOKEN,
        "selector_name": "MissingGroup",
    }

    class OutOfSyncController:
        def __init__(self, *args):
            pass

        async def get_configs(self):
            return {"mode": "rule"}

        async def get_proxies(self):
            return {
                "GLOBAL": {"type": "Selector", "now": PRIVATE_GROUP, "all": [PRIVATE_GROUP]},
                PRIVATE_GROUP: {"type": "Selector", "now": "Other", "all": ["Other"]},
                "Other": {"type": "ss"},
            }

    monkeypatch.setattr(api, "state", app_state)
    monkeypatch.setattr(web, "state", app_state)
    monkeypatch.setattr(api, "ClashController", OutOfSyncController)

    with TestClient(web.app, base_url="http://127.0.0.1:8080") as client:
        resp = client.post("/api/nodes/0/recheck", json={"config": {}})

    assert resp.status_code == 409
    assert PRIVATE_GROUP not in resp.text
    assert SECRET_TOKEN not in resp.text
    assert not api._busy()


def test_serial_run_check_try_finally_recovers_on_enrich_exception_and_sanitizes_failed_nodes(monkeypatch):
    async def scenario():
        app_state = AppState()
        controllers = []

        class FailingChecker:
            headless = True

            async def check_fast(self, *args, **kwargs):
                raise RuntimeError(f"upstream failed for https://sub.example.com/api?token={SECRET_TOKEN}")

            def clear_cache(self):
                pass

        async def exploding_enrich(*args, **kwargs):
            raise RuntimeError("enrich exploded")

        app_state.checker = FailingChecker()
        app_state.is_running = True
        proxies = [
            {"name": "Demo-A", "type": "ss", "server": "198.51.100.1", "port": 443},
            {"name": "Demo-B", "type": "ss", "server": "198.51.100.2", "port": 443},
        ]
        app_state.nodes = [api._make_failed_node_data(i, p["name"], p) for i, p in enumerate(proxies)]

        def make_ctl(*args):
            c = DemoController()
            controllers.append(c)
            return c

        monkeypatch.setattr(api, "state", app_state)
        monkeypatch.setattr(api, "ClashController", make_ctl)
        monkeypatch.setattr(api, "_enrich_claude_nodes", exploding_enrich)

        await api._run_check(
            proxies,
            {"fast_mode": True, "history_enabled": False, "test_mode": "claude"},
        )

        assert app_state.is_running is False
        assert app_state.is_stopping is False
        assert controllers[0].mode == "rule"
        assert app_state.events[-1]["type"] == "complete"
        # Serial failure branch must populate daily_grade='bad', claude_audit!='pass' and redact URL token
        assert app_state.nodes[0]["daily_grade"]["daily_status"] == "bad"
        assert app_state.nodes[0]["claude_audit"]["verdict"] in ("veto", "unknown")
        assert SECRET_TOKEN not in app_state.nodes[0]["error"]
        assert SECRET_TOKEN not in json.dumps(app_state.events)

    asyncio.run(scenario())


def test_parallel_and_ephemeral_post_batch_errors_do_not_rerun_measured_nodes(monkeypatch):
    async def scenario():
        app_state = AppState()
        check_calls = 0

        class CountingChecker:
            headless = True

            async def check_fast(self, *args, **kwargs):
                nonlocal check_calls
                check_calls += 1
                return {"ip": "1.1.1.1", "source": "ippure", "pure_score": "3%", "geo": "Tokyo, JP"}

            def clear_cache(self):
                pass

        app_state.checker = CountingChecker()
        proxies = [
            {"name": "N1", "type": "ss", "server": "198.51.100.1", "port": 443},
            {"name": "N2", "type": "ss", "server": "198.51.100.2", "port": 443},
        ]
        app_state.original_yaml = {"proxies": proxies}
        app_state.nodes = [
            {"id": i, "name": p["name"], "original_name": p["name"], "status": "pending", "proxy_config": p}
            for i, p in enumerate(proxies)
        ]
        app_state.total = 2
        app_state.is_running = True

        class CleanupErrorRunner:
            def __init__(self, all_proxies, target_names, **kwargs):
                self.port_by_name = {n: 46000 + idx for idx, n in enumerate(target_names)}
                self.controller = SimpleNamespace(get_delay=lambda _n: asyncio.sleep(0, result=80))

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                raise OSError("tempdir locked on exit")

        monkeypatch.setattr(api, "EphemeralMihomoRunner", CleanupErrorRunner)
        handled = await api._run_check_ephemeral(
            proxies, {"history_enabled": False, "test_mode": "daily"}, app_state
        )
        assert handled is True, "post-batch cleanup error must NOT return False and trigger second run"
        assert check_calls == 2
        assert app_state.is_running is False
        assert app_state.events[-1]["type"] == "complete"

    asyncio.run(scenario())


def test_concurrency_locks_cover_start_url_audit_nodes_export_and_stop_sse(monkeypatch, tmp_path):
    async def scenario():
        app_state = AppState()
        app_state.nodes = [_make_measured_node(0, "US 01")]
        app_state.original_yaml = {"proxies": [app_state.nodes[0]["proxy_config"]]}
        monkeypatch.setattr(api, "state", app_state)
        monkeypatch.setattr(api, "EXPORTS_DIR", str(tmp_path / "exports-sub"))

        # 1. Lock during /api/start-url network fetch
        fetch_entered = asyncio.Event()
        fetch_release = asyncio.Event()

        async def slow_fetch(url, **kwargs):
            fetch_entered.set()
            await fetch_release.wait()
            raise ValueError(f"bad port in https://sub.example.com:8443{SECRET_TOKEN}")

        monkeypatch.setattr(api, "fetch_and_parse_subscription", slow_fetch)
        req_url = SubscriptionUrlRequest(subscription_url="https://sub.example.com/sub")
        t_start = asyncio.create_task(api.start_url_check(req_url))
        await fetch_entered.wait()
        assert app_state.is_starting is True and api._busy() is True

        with pytest.raises(api.HTTPException) as conflict_start:
            await api.start_url_check(req_url)
        assert conflict_start.value.status_code == 409

        with pytest.raises(api.HTTPException) as conflict_export:
            await api.export_yaml(api.ExportRequest(node_ids=[0]))
        assert conflict_export.value.status_code == 409

        fetch_release.set()
        with pytest.raises(api.HTTPException) as bad_req:
            await t_start
        assert bad_req.value.status_code == 400
        assert SECRET_TOKEN not in str(bad_req.value.detail)
        assert app_state.is_starting is False and not api._busy()

        # 2. Lock during /api/claude/audit-nodes
        audit_entered = asyncio.Event()
        audit_release = asyncio.Event()

        async def slow_enrich(nodes, **kwargs):
            audit_entered.set()
            await audit_release.wait()
            return nodes

        monkeypatch.setattr(api, "_enrich_claude_nodes", slow_enrich)
        t_audit = asyncio.create_task(api.claude_audit_nodes(ClaudeAuditNodesRequest()))
        await audit_entered.wait()
        assert app_state.is_auditing is True and api._busy() is True
        status_snap = await api.get_status()
        assert status_snap["busy"] is True and status_snap["is_auditing"] is True

        with pytest.raises(api.HTTPException) as dup_audit:
            await api.claude_audit_nodes(ClaudeAuditNodesRequest())
        assert dup_audit.value.status_code == 409

        audit_release.set()
        await t_audit
        assert app_state.is_auditing is False and not api._busy()

        # 3. Export recreates missing EXPORTS_DIR cleanly when idle
        shutil.rmtree(api.EXPORTS_DIR, ignore_errors=True)
        exported = await api.export_yaml(api.ExportRequest(node_ids=[0]))
        assert Path(api.EXPORTS_DIR, api.LATEST_EXPORT).is_file()
        assert exported["subscribe_url"] == "/api/export/subscribe"

        # 4. Stop keeps is_stopping=True until background task finishes and pushes complete
        cleanup_release = asyncio.Event()

        async def restoring_runner():
            await cleanup_release.wait()
            api._finalize_check({"history_enabled": False}, app_state)

        app_state.events = []
        app_state.is_running = True
        app_state.task = asyncio.create_task(restoring_runner())
        stop_res = await api.stop_check()
        assert stop_res["is_stopping"] is True
        assert app_state.is_stopping is True and api._busy() is True

        cleanup_release.set()
        await app_state.task
        assert app_state.is_stopping is False and not api._busy()
        assert [e["type"] for e in app_state.events] == ["stopped", "complete"]

    asyncio.run(scenario())


def test_current_subscription_preserves_traffic_userinfo_and_privacy_strips_private_keys(monkeypatch, tmp_path):
    import one_click_check as cli

    (tmp_path / "profiles").mkdir()
    (tmp_path / "profiles.yaml").write_text(
        "current: u1\nitems:\n  - uid: u1\n    type: remote\n    file: sub.yaml\n"
        "    extra:\n      upload: 100\n      download: 2048\n      total: 1048576\n      expire: 1893456000\n",
        encoding="utf-8",
    )
    (tmp_path / "profiles" / "sub.yaml").write_text(
        "proxies:\n"
        "  - {name: '剩余流量：99 GB', type: ss, server: 198.51.100.1, port: 443, cipher: aes-128-gcm, password: p}\n"
        "  - {name: 'US Node 1', type: ss, server: 198.51.100.2, port: 443, cipher: aes-128-gcm, password: p}\n"
        "proxy-groups:\n"
        "  - {name: Proxy, type: select, proxies: ['剩余流量：99 GB', 'US Node 1', DIRECT]}\n",
        encoding="utf-8",
    )
    (tmp_path / "clash-verge.yaml").write_text(
        "external-controller: 127.0.0.1:9097\nsecret: s\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(cli, "APP_ROOT", tmp_path)

    data, conn = api._read_current_subscription()
    assert [p["name"] for p in data["proxies"]] == ["US Node 1"]
    assert data["proxy-groups"][0]["proxies"] == ["US Node 1", "DIRECT"]
    assert data["_userinfo"] == "upload=100; download=2048; total=1048576; expire=1893456000"
    assert conn["clash_api_url"] == "http://127.0.0.1:9097"

    # Privacy boundary strips _proxy_groups and _userinfo
    filtered = public_data({"ok": 1, "_proxy_groups": ["x"], "_userinfo": "u", "proxy_config": {"p": 1}})
    assert filtered == {"ok": 1}

    # Schemas enforce max_length bounds (422)
    with TestClient(web.app, base_url="http://127.0.0.1:8080") as client:
        too_many = client.post("/api/export", json={"node_ids": list(range(10_005))})
        assert too_many.status_code == 422


def test_check_my_ip_combines_direct_egress_purity_claude_audit_and_privacy_sanitization(monkeypatch):
    app_state = AppState()
    existing_node = _make_measured_node(0, "Existing Node")
    app_state.nodes = [existing_node]
    check_fast_calls = []

    async def fake_check_fast(proxy=None, **kwargs):
        check_fast_calls.append({"proxy": proxy, **kwargs})
        return {
            "ip": "8.8.4.4",
            "source": "ippure",
            "pure_score": "6%",
            "ip_attr": "住宅",
            "ip_src": "原生",
            "geo": "Los Angeles, US",
            "isp": "Example Fiber ISP",
            "asn": "AS64512",
            "dnsbl_blacklisted": False,
            "dnsbl_hits": [],
            "dnsbl_status": "clear",
            "dnsbl_checked_zones": ["zen.spamhaus.org", "bl.spamcop.net"],
            "dns_leak": False,
            "dns_leak_state": "safe",
            "dns_ip": "8.8.8.8",
            "quality_sources": [
                {
                    "source": "ippure",
                    "title": "IPPure",
                    "url": "https://ippure.com/",
                    "status": "ok",
                    "risk_score": 6.0,
                    "ip_type": "住宅",
                },
                {
                    "source": "scamalytics",
                    "title": "Scamalytics",
                    "url": "https://scamalytics.com/ip/8.8.4.4",
                    "status": "ok",
                    "risk_score": 4.0,
                    "ip_type": "住宅",
                },
            ],
            "_private_debug": SECRET_TOKEN,
        }

    app_state.checker = SimpleNamespace(
        headless=True,
        clear_cache=lambda: None,
        stop=lambda: asyncio.sleep(0),
        check_fast=fake_check_fast,
    )

    standalone_calls = []

    async def fake_standalone(self, ip, *, blocked_cidrs=None, include_quality_sources=True):
        standalone_calls.append({
            "ip": ip,
            "blocked_cidrs": list(blocked_cidrs or []),
            "include_quality_sources": include_quality_sources,
        })
        return {
            "ip": ip,
            "verdict": "pass",
            "label": "✅ 初筛通过",
            "deep_checked": True,
            "veto_reasons": [],
            "warnings": [],
            "neighbor_summary": {"total": 7, "proxy": 0, "hosting": 0, "text": "0/7 全绿"},
            "timezones": {"ipinfo": "America/Los_Angeles", "ip-api": "America/Los_Angeles"},
            "timezone_consistent": True,
            "timezone_drift_hours": 0.0,
            "timezone_text": "一致 (America/Los_Angeles)",
            "rdap_summary": {
                "range": "203.0.113.0 - 203.0.113.255",
                "handle": "NET-ISP-1",
                "name": "EXAMPLE-FIBER",
                "entities": "Example Fiber ISP",
                "registration": "2018-01-01T00:00:00Z",
                "last_changed": "",
                "legacy_suspect": False,
            },
            "ipapi_is_summary": {"asn": "AS64512 (Example Fiber ISP) [isp]", "company": "Example Fiber ISP [isp]", "flags": {}},
            "claude_endpoint": {"trace_ip": "", "trace_loc": "", "ip_match": None, "unlock_status": ""},
            "review_links": {"ipinfo": f"https://ipinfo.io/{ip}"},
            "quality_sources": [],
        }

    async def fake_trace(self, proxy=None):
        assert proxy is None
        return {"ip": "8.8.4.4", "loc": "US"}

    monkeypatch.setattr(api, "state", app_state)
    monkeypatch.setattr(web, "state", app_state)
    monkeypatch.setattr(api.ClaudePurityChecker, "check_standalone_ip", fake_standalone)
    monkeypatch.setattr(api.ClaudePurityChecker, "fetch_claude_trace", fake_trace)

    with TestClient(web.app, base_url="http://127.0.0.1:8080") as client:
        # Works with completely empty body as well as JSON config
        resp = client.post("/api/check-my-ip")
        assert resp.status_code == 200
        body = resp.json()

    assert check_fast_calls and check_fast_calls[0]["proxy"] is None
    assert check_fast_calls[0]["source"] == "ippure"
    assert check_fast_calls[0]["document_sources"] is True
    assert check_fast_calls[0]["dnsbl_enabled"] is True
    assert check_fast_calls[0]["dns_leak_enabled"] is True
    assert check_fast_calls[0]["api_keys"] is None

    assert standalone_calls == [{
        "ip": "8.8.4.4",
        "blocked_cidrs": api._local_blocked_cidrs(),
        "include_quality_sources": False,
    }]
    assert body["ip"] == "8.8.4.4"
    assert body["original_name"] == "当前本机出口"
    assert body["pure_score"] == "6%"
    assert body["ip_attr"] == "住宅"
    assert body["ip_src"] == "原生"
    assert body["daily_grade"]["daily_status"] == "good"
    assert body["claude_audit"]["verdict"] == "pass"
    assert body["claude_audit"]["neighbor_summary"]["text"] == "0/7 全绿"
    assert body["claude_audit"]["claude_endpoint"]["ip_match"] is True
    assert len(body["quality_sources"]) == 2
    assert "proxy_config" not in body
    assert SECRET_TOKEN not in json.dumps(body)
    # Existing subscription nodes remain untouched
    assert len(app_state.nodes) == 1 and app_state.nodes[0]["original_name"] == "Existing Node"
