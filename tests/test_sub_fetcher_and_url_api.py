"""Offline tests for subscription URL parsing, SSRF guards and new Web endpoints."""
from __future__ import annotations

import asyncio
import base64
import json
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

import routers.api as api
from core.sub_fetcher import (
    fetch_and_parse_subscription,
    parse_subscription_payload,
    redact_subscription_url,
    validate_subscription_url,
)
from web import app

SECRET_TOKEN = "SUPER-SECRET-SUB-TOKEN-999"


def test_parse_yaml_deduplicates_repeated_proxy_names():
    raw = """proxies:
  - name: US Node
    type: ss
    server: 198.51.100.1
    port: 443
    cipher: aes-128-gcm
    password: demo-password
  - name: US Node
    type: ss
    server: 198.51.100.2
    port: 443
    cipher: aes-128-gcm
    password: demo-password
"""
    parsed = parse_subscription_payload(raw)
    names = [p["name"] for p in parsed["proxies"]]
    assert names == ["US Node", "US Node #2"]
    assert parsed["proxy-groups"][0]["proxies"] == names


def test_parse_base64_multi_protocol_share_links():
    vmess_obj = {
        "v": "2",
        "ps": "JP VMess",
        "add": "198.51.100.11",
        "port": "443",
        "id": "11111111-2222-3333-4444-555555555555",
        "aid": "0",
        "net": "ws",
        "path": "/ws",
        "host": "cdn.example.invalid",
        "tls": "tls",
    }
    ss_cred = base64.b64encode(b"aes-256-gcm:demo-pass").decode()
    lines = [
        f"ss://{ss_cred}@198.51.100.10:8388#SG%20SS",
        "vmess://" + base64.b64encode(json.dumps(vmess_obj).encode()).decode(),
        "vless://11111111-2222-3333-4444-555555555555@198.51.100.12:443?security=reality&sni=example.com&pbk=PUBKEY123&sid=abcd&fp=chrome#US%20Reality",
        "trojan://trojan-pass@198.51.100.13:443?sni=trojan.example.invalid#DE%20Trojan",
        "hy2://hy2-pass@198.51.100.14:443?sni=hy2.example.invalid&insecure=1#UK%20HY2",
        "socks5://user1:pass1@198.51.100.15:1080#US%20Static%20ISP",
    ]
    encoded = base64.b64encode("\n".join(lines).encode("utf-8")).decode("ascii")
    parsed = parse_subscription_payload(encoded)
    by_name = {p["name"]: p for p in parsed["proxies"]}
    assert set(by_name) == {"SG SS", "JP VMess", "US Reality", "DE Trojan", "UK HY2", "US Static ISP"}
    assert by_name["SG SS"]["cipher"] == "aes-256-gcm"
    assert by_name["JP VMess"]["network"] == "ws"
    assert by_name["US Reality"]["reality-opts"]["public-key"] == "PUBKEY123"
    assert by_name["UK HY2"]["type"] == "hysteria2"
    assert by_name["US Static ISP"]["type"] == "socks5"
    assert by_name["US Static ISP"]["username"] == "user1"


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1:8080/sub",
        "http://localhost/sub",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.1/sub.yaml",
        "http://10.0.0.1/sub.yaml",
        "file:///C:/Windows/win.ini",
        "ftp://example.com/sub.yaml",
    ],
)
def test_ssrf_blocks_local_private_and_non_http_urls(bad_url):
    with pytest.raises(ValueError):
        validate_subscription_url(bad_url, resolve_dns=False)


def test_redact_subscription_url_strips_tokens():
    redacted = redact_subscription_url(f"https://sub.example.com/api/v1/client/subscribe?token={SECRET_TOKEN}")
    assert SECRET_TOKEN not in redacted
    assert redacted == "https://sub.example.com/***"


def test_fetch_subscription_blocks_redirect_to_loopback():
    async def fake_transport(url, timeout, trust_env):
        return 302, {"location": "http://127.0.0.1:9097/configs"}, b""

    with pytest.raises(ValueError):
        asyncio.run(
            fetch_and_parse_subscription(
                f"https://sub.example.com/get?token={SECRET_TOKEN}",
                transport=fake_transport,
                resolve_dns=False,
            )
        )


def test_start_url_and_claude_api_endpoints_are_sanitized(monkeypatch, tmp_path):
    fake_state = SimpleNamespace(
        nodes=[],
        is_running=False,
        is_rechecking=False,
        task=None,
        events=[],
        original_yaml={},
        run_config={},
        subscription_userinfo=None,
        task_id=None,
        progress=0,
        total=0,
        checker=SimpleNamespace(clear_cache=lambda: None),
    )
    monkeypatch.setattr(api, "state", fake_state)
    monkeypatch.setattr(api, "EXPORTS_DIR", str(tmp_path))

    async def fake_fetch(url, **kwargs):
        return {
            "data": {
                "proxies": [
                    {
                        "name": "US 01",
                        "type": "ss",
                        "server": "198.51.100.99",
                        "port": 443,
                        "cipher": "aes-128-gcm",
                        "password": "NODE-SECRET-PASSWORD",
                    }
                ],
                "proxy-groups": [{"name": "Proxy", "type": "select", "proxies": ["US 01"]}],
            },
            "userinfo": "upload=0; download=1024; total=1048576",
            "redacted_url": "https://sub.example.com/***",
        }

    queued_calls = []

    async def fake_isolated_runner(proxies, config):
        queued_calls.append((len(proxies), config.get("test_mode")))
        fake_state.is_running = False
        fake_state.events.append({"type": "complete", "total": len(proxies)})

    monkeypatch.setattr(api, "fetch_and_parse_subscription", fake_fetch)
    monkeypatch.setattr(api, "_run_check_isolated_subscription", fake_isolated_runner)

    client = TestClient(app, base_url="http://127.0.0.1:8080")
    resp = client.post(
        "/api/start-url",
        json={
            "subscription_url": f"https://sub.example.com/sub?token={SECRET_TOKEN}",
            "config": {"test_mode": "daily"},
        },
    )
    assert resp.status_code == 200
    assert resp.json()["total"] == 1
    assert SECRET_TOKEN not in resp.text

    nodes_resp = client.get("/api/nodes")
    assert nodes_resp.status_code == 200
    assert SECRET_TOKEN not in nodes_resp.text
    assert "NODE-SECRET-PASSWORD" not in nodes_resp.text
    assert "proxy_config" not in nodes_resp.text

    async def fake_standalone(self, ip, *, blocked_cidrs=None, include_quality_sources=True):
        return {"ip": ip, "verdict": "pass", "label": "✅ 初筛通过", "veto_reasons": [], "warnings": []}

    monkeypatch.setattr(api.ClaudePurityChecker, "check_standalone_ip", fake_standalone)
    ip_resp = client.post("/api/claude/check-ip", json={"ip": "8.8.4.4"})
    assert ip_resp.status_code == 200
    assert ip_resp.json()["verdict"] == "pass"

    async def fake_audit_nodes(self, nodes, *, port_by_name=None, blocked_cidrs=None, skip_unsupported_regions=True):
        for n in nodes:
            n["claude_audit"] = {"ip": "8.8.4.4", "verdict": "warn", "label": "⚠️ 需人工复核"}
        return nodes

    monkeypatch.setattr(api.ClaudePurityChecker, "audit_nodes", fake_audit_nodes)
    audit_resp = client.post("/api/claude/audit-nodes", json={"node_ids": []})
    assert audit_resp.status_code == 200
    assert audit_resp.json()["nodes"][0]["claude_audit"]["verdict"] == "warn"
    assert "NODE-SECRET-PASSWORD" not in audit_resp.text


def test_start_url_sanitizes_dirty_userinfo_header_before_subscribe_export(monkeypatch, tmp_path):
    fake_state = SimpleNamespace(
        nodes=[],
        is_running=False,
        is_rechecking=False,
        is_starting=False,
        is_auditing=False,
        is_stopping=False,
        task=None,
        events=[],
        original_yaml={},
        run_config={},
        subscription_userinfo=None,
        task_id=None,
        progress=0,
        total=0,
        current_node="",
        checker=SimpleNamespace(clear_cache=lambda: None),
    )
    monkeypatch.setattr(api, "state", fake_state)
    monkeypatch.setattr(api, "EXPORTS_DIR", str(tmp_path))

    async def fake_fetch_dirty(url, **kwargs):
        return {
            "data": {
                "proxies": [
                    {
                        "name": "US Clean",
                        "type": "ss",
                        "server": "198.51.100.55",
                        "port": 443,
                        "cipher": "aes-128-gcm",
                        "password": "demo-password",
                    }
                ],
                "proxy-groups": [{"name": "Proxy", "type": "select", "proxies": ["US Clean"]}],
            },
            "userinfo": f"upload=128; download=2048; total=999999; 套餐=旗舰中文; token={SECRET_TOKEN}",
            "redacted_url": "https://sub.example.com/***",
        }

    async def fake_runner(proxies, config):
        fake_state.nodes[0]["status"] = "✅"
        fake_state.nodes[0]["ip"] = "8.8.8.8"
        fake_state.is_running = False
        fake_state.events.append({"type": "complete", "total": len(proxies)})

    monkeypatch.setattr(api, "fetch_and_parse_subscription", fake_fetch_dirty)
    monkeypatch.setattr(api, "_run_check_isolated_subscription", fake_runner)

    client = TestClient(app, base_url="http://127.0.0.1:8080")
    resp = client.post(
        "/api/start-url",
        json={"subscription_url": f"https://sub.example.com/sub?token={SECRET_TOKEN}", "config": {}},
    )
    assert resp.status_code == 200
    assert fake_state.subscription_userinfo == "upload=128; download=2048; total=999999"

    exp = client.post("/api/export", json={"node_ids": [0]})
    assert exp.status_code == 200
    sub = client.get("/api/export/subscribe")
    assert sub.status_code == 200
    assert sub.headers.get("subscription-userinfo") == "upload=128; download=2048; total=999999"
    assert SECRET_TOKEN not in str(sub.headers)
