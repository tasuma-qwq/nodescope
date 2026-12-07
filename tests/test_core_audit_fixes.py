"""Comprehensive offline regression tests for core engine & CLI audit fixes.

Covers:
1. core/sub_fetcher.py: SubscriptionValidationError, secret-safe port parsing,
   IPv6 redaction, CGNAT/mapped/6to4/Teredo/non-canonical IPv4/trailing-dot SSRF
   guards, connect-time DNS rebinding protection, Clash TUN Fake-IP public DNS
   verification, sanitize_userinfo_header, ParsedSubscription.proxy_groups, and
   resilient multi-protocol URI parsing.
2. core/ephemeral_mihomo.py: proxy_groups & dialer-proxy support, NIC-before-ports
   ordering, and BaseException / CancelledError cleanup of config.yaml & processes.
3. core/claude_purity.py: 429/timeout retry, chunk pacing, _raw_cache failure
   isolation, and audit_nodes port_by_name lookup via proxy_config["name"].
4. core/sources/dnsbl.py: Spamhaus PBL & SORBS DUL dynamic residential policy
   exemption vs real SBL/XBL listing detection.
5. core/batch_runner.py, core/node_recommendations.py, scripts/ai_check.py,
   one_click_check.py, scripts/claude_ip_preflight.ps1, and CLI import isolation.
"""
from __future__ import annotations

import ast
import asyncio
import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import socket
import subprocess
import sys
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

import core.batch_runner as batch_runner
from core.claude_purity import ClaudePurityChecker
import core.ephemeral_mihomo as ephemeral_mihomo
from core.ephemeral_mihomo import EphemeralMihomoRunner, build_ephemeral_config
from core.node_recommendations import load_cached_results
import core.sources.dnsbl as dnsbl_mod
from core.sources.dnsbl import DNSBLSource, _is_dnsbl_a_hit
import core.sub_fetcher as sub_fetcher
from core.sub_fetcher import (
    ParsedSubscription,
    SubscriptionValidationError,
    _SafeSubscriptionResolver,
    fetch_and_parse_subscription,
    parse_subscription_payload,
    redact_subscription_url,
    sanitize_userinfo_header,
    validate_subscription_url,
)
import one_click_check
import scripts.ai_check as ai_check

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SECRET_TOKEN = "ULTRA-SECRET-SUB-TOKEN-DO-NOT-LEAK"


# ---------------------------------------------------------------------------
# 1. core/sub_fetcher.py — SSRF, URL validation, redaction, userinfo & URIs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "malformed_url",
    [
        f"https://sub.example.com:8443{SECRET_TOKEN}",
        f"http://8.8.8.8:8080{SECRET_TOKEN}",
        f"http://8.8.8.8:/sub?token={SECRET_TOKEN}",
        f"http://8.8.8.8:0/sub?token={SECRET_TOKEN}",
        f"http://8.8.8.8:99999/sub?token={SECRET_TOKEN}",
        f"http://[::1:8080/{SECRET_TOKEN}",
        f"https://user:{SECRET_TOKEN}@sub.example.com/sub",
    ],
)
def test_sub_fetcher_port_and_syntax_errors_never_leak_secrets(malformed_url):
    with pytest.raises(SubscriptionValidationError) as exc_info:
        validate_subscription_url(malformed_url, resolve_dns=False)
    assert SECRET_TOKEN not in str(exc_info.value)

    redacted = redact_subscription_url(malformed_url)
    assert SECRET_TOKEN not in redacted


def test_redact_subscription_url_formats_ipv6_brackets_properly():
    assert (
        redact_subscription_url(f"http://[2001:db8::1]:8080/sub?token={SECRET_TOKEN}")
        == "http://[2001:db8::1]:8080/***"
    )
    assert (
        redact_subscription_url(f"https://[2606:4700:4700::1111]/api?key={SECRET_TOKEN}")
        == "https://[2606:4700:4700::1111]/***"
    )


def test_fetch_subscription_wraps_non_validation_value_errors_with_redacted_url():
    async def leaky_transport(url, timeout, trust_env):
        raise UnicodeError("idna", url.encode("utf-8"), 0, 5, f"bad netloc {url}")

    with pytest.raises(RuntimeError) as exc_info:
        asyncio.run(
            fetch_and_parse_subscription(
                f"https://sub.example.com/path?token={SECRET_TOKEN}",
                transport=leaky_transport,
                resolve_dns=False,
            )
        )
    assert SECRET_TOKEN not in str(exc_info.value)
    assert "https://sub.example.com/***" in str(exc_info.value)


@pytest.mark.parametrize(
    "ssrf_url",
    [
        "http://100.64.0.1/sub",
        "http://100.100.100.200/latest/meta-data/",
        "http://[::ffff:100.64.0.1]/sub",
        "http://[::ffff:127.0.0.1]/sub",
        "http://[2002:7f00:0001::1]/sub",
        "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/sub",
        "http://198.18.0.1/sub",
        "http://localhost./sub",
        "http://api.localhost./sub",
        "http://intranet.local/sub",
        "http://2130706433/sub",
        "http://0177.0.0.1/sub",
        "http://0x7f.0.0.1/sub",
        "http://0x7f000001/sub",
        "http://127.1/sub",
        "http://singlelabelhost/sub",
    ],
)
def test_ssrf_blocks_cgnat_embedded_ipv6_trailing_dot_and_noncanonical_ipv4(ssrf_url):
    with pytest.raises(SubscriptionValidationError):
        validate_subscription_url(ssrf_url, resolve_dns=False)


def test_unresolvable_oserror_hostname_is_rejected_and_not_forwarded_to_proxy(monkeypatch):
    def fake_getaddrinfo(host, port, *args, **kwargs):
        raise socket.gaierror("Name or service not known")

    monkeypatch.setattr(sub_fetcher.socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(SubscriptionValidationError):
        validate_subscription_url("https://unresolvable.example.com/sub", resolve_dns=True)

    calls: List[bool] = []

    async def spy_transport(url, timeout, trust_env):
        calls.append(trust_env)
        return 200, {}, b"proxies: []"

    with pytest.raises(SubscriptionValidationError):
        asyncio.run(
            fetch_and_parse_subscription(
                "https://unresolvable.example.com/sub",
                transport=spy_transport,
                resolve_dns=True,
            )
        )
    assert calls == []


def test_safe_resolver_blocks_dns_rebinding_at_connect_time(monkeypatch):
    # Simulate first lookup returning public 8.8.8.8 and connect-time lookup rebinding to 127.0.0.1
    responses = [
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))],
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
    ]

    def rebinding_getaddrinfo(host, port, *args, **kwargs):
        return responses.pop(0)

    monkeypatch.setattr(sub_fetcher.socket, "getaddrinfo", rebinding_getaddrinfo)
    assert validate_subscription_url("https://rebind.example.com/sub", resolve_dns=True)

    resolver = _SafeSubscriptionResolver()
    with pytest.raises(SubscriptionValidationError):
        asyncio.run(resolver.resolve("rebind.example.com", 443))


def test_clash_tun_fake_ip_allows_verified_public_domain_and_blocks_private_real_dns(monkeypatch):
    def fake_ip_getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.0.55", port))]

    monkeypatch.setattr(sub_fetcher.socket, "getaddrinfo", fake_ip_getaddrinfo)

    class FakeAnswer:
        def __init__(self, text: str):
            self._text = text

        def to_text(self) -> str:
            return self._text

    public_dns_ip = {"value": "1.1.1.1"}

    class FakeDnsResolver:
        def __init__(self, configure: bool = True):
            assert configure is False
            self.nameservers: List[str] = []
            self.timeout = 0.0
            self.lifetime = 0.0

        def resolve(self, qname: str, rtype: str):
            assert self.nameservers == ["223.5.5.5", "1.1.1.1", "8.8.8.8"]
            if rtype == "A":
                return [FakeAnswer(public_dns_ip["value"])]
            raise Exception("no AAAA")

    monkeypatch.setattr(dnsbl_mod.dns.resolver, "Resolver", FakeDnsResolver)

    # Verified global real IP -> Fake-IP allowed!
    resolver = _SafeSubscriptionResolver()
    resolved = asyncio.run(resolver.resolve("sub.airport.example", 443))
    assert resolved[0]["host"] == "198.18.0.55"
    assert resolved[0]["flags"] & socket.AI_NUMERICHOST

    # Evil domain whose real public DNS resolves to CGNAT / loopback -> blocked!
    public_dns_ip["value"] = "100.100.100.200"
    with pytest.raises(SubscriptionValidationError):
        asyncio.run(resolver.resolve("evil.airport.example", 443))


def test_sanitize_userinfo_header_and_parsed_subscription_proxy_groups_sync():
    dirty = "upload=1024; user=张三\r\nSet-Cookie: a=1; download=2048; total=999999; expire=1800000000; neg=-5; bad=12abc"
    cleaned = sanitize_userinfo_header(dirty)
    assert cleaned == "upload=1024; download=2048; total=999999; expire=1800000000"
    assert cleaned.isascii()
    assert sanitize_userinfo_header("evil=中文; upload=-1") == ""
    assert sanitize_userinfo_header(None) == ""

    yaml_text = """proxies:
  - {name: DupNode, type: ss, server: 198.51.100.1, port: 443, cipher: aes-128-gcm, password: p1}
  - {name: DupNode, type: ss, server: 198.51.100.2, port: 443, cipher: aes-128-gcm, password: p2}
proxy-groups:
  - name: FrontGroup
    type: select
    proxies: [DupNode, DIRECT]
  - name: ExplicitDupGroup
    type: select
    proxies: [DupNode, DupNode]
"""

    async def fake_transport(url, timeout, trust_env):
        return 200, {"subscription-userinfo": dirty}, yaml_text.encode("utf-8")

    sub = asyncio.run(
        fetch_and_parse_subscription(
            "https://sub.example.com/get?token=abc",
            transport=fake_transport,
            resolve_dns=False,
        )
    )
    assert isinstance(sub, ParsedSubscription)
    assert sub.userinfo == "upload=1024; download=2048; total=999999; expire=1800000000"
    assert sub["userinfo"] == sub.userinfo
    assert [p["name"] for p in sub.proxies] == ["DupNode", "DupNode #2"]
    assert sub.proxy_groups[0]["proxies"] == ["DupNode", "DupNode #2", "DIRECT"]
    assert sub.proxy_groups[1]["proxies"] == ["DupNode", "DupNode #2"]


def test_multi_protocol_resilience_and_credential_edge_cases():
    ss_b64_pct = base64.b64encode(b"2022-blake3-aes-256-gcm:keyPart1:keyPart2").decode().replace("=", "%3D")
    vmess_v6 = {
        "v": "2",
        "ps": "V6 VMess",
        "add": "[2001:4860:4860::8888]",
        "port": "443",
        "id": "11111111-2222-3333-4444-555555555555",
        "aid": "auto",
    }
    socks_b64 = base64.b64encode(b"socksUser:socks:Pass").decode().rstrip("=") + "%3D"
    lines = [
        "vmess://NOT-VALID-JSON-AT-ALL",
        "vless://bad@[::1:99999#BrokenLine",
        f"ss://{ss_b64_pct}@198.51.100.10:8388#SS2022%20Pct",
        "ss://aes-256-gcm:p%40ss%3Aword@198.51.100.11:8388#SS%20PlainPct",
        "vmess://" + base64.b64encode(json.dumps(vmess_v6).encode()).decode(),
        "trojan://part1:part2:part3@198.51.100.12:443#TrojanColon",
        "hy2://hyUser:hyPass:extra@198.51.100.13:443#Hy2Colon",
        "tuic://11111111-2222-3333-4444-555555555555%3AtuicSecret@198.51.100.14:443#TuicPct",
        f"socks://{socks_b64}@198.51.100.15:1080#SocksB64",
    ]
    parsed = parse_subscription_payload("\n".join(lines))
    by_name = {p["name"]: p for p in parsed["proxies"]}

    assert set(by_name) == {
        "SS2022 Pct",
        "SS PlainPct",
        "V6 VMess",
        "TrojanColon",
        "Hy2Colon",
        "TuicPct",
        "SocksB64",
    }
    assert by_name["SS2022 Pct"]["password"] == "keyPart1:keyPart2"
    assert by_name["SS PlainPct"]["password"] == "p@ss:word"
    assert by_name["V6 VMess"]["server"] == "2001:4860:4860::8888"
    assert by_name["V6 VMess"]["alterId"] == 0
    assert by_name["TrojanColon"]["password"] == "part1:part2:part3"
    assert by_name["Hy2Colon"]["password"] == "hyUser:hyPass:extra"
    assert by_name["TuicPct"]["uuid"] == "11111111-2222-3333-4444-555555555555"
    assert by_name["TuicPct"]["password"] == "tuicSecret"
    assert by_name["SocksB64"]["username"] == "socksUser"
    assert by_name["SocksB64"]["password"] == "socks:Pass"


# ---------------------------------------------------------------------------
# 2. core/ephemeral_mihomo.py — proxy-groups, dialer-proxy & cancel cleanup
# ---------------------------------------------------------------------------


def test_build_ephemeral_config_preserves_clean_proxy_groups_and_skips_dialer_iface():
    proxies = [
        {"name": "Front-HK", "type": "ss", "server": "198.51.100.1", "port": 443, "cipher": "aes-128-gcm", "password": "p"},
        {"name": "Landing-US", "type": "socks5", "server": "198.51.100.2", "port": 1080, "dialer-proxy": "FrontGroup"},
    ]
    groups = [
        {"name": "FrontGroup", "type": "select", "proxies": ["Front-HK", "MissingProxy", "DIRECT"], "use": ["provider1"]},
        {"name": "EmptyGroup", "type": "select", "proxies": ["NonExistent"]},
    ]
    cfg = build_ephemeral_config(
        proxies,
        ["Landing-US"],
        [29001],
        "127.0.0.1:29002",
        "sec123",
        interface_name="WLAN",
        proxy_groups=groups,
    )
    by_name = {p["name"]: p for p in cfg["proxies"]}
    assert by_name["Front-HK"]["interface-name"] == "WLAN"
    assert "interface-name" not in by_name["Landing-US"]
    assert cfg["proxy-groups"][0]["name"] == "FrontGroup"
    assert cfg["proxy-groups"][0]["proxies"] == ["Front-HK", "DIRECT"]
    assert "use" not in cfg["proxy-groups"][0]
    assert cfg["proxy-groups"][1]["proxies"] == ["DIRECT"]


def test_ephemeral_mihomo_orders_nic_before_ports_and_cleans_up_on_cancel(monkeypatch, tmp_path):
    call_order: List[str] = []
    created_tempdirs: List[Path] = []
    killed_procs: List[bool] = []

    fake_bin = tmp_path / "fake-mihomo.exe"
    fake_bin.write_bytes(b"MZ")

    def fake_detect_nic():
        call_order.append("detect_nic")
        return "Ethernet"

    def fake_find_ports(count: int):
        call_order.append("find_ports")
        return [31001, 31002][:count]

    real_mkdtemp = ephemeral_mihomo.tempfile.mkdtemp

    def spy_mkdtemp(prefix: str = ""):
        d = real_mkdtemp(prefix=prefix, dir=str(tmp_path))
        created_tempdirs.append(Path(d))
        return d

    class FakeProc:
        def __init__(self, *args, **kwargs):
            self._alive = True

        def poll(self):
            return None if self._alive else 0

        def terminate(self):
            self._alive = False

        def kill(self):
            self._alive = False
            killed_procs.append(True)

        def wait(self, timeout=None):
            self._alive = False
            return 0

    class HangingController:
        def __init__(self, url: str, secret: str):
            pass

        async def get_proxies(self):
            await asyncio.sleep(5.0)
            return {}

    monkeypatch.setattr(ephemeral_mihomo, "detect_physical_interface", fake_detect_nic)
    monkeypatch.setattr(ephemeral_mihomo, "find_free_ports", fake_find_ports)
    monkeypatch.setattr(ephemeral_mihomo.tempfile, "mkdtemp", spy_mkdtemp)
    monkeypatch.setattr(ephemeral_mihomo.subprocess, "Popen", FakeProc)
    monkeypatch.setattr(ephemeral_mihomo, "ClashController", HangingController)

    async def scenario():
        runner = EphemeralMihomoRunner(
            [{"name": "US 01", "type": "ss", "server": "198.51.100.9", "port": 443, "cipher": "aes-128-gcm", "password": "SECRET"}],
            ["US 01"],
            binary=fake_bin,
        )
        task = asyncio.create_task(runner.__aenter__())
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
    assert call_order == ["detect_nic", "find_ports"]
    assert len(created_tempdirs) == 1
    assert not created_tempdirs[0].exists()


# ---------------------------------------------------------------------------
# 3. core/claude_purity.py — 429 retry, _raw_cache hygiene & port_by_name
# ---------------------------------------------------------------------------


def test_claude_checker_retries_429_never_caches_failures_and_matches_proxy_config_name():
    ip = "8.8.4.88"
    attempts: Dict[str, int] = {"ipapi_is": 0}
    fail_ipapi_is = {"enabled": True}
    trace_proxies: List[str] = []

    async def fake_requester(method, url, *, json_body=None, expect_json=True, proxy=None, timeout=10.0):
        if "claude.ai/cdn-cgi/trace" in url:
            trace_proxies.append(str(proxy))
            return 200, f"ip={ip}\nloc=US\n"
        if "ipinfo.io" in url:
            return 200, {"ip": ip, "country": "US", "timezone": "America/New_York", "anycast": False}
        if "ip-api.com/batch" in url:
            return 200, [
                {"status": "success", "query": item["query"], "countryCode": "US", "timezone": "America/New_York", "proxy": False, "hosting": False}
                for item in (json_body or [])
            ]
        if "api.ipapi.is" in url:
            attempts["ipapi_is"] += 1
            if fail_ipapi_is["enabled"]:
                return 429, {"error": "Too Many Requests"}
            if attempts["ipapi_is"] == 4:
                # First attempt of second run returns 429, retry succeeds!
                return 429, {"error": "Transient 429"}
            return 200, {
                "location": {"country_code": "US", "timezone": "America/New_York"},
                "is_proxy": False,
                "is_vpn": False,
                "is_datacenter": False,
                "is_tor": False,
            }
        if "rdap.org" in url:
            return 200, {"startAddress": "8.8.4.0", "endAddress": "8.8.4.255", "handle": "NET-88", "name": "CLEAN"}
        return 404, None

    checker = ClaudePurityChecker(
        requester=fake_requester, max_retries=2, retry_base_delay=0.001, chunk_delay=0.0
    )

    # First run: ipapi.is fails all 3 attempts (initial + 2 retries) -> not cached, verdict != "pass"
    first = asyncio.run(checker.check_standalone_ip(ip, include_quality_sources=False))
    assert attempts["ipapi_is"] == 3
    assert ip not in checker._raw_cache
    assert first["verdict"] != "pass"
    assert first["deep_checked"] is False

    # Second run: ipapi.is fails once with 429 then succeeds on retry -> cached and passes!
    fail_ipapi_is["enabled"] = False
    nodes = [
        {
            "original_name": "US 01",
            "name": "US 01【旧标签】",
            "ip": ip,
            "geo": "Boston, US",
            "pure_score": "4%",
            "is_datacenter": False,
            "dnsbl_blacklisted": False,
            "proxy_config": {"name": "US 01【8% 住宅|原生 综合4】"},
        }
    ]
    audited = asyncio.run(
        checker.audit_nodes(nodes, port_by_name={"US 01【8% 住宅|原生 综合4】": 41234})
    )
    assert trace_proxies == ["http://127.0.0.1:41234"]
    assert ip in checker._raw_cache
    assert audited[0]["claude_audit"]["verdict"] == "pass"
    assert audited[0]["claude_audit"]["claude_endpoint"]["ip_match"] is True


def test_free_tier_ipapi_is_backfills_flags_from_netcoffee_and_ephemeral_handles_ruamel_types():
    from ruamel.yaml import YAML as RYAML
    import yaml as pyyaml
    from core.ephemeral_mihomo import build_ephemeral_config
    from core.claude_purity import ClaudePurityChecker, build_neighbor_ips

    # 1. ruamel.yaml round-trip subclasses (ScalarInt, DoubleQuotedScalarString, CommentedMap) dump cleanly via PyYAML safe_dump
    parsed = RYAML().load(
        'proxies:\n  - name: "HK 01"\n    type: vmess\n    server: example.com\n    port: 443\n    alterId: 0\n    ws-opts:\n      path: "/ws"\n'
    )
    cfg = build_ephemeral_config(
        list(parsed["proxies"]), ["HK 01"], [45001], "127.0.0.1:45002", "sec"
    )
    dumped = pyyaml.safe_dump(cfg, allow_unicode=True, sort_keys=False)
    assert "alterId: 0" in dumped and "HK 01" in dumped

    # 2. Free-tier api.ipapi.is (missing boolean risk flags) backfills verified flags from ip.net.coffee lookup
    ip = "8.8.4.99"

    async def free_tier_requester(method, url, *, json_body=None, expect_json=True, proxy=None, timeout=10.0):
        if "ipinfo.io" in url:
            return 200, {"ip": ip, "country": "US", "timezone": "America/New_York", "anycast": False}
        if "ip-api.com/batch" in url:
            return 200, [
                {"status": "success", "query": item["query"], "countryCode": "US", "timezone": "America/New_York", "proxy": False, "hosting": False}
                for item in (json_body or [])
            ]
        if "api.ipapi.is" in url:
            return 200, {
                "ip": ip,
                "company": "Example Fiber ISP",
                "asn": "AS64512 Example Fiber",
                "country": "United States",
                "timezone": "America/New_York",
                "docs": "https://ipapi.is/free-tier.html?ref=api",
            }
        if "ip.net.coffee/api/ip/lookup" in url:
            return 200, {
                "ip": ip,
                "is_proxy": False,
                "is_vpn": False,
                "is_datacenter": False,
                "is_tor": False,
                "is_abuser": False,
                "company_type": "isp",
                "company_name": "Example Fiber ISP",
                "asn": 64512,
                "asOrganization": "Example Fiber",
                "asn_kind": "residential",
            }
        if "rdap.org" in url:
            return 200, {"startAddress": "8.8.4.0", "endAddress": "8.8.4.255", "handle": "NET-99", "name": "FIBER-NET"}
        return 404, None

    checker = ClaudePurityChecker(requester=free_tier_requester, retry_base_delay=0.0, chunk_delay=0.0)
    res = asyncio.run(checker.check_standalone_ip(ip, include_quality_sources=False))
    assert res["deep_checked"] is True
    assert res["verdict"] == "pass"
    assert res["timezone_consistent"] is True
    assert ip in checker._raw_cache


# ---------------------------------------------------------------------------
# 4. core/sources/dnsbl.py — PBL / DUL policy codes vs real listings
# ---------------------------------------------------------------------------


def test_dnsbl_ignores_spamhaus_pbl_and_sorbs_dul_but_flags_real_listings(monkeypatch):
    assert _is_dnsbl_a_hit("127.0.0.10", "zen.spamhaus.org") is False
    assert _is_dnsbl_a_hit("127.0.0.11", "zen.spamhaus.org") is False
    assert _is_dnsbl_a_hit("127.0.0.10", "dnsbl.sorbs.net") is False
    assert _is_dnsbl_a_hit("127.0.0.4", "zen.spamhaus.org") is True
    assert _is_dnsbl_a_hit("127.0.0.6", "dnsbl.sorbs.net") is True

    class Ans:
        def __init__(self, ip_text: str):
            self._ip_text = ip_text

        def to_text(self) -> str:
            return self._ip_text

    zone_answers = {
        "zen.spamhaus.org": [Ans("127.0.0.11")],
        "dnsbl.sorbs.net": [Ans("127.0.0.10")],
    }

    class FakeResolver:
        timeout = None
        lifetime = None

        def resolve(self, query: str, rtype: str):
            for z, ans in zone_answers.items():
                if query.endswith(z):
                    return ans
            raise dnsbl_mod.dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dnsbl_mod.dns.resolver, "Resolver", FakeResolver)
    source = DNSBLSource(zones=["zen.spamhaus.org", "dnsbl.sorbs.net"])
    res = asyncio.run(source.check("8.8.8.8"))
    assert res["hits"] == []
    assert res["status"] == "clear"
    assert res["checked_zones"] == ["zen.spamhaus.org", "dnsbl.sorbs.net"]


# ---------------------------------------------------------------------------
# 5. batch_runner, node_recommendations, ai_check, one_click_check & ps1
# ---------------------------------------------------------------------------


def test_batch_runner_sanitizes_errors_and_preserves_config_yaml_api_keys(monkeypatch):
    raw_err = (
        f"Failed connecting vless://uuid@198.51.100.1:443?pbk=SECRET#Node via "
        f"https://sub.example.com/api?token={SECRET_TOKEN} api_key={SECRET_TOKEN} "
        + ("x" * 300)
    )
    cleaned = batch_runner.sanitize_error_message(raw_err)
    assert SECRET_TOKEN not in cleaned
    assert "<redacted-proxy-uri>" in cleaned
    assert "https://sub.example.com/***" in cleaned
    assert len(cleaned) <= 240

    failed_node = batch_runner.build_failed_node_data(0, "Node 1", {"name": "Node 1"}, raw_err)
    assert SECRET_TOKEN not in failed_node["error"]

    captured_calls: List[Dict[str, Any]] = []

    class FakeChecker:
        async def check_fast(self, proxy_url: str, **kwargs):
            captured_calls.append(kwargs)
            return {"ip": "8.8.8.8", "source": kwargs["source"], "pure_score": "12%"}

    monkeypatch.setattr(batch_runner, "load_config", lambda _p="config.yaml": {"source": "ping0"})
    records = asyncio.run(
        batch_runner.run_listener_batches(
            [{"name": "N1"}],
            {"N1": 23456},
            None,
            FakeChecker(),
            {},
        )
    )
    assert len(records) == 1
    assert captured_calls[0]["api_keys"] is None
    assert captured_calls[0]["source"] == "ping0"


def test_node_recommendations_parses_utc_z_timestamp(tmp_path):
    cache_file = tmp_path / "cache.json"
    cache_file.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "profile_fingerprint": "fp-1",
                "nodes": {
                    "SG 01": {
                        "checked_at": "2026-12-06T10:00:00Z",
                        "result": {"ip": "8.8.8.8", "source": "ping0", "pure_score": "5%"},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    now = datetime(2026, 12, 6, 11, 0, 0, tzinfo=timezone.utc)
    loaded = load_cached_results(cache_file, "fp-1", ["SG 01"], now=now)
    assert loaded is not None
    assert loaded["results"]["SG 01"]["ip"] == "8.8.8.8"


def test_ai_check_region_filter_returns_empty_with_message_when_zero_match(monkeypatch):
    # Case A: 0 nodes match requested region by name -> immediate empty result, never wrong-region nodes
    hk_only = {"proxies": [{"name": "🇭🇰 香港 01", "type": "ss", "server": "198.51.100.1", "port": 443}]}
    res_name_miss = asyncio.run(
        ai_check.run_subscription_nodes(
            hk_only, mode="daily", region_code="US", unlock=False, cidrs=[], source_label="test"
        )
    )
    assert res_name_miss["total"] == 0
    assert res_name_miss["nodes"] == []
    assert "US" in res_name_miss["message"]
    assert "筛选提示" in ai_check.format_markdown_report(res_name_miss)

    # Case B: Name says US, but observed egress geo is HK -> strict post-filter returns []!
    class DummyRunner:
        def __init__(self, *args, **kwargs):
            self.port_by_name = {"🇺🇸 US Fake": 33333}
            self.controller = None

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

    async def fake_batches(targets, *args, **kwargs):
        return [
            batch_runner.build_node_data(
                0,
                "🇺🇸 US Fake",
                targets[0],
                {"ip": "8.8.8.8", "source": "ippure", "pure_score": "10%", "geo": "Hong Kong, HK"},
            )
        ]

    monkeypatch.setattr(ai_check, "find_mihomo_binary", lambda: Path(__file__))
    monkeypatch.setattr(ai_check, "EphemeralMihomoRunner", DummyRunner)
    monkeypatch.setattr(ai_check, "run_listener_batches", fake_batches)

    res_geo_miss = asyncio.run(
        ai_check.run_subscription_nodes(
            {"proxies": [{"name": "🇺🇸 US Fake", "type": "ss", "server": "198.51.100.2", "port": 443}]},
            mode="daily",
            region_code="US",
            unlock=False,
            cidrs=[],
            source_label="test",
        )
    )
    assert res_geo_miss["total"] == 0
    assert res_geo_miss["nodes"] == []
    assert "不匹配 US" in res_geo_miss["message"]


def test_one_click_check_closes_server_and_terminates_timed_out_proc(monkeypatch, tmp_path):
    closed = {"shutdown": False, "server_close": False}

    class FakeServer:
        def shutdown(self):
            closed["shutdown"] = True

        def server_close(self):
            closed["server_close"] = True

    yaml_path = tmp_path / "demo.yaml"
    yaml_path.write_text("proxies: []\n", encoding="utf-8")

    monkeypatch.setattr(one_click_check, "start_export_server", lambda *a, **kw: (FakeServer(), 65500, {"n": 0}))
    monkeypatch.setattr(one_click_check, "urlopen", lambda *a, **kw: (_ for _ in ()).throw(OSError("boom")))
    assert one_click_check.import_into_clash(yaml_path, "demo") is False
    assert closed == {"shutdown": True, "server_close": True}

    terminated = {"called": False}

    class TimedOutProc:
        def poll(self):
            return None

        def terminate(self):
            terminated["called"] = True

        def wait(self, timeout=None):
            return 0

    ticks = iter([0.0, 6.0])
    monkeypatch.setattr(one_click_check, "_server_alive", lambda: False)
    monkeypatch.setattr(one_click_check, "_port_occupied", lambda: False)
    monkeypatch.setattr(one_click_check, "_spawn_latest_server", lambda: TimedOutProc())
    monkeypatch.setattr(one_click_check.time, "time", lambda: next(ticks, 10.0))
    monkeypatch.setattr(one_click_check.time, "sleep", lambda _s: None)
    assert one_click_check.ensure_latest_server() is False
    assert terminated["called"] is True


def test_claude_ip_preflight_ps1_bom_crlf_and_offline_validation():
    ps1_path = PROJECT_ROOT / "scripts" / "claude_ip_preflight.ps1"
    raw = ps1_path.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf"), "claude_ip_preflight.ps1 must keep UTF-8 BOM"
    assert b"\r\n" in raw and raw.count(b"\r\n") == raw.count(b"\n"), "claude_ip_preflight.ps1 must keep CRLF"

    source_text = raw.decode("utf-8-sig")
    for required_token in (
        "$UnsupportedClaudeRegions",
        "198.18.0.0/15",
        "100.64.0.0/10",
        "Test-PublicIPv4",
        "Get-StandardTzOffsetHours",
        "is_abuser",
        "$reachableSources -lt 2",
        "待复核",
    ):
        assert required_token in source_text

    if sys.platform == "win32":
        for bad_ip in ("127.0.0.1", "192.168.1.1", "198.18.0.1", "2130706433"):
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(ps1_path),
                    "-IP",
                    bad_ip,
                    "-Json",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=10,
            )
            # Restricted sandboxes without desktop station return 0xC0000142 for nested powershell.exe
            if proc.returncode in (3221225794, -1073741502):
                break
            assert proc.returncode == 1
            payload = json.loads(proc.stdout)
            assert payload["verdict"] == "error"


def test_cli_and_core_modules_never_import_web_or_playwright_at_top_level():
    forbidden = {"fastapi", "starlette", "pydantic", "uvicorn", "playwright"}
    targets = [
        *sorted((PROJECT_ROOT / "core").rglob("*.py")),
        PROJECT_ROOT / "scripts" / "ai_check.py",
        PROJECT_ROOT / "one_click_check.py",
    ]
    for py_file in targets:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for stmt in tree.body:
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    top = alias.name.split(".")[0]
                    assert top not in forbidden, f"{py_file} imports {top} at top level"
            elif isinstance(stmt, ast.ImportFrom) and stmt.module:
                top = stmt.module.split(".")[0]
                assert top not in forbidden, f"{py_file} imports from {top} at top level"
