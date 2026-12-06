"""Subscription URL fetcher and multi-protocol parser (Clash YAML + URI lists).

Security & privacy boundaries:
- Only http:// and https:// public targets are allowed (SSRF protection rejects
  loopback, private, CGNAT, link-local, multicast, reserved and non-global
  addresses on initial request, connect-time DNS resolution, and every redirect hop).
- Raw subscription URLs are never echoed in exceptions or returned payloads;
  logs and errors only receive redact_subscription_url(url).
"""
from __future__ import annotations

import asyncio
import base64
from collections import Counter
import copy
from dataclasses import dataclass, field
import ipaddress
import json
import os
import re
import socket
from typing import Any, Awaitable, Callable, Dict, Iterator, List, Optional, Set, Tuple
from urllib.parse import parse_qs, unquote, urljoin, urlsplit

import aiohttp
import aiohttp.abc
import yaml

MAX_SUBSCRIPTION_BYTES = 5_000_000
MAX_REDIRECTS = 5
SUBSCRIPTION_UA = "clash-verge/v1.7.7 mihomo/1.18.0"

_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")
_PUBLIC_DNS_SERVERS = ["223.5.5.5", "1.1.1.1", "8.8.8.8"]
_ALLOWED_USERINFO_KEYS = ("upload", "download", "total", "expire")
_HEX_LABEL_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
_OCTAL_OR_INT_LABEL_RE = re.compile(r"^[0-9]+$")
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)

_URI_SCHEMES = (
    "ss://",
    "vmess://",
    "vless://",
    "trojan://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "socks5://",
    "socks://",
)


class SubscriptionValidationError(ValueError):
    """Safe validation error whose message never contains raw URLs or secrets."""


def sanitize_userinfo_header(raw: Optional[str]) -> str:
    """Keep ONLY valid non-negative ASCII integer keys: upload, download, total, expire."""
    if raw is None or not isinstance(raw, str):
        return ""
    text = raw.strip()
    if not text:
        return ""
    found: Dict[str, int] = {}
    for token in re.split(r"[;,]", text):
        if "=" not in token:
            continue
        key_raw, val_raw = token.split("=", 1)
        key = key_raw.strip().lower()
        val = val_raw.strip()
        if key not in _ALLOWED_USERINFO_KEYS:
            continue
        if not val or not val.isascii() or not val.isdigit():
            continue
        try:
            num = int(val)
        except ValueError:
            continue
        if 0 <= num < 10**24:
            found[key] = num
    return "; ".join(f"{k}={found[k]}" for k in _ALLOWED_USERINFO_KEYS if k in found)


@dataclass
class ParsedSubscription:
    """Normalized subscription result supporting both attribute and dict access."""

    proxies: List[Dict[str, Any]] = field(default_factory=list)
    userinfo: str = ""
    redacted_url: str = ""
    data: Dict[str, Any] = field(default_factory=dict)
    proxy_groups: List[Dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.userinfo = sanitize_userinfo_header(self.userinfo)
        if self.data and not self.proxies:
            raw_proxies = self.data.get("proxies")
            if isinstance(raw_proxies, list):
                self.proxies = list(raw_proxies)
        if self.data and not self.proxy_groups:
            raw_groups = self.data.get("proxy-groups")
            if isinstance(raw_groups, list):
                self.proxy_groups = [copy.deepcopy(g) for g in raw_groups if isinstance(g, dict)]
        if not self.data and self.proxies:
            self.data = {
                "proxies": list(self.proxies),
                "proxy-groups": list(self.proxy_groups),
            }
        elif self.data and self.proxy_groups and "proxy-groups" not in self.data:
            self.data["proxy-groups"] = list(self.proxy_groups)

    def _as_dict(self) -> Dict[str, Any]:
        return {
            "data": self.data,
            "proxies": self.proxies,
            "proxy_groups": self.proxy_groups,
            "userinfo": self.userinfo,
            "redacted_url": self.redacted_url,
        }

    def __getitem__(self, key: str) -> Any:
        if key == "proxy-groups":
            return self.proxy_groups
        mapping = self._as_dict()
        if key in mapping:
            return mapping[key]
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key: object) -> bool:
        return key in ("data", "proxies", "proxy_groups", "proxy-groups", "userinfo", "redacted_url")

    def keys(self):
        return self._as_dict().keys()

    def items(self):
        return self._as_dict().items()

    def values(self):
        return self._as_dict().values()

    def __iter__(self) -> Iterator[str]:
        return iter(self._as_dict())


def redact_subscription_url(url: Any) -> str:
    """Mask path tokens and query strings so subscription secrets never leak."""
    text = str(url or "").strip()
    if not text:
        return "<empty-url>"
    try:
        parsed = urlsplit(text)
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            try:
                port_val = parsed.port
            except ValueError:
                return "<redacted-url>"
            if port_val is not None and not (1 <= port_val <= 65535):
                return "<redacted-url>"
            host_clean = parsed.hostname.strip().lower()
            host_fmt = f"[{host_clean}]" if ":" in host_clean else host_clean
            port_fmt = f":{port_val}" if port_val else ""
            return f"{parsed.scheme}://{host_fmt}{port_fmt}/***"
    except Exception:
        pass
    return "<redacted-url>"


def _unwrap_ip_candidates(addr: ipaddress._BaseAddress) -> List[ipaddress._BaseAddress]:
    candidates: List[ipaddress._BaseAddress] = [addr]
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        candidates.append(mapped)
    sixtofour = getattr(addr, "sixtofour", None)
    if sixtofour is not None:
        candidates.append(sixtofour)
    teredo = getattr(addr, "teredo", None)
    if isinstance(teredo, tuple):
        for item in teredo:
            if item is not None:
                candidates.append(item)
    return candidates


def _is_single_ip_forbidden(addr: ipaddress._BaseAddress) -> bool:
    return bool(
        (not addr.is_global)
        or addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _is_forbidden_ip(addr: ipaddress._BaseAddress) -> bool:
    return any(_is_single_ip_forbidden(candidate) for candidate in _unwrap_ip_candidates(addr))


def _is_clash_fake_ip(addr: ipaddress._BaseAddress) -> bool:
    return addr.version == 4 and addr in _FAKE_IP_NET


def _validate_host_syntax(raw_host: str) -> Tuple[str, Optional[ipaddress._BaseAddress]]:
    """Normalize hostname, reject localhost/non-canonical IPv4/private literals."""
    if not raw_host:
        raise SubscriptionValidationError("订阅链接缺少主机名")
    if "%" in raw_host:
        raise SubscriptionValidationError("订阅链接不支持带作用域标识的地址")

    host = raw_host.strip().lower().rstrip(".")
    if not host or host.startswith(".") or ".." in host:
        raise SubscriptionValidationError("订阅链接主机名格式无效")

    if (
        host in {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
        or host.endswith((".localhost", ".local", ".internal", ".home.arpa", ".lan", ".corp", ".localdomain"))
    ):
        raise SubscriptionValidationError("订阅链接目标地址不受支持（仅允许公网地址）")

    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_forbidden_ip(literal_ip):
            raise SubscriptionValidationError("订阅链接目标地址不受支持（仅允许公网地址）")
        return host, literal_ip

    # Reject broken IPv6 or non-canonical IPv4 literals (integer, octal 0177.*, hex 0x*, shorthand 127.1).
    if ":" in host:
        raise SubscriptionValidationError("订阅链接 IPv6 地址格式无效")

    try:
        socket.inet_aton(host)
        # Canonical dotted-quad already matched ipaddress.ip_address above;
        # anything else accepted by inet_aton is a non-canonical IPv4 form!
        raise SubscriptionValidationError("订阅链接不支持非标准 IPv4 地址格式")
    except SubscriptionValidationError:
        raise
    except OSError:
        pass

    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise SubscriptionValidationError("订阅链接域名编码无效") from None

    labels = ascii_host.split(".")
    if len(labels) < 2 or any(not lbl for lbl in labels):
        raise SubscriptionValidationError("订阅链接目标地址不受支持（仅允许公网域名或公网 IP）")

    # Reject all-numeric / hex / octal IPv4-like hostnames (e.g. 0177.0.0.1, 0x7f.0.0.1, 127.1, 2130706433).
    last_label = labels[-1]
    if _OCTAL_OR_INT_LABEL_RE.fullmatch(last_label) or _HEX_LABEL_RE.fullmatch(last_label):
        raise SubscriptionValidationError("订阅链接不支持非标准 IPv4 地址格式")
    if all(_OCTAL_OR_INT_LABEL_RE.fullmatch(lbl) or _HEX_LABEL_RE.fullmatch(lbl) for lbl in labels):
        raise SubscriptionValidationError("订阅链接不支持非标准 IPv4 地址格式")
    if any(not _HOSTNAME_LABEL_RE.fullmatch(lbl) for lbl in labels):
        raise SubscriptionValidationError("订阅链接域名格式无效")

    return host, None


def _verify_domain_via_public_dns(host: str) -> List[str]:
    """Verify via public DNS resolvers that a Fake-IP domain resolves only to global IPs."""
    import dns.resolver

    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = list(_PUBLIC_DNS_SERVERS)
    resolver.timeout = 2.0
    resolver.lifetime = 3.5

    verified: List[str] = []
    for rtype in ("A", "AAAA"):
        try:
            answers = resolver.resolve(host, rtype)
        except Exception:
            continue
        for rdata in answers:
            ip_text = rdata.to_text().strip()
            try:
                addr = ipaddress.ip_address(ip_text)
            except ValueError:
                continue
            if _is_forbidden_ip(addr):
                raise SubscriptionValidationError("订阅链接目标地址解析为内网或回环地址，已拦截")
            verified.append(str(addr))

    if not verified:
        raise SubscriptionValidationError("无法通过公网 DNS 验证订阅域名真实解析记录")
    return verified


def _resolve_and_validate_host(
    raw_host: str, port: int, family: int = 0
) -> List[Tuple[int, int, str, int]]:
    """Resolve `raw_host` and validate every returned address against SSRF & Fake-IP rules."""
    host, literal_ip = _validate_host_syntax(raw_host)
    if literal_ip is not None:
        fam = socket.AF_INET6 if literal_ip.version == 6 else socket.AF_INET
        return [(fam, socket.SOCK_STREAM, str(literal_ip), port)]

    try:
        infos = socket.getaddrinfo(host, port, family=family, type=socket.SOCK_STREAM)
    except OSError:
        raise SubscriptionValidationError("无法解析订阅链接域名，请检查域名或网络状态") from None

    if not infos:
        raise SubscriptionValidationError("无法解析订阅链接域名，请检查域名或网络状态")

    resolved: List[Tuple[int, int, str, int]] = []
    saw_fake_ip = False
    for info in infos:
        fam, socktype, proto, _canon, sockaddr = info
        ip_str = sockaddr[0]
        resolved_port = sockaddr[1] if len(sockaddr) > 1 and sockaddr[1] else port
        if "%" in ip_str:
            raise SubscriptionValidationError("订阅链接目标地址解析为链路本地地址，已拦截")
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if _is_clash_fake_ip(addr):
            saw_fake_ip = True
            resolved.append((fam, proto, str(addr), int(resolved_port)))
            continue
        if _is_forbidden_ip(addr):
            raise SubscriptionValidationError("订阅链接目标地址解析为内网或回环地址，已拦截")
        resolved.append((fam, proto, str(addr), int(resolved_port)))

    if not resolved:
        raise SubscriptionValidationError("订阅链接域名未返回有效公网地址")

    if saw_fake_ip:
        _verify_domain_via_public_dns(host)

    return resolved


def _extract_parsed_url_parts(url: str) -> Tuple[str, str, int]:
    """Validate URL structure and extract `(clean_url, normalized_host, effective_port)`."""
    text = str(url or "").strip()
    if not text or len(text) > 4096:
        raise SubscriptionValidationError("订阅链接长度无效")
    if any(ch.isspace() or ord(ch) < 32 for ch in text):
        raise SubscriptionValidationError("订阅链接包含非法空白或控制字符")

    try:
        parsed = urlsplit(text)
    except ValueError:
        raise SubscriptionValidationError("订阅链接格式无效") from None

    if parsed.scheme not in {"http", "https"}:
        raise SubscriptionValidationError("订阅链接仅支持 http:// 或 https://")
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        raise SubscriptionValidationError("订阅链接不支持内嵌 URL 用户名或密码")

    # Safely parse port BEFORE any host / IP literal early-return so malformed
    # ports (e.g. `:8443SECRET`, `:`, `:0`, `:99999`) never leak raw tokens!
    netloc = parsed.netloc or ""
    hostport_tail = netloc.rsplit("]", 1)[-1] if "]" in netloc else netloc
    if hostport_tail.endswith(":"):
        raise SubscriptionValidationError("订阅链接端口号无效")
    try:
        port = parsed.port
    except ValueError:
        raise SubscriptionValidationError("订阅链接端口号无效") from None
    if port is not None and (port <= 0 or port > 65535):
        raise SubscriptionValidationError("订阅链接端口号无效")

    raw_host = (parsed.hostname or "").strip().lower()
    host, _literal_ip = _validate_host_syntax(raw_host)
    effective_port = port or (443 if parsed.scheme == "https" else 80)
    return text, host, effective_port


def validate_subscription_url(url: str, *, resolve_dns: bool = True) -> str:
    """Validate public http(s) URL and block SSRF to local/private networks."""
    text, host, effective_port = _extract_parsed_url_parts(url)
    if resolve_dns:
        _resolve_and_validate_host(host, effective_port)
    return text


class _SafeSubscriptionResolver(aiohttp.abc.AbstractResolver):
    """Connect-time DNS resolver preventing DNS rebinding TOCTOU across hops/retries."""

    def __init__(self, *, passthrough_hosts: Optional[Set[str]] = None) -> None:
        self._passthrough_hosts = {h.lower().rstrip(".") for h in (passthrough_hosts or set()) if h}

    async def resolve(
        self, host: str, port: int = 0, family: int = socket.AF_INET
    ) -> List[Dict[str, Any]]:
        clean = str(host or "").strip().lower().rstrip(".")
        if clean and clean in self._passthrough_hosts:
            loop = asyncio.get_running_loop()
            infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM, family=family)
            return [
                {
                    "hostname": host,
                    "host": info[4][0],
                    "port": info[4][1],
                    "family": info[0],
                    "proto": info[2],
                    "flags": socket.AI_NUMERICHOST,
                }
                for info in infos
            ]

        records = await asyncio.to_thread(_resolve_and_validate_host, host, port, family)
        numeric_flags = socket.AI_NUMERICHOST | getattr(socket, "AI_NUMERICSERV", 0)
        return [
            {
                "hostname": host,
                "host": ip_str,
                "port": resolved_port,
                "family": fam,
                "proto": proto,
                "flags": numeric_flags,
            }
            for fam, proto, ip_str, resolved_port in records
        ]

    async def close(self) -> None:
        return None


def _env_proxy_hosts() -> Set[str]:
    hosts: Set[str] = set()
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        val = os.environ.get(key, "").strip()
        if not val:
            continue
        try:
            p = urlsplit(val if "://" in val else f"http://{val}")
            if p.hostname:
                hosts.add(p.hostname.strip().lower().rstrip("."))
        except Exception:
            continue
    return hosts


def _b64decode_text(raw: str) -> str:
    cleaned = re.sub(r"\s+", "", str(raw or "").strip())
    if not cleaned:
        return ""
    cleaned = cleaned.replace("-", "+").replace("_", "/").rstrip("=")
    if not cleaned:
        return ""
    pad = (-len(cleaned)) % 4
    if pad:
        cleaned += "=" * pad
    try:
        decoded = base64.b64decode(cleaned, validate=False)
        return decoded.decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _safe_parsed_port(parsed: Any) -> int:
    try:
        p = parsed.port
    except ValueError:
        return 0
    if p is None or not (1 <= int(p) <= 65535):
        return 0
    return int(p)


def _bool_param(qs: Dict[str, List[str]], *keys: str) -> bool:
    for key in keys:
        vals = qs.get(key)
        if vals and str(vals[0]).strip().lower() in {"1", "true", "yes", "on"}:
            return True
    return False


def _first_param(qs: Dict[str, List[str]], *keys: str, default: str = "") -> str:
    for key in keys:
        vals = qs.get(key)
        if vals and str(vals[0]).strip():
            return str(vals[0]).strip()
    return default


def _parse_ss_uri(line: str, index: int) -> Optional[Dict[str, Any]]:
    body = line[len("ss://") :]
    fragment = ""
    if "#" in body:
        body, fragment = body.split("#", 1)
    name = unquote(fragment).strip() or f"SS-{index}"
    body = body.split("?", 1)[0].strip()

    method = password = server = ""
    port = 0
    if "@" in body:
        raw_userinfo, hostport = body.rsplit("@", 1)
        userinfo = unquote(raw_userinfo)
        if ":" not in userinfo:
            userinfo = _b64decode_text(userinfo)
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)
        parsed_hp = urlsplit(f"ss://{hostport}")
        server = (parsed_hp.hostname or "").strip()
        port = _safe_parsed_port(parsed_hp)
    else:
        decoded = _b64decode_text(unquote(body))
        if "@" not in decoded or ":" not in decoded:
            return None
        userinfo, hostport = decoded.rsplit("@", 1)
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)
        parsed_hp = urlsplit(f"ss://{hostport}")
        server = (parsed_hp.hostname or "").strip()
        port = _safe_parsed_port(parsed_hp)

    if not server or not port or not method:
        return None
    return {
        "name": name,
        "type": "ss",
        "server": server,
        "port": port,
        "cipher": method,
        "password": password,
        "udp": True,
    }


def _parse_vmess_uri(line: str, index: int) -> Optional[Dict[str, Any]]:
    raw = _b64decode_text(unquote(line[len("vmess://") :]))
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    server = str(data.get("add") or "").strip()
    if server.startswith("[") and server.endswith("]"):
        server = server[1:-1].strip()
    uuid = str(data.get("id") or "").strip()
    port = _safe_int(data.get("port"), default=0)
    if not server or not (1 <= port <= 65535) or not uuid:
        return None
    aid = _safe_int(data.get("aid"), default=0)
    if aid < 0:
        aid = 0
    name = str(data.get("ps") or "").strip() or f"VMess-{index}"
    net = str(data.get("net") or "tcp").strip().lower()
    tls = str(data.get("tls") or "").strip().lower() in {"tls", "1", "true"}
    sni = str(data.get("sni") or data.get("host") or "").strip()
    proxy: Dict[str, Any] = {
        "name": name,
        "type": "vmess",
        "server": server,
        "port": port,
        "uuid": uuid,
        "alterId": aid,
        "cipher": str(data.get("scy") or "auto"),
        "udp": True,
        "tls": tls,
    }
    if sni:
        proxy["servername"] = sni
    if net == "ws":
        proxy["network"] = "ws"
        ws_opts: Dict[str, Any] = {"path": str(data.get("path") or "/")}
        if data.get("host"):
            ws_opts["headers"] = {"Host": str(data["host"])}
        proxy["ws-opts"] = ws_opts
    elif net == "grpc":
        proxy["network"] = "grpc"
        proxy["grpc-opts"] = {"grpc-service-name": str(data.get("path") or "")}
    return proxy


def _parse_vless_uri(line: str, index: int) -> Optional[Dict[str, Any]]:
    parsed = urlsplit(line)
    port = _safe_parsed_port(parsed)
    if not parsed.hostname or not port or not parsed.username:
        return None
    qs = parse_qs(parsed.query)
    name = unquote(parsed.fragment or "").strip() or f"VLESS-{index}"
    security = _first_param(qs, "security", default="none").lower()
    network = _first_param(qs, "type", default="tcp").lower()
    proxy: Dict[str, Any] = {
        "name": name,
        "type": "vless",
        "server": parsed.hostname,
        "port": port,
        "uuid": unquote(parsed.username),
        "udp": True,
        "tls": security in {"tls", "reality"},
    }
    sni = _first_param(qs, "sni", "peer")
    if sni:
        proxy["servername"] = sni
    flow = _first_param(qs, "flow")
    if flow:
        proxy["flow"] = flow
    fp = _first_param(qs, "fp")
    if fp:
        proxy["client-fingerprint"] = fp
    if _bool_param(qs, "allowInsecure", "insecure"):
        proxy["skip-cert-verify"] = True
    if security == "reality":
        pbk = _first_param(qs, "pbk")
        sid = _first_param(qs, "sid")
        reality_opts: Dict[str, Any] = {}
        if pbk:
            reality_opts["public-key"] = pbk
        if sid:
            reality_opts["short-id"] = sid
        if reality_opts:
            proxy["reality-opts"] = reality_opts
    if network == "ws":
        proxy["network"] = "ws"
        ws_opts: Dict[str, Any] = {"path": _first_param(qs, "path", default="/")}
        host = _first_param(qs, "host")
        if host:
            ws_opts["headers"] = {"Host": host}
        proxy["ws-opts"] = ws_opts
    elif network == "grpc":
        proxy["network"] = "grpc"
        proxy["grpc-opts"] = {"grpc-service-name": _first_param(qs, "serviceName", "path")}
    return proxy


def _extract_full_userinfo_password(parsed: Any) -> str:
    raw_userinfo, sep, _ = (parsed.netloc or "").rpartition("@")
    if not sep or not raw_userinfo:
        return ""
    return unquote(raw_userinfo)


def _parse_trojan_uri(line: str, index: int) -> Optional[Dict[str, Any]]:
    parsed = urlsplit(line)
    port = _safe_parsed_port(parsed)
    password = _extract_full_userinfo_password(parsed)
    if not parsed.hostname or not port or not password:
        return None
    qs = parse_qs(parsed.query)
    name = unquote(parsed.fragment or "").strip() or f"Trojan-{index}"
    proxy: Dict[str, Any] = {
        "name": name,
        "type": "trojan",
        "server": parsed.hostname,
        "port": port,
        "password": password,
        "udp": True,
    }
    sni = _first_param(qs, "sni", "peer")
    if sni:
        proxy["sni"] = sni
    if _bool_param(qs, "allowInsecure", "insecure"):
        proxy["skip-cert-verify"] = True
    network = _first_param(qs, "type", default="tcp").lower()
    if network == "ws":
        proxy["network"] = "ws"
        ws_opts: Dict[str, Any] = {"path": _first_param(qs, "path", default="/")}
        host = _first_param(qs, "host")
        if host:
            ws_opts["headers"] = {"Host": host}
        proxy["ws-opts"] = ws_opts
    elif network == "grpc":
        proxy["network"] = "grpc"
        proxy["grpc-opts"] = {"grpc-service-name": _first_param(qs, "serviceName", "path")}
    return proxy


def _parse_hy2_uri(line: str, index: int) -> Optional[Dict[str, Any]]:
    normalized = "hysteria2://" + line.split("://", 1)[1]
    parsed = urlsplit(normalized)
    port = _safe_parsed_port(parsed)
    password = _extract_full_userinfo_password(parsed)
    if not parsed.hostname or not port or not password:
        return None
    qs = parse_qs(parsed.query)
    name = unquote(parsed.fragment or "").strip() or f"Hysteria2-{index}"
    proxy: Dict[str, Any] = {
        "name": name,
        "type": "hysteria2",
        "server": parsed.hostname,
        "port": port,
        "password": password,
    }
    sni = _first_param(qs, "sni")
    if sni:
        proxy["sni"] = sni
    if _bool_param(qs, "insecure", "allowInsecure"):
        proxy["skip-cert-verify"] = True
    obfs = _first_param(qs, "obfs")
    if obfs:
        proxy["obfs"] = obfs
        obfs_pwd = _first_param(qs, "obfs-password")
        if obfs_pwd:
            proxy["obfs-password"] = obfs_pwd
    return proxy


def _parse_tuic_uri(line: str, index: int) -> Optional[Dict[str, Any]]:
    parsed = urlsplit(line)
    port = _safe_parsed_port(parsed)
    raw_userinfo, sep, _ = (parsed.netloc or "").rpartition("@")
    if not parsed.hostname or not port or not sep or not raw_userinfo:
        return None
    if parsed.password is not None:
        uuid = unquote(parsed.username or "")
        password = unquote(parsed.password)
    else:
        decoded_ui = unquote(raw_userinfo)
        if ":" in decoded_ui:
            uuid, password = decoded_ui.split(":", 1)
        else:
            uuid, password = decoded_ui, ""
    if not uuid:
        return None
    qs = parse_qs(parsed.query)
    name = unquote(parsed.fragment or "").strip() or f"TUIC-{index}"
    proxy: Dict[str, Any] = {
        "name": name,
        "type": "tuic",
        "server": parsed.hostname,
        "port": port,
        "uuid": uuid,
        "password": password,
        "udp": True,
    }
    sni = _first_param(qs, "sni")
    if sni:
        proxy["sni"] = sni
    alpn = _first_param(qs, "alpn")
    if alpn:
        proxy["alpn"] = [item.strip() for item in alpn.split(",") if item.strip()]
    cc = _first_param(qs, "congestion_control", "congestion-controller")
    if cc:
        proxy["congestion-controller"] = cc
    if _bool_param(qs, "insecure", "allowInsecure"):
        proxy["skip-cert-verify"] = True
    return proxy


def _parse_socks_uri(line: str, index: int) -> Optional[Dict[str, Any]]:
    rest = line.split("://", 1)[1]
    fragment = ""
    if "#" in rest:
        rest, fragment = rest.split("#", 1)
    query = ""
    if "?" in rest:
        rest, query = rest.split("?", 1)
    if "@" not in rest and ":" not in rest:
        maybe_decoded = _b64decode_text(unquote(rest))
        if "@" in maybe_decoded or ":" in maybe_decoded:
            rest = maybe_decoded
    rebuilt = f"socks5://{rest}"
    if query:
        rebuilt += f"?{query}"
    if fragment:
        rebuilt += f"#{fragment}"

    parsed = urlsplit(rebuilt)
    port = _safe_parsed_port(parsed)
    if not parsed.hostname or not port:
        return None
    name = unquote(parsed.fragment or "").strip() or f"SOCKS5-{index}"
    proxy: Dict[str, Any] = {
        "name": name,
        "type": "socks5",
        "server": parsed.hostname,
        "port": port,
        "udp": True,
    }
    raw_userinfo, sep, _ = (parsed.netloc or "").rpartition("@")
    if sep and raw_userinfo:
        if parsed.password is not None:
            username = unquote(parsed.username or "")
            password = unquote(parsed.password)
        else:
            unq = unquote(raw_userinfo)
            if ":" in unq:
                username, password = unq.split(":", 1)
            else:
                b64 = _b64decode_text(unq)
                if ":" in b64:
                    username, password = b64.split(":", 1)
                else:
                    username, password = unq, ""
        if username:
            proxy["username"] = username
        if password != "":
            proxy["password"] = password
    return proxy


def _parse_uri_line(line: str, index: int) -> Optional[Dict[str, Any]]:
    lower = line.lower()
    if lower.startswith("ss://"):
        return _parse_ss_uri(line, index)
    if lower.startswith("vmess://"):
        return _parse_vmess_uri(line, index)
    if lower.startswith("vless://"):
        return _parse_vless_uri(line, index)
    if lower.startswith("trojan://"):
        return _parse_trojan_uri(line, index)
    if lower.startswith("hysteria2://") or lower.startswith("hy2://"):
        return _parse_hy2_uri(line, index)
    if lower.startswith("tuic://"):
        return _parse_tuic_uri(line, index)
    if lower.startswith("socks5://") or lower.startswith("socks://"):
        return _parse_socks_uri(line, index)
    return None


def _sync_group_proxy_names(
    groups: List[Dict[str, Any]],
    assigned_by_base: Dict[str, List[str]],
) -> List[Dict[str, Any]]:
    synced_groups: List[Dict[str, Any]] = []
    for raw_group in groups:
        grp = copy.deepcopy(raw_group)
        members = grp.get("proxies")
        if isinstance(members, list):
            str_members = [str(m) for m in members if m is not None]
            occ_counts = Counter(str_members)
            seen_idx: Dict[str, int] = {}
            new_members: List[str] = []
            for m in str_members:
                assigned = assigned_by_base.get(m)
                if not assigned:
                    if m not in new_members:
                        new_members.append(m)
                    continue
                if occ_counts[m] == 1 and len(assigned) > 1:
                    for expanded in assigned:
                        if expanded not in new_members:
                            new_members.append(expanded)
                else:
                    idx = seen_idx.get(m, 0)
                    seen_idx[m] = idx + 1
                    if idx < len(assigned):
                        mapped = assigned[idx]
                        if mapped not in new_members:
                            new_members.append(mapped)
                    if idx + 1 == occ_counts[m] and len(assigned) > occ_counts[m]:
                        for extra_name in assigned[occ_counts[m] :]:
                            if extra_name not in new_members:
                                new_members.append(extra_name)
            grp["proxies"] = new_members
        synced_groups.append(grp)
    return synced_groups


def _deduplicate_proxy_names(data: Dict[str, Any]) -> Dict[str, Any]:
    proxies = data.get("proxies") or []
    counts: Dict[str, int] = {}
    used_names: Set[str] = set()
    assigned_by_base: Dict[str, List[str]] = {}
    clean_proxies: List[Dict[str, Any]] = []

    for idx, raw in enumerate(proxies, start=1):
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        base = str(item.get("name") or f"Node-{idx}").strip() or f"Node-{idx}"
        name = base
        if name in used_names:
            n = counts.get(base, 1) + 1
            while f"{base} #{n}" in used_names:
                n += 1
            counts[base] = n
            name = f"{base} #{n}"
        else:
            counts[base] = 1
        used_names.add(name)
        assigned_by_base.setdefault(base, []).append(name)
        item["name"] = name
        clean_proxies.append(item)

    if not clean_proxies:
        raise SubscriptionValidationError("订阅中未找到任何有效代理节点")

    result = dict(data)
    result["proxies"] = clean_proxies
    groups = result.get("proxy-groups")
    if not isinstance(groups, list) or not groups or any(not isinstance(g, dict) for g in groups):
        result["proxy-groups"] = [
            {
                "name": "Proxy",
                "type": "select",
                "proxies": [p["name"] for p in clean_proxies],
            }
        ]
    else:
        result["proxy-groups"] = _sync_group_proxy_names(groups, assigned_by_base)
    return result


def parse_subscription_payload(raw_text: str) -> Dict[str, Any]:
    """Parse Clash/Mihomo YAML or Base64/plain share-URI subscriptions."""
    text = str(raw_text or "").lstrip("\ufeff").strip()
    if not text:
        raise SubscriptionValidationError("订阅内容为空")
    if len(text.encode("utf-8", errors="ignore")) > MAX_SUBSCRIPTION_BYTES:
        raise SubscriptionValidationError("订阅内容超过 5MB 上限")

    # 1. Try Clash/Mihomo YAML first when it looks like YAML with proxies.
    if "proxies:" in text:
        try:
            loaded = yaml.safe_load(text)
            if isinstance(loaded, dict) and isinstance(loaded.get("proxies"), list) and loaded["proxies"]:
                return _deduplicate_proxy_names(loaded)
        except SubscriptionValidationError:
            raise
        except Exception:
            pass

    # 2. Try plain or Base64-encoded URI share links.
    candidate_text = text
    lines = [ln.strip() for ln in candidate_text.splitlines() if ln.strip()]
    if not any(ln.lower().startswith(_URI_SCHEMES) for ln in lines):
        decoded = _b64decode_text(text)
        if decoded:
            candidate_text = decoded
            lines = [ln.strip() for ln in candidate_text.splitlines() if ln.strip()]

    # Decoded payload could itself be YAML!
    if "proxies:" in candidate_text and not any(ln.lower().startswith(_URI_SCHEMES) for ln in lines[:3]):
        try:
            loaded = yaml.safe_load(candidate_text)
            if isinstance(loaded, dict) and isinstance(loaded.get("proxies"), list) and loaded["proxies"]:
                return _deduplicate_proxy_names(loaded)
        except SubscriptionValidationError:
            raise
        except Exception:
            pass

    parsed_proxies: List[Dict[str, Any]] = []
    for idx, ln in enumerate(lines, start=1):
        if ln.lower().startswith(_URI_SCHEMES):
            try:
                node = _parse_uri_line(ln, idx)
            except Exception:
                continue
            if node:
                parsed_proxies.append(node)

    if parsed_proxies:
        return _deduplicate_proxy_names({"proxies": parsed_proxies})

    raise SubscriptionValidationError("无法识别订阅内容格式（仅支持 Clash YAML 或常见代理分享链接）")


Transport = Callable[[str, float, bool], Awaitable[Tuple[int, Dict[str, str], bytes]]]


async def _default_transport(
    url: str, timeout: float, trust_env: bool
) -> Tuple[int, Dict[str, str], bytes]:
    _, host, effective_port = _extract_parsed_url_parts(url)
    # Validate connect-time DNS even when trust_env=True (HTTP_PROXY) so unresolvable
    # or rebound internal hostnames are never forwarded to a local proxy.
    await asyncio.to_thread(_resolve_and_validate_host, host, effective_port)

    passthrough = _env_proxy_hosts() if trust_env else set()
    resolver = _SafeSubscriptionResolver(passthrough_hosts=passthrough)
    connector = aiohttp.TCPConnector(resolver=resolver)
    headers = {"User-Agent": SUBSCRIPTION_UA, "Accept": "*/*"}
    client_timeout = aiohttp.ClientTimeout(total=timeout)
    async with aiohttp.ClientSession(
        connector=connector, timeout=client_timeout, trust_env=trust_env
    ) as session:
        async with session.get(url, headers=headers, allow_redirects=False) as resp:
            chunks = []
            total = 0
            async for chunk in resp.content.iter_chunked(65536):
                total += len(chunk)
                if total > MAX_SUBSCRIPTION_BYTES:
                    raise SubscriptionValidationError("订阅内容超过 5MB 上限")
                chunks.append(chunk)
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, b"".join(chunks)


async def fetch_and_parse_subscription(
    url: str,
    *,
    timeout: float = 15.0,
    transport: Optional[Transport] = None,
    resolve_dns: bool = True,
) -> ParsedSubscription:
    """Fetch a public subscription URL safely and parse its nodes.

    Never echoes the raw URL in errors or returned payloads.
    """
    current_url = validate_subscription_url(url, resolve_dns=resolve_dns)
    redacted = redact_subscription_url(current_url)
    do_get = transport or _default_transport

    async def _fetch_with_redirects(trust_env: bool) -> Tuple[int, Dict[str, str], bytes]:
        target = current_url
        for _ in range(MAX_REDIRECTS + 1):
            status, headers, body = await do_get(target, timeout, trust_env)
            if status in {301, 302, 303, 307, 308}:
                location = headers.get("location", "").strip()
                if not location:
                    raise SubscriptionValidationError("订阅服务器返回空重定向地址")
                next_url = urljoin(target, location)
                target = validate_subscription_url(next_url, resolve_dns=resolve_dns)
                continue
            return status, headers, body
        raise SubscriptionValidationError("订阅链接重定向次数过多")

    status = 0
    headers: Dict[str, str] = {}
    body = b""
    last_err: Optional[Exception] = None
    for trust_env in (False, True):
        try:
            status, headers, body = await _fetch_with_redirects(trust_env)
            last_err = None
            break
        except SubscriptionValidationError:
            raise
        except Exception as exc:
            last_err = exc
            if transport is not None:
                break
            continue

    if last_err is not None:
        raise RuntimeError(f"拉取订阅失败（{redacted}），请检查网络连通性或代理状态") from None
    if status != 200:
        raise RuntimeError(f"订阅服务器返回 HTTP {status}（{redacted}）")

    raw_text = body.decode("utf-8", errors="replace")
    parsed = parse_subscription_payload(raw_text)
    clean_userinfo = sanitize_userinfo_header(headers.get("subscription-userinfo"))
    return ParsedSubscription(
        proxies=list(parsed.get("proxies") or []),
        userinfo=clean_userinfo,
        redacted_url=redacted,
        data=parsed,
        proxy_groups=list(parsed.get("proxy-groups") or []),
    )
