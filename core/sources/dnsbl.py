"""DNSBL blacklist lookup via dnspython. Hit on any zone is a hard veto."""
from __future__ import annotations

import asyncio
import ipaddress
import json
from typing import Dict, FrozenSet, List, Optional, Tuple
from urllib.parse import quote
from urllib.request import Request, urlopen

import dns.exception
import dns.resolver

DEFAULT_ZONES = [
    "zen.spamhaus.org", "bl.spamcop.net", "dnsbl.sorbs.net",
    "dnsbl.dronebl.org", "b.barracudacentral.org", "bl.blocklist.de",
    "tor.dnsbl.sectoor.de",
]

_LOOPBACK_NET = ipaddress.ip_network("127.0.0.0/8")
# Spamhaus "blocked / open resolver" answers (not a listing).
_BLOCKED_RESOLVER_NET = ipaddress.ip_network("127.255.255.0/24")
# RFC 2544 / Clash & Mihomo Fake-IP range hijacking local UDP/53 queries.
_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")
_DOH_ENDPOINTS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)
# Pure dynamic/residential ISP outbound-port-25 mail policy codes (PBL / DUL),
# which are NOT abuse/spam listings and must not black-mark genuine home ISPs.
_IGNORED_POLICY_CODES: Dict[str, FrozenSet[str]] = {
    "zen.spamhaus.org": frozenset({"127.0.0.10", "127.0.0.11"}),
    "dnsbl.sorbs.net": frozenset({"127.0.0.10"}),
}


def _reverse_ipv4(ip: str) -> Optional[str]:
    try:
        addr = ipaddress.IPv4Address((ip or "").strip())
    except (ipaddress.AddressValueError, ValueError, AttributeError):
        return None
    return ".".join(reversed(str(addr).split(".")))


def _is_policy_only_code(ip_str: str, zone: str = "") -> bool:
    norm_zone = str(zone or "").strip().rstrip(".").lower()
    clean_ip = str(ip_str or "").strip()
    return clean_ip in _IGNORED_POLICY_CODES.get(norm_zone, frozenset())


def _is_dnsbl_a_hit(ip_str: str, zone: str = "") -> bool:
    try:
        clean_ip = str(ip_str or "").strip()
        addr = ipaddress.ip_address(clean_ip)
        if addr not in _LOOPBACK_NET or addr in _BLOCKED_RESOLVER_NET:
            return False
        if _is_policy_only_code(clean_ip, zone):
            return False
        return True
    except (ValueError, TypeError):
        return False


def _txt_reason(rdata) -> str:
    strings = getattr(rdata, "strings", None)
    if strings:
        parts = []
        for s in strings:
            if isinstance(s, bytes):
                parts.append(s.decode("utf-8", "replace"))
            else:
                parts.append(str(s))
        return "".join(parts)
    text = rdata.to_text()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return text[1:-1]
    return text


def _is_fake_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(str(ip_str or "").strip()) in _FAKE_IP_NET
    except (ValueError, TypeError):
        return False


def _strip_quotes(text: str) -> str:
    s = str(text or "").strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    return s


class DNSBLSource:
    def __init__(self, zones: Optional[List[str]] = None):
        self.zones = list(zones) if zones is not None else list(DEFAULT_ZONES)

    def _doh_json(self, qname: str, qtype: str) -> Optional[Dict]:
        for base in _DOH_ENDPOINTS:
            url = f"{base}?name={quote(qname)}&type={quote(qtype)}"
            req = Request(url, headers={"Accept": "application/dns-json", "User-Agent": "NodeScope/1.0"})
            try:
                with urlopen(req, timeout=2.5) as resp:
                    if resp.status == 200:
                        data = json.loads(resp.read().decode("utf-8", "replace"))
                        if isinstance(data, dict):
                            return data
            except Exception:
                continue
        return None

    def _query_zone_doh(self, query: str, zone: str) -> Tuple[Optional[str], Optional[str], str]:
        """Fallback to DNS-over-HTTPS when local UDP/53 is hijacked by Clash/Mihomo Fake-IP."""
        data = self._doh_json(query, "A")
        if not isinstance(data, dict):
            return (None, None, "unknown")
        status = data.get("Status")
        if status == 3:
            return (None, None, "clear")
        if status != 0:
            return (None, None, "unknown")
        answers = data.get("Answer")
        if not isinstance(answers, list) or not answers:
            return (None, None, "unknown")

        hit = False
        saw_policy_only = False
        saw_untrusted = False
        for ans in answers:
            if not isinstance(ans, dict) or ans.get("type") != 1:
                continue
            ip_text = str(ans.get("data") or "").strip()
            if _is_dnsbl_a_hit(ip_text, zone):
                hit = True
                break
            if _is_policy_only_code(ip_text, zone):
                saw_policy_only = True
            else:
                saw_untrusted = True

        if not hit:
            if saw_policy_only and not saw_untrusted:
                return (None, None, "clear")
            return (None, None, "unknown")

        reason = None
        txt_data = self._doh_json(query, "TXT")
        if isinstance(txt_data, dict) and isinstance(txt_data.get("Answer"), list):
            parts = [
                _strip_quotes(str(item.get("data") or ""))
                for item in txt_data["Answer"]
                if isinstance(item, dict) and item.get("type") == 16 and item.get("data")
            ]
            parts = [p for p in parts if p]
            reason = " ".join(parts) if parts else None
        return (zone, reason, "hit")

    def _query_zone(self, reversed_ip: str, zone: str) -> Tuple[Optional[str], Optional[str], str]:
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2.0
            resolver.lifetime = 3.0
            query = f"{reversed_ip}.{zone}"
            answers = resolver.resolve(query, "A")
            hit = False
            saw_policy_only = False
            saw_untrusted = False
            saw_fake_ip = False
            for rdata in answers:
                ip_text = rdata.to_text().strip()
                if _is_fake_ip(ip_text):
                    saw_fake_ip = True
                    continue
                if _is_dnsbl_a_hit(ip_text, zone):
                    hit = True
                    break
                if _is_policy_only_code(ip_text, zone):
                    saw_policy_only = True
                else:
                    saw_untrusted = True
            if saw_fake_ip and not hit:
                return self._query_zone_doh(query, zone)
            if not hit:
                if saw_policy_only and not saw_untrusted:
                    return (None, None, "clear")
                # Blocked resolvers and unexpected positive DNS responses
                # cannot establish that an address is absent from a list.
                return (None, None, "unknown")
            reason = None
            try:
                txts = resolver.resolve(query, "TXT")
                parts = [_txt_reason(rdata) for rdata in txts]
                parts = [p for p in parts if p]
                reason = " ".join(parts) if parts else None
            except Exception:
                reason = None
            return (zone, reason, "hit")
        except dns.resolver.NXDOMAIN:
            return (None, None, "clear")
        except dns.exception.Timeout:
            return (None, None, "unknown")
        except Exception:
            return (None, None, "unknown")

    async def check(self, ip: str) -> Optional[Dict]:
        try:
            reversed_ip = _reverse_ipv4(ip)
            if reversed_ip is None:
                return {"hits": [], "reasons": {}}

            tasks = [
                asyncio.wait_for(
                    asyncio.to_thread(self._query_zone, reversed_ip, zone),
                    timeout=4,
                )
                for zone in self.zones
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True) if tasks else []

            hits: List[str] = []
            reasons: Dict[str, Optional[str]] = {}
            checked, unknown = [], []
            for queried_zone, res in zip(self.zones, results):
                if isinstance(res, Exception) or not res:
                    unknown.append(queried_zone)
                    continue
                try:
                    zone, reason, state = res
                except (TypeError, ValueError):
                    unknown.append(queried_zone)
                    continue
                if state in {"clear", "hit"}:
                    checked.append(queried_zone)
                else:
                    unknown.append(queried_zone)
                if zone:
                    hits.append(zone)
                    reasons[zone] = reason
            checked = list(dict.fromkeys(checked))
            return {
                "hits": hits, "reasons": reasons,
                "status": "hit" if hits else "clear" if len(checked) >= 2 else "unknown",
                "checked_zones": checked, "unknown_zones": list(dict.fromkeys(unknown)),
            }
        except Exception:
            return {"hits": [], "reasons": {}}
