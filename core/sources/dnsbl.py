"""DNSBL blacklist lookup via dnspython. Hit on any zone is a hard veto."""
from __future__ import annotations

import asyncio
import ipaddress
from typing import Dict, List, Optional, Tuple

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


def _reverse_ipv4(ip: str) -> Optional[str]:
    try:
        addr = ipaddress.IPv4Address((ip or "").strip())
    except (ipaddress.AddressValueError, ValueError, AttributeError):
        return None
    return ".".join(reversed(str(addr).split(".")))


def _is_dnsbl_a_hit(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr in _LOOPBACK_NET and addr not in _BLOCKED_RESOLVER_NET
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


class DNSBLSource:
    def __init__(self, zones: Optional[List[str]] = None):
        self.zones = list(zones) if zones is not None else list(DEFAULT_ZONES)

    def _query_zone(self, reversed_ip: str, zone: str) -> Tuple[Optional[str], Optional[str], str]:
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2.0
            resolver.lifetime = 3.0
            query = f"{reversed_ip}.{zone}"
            answers = resolver.resolve(query, "A")
            hit = False
            for rdata in answers:
                if _is_dnsbl_a_hit(rdata.to_text().strip()):
                    hit = True
                    break
            if not hit:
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
