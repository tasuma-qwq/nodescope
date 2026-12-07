"""Public lookups listed in the supplied Claude tutorial, with per-source evidence.

No account, cookie, paid API or browser fingerprint is submitted. Numeric scores
keep their original direction; IPinfo's ASN alone is not residential evidence.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from html.parser import HTMLParser
import ipaddress
import math
import re

from curl_cffi.requests import Session

SITES = {
    "ippure": ("IPPure", "https://ippure.com/"),
    "ipinfo": ("IPinfo", "https://ipinfo.io/"),
    "scamalytics": ("Scamalytics", "https://scamalytics.com/ip"),
    "ip2location": ("IP2Location", "https://www.ip2location.com/"),
    "netcoffee": ("Net.Coffee · IP评分", "https://ip.net.coffee/ip/"),
}


def score(value):
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(str(value).strip().removesuffix("%"))
        return number if math.isfinite(number) and 0 <= number <= 100 else None
    except (ValueError, TypeError):
        return None


def network_type(value):
    text = str(value or "").lower()
    if "isp/mob" in text:
        return "固网／移动 ISP（未细分）"
    if any(x in text for x in ("dch", "hosting", "datacenter", "data center")):
        return "数据中心"
    if any(x in text for x in ("mob", "mobile", "cellular")):
        return "移动网络"
    if "residential" in text or "fixed line" in text:
        return "住宅"
    if text == "isp" or text.startswith("(isp)"):
        return "ISP 网络（未证实住宅）"
    if text in {"business", "com", "org"} or text.startswith("(com)"):
        return "商业网络"
    return None


class Rows(HTMLParser):
    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.rows, self.cells, self.parts, self.cell = {}, [], [], False
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self.cells = []
        if tag in {"th", "td"}:
            self.parts, self.cell = [], True

    def handle_data(self, data):
        if self.cell:
            self.parts.append(data)

    def handle_endtag(self, tag):
        if tag in {"th", "td"} and self.cell:
            self.cells.append(" ".join("".join(self.parts).split()))
            self.cell = False
        if tag == "tr" and len(self.cells) >= 2:
            self.rows.setdefault(self.cells[0].lower(), self.cells[1])


def evidence(source, ip):
    title, url = SITES[source]
    if ip:
        url = {
            "ipinfo": f"https://ipinfo.io/{ip}",
            "scamalytics": f"https://scamalytics.com/ip/{ip}",
            "ip2location": f"https://www.ip2location.com/demo/{ip}",
            "netcoffee": f"https://ip.net.coffee/ip/{ip}",
        }.get(source, url)
    return {"source": source, "title": title, "url": url, "checked_ip": ip,
            "status": "unknown", "risk_score": None, "trust_score": None,
            "ip_type": None, "reason": "没有可验证的数据",
            "checked_at": datetime.now(timezone.utc).isoformat()}


def parse_result(source, ip, payload):
    row = evidence(source, ip)
    if source == "ipinfo" and isinstance(payload, str):
        title = re.search(r"<title>\s*" + re.escape(ip) + r"\s*\|[^<]*IPinfo\s*</title>", payload, re.I)
        if not title:
            return row
        fields = Rows(payload).rows
        payload = {"ip": ip, "asn": {"type": fields.get("as type") or fields.get("company type")}}
    if source in {"ipinfo", "ippure", "netcoffee"}:
        if not isinstance(payload, dict) or payload.get("ip") != ip:
            row["reason"] = "返回 IP 不匹配或无 IP 证据"
            return row
        if source == "ippure":
            row["risk_score"] = score(payload.get("fraudScore"))
            resi = payload.get("isResidential")
            row["ip_type"] = "住宅" if resi is True else "非住宅（未细分）" if resi is False else None
        elif source == "ipinfo":
            asn = payload.get("asn") or payload.get("as") or {}
            company = payload.get("company") or {}
            row["ip_type"] = network_type(asn.get("type") if isinstance(asn, dict) else None)
            if not row["ip_type"] and isinstance(company, dict):
                row["ip_type"] = network_type(company.get("type"))
            # Anonymous JSON often has only geo/ASN. Do not infer type from org.
            row["reason"] = "已取得 IP 信息；当前响应未提供风险分或明确网络类型"
        else:
            row["trust_score"] = score(payload.get("trust_score"))
            row["source_view"] = "ip-score"
            row["ip_type"] = "数据中心" if payload.get("is_datacenter") is True else None
            if not row["ip_type"] and payload.get("isResidential") is True:
                row["ip_type"] = "住宅"
            if not row["ip_type"] and payload.get("is_mobile") is True:
                row["ip_type"] = "移动网络"
            if not row["ip_type"]:
                row["ip_type"] = network_type(payload.get("company_type"))
            if payload.get("asn_kind") in {"residential", "hosting", "isp", "business", "cdn", "education", "government"}:
                row["asn_type"] = payload["asn_kind"]
    else:
        if not isinstance(payload, str):
            return row
        table = Rows(payload).rows
        if source == "scamalytics":
            if not re.search(r"<h1[^>]*>\s*" + re.escape(ip) + r"\s+Fraud Risk\s*</h1>", payload, re.I):
                return row
            match = re.search(r"Fraud Score:\s*(\d+(?:\.\d+)?)\b", payload)
            row["risk_score"] = score(match.group(1)) if match else None
            row["ip_type"] = "数据中心" if table.get("datacenter", "").lower() == "yes" else network_type(table.get("connection type"))
        else:
            if table.get("ip address") != ip:
                row["reason"] = "返回 IP 不匹配或网页需要交互验证"
                return row
            row["risk_score"] = score(table.get("fraud score"))
            row["ip_type"] = network_type(table.get("usage type"))
            as_usage = network_type(table.get("as usage type"))
            if as_usage:
                row["asn_type"] = f"ASN: {as_usage}"
    if any(row[key] is not None for key in ("risk_score", "trust_score", "ip_type")):
        row["status"], row["reason"] = "ok", ""
        if source == "ipinfo":
            row["reason"] = "未提供风险分；类型依据来源的 ASN／公司分类"
        if source == "netcoffee":
            row["reason"] = "IP 评分页的站点信任分，越高越好"
    elif source == "ipinfo":
        row["status"] = "partial"
    return row


class DocumentQualitySources:
    def __init__(self):
        self._cache, self._pending = {}, {}
        self._slots = asyncio.Semaphore(4)

    def clear(self):
        self._cache.clear()
        for task in self._pending.values():
            task.cancel()
        self._pending.clear()

    async def check(self, ip, proxy, primary, ippure):
        try:
            if not ipaddress.ip_address(ip).is_global:
                raise ValueError()
        except (ValueError, TypeError):
            return [evidence(key, "") for key in SITES]
        if ip in self._cache:
            return self._cache[ip]
        if ip not in self._pending:
            self._pending[ip] = asyncio.create_task(self._collect(ip, proxy, primary, ippure))
        try:
            result = await self._pending[ip]
            self._cache[ip] = result
            return result
        finally:
            if self._pending.get(ip) is not None and self._pending[ip].done():
                self._pending.pop(ip, None)

    async def _collect(self, ip, proxy, primary, ippure):
        async def pure():
            data = primary if primary.get("source") == "ippure" else await ippure.check(proxy)
            row = parse_result("ippure", ip, {
                "ip": data.get("ip"), "fraudScore": data.get("pure_score"),
                "isResidential": True if data.get("ip_attr") == "住宅" else False if data.get("ip_attr") in {"机房", "数据中心", "非住宅（未细分）"} else None,
            })
            return row

        async def lookup(source):
            async with self._slots:
                try:
                    if source == "ippure":
                        return await pure()
                    return await asyncio.to_thread(self._lookup, source, ip, proxy)
                except Exception:
                    row = evidence(source, ip)
                    row["reason"] = "查询失败或超时"
                    return row

        return await asyncio.gather(*(lookup(source) for source in SITES))

    @staticmethod
    def _lookup(source, ip, proxy):
        urls = {
            "ipinfo": f"https://ipinfo.io/{ip}/json",
            "scamalytics": f"https://scamalytics.com/ip/{ip}",
            "ip2location": f"https://www.ip2location.com/demo/{ip}",
            "netcoffee": f"https://ip.net.coffee/api/ip/lookup/{ip}",
        }
        with Session(proxy=proxy, impersonate="chrome", timeout=7) as session:
            response = session.get(urls[source])
            if source == "ipinfo" and response.status_code == 200:
                row = parse_result(source, ip, response.json())
                if row["status"] == "partial":
                    try:
                        page = session.get(f"https://ipinfo.io/{ip}")
                        if page.status_code == 200:
                            enriched = parse_result(source, ip, page.text)
                            if enriched["status"] == "ok":
                                return enriched
                    except Exception:
                        pass  # Keep the verified basic JSON if HTML is unavailable.
                return row
        if response.status_code != 200:
            row = evidence(source, ip)
            row["reason"] = f"查询不可用（HTTP {response.status_code}）"
            return row
        payload = response.json() if source in {"ipinfo", "netcoffee"} else response.text
        return parse_result(source, ip, payload)


def quality_summary(rows):
    risks, types = [], []
    for row in rows:
        title = row["title"]
        if row.get("risk_score") is not None:
            risks.append(f"{title} 风险{row['risk_score']:g}/100↓")
        elif row.get("trust_score") is not None:
            risks.append(f"{title} 信任{row['trust_score']:g}/100↑")
        else:
            risks.append(f"{title} 风险未知")
        if row.get("ip_type"):
            types.append(f"{title}: {row['ip_type']}")
    return {"quality_risk": " | ".join(risks), "quality_type": "；".join(types) or "类型未测定"}
