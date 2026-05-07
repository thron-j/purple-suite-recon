#!/usr/bin/env python3
"""
Passive threat-intelligence enrichment for Purple Suite.

This module only queries third-party intelligence APIs for operator-owned or
authorized targets. It does not exploit, fuzz, authenticate, brute-force, or
send payloads to the target.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Optional

try:
    from core.api_keys import APIKeyManager
except Exception:  # pragma: no cover - direct module execution fallback
    import os
    import sys

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from core.api_keys import APIKeyManager


def _clean_target(value: str) -> str:
    target = (value or "").strip()
    if "://" in target:
        parsed = urllib.parse.urlparse(target)
        target = parsed.hostname or target
    return target.strip().strip("/").lower()


def _indicator_type(indicator: str) -> str:
    cleaned = _clean_target(indicator)
    try:
        ipaddress.ip_address(cleaned)
        return "ip"
    except ValueError:
        pass
    if "/" in indicator and "." in indicator:
        return "url"
    if "." in cleaned:
        return "domain"
    return "unknown"


def _safe_get(mapping: Dict[str, Any], *path: str, default: Any = None) -> Any:
    node: Any = mapping
    for part in path:
        if not isinstance(node, dict):
            return default
        node = node.get(part)
    return default if node is None else node


def _normalize_report_tag(value: Any) -> str:
    tag = str(value or "").strip()
    if not tag or len(tag) > 48:
        return ""
    # Keep report tags compact and machine-useful; noisy pulse prose belongs in
    # provider summaries, not in the global report tag list.
    if " " in tag and not tag.startswith("#"):
        return ""
    allowed = "".join(ch for ch in tag if ch.isalnum() or ch in "#._:-")
    if len(allowed) < 3:
        return ""
    return allowed[:48]


@dataclass
class ProviderResult:
    provider: str
    configured: bool
    ok: bool
    summary: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)
    error: str = ""


@dataclass
class ThreatIntelResult:
    indicator: str
    indicator_type: str
    providers: Dict[str, ProviderResult] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    risk_score: int = 0
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["providers"] = {name: asdict(result) for name, result in self.providers.items()}
        return data


class PassiveHTTPClient:
    def __init__(self, timeout: int = 12, min_interval: float = 1.0):
        self.timeout = timeout
        self.min_interval = min_interval
        self._last_request = 0.0

    def get_json(self, url: str, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        elapsed = time.time() - self._last_request
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self._last_request = time.time()

        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "PurpleSuite-ThreatIntel/1.0",
                "Accept": "application/json",
                **(headers or {}),
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read(2_000_000).decode("utf-8", errors="replace")
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as exc:
            body = exc.read(1000).decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code}: {body[:200]}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(str(exc.reason)) from exc


class ShodanClient:
    def __init__(self, key_manager: APIKeyManager, http: PassiveHTTPClient):
        self.api_key = key_manager.get("SHODAN_API_KEY")
        self.http = http

    def enrich(self, indicator: str, indicator_type: str) -> ProviderResult:
        if not self.api_key:
            return ProviderResult("shodan", False, False, error="missing_api_key")

        try:
            if indicator_type == "ip":
                url = f"https://api.shodan.io/shodan/host/{indicator}?key={urllib.parse.quote(self.api_key)}"
            elif indicator_type == "domain":
                url = f"https://api.shodan.io/dns/domain/{urllib.parse.quote(indicator)}?key={urllib.parse.quote(self.api_key)}"
            else:
                return ProviderResult("shodan", True, False, error="unsupported_indicator_type")

            raw = self.http.get_json(url)
            summary = {
                "ports": raw.get("ports", []),
                "hostnames": raw.get("hostnames", []),
                "org": raw.get("org") or raw.get("isp"),
                "vuln_count": len(raw.get("vulns", {}) or {}),
                "tags": raw.get("tags", []),
            }
            if "subdomains" in raw:
                summary["subdomain_count"] = len(raw.get("subdomains") or [])
            return ProviderResult("shodan", True, True, summary=summary, raw=raw)
        except Exception as exc:
            return ProviderResult("shodan", True, False, error=str(exc)[:300])


class AlienVaultOTXClient:
    def __init__(self, key_manager: APIKeyManager, http: PassiveHTTPClient):
        self.api_key = key_manager.get("ALIENVAULT_OTX_API_KEY")
        self.http = http

    def enrich(self, indicator: str, indicator_type: str) -> ProviderResult:
        if not self.api_key:
            return ProviderResult("alienvault_otx", False, False, error="missing_api_key")

        otx_type = {"ip": "IPv4", "domain": "domain", "url": "url"}.get(indicator_type)
        if not otx_type:
            return ProviderResult("alienvault_otx", True, False, error="unsupported_indicator_type")

        encoded = urllib.parse.quote(indicator, safe="")
        url = f"https://otx.alienvault.com/api/v1/indicators/{otx_type}/{encoded}/general"
        try:
            raw = self.http.get_json(url, headers={"X-OTX-API-KEY": self.api_key})
            pulses = raw.get("pulse_info", {}).get("pulses", []) or []
            summary = {
                "pulse_count": raw.get("pulse_info", {}).get("count", len(pulses)),
                "reputation": raw.get("reputation"),
                "asn": raw.get("asn"),
                "country": raw.get("country_name") or raw.get("country_code"),
                "pulse_names": [p.get("name") for p in pulses[:8] if p.get("name")],
                "tags": sorted({tag for p in pulses[:20] for tag in (p.get("tags") or [])})[:20],
            }
            return ProviderResult("alienvault_otx", True, True, summary=summary, raw=raw)
        except Exception as exc:
            return ProviderResult("alienvault_otx", True, False, error=str(exc)[:300])


class VirusTotalClient:
    def __init__(self, key_manager: APIKeyManager, http: PassiveHTTPClient):
        self.api_key = key_manager.get("VIRUSTOTAL_API_KEY")
        self.http = http

    def enrich(self, indicator: str, indicator_type: str) -> ProviderResult:
        if not self.api_key:
            return ProviderResult("virustotal", False, False, error="missing_api_key")

        if indicator_type == "ip":
            path = f"ip_addresses/{urllib.parse.quote(indicator)}"
        elif indicator_type == "domain":
            path = f"domains/{urllib.parse.quote(indicator)}"
        elif indicator_type == "url":
            encoded = base64.urlsafe_b64encode(indicator.encode()).decode().rstrip("=")
            path = f"urls/{encoded}"
        else:
            return ProviderResult("virustotal", True, False, error="unsupported_indicator_type")

        try:
            raw = self.http.get_json(
                f"https://www.virustotal.com/api/v3/{path}",
                headers={"x-apikey": self.api_key},
            )
            stats = _safe_get(raw, "data", "attributes", "last_analysis_stats", default={}) or {}
            summary = {
                "malicious": int(stats.get("malicious", 0) or 0),
                "suspicious": int(stats.get("suspicious", 0) or 0),
                "harmless": int(stats.get("harmless", 0) or 0),
                "undetected": int(stats.get("undetected", 0) or 0),
                "reputation": _safe_get(raw, "data", "attributes", "reputation"),
                "categories": _safe_get(raw, "data", "attributes", "categories", default={}),
            }
            return ProviderResult("virustotal", True, True, summary=summary, raw=raw)
        except Exception as exc:
            return ProviderResult("virustotal", True, False, error=str(exc)[:300])


class GitHubIntelClient:
    def __init__(self, key_manager: APIKeyManager, http: PassiveHTTPClient):
        self.token = key_manager.get("GITHUB_TOKEN")
        self.http = http

    def enrich(self, indicator: str, indicator_type: str) -> ProviderResult:
        if not self.token:
            return ProviderResult("github", False, False, error="missing_token")
        if indicator_type not in {"domain", "url"}:
            return ProviderResult("github", True, False, error="unsupported_indicator_type")

        query = urllib.parse.quote(f'"{indicator}"')
        url = f"https://api.github.com/search/code?q={query}&per_page=10"
        try:
            raw = self.http.get_json(url, headers={"Authorization": f"Bearer {self.token}"})
            items = raw.get("items", []) or []
            summary = {
                "code_hits": raw.get("total_count", 0),
                "repositories": [
                    {
                        "full_name": _safe_get(item, "repository", "full_name"),
                        "path": item.get("path"),
                        "url": item.get("html_url"),
                    }
                    for item in items[:10]
                ],
            }
            return ProviderResult("github", True, True, summary=summary, raw={"total_count": raw.get("total_count", 0)})
        except Exception as exc:
            return ProviderResult("github", True, False, error=str(exc)[:300])


class SecurityTrailsClient:
    def __init__(self, key_manager: APIKeyManager, http: PassiveHTTPClient):
        self.api_key = key_manager.get("SECURITYTRAILS_API_KEY")
        self.http = http

    def enrich(self, indicator: str, indicator_type: str) -> ProviderResult:
        if not self.api_key:
            return ProviderResult("securitytrails", False, False, error="missing_api_key")
        if indicator_type != "domain":
            return ProviderResult("securitytrails", True, False, error="unsupported_indicator_type")

        url = f"https://api.securitytrails.com/v1/domain/{urllib.parse.quote(indicator)}/subdomains?children_only=false"
        try:
            raw = self.http.get_json(url, headers={"APIKEY": self.api_key})
            subdomains = raw.get("subdomains", []) or []
            return ProviderResult(
                "securitytrails",
                True,
                True,
                summary={
                    "subdomain_count": len(subdomains),
                    "sample": [f"{sub}.{indicator}" for sub in subdomains[:20]],
                },
                raw={"subdomain_count": len(subdomains)},
            )
        except Exception as exc:
            return ProviderResult("securitytrails", True, False, error=str(exc)[:300])


class URLScanClient:
    def __init__(self, key_manager: APIKeyManager, http: PassiveHTTPClient):
        self.api_key = key_manager.get("URLSCAN_API_KEY")
        self.http = http

    def enrich(self, indicator: str, indicator_type: str) -> ProviderResult:
        if not self.api_key:
            return ProviderResult("urlscan", False, False, error="missing_api_key")
        if indicator_type not in {"domain", "url"}:
            return ProviderResult("urlscan", True, False, error="unsupported_indicator_type")

        query = f"domain:{indicator}" if indicator_type == "domain" else f'page.url:"{indicator}"'
        url = f"https://urlscan.io/api/v1/search/?q={urllib.parse.quote(query)}&size=10"
        try:
            raw = self.http.get_json(url, headers={"API-Key": self.api_key})
            results = raw.get("results", []) or []
            return ProviderResult(
                "urlscan",
                True,
                True,
                summary={
                    "result_count": raw.get("total", len(results)),
                    "recent_results": [
                        {
                            "task_time": _safe_get(item, "task", "time"),
                            "page_url": _safe_get(item, "page", "url"),
                            "page_ip": _safe_get(item, "page", "ip"),
                            "verdicts": item.get("verdicts", {}),
                        }
                        for item in results[:10]
                    ],
                },
                raw={"total": raw.get("total", len(results))},
            )
        except Exception as exc:
            return ProviderResult("urlscan", True, False, error=str(exc)[:300])


class AbuseIPDBClient:
    def __init__(self, key_manager: APIKeyManager, http: PassiveHTTPClient):
        self.api_key = key_manager.get("ABUSEIPDB_API_KEY")
        self.http = http

    def enrich(self, indicator: str, indicator_type: str) -> ProviderResult:
        if not self.api_key:
            return ProviderResult("abuseipdb", False, False, error="missing_api_key")
        if indicator_type != "ip":
            return ProviderResult("abuseipdb", True, False, error="unsupported_indicator_type")

        url = (
            "https://api.abuseipdb.com/api/v2/check?"
            + urllib.parse.urlencode({"ipAddress": indicator, "maxAgeInDays": "90"})
        )
        try:
            raw = self.http.get_json(url, headers={"Key": self.api_key})
            data = raw.get("data", {}) or {}
            return ProviderResult(
                "abuseipdb",
                True,
                True,
                summary={
                    "abuse_confidence_score": data.get("abuseConfidenceScore"),
                    "total_reports": data.get("totalReports"),
                    "country_code": data.get("countryCode"),
                    "usage_type": data.get("usageType"),
                    "isp": data.get("isp"),
                },
                raw=raw,
            )
        except Exception as exc:
            return ProviderResult("abuseipdb", True, False, error=str(exc)[:300])


class GreyNoiseClient:
    def __init__(self, key_manager: APIKeyManager, http: PassiveHTTPClient):
        self.api_key = key_manager.get("GREYNOISE_API_KEY")
        self.http = http

    def enrich(self, indicator: str, indicator_type: str) -> ProviderResult:
        if not self.api_key:
            return ProviderResult("greynoise", False, False, error="missing_api_key")
        if indicator_type != "ip":
            return ProviderResult("greynoise", True, False, error="unsupported_indicator_type")

        url = f"https://api.greynoise.io/v3/community/{urllib.parse.quote(indicator)}"
        try:
            raw = self.http.get_json(url, headers={"key": self.api_key})
            return ProviderResult(
                "greynoise",
                True,
                True,
                summary={
                    "noise": raw.get("noise"),
                    "riot": raw.get("riot"),
                    "classification": raw.get("classification"),
                    "name": raw.get("name"),
                    "link": raw.get("link"),
                },
                raw=raw,
            )
        except Exception as exc:
            return ProviderResult("greynoise", True, False, error=str(exc)[:300])


class CensysClient:
    def __init__(self, key_manager: APIKeyManager, http: PassiveHTTPClient):
        self.api_id = key_manager.get("CENSYS_API_ID")
        self.api_secret = key_manager.get("CENSYS_API_SECRET")
        self.http = http

    def enrich(self, indicator: str, indicator_type: str) -> ProviderResult:
        if not self.api_id or not self.api_secret:
            return ProviderResult("censys", False, False, error="missing_api_key")
        if indicator_type not in {"ip", "domain"}:
            return ProviderResult("censys", True, False, error="unsupported_indicator_type")

        auth = base64.b64encode(f"{self.api_id}:{self.api_secret}".encode()).decode()
        headers = {"Authorization": f"Basic {auth}"}
        try:
            if indicator_type == "ip":
                raw = self.http.get_json(f"https://search.censys.io/api/v2/hosts/{urllib.parse.quote(indicator)}", headers=headers)
                services = _safe_get(raw, "result", "services", default=[]) or []
                summary = {
                    "service_count": len(services),
                    "ports": sorted({svc.get("port") for svc in services if svc.get("port")})[:50],
                    "location": _safe_get(raw, "result", "location", default={}),
                    "autonomous_system": _safe_get(raw, "result", "autonomous_system", default={}),
                }
            else:
                raw = self.http.get_json(f"https://search.censys.io/api/v2/hosts/search?q={urllib.parse.quote(indicator)}&per_page=10", headers=headers)
                hits = _safe_get(raw, "result", "hits", default=[]) or []
                summary = {
                    "host_hits": len(hits),
                    "sample_hosts": [hit.get("ip") for hit in hits[:10] if hit.get("ip")],
                }
            return ProviderResult("censys", True, True, summary=summary, raw={"queried": True})
        except Exception as exc:
            return ProviderResult("censys", True, False, error=str(exc)[:300])


class ThreatIntelEnricher:
    """Aggregate passive intelligence providers into a single risk signal."""

    def __init__(self, key_manager: Optional[APIKeyManager] = None, timeout: int = 12):
        self.key_manager = key_manager or APIKeyManager()
        self.http = PassiveHTTPClient(timeout=timeout)
        self.providers = [
            ShodanClient(self.key_manager, self.http),
            AlienVaultOTXClient(self.key_manager, self.http),
            VirusTotalClient(self.key_manager, self.http),
            GitHubIntelClient(self.key_manager, self.http),
            SecurityTrailsClient(self.key_manager, self.http),
            URLScanClient(self.key_manager, self.http),
            AbuseIPDBClient(self.key_manager, self.http),
            GreyNoiseClient(self.key_manager, self.http),
            CensysClient(self.key_manager, self.http),
        ]

    @classmethod
    def from_default_config(cls) -> "ThreatIntelEnricher":
        return cls(APIKeyManager())

    def key_status(self) -> Dict[str, Dict[str, object]]:
        return self.key_manager.redacted_status()

    def enrich_target(self, target: str) -> Dict[str, Any]:
        indicator = _clean_target(target)
        indicator_type = _indicator_type(target)
        result = ThreatIntelResult(indicator=indicator, indicator_type=indicator_type)

        for provider in self.providers:
            provider_result = provider.enrich(indicator, indicator_type)
            result.providers[provider_result.provider] = provider_result

        self._score(result)
        return result.to_dict()

    def enrich_many(self, targets: Iterable[str], limit: int = 25) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        seen = set()
        for target in targets:
            cleaned = _clean_target(target)
            if not cleaned or cleaned in seen:
                continue
            seen.add(cleaned)
            results.append(self.enrich_target(cleaned))
            if len(results) >= limit:
                break
        return results

    def _score(self, result: ThreatIntelResult) -> None:
        tags = set()
        score = 0
        recommendations: List[str] = []

        shodan = result.providers.get("shodan")
        if shodan and shodan.ok:
            vuln_count = int(shodan.summary.get("vuln_count") or 0)
            ports = shodan.summary.get("ports") or []
            score += min(vuln_count * 12, 40)
            if vuln_count:
                tags.add("known-exposed-vulnerabilities")
                recommendations.append("Review Shodan-reported CVEs and exposed services before active testing.")
            if len(ports) >= 8:
                score += 10
                tags.add("broad-exposure")

        otx = result.providers.get("alienvault_otx")
        if otx and otx.ok:
            pulse_count = int(otx.summary.get("pulse_count") or 0)
            score += min(pulse_count * 4, 30)
            if pulse_count:
                tags.add("otx-pulse-match")
                recommendations.append("Correlate OTX pulse names and tags with recent telemetry.")
            tags.update(
                cleaned
                for cleaned in (_normalize_report_tag(tag) for tag in (otx.summary.get("tags") or []))
                if cleaned
            )

        vt = result.providers.get("virustotal")
        if vt and vt.ok:
            malicious = int(vt.summary.get("malicious") or 0)
            suspicious = int(vt.summary.get("suspicious") or 0)
            score += min((malicious * 10) + (suspicious * 5), 40)
            if malicious or suspicious:
                tags.add("vt-detections")
                recommendations.append("Treat malicious/suspicious VirusTotal detections as a triage priority.")

        github = result.providers.get("github")
        if github and github.ok and int(github.summary.get("code_hits") or 0) > 0:
            tags.add("github-code-reference")
            recommendations.append("Review GitHub code references for accidental exposure or third-party dependency clues.")

        securitytrails = result.providers.get("securitytrails")
        if securitytrails and securitytrails.ok:
            count = int(securitytrails.summary.get("subdomain_count") or 0)
            if count >= 50:
                score += 10
                tags.add("large-dns-footprint")

        abuseipdb = result.providers.get("abuseipdb")
        if abuseipdb and abuseipdb.ok:
            abuse_score = int(abuseipdb.summary.get("abuse_confidence_score") or 0)
            score += min(abuse_score // 2, 30)
            if abuse_score >= 25:
                tags.add("abuseipdb-reputation")
                recommendations.append("Validate whether this IP reputation belongs to your asset or a shared provider.")

        greynoise = result.providers.get("greynoise")
        if greynoise and greynoise.ok:
            if greynoise.summary.get("noise"):
                tags.add("internet-noise-source")
            if greynoise.summary.get("riot"):
                tags.add("benign-riot-service")

        censys = result.providers.get("censys")
        if censys and censys.ok and int(censys.summary.get("service_count") or 0) >= 8:
            score += 10
            tags.add("censys-broad-exposure")

        if not any(provider.configured for provider in result.providers.values()):
            recommendations.append("Configure API keys to enable Shodan, AlienVault OTX, VirusTotal, and GitHub enrichment.")

        result.tags = sorted(tag for tag in tags if tag)
        result.risk_score = max(0, min(score, 100))
        result.recommendations = list(dict.fromkeys(recommendations))


if __name__ == "__main__":
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    enricher = ThreatIntelEnricher.from_default_config()
    print(json.dumps(enricher.enrich_target(target), indent=2, default=str))
