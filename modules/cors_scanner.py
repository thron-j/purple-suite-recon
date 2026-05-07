#!/usr/bin/env python3
# cors_scanner.py - CORS Misconfiguration Scanner
# Origin reflection, null origin bypass, wildcard detection

import urllib.request
import urllib.error
import ssl
import json
from datetime import datetime
from typing import Dict, List, Any
from dataclasses import dataclass, asdict

@dataclass
class CORSVuln:
    vuln_type: str
    severity: str
    origin_sent: str
    acao_received: str
    acac_received: bool
    description: str

@dataclass
class CORSResult:
    target: str
    timestamp: str
    cors_enabled: bool
    vulnerabilities: List[Dict]
    headers: Dict[str, str]
    findings: List[Dict]

class CORSScanner:
    TEST_ORIGINS = [
        "https://evil.com",
        "https://attacker.com",
        "null",
        "https://target.com.evil.com",
        "https://targetevilcom",
    ]
    
    def __init__(self):
        self.results = []
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE
    
    def scan(self, target: str) -> CORSResult:
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        
        result = CORSResult(target, datetime.now().isoformat(), False, [], {}, [])
        
        # Extract domain for subdomain tests
        from urllib.parse import urlparse
        parsed = urlparse(target)
        domain = parsed.netloc
        
        # Add target-specific test origins
        test_origins = self.TEST_ORIGINS + [
            f"https://{domain}.evil.com",
            f"https://sub.{domain}",
            f"https://{domain}evil.com",
        ]
        
        # First, check without Origin header
        baseline = self._request(target, None)
        if baseline:
            acao = baseline.get("headers", {}).get("Access-Control-Allow-Origin", "")
            if acao:
                result.cors_enabled = True
                result.headers["baseline_acao"] = acao
                
                if acao == "*":
                    result.vulnerabilities.append(asdict(CORSVuln(
                        "wildcard", "MEDIUM", "none", "*", False,
                        "Wildcard ACAO allows any origin"
                    )))
        
        # Test each origin
        for origin in test_origins:
            resp = self._request(target, origin)
            if not resp:
                continue
            
            headers = resp.get("headers", {})
            acao = headers.get("Access-Control-Allow-Origin", "")
            acac = headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
            
            if not acao:
                continue
            
            result.cors_enabled = True
            
            # Check for null origin first (special case)
            if origin == "null" and acao == "null":
                severity = "HIGH" if acac else "MEDIUM"
                result.vulnerabilities.append(asdict(CORSVuln(
                    "null_origin", severity, "null", "null", acac,
                    f"Null origin accepted{' with credentials' if acac else ''}"
                )))

            # Check for reflection (origin was reflected back)
            elif acao == origin:
                # Determine if this is a dangerous bypass pattern
                # Strip scheme for comparison: https://foo.com → foo.com
                origin_host = origin.replace("https://", "").replace("http://", "")

                # Check if attacker-controlled origin was reflected
                is_evil_origin = "evil" in origin_host or "attacker" in origin_host
                is_suffix_bypass = origin_host.endswith(f".{domain}") and origin_host != domain
                is_prefix_bypass = origin_host.startswith(domain) and origin_host != domain

                if is_evil_origin or is_prefix_bypass:
                    # Attacker domain or prefix bypass (target.com.evil.com)
                    severity = "CRITICAL" if acac else "HIGH"
                    result.vulnerabilities.append(asdict(CORSVuln(
                        "origin_bypass", severity, origin, acao, acac,
                        f"Dangerous origin bypass{' with credentials!' if acac else ''}"
                    )))
                elif is_suffix_bypass:
                    # Subdomain reflection (could be trusted, lower severity)
                    severity = "MEDIUM" if acac else "LOW"
                    result.vulnerabilities.append(asdict(CORSVuln(
                        "subdomain_reflection", severity, origin, acao, acac,
                        f"Subdomain origin reflected{' with credentials' if acac else ''}"
                    )))
                else:
                    # General reflection
                    severity = "HIGH" if acac else "MEDIUM"
                    result.vulnerabilities.append(asdict(CORSVuln(
                        "origin_reflection", severity, origin, acao, acac,
                        f"Origin reflected back{' with credentials' if acac else ''}"
                    )))
        
        # Check for preflight bypass
        preflight = self._preflight_request(target, "https://evil.com")
        if preflight:
            methods = preflight.get("headers", {}).get("Access-Control-Allow-Methods", "")
            if methods:
                result.headers["allowed_methods"] = methods
                has_dangerous_methods = "PUT" in methods or "DELETE" in methods or "PATCH" in methods
                if has_dangerous_methods:
                    # Severity depends on whether CORS vulns exist
                    has_cors_vuln = len(result.vulnerabilities) > 0
                    severity = "HIGH" if has_cors_vuln else "MEDIUM"
                    result.findings.append({
                        "type": "dangerous_methods",
                        "severity": severity,
                        "methods": methods,
                        "combined_with_cors_vuln": has_cors_vuln
                    })
        
        # Summary findings
        if result.vulnerabilities:
            high = sum(1 for v in result.vulnerabilities if v["severity"] == "HIGH")
            result.findings.append({
                "type": "summary",
                "total_vulns": len(result.vulnerabilities),
                "high_severity": high
            })
        elif result.cors_enabled:
            result.findings.append({
                "type": "secure",
                "message": "CORS enabled but no misconfigurations found"
            })
        else:
            result.findings.append({
                "type": "no_cors",
                "message": "CORS not enabled on this endpoint"
            })
        
        self.results.append(result)
        return result
    
    def _request(self, url: str, origin: str) -> Dict:
        try:
            headers = {"User-Agent": "CORSScanner/1.0", "Accept": "*/*"}
            if origin:
                headers["Origin"] = origin

            req = urllib.request.Request(url, headers=headers)

            try:
                with urllib.request.urlopen(req, timeout=10, context=self.ctx) as resp:
                    return {"status": resp.status, "headers": {k: v for k, v in resp.headers.items()}}
            except urllib.error.HTTPError as e:
                return {"status": e.code, "headers": {k: v for k, v in e.headers.items()}}
        except (urllib.error.URLError, OSError, TimeoutError):
            return {}
    
    def _preflight_request(self, url: str, origin: str) -> Dict:
        try:
            headers = {
                "User-Agent": "CORSScanner/1.0",
                "Origin": origin,
                "Access-Control-Request-Method": "PUT",
                "Access-Control-Request-Headers": "X-Custom-Header",
            }
            
            req = urllib.request.Request(url, headers=headers, method="OPTIONS")
            
            try:
                with urllib.request.urlopen(req, timeout=10, context=self.ctx) as resp:
                    return {"status": resp.status, "headers": {k: v for k, v in resp.headers.items()}}
            except urllib.error.HTTPError as e:
                return {"status": e.code, "headers": {k: v for k, v in e.headers.items()}}
        except (urllib.error.URLError, OSError, TimeoutError):
            return {}

    def get_report(self) -> Dict:
        return {
            "scanned": len(self.results),
            "results": [asdict(r) for r in self.results]
        }

if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "https://api.github.com"
    scanner = CORSScanner()
    result = scanner.scan(target)
    print(json.dumps(asdict(result), indent=2))
