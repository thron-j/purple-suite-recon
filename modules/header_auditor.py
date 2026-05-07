#!/usr/bin/env python3
# header_auditor.py - Security Header Auditor
# Checks HSTS, CSP, X-Frame-Options, CORS, and more

import urllib.request
import urllib.error
import json
import ssl
from datetime import datetime
from typing import Dict, List, Any
from dataclasses import dataclass, asdict

@dataclass
class HeaderResult:
    url: str
    timestamp: str
    headers: Dict[str, str]
    findings: List[Dict[str, Any]]
    score: int
    grade: str

class HeaderAuditor:
    SECURITY_HEADERS = {
        "Strict-Transport-Security": {"weight": 15, "critical": True, "desc": "HSTS - Forces HTTPS"},
        "Content-Security-Policy": {"weight": 20, "critical": True, "desc": "CSP - Prevents XSS"},
        "X-Frame-Options": {"weight": 10, "critical": True, "desc": "Clickjacking protection"},
        "X-Content-Type-Options": {"weight": 10, "critical": False, "desc": "MIME sniffing protection"},
        "X-XSS-Protection": {"weight": 5, "critical": False, "desc": "XSS filter (legacy)"},
        "Referrer-Policy": {"weight": 5, "critical": False, "desc": "Controls referrer info"},
        "Permissions-Policy": {"weight": 10, "critical": False, "desc": "Feature permissions"},
        "Cross-Origin-Opener-Policy": {"weight": 5, "critical": False, "desc": "COOP isolation"},
        "Cross-Origin-Resource-Policy": {"weight": 5, "critical": False, "desc": "CORP isolation"},
        "Cross-Origin-Embedder-Policy": {"weight": 5, "critical": False, "desc": "COEP isolation"},
    }
    
    DANGEROUS_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]
    
    def __init__(self):
        self.results = []
    
    def audit(self, url: str) -> HeaderResult:
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        
        result = HeaderResult(url, datetime.now().isoformat(), {}, [], 0, "F")
        
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            
            req = urllib.request.Request(url, headers={"User-Agent": "SecurityAudit/1.0"})
            with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
                headers = {k: v for k, v in resp.headers.items()}
                result.headers = headers
                
                findings = []
                score = 100
                
                # Check security headers
                for header, info in self.SECURITY_HEADERS.items():
                    h_lower = {k.lower(): v for k, v in headers.items()}
                    present = header.lower() in h_lower
                    
                    if not present:
                        severity = "HIGH" if info["critical"] else "MEDIUM"
                        findings.append({
                            "header": header,
                            "status": "MISSING",
                            "severity": severity,
                            "desc": info["desc"],
                            "recommendation": f"Add {header} header"
                        })
                        score -= info["weight"]
                    else:
                        value = h_lower[header.lower()]
                        # Check for weak configurations
                        issues = self._check_header_value(header, value)
                        if issues:
                            findings.append({
                                "header": header,
                                "status": "WEAK",
                                "severity": "MEDIUM",
                                "value": value,
                                "issues": issues
                            })
                            score -= info["weight"] // 2
                        else:
                            findings.append({
                                "header": header,
                                "status": "OK",
                                "severity": "INFO",
                                "value": value[:100]
                            })
                
                # Check for info leakage headers
                for dh in self.DANGEROUS_HEADERS:
                    if dh.lower() in {k.lower() for k in headers}:
                        findings.append({
                            "header": dh,
                            "status": "INFO_LEAK",
                            "severity": "LOW",
                            "value": headers.get(dh, ""),
                            "recommendation": f"Remove {dh} header"
                        })
                        score -= 3
                
                result.findings = findings
                result.score = max(0, score)
                result.grade = self._grade(result.score)
                
        except Exception as e:
            result.findings.append({"error": str(e)})
        
        self.results.append(result)
        return result
    
    def _check_header_value(self, header: str, value: str) -> List[str]:
        issues = []
        h = header.lower()
        v = value.lower()
        
        if h == "strict-transport-security":
            if "max-age" not in v: issues.append("Missing max-age")
            elif "max-age=0" in v: issues.append("max-age is 0")
            if "includesubdomains" not in v: issues.append("Missing includeSubDomains")
        
        elif h == "x-frame-options":
            if v not in ["deny", "sameorigin"]: issues.append("Use DENY or SAMEORIGIN")
        
        elif h == "x-content-type-options":
            if v != "nosniff": issues.append("Should be nosniff")
        
        elif h == "referrer-policy":
            weak = ["unsafe-url", "no-referrer-when-downgrade"]
            if any(w in v for w in weak): issues.append("Weak referrer policy")
        
        elif h == "content-security-policy":
            if "unsafe-inline" in v: issues.append("unsafe-inline present")
            if "unsafe-eval" in v: issues.append("unsafe-eval present")
            if "*" in v: issues.append("Wildcard source present")
        
        return issues
    
    def _grade(self, score: int) -> str:
        if score >= 90: return "A"
        if score >= 75: return "B"
        if score >= 60: return "C"
        if score >= 40: return "D"
        return "F"
    
    def get_report(self) -> Dict:
        return {
            "audited": len(self.results),
            "results": [asdict(r) for r in self.results]
        }

if __name__ == "__main__":
    import sys
    url = sys.argv[1] if len(sys.argv) > 1 else "https://google.com"
    auditor = HeaderAuditor()
    result = auditor.audit(url)
    print(json.dumps(asdict(result), indent=2, default=str))
