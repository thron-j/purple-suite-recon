#!/usr/bin/env python3
# email_security.py - Email Security Checker (SPF/DKIM/DMARC)

import socket
import json
import re
from datetime import datetime
from typing import Dict, List, Any
from dataclasses import dataclass, asdict

try:
    import dns.resolver
    HAS_DNS = True
except:
    HAS_DNS = False

@dataclass
class EmailSecurityResult:
    domain: str
    timestamp: str
    spf: Dict[str, Any]
    dkim: Dict[str, Any]
    dmarc: Dict[str, Any]
    mx_records: List[str]
    score: int
    grade: str

class EmailSecurityChecker:
    DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "mail", "dkim"]
    
    def __init__(self):
        self.results = []
        if HAS_DNS:
            self.resolver = dns.resolver.Resolver()
            self.resolver.timeout = 5
    
    def check(self, domain: str) -> EmailSecurityResult:
        result = EmailSecurityResult(domain, datetime.now().isoformat(),
            {"exists": False}, {"exists": False}, {"exists": False}, [], 0, "F")
        
        result.mx_records = self._get_mx(domain)
        result.spf = self._check_spf(domain)
        result.dkim = self._check_dkim(domain)
        result.dmarc = self._check_dmarc(domain)
        
        score = 0
        if result.spf["exists"]: score += 30
        if result.dkim["exists"]: score += 30
        if result.dmarc["exists"]: score += 30
        if result.dmarc.get("policy") == "reject": score += 10
        
        result.score = min(100, score)
        result.grade = "A" if score >= 90 else "B" if score >= 70 else "C" if score >= 50 else "F"
        
        self.results.append(result)
        return result
    
    def _get_mx(self, domain: str) -> List[str]:
        if not HAS_DNS: return []
        try:
            answers = self.resolver.resolve(domain, "MX")
            return [str(r.exchange).rstrip(".") for r in answers]
        except: return []
    
    def _check_spf(self, domain: str) -> Dict:
        result = {"exists": False, "record": ""}
        if not HAS_DNS: return result
        try:
            answers = self.resolver.resolve(domain, "TXT")
            for rdata in answers:
                txt = str(rdata).strip('"')
                if txt.startswith("v=spf1"):
                    result["exists"] = True
                    result["record"] = txt
                    break
        except: pass
        return result
    
    def _check_dkim(self, domain: str) -> Dict:
        result = {"exists": False, "selectors": []}
        if not HAS_DNS: return result
        for selector in self.DKIM_SELECTORS:
            try:
                dkim_domain = selector + "._domainkey." + domain
                answers = self.resolver.resolve(dkim_domain, "TXT")
                for rdata in answers:
                    txt = str(rdata)
                    if "v=DKIM1" in txt or "k=rsa" in txt:
                        result["exists"] = True
                        result["selectors"].append(selector)
            except: pass
        return result
    
    def _check_dmarc(self, domain: str) -> Dict:
        result = {"exists": False, "record": "", "policy": ""}
        if not HAS_DNS: return result
        try:
            answers = self.resolver.resolve("_dmarc." + domain, "TXT")
            for rdata in answers:
                txt = str(rdata).strip('"')
                if txt.startswith("v=DMARC1"):
                    result["exists"] = True
                    result["record"] = txt
                    if "p=reject" in txt: result["policy"] = "reject"
                    elif "p=quarantine" in txt: result["policy"] = "quarantine"
                    elif "p=none" in txt: result["policy"] = "none"
                    break
        except: pass
        return result
    
    def get_report(self) -> Dict:
        return {"checked": len(self.results), "results": [asdict(r) for r in self.results]}

if __name__ == "__main__":
    import sys
    domain = sys.argv[1] if len(sys.argv) > 1 else "google.com"
    checker = EmailSecurityChecker()
    result = checker.check(domain)
    print(json.dumps(asdict(result), indent=2))
