#!/usr/bin/env python3
# subdomain_takeover.py - Subdomain Takeover Checker
# Dangling DNS, unclaimed cloud resources

import socket
import urllib.request
import urllib.error
import ssl
import json
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict

try:
    import dns.resolver
    HAS_DNS = True
except:
    HAS_DNS = False

@dataclass
class TakeoverResult:
    subdomain: str
    vulnerable: bool
    service: str
    confidence: str
    cname: str
    evidence: str

@dataclass
class TakeoverScanResult:
    domain: str
    timestamp: str
    subdomains_checked: int
    vulnerable: List[Dict]
    potentially_vulnerable: List[Dict]

class SubdomainTakeoverChecker:
    # Fingerprints for vulnerable services
    FINGERPRINTS = {
        "github": {
            "cnames": ["github.io", "githubusercontent.com"],
            "response": ["There isn't a GitHub Pages site here", "For root URLs"],
        },
        "heroku": {
            "cnames": ["herokuapp.com", "herokussl.com"],
            "response": ["No such app", "no-such-app"],
        },
        "aws_s3": {
            "cnames": ["s3.amazonaws.com", "s3-website"],
            "response": ["NoSuchBucket", "The specified bucket does not exist"],
        },
        "azure": {
            "cnames": ["azurewebsites.net", "cloudapp.azure.com", "azure-api.net"],
            "response": ["404 Web Site not found", "not found"],
        },
        "shopify": {
            "cnames": ["myshopify.com"],
            "response": ["Sorry, this shop is currently unavailable"],
        },
        "fastly": {
            "cnames": ["fastly.net"],
            "response": ["Fastly error: unknown domain"],
        },
        "pantheon": {
            "cnames": ["pantheonsite.io"],
            "response": ["404 error unknown site"],
        },
        "tumblr": {
            "cnames": ["tumblr.com"],
            "response": ["There's nothing here", "not found"],
        },
        "wordpress": {
            "cnames": ["wordpress.com"],
            "response": ["Do you want to register"],
        },
        "ghost": {
            "cnames": ["ghost.io"],
            "response": ["The thing you were looking for is no longer here"],
        },
        "surge": {
            "cnames": ["surge.sh"],
            "response": ["project not found"],
        },
        "bitbucket": {
            "cnames": ["bitbucket.io"],
            "response": ["Repository not found"],
        },
        "zendesk": {
            "cnames": ["zendesk.com"],
            "response": ["Help Center Closed"],
        },
    }
    
    def __init__(self):
        self.results = []
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE
    
    def check_subdomain(self, subdomain: str) -> TakeoverResult:
        result = TakeoverResult(subdomain, False, "none", "none", "", "")
        
        # Get CNAME
        cname = self._get_cname(subdomain)
        result.cname = cname or ""
        
        if not cname:
            # Check if NXDOMAIN with dangling reference
            if not self._resolves(subdomain):
                result.evidence = "NXDOMAIN"
            return result
        
        # Check against fingerprints
        cname_lower = cname.lower()
        for service, fp in self.FINGERPRINTS.items():
            # Check CNAME match
            if any(c in cname_lower for c in fp["cnames"]):
                result.service = service
                
                # Check response
                response = self._get_response(subdomain)
                if response:
                    for pattern in fp["response"]:
                        if pattern.lower() in response.lower():
                            result.vulnerable = True
                            result.confidence = "high"
                            result.evidence = pattern
                            break
                    
                    if not result.vulnerable:
                        result.confidence = "low"
                        result.evidence = "CNAME matches but no vulnerable response"
                break
        
        return result
    
    def scan(self, domain: str, subdomains: List[str] = None) -> TakeoverScanResult:
        if subdomains is None:
            subdomains = self._default_subdomains(domain)
        
        result = TakeoverScanResult(domain, datetime.now().isoformat(), 0, [], [])
        
        for sub in subdomains:
            full = f"{sub}.{domain}" if sub else domain
            takeover = self.check_subdomain(full)
            result.subdomains_checked += 1
            
            if takeover.vulnerable:
                result.vulnerable.append(asdict(takeover))
            elif takeover.service != "none":
                result.potentially_vulnerable.append(asdict(takeover))
        
        self.results.append(result)
        return result
    
    def _get_cname(self, domain: str) -> Optional[str]:
        if HAS_DNS:
            try:
                resolver = dns.resolver.Resolver()
                resolver.timeout = 3
                answers = resolver.resolve(domain, "CNAME")
                return str(answers[0].target).rstrip(".")
            except:
                pass
        
        # Fallback
        try:
            result = socket.getaddrinfo(domain, None)
            return result[0][4][0] if result else None
        except:
            return None
    
    def _resolves(self, domain: str) -> bool:
        try:
            socket.getaddrinfo(domain, None)
            return True
        except:
            return False
    
    def _get_response(self, domain: str) -> str:
        for scheme in ["https", "http"]:
            try:
                url = f"{scheme}://{domain}"
                req = urllib.request.Request(url, headers={"User-Agent": "TakeoverCheck/1.0"})
                with urllib.request.urlopen(req, timeout=5, context=self.ctx) as resp:
                    return resp.read(5000).decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as e:
                try:
                    return e.read(5000).decode("utf-8", errors="ignore")
                except:
                    pass
            except:
                pass
        return ""
    
    def _default_subdomains(self, domain: str) -> List[str]:
        return [
            "www", "mail", "blog", "dev", "staging", "test", "api",
            "app", "admin", "portal", "shop", "store", "cdn", "assets",
            "static", "img", "images", "docs", "help", "support",
            "status", "beta", "demo", "sandbox", "preview",
        ]
    
    def get_report(self) -> Dict:
        return {
            "scanned": len(self.results),
            "results": [asdict(r) for r in self.results]
        }

if __name__ == "__main__":
    import sys
    domain = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    checker = SubdomainTakeoverChecker()
    result = checker.scan(domain)
    print(json.dumps(asdict(result), indent=2))
