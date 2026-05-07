#!/usr/bin/env python3
# waf_detector.py - WAF Detection & Fingerprinting
# Identifies CloudFlare, AWS WAF, Akamai, Imperva, etc.

import urllib.request
import urllib.error
import ssl
import socket
import json
import re
from datetime import datetime
from typing import Dict, List, Any
from dataclasses import dataclass, asdict

@dataclass
class WAFResult:
    target: str
    timestamp: str
    waf_detected: bool
    waf_name: str
    confidence: int
    signatures: List[str]
    bypass_hints: List[str]

class WAFDetector:
    WAF_SIGNATURES = {
        "cloudflare": {
            "headers": ["cf-ray", "cf-cache-status", "cf-request-id"],
            "server": ["cloudflare"],
            "cookies": ["__cfduid", "__cf_bm"],
            "body": ["cloudflare", "ray id"],
        },
        "aws_waf": {
            "headers": ["x-amzn-requestid", "x-amz-cf-id"],
            "body": ["aws", "request blocked"],
        },
        "akamai": {
            "headers": ["akamai-origin-hop", "x-akamai-transformed"],
            "server": ["akamai", "akamaighost"],
            "body": ["akamai", "reference #"],
        },
        "imperva": {
            "headers": ["x-iinfo", "x-cdn"],
            "cookies": ["visid_incap", "incap_ses"],
            "body": ["incapsula", "imperva"],
        },
        "sucuri": {
            "headers": ["x-sucuri-id", "x-sucuri-cache"],
            "server": ["sucuri"],
            "body": ["sucuri", "cloudproxy"],
        },
        "f5_bigip": {
            "headers": ["x-wa-info"],
            "cookies": ["bigipserver", "ts", "f5"],
            "server": ["bigip", "f5"],
        },
        "barracuda": {
            "headers": ["barra_counter_session"],
            "cookies": ["barra_counter_session"],
        },
        "fortinet": {
            "cookies": ["fortiwafsid"],
            "body": ["fortigate", "fortiweb"],
        },
        "modsecurity": {
            "server": ["mod_security", "modsecurity"],
            "body": ["mod_security", "modsec"],
        },
    }
    
    PAYLOADS = [
        "<script>alert(1)</script>",
        "' OR 1=1--",
        "../../../etc/passwd",
        "; ls -la",
        "{{7*7}}",
    ]
    
    def __init__(self):
        self.results = []
    
    def detect(self, target: str) -> WAFResult:
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        
        result = WAFResult(target, datetime.now().isoformat(), False, "none", 0, [], [])
        
        detections = {}
        
        # Normal request first
        normal_resp = self._make_request(target)
        if normal_resp:
            detections.update(self._analyze_response(normal_resp))
        
        # Request with malicious payload
        for payload in self.PAYLOADS[:2]:
            mal_url = f"{target}?test={urllib.parse.quote(payload)}"
            mal_resp = self._make_request(mal_url)
            if mal_resp:
                detections.update(self._analyze_response(mal_resp))
                # Check if blocked
                if mal_resp.get("status") in [403, 406, 429, 503]:
                    result.signatures.append(f"Blocked with {mal_resp['status']}")
        
        # Determine WAF
        best_match = "none"
        best_score = 0
        
        for waf, sigs in detections.items():
            if sigs > best_score:
                best_score = sigs
                best_match = waf
        
        if best_score > 0:
            result.waf_detected = True
            result.waf_name = best_match
            result.confidence = min(100, best_score * 25)
            result.bypass_hints = self._get_bypass_hints(best_match)
        
        self.results.append(result)
        return result
    
    def _make_request(self, url: str) -> Dict:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            
            req = urllib.request.Request(url, headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/91.0",
                "Accept": "text/html,*/*",
            })
            
            try:
                with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
                    return {
                        "status": resp.status,
                        "headers": dict(resp.headers),
                        "body": resp.read(5000).decode("utf-8", errors="ignore"),
                        "cookies": resp.headers.get("Set-Cookie", ""),
                    }
            except urllib.error.HTTPError as e:
                return {
                    "status": e.code,
                    "headers": dict(e.headers),
                    "body": e.read(5000).decode("utf-8", errors="ignore") if e.fp else "",
                    "cookies": e.headers.get("Set-Cookie", ""),
                }
        except:
            return {}
    
    def _analyze_response(self, resp: Dict) -> Dict[str, int]:
        scores = {}
        headers_lower = {k.lower(): v for k, v in resp.get("headers", {}).items()}
        server = headers_lower.get("server", "").lower()
        body = resp.get("body", "").lower()
        cookies = resp.get("cookies", "").lower()
        
        for waf, patterns in self.WAF_SIGNATURES.items():
            score = 0
            
            # Check headers
            for h in patterns.get("headers", []):
                if h.lower() in headers_lower:
                    score += 1
            
            # Check server
            for s in patterns.get("server", []):
                if s in server:
                    score += 1
            
            # Check cookies
            for c in patterns.get("cookies", []):
                if c in cookies:
                    score += 1
            
            # Check body
            for b in patterns.get("body", []):
                if b in body:
                    score += 1
            
            if score > 0:
                scores[waf] = scores.get(waf, 0) + score
        
        return scores
    
    def _get_bypass_hints(self, waf: str) -> List[str]:
        hints = {
            "cloudflare": ["Try origin IP", "Check for dev/staging subdomains", "Unicode normalization"],
            "aws_waf": ["Check for origin header bypass", "Try different HTTP methods"],
            "akamai": ["Cache poisoning", "Origin detection"],
            "imperva": ["Try IP-based access", "Header manipulation"],
            "modsecurity": ["Rule-specific bypasses", "Encoding variations"],
        }
        return hints.get(waf, ["Standard WAF bypass techniques"])
    
    def get_report(self) -> Dict:
        return {
            "scanned": len(self.results),
            "results": [asdict(r) for r in self.results]
        }

if __name__ == "__main__":
    import sys
    import urllib.parse
    target = sys.argv[1] if len(sys.argv) > 1 else "cloudflare.com"
    detector = WAFDetector()
    result = detector.detect(target)
    print(json.dumps(asdict(result), indent=2))
