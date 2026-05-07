#!/usr/bin/env python3
# rate_limiter.py - Rate Limit Tester
# Tests brute force protection, request throttling

import urllib.request
import urllib.error
import ssl
import json
import time
from datetime import datetime
from typing import Dict, List, Any
from dataclasses import dataclass, asdict
from concurrent.futures import ThreadPoolExecutor, as_completed

@dataclass
class RateLimitResult:
    target: str
    timestamp: str
    requests_sent: int
    blocked_at: int
    rate_limit_detected: bool
    limit_type: str
    headers: Dict[str, str]
    response_times: List[float]
    findings: List[Dict]

class RateLimitTester:
    RATE_LIMIT_HEADERS = [
        "X-RateLimit-Limit",
        "X-RateLimit-Remaining",
        "X-RateLimit-Reset",
        "RateLimit-Limit",
        "RateLimit-Remaining",
        "RateLimit-Reset",
        "Retry-After",
        "X-Retry-After",
    ]
    
    def __init__(self):
        self.results = []
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE
    
    def test(self, target: str, requests: int = 50, delay: float = 0.1) -> RateLimitResult:
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        
        result = RateLimitResult(
            target, datetime.now().isoformat(),
            0, 0, False, "none", {}, [], []
        )
        
        blocked = False
        for i in range(requests):
            if blocked:
                break
            
            start = time.time()
            resp = self._make_request(target)
            elapsed = time.time() - start
            result.response_times.append(round(elapsed, 3))
            result.requests_sent += 1
            
            if resp:
                # Check for rate limit headers
                for h in self.RATE_LIMIT_HEADERS:
                    if h.lower() in {k.lower() for k in resp["headers"]}:
                        val = resp["headers"].get(h, "")
                        result.headers[h] = val
                
                # Check if blocked
                if resp["status"] == 429:
                    result.rate_limit_detected = True
                    result.blocked_at = i + 1
                    result.limit_type = "429_too_many"
                    blocked = True
                elif resp["status"] == 503:
                    result.rate_limit_detected = True
                    result.blocked_at = i + 1
                    result.limit_type = "503_service_unavailable"
                    blocked = True
                elif resp["status"] == 403 and i > 10:
                    result.rate_limit_detected = True
                    result.blocked_at = i + 1
                    result.limit_type = "403_forbidden"
                    blocked = True
            
            time.sleep(delay)
        
        # Analyze results
        if result.headers:
            result.findings.append({"type": "rate_limit_headers", "headers": list(result.headers.keys())})
        
        if result.rate_limit_detected:
            result.findings.append({
                "type": "blocked",
                "after_requests": result.blocked_at,
                "limit_type": result.limit_type
            })
        else:
            result.findings.append({
                "type": "no_rate_limit",
                "severity": "MEDIUM",
                "message": f"Sent {requests} requests without being blocked"
            })
        
        # Check for timing-based rate limiting (response slowdown)
        if len(result.response_times) > 10:
            first_half = sum(result.response_times[:len(result.response_times)//2]) / (len(result.response_times)//2)
            second_half = sum(result.response_times[len(result.response_times)//2:]) / (len(result.response_times)//2)
            if second_half > first_half * 2:
                result.findings.append({
                    "type": "timing_slowdown",
                    "message": "Response times increased significantly"
                })
        
        self.results.append(result)
        return result
    
    def test_concurrent(self, target: str, concurrent: int = 10, total: int = 50) -> RateLimitResult:
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        
        result = RateLimitResult(
            target, datetime.now().isoformat(),
            0, 0, False, "concurrent", {}, [], []
        )
        
        blocked_count = 0
        
        with ThreadPoolExecutor(max_workers=concurrent) as executor:
            futures = [executor.submit(self._make_request, target) for _ in range(total)]
            
            for future in as_completed(futures):
                result.requests_sent += 1
                resp = future.result()
                if resp:
                    if resp["status"] in [429, 503]:
                        blocked_count += 1
        
        if blocked_count > 0:
            result.rate_limit_detected = True
            result.blocked_at = total - blocked_count
            result.findings.append({
                "type": "concurrent_blocked",
                "blocked": blocked_count,
                "total": total
            })
        
        self.results.append(result)
        return result
    
    def _make_request(self, url: str) -> Dict:
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "RateLimitTest/1.0",
                "Accept": "*/*",
            })
            
            try:
                with urllib.request.urlopen(req, timeout=10, context=self.ctx) as resp:
                    return {"status": resp.status, "headers": dict(resp.headers)}
            except urllib.error.HTTPError as e:
                return {"status": e.code, "headers": dict(e.headers)}
        except:
            return None
    
    def get_report(self) -> Dict:
        return {
            "tested": len(self.results),
            "results": [asdict(r) for r in self.results]
        }

if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "https://httpbin.org/get"
    requests = int(sys.argv[2]) if len(sys.argv) > 2 else 20
    tester = RateLimitTester()
    result = tester.test(target, requests=requests)
    print(json.dumps(asdict(result), indent=2))
