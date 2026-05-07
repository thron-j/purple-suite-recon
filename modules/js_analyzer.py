#!/usr/bin/env python3
# js_analyzer.py - JavaScript Analyzer
# Extract endpoints, secrets, API keys from JS files

import urllib.request
import urllib.error
import ssl
import json
import re
from datetime import datetime
from typing import Dict, List, Any, Set
from dataclasses import dataclass, asdict

@dataclass
class JSSecret:
    secret_type: str
    value: str
    file: str
    line: int
    confidence: str

@dataclass
class JSAnalysisResult:
    target: str
    timestamp: str
    js_files: List[str]
    endpoints: List[str]
    secrets: List[Dict]
    interesting: List[Dict]

class JSAnalyzer:
    SECRET_PATTERNS = {
        "aws_key": (r"AKIA[0-9A-Z]{16}", "high"),
        "aws_secret": (r"[0-9a-zA-Z/+]{40}", "medium"),
        "google_api": (r"AIza[0-9A-Za-z\-_]{35}", "high"),
        "github_token": (r"ghp_[0-9a-zA-Z]{36}", "high"),
        "slack_token": (r"xox[baprs]-[0-9a-zA-Z]{10,48}", "high"),
        "stripe_key": (r"sk_live_[0-9a-zA-Z]{24}", "high"),
        "jwt_token": (r"eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*", "medium"),
        "private_key": (r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----", "high"),
        "password": (r'["\']?password["\']?\s*[:=]\s*["\'][^"\']{4,}["\']', "medium"),
        "api_key": (r'["\']?api[_-]?key["\']?\s*[:=]\s*["\'][^"\']{8,}["\']', "medium"),
        "bearer": (r"[Bb]earer\s+[a-zA-Z0-9\-_\.]+", "medium"),
        "basic_auth": (r"[Bb]asic\s+[a-zA-Z0-9+/=]{10,}", "medium"),
    }

    ENDPOINT_PATTERNS = [
        r'["\'](/api/[a-zA-Z0-9/_-]+)["\']',
        r'["\'](/v[0-9]/[a-zA-Z0-9/_-]+)["\']',
        r"https?://[a-zA-Z0-9.-]+(/[a-zA-Z0-9/_-]+)",
        r'fetch\(["\']([^"\']+)["\']\)',
        r'\.get\(["\']([^"\']+)["\']\)',
        r'\.post\(["\']([^"\']+)["\']\)',
    ]

    def __init__(self):
        self.results = []
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE

    def analyze_url(self, target: str) -> JSAnalysisResult:
        if not target.startswith(("http://", "https://")):
            target = "https://" + target

        result = JSAnalysisResult(target, datetime.now().isoformat(), [], [], [], [])

        html = self._fetch(target)
        if html:
            js_files = self._extract_js_urls(html, target)
            result.js_files = js_files[:20]

            all_code = html
            for js_url in js_files[:10]:
                js_code = self._fetch(js_url)
                if js_code:
                    all_code += "\n" + js_code

            result.secrets = [asdict(s) for s in self._find_secrets(all_code, target)]
            result.endpoints = list(self._find_endpoints(all_code))[:50]
            result.interesting = self._find_interesting(all_code)

        self.results.append(result)
        return result

    def analyze_js(self, js_code: str, source: str = "inline") -> Dict:
        secrets = [asdict(s) for s in self._find_secrets(js_code, source)]
        endpoints = list(self._find_endpoints(js_code))
        interesting = self._find_interesting(js_code)
        return {
            "source": source,
            "secrets": secrets,
            "endpoints": endpoints,
            "interesting": interesting
        }

    def _fetch(self, url: str) -> str:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "JSAnalyzer/1.0"})
            with urllib.request.urlopen(req, timeout=10, context=self.ctx) as resp:
                return resp.read(500000).decode("utf-8", errors="ignore")
        except:
            return ""

    def _extract_js_urls(self, html: str, base: str) -> List[str]:
        urls = []
        for match in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I):
            src = match.group(1)
            if not src.startswith(("http://", "https://", "//")):
                src = base.rstrip("/") + "/" + src.lstrip("/")
            elif src.startswith("//"):
                src = "https:" + src
            if ".js" in src:
                urls.append(src)
        return list(set(urls))

    def _find_secrets(self, code: str, source: str) -> List[JSSecret]:
        secrets = []
        lines = code.split("\n")

        for i, line in enumerate(lines):
            for secret_type, (pattern, confidence) in self.SECRET_PATTERNS.items():
                for match in re.finditer(pattern, line):
                    value = match.group(0)
                    if len(value) > 200: continue
                    if secret_type == "aws_secret" and not re.search(r"[A-Z].*[a-z]|[a-z].*[A-Z]", value): continue
                    secrets.append(JSSecret(secret_type, value[:50] + "..." if len(value) > 50 else value, source, i+1, confidence))

        return secrets[:20]

    def _find_endpoints(self, code: str) -> Set[str]:
        endpoints = set()
        for pattern in self.ENDPOINT_PATTERNS:
            for match in re.finditer(pattern, code):
                ep = match.group(1) if match.lastindex else match.group(0)
                if ep and len(ep) < 200:
                    endpoints.add(ep)
        return endpoints

    def _find_interesting(self, code: str) -> List[Dict]:
        interesting = []
        patterns = [
            ("admin_path", r'["\']/(admin|dashboard|manage)[a-zA-Z0-9/_-]*["\']'),
            ("debug_mode", r"debug\s*[:=]\s*true"),
            ("internal_ip", r"(10\.\d{1,3}|172\.(1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}"),
            ("localhost", r"localhost:\d+"),
            ("source_map", r"//[#@]\s*sourceMappingURL"),
            ("eval_usage", r"eval\s*\("),
            ("innerhtml", r"\.innerHTML\s*="),
        ]

        for name, pattern in patterns:
            matches = re.findall(pattern, code, re.I)
            if matches:
                interesting.append({"type": name, "count": len(matches), "sample": str(matches[0])[:50] if matches else ""})

        return interesting

    def get_report(self) -> Dict:
        return {
            "analyzed": len(self.results),
            "results": [asdict(r) for r in self.results]
        }

if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"
    analyzer = JSAnalyzer()
    result = analyzer.analyze_url(target)
    print(json.dumps(asdict(result), indent=2))
