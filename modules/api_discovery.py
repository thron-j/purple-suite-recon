#!/usr/bin/env python3
# api_discovery.py - API Endpoint Discovery
# REST/GraphQL enumeration, swagger/openapi detection

import urllib.request
import urllib.error
import ssl
import json
import re
from datetime import datetime
from typing import Dict, List, Any
from dataclasses import dataclass, asdict

@dataclass
class APIEndpoint:
    path: str
    method: str
    status: int
    content_type: str
    api_type: str
    details: Dict

@dataclass
class APIDiscoveryResult:
    target: str
    timestamp: str
    api_type: str
    endpoints: List[Dict]
    documentation: Dict
    findings: List[Dict]

class APIDiscovery:
    COMMON_PATHS = [
        "/api", "/api/v1", "/api/v2", "/api/v3",
        "/v1", "/v2", "/v3",
        "/rest", "/graphql", "/query",
        "/swagger", "/swagger.json", "/swagger.yaml",
        "/openapi", "/openapi.json", "/openapi.yaml",
        "/api-docs", "/docs", "/redoc",
        "/health", "/healthz", "/status", "/ping",
        "/.well-known/openapi.json",
        "/api/swagger.json", "/api/openapi.json",
    ]

    GRAPHQL_PATHS = ["/graphql", "/gql", "/query", "/api/graphql"]

    def __init__(self):
        self.results = []
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE

    def discover(self, target: str) -> APIDiscoveryResult:
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        target = target.rstrip("/")

        result = APIDiscoveryResult(target, datetime.now().isoformat(), "unknown", [], {}, [])

        for path in self.COMMON_PATHS:
            endpoint = self._check_endpoint(target, path)
            if endpoint and endpoint.status < 404:
                result.endpoints.append(asdict(endpoint))
                if "swagger" in path or "openapi" in path:
                    if endpoint.status == 200:
                        result.documentation = {"type": "openapi", "path": path}
                        result.api_type = "REST"

        graphql = self._check_graphql(target)
        if graphql:
            result.api_type = "GraphQL" if result.api_type == "unknown" else "REST+GraphQL"
            result.findings.append({"type": "graphql", "introspection": graphql.get("introspection", False)})

        robots_apis = self._check_robots(target)
        for api in robots_apis:
            endpoint = self._check_endpoint(target, api)
            if endpoint and endpoint.status < 404:
                result.endpoints.append(asdict(endpoint))

        seen = set()
        unique = []
        for ep in result.endpoints:
            if ep["path"] not in seen:
                seen.add(ep["path"])
                unique.append(ep)
        result.endpoints = unique

        self.results.append(result)
        return result

    def _check_endpoint(self, base: str, path: str) -> APIEndpoint:
        url = f"{base}{path}"
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "APIDiscovery/1.0",
                "Accept": "application/json, */*",
            })
            with urllib.request.urlopen(req, timeout=5, context=self.ctx) as resp:
                ct = resp.headers.get("Content-Type", "")
                body = resp.read(1000).decode("utf-8", errors="ignore")
                api_type = "unknown"
                if "json" in ct: api_type = "json"
                elif "xml" in ct: api_type = "xml"
                return APIEndpoint(path, "GET", resp.status, ct, api_type, {"size": len(body)})
        except urllib.error.HTTPError as e:
            if e.code != 404:
                return APIEndpoint(path, "GET", e.code, "", "unknown", {})
        except:
            pass
        return None

    def _check_graphql(self, base: str) -> Dict:
        for path in self.GRAPHQL_PATHS:
            url = f"{base}{path}"
            try:
                query = {"query": "{__schema{types{name}}}"}
                data = json.dumps(query).encode()
                req = urllib.request.Request(url, data=data, headers={
                    "Content-Type": "application/json",
                    "User-Agent": "GraphQLDiscovery/1.0",
                })
                with urllib.request.urlopen(req, timeout=5, context=self.ctx) as resp:
                    body = resp.read().decode()
                    if "__schema" in body or "types" in body:
                        return {"path": path, "introspection": True}
                    elif "data" in body:
                        return {"path": path, "introspection": False}
            except urllib.error.HTTPError as e:
                if e.code in [400, 401, 403]:
                    return {"path": path, "introspection": False}
            except:
                pass
        return {}

    def _check_robots(self, base: str) -> List[str]:
        apis = []
        try:
            url = f"{base}/robots.txt"
            req = urllib.request.Request(url)
            with urllib.request.urlopen(req, timeout=5, context=self.ctx) as resp:
                content = resp.read().decode()
                for line in content.splitlines():
                    if "api" in line.lower() or "v1" in line.lower():
                        match = re.search(r"(Disallow|Allow):\s*(/[^\s]+)", line)
                        if match:
                            apis.append(match.group(2))
        except:
            pass
        return apis

    def get_report(self) -> Dict:
        return {
            "discovered": len(self.results),
            "results": [asdict(r) for r in self.results]
        }

if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "api.github.com"
    discovery = APIDiscovery()
    result = discovery.discover(target)
    print(json.dumps(asdict(result), indent=2))
