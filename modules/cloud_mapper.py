#!/usr/bin/env python3
# cloud_mapper.py - Cloud Asset Mapper
# AWS/Azure/GCP enumeration, S3 buckets, CloudFront origins

import socket
import urllib.request
import urllib.error
import ssl
import json
import re
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict

@dataclass
class CloudAsset:
    asset_type: str
    provider: str
    identifier: str
    region: str
    status: str
    details: Dict[str, Any]

@dataclass
class CloudMapResult:
    target: str
    timestamp: str
    provider: str
    assets: List[Dict]
    findings: List[Dict]

class CloudMapper:
    AWS_REGIONS = ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1"]
    
    S3_PATTERNS = [
        "{name}.s3.amazonaws.com",
        "{name}.s3-{region}.amazonaws.com",
        "s3.amazonaws.com/{name}",
        "s3-{region}.amazonaws.com/{name}",
    ]
    
    CLOUD_SIGNATURES = {
        "aws": ["amazonaws.com", "cloudfront.net", "awsglobalaccelerator.com", "elasticbeanstalk.com"],
        "azure": ["azure.com", "azurewebsites.net", "blob.core.windows.net", "azureedge.net"],
        "gcp": ["googleapis.com", "appspot.com", "cloudfunctions.net", "storage.cloud.google.com"],
        "cloudflare": ["cloudflare.com", "cloudflare-dns.com"],
    }
    
    def __init__(self):
        self.results = []
        self.assets = []
    
    def identify_provider(self, target: str) -> str:
        try:
            # Check CNAME/IP
            answers = socket.getaddrinfo(target, None)
            ip = answers[0][4][0] if answers else ""
            
            # Reverse lookup
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except:
                hostname = ""
            
            combined = f"{target} {hostname} {ip}".lower()
            
            for provider, sigs in self.CLOUD_SIGNATURES.items():
                if any(s in combined for s in sigs):
                    return provider
        except:
            pass
        return "unknown"
    
    def map_target(self, target: str) -> CloudMapResult:
        result = CloudMapResult(target, datetime.now().isoformat(), "", [], [])
        
        # Identify cloud provider
        provider = self.identify_provider(target)
        result.provider = provider
        
        # Get headers to find more info
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            
            url = f"https://{target}" if not target.startswith("http") else target
            req = urllib.request.Request(url, headers={"User-Agent": "CloudMapper/1.0"})
            
            with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
                headers = dict(resp.headers)
                
                # AWS signatures
                if any(h.lower().startswith("x-amz") for h in headers):
                    result.findings.append({"type": "aws_headers", "details": "X-Amz headers detected"})
                    if "x-amz-cf-id" in {h.lower() for h in headers}:
                        result.assets.append(asdict(CloudAsset("cdn", "aws", "CloudFront", "", "active", {"header": headers.get("X-Amz-Cf-Id", "")})))
                    if "x-amz-cf-pop" in {h.lower() for h in headers}:
                        pop = headers.get("X-Amz-Cf-Pop", "")
                        result.findings.append({"type": "cloudfront_pop", "value": pop})
                
                # Server header
                server = headers.get("Server", "")
                if server:
                    result.findings.append({"type": "server", "value": server})
                    if "cloudfront" in server.lower():
                        result.provider = "aws"
                    elif "azure" in server.lower():
                        result.provider = "azure"
                
                # Check for S3 bucket exposure
                if "x-amz-bucket-region" in {h.lower() for h in headers}:
                    region = headers.get("x-amz-bucket-region", "")
                    result.assets.append(asdict(CloudAsset("storage", "aws", "S3", region, "detected", {})))
                
        except urllib.error.HTTPError as e:
            result.findings.append({"type": "http_error", "code": e.code})
        except Exception as e:
            result.findings.append({"type": "error", "message": str(e)[:100]})
        
        self.results.append(result)
        return result
    
    def check_s3_bucket(self, name: str) -> Dict:
        results = {"name": name, "exists": False, "public": False, "listable": False}
        
        urls = [
            f"http://{name}.s3.amazonaws.com",
            f"https://{name}.s3.amazonaws.com",
        ]
        
        for url in urls:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "S3Check/1.0"})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    results["exists"] = True
                    results["public"] = True
                    content = resp.read(1000).decode("utf-8", errors="ignore")
                    if "<ListBucketResult" in content:
                        results["listable"] = True
                    break
            except urllib.error.HTTPError as e:
                if e.code == 403:
                    results["exists"] = True
                elif e.code == 404:
                    pass
            except:
                pass
        
        return results
    
    def enumerate_buckets(self, base_name: str, wordlist: List[str] = None) -> List[Dict]:
        if wordlist is None:
            wordlist = [
                "", "-dev", "-prod", "-staging", "-backup", "-data",
                "-assets", "-static", "-media", "-logs", "-public"
            ]
        
        found = []
        for suffix in wordlist:
            bucket = f"{base_name}{suffix}"
            result = self.check_s3_bucket(bucket)
            if result["exists"]:
                found.append(result)
        return found
    
    def detect_origin(self, target: str) -> Optional[str]:
        """Try to detect CloudFront origin"""
        # Common origin patterns
        patterns = [
            f"{target.replace('.', '-')}.s3.amazonaws.com",
            f"origin.{target}",
            f"backend.{target}",
        ]
        
        for pattern in patterns:
            try:
                socket.getaddrinfo(pattern, None)
                return pattern
            except:
                pass
        return None
    
    def get_report(self) -> Dict:
        return {
            "scanned": len(self.results),
            "results": [asdict(r) for r in self.results],
        }

if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    mapper = CloudMapper()
    result = mapper.map_target(target)
    print(json.dumps(asdict(result), indent=2))
