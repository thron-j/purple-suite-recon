#!/usr/bin/env python3
# ssl_analyzer.py - SSL/TLS Security Analyzer

import socket
import ssl
import json
from datetime import datetime
from typing import Dict, List, Any
from dataclasses import dataclass, asdict

@dataclass
class SSLResult:
    target: str
    port: int
    timestamp: str
    certificate: Dict[str, Any]
    protocol: str
    cipher: str
    key_size: int
    vulnerabilities: List[str]
    grade: str
    score: int

class SSLAnalyzer:
    WEAK_CIPHERS = ["RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "anon"]
    WEAK_PROTOCOLS = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"]
    
    def __init__(self):
        self.results = []
    
    def analyze(self, host: str, port: int = 443) -> SSLResult:
        result = SSLResult(host, port, datetime.now().isoformat(), {}, "", "", 0, [], "F", 0)
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((host, port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert(binary_form=False) or {}
                    cipher = ssock.cipher()
                    version = ssock.version()
                    
                    result.protocol = version or "Unknown"
                    result.cipher = cipher[0] if cipher else "Unknown"
                    result.key_size = cipher[2] if cipher and len(cipher) > 2 else 0
                    
                    result.certificate = {
                        "subject": dict(x[0] for x in cert.get("subject", [])) if cert.get("subject") else {},
                        "issuer": dict(x[0] for x in cert.get("issuer", [])) if cert.get("issuer") else {},
                        "version": cert.get("version", 0),
                        "not_before": cert.get("notBefore", ""),
                        "not_after": cert.get("notAfter", ""),
                    }
                    
                    vulns = []
                    if version in self.WEAK_PROTOCOLS:
                        vulns.append("WEAK_PROTOCOL:" + version)
                    if any(w in result.cipher.upper() for w in self.WEAK_CIPHERS):
                        vulns.append("WEAK_CIPHER:" + result.cipher)
                    if result.key_size < 128:
                        vulns.append("WEAK_KEY:" + str(result.key_size) + "bit")
                    
                    result.vulnerabilities = vulns
                    result.score = max(0, 100 - len(vulns) * 20)
                    result.grade = "A" if result.score >= 90 else "B" if result.score >= 70 else "C" if result.score >= 50 else "F"
                    
        except Exception as e:
            result.vulnerabilities.append("ERROR:" + str(e)[:50])
        
        self.results.append(result)
        return result
    
    def get_report(self) -> Dict:
        return {"total": len(self.results), "results": [asdict(r) for r in self.results]}

if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "google.com"
    analyzer = SSLAnalyzer()
    result = analyzer.analyze(target)
    print(json.dumps(asdict(result), indent=2))
