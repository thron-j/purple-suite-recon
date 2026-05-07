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
    
    @staticmethod
    def _parse_target(host: str, port: int = 443):
        """Accept a bare hostname OR a URL and return (hostname, port).

        Fixed May 2026: callers were passing URLs like 'http://1.2.3.4:80'
        as the host arg, which then got handed to socket.getaddrinfo and
        returned 'getaddrinfo failed' for every record. Parse the URL,
        strip scheme/path, and honour the embedded port if present.
        """
        if not host:
            return host, port
        original = host.strip()
        scheme_port = None
        # If it looks like a URL, strip scheme + path
        if '://' in original:
            try:
                from urllib.parse import urlparse
                parsed = urlparse(original)
                hostname = parsed.hostname or original
                if parsed.port:
                    scheme_port = parsed.port
                elif parsed.scheme == 'http':
                    scheme_port = 80
                elif parsed.scheme == 'https':
                    scheme_port = 443
                return hostname, scheme_port or port
            except Exception:
                pass
        # bare host:port form
        if ':' in original and not original.startswith('['):
            parts = original.rsplit(':', 1)
            try:
                return parts[0], int(parts[1])
            except (ValueError, IndexError):
                pass
        return original, port

    def analyze(self, host: str, port: int = 443) -> SSLResult:
        # Accept URLs and host:port strings; normalize to (hostname, port)
        hostname, real_port = self._parse_target(host, port)
        result = SSLResult(hostname, real_port, datetime.now().isoformat(), {}, "", "", 0, [], "F", 0)

        # Plain HTTP ports — TLS handshake will always fail; skip cleanly
        # rather than emit a misleading 'getaddrinfo failed'.
        if real_port in (80, 8080) and host and host.lower().startswith('http://'):
            result.vulnerabilities.append("SKIPPED:plaintext_http_port")
            result.protocol = "n/a"
            result.cipher = "n/a"
            result.grade = "N/A"
            self.results.append(result)
            return result

        try:
            # Resolve first so we can give a clean error message
            try:
                socket.getaddrinfo(hostname, real_port)
            except socket.gaierror as resolve_err:
                result.vulnerabilities.append(f"DNS_FAIL:{hostname}:{real_port} {resolve_err}")
                self.results.append(result)
                return result

            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            with socket.create_connection((hostname, real_port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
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

        except ssl.SSLError as ssl_err:
            result.vulnerabilities.append(f"SSL_ERROR:{str(ssl_err)[:80]}")
        except (socket.timeout, ConnectionRefusedError, OSError) as net_err:
            result.vulnerabilities.append(f"NET_ERROR:{type(net_err).__name__}:{str(net_err)[:80]}")
        except Exception as e:
            result.vulnerabilities.append(f"ERROR:{type(e).__name__}:{str(e)[:80]}")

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
