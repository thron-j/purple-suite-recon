#!/usr/bin/env python3
# attack_surface.py - Attack Surface Analyzer
# Maps exposed services, vulnerabilities, calculates risk, attack paths

import socket, json, secrets
from datetime import datetime
from typing import Dict, List, Set, Tuple, Optional
from dataclasses import dataclass, asdict, field
from concurrent.futures import ThreadPoolExecutor

@dataclass
class ExposedService:
    port: int
    service: str
    version: str
    risk_score: float
    attack_vectors: List[str]
    cves: List[str]
    exploitable: bool

@dataclass
class HostProfile:
    ip: str
    hostname: str
    os: str
    os_confidence: int
    services: List[Dict]
    total_risk: float
    attack_surface_score: float
    pivot_potential: float
    privesc_potential: float
    domain_joined: bool
    admin_shares: bool
    credentials_found: List[str]

@dataclass
class AttackSurface:
    id: str
    timestamp: str
    network: str
    hosts: List[Dict]
    total_hosts: int
    critical_hosts: List[str]
    high_value_targets: List[str]
    entry_points: List[Dict]
    attack_paths: List[Dict]

class AttackSurfaceAnalyzer:
    SERVICE_RISK = {
        "ssh": 3, "rdp": 5, "smb": 5, "telnet": 8, "ftp": 4, "mysql": 4,
        "mssql": 5, "postgresql": 3, "mongodb": 4, "redis": 5, "vnc": 6,
        "winrm": 7, "ldap": 6, "kerberos": 5, "nfs": 4, "http": 2, "https": 1,
    }
    
    ATTACK_VECTORS = {
        "ssh": ["Brute Force", "Key Theft", "Agent Hijacking"],
        "rdp": ["BlueKeep", "Brute Force", "Pass-the-Hash", "Session Hijack"],
        "smb": ["EternalBlue", "Pass-the-Hash", "Relay Attack", "Null Session"],
        "telnet": ["Credential Sniffing", "Brute Force", "MITM"],
        "ftp": ["Anonymous Access", "Brute Force", "Bounce Attack"],
        "mysql": ["SQL Injection", "Brute Force", "UDF Exploitation"],
        "mssql": ["SQL Injection", "xp_cmdshell", "Linked Servers"],
        "redis": ["Unauth Access", "Lua RCE", "SSH Key Injection"],
        "vnc": ["Weak Auth", "Brute Force", "Session Capture"],
        "winrm": ["Pass-the-Hash", "PowerShell Remoting"],
        "ldap": ["Anonymous Bind", "Credential Dump", "Kerberoasting"],
        "kerberos": ["AS-REP Roast", "Kerberoasting", "Golden Ticket"],
        "http": ["SQLi", "XSS", "RCE", "LFI/RFI", "SSRF"],
    }
    
    CVE_PATTERNS = {
        "CVE-2021-44228": ["log4j"], "CVE-2017-0144": ["smb", "eternalblue"],
        "CVE-2019-0708": ["rdp", "bluekeep"], "CVE-2021-41773": ["apache/2.4.49"],
        "CVE-2020-1472": ["zerologon"], "CVE-2021-34527": ["printnightmare"],
        "CVE-2021-26855": ["exchange", "proxylogon"], "CVE-2020-0796": ["smbghost"],
    }
    
    def __init__(self, logger=None):
        self.logger = logger
        self.hosts: Dict[str, HostProfile] = {}
        self.attack_paths: List[Dict] = []

    def analyze_host(self, ip: str, scan_result: Dict) -> HostProfile:
        services = []
        total_risk = 0
        privesc_score = 0
        pivot_score = 0
        
        for svc in scan_result.get("services", []):
            port = svc.get("port", 0)
            service_name = svc.get("service", "unknown").lower()
            version = svc.get("version", "")
            banner = svc.get("banner", "")
            
            base_risk = self.SERVICE_RISK.get(service_name, 2)
            risk = min(10, base_risk + self._version_risk(service_name, version))
            vectors = self.ATTACK_VECTORS.get(service_name, ["Reconnaissance"])
            cves = self._match_cves(service_name, version, banner)
            if cves: risk = min(10, risk + len(cves))
            
            services.append({
                "port": port, "service": service_name, "version": version,
                "risk_score": risk, "attack_vectors": vectors, "cves": cves,
                "exploitable": risk >= 7 or len(cves) > 0
            })
            total_risk += risk
            
            if service_name in ["smb", "rdp", "winrm", "ssh"]: pivot_score += risk
            if service_name in ["smb", "mssql", "mysql", "winrm"]: privesc_score += risk
        
        os_guess = scan_result.get("os_fingerprint", {}).get("os", "Unknown")
        admin_shares = any(s["service"] == "smb" for s in services)
        attack_surface = min(100, (len(services) * 5) + (total_risk * 2))
        
        profile = HostProfile(
            ip=ip, hostname=scan_result.get("target", ip), os=os_guess, os_confidence=50,
            services=services, total_risk=total_risk, attack_surface_score=attack_surface,
            pivot_potential=min(10, pivot_score / 3), privesc_potential=min(10, privesc_score / 2),
            domain_joined=any(s["port"] in [88, 389] for s in services),
            admin_shares=admin_shares, credentials_found=[]
        )
        self.hosts[ip] = profile
        return profile
    
    def _version_risk(self, service: str, version: str) -> float:
        v = version.lower()
        if "openssh" in v and any(x in v for x in ["4.", "5.", "6."]): return 3
        if "apache/2.4.49" in v or "apache/2.4.50" in v: return 5
        if any(x in v for x in ["2008", "2003", "xp"]): return 4
        return 0
    
    def _match_cves(self, service: str, version: str, banner: str) -> List[str]:
        combined = f"{service} {version} {banner}".lower()
        return [cve for cve, patterns in self.CVE_PATTERNS.items() if any(p in combined for p in patterns)]

    def build_topology(self, hosts: List[Dict]) -> Dict:
        topology = {"nodes": [], "edges": [], "clusters": {}}
        
        for host in hosts:
            ip = host.get("ip") or host.get("target")
            if not ip: continue
            profile = self.hosts.get(ip) or self.analyze_host(ip, host)
            
            if profile.total_risk >= 30: node_type, color = "critical", "#ff0040"
            elif profile.total_risk >= 20: node_type, color = "high", "#ff6600"
            elif profile.total_risk >= 10: node_type, color = "medium", "#ffcc00"
            else: node_type, color = "low", "#00cc66"
            
            topology["nodes"].append({
                "id": ip, "label": profile.hostname or ip, "ip": ip, "os": profile.os,
                "type": node_type, "color": color, "size": 20 + profile.attack_surface_score / 5,
                "risk": profile.total_risk, "services": len(profile.services),
                "pivot": profile.pivot_potential, "privesc": profile.privesc_potential,
                "attack_surface": profile.attack_surface_score
            })
            
            subnet = ".".join(ip.split(".")[:3]) + ".0/24"
            topology["clusters"].setdefault(subnet, []).append(ip)
        
        # Build lateral movement edges
        nodes = [n["id"] for n in topology["nodes"]]
        for i, src in enumerate(nodes):
            src_p = self.hosts.get(src)
            if not src_p: continue
            for dst in nodes[i+1:]:
                dst_p = self.hosts.get(dst)
                if dst_p and (src_p.pivot_potential > 3 or dst_p.pivot_potential > 3):
                    topology["edges"].append({
                        "source": src, "target": dst,
                        "weight": (src_p.pivot_potential + dst_p.pivot_potential) / 2,
                        "type": "lateral"
                    })
        return topology
    
    def find_attack_paths(self, entry_point: str) -> List[Dict]:
        paths = []
        visited = set()
        
        def dfs(current, path, risk):
            if current in visited: return
            visited.add(current)
            path.append(current)
            profile = self.hosts.get(current)
            
            if profile and (profile.privesc_potential >= 7 or profile.total_risk >= 25):
                paths.append({
                    "path": path.copy(), "total_risk": risk, "final_target": current,
                    "privesc_potential": profile.privesc_potential if profile else 0,
                    "techniques": self._get_techniques(path)
                })
            
            if profile and profile.pivot_potential >= 3:
                for neighbor in self.hosts:
                    if neighbor not in visited:
                        n_profile = self.hosts[neighbor]
                        dfs(neighbor, path, risk + n_profile.total_risk)
            
            path.pop()
            visited.remove(current)
        
        dfs(entry_point, [], 0)
        paths.sort(key=lambda x: x["total_risk"], reverse=True)
        self.attack_paths = paths[:10]
        return self.attack_paths
    
    def _get_techniques(self, path: List[str]) -> List[Dict]:
        chain = []
        mitre = {"smb": "T1021.002", "rdp": "T1021.001", "ssh": "T1021.004", "winrm": "T1021.006"}
        for i, ip in enumerate(path):
            p = self.hosts.get(ip)
            techs = []
            if p:
                for s in p.services:
                    if s["service"] in mitre:
                        techs.append({"id": mitre[s["service"]], "name": s["service"].upper()})
            chain.append({"step": i+1, "host": ip, "techniques": techs, "risk": p.total_risk if p else 0})
        return chain

    def identify_high_value_targets(self) -> List[Dict]:
        hvts = []
        for ip, p in self.hosts.items():
            score, reasons = 0, []
            if p.domain_joined and any(s["port"] in [88,389,636] for s in p.services):
                score += 10; reasons.append("Domain Controller")
            if any(s["port"] in [1433,1521,3306,5432,27017] for s in p.services):
                score += 7; reasons.append("Database Server")
            if p.admin_shares: score += 5; reasons.append("Admin Shares")
            if p.privesc_potential >= 7: score += 8; reasons.append("PrivEsc Target")
            if score >= 5:
                hvts.append({"ip": ip, "hostname": p.hostname, "score": score, "reasons": reasons, "os": p.os})
        return sorted(hvts, key=lambda x: x["score"], reverse=True)
    
    def get_entry_points(self) -> List[Dict]:
        eps = []
        for ip, p in self.hosts.items():
            exploitable = [s for s in p.services if s.get("exploitable")]
            if exploitable or p.attack_surface_score >= 50:
                eps.append({
                    "ip": ip, "hostname": p.hostname, "attack_surface": p.attack_surface_score,
                    "exploitable_services": exploitable,
                    "vector": exploitable[0]["attack_vectors"][0] if exploitable and exploitable[0].get("attack_vectors") else "Recon"
                })
        return sorted(eps, key=lambda x: x["attack_surface"], reverse=True)
    
    def generate_report(self) -> AttackSurface:
        hvts = self.identify_high_value_targets()
        eps = self.get_entry_points()
        all_paths = []
        for ep in eps[:3]:
            paths = self.find_attack_paths(ep["ip"])
            all_paths.extend(paths)
        
        return AttackSurface(
            id=f"AS-{secrets.token_hex(6).upper()}", timestamp=datetime.now().isoformat(),
            network="", hosts=[asdict(h) for h in self.hosts.values()],
            total_hosts=len(self.hosts), critical_hosts=[ip for ip,h in self.hosts.items() if h.total_risk >= 25],
            high_value_targets=[h["ip"] for h in hvts[:5]], entry_points=eps[:5], attack_paths=all_paths[:10]
        )
