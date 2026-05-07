#!/usr/bin/env python3
"""
attack_planner.py - Automated Attack Planning
==============================================
The "brain" that connects:
- Scan results -> CVE matching -> Exploit selection -> Attack paths
"""

import re
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field, asdict

from .types import (
    Host, Service, ScanResult, CVE, RiskLevel, Platform,
    TargetProfile, AttackPath
)
from .state import get_state_store, get_event_bus, EventType


###############################################################################
# CVE TO EXPLOIT MAPPING
###############################################################################

# Maps CVE IDs to exploit module IDs in exploit_framework.EXPLOIT_DATABASE
CVE_EXPLOIT_MAP = {
    # SMB Exploits
    "CVE-2017-0143": ["exploit/windows/smb/ms17_010_eternalblue"],
    "CVE-2017-0144": ["exploit/windows/smb/ms17_010_eternalblue"],
    "CVE-2017-0145": ["exploit/windows/smb/ms17_010_eternalblue"],
    "CVE-2017-0146": ["exploit/windows/smb/ms17_010_eternalblue"],
    "CVE-2017-0147": ["exploit/windows/smb/ms17_010_eternalblue"],
    "CVE-2017-0148": ["exploit/windows/smb/ms17_010_eternalblue"],
    "CVE-2008-4250": ["exploit/windows/smb/ms08_067_netapi"],
    "CVE-2020-0796": ["exploit/windows/smb/cve_2020_0796_smbghost"],

    # RDP Exploits
    "CVE-2019-0708": ["exploit/windows/rdp/cve_2019_0708_bluekeep"],

    # Web Exploits
    "CVE-2014-6271": ["exploit/multi/http/apache_mod_cgi_bash_env_exec"],
    "CVE-2014-6278": ["exploit/multi/http/apache_mod_cgi_bash_env_exec"],
    "CVE-2017-5638": ["exploit/multi/http/struts2_content_type_ognl"],
    "CVE-2021-44228": ["exploit/multi/http/log4shell"],
    "CVE-2021-45046": ["exploit/multi/http/log4shell"],
    "CVE-2021-41773": ["exploit/multi/http/apache_path_traversal_rce"],
    "CVE-2021-42013": ["exploit/multi/http/apache_path_traversal_rce"],
    "CVE-2022-22965": ["exploit/multi/http/spring4shell"],
    "CVE-2022-26134": ["exploit/multi/http/confluence_ognl_rce"],

    # Database Exploits
    "CVE-2012-2122": ["auxiliary/scanner/mysql/mysql_authbypass"],

    # Tomcat
    "CVE-2020-1938": ["exploit/multi/http/tomcat_ajp_ghostcat"],

    # Redis
    "CVE-2015-8080": ["exploit/linux/redis/redis_unauth_exec"],
    "CVE-2022-24735": ["exploit/linux/redis/redis_lua_rce"],

    # Windows
    "CVE-2020-1472": ["exploit/windows/dcerpc/zerologon"],
    "CVE-2021-34527": ["exploit/windows/dcerpc/printnightmare"],
    "CVE-2021-1675": ["exploit/windows/dcerpc/printnightmare"],

    # Exchange
    "CVE-2021-26855": ["exploit/windows/http/exchange_proxylogon"],
    "CVE-2022-41040": ["exploit/windows/http/exchange_proxynotshell"],
    "CVE-2022-41082": ["exploit/windows/http/exchange_proxynotshell"],

    # FTP
    "CVE-2011-2523": ["exploit/unix/ftp/vsftpd_234_backdoor"],
    "CVE-2015-3306": ["exploit/unix/ftp/proftpd_modcopy_exec"],

    # Linux Kernel
    "CVE-2022-0847": ["exploit/linux/local/dirtypipe"],
    "CVE-2021-3156": ["exploit/linux/local/sudo_baron_samedit"],
    "CVE-2016-5195": ["exploit/linux/local/dirtycow"],

    # Misc
    "CVE-2020-10188": ["exploit/unix/telnet/telnetd_encrypt_keyid"],
}

# Service to auxiliary module mapping (for when no CVE is known)
SERVICE_AUX_MAP = {
    "ssh": ["auxiliary/scanner/ssh/ssh_login", "auxiliary/scanner/ssh/ssh_enumusers"],
    "ftp": ["exploit/ftp/anonymous_access", "auxiliary/scanner/ftp/ftp_login"],
    "mysql": ["auxiliary/scanner/mysql/mysql_login", "auxiliary/scanner/mysql/mysql_hashdump"],
    "mssql": ["auxiliary/scanner/mssql/mssql_login", "auxiliary/scanner/mssql/mssql_hashdump"],
    "postgresql": ["auxiliary/scanner/postgres/postgres_login"],
    "redis": ["auxiliary/scanner/redis/redis_login", "exploit/linux/redis/redis_unauth_exec"],
    "smb": ["auxiliary/scanner/smb/smb_ms17_010", "auxiliary/scanner/smb/smb_login"],
    "rdp": ["auxiliary/scanner/rdp/rdp_scanner", "auxiliary/scanner/rdp/cve_2019_0708_bluekeep"],
    "vnc": ["auxiliary/scanner/vnc/vnc_login", "auxiliary/scanner/vnc/vnc_none_auth"],
    "telnet": ["auxiliary/scanner/telnet/telnet_login"],
    "http": ["auxiliary/scanner/http/dir_scanner", "auxiliary/scanner/http/http_login"],
    "https": ["auxiliary/scanner/http/dir_scanner", "auxiliary/scanner/http/ssl_version"],
    "ldap": ["auxiliary/gather/ldap_hashdump", "auxiliary/scanner/ldap/ldap_search"],
    "winrm": ["auxiliary/scanner/winrm/winrm_login", "auxiliary/scanner/winrm/winrm_cmd"],
    "kerberos": ["auxiliary/gather/kerberos_enumusers"],
    "snmp": ["auxiliary/scanner/snmp/snmp_enum", "auxiliary/scanner/snmp/snmp_login"],
    "mongodb": ["auxiliary/scanner/mongodb/mongodb_login"],
    "docker": ["auxiliary/scanner/http/docker_version"],
}


###############################################################################
# EXPLOIT RECOMMENDATION
###############################################################################

@dataclass
class ExploitRecommendation:
    """A recommended exploit for a target"""
    exploit_id: str
    name: str = ""
    target_host: str = ""
    target_port: int = 0
    service: str = ""
    cve: str = ""
    cvss: float = 0.0
    reliability: str = "normal"
    priority: int = 5  # 1-10, lower = higher priority
    reason: str = ""
    conditions: List[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> Dict:
        return asdict(self)


###############################################################################
# ATTACK PLANNER
###############################################################################

class AttackPlanner:
    """
    Automated attack planning engine.

    Flow:
    1. Takes scan results or host profiles
    2. Matches services to CVEs
    3. Maps CVEs to exploits
    4. Ranks and recommends exploits
    5. Generates attack paths
    """

    def __init__(self, cve_intel=None, exploit_framework=None):
        """
        Initialize with optional module references.
        If not provided, will try to import them.
        """
        self.cve_intel = cve_intel
        self.exploit_framework = exploit_framework
        self._load_modules()
        self.state = get_state_store()
        self.event_bus = get_event_bus()

    def _load_modules(self):
        """Lazy load CVE and exploit modules"""
        if self.cve_intel is None:
            try:
                from ..modules.cve_intel import CVEIntel
                self.cve_intel = CVEIntel()
            except ImportError:
                self.cve_intel = None

        if self.exploit_framework is None:
            try:
                from ..modules.exploit_framework import EXPLOIT_DATABASE
                self.exploit_database = EXPLOIT_DATABASE
            except ImportError:
                self.exploit_database = {}

    def analyze_service(self, service: Service) -> List[CVE]:
        """Match CVEs to a service"""
        if not self.cve_intel:
            return []

        search_str = f"{service.service_name} {service.version} {service.banner}"
        matches = self.cve_intel.search_cves(search_str)

        return [
            CVE(
                cve_id=m['cve_id'],
                severity=RiskLevel(m['severity'].lower()) if m['severity'].lower() in ['critical', 'high', 'medium', 'low', 'info'] else RiskLevel.INFO,
                cvss=m['cvss'],
                description=m['description'],
                affected_products=m['affected_products'],
                exploitable=m['exploitable'],
                exploit_available=m['exploit_available']
            )
            for m in matches
        ]

    def analyze_host(self, host: Host) -> Dict[str, Any]:
        """
        Analyze a host and generate attack recommendations.

        Returns dict with:
        - cves: List of matched CVEs
        - exploits: List of recommended exploits
        - attack_vectors: Categorized attack vectors
        """
        all_cves = []
        all_exploits = []
        attack_vectors = {
            "remote_code_execution": [],
            "privilege_escalation": [],
            "credential_access": [],
            "lateral_movement": [],
            "persistence": []
        }

        for service in host.services:
            # Match CVEs
            cves = self.analyze_service(service)
            all_cves.extend(cves)

            # Get exploit recommendations
            exploits = self.recommend_exploits_for_service(
                host.ip, service, cves
            )
            all_exploits.extend(exploits)

            # Categorize attack vectors
            for exploit in exploits:
                if "rce" in exploit.exploit_id.lower() or any(
                    x in exploit.cve.lower() for x in ["0144", "0708", "44228"]
                ):
                    attack_vectors["remote_code_execution"].append(exploit)
                if "privesc" in exploit.exploit_id.lower() or "local" in exploit.exploit_id:
                    attack_vectors["privilege_escalation"].append(exploit)
                if "login" in exploit.exploit_id.lower() or "hashdump" in exploit.exploit_id:
                    attack_vectors["credential_access"].append(exploit)
                if service.service_name.lower() in ["smb", "rdp", "winrm", "ssh"]:
                    attack_vectors["lateral_movement"].append(exploit)

        # Sort by priority
        all_exploits.sort(key=lambda x: (x.priority, -x.cvss))

        return {
            "host": host.ip,
            "hostname": host.hostname,
            "cves": all_cves,
            "exploits": all_exploits,
            "attack_vectors": attack_vectors,
            "total_risk": sum(c.cvss for c in all_cves) if all_cves else 0
        }

    def recommend_exploits_for_service(
        self,
        target_ip: str,
        service: Service,
        cves: List[CVE] = None
    ) -> List[ExploitRecommendation]:
        """
        Recommend exploits for a specific service.
        """
        recommendations = []
        cves = cves or []

        # 1. CVE-based exploit matching
        for cve in cves:
            if cve.cve_id in CVE_EXPLOIT_MAP:
                for exploit_id in CVE_EXPLOIT_MAP[cve.cve_id]:
                    rec = ExploitRecommendation(
                        exploit_id=exploit_id,
                        name=exploit_id.split("/")[-1],
                        target_host=target_ip,
                        target_port=service.port,
                        service=service.service_name,
                        cve=cve.cve_id,
                        cvss=cve.cvss,
                        reliability="great" if cve.exploit_available else "normal",
                        priority=self._calculate_priority(cve.cvss, cve.exploit_available),
                        reason=f"Matched CVE {cve.cve_id}: {cve.description}"
                    )
                    recommendations.append(rec)

        # 2. Service-based auxiliary matching (when no CVE match)
        service_lower = service.service_name.lower()
        if service_lower in SERVICE_AUX_MAP and not recommendations:
            for aux_id in SERVICE_AUX_MAP[service_lower]:
                rec = ExploitRecommendation(
                    exploit_id=aux_id,
                    name=aux_id.split("/")[-1],
                    target_host=target_ip,
                    target_port=service.port,
                    service=service.service_name,
                    cvss=service.risk_score,
                    reliability="normal",
                    priority=7,  # Lower priority than CVE-matched
                    reason=f"Auxiliary module for {service.service_name} service"
                )
                recommendations.append(rec)

        # 3. Version-specific checks
        recommendations.extend(
            self._check_version_specific_vulns(target_ip, service)
        )

        return recommendations

    def _calculate_priority(self, cvss: float, exploit_available: bool) -> int:
        """Calculate exploit priority (1-10, lower = higher priority)"""
        if cvss >= 9.0 and exploit_available:
            return 1
        elif cvss >= 9.0:
            return 2
        elif cvss >= 7.0 and exploit_available:
            return 3
        elif cvss >= 7.0:
            return 4
        elif cvss >= 5.0 and exploit_available:
            return 5
        elif cvss >= 5.0:
            return 6
        else:
            return 8

    def _check_version_specific_vulns(
        self,
        target_ip: str,
        service: Service
    ) -> List[ExploitRecommendation]:
        """Check for version-specific vulnerabilities"""
        recommendations = []
        version_lower = f"{service.service_name} {service.version}".lower()
        banner_lower = service.banner.lower()

        # Apache specific versions
        if "apache/2.4.49" in version_lower or "apache/2.4.49" in banner_lower:
            recommendations.append(ExploitRecommendation(
                exploit_id="exploit/multi/http/apache_path_traversal_rce",
                target_host=target_ip,
                target_port=service.port,
                service=service.service_name,
                cve="CVE-2021-41773",
                cvss=9.8,
                reliability="excellent",
                priority=1,
                reason="Apache 2.4.49 Path Traversal RCE"
            ))

        # vsftpd backdoor
        if "vsftpd 2.3.4" in version_lower or "vsftpd 2.3.4" in banner_lower:
            recommendations.append(ExploitRecommendation(
                exploit_id="exploit/unix/ftp/vsftpd_234_backdoor",
                target_host=target_ip,
                target_port=service.port,
                service="ftp",
                cve="CVE-2011-2523",
                cvss=10.0,
                reliability="excellent",
                priority=1,
                reason="vsftpd 2.3.4 Backdoor"
            ))

        # Old OpenSSH
        if any(f"openssh_{v}" in version_lower or f"openssh {v}" in version_lower
               for v in ["4.", "5.", "6.6"]):
            recommendations.append(ExploitRecommendation(
                exploit_id="auxiliary/scanner/ssh/ssh_enumusers",
                target_host=target_ip,
                target_port=service.port,
                service="ssh",
                cvss=5.0,
                reliability="good",
                priority=6,
                reason="Old OpenSSH version - user enumeration possible"
            ))

        # ProFTPD mod_copy
        if "proftpd 1.3.5" in version_lower or "proftpd 1.3.5" in banner_lower:
            recommendations.append(ExploitRecommendation(
                exploit_id="exploit/unix/ftp/proftpd_modcopy_exec",
                target_host=target_ip,
                target_port=service.port,
                service="ftp",
                cve="CVE-2015-3306",
                cvss=10.0,
                reliability="excellent",
                priority=1,
                reason="ProFTPD 1.3.5 mod_copy RCE"
            ))

        return recommendations

    def analyze_scan_result(self, scan_result: ScanResult) -> Dict[str, Any]:
        """Analyze a complete scan result"""
        host = scan_result.to_host()
        return self.analyze_host(host)

    def generate_attack_plan(
        self,
        hosts: List[Host],
        prioritize_by: str = "cvss"
    ) -> Dict[str, Any]:
        """
        Generate a complete attack plan for multiple hosts.

        Returns:
        - prioritized_targets: Ordered list of targets
        - exploit_chain: Recommended exploitation order
        - attack_paths: Lateral movement paths
        """
        analyses = []

        for host in hosts:
            analysis = self.analyze_host(host)
            analyses.append(analysis)

        # Sort by total risk or exploitability
        if prioritize_by == "cvss":
            analyses.sort(key=lambda x: x["total_risk"], reverse=True)
        else:
            analyses.sort(
                key=lambda x: len([e for e in x["exploits"] if e.priority <= 3]),
                reverse=True
            )

        # Generate attack paths
        attack_paths = self._generate_attack_paths(hosts, analyses)

        # Create exploit chain
        exploit_chain = []
        for analysis in analyses:
            for exploit in analysis["exploits"][:3]:  # Top 3 per host
                exploit_chain.append({
                    "host": analysis["host"],
                    "hostname": analysis["hostname"],
                    "exploit": exploit.to_dict(),
                    "priority": exploit.priority
                })

        exploit_chain.sort(key=lambda x: x["priority"])

        return {
            "timestamp": datetime.now().isoformat(),
            "total_hosts": len(hosts),
            "prioritized_targets": [
                {
                    "host": a["host"],
                    "hostname": a["hostname"],
                    "total_risk": a["total_risk"],
                    "cve_count": len(a["cves"]),
                    "exploit_count": len(a["exploits"]),
                    "top_exploits": [e.to_dict() for e in a["exploits"][:3]]
                }
                for a in analyses
            ],
            "exploit_chain": exploit_chain[:20],  # Top 20 overall
            "attack_paths": attack_paths,
            "summary": {
                "total_cves": sum(len(a["cves"]) for a in analyses),
                "total_exploits": sum(len(a["exploits"]) for a in analyses),
                "critical_hosts": len([a for a in analyses if a["total_risk"] >= 50]),
                "high_value_targets": len([a for a in analyses if len(a["exploits"]) >= 5])
            }
        }

    def _generate_attack_paths(
        self,
        hosts: List[Host],
        analyses: List[Dict]
    ) -> List[Dict]:
        """Generate potential attack paths through the network"""
        paths = []
        host_map = {h.ip: h for h in hosts}
        analysis_map = {a["host"]: a for a in analyses}

        # Find entry points (highest risk + RCE available)
        entry_points = []
        for a in analyses:
            rce_exploits = a["attack_vectors"].get("remote_code_execution", [])
            if rce_exploits:
                entry_points.append((a["host"], a["total_risk"], rce_exploits[0]))

        entry_points.sort(key=lambda x: x[1], reverse=True)

        # For each entry point, build paths to high-value targets
        for entry_ip, _, entry_exploit in entry_points[:3]:
            entry_host = host_map.get(entry_ip)
            if not entry_host:
                continue

            # Find lateral movement capable hosts
            for target_ip, target_host in host_map.items():
                if target_ip == entry_ip:
                    continue

                # Check if entry host can pivot to target
                if entry_host.pivot_potential >= 3:
                    target_analysis = analysis_map.get(target_ip, {})
                    path = {
                        "id": f"PATH-{len(paths)+1}",
                        "entry_point": entry_ip,
                        "entry_exploit": entry_exploit.to_dict() if entry_exploit else {},
                        "target": target_ip,
                        "target_hostname": target_host.hostname,
                        "hops": [entry_ip, target_ip],
                        "techniques": [],
                        "total_risk": entry_host.total_risk + target_host.total_risk
                    }

                    # Add lateral movement techniques
                    for svc in entry_host.services:
                        if svc.service_name.lower() in ["smb", "winrm", "ssh"]:
                            path["techniques"].append({
                                "host": entry_ip,
                                "technique": f"Lateral via {svc.service_name.upper()}"
                            })

                    paths.append(path)

        # Sort by total risk
        paths.sort(key=lambda x: x["total_risk"], reverse=True)
        return paths[:10]

    def auto_exploit(
        self,
        host: Host,
        max_attempts: int = 3,
        dry_run: bool = True
    ) -> List[Dict]:
        """
        Automatically attempt exploitation of a host.

        Args:
            host: Target host
            max_attempts: Max exploit attempts
            dry_run: If True, only report what would be done

        Returns:
            List of attempt results
        """
        analysis = self.analyze_host(host)
        results = []

        for exploit in analysis["exploits"][:max_attempts]:
            result = {
                "exploit_id": exploit.exploit_id,
                "target": f"{host.ip}:{exploit.target_port}",
                "cve": exploit.cve,
                "dry_run": dry_run,
                "status": "skipped" if dry_run else "attempted",
                "message": ""
            }

            if dry_run:
                result["message"] = f"Would attempt {exploit.exploit_id} against {host.ip}:{exploit.target_port}"
            else:
                # Actual exploitation would go here
                # This would integrate with exploit_framework
                result["message"] = "Exploitation attempt (implementation pending)"
                result["status"] = "pending_implementation"

            results.append(result)

            # Emit event
            self.event_bus.emit(
                EventType.EXPLOIT_STARTED if not dry_run else EventType.INFO,
                "attack_planner",
                {"exploit": exploit.to_dict(), "target": host.ip}
            )

        return results


###############################################################################
# CONVENIENCE FUNCTIONS
###############################################################################

def analyze_target(target: TargetProfile) -> Dict[str, Any]:
    """Analyze a target profile and generate attack plan"""
    planner = AttackPlanner()
    hosts = list(target.hosts.values())
    return planner.generate_attack_plan(hosts)


def get_exploits_for_host(host: Host) -> List[ExploitRecommendation]:
    """Get recommended exploits for a single host"""
    planner = AttackPlanner()
    analysis = planner.analyze_host(host)
    return analysis["exploits"]


def quick_scan_to_exploits(scan_result: ScanResult) -> List[ExploitRecommendation]:
    """Convert scan result directly to exploit recommendations"""
    planner = AttackPlanner()
    analysis = planner.analyze_scan_result(scan_result)
    return analysis["exploits"]
