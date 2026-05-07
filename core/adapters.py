#!/usr/bin/env python3
"""
adapters.py - Module Integration Adapters
==========================================
Bridges between existing modules and the unified core types.
Allows gradual migration without breaking existing code.
"""

from typing import Dict, List, Optional, Any
from datetime import datetime

from .types import (
    Host, Service, ServiceState, RiskLevel, Platform,
    ScanResult, CVE, Agent, AgentInfo, Task, TaskResult,
    AgentStatus, TaskStatus, TaskType, CommProtocol,
    TargetProfile, Credential, Session
)
from .state import get_state_store, get_event_bus, EventType


###############################################################################
# DEEP SCANNER ADAPTER
###############################################################################

class DeepScannerAdapter:
    """
    Adapter for deep_scanner.py module.
    Converts between deep_scanner types and core types.
    """

    @staticmethod
    def service_info_to_service(service_info: Dict) -> Service:
        """
        Convert deep_scanner.ServiceInfo (dict) to core.Service

        deep_scanner.ServiceInfo fields:
            port, service, version, banner, state, protocol, risk, cves
        """
        state_map = {
            "open": ServiceState.OPEN,
            "closed": ServiceState.CLOSED,
            "filtered": ServiceState.FILTERED
        }

        risk_score = service_info.get("risk", 0)
        if risk_score >= 8:
            risk_level = RiskLevel.CRITICAL
        elif risk_score >= 6:
            risk_level = RiskLevel.HIGH
        elif risk_score >= 4:
            risk_level = RiskLevel.MEDIUM
        elif risk_score >= 2:
            risk_level = RiskLevel.LOW
        else:
            risk_level = RiskLevel.INFO

        return Service(
            port=service_info.get("port", 0),
            protocol=service_info.get("protocol", "tcp"),
            service_name=service_info.get("service", "unknown"),
            version=service_info.get("version", ""),
            banner=service_info.get("banner", ""),
            state=state_map.get(service_info.get("state", "open"), ServiceState.OPEN),
            risk_score=float(risk_score),
            risk_level=risk_level,
            cves=service_info.get("cves", []),
            exploitable=risk_score >= 7 or len(service_info.get("cves", [])) > 0
        )

    @staticmethod
    def scan_result_to_core(scanner_result: Dict) -> ScanResult:
        """
        Convert deep_scanner.ScanResult (dict) to core.ScanResult

        deep_scanner.ScanResult fields:
            target, ip, timestamp, services, os_fingerprint, scan_time
        """
        services = [
            DeepScannerAdapter.service_info_to_service(s)
            for s in scanner_result.get("services", [])
        ]

        os_fp = scanner_result.get("os_fingerprint", {})

        host = Host(
            ip=scanner_result.get("ip", scanner_result.get("target", "")),
            hostname=scanner_result.get("target", ""),
            os=os_fp.get("os", "Unknown"),
            os_version=os_fp.get("version", ""),
            os_confidence=os_fp.get("confidence", 0),
            services=services
        )
        host.calculate_risk()

        return ScanResult(
            target=scanner_result.get("target", ""),
            ip=scanner_result.get("ip", ""),
            timestamp=scanner_result.get("timestamp", datetime.now().isoformat()),
            host=host,
            services=services,
            os_fingerprint=os_fp,
            scan_time=scanner_result.get("scan_time", 0.0)
        )

    @staticmethod
    def core_to_scanner_format(scan_result: ScanResult) -> Dict:
        """Convert core.ScanResult back to deep_scanner format"""
        return {
            "target": scan_result.target,
            "ip": scan_result.ip,
            "timestamp": scan_result.timestamp,
            "services": [
                {
                    "port": s.port,
                    "service": s.service_name,
                    "version": s.version,
                    "banner": s.banner,
                    "state": s.state.value,
                    "protocol": s.protocol,
                    "risk": int(s.risk_score),
                    "cves": s.cves
                }
                for s in scan_result.services
            ],
            "os_fingerprint": scan_result.os_fingerprint,
            "scan_time": scan_result.scan_time
        }


###############################################################################
# ATTACK SURFACE ADAPTER
###############################################################################

class AttackSurfaceAdapter:
    """
    Adapter for attack_surface.py module.
    Converts between attack_surface types and core types.
    """

    @staticmethod
    def host_profile_to_host(profile: Dict) -> Host:
        """
        Convert attack_surface.HostProfile (dict) to core.Host

        attack_surface.HostProfile fields:
            ip, hostname, os, os_confidence, services, total_risk,
            attack_surface_score, pivot_potential, privesc_potential,
            domain_joined, admin_shares, credentials_found
        """
        services = []
        for svc in profile.get("services", []):
            services.append(Service(
                port=svc.get("port", 0),
                service_name=svc.get("service", "unknown"),
                version=svc.get("version", ""),
                risk_score=svc.get("risk_score", 0),
                cves=svc.get("cves", []),
                attack_vectors=svc.get("attack_vectors", []),
                exploitable=svc.get("exploitable", False)
            ))

        return Host(
            ip=profile.get("ip", ""),
            hostname=profile.get("hostname", ""),
            os=profile.get("os", "Unknown"),
            os_confidence=profile.get("os_confidence", 0),
            services=services,
            total_risk=profile.get("total_risk", 0),
            attack_surface_score=profile.get("attack_surface_score", 0),
            pivot_potential=profile.get("pivot_potential", 0),
            privesc_potential=profile.get("privesc_potential", 0),
            domain_joined=profile.get("domain_joined", False),
            admin_shares=profile.get("admin_shares", False),
            credentials=profile.get("credentials_found", [])
        )

    @staticmethod
    def host_to_host_profile(host: Host) -> Dict:
        """Convert core.Host to attack_surface.HostProfile format"""
        return {
            "ip": host.ip,
            "hostname": host.hostname,
            "os": host.os,
            "os_confidence": host.os_confidence,
            "services": [
                {
                    "port": s.port,
                    "service": s.service_name,
                    "version": s.version,
                    "risk_score": s.risk_score,
                    "attack_vectors": s.attack_vectors,
                    "cves": s.cves,
                    "exploitable": s.exploitable
                }
                for s in host.services
            ],
            "total_risk": host.total_risk,
            "attack_surface_score": host.attack_surface_score,
            "pivot_potential": host.pivot_potential,
            "privesc_potential": host.privesc_potential,
            "domain_joined": host.domain_joined,
            "admin_shares": host.admin_shares,
            "credentials_found": host.credentials
        }

    @staticmethod
    def scan_result_to_attack_surface_input(scan_result: ScanResult) -> Dict:
        """
        Convert core.ScanResult to format expected by
        AttackSurfaceAnalyzer.analyze_host()
        """
        return {
            "target": scan_result.target,
            "ip": scan_result.ip,
            "services": [
                {
                    "port": s.port,
                    "service": s.service_name,
                    "version": s.version,
                    "banner": s.banner
                }
                for s in scan_result.services
            ],
            "os_fingerprint": scan_result.os_fingerprint
        }


###############################################################################
# CVE INTEL ADAPTER
###############################################################################

class CVEIntelAdapter:
    """
    Adapter for cve_intel.py module.
    Converts between cve_intel types and core types.
    """

    @staticmethod
    def cve_entry_to_cve(entry: Dict) -> CVE:
        """
        Convert cve_intel.CVEEntry (dict) to core.CVE

        cve_intel.CVEEntry fields:
            cve_id, severity, cvss, description, affected_products,
            exploitable, exploit_available, references
        """
        severity_map = {
            "critical": RiskLevel.CRITICAL,
            "high": RiskLevel.HIGH,
            "medium": RiskLevel.MEDIUM,
            "low": RiskLevel.LOW,
            "info": RiskLevel.INFO
        }

        return CVE(
            cve_id=entry.get("cve_id", ""),
            severity=severity_map.get(entry.get("severity", "").lower(), RiskLevel.INFO),
            cvss=float(entry.get("cvss", 0)),
            description=entry.get("description", ""),
            affected_products=entry.get("affected_products", []),
            exploitable=entry.get("exploitable", False),
            exploit_available=entry.get("exploit_available", False),
            references=entry.get("references", [])
        )

    @staticmethod
    def cve_to_cve_entry(cve: CVE) -> Dict:
        """Convert core.CVE to cve_intel.CVEEntry format"""
        return {
            "cve_id": cve.cve_id,
            "severity": cve.severity.value.upper(),
            "cvss": cve.cvss,
            "description": cve.description,
            "affected_products": cve.affected_products,
            "exploitable": cve.exploitable,
            "exploit_available": cve.exploit_available,
            "references": cve.references
        }


###############################################################################
# C2 MANAGER ADAPTER
###############################################################################

class C2ManagerAdapter:
    """
    Adapter for c2_manager.py module.
    Converts between c2_manager types and core types.
    """

    @staticmethod
    def agent_dict_to_agent(agent_dict: Dict) -> Agent:
        """
        Convert c2_manager.Agent (dict) to core.Agent

        c2_manager tracks: id, name, info, listener_id, status, checkin_time, etc.
        """
        info = None
        if "info" in agent_dict:
            info_dict = agent_dict["info"]
            info = AgentInfo(
                agent_id=agent_dict.get("id", ""),
                hostname=info_dict.get("hostname", ""),
                username=info_dict.get("username", ""),
                os=info_dict.get("os", ""),
                arch=info_dict.get("arch", ""),
                internal_ip=info_dict.get("internal_ip", ""),
                is_admin=info_dict.get("is_admin", False)
            )

        status_map = {
            "active": AgentStatus.ACTIVE,
            "sleeping": AgentStatus.SLEEPING,
            "lost": AgentStatus.LOST,
            "dead": AgentStatus.DEAD
        }

        return Agent(
            id=agent_dict.get("id", ""),
            name=agent_dict.get("name", ""),
            info=info,
            listener_id=agent_dict.get("listener_id", ""),
            status=status_map.get(agent_dict.get("status", "active"), AgentStatus.ACTIVE),
            checkin_time=agent_dict.get("checkin_time", ""),
            last_seen=agent_dict.get("last_seen", "")
        )

    @staticmethod
    def task_dict_to_task(task_dict: Dict) -> Task:
        """Convert c2_manager task dict to core.Task"""
        task_type_map = {
            "shell": TaskType.SHELL,
            "execute": TaskType.EXECUTE,
            "download": TaskType.DOWNLOAD,
            "upload": TaskType.UPLOAD
        }

        status_map = {
            "queued": TaskStatus.QUEUED,
            "sent": TaskStatus.SENT,
            "completed": TaskStatus.COMPLETED,
            "failed": TaskStatus.FAILED
        }

        return Task(
            id=task_dict.get("id", ""),
            agent_id=task_dict.get("agent_id", ""),
            task_type=task_type_map.get(task_dict.get("task_type", "shell"), TaskType.SHELL),
            command=task_dict.get("command", ""),
            args=task_dict.get("args", {}),
            status=status_map.get(task_dict.get("status", "queued"), TaskStatus.QUEUED)
        )


###############################################################################
# C2 AGENT FRAMEWORK ADAPTER
###############################################################################

class AgentFrameworkAdapter:
    """
    Adapter for c2_agent_framework.py module.
    Converts between agent framework types and core types.
    """

    @staticmethod
    def agent_config_to_dict(config) -> Dict:
        """Convert AgentConfig to dict for core protocol"""
        return {
            "c2_url": getattr(config, 'c2_url', ''),
            "encryption_key": getattr(config, 'encryption_key', ''),
            "sleep_interval": getattr(config, 'sleep_interval', 60),
            "jitter": getattr(config, 'jitter', 0.2),
            "http_profile": getattr(config, 'http_profile', 'default')
        }

    @staticmethod
    def agent_info_to_core(info) -> AgentInfo:
        """Convert c2_agent_framework.AgentInfo to core.AgentInfo"""
        return AgentInfo(
            agent_id=getattr(info, 'agent_id', ''),
            hostname=getattr(info, 'hostname', ''),
            username=getattr(info, 'username', ''),
            os=getattr(info, 'os', ''),
            os_version=getattr(info, 'os_version', ''),
            arch=getattr(info, 'arch', ''),
            pid=getattr(info, 'pid', 0),
            process_name=getattr(info, 'process_name', ''),
            internal_ip=getattr(info, 'internal_ip', ''),
            external_ip=getattr(info, 'external_ip', ''),
            is_admin=getattr(info, 'is_admin', False),
            is_64bit=getattr(info, 'is_64bit', True)
        )

    @staticmethod
    def core_task_to_agent_format(task: Task) -> Dict:
        """Convert core.Task to format expected by agent"""
        return {
            "id": task.id,
            "type": task.task_type.value,
            "command": task.command,
            "args": task.args,
            "timeout": task.timeout
        }

    @staticmethod
    def agent_result_to_core(result_dict: Dict) -> TaskResult:
        """Convert agent task result to core.TaskResult"""
        return TaskResult(
            task_id=result_dict.get("task_id", ""),
            agent_id=result_dict.get("agent_id", ""),
            success=result_dict.get("success", False),
            output=result_dict.get("output", ""),
            error=result_dict.get("error", ""),
            exit_code=result_dict.get("exit_code", 0),
            execution_time=result_dict.get("execution_time", 0.0)
        )


###############################################################################
# EXPLOIT FRAMEWORK ADAPTER
###############################################################################

class ExploitFrameworkAdapter:
    """
    Adapter for exploit_framework.py module.
    """

    @staticmethod
    def session_to_core(session_dict: Dict) -> Session:
        """Convert exploit_framework.Session to core.Session"""
        platform_map = {
            "windows": Platform.WINDOWS,
            "linux": Platform.LINUX,
            "unix": Platform.UNIX,
            "multi": Platform.MULTI
        }

        return Session(
            id=session_dict.get("id", ""),
            session_type=session_dict.get("session_type", "shell"),
            target_host=session_dict.get("target_host", ""),
            target_port=session_dict.get("target_port", 0),
            local_host=session_dict.get("local_host", ""),
            local_port=session_dict.get("local_port", 0),
            platform=platform_map.get(session_dict.get("platform", ""), Platform.UNKNOWN),
            arch=session_dict.get("arch", ""),
            username=session_dict.get("username", ""),
            hostname=session_dict.get("hostname", ""),
            created_at=session_dict.get("created_at", ""),
            last_seen=session_dict.get("last_seen", ""),
            status=session_dict.get("status", "active"),
            exploit_used=session_dict.get("exploit_used", ""),
            payload_used=session_dict.get("payload_used", "")
        )


###############################################################################
# UNIFIED PIPELINE
###############################################################################

class ScanToExploitPipeline:
    """
    Unified pipeline: Scan -> Attack Surface -> CVE Match -> Exploit Selection

    Usage:
        pipeline = ScanToExploitPipeline()
        result = pipeline.process_scan(scanner_output)
        print(result['recommended_exploits'])
    """

    def __init__(self):
        self.state = get_state_store()
        self.event_bus = get_event_bus()

    def process_scan(self, scanner_output: Dict) -> Dict:
        """
        Full pipeline from scan output to exploit recommendations.

        Args:
            scanner_output: Raw output from deep_scanner

        Returns:
            Dict with host, cves, exploits, attack_vectors
        """
        # 1. Convert scan to core types
        scan_result = DeepScannerAdapter.scan_result_to_core(scanner_output)

        # 2. Store in state
        self.state.add_scan_result(scan_result)

        # 3. Analyze with attack planner
        from .attack_planner import AttackPlanner
        planner = AttackPlanner()
        analysis = planner.analyze_scan_result(scan_result)

        # 4. Emit events
        self.event_bus.emit(
            EventType.SCAN_COMPLETED,
            "pipeline",
            {"scan_id": scan_result.id, "host": scan_result.ip}
        )

        if analysis.get("cves"):
            self.event_bus.emit(
                EventType.CVE_MATCHED,
                "pipeline",
                {"host": scan_result.ip, "cve_count": len(analysis["cves"])}
            )

        return {
            "scan_result": scan_result.to_dict(),
            "host": analysis["host"],
            "cves": [c.to_dict() if hasattr(c, 'to_dict') else c for c in analysis.get("cves", [])],
            "exploits": [e.to_dict() for e in analysis.get("exploits", [])],
            "attack_vectors": analysis.get("attack_vectors", {}),
            "total_risk": analysis.get("total_risk", 0)
        }

    def process_multiple_scans(self, scanner_outputs: List[Dict]) -> Dict:
        """Process multiple scan results and generate attack plan"""
        hosts = []

        for output in scanner_outputs:
            scan_result = DeepScannerAdapter.scan_result_to_core(output)
            self.state.add_scan_result(scan_result)
            hosts.append(scan_result.to_host())

        # Generate attack plan
        from .attack_planner import AttackPlanner
        planner = AttackPlanner()
        plan = planner.generate_attack_plan(hosts)

        return plan
