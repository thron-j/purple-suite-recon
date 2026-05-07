#!/usr/bin/env python3
"""
orchestrator.py - Unified Module Orchestrator
==============================================
Central controller that:
- Schedules and runs modules
- Manages queues (recon, exploit, tasks)
- Wires modules to StateStore
- Handles event-driven triggers
- Coordinates the full attack lifecycle
"""

import threading
import queue
import time
from datetime import datetime
from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass, field
from enum import Enum
from concurrent.futures import ThreadPoolExecutor, Future

from .types import (
    Host, Service, ScanResult, TargetProfile, Agent, Task, TaskResult,
    Session, Credential, CVE, AgentStatus, TaskStatus, Platform
)
from .state import get_state_store, get_event_bus, EventType, StateStore, EventBus
from .attack_graph import AttackGraph, AttackPathResult, build_attack_graph
from .attack_planner import AttackPlanner, ExploitRecommendation
from .stealth_integration import get_stealth_engine, StealthConfig, STEALTH_PROFILES


###############################################################################
# MODULE WRAPPER TYPES
###############################################################################

class ModuleType(Enum):
    """Types of modules"""
    RECON = "recon"
    EXPLOIT = "exploit"
    POST = "post"
    C2 = "c2"
    AUXILIARY = "auxiliary"


class ModuleStatus(Enum):
    """Module execution status"""
    IDLE = "idle"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class ModuleJob:
    """A job to be executed"""
    id: str
    module_name: str
    module_type: ModuleType
    target: str = ""
    options: Dict = field(default_factory=dict)
    priority: int = 5  # 1-10, lower = higher
    status: ModuleStatus = ModuleStatus.QUEUED
    result: Any = None
    error: str = ""
    created_at: str = ""
    started_at: str = ""
    completed_at: str = ""

    def __post_init__(self):
        if not self.created_at:
            self.created_at = datetime.now().isoformat()


###############################################################################
# MODULE HOOKS - Wire modules to StateStore
###############################################################################

class ModuleHooks:
    """
    Hooks that modules call to write back to StateStore.
    This is the glue that connects isolated modules to unified state.
    """

    def __init__(self, state: StateStore, event_bus: EventBus):
        self.state = state
        self.event_bus = event_bus

    # -------------------------------------------------------------------------
    # SCANNER HOOKS
    # -------------------------------------------------------------------------

    def on_scan_started(self, target: str, scanner: str = "deep_scanner"):
        """Called when a scan starts"""
        self.event_bus.emit(EventType.SCAN_STARTED, scanner, {"target": target})

    def on_scan_completed(self, scan_result: Dict, scanner: str = "deep_scanner"):
        """
        Called when scan completes.
        Converts result and stores in state.
        """
        from .adapters import DeepScannerAdapter

        # Convert to core types
        core_result = DeepScannerAdapter.scan_result_to_core(scan_result)

        # Store in state
        self.state.add_scan_result(core_result)

        # Also add host
        if core_result.host:
            self.state.add_host(core_result.host)

        self.event_bus.emit(
            EventType.SCAN_COMPLETED,
            scanner,
            {"scan_id": core_result.id, "host": core_result.ip}
        )

        return core_result

    def on_host_discovered(self, host_data: Dict, source: str = "scanner"):
        """Called when a new host is discovered"""
        host = Host(
            ip=host_data.get("ip", ""),
            hostname=host_data.get("hostname", ""),
            os=host_data.get("os", "Unknown")
        )
        self.state.add_host(host)

    def on_service_discovered(self, host_ip: str, service_data: Dict):
        """Called when a service is discovered"""
        host = self.state.get_host(host_ip)
        if host:
            service = Service(
                port=service_data.get("port", 0),
                service_name=service_data.get("service", "unknown"),
                version=service_data.get("version", ""),
                banner=service_data.get("banner", "")
            )
            host.services.append(service)
            host.calculate_risk()

            self.event_bus.emit(
                EventType.SERVICE_DISCOVERED,
                "scanner",
                {"host": host_ip, "port": service.port, "service": service.service_name}
            )

    # -------------------------------------------------------------------------
    # RECON HOOKS
    # -------------------------------------------------------------------------

    def on_subdomain_found(self, domain: str, subdomain: str):
        """Called when subdomain is discovered"""
        target = self.state.get_or_create_target(domain=domain)
        if subdomain not in target.subdomains:
            target.subdomains.append(subdomain)
            target.last_updated = datetime.now().isoformat()

    def on_subdomain_takeover_candidate(self, domain: str, subdomain: str, details: Dict):
        """Called when potential subdomain takeover is found"""
        target = self.state.get_or_create_target(domain=domain)
        target.subdomain_takeover_candidates.append({
            "subdomain": subdomain,
            **details
        })

    def on_api_discovered(self, domain: str, api_info: Dict):
        """Called when API endpoint is discovered"""
        target = self.state.get_or_create_target(domain=domain)
        target.apis.append(api_info)

        if api_info.get("type") == "graphql":
            target.graphql_endpoints.append(api_info.get("endpoint", ""))
        elif api_info.get("type") == "openapi":
            target.openapi_specs.append(api_info.get("spec_url", ""))

    def on_js_secret_found(self, domain: str, secret: Dict):
        """Called when secret is found in JavaScript"""
        target = self.state.get_or_create_target(domain=domain)
        target.js_secrets.append(secret)

    def on_js_endpoint_found(self, domain: str, endpoint: str):
        """Called when endpoint is found in JavaScript"""
        target = self.state.get_or_create_target(domain=domain)
        if endpoint not in target.js_endpoints:
            target.js_endpoints.append(endpoint)

    def on_ssl_issue_found(self, domain: str, issue: Dict):
        """Called when SSL/TLS issue is found"""
        target = self.state.get_or_create_target(domain=domain)
        target.ssl_issues.append(issue)

    def on_waf_detected(self, domain: str, waf_type: str):
        """Called when WAF is detected"""
        target = self.state.get_or_create_target(domain=domain)
        target.waf_detected = True
        target.waf_type = waf_type

    def on_rate_limit_detected(self, domain: str, info: Dict):
        """Called when rate limiting is detected"""
        target = self.state.get_or_create_target(domain=domain)
        target.rate_limit_info = info

    # -------------------------------------------------------------------------
    # CVE / VULNERABILITY HOOKS
    # -------------------------------------------------------------------------

    def on_cve_matched(self, host_ip: str, service_port: int, cves: List[Dict]):
        """Called when CVEs are matched to a service"""
        host = self.state.get_host(host_ip)
        if host:
            service = host.get_service(service_port)
            if service:
                for cve_data in cves:
                    if cve_data["cve_id"] not in service.cves:
                        service.cves.append(cve_data["cve_id"])
                        service.exploitable = True

                self.event_bus.emit(
                    EventType.CVE_MATCHED,
                    "cve_intel",
                    {"host": host_ip, "port": service_port, "cves": [c["cve_id"] for c in cves]}
                )

    # -------------------------------------------------------------------------
    # EXPLOIT HOOKS
    # -------------------------------------------------------------------------

    def on_exploit_started(self, target: str, exploit_id: str, options: Dict):
        """Called when exploit execution starts"""
        self.event_bus.emit(
            EventType.EXPLOIT_STARTED,
            "exploit_framework",
            {"target": target, "exploit": exploit_id, "options": options}
        )

    def on_exploit_success(self, target: str, exploit_id: str, session_info: Dict):
        """Called when exploit succeeds"""
        # Create session
        session = Session(
            id=session_info.get("id", f"S-{int(time.time())}"),
            session_type=session_info.get("type", "shell"),
            target_host=target.split(":")[0],
            target_port=int(target.split(":")[1]) if ":" in target else 0,
            local_host=session_info.get("local_host", ""),
            local_port=session_info.get("local_port", 0),
            username=session_info.get("username", ""),
            hostname=session_info.get("hostname", ""),
            created_at=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            exploit_used=exploit_id
        )

        self.state.add_session(session)

        self.event_bus.emit(
            EventType.EXPLOIT_SUCCESS,
            "exploit_framework",
            {"target": target, "exploit": exploit_id, "session_id": session.id}
        )

    def on_exploit_failed(self, target: str, exploit_id: str, error: str):
        """Called when exploit fails"""
        self.event_bus.emit(
            EventType.EXPLOIT_FAILED,
            "exploit_framework",
            {"target": target, "exploit": exploit_id, "error": error}
        )

    # -------------------------------------------------------------------------
    # C2 / AGENT HOOKS
    # -------------------------------------------------------------------------

    def on_agent_registered(self, agent_info: Dict):
        """Called when agent registers with C2"""
        from .types import AgentInfo

        info = AgentInfo(
            agent_id=agent_info.get("agent_id", ""),
            hostname=agent_info.get("hostname", ""),
            username=agent_info.get("username", ""),
            os=agent_info.get("os", ""),
            arch=agent_info.get("arch", ""),
            internal_ip=agent_info.get("internal_ip", ""),
            is_admin=agent_info.get("is_admin", False)
        )

        agent = Agent(
            id=info.agent_id,
            name=agent_info.get("name", info.hostname),
            info=info,
            status=AgentStatus.ACTIVE,
            checkin_time=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat()
        )

        self.state.register_agent(agent)

    def on_agent_checkin(self, agent_id: str):
        """Called when agent checks in"""
        self.state.update_agent_checkin(agent_id)

    def on_agent_lost(self, agent_id: str):
        """Called when agent is considered lost"""
        self.state.update_agent_status(agent_id, AgentStatus.LOST)

    def on_task_created(self, task_data: Dict):
        """Called when task is created"""
        task = Task(
            id=task_data.get("id", ""),
            agent_id=task_data.get("agent_id", ""),
            command=task_data.get("command", ""),
            status=TaskStatus.QUEUED
        )
        self.state.add_task(task)

    def on_task_result(self, result_data: Dict):
        """Called when task result is received"""
        task_id = result_data.get("task_id", "")

        # Update task status
        success = result_data.get("success", False)
        self.state.update_task_status(
            task_id,
            TaskStatus.COMPLETED if success else TaskStatus.FAILED
        )

    # -------------------------------------------------------------------------
    # CREDENTIAL HOOKS
    # -------------------------------------------------------------------------

    def on_credential_found(self, cred_data: Dict):
        """Called when credential is captured"""
        cred = Credential(
            username=cred_data.get("username", ""),
            password=cred_data.get("password", ""),
            password_hash=cred_data.get("hash", ""),
            domain=cred_data.get("domain", ""),
            host=cred_data.get("host", ""),
            source=cred_data.get("source", "unknown"),
            credential_type=cred_data.get("type", "plaintext")
        )
        self.state.add_credential(cred)


###############################################################################
# ORCHESTRATOR
###############################################################################

class Orchestrator:
    """
    Central controller for the Purple Suite.

    Manages:
    - Module scheduling and execution
    - Event-driven automation
    - Attack lifecycle coordination
    - State synchronization
    """

    def __init__(self, stealth_profile: str = "normal", max_workers: int = 10):
        self.state = get_state_store()
        self.event_bus = get_event_bus()
        self.hooks = ModuleHooks(self.state, self.event_bus)

        # Stealth configuration
        self.stealth_profile = stealth_profile
        self.stealth_engine = get_stealth_engine(stealth_profile)

        # Job queues by priority
        self.recon_queue: queue.PriorityQueue = queue.PriorityQueue()
        self.exploit_queue: queue.PriorityQueue = queue.PriorityQueue()
        self.post_queue: queue.PriorityQueue = queue.PriorityQueue()

        # Active jobs
        self.jobs: Dict[str, ModuleJob] = {}
        self.job_counter = 0

        # Thread pool
        self.executor = ThreadPoolExecutor(max_workers=max_workers)
        self.futures: Dict[str, Future] = {}

        # Control
        self.running = False
        self._lock = threading.Lock()

        # Attack planning
        self.attack_planner = AttackPlanner()
        self.attack_graph: Optional[AttackGraph] = None

        # Module registry
        self.modules: Dict[str, Callable] = {}

        # Set up event handlers
        self._setup_event_handlers()

    def _setup_event_handlers(self):
        """Set up event-driven automation"""
        # When scan completes, auto-analyze for CVEs
        self.event_bus.subscribe(EventType.SCAN_COMPLETED, self._on_scan_completed)

        # When CVE matched, queue exploit recommendation
        self.event_bus.subscribe(EventType.CVE_MATCHED, self._on_cve_matched)

        # When exploit succeeds, queue post-exploitation
        self.event_bus.subscribe(EventType.EXPLOIT_SUCCESS, self._on_exploit_success)

        # When agent registers, add to state
        self.event_bus.subscribe(EventType.AGENT_REGISTERED, self._on_agent_registered)

    def _on_scan_completed(self, event):
        """Handle scan completion - trigger CVE analysis"""
        scan_id = event.data.get("scan_id")
        host_ip = event.data.get("host")

        if host_ip:
            host = self.state.get_host(host_ip)
            if host:
                # Analyze for exploits
                analysis = self.attack_planner.analyze_host(host)

                # Update CVEs on services
                for cve in analysis.get("cves", []):
                    self.event_bus.emit(
                        EventType.CVE_MATCHED,
                        "orchestrator",
                        {"host": host_ip, "cve": cve.cve_id}
                    )

    def _on_cve_matched(self, event):
        """Handle CVE match - recommend exploits"""
        host_ip = event.data.get("host")
        # Could auto-queue exploits here if configured

    def _on_exploit_success(self, event):
        """Handle exploit success - queue post-exploitation"""
        session_id = event.data.get("session_id")
        target = event.data.get("target")

        # Could auto-queue post modules here

    def _on_agent_registered(self, event):
        """Handle agent registration"""
        agent_data = event.data.get("agent", {})
        # Agent already added by hooks

    # -------------------------------------------------------------------------
    # MODULE REGISTRATION
    # -------------------------------------------------------------------------

    def register_module(self, name: str, module_func: Callable, module_type: ModuleType):
        """Register a module function"""
        self.modules[name] = {
            "func": module_func,
            "type": module_type
        }

    def register_scanner(self, name: str, scan_func: Callable):
        """Register a scanner module"""
        def wrapped_scanner(target: str, options: Dict = None):
            self.hooks.on_scan_started(target, name)
            result = scan_func(target, **(options or {}))
            if result:
                return self.hooks.on_scan_completed(result, name)
            return None

        self.modules[name] = {
            "func": wrapped_scanner,
            "type": ModuleType.RECON
        }

    # -------------------------------------------------------------------------
    # JOB MANAGEMENT
    # -------------------------------------------------------------------------

    def create_job(
        self,
        module_name: str,
        target: str = "",
        options: Dict = None,
        priority: int = 5
    ) -> str:
        """Create a new job"""
        with self._lock:
            self.job_counter += 1
            job_id = f"JOB-{self.job_counter:05d}"

        module_info = self.modules.get(module_name, {})
        module_type = module_info.get("type", ModuleType.AUXILIARY)

        job = ModuleJob(
            id=job_id,
            module_name=module_name,
            module_type=module_type,
            target=target,
            options=options or {},
            priority=priority
        )

        self.jobs[job_id] = job

        # Queue based on type
        if module_type == ModuleType.RECON:
            self.recon_queue.put((priority, job_id))
        elif module_type == ModuleType.EXPLOIT:
            self.exploit_queue.put((priority, job_id))
        elif module_type == ModuleType.POST:
            self.post_queue.put((priority, job_id))

        return job_id

    def execute_job(self, job_id: str) -> Any:
        """Execute a job"""
        job = self.jobs.get(job_id)
        if not job:
            return None

        job.status = ModuleStatus.RUNNING
        job.started_at = datetime.now().isoformat()

        module_info = self.modules.get(job.module_name)
        if not module_info:
            job.status = ModuleStatus.FAILED
            job.error = f"Module not found: {job.module_name}"
            return None

        try:
            # Apply stealth delay
            self.stealth_engine.wait()

            # Execute module
            result = module_info["func"](job.target, job.options)

            job.status = ModuleStatus.COMPLETED
            job.result = result
            job.completed_at = datetime.now().isoformat()

            return result

        except Exception as e:
            job.status = ModuleStatus.FAILED
            job.error = str(e)
            job.completed_at = datetime.now().isoformat()
            return None

    def submit_job(self, job_id: str) -> Future:
        """Submit job for async execution"""
        future = self.executor.submit(self.execute_job, job_id)
        self.futures[job_id] = future
        return future

    # -------------------------------------------------------------------------
    # QUEUE PROCESSING
    # -------------------------------------------------------------------------

    def process_recon_queue(self, max_jobs: int = None):
        """Process pending recon jobs"""
        processed = 0
        while not self.recon_queue.empty():
            if max_jobs and processed >= max_jobs:
                break

            _, job_id = self.recon_queue.get()
            self.submit_job(job_id)
            processed += 1

        return processed

    def process_exploit_queue(self, max_jobs: int = None):
        """Process pending exploit jobs"""
        processed = 0
        while not self.exploit_queue.empty():
            if max_jobs and processed >= max_jobs:
                break

            _, job_id = self.exploit_queue.get()
            self.submit_job(job_id)
            processed += 1

        return processed

    # -------------------------------------------------------------------------
    # HIGH-LEVEL OPERATIONS
    # -------------------------------------------------------------------------

    def scan_target(self, target: str, scanner: str = "deep_scanner", options: Dict = None) -> str:
        """Queue a scan job"""
        return self.create_job(scanner, target, options, priority=3)

    def scan_and_analyze(self, target: str, scanner: str = "deep_scanner") -> Dict:
        """Scan target and analyze attack surface"""
        # Create and execute scan job
        job_id = self.scan_target(target, scanner)
        future = self.submit_job(job_id)
        scan_result = future.result(timeout=300)

        if not scan_result:
            return {"error": "Scan failed"}

        # Get host from state
        host = self.state.get_host(scan_result.ip)
        if not host:
            return {"error": "Host not found in state"}

        # Analyze
        analysis = self.attack_planner.analyze_host(host)

        return {
            "scan": scan_result.to_dict() if hasattr(scan_result, 'to_dict') else scan_result,
            "analysis": analysis
        }

    def build_attack_graph_from_state(self) -> AttackGraph:
        """Build attack graph from current state"""
        hosts = self.state.list_hosts()
        credentials = self.state.list_credentials()

        self.attack_graph = build_attack_graph(hosts, credentials)
        return self.attack_graph

    def find_attack_paths(self, target_ip: str, target_privilege: str = "SYSTEM") -> List[AttackPathResult]:
        """Find attack paths to a target"""
        if not self.attack_graph:
            self.build_attack_graph_from_state()

        target_node = f"priv:{target_ip}:{target_privilege}"
        return self.attack_graph.find_all_paths_to_target(target_node)

    def auto_exploit_host(self, host_ip: str, dry_run: bool = True) -> List[Dict]:
        """Automatically attempt exploitation of a host"""
        host = self.state.get_host(host_ip)
        if not host:
            return [{"error": f"Host {host_ip} not found"}]

        return self.attack_planner.auto_exploit(host, dry_run=dry_run)

    # -------------------------------------------------------------------------
    # STATUS AND REPORTING
    # -------------------------------------------------------------------------

    def get_status(self) -> Dict[str, Any]:
        """Get orchestrator status"""
        return {
            "running": self.running,
            "stealth_profile": self.stealth_profile,
            "queues": {
                "recon": self.recon_queue.qsize(),
                "exploit": self.exploit_queue.qsize(),
                "post": self.post_queue.qsize()
            },
            "jobs": {
                "total": len(self.jobs),
                "running": len([j for j in self.jobs.values() if j.status == ModuleStatus.RUNNING]),
                "completed": len([j for j in self.jobs.values() if j.status == ModuleStatus.COMPLETED]),
                "failed": len([j for j in self.jobs.values() if j.status == ModuleStatus.FAILED])
            },
            "state": self.state.get_stats(),
            "modules_registered": list(self.modules.keys())
        }

    def get_job_status(self, job_id: str) -> Optional[Dict]:
        """Get status of a specific job"""
        job = self.jobs.get(job_id)
        if job:
            return {
                "id": job.id,
                "module": job.module_name,
                "target": job.target,
                "status": job.status.value,
                "error": job.error,
                "created_at": job.created_at,
                "started_at": job.started_at,
                "completed_at": job.completed_at
            }
        return None

    def shutdown(self):
        """Shutdown the orchestrator"""
        self.running = False
        self.executor.shutdown(wait=True)


###############################################################################
# GLOBAL ORCHESTRATOR
###############################################################################

_orchestrator: Optional[Orchestrator] = None


def get_orchestrator(stealth_profile: str = "normal") -> Orchestrator:
    """Get the global orchestrator instance"""
    global _orchestrator
    if _orchestrator is None:
        _orchestrator = Orchestrator(stealth_profile=stealth_profile)
    return _orchestrator


def reset_orchestrator():
    """Reset the global orchestrator"""
    global _orchestrator
    if _orchestrator:
        _orchestrator.shutdown()
    _orchestrator = None
