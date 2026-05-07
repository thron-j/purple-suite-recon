#!/usr/bin/env python3
"""
Purple Suite Attack Executor
============================
Execution engine for attack planner recommendations.

Pipeline: CVE → Known Exploit → Job Creation → Exploit Execution → Session

Features:
- Automatic exploit selection from CVE matches
- Job queue management with priorities
- Exploit chaining
- Session management
- Rollback on failure
- Dry-run mode
"""

import logging
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, Future
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, auto
from queue import PriorityQueue
from typing import Dict, List, Optional, Any, Callable, Set, Tuple

from .types import (
    Host, Service, CVE, ExploitResult, Session, Credential,
    TaskStatus, RiskLevel
)
from .state import get_state_store, get_event_bus, EventType, Event
from .attack_planner import AttackPlanner, ExploitRecommendation, CVE_EXPLOIT_MAP
from .module_loader import (
    get_module_registry, get_module_loader,
    ModuleCategory, LoadedModule, BaseModule, ExploitModule
)

logger = logging.getLogger(__name__)


class ExecutionStatus(Enum):
    """Execution job status."""
    PENDING = auto()
    VALIDATING = auto()
    RUNNING = auto()
    SUCCESS = auto()
    FAILED = auto()
    SKIPPED = auto()
    CANCELLED = auto()


class ExecutionPriority(Enum):
    """Job priority levels."""
    CRITICAL = 1   # High-value target, high success rate
    HIGH = 2       # Good success rate
    NORMAL = 3     # Standard priority
    LOW = 4        # Low success rate
    BACKGROUND = 5 # Run when nothing else to do


@dataclass
class ExploitJob:
    """A single exploit execution job."""
    job_id: str
    target_host: str
    target_port: int
    target_service: str
    exploit_path: str  # e.g., "exploit/windows/smb/ms17_010"
    cve_id: Optional[str] = None
    priority: ExecutionPriority = ExecutionPriority.NORMAL
    options: Dict[str, Any] = field(default_factory=dict)

    # Execution state
    status: ExecutionStatus = ExecutionStatus.PENDING
    created_at: datetime = field(default_factory=datetime.now)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None

    # Results
    success: bool = False
    session_id: Optional[str] = None
    error_message: Optional[str] = None
    output: str = ""

    # Dependencies
    depends_on: List[str] = field(default_factory=list)
    required_session: Optional[str] = None  # Session needed to run this

    def __lt__(self, other):
        """For priority queue ordering."""
        return self.priority.value < other.priority.value


@dataclass
class ExploitChain:
    """A chain of exploits to execute in sequence."""
    chain_id: str
    name: str
    description: str
    jobs: List[ExploitJob] = field(default_factory=list)
    status: ExecutionStatus = ExecutionStatus.PENDING
    current_job_index: int = 0
    sessions_created: List[str] = field(default_factory=list)
    credentials_found: List[str] = field(default_factory=list)

    def add_job(self, job: ExploitJob):
        """Add a job to the chain."""
        if self.jobs:
            # New job depends on previous
            job.depends_on.append(self.jobs[-1].job_id)
        self.jobs.append(job)


@dataclass
class ExecutionResult:
    """Result of exploit execution."""
    job_id: str
    success: bool
    session_id: Optional[str] = None
    credentials: List[Credential] = field(default_factory=list)
    error: Optional[str] = None
    output: str = ""
    duration_seconds: float = 0.0
    host: Optional[str] = None
    exploit_path: Optional[str] = None


class ExploitExecutor:
    """
    Executes individual exploits with proper setup and teardown.
    """

    def __init__(self):
        self.registry = get_module_registry()
        self.state = get_state_store()
        self.event_bus = get_event_bus()
        self._active_modules: Dict[str, BaseModule] = {}

    def validate_job(self, job: ExploitJob) -> Tuple[bool, str]:
        """Validate that a job can be executed."""
        # Check exploit exists
        loaded = self.registry.get(job.exploit_path)
        if not loaded:
            return False, f"Exploit not found: {job.exploit_path}"

        # Check it's actually an exploit module
        if loaded.metadata.category != ModuleCategory.EXPLOIT:
            return False, f"Not an exploit module: {job.exploit_path}"

        # Check required options
        for opt in loaded.metadata.options:
            if opt.required and opt.name not in job.options:
                if opt.name == "RHOSTS" or opt.name == "RHOST":
                    continue  # Will be set from target_host
                if opt.name == "RPORT":
                    continue  # Will be set from target_port
                return False, f"Missing required option: {opt.name}"

        # Check session dependency
        if job.required_session:
            session = self.state.get_session(job.required_session)
            if not session or session.status != "active":
                return False, f"Required session not active: {job.required_session}"

        return True, "OK"

    def execute(self, job: ExploitJob, dry_run: bool = False) -> ExecutionResult:
        """Execute a single exploit job."""
        start_time = time.time()

        # Validate first
        valid, msg = self.validate_job(job)
        if not valid:
            return ExecutionResult(
                job_id=job.job_id,
                success=False,
                error=msg,
                host=job.target_host,
                exploit_path=job.exploit_path
            )

        # Get module
        loaded = self.registry.get(job.exploit_path)
        module = loaded.create_instance()

        # Configure module
        module.target = job.target_host
        module.set_option("RHOSTS", job.target_host)
        module.set_option("RHOST", job.target_host)
        module.set_option("RPORT", job.target_port)

        # Set additional options
        for name, value in job.options.items():
            module.set_option(name, value)

        # Store reference
        self._active_modules[job.job_id] = module

        # Emit start event
        self.event_bus.publish(Event(
            type=EventType.EXPLOIT_STARTED,
            source="executor",
            data={
                "job_id": job.job_id,
                "target": job.target_host,
                "exploit": job.exploit_path,
                "cve": job.cve_id
            }
        ))

        result = ExecutionResult(
            job_id=job.job_id,
            success=False,
            host=job.target_host,
            exploit_path=job.exploit_path
        )

        try:
            if dry_run:
                # Dry run - just check
                logger.info(f"[DRY RUN] Would execute {job.exploit_path} against {job.target_host}:{job.target_port}")
                check_result = module.check()
                result.success = False  # Dry run never "succeeds"
                result.output = f"Vulnerability check: {'VULNERABLE' if check_result else 'Not vulnerable'}"
                return result

            # Check if vulnerable first
            logger.info(f"Checking {job.target_host}:{job.target_port} for {job.exploit_path}")
            if not module.check():
                result.error = "Target does not appear vulnerable"
                return result

            # Execute exploit
            logger.info(f"Executing {job.exploit_path} against {job.target_host}:{job.target_port}")
            exploit_result = module.run()

            # Process result
            if isinstance(exploit_result, bool):
                result.success = exploit_result
            elif isinstance(exploit_result, dict):
                result.success = exploit_result.get("success", False)
                result.session_id = exploit_result.get("session_id")
                result.output = exploit_result.get("output", "")
            elif hasattr(module, 'session_created') and module.session_created:
                result.success = True
                result.session_id = getattr(module, 'session_id', None)

            # Handle session creation
            if result.success and result.session_id:
                self._register_session(job, result.session_id)

            # Emit result event
            event_type = EventType.EXPLOIT_SUCCESS if result.success else EventType.EXPLOIT_FAILED
            self.event_bus.publish(Event(
                type=event_type,
                source="executor",
                data={
                    "job_id": job.job_id,
                    "target": job.target_host,
                    "exploit": job.exploit_path,
                    "session_id": result.session_id,
                    "success": result.success
                }
            ))

        except Exception as e:
            logger.exception(f"Exploit execution failed: {e}")
            result.error = str(e)

            self.event_bus.publish(Event(
                type=EventType.EXPLOIT_FAILED,
                source="executor",
                data={
                    "job_id": job.job_id,
                    "target": job.target_host,
                    "exploit": job.exploit_path,
                    "error": str(e)
                }
            ))

        finally:
            # Cleanup
            try:
                module.cleanup()
            except Exception:
                pass
            del self._active_modules[job.job_id]
            result.duration_seconds = time.time() - start_time

        return result

    def _register_session(self, job: ExploitJob, session_id: str):
        """Register a new session in state store."""
        session = Session(
            session_id=session_id,
            host=job.target_host,
            port=job.target_port,
            protocol="tcp",
            session_type="shell",  # Could be meterpreter, etc.
            status="active",
            opened_at=datetime.now(),
            via_exploit=job.exploit_path
        )
        self.state.add_session(session)

        self.event_bus.publish(Event(
            type=EventType.SESSION_OPENED,
            source="executor",
            data={
                "session_id": session_id,
                "host": job.target_host,
                "exploit": job.exploit_path
            }
        ))

    def abort(self, job_id: str) -> bool:
        """Abort a running exploit."""
        if job_id in self._active_modules:
            module = self._active_modules[job_id]
            try:
                module.cleanup()
            except Exception:
                pass
            return True
        return False


class AttackExecutionEngine:
    """
    Main attack execution engine.
    Coordinates CVE matching, exploit selection, job creation, and execution.
    """

    def __init__(self, max_workers: int = 4):
        self.planner = AttackPlanner()
        self.executor = ExploitExecutor()
        self.state = get_state_store()
        self.event_bus = get_event_bus()
        self.registry = get_module_registry()

        # Job management
        self.job_queue: PriorityQueue = PriorityQueue()
        self.active_jobs: Dict[str, ExploitJob] = {}
        self.completed_jobs: Dict[str, ExploitJob] = {}
        self.job_results: Dict[str, ExecutionResult] = {}

        # Chain management
        self.chains: Dict[str, ExploitChain] = {}

        # Execution control
        self.max_workers = max_workers
        self._executor_pool: Optional[ThreadPoolExecutor] = None
        self._running = False
        self._futures: Dict[str, Future] = {}

        # Callbacks
        self._on_job_complete: List[Callable[[ExploitJob, ExecutionResult], None]] = []
        self._on_chain_complete: List[Callable[[ExploitChain], None]] = []

    def start(self):
        """Start the execution engine."""
        if self._running:
            return

        self._running = True
        self._executor_pool = ThreadPoolExecutor(max_workers=self.max_workers)
        threading.Thread(target=self._job_processor, daemon=True).start()
        logger.info("Attack execution engine started")

    def stop(self):
        """Stop the execution engine."""
        self._running = False
        if self._executor_pool:
            self._executor_pool.shutdown(wait=True)
        logger.info("Attack execution engine stopped")

    def _job_processor(self):
        """Background thread that processes the job queue."""
        while self._running:
            try:
                # Get next job (blocks for 1 second if empty)
                try:
                    priority, job = self.job_queue.get(timeout=1.0)
                except Exception:
                    continue

                # Check dependencies
                if not self._check_dependencies(job):
                    # Re-queue with lower priority
                    self.job_queue.put((priority + 1, job))
                    continue

                # Submit for execution
                future = self._executor_pool.submit(self._execute_job, job)
                self._futures[job.job_id] = future

            except Exception as e:
                logger.error(f"Job processor error: {e}")

    def _check_dependencies(self, job: ExploitJob) -> bool:
        """Check if job dependencies are satisfied."""
        for dep_id in job.depends_on:
            if dep_id not in self.completed_jobs:
                return False
            if not self.completed_jobs[dep_id].success:
                job.status = ExecutionStatus.SKIPPED
                job.error_message = f"Dependency {dep_id} failed"
                self.completed_jobs[job.job_id] = job
                return False

        if job.required_session:
            session = self.state.get_session(job.required_session)
            if not session or session.status != "active":
                return False

        return True

    def _execute_job(self, job: ExploitJob):
        """Execute a single job (runs in thread pool)."""
        job.status = ExecutionStatus.RUNNING
        job.started_at = datetime.now()
        self.active_jobs[job.job_id] = job

        try:
            result = self.executor.execute(job)

            job.success = result.success
            job.session_id = result.session_id
            job.error_message = result.error
            job.output = result.output
            job.status = ExecutionStatus.SUCCESS if result.success else ExecutionStatus.FAILED

        except Exception as e:
            job.status = ExecutionStatus.FAILED
            job.error_message = str(e)
            result = ExecutionResult(
                job_id=job.job_id,
                success=False,
                error=str(e),
                host=job.target_host,
                exploit_path=job.exploit_path
            )

        finally:
            job.completed_at = datetime.now()
            del self.active_jobs[job.job_id]
            self.completed_jobs[job.job_id] = job
            self.job_results[job.job_id] = result

            # Notify callbacks
            for callback in self._on_job_complete:
                try:
                    callback(job, result)
                except Exception:
                    pass

            # Check if part of chain
            self._process_chain_job_completion(job)

    def _process_chain_job_completion(self, job: ExploitJob):
        """Process chain when a job completes."""
        for chain in self.chains.values():
            if any(j.job_id == job.job_id for j in chain.jobs):
                if job.success and job.session_id:
                    chain.sessions_created.append(job.session_id)

                # Find next job in chain
                for i, chain_job in enumerate(chain.jobs):
                    if chain_job.job_id == job.job_id:
                        if job.success and i + 1 < len(chain.jobs):
                            # Queue next job
                            next_job = chain.jobs[i + 1]
                            if job.session_id:
                                next_job.required_session = job.session_id
                            self.queue_job(next_job)
                        elif i + 1 >= len(chain.jobs):
                            # Chain complete
                            chain.status = ExecutionStatus.SUCCESS if all(
                                j.success for j in chain.jobs if j.status != ExecutionStatus.PENDING
                            ) else ExecutionStatus.FAILED
                            for callback in self._on_chain_complete:
                                try:
                                    callback(chain)
                                except Exception:
                                    pass
                        break

    # === Public API ===

    def create_job_from_recommendation(self,
                                       rec: ExploitRecommendation,
                                       target_host: str,
                                       target_port: int) -> Optional[ExploitJob]:
        """Create an exploit job from a planner recommendation."""
        # Map CVE to exploit module
        exploit_path = self._find_exploit_for_recommendation(rec)
        if not exploit_path:
            logger.warning(f"No exploit module found for {rec.cve_id}")
            return None

        # Determine priority based on confidence and risk
        if rec.confidence > 0.8 and rec.risk_level == RiskLevel.CRITICAL:
            priority = ExecutionPriority.CRITICAL
        elif rec.confidence > 0.6:
            priority = ExecutionPriority.HIGH
        elif rec.confidence > 0.4:
            priority = ExecutionPriority.NORMAL
        else:
            priority = ExecutionPriority.LOW

        job = ExploitJob(
            job_id=str(uuid.uuid4())[:8],
            target_host=target_host,
            target_port=target_port,
            target_service=rec.service_name,
            exploit_path=exploit_path,
            cve_id=rec.cve_id,
            priority=priority,
            options=rec.exploit_options or {}
        )

        return job

    def _find_exploit_for_recommendation(self, rec: ExploitRecommendation) -> Optional[str]:
        """Find exploit module for a recommendation."""
        # First check registry for CVE-indexed exploits
        if rec.cve_id:
            modules = self.registry.get_for_cve(rec.cve_id)
            if modules:
                # Return highest ranked
                return modules[0].metadata.full_path

        # Check planner's CVE map
        if rec.cve_id and rec.cve_id in CVE_EXPLOIT_MAP:
            mapped = CVE_EXPLOIT_MAP[rec.cve_id]
            # Convert to module path format
            if "/" not in mapped:
                # Search for it
                results = self.registry.search(keyword=mapped, category=ModuleCategory.EXPLOIT)
                if results:
                    return results[0].metadata.full_path
            else:
                return mapped

        # Use exploit_module from recommendation
        if rec.exploit_module:
            if "/" in rec.exploit_module:
                return rec.exploit_module
            results = self.registry.search(keyword=rec.exploit_module, category=ModuleCategory.EXPLOIT)
            if results:
                return results[0].metadata.full_path

        return None

    def auto_exploit_from_cves(self,
                              host: Host,
                              cves: List[CVE],
                              dry_run: bool = False) -> List[ExploitJob]:
        """
        Automatically create and queue exploit jobs from CVE matches.

        This is the main entry point for: CVE → Exploit → Job → Execution
        """
        jobs = []

        for cve in cves:
            # Get recommendations from planner
            for service in host.services:
                recommendations = self.planner.recommend_exploits_for_service(
                    service.name,
                    service.version,
                    cve_list=[cve]
                )

                for rec in recommendations:
                    job = self.create_job_from_recommendation(
                        rec,
                        host.ip,
                        service.port
                    )
                    if job:
                        jobs.append(job)
                        if not dry_run:
                            self.queue_job(job)

        return jobs

    def queue_job(self, job: ExploitJob) -> str:
        """Add a job to the execution queue."""
        self.job_queue.put((job.priority.value, job))
        logger.info(f"Queued job {job.job_id}: {job.exploit_path} -> {job.target_host}")
        return job.job_id

    def execute_now(self, job: ExploitJob, dry_run: bool = False) -> ExecutionResult:
        """Execute a job immediately (blocking)."""
        return self.executor.execute(job, dry_run=dry_run)

    def create_chain(self, name: str, description: str = "") -> ExploitChain:
        """Create a new exploit chain."""
        chain = ExploitChain(
            chain_id=str(uuid.uuid4())[:8],
            name=name,
            description=description
        )
        self.chains[chain.chain_id] = chain
        return chain

    def execute_chain(self, chain: ExploitChain) -> str:
        """Execute an exploit chain."""
        if not chain.jobs:
            raise ValueError("Chain has no jobs")

        chain.status = ExecutionStatus.RUNNING

        # Queue first job
        first_job = chain.jobs[0]
        self.queue_job(first_job)

        return chain.chain_id

    def build_chain_from_path(self,
                              path: List[str],
                              hosts: Dict[str, Host]) -> ExploitChain:
        """
        Build an exploit chain from an attack path.

        Args:
            path: List of host IPs in order
            hosts: Dict mapping IP to Host object
        """
        chain = self.create_chain(
            name=f"Path: {' -> '.join(path)}",
            description=f"Auto-generated chain for {len(path)}-hop attack"
        )

        for i, host_ip in enumerate(path):
            host = hosts.get(host_ip)
            if not host:
                continue

            # Get CVEs for host
            cves = []
            for service in host.services:
                if service.cves:
                    cves.extend(service.cves)

            if not cves:
                continue

            # Get best recommendation
            recommendations = self.planner.analyze_host(host)
            if recommendations:
                best = recommendations[0]
                job = self.create_job_from_recommendation(
                    best,
                    host_ip,
                    best.service_port or 445
                )
                if job:
                    chain.add_job(job)

        return chain

    def scan_and_exploit(self,
                        target: str,
                        scanner_func: Callable[[str], Host],
                        dry_run: bool = False) -> Dict[str, Any]:
        """
        Full pipeline: Scan → Analyze → Queue Exploits

        Args:
            target: IP or hostname
            scanner_func: Function that scans and returns Host
            dry_run: If True, only check vulnerability
        """
        # Scan
        host = scanner_func(target)

        # Analyze with planner
        recommendations = self.planner.analyze_host(host)

        # Create jobs
        jobs = []
        for rec in recommendations:
            job = self.create_job_from_recommendation(
                rec,
                host.ip,
                rec.service_port or 445
            )
            if job:
                jobs.append(job)
                if not dry_run:
                    self.queue_job(job)

        return {
            "host": host.ip,
            "services": len(host.services),
            "recommendations": len(recommendations),
            "jobs_created": len(jobs),
            "dry_run": dry_run
        }

    def get_job_status(self, job_id: str) -> Optional[ExploitJob]:
        """Get status of a job."""
        if job_id in self.active_jobs:
            return self.active_jobs[job_id]
        if job_id in self.completed_jobs:
            return self.completed_jobs[job_id]
        return None

    def get_result(self, job_id: str) -> Optional[ExecutionResult]:
        """Get result of a completed job."""
        return self.job_results.get(job_id)

    def cancel_job(self, job_id: str) -> bool:
        """Cancel a job."""
        if job_id in self.active_jobs:
            self.executor.abort(job_id)
            job = self.active_jobs.pop(job_id)
            job.status = ExecutionStatus.CANCELLED
            self.completed_jobs[job_id] = job
            return True
        return False

    def on_job_complete(self, callback: Callable[[ExploitJob, ExecutionResult], None]):
        """Register callback for job completion."""
        self._on_job_complete.append(callback)

    def on_chain_complete(self, callback: Callable[[ExploitChain], None]):
        """Register callback for chain completion."""
        self._on_chain_complete.append(callback)

    def stats(self) -> Dict[str, Any]:
        """Get execution statistics."""
        completed = list(self.completed_jobs.values())
        successful = [j for j in completed if j.success]

        return {
            "queued": self.job_queue.qsize(),
            "active": len(self.active_jobs),
            "completed": len(completed),
            "successful": len(successful),
            "failed": len(completed) - len(successful),
            "success_rate": len(successful) / len(completed) if completed else 0,
            "chains": len(self.chains),
            "sessions_created": sum(
                1 for j in completed if j.session_id
            )
        }


# Singleton instance
_engine: Optional[AttackExecutionEngine] = None


def get_attack_engine() -> AttackExecutionEngine:
    """Get the global attack execution engine."""
    global _engine
    if _engine is None:
        _engine = AttackExecutionEngine()
    return _engine


def reset_attack_engine():
    """Reset the attack engine (for testing)."""
    global _engine
    if _engine:
        _engine.stop()
    _engine = None
