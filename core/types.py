#!/usr/bin/env python3
"""
types.py - Unified Canonical Types for Purple Suite
====================================================
Single source of truth for all data structures across modules.
All modules should import from here instead of defining their own.
"""

import uuid
import secrets
from datetime import datetime
from typing import Dict, List, Set, Optional, Any, Callable
from dataclasses import dataclass, field, asdict
from enum import Enum, auto


###############################################################################
# ENUMS - Shared across all modules
###############################################################################

class ServiceState(Enum):
    """Port/service state"""
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    UNKNOWN = "unknown"


class RiskLevel(Enum):
    """Risk severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def score(self) -> int:
        return {"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}[self.value]


class Platform(Enum):
    """Target platforms"""
    WINDOWS = "windows"
    LINUX = "linux"
    MACOS = "macos"
    UNIX = "unix"
    MULTI = "multi"
    NETWORK = "network"
    UNKNOWN = "unknown"


class AgentStatus(Enum):
    """Agent/implant status"""
    INITIALIZING = "initializing"
    ACTIVE = "active"
    SLEEPING = "sleeping"
    TASKED = "tasked"
    EXECUTING = "executing"
    LOST = "lost"
    DEAD = "dead"


class TaskStatus(Enum):
    """Task execution status"""
    PENDING = "pending"
    QUEUED = "queued"
    SENT = "sent"
    EXECUTING = "executing"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


class TaskType(Enum):
    """Task types for agents"""
    SHELL = "shell"
    EXECUTE = "execute"
    DOWNLOAD = "download"
    UPLOAD = "upload"
    INJECT = "inject"
    PIVOT = "pivot"
    KEYLOG = "keylog"
    SCREENSHOT = "screenshot"
    PERSIST = "persist"
    MIGRATE = "migrate"
    EXIT = "exit"
    SLEEP = "sleep"
    SOCKS = "socks"
    PORTSCAN = "portscan"
    CREDS = "creds"


class CommProtocol(Enum):
    """Communication protocols"""
    HTTPS = "https"
    HTTP = "http"
    DNS = "dns"
    SMB = "smb"
    ICMP = "icmp"
    WEBSOCKET = "websocket"
    TCP = "tcp"
    UDP = "udp"


###############################################################################
# CORE SERVICE / HOST TYPES - Used by scanner, attack_surface, cve_intel
###############################################################################

@dataclass
class Service:
    """
    Canonical service representation.
    Used by: deep_scanner, attack_surface, exploit_framework
    """
    port: int
    protocol: str = "tcp"  # tcp, udp
    service_name: str = "unknown"
    version: str = ""
    banner: str = ""
    state: ServiceState = ServiceState.OPEN

    # Risk assessment
    risk_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.INFO

    # Vulnerability info
    cves: List[str] = field(default_factory=list)
    attack_vectors: List[str] = field(default_factory=list)
    exploitable: bool = False

    # Additional metadata
    product: str = ""
    extra_info: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict:
        d = asdict(self)
        d['state'] = self.state.value
        d['risk_level'] = self.risk_level.value
        return d

    @classmethod
    def from_dict(cls, data: Dict) -> 'Service':
        if 'state' in data and isinstance(data['state'], str):
            data['state'] = ServiceState(data['state'])
        if 'risk_level' in data and isinstance(data['risk_level'], str):
            data['risk_level'] = RiskLevel(data['risk_level'])
        return cls(**data)


@dataclass
class Host:
    """
    Canonical host representation.
    Used by: deep_scanner, attack_surface, network_mapper
    """
    ip: str
    hostname: str = ""
    mac: str = ""

    # OS fingerprint
    os: str = "Unknown"
    os_version: str = ""
    os_confidence: int = 0
    platform: Platform = Platform.UNKNOWN

    # Services
    services: List[Service] = field(default_factory=list)

    # Risk metrics
    total_risk: float = 0.0
    attack_surface_score: float = 0.0
    pivot_potential: float = 0.0
    privesc_potential: float = 0.0

    # Domain info
    domain: str = ""
    domain_joined: bool = False

    # Admin indicators
    admin_shares: bool = False
    is_dc: bool = False

    # Credentials found on this host
    credentials: List[str] = field(default_factory=list)

    # Scan metadata
    last_scanned: str = ""
    scan_id: str = ""

    def to_dict(self) -> Dict:
        d = asdict(self)
        d['platform'] = self.platform.value
        d['services'] = [s.to_dict() if isinstance(s, Service) else s for s in self.services]
        return d

    def get_service(self, port: int) -> Optional[Service]:
        """Get service by port"""
        for svc in self.services:
            if svc.port == port:
                return svc
        return None

    def get_exploitable_services(self) -> List[Service]:
        """Get all exploitable services"""
        return [s for s in self.services if s.exploitable]

    def calculate_risk(self):
        """Recalculate risk scores"""
        if not self.services:
            return

        self.total_risk = sum(s.risk_score for s in self.services)
        self.attack_surface_score = min(100, (len(self.services) * 5) + (self.total_risk * 2))

        pivot_services = {'smb', 'rdp', 'winrm', 'ssh', 'vnc'}
        privesc_services = {'smb', 'mssql', 'mysql', 'winrm', 'ldap'}

        pivot_score = sum(s.risk_score for s in self.services if s.service_name.lower() in pivot_services)
        privesc_score = sum(s.risk_score for s in self.services if s.service_name.lower() in privesc_services)

        self.pivot_potential = min(10, pivot_score / 3)
        self.privesc_potential = min(10, privesc_score / 2)


###############################################################################
# CVE TYPES - Used by cve_intel, attack_surface, exploit_framework
###############################################################################

@dataclass
class CVE:
    """
    Canonical CVE representation.
    Used by: cve_intel, attack_surface, exploit_framework
    """
    cve_id: str
    severity: RiskLevel
    cvss: float
    description: str
    affected_products: List[str] = field(default_factory=list)
    exploitable: bool = False
    exploit_available: bool = False
    references: List[str] = field(default_factory=list)

    # Mapping to exploits
    exploit_modules: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        d = asdict(self)
        d['severity'] = self.severity.value
        return d

    def matches_service(self, service_name: str, version: str, banner: str = "") -> bool:
        """Check if CVE matches a service"""
        search_str = f"{service_name} {version} {banner}".lower()
        return any(p.lower() in search_str for p in self.affected_products)


###############################################################################
# SCAN RESULT TYPES
###############################################################################

@dataclass
class ScanResult:
    """
    Canonical scan result.
    Used by: deep_scanner, attack_surface
    """
    id: str = field(default_factory=lambda: f"SCAN-{secrets.token_hex(6).upper()}")
    target: str = ""
    ip: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    # Results
    host: Optional[Host] = None
    services: List[Service] = field(default_factory=list)

    # OS fingerprint
    os_fingerprint: Dict[str, Any] = field(default_factory=dict)

    # Timing
    scan_time: float = 0.0

    # Scanner metadata
    scanner: str = "deep_scanner"
    stealth_profile: str = "normal"

    def to_dict(self) -> Dict:
        d = asdict(self)
        if self.host:
            d['host'] = self.host.to_dict()
        d['services'] = [s.to_dict() if isinstance(s, Service) else s for s in self.services]
        return d

    def to_host(self) -> Host:
        """Convert scan result to Host object"""
        if self.host:
            return self.host

        return Host(
            ip=self.ip or self.target,
            hostname=self.target,
            services=self.services,
            os=self.os_fingerprint.get('os', 'Unknown'),
            os_confidence=self.os_fingerprint.get('confidence', 0),
            last_scanned=self.timestamp,
            scan_id=self.id
        )


###############################################################################
# ATTACK SURFACE TYPES
###############################################################################

@dataclass
class AttackPath:
    """Attack path through network"""
    id: str = field(default_factory=lambda: f"PATH-{secrets.token_hex(4).upper()}")
    path: List[str] = field(default_factory=list)  # List of host IPs
    total_risk: float = 0.0
    entry_point: str = ""
    final_target: str = ""
    techniques: List[Dict] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class AttackSurface:
    """Complete attack surface analysis"""
    id: str = field(default_factory=lambda: f"AS-{secrets.token_hex(6).upper()}")
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    network: str = ""

    hosts: List[Host] = field(default_factory=list)
    total_hosts: int = 0

    critical_hosts: List[str] = field(default_factory=list)
    high_value_targets: List[str] = field(default_factory=list)
    entry_points: List[Dict] = field(default_factory=list)
    attack_paths: List[AttackPath] = field(default_factory=list)

    def to_dict(self) -> Dict:
        d = asdict(self)
        d['hosts'] = [h.to_dict() if isinstance(h, Host) else h for h in self.hosts]
        d['attack_paths'] = [p.to_dict() if isinstance(p, AttackPath) else p for p in self.attack_paths]
        return d


###############################################################################
# C2 / AGENT TYPES - Used by c2_manager, c2_agent_framework
###############################################################################

@dataclass
class AgentInfo:
    """Agent system information - unified for agent and C2"""
    agent_id: str
    hostname: str = ""
    username: str = ""
    os: str = ""
    os_version: str = ""
    arch: str = ""
    pid: int = 0
    ppid: int = 0
    process_name: str = ""
    integrity: str = ""  # low, medium, high, system
    internal_ip: str = ""
    external_ip: str = ""
    domain: str = ""
    is_admin: bool = False
    is_64bit: bool = True
    last_seen: str = ""

    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict) -> 'AgentInfo':
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


@dataclass
class Agent:
    """
    Canonical agent representation.
    Used by: c2_manager, c2_agent_framework
    """
    id: str
    name: str = ""
    info: AgentInfo = None

    # Connection
    listener_id: str = ""
    protocol: CommProtocol = CommProtocol.HTTPS

    # Status
    status: AgentStatus = AgentStatus.INITIALIZING
    checkin_time: str = ""
    last_seen: str = ""

    # Configuration
    jitter: float = 0.2
    sleep_interval: int = 60
    kill_date: str = ""

    # Tasks
    task_queue: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        d = asdict(self)
        d['status'] = self.status.value
        d['protocol'] = self.protocol.value
        if self.info:
            d['info'] = self.info.to_dict()
        return d


@dataclass
class Task:
    """
    Canonical task representation.
    Used by: c2_manager, c2_agent_framework
    """
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:12])
    agent_id: str = ""
    task_type: TaskType = TaskType.SHELL
    command: str = ""
    args: Dict = field(default_factory=dict)

    # Status
    status: TaskStatus = TaskStatus.QUEUED

    # Timing
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    sent_at: str = ""
    completed_at: str = ""
    timeout: int = 300

    # Priority
    priority: int = 5  # 1-10, lower = higher

    def to_dict(self) -> Dict:
        d = asdict(self)
        d['task_type'] = self.task_type.value
        d['status'] = self.status.value
        return d

    @classmethod
    def from_dict(cls, data: Dict) -> 'Task':
        if 'task_type' in data and isinstance(data['task_type'], str):
            data['task_type'] = TaskType(data['task_type'])
        if 'status' in data and isinstance(data['status'], str):
            data['status'] = TaskStatus(data['status'])
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


@dataclass
class TaskResult:
    """
    Canonical task result.
    Used by: c2_manager, c2_agent_framework
    """
    task_id: str
    agent_id: str
    success: bool
    output: str = ""
    error: str = ""
    exit_code: int = 0
    execution_time: float = 0.0
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict) -> 'TaskResult':
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


###############################################################################
# CREDENTIAL TYPES
###############################################################################

@dataclass
class Credential:
    """Captured credential"""
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    domain: str = ""
    username: str = ""
    password: str = ""
    password_hash: str = ""
    credential_type: str = "plaintext"  # plaintext, ntlm, kerberos, ssh_key
    host: str = ""
    source: str = ""  # mimikatz, hashdump, keylog, etc.
    captured_at: str = field(default_factory=lambda: datetime.now().isoformat())
    notes: str = ""

    def to_dict(self) -> Dict:
        return asdict(self)


###############################################################################
# EXPLOIT TYPES
###############################################################################

@dataclass
class ExploitModule:
    """Exploit module definition"""
    id: str
    name: str
    description: str
    module_type: str  # exploit, auxiliary, post
    platform: Platform
    arch: List[str]

    # Vulnerability info
    cves: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)

    # Metadata
    author: str = ""
    reliability: str = "normal"  # excellent, great, good, normal, low

    # Targets and options
    targets: List[Dict] = field(default_factory=list)
    options: Dict[str, Any] = field(default_factory=dict)
    payload_options: List[str] = field(default_factory=list)

    # Functions (optional - for modules with actual implementations)
    check_function: Optional[Callable] = None
    exploit_function: Optional[Callable] = None

    def to_dict(self) -> Dict:
        d = asdict(self)
        d['platform'] = self.platform.value if isinstance(self.platform, Platform) else self.platform
        # Don't serialize functions
        d.pop('check_function', None)
        d.pop('exploit_function', None)
        return d


@dataclass
class ExploitResult:
    """Result of exploit attempt"""
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    exploit_id: str = ""
    target: str = ""
    success: bool = False
    session_id: str = ""
    message: str = ""
    details: Dict = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> Dict:
        return asdict(self)


###############################################################################
# TARGET PROFILE - Unified recon aggregation
###############################################################################

@dataclass
class TargetProfile:
    """
    Unified target profile aggregating all recon data.
    Used by: all recon modules, attack_surface, gui
    """
    id: str = field(default_factory=lambda: f"TGT-{secrets.token_hex(6).upper()}")

    # Primary identifiers
    domain: str = ""
    ip: str = ""

    # Discovered hosts
    hosts: Dict[str, Host] = field(default_factory=dict)

    # Subdomains (subdomain_takeover)
    subdomains: List[str] = field(default_factory=list)
    subdomain_takeover_candidates: List[Dict] = field(default_factory=list)

    # APIs (api_discovery)
    apis: List[Dict] = field(default_factory=list)
    graphql_endpoints: List[str] = field(default_factory=list)
    openapi_specs: List[str] = field(default_factory=list)

    # JS analysis (js_analyzer)
    js_endpoints: List[str] = field(default_factory=list)
    js_secrets: List[Dict] = field(default_factory=list)

    # SSL/TLS (ssl_analyzer)
    ssl_issues: List[Dict] = field(default_factory=list)
    certificates: List[Dict] = field(default_factory=list)

    # Security headers (header_auditor)
    missing_headers: List[str] = field(default_factory=list)
    header_issues: List[Dict] = field(default_factory=list)

    # Rate limiting (rate_limiter)
    rate_limit_info: Dict = field(default_factory=dict)

    # Cloud (cloud_mapper)
    cloud_assets: List[Dict] = field(default_factory=list)
    cloud_provider: str = ""

    # WAF detection (waf_detector)
    waf_detected: bool = False
    waf_type: str = ""

    # CVEs found
    cves: List[CVE] = field(default_factory=list)

    # Recommended exploits
    recommended_exploits: List[str] = field(default_factory=list)

    # Credentials
    credentials: List[Credential] = field(default_factory=list)

    # Timestamps
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    last_updated: str = ""

    def to_dict(self) -> Dict:
        d = asdict(self)
        d['hosts'] = {k: v.to_dict() if isinstance(v, Host) else v for k, v in self.hosts.items()}
        d['cves'] = [c.to_dict() if isinstance(c, CVE) else c for c in self.cves]
        return d

    def add_host(self, host: Host):
        """Add or update a host"""
        self.hosts[host.ip] = host
        self.last_updated = datetime.now().isoformat()

    def get_all_services(self) -> List[Service]:
        """Get all services across all hosts"""
        services = []
        for host in self.hosts.values():
            services.extend(host.services)
        return services

    def get_exploitable_services(self) -> List[tuple]:
        """Get all exploitable services with host info"""
        results = []
        for ip, host in self.hosts.items():
            for svc in host.get_exploitable_services():
                results.append((ip, host.hostname, svc))
        return results

    def calculate_overall_risk(self) -> float:
        """Calculate overall target risk score"""
        if not self.hosts:
            return 0.0
        return sum(h.total_risk for h in self.hosts.values()) / len(self.hosts)


###############################################################################
# SESSION TYPES
###############################################################################

@dataclass
class Session:
    """Active session/shell"""
    id: str
    session_type: str  # meterpreter, shell, vnc
    target_host: str
    target_port: int
    local_host: str
    local_port: int
    platform: Platform = Platform.UNKNOWN
    arch: str = ""
    username: str = ""
    hostname: str = ""
    created_at: str = ""
    last_seen: str = ""
    status: str = "active"
    exploit_used: str = ""
    payload_used: str = ""
    info: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict:
        d = asdict(self)
        d['platform'] = self.platform.value
        return d


###############################################################################
# LISTENER TYPES
###############################################################################

@dataclass
class Listener:
    """C2 Listener"""
    id: str
    name: str
    listener_type: str  # reverse_tcp, bind_tcp, http, https
    host: str
    port: int
    protocol: CommProtocol = CommProtocol.HTTPS
    payload: str = ""
    status: str = "stopped"
    profile: str = "default"
    sessions: List[str] = field(default_factory=list)
    created_at: str = ""
    options: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict:
        d = asdict(self)
        d['protocol'] = self.protocol.value
        return d
