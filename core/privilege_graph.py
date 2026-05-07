#!/usr/bin/env python3
"""
Purple Suite Privilege Graph
=============================
Advanced privilege chain computation for attack paths.

Features:
- Lateral movement chaining
- Credential reuse modeling
- Multi-hop privilege escalation
- Cloud movement (AWS/Azure/GCP)
- Shared service correlation
- Trust relationship mapping
- Kerberos delegation abuse
- Token/session impersonation paths
"""

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Dict, List, Optional, Set, Tuple, Any
from datetime import datetime
import heapq
import json

logger = logging.getLogger(__name__)


class PrivilegeType(Enum):
    """Types of privileges."""
    NONE = 0
    GUEST = 10
    USER = 20
    POWER_USER = 30
    LOCAL_ADMIN = 40
    SERVICE_ACCOUNT = 50
    DOMAIN_USER = 60
    DOMAIN_ADMIN = 80
    ENTERPRISE_ADMIN = 90
    SCHEMA_ADMIN = 95
    SYSTEM = 100


class CredentialType(Enum):
    """Types of credentials."""
    PASSWORD = "password"
    HASH_NTLM = "ntlm"
    HASH_LM = "lm"
    KERBEROS_TGT = "tgt"
    KERBEROS_TGS = "tgs"
    SSH_KEY = "ssh_key"
    CERTIFICATE = "cert"
    API_KEY = "api_key"
    TOKEN = "token"
    COOKIE = "cookie"
    AWS_ACCESS_KEY = "aws_key"
    AZURE_TOKEN = "azure_token"
    GCP_SERVICE_ACCOUNT = "gcp_sa"


class MovementType(Enum):
    """Types of lateral movement."""
    # Windows
    PSEXEC = "psexec"
    WMIEXEC = "wmiexec"
    SMBEXEC = "smbexec"
    WINRM = "winrm"
    RDP = "rdp"
    DCOM = "dcom"
    WMI = "wmi"
    SCHEDULED_TASK = "schtask"
    SERVICE_CREATE = "service"
    POWERSHELL_REMOTING = "ps_remoting"

    # Kerberos
    PASS_THE_HASH = "pth"
    PASS_THE_TICKET = "ptt"
    OVERPASS_THE_HASH = "opth"
    GOLDEN_TICKET = "golden"
    SILVER_TICKET = "silver"
    KERBEROASTING = "kerberoast"
    ASREPROASTING = "asreproast"

    # Linux
    SSH = "ssh"
    SSH_KEY = "ssh_key"
    SUDO = "sudo"

    # Cloud
    AWS_ASSUME_ROLE = "aws_assume_role"
    AWS_SSM = "aws_ssm"
    AZURE_RUNBOOK = "azure_runbook"
    AZURE_VM_EXTENSION = "azure_vmext"
    GCP_IMPERSONATE = "gcp_impersonate"

    # Generic
    PIVOT = "pivot"
    TUNNEL = "tunnel"


class PrivescType(Enum):
    """Types of privilege escalation."""
    # Windows
    TOKEN_IMPERSONATION = "token_impersonation"
    NAMED_PIPE = "named_pipe"
    SERVICE_MISCONFIGURATION = "service_misconfig"
    UNQUOTED_PATH = "unquoted_path"
    DLL_HIJACKING = "dll_hijack"
    ALWAYS_INSTALL_ELEVATED = "always_elevated"
    SEIMPERSONATE = "seimpersonate"
    POTATO = "potato"  # Various potato exploits
    PRINTSPOOFER = "printspoofer"
    UAC_BYPASS = "uac_bypass"
    KERNEL_EXPLOIT = "kernel"

    # Linux
    SUID_BINARY = "suid"
    SUDO_MISCONFIGURATION = "sudo_misconfig"
    CRON_JOB = "cron"
    WRITABLE_PATH = "writable_path"
    CAPABILITIES = "capabilities"
    LINUX_KERNEL = "linux_kernel"
    CONTAINER_ESCAPE = "container_escape"

    # Active Directory
    DCSYNC = "dcsync"
    SHADOW_CREDENTIALS = "shadow_creds"
    RESOURCE_BASED_DELEGATION = "rbcd"
    CONSTRAINED_DELEGATION = "constrained_delegation"
    UNCONSTRAINED_DELEGATION = "unconstrained_delegation"
    LAPS_READ = "laps"
    GMSA_READ = "gmsa"
    ACL_ABUSE = "acl_abuse"
    GPO_ABUSE = "gpo_abuse"

    # Cloud
    AWS_PRIVESC = "aws_privesc"
    AZURE_PRIVESC = "azure_privesc"
    GCP_PRIVESC = "gcp_privesc"


class CloudProvider(Enum):
    """Cloud providers."""
    NONE = "none"
    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    HYBRID = "hybrid"


@dataclass
class CredentialNode:
    """A credential in the graph."""
    cred_id: str
    cred_type: CredentialType
    username: str
    domain: Optional[str] = None
    value: str = ""  # Hash, password, key, etc.

    # Privilege level this cred grants
    privilege: PrivilegeType = PrivilegeType.USER

    # Where this cred is valid
    valid_hosts: Set[str] = field(default_factory=set)
    valid_services: Set[str] = field(default_factory=set)

    # Source
    source_host: Optional[str] = None
    source_technique: Optional[str] = None
    discovered_at: Optional[datetime] = None

    # Cloud specifics
    cloud_provider: CloudProvider = CloudProvider.NONE
    cloud_resources: Set[str] = field(default_factory=set)

    def __hash__(self):
        return hash(self.cred_id)


@dataclass
class HostNode:
    """A host in the privilege graph."""
    host_id: str
    hostname: str
    ip: str
    os: str = "unknown"
    domain: Optional[str] = None

    # Current access
    sessions: List[str] = field(default_factory=list)
    current_privilege: PrivilegeType = PrivilegeType.NONE

    # Available services for lateral movement
    services: Dict[str, int] = field(default_factory=dict)  # service -> port

    # Credentials found on this host
    local_credentials: Set[str] = field(default_factory=set)

    # Trust relationships
    trusts_inbound: Set[str] = field(default_factory=set)  # Hosts that trust this one
    trusts_outbound: Set[str] = field(default_factory=set)  # Hosts this one trusts

    # Cloud
    cloud_provider: CloudProvider = CloudProvider.NONE
    cloud_resource_id: Optional[str] = None
    iam_roles: Set[str] = field(default_factory=set)

    # AD specifics
    is_domain_controller: bool = False
    admin_groups: Set[str] = field(default_factory=set)

    def __hash__(self):
        return hash(self.host_id)


@dataclass
class MovementEdge:
    """An edge representing possible lateral movement."""
    edge_id: str
    source_host: str
    target_host: str
    movement_type: MovementType

    # Requirements
    required_credential: Optional[str] = None
    required_privilege: PrivilegeType = PrivilegeType.USER
    required_session: bool = True

    # Success factors
    success_probability: float = 0.5
    stealth_score: float = 0.5  # 0 = very noisy, 1 = very quiet
    time_estimate_seconds: int = 60

    # Resulting privilege
    resulting_privilege: PrivilegeType = PrivilegeType.USER

    def __hash__(self):
        return hash(self.edge_id)


@dataclass
class PrivescEdge:
    """An edge representing privilege escalation on a host."""
    edge_id: str
    host: str
    privesc_type: PrivescType

    # Requirements
    required_privilege: PrivilegeType = PrivilegeType.USER
    required_credential: Optional[str] = None

    # Success factors
    success_probability: float = 0.5
    stealth_score: float = 0.5
    time_estimate_seconds: int = 30

    # Result
    resulting_privilege: PrivilegeType = PrivilegeType.LOCAL_ADMIN

    def __hash__(self):
        return hash(self.edge_id)


@dataclass
class CredentialEdge:
    """An edge representing credential harvesting."""
    edge_id: str
    source_host: str
    technique: str  # mimikatz, secretsdump, token_theft, etc.

    # Requirements
    required_privilege: PrivilegeType = PrivilegeType.LOCAL_ADMIN
    required_session: bool = True

    # Results
    expected_cred_types: List[CredentialType] = field(default_factory=list)
    success_probability: float = 0.7
    stealth_score: float = 0.3

    def __hash__(self):
        return hash(self.edge_id)


@dataclass
class PrivilegeChain:
    """A computed chain of privilege escalation and lateral movement."""
    chain_id: str
    start_host: str
    start_privilege: PrivilegeType
    end_host: str
    end_privilege: PrivilegeType

    # Steps
    steps: List[Dict[str, Any]] = field(default_factory=list)

    # Metrics
    total_success_probability: float = 1.0
    total_time_estimate: int = 0
    stealth_score: float = 1.0
    num_hops: int = 0
    credentials_needed: Set[str] = field(default_factory=set)
    credentials_gained: Set[str] = field(default_factory=set)


class PrivilegeGraph:
    """
    Advanced privilege graph for attack path computation.
    Models credential reuse, lateral movement, and privilege escalation.
    """

    def __init__(self):
        # Nodes
        self.hosts: Dict[str, HostNode] = {}
        self.credentials: Dict[str, CredentialNode] = {}

        # Edges
        self.movement_edges: Dict[str, MovementEdge] = {}
        self.privesc_edges: Dict[str, PrivescEdge] = {}
        self.credential_edges: Dict[str, CredentialEdge] = {}

        # Indexes
        self._host_by_ip: Dict[str, str] = {}
        self._host_by_name: Dict[str, str] = {}
        self._creds_by_user: Dict[str, List[str]] = defaultdict(list)
        self._edges_from_host: Dict[str, List[str]] = defaultdict(list)
        self._edges_to_host: Dict[str, List[str]] = defaultdict(list)
        self._privesc_for_host: Dict[str, List[str]] = defaultdict(list)

        # Credential reuse tracking
        self._cred_valid_on: Dict[str, Set[str]] = defaultdict(set)  # cred -> hosts

        # Domain trusts
        self._domain_trusts: Dict[str, Set[str]] = defaultdict(set)

        # Cloud relationships
        self._cloud_links: Dict[str, Set[str]] = defaultdict(set)  # host -> cloud resources

    # === Node Management ===

    def add_host(self, host: HostNode) -> str:
        """Add a host to the graph."""
        self.hosts[host.host_id] = host
        self._host_by_ip[host.ip] = host.host_id
        if host.hostname:
            self._host_by_name[host.hostname.lower()] = host.host_id
        return host.host_id

    def add_credential(self, cred: CredentialNode) -> str:
        """Add a credential to the graph."""
        self.credentials[cred.cred_id] = cred
        self._creds_by_user[cred.username.lower()].append(cred.cred_id)

        # Index valid hosts
        for host_id in cred.valid_hosts:
            self._cred_valid_on[cred.cred_id].add(host_id)

        return cred.cred_id

    def get_host_by_ip(self, ip: str) -> Optional[HostNode]:
        """Get host by IP address."""
        host_id = self._host_by_ip.get(ip)
        return self.hosts.get(host_id) if host_id else None

    def get_host_by_name(self, name: str) -> Optional[HostNode]:
        """Get host by hostname."""
        host_id = self._host_by_name.get(name.lower())
        return self.hosts.get(host_id) if host_id else None

    # === Edge Management ===

    def add_movement_edge(self, edge: MovementEdge) -> str:
        """Add a lateral movement edge."""
        self.movement_edges[edge.edge_id] = edge
        self._edges_from_host[edge.source_host].append(edge.edge_id)
        self._edges_to_host[edge.target_host].append(edge.edge_id)
        return edge.edge_id

    def add_privesc_edge(self, edge: PrivescEdge) -> str:
        """Add a privilege escalation edge."""
        self.privesc_edges[edge.edge_id] = edge
        self._privesc_for_host[edge.host].append(edge.edge_id)
        return edge.edge_id

    def add_credential_edge(self, edge: CredentialEdge) -> str:
        """Add a credential harvesting edge."""
        self.credential_edges[edge.edge_id] = edge
        return edge.edge_id

    # === Credential Reuse ===

    def model_credential_reuse(self, cred: CredentialNode, hosts: List[HostNode]):
        """
        Model where a credential can be reused.
        Updates the graph with credential validity.
        """
        for host in hosts:
            # Check if credential is valid on this host
            valid = False

            # Same domain?
            if cred.domain and host.domain:
                if cred.domain.lower() == host.domain.lower():
                    valid = True
                # Trust relationship?
                elif host.domain.lower() in self._domain_trusts.get(cred.domain.lower(), set()):
                    valid = True

            # Local admin reuse (same password on multiple hosts)
            if cred.username.lower() in ["administrator", "admin", "root"]:
                valid = True  # Often reused

            # Service accounts
            if "svc" in cred.username.lower() or "service" in cred.username.lower():
                # Check if service runs on host
                for service in host.services:
                    if service in cred.valid_services:
                        valid = True
                        break

            if valid:
                cred.valid_hosts.add(host.host_id)
                self._cred_valid_on[cred.cred_id].add(host.host_id)

                # Create movement edge
                if cred.source_host and cred.source_host != host.host_id:
                    self._create_credential_based_movement(cred, host)

    def _create_credential_based_movement(self, cred: CredentialNode, target_host: HostNode):
        """Create lateral movement edges based on credential."""
        movement_types = []

        # Determine possible movement types based on credential type
        if cred.cred_type == CredentialType.HASH_NTLM:
            movement_types.extend([
                (MovementType.PASS_THE_HASH, 0.8, 0.4),
                (MovementType.PSEXEC, 0.7, 0.3),
                (MovementType.WMIEXEC, 0.7, 0.5),
            ])
        elif cred.cred_type == CredentialType.PASSWORD:
            movement_types.extend([
                (MovementType.PSEXEC, 0.8, 0.3),
                (MovementType.WINRM, 0.7, 0.6),
                (MovementType.RDP, 0.9, 0.7),
            ])
        elif cred.cred_type == CredentialType.KERBEROS_TGT:
            movement_types.extend([
                (MovementType.PASS_THE_TICKET, 0.9, 0.6),
            ])
        elif cred.cred_type == CredentialType.SSH_KEY:
            movement_types.extend([
                (MovementType.SSH_KEY, 0.95, 0.8),
            ])
        elif cred.cred_type == CredentialType.AWS_ACCESS_KEY:
            movement_types.extend([
                (MovementType.AWS_SSM, 0.7, 0.6),
                (MovementType.AWS_ASSUME_ROLE, 0.8, 0.7),
            ])

        # Create edges
        for mov_type, success_prob, stealth in movement_types:
            edge = MovementEdge(
                edge_id=f"mov_{cred.source_host}_{target_host.host_id}_{mov_type.value}",
                source_host=cred.source_host,
                target_host=target_host.host_id,
                movement_type=mov_type,
                required_credential=cred.cred_id,
                required_privilege=PrivilegeType.USER,
                success_probability=success_prob,
                stealth_score=stealth,
                resulting_privilege=cred.privilege
            )
            self.add_movement_edge(edge)

    # === Multi-Hop Privilege Chains ===

    def find_privilege_chain(self,
                            start_host: str,
                            target_host: str,
                            target_privilege: PrivilegeType = PrivilegeType.DOMAIN_ADMIN,
                            max_hops: int = 10) -> List[PrivilegeChain]:
        """
        Find chains from start_host to target_host with target privilege.
        Uses modified Dijkstra's algorithm with privilege tracking.
        """
        if start_host not in self.hosts or target_host not in self.hosts:
            return []

        # State: (host, privilege, credentials_held)
        # We need to track privilege at each host and credentials accumulated

        # Priority queue: (negative_probability, hops, host, privilege, creds, path)
        # Using negative probability for max-heap behavior
        start_state = (
            0.0,  # -log(probability) for Dijkstra
            0,    # hops
            start_host,
            self.hosts[start_host].current_privilege,
            frozenset(),  # credentials held
            []    # path
        )

        heap = [start_state]
        visited = set()
        chains = []

        while heap and len(chains) < 10:  # Find up to 10 chains
            neg_prob, hops, current_host, current_priv, held_creds, path = heapq.heappop(heap)

            # State key for visited check
            state_key = (current_host, current_priv, held_creds)
            if state_key in visited:
                continue
            visited.add(state_key)

            # Check if we've reached goal
            if current_host == target_host and current_priv.value >= target_privilege.value:
                chain = self._build_chain_from_path(
                    start_host, target_host, path, held_creds
                )
                chains.append(chain)
                continue

            if hops >= max_hops:
                continue

            # Explore privilege escalation on current host
            for privesc_id in self._privesc_for_host.get(current_host, []):
                privesc = self.privesc_edges[privesc_id]
                if privesc.required_privilege.value <= current_priv.value:
                    new_prob = neg_prob - self._log_prob(privesc.success_probability)
                    new_priv = privesc.resulting_privilege
                    new_path = path + [("privesc", privesc_id)]

                    heapq.heappush(heap, (
                        new_prob, hops + 1, current_host, new_priv, held_creds, new_path
                    ))

            # Explore credential harvesting
            for cred_edge_id, cred_edge in self.credential_edges.items():
                if cred_edge.source_host == current_host:
                    if cred_edge.required_privilege.value <= current_priv.value:
                        # Simulate credential gain
                        new_creds = self._simulate_cred_harvest(cred_edge, held_creds)
                        if new_creds != held_creds:
                            new_prob = neg_prob - self._log_prob(cred_edge.success_probability)
                            new_path = path + [("harvest", cred_edge_id)]

                            heapq.heappush(heap, (
                                new_prob, hops + 1, current_host, current_priv, new_creds, new_path
                            ))

            # Explore lateral movement
            for edge_id in self._edges_from_host.get(current_host, []):
                edge = self.movement_edges[edge_id]

                # Check requirements
                can_move = True
                if edge.required_privilege.value > current_priv.value:
                    can_move = False
                if edge.required_credential and edge.required_credential not in held_creds:
                    can_move = False

                if can_move:
                    new_prob = neg_prob - self._log_prob(edge.success_probability)
                    new_path = path + [("move", edge_id)]

                    heapq.heappush(heap, (
                        new_prob, hops + 1, edge.target_host, edge.resulting_privilege, held_creds, new_path
                    ))

        return sorted(chains, key=lambda c: c.total_success_probability, reverse=True)

    def _log_prob(self, prob: float) -> float:
        """Convert probability to log for Dijkstra."""
        import math
        if prob <= 0:
            return float('inf')
        return -math.log(prob)

    def _simulate_cred_harvest(self, edge: CredentialEdge, current_creds: frozenset) -> frozenset:
        """Simulate what credentials would be gained from harvesting."""
        # Find credentials on this host
        host = self.hosts.get(edge.source_host)
        if not host:
            return current_creds

        new_creds = set(current_creds)
        for cred_id in host.local_credentials:
            cred = self.credentials.get(cred_id)
            if cred and cred.cred_type in edge.expected_cred_types:
                new_creds.add(cred_id)

        return frozenset(new_creds)

    def _build_chain_from_path(self,
                               start_host: str,
                               end_host: str,
                               path: List[Tuple[str, str]],
                               final_creds: frozenset) -> PrivilegeChain:
        """Build a PrivilegeChain from path steps."""
        chain = PrivilegeChain(
            chain_id=f"chain_{len(path)}_{start_host[:8]}_{end_host[:8]}",
            start_host=start_host,
            start_privilege=self.hosts[start_host].current_privilege,
            end_host=end_host,
            end_privilege=PrivilegeType.NONE,
            credentials_gained=set(final_creds)
        )

        total_prob = 1.0
        total_time = 0
        min_stealth = 1.0
        current_host = start_host

        for step_type, step_id in path:
            step_info = {"type": step_type, "id": step_id}

            if step_type == "move":
                edge = self.movement_edges[step_id]
                step_info["source"] = edge.source_host
                step_info["target"] = edge.target_host
                step_info["technique"] = edge.movement_type.value
                total_prob *= edge.success_probability
                total_time += edge.time_estimate_seconds
                min_stealth = min(min_stealth, edge.stealth_score)
                current_host = edge.target_host
                chain.end_privilege = edge.resulting_privilege

            elif step_type == "privesc":
                edge = self.privesc_edges[step_id]
                step_info["host"] = edge.host
                step_info["technique"] = edge.privesc_type.value
                step_info["result_privilege"] = edge.resulting_privilege.name
                total_prob *= edge.success_probability
                total_time += edge.time_estimate_seconds
                min_stealth = min(min_stealth, edge.stealth_score)
                chain.end_privilege = edge.resulting_privilege

            elif step_type == "harvest":
                edge = self.credential_edges[step_id]
                step_info["host"] = edge.source_host
                step_info["technique"] = edge.technique
                total_prob *= edge.success_probability
                min_stealth = min(min_stealth, edge.stealth_score)

            chain.steps.append(step_info)

        chain.total_success_probability = total_prob
        chain.total_time_estimate = total_time
        chain.stealth_score = min_stealth
        chain.num_hops = len(path)

        return chain

    # === Domain-Specific Paths ===

    def find_path_to_domain_admin(self, start_host: str) -> List[PrivilegeChain]:
        """Find paths to Domain Admin from a starting host."""
        # Find domain controllers
        dcs = [h for h in self.hosts.values() if h.is_domain_controller]
        if not dcs:
            logger.warning("No domain controllers in graph")
            return []

        all_chains = []
        for dc in dcs:
            chains = self.find_privilege_chain(
                start_host,
                dc.host_id,
                PrivilegeType.DOMAIN_ADMIN
            )
            all_chains.extend(chains)

        return sorted(all_chains, key=lambda c: c.total_success_probability, reverse=True)

    def find_kerberos_attack_paths(self, start_host: str) -> List[PrivilegeChain]:
        """Find Kerberos-based attack paths (delegation abuse, etc.)."""
        chains = []

        # Find hosts with unconstrained delegation
        unconstrained = [
            h for h in self.hosts.values()
            if "unconstrained_delegation" in str(h.admin_groups).lower()
        ]

        for target in unconstrained:
            chain = self.find_privilege_chain(
                start_host,
                target.host_id,
                PrivilegeType.LOCAL_ADMIN
            )
            chains.extend(chain)

        return chains

    # === Cloud Movement ===

    def add_cloud_link(self, host_id: str, cloud_resource: str, provider: CloudProvider):
        """Link a host to a cloud resource."""
        if host_id in self.hosts:
            self.hosts[host_id].cloud_provider = provider
            self._cloud_links[host_id].add(cloud_resource)

    def find_cloud_pivot_paths(self,
                               start_host: str,
                               cloud_target: str,
                               provider: CloudProvider) -> List[PrivilegeChain]:
        """
        Find paths from on-prem to cloud resources.
        """
        # Find hosts with cloud access
        cloud_hosts = [
            h for h in self.hosts.values()
            if h.cloud_provider == provider or cloud_target in self._cloud_links.get(h.host_id, set())
        ]

        chains = []
        for cloud_host in cloud_hosts:
            # Path to cloud-connected host
            host_chains = self.find_privilege_chain(
                start_host,
                cloud_host.host_id,
                PrivilegeType.LOCAL_ADMIN
            )
            chains.extend(host_chains)

        return chains

    def model_aws_movement(self, host: HostNode, iam_roles: List[str]):
        """Model AWS lateral movement possibilities."""
        host.cloud_provider = CloudProvider.AWS
        host.iam_roles = set(iam_roles)

        # Create cloud movement edges for each role
        for role in iam_roles:
            if "admin" in role.lower():
                # Admin role can access many things
                edge = MovementEdge(
                    edge_id=f"aws_{host.host_id}_{role}",
                    source_host=host.host_id,
                    target_host="aws_" + role,
                    movement_type=MovementType.AWS_ASSUME_ROLE,
                    success_probability=0.9,
                    stealth_score=0.8,
                    resulting_privilege=PrivilegeType.SYSTEM
                )
                self.add_movement_edge(edge)

    def model_azure_movement(self, host: HostNode, azure_roles: List[str]):
        """Model Azure lateral movement possibilities."""
        host.cloud_provider = CloudProvider.AZURE

        for role in azure_roles:
            if "contributor" in role.lower() or "owner" in role.lower():
                edge = MovementEdge(
                    edge_id=f"azure_{host.host_id}_{role}",
                    source_host=host.host_id,
                    target_host="azure_" + role,
                    movement_type=MovementType.AZURE_RUNBOOK,
                    success_probability=0.85,
                    stealth_score=0.7,
                    resulting_privilege=PrivilegeType.SYSTEM
                )
                self.add_movement_edge(edge)

    # === Shared Service Correlation ===

    def correlate_shared_services(self):
        """
        Find hosts that share services and create lateral movement opportunities.
        (e.g., same SQL server, same file share, same application)
        """
        # Group hosts by services
        service_hosts: Dict[str, List[str]] = defaultdict(list)

        for host in self.hosts.values():
            for service in host.services:
                service_hosts[service].append(host.host_id)

        # Create edges between hosts sharing services
        for service, hosts in service_hosts.items():
            if len(hosts) < 2:
                continue

            # Database correlation
            if "sql" in service.lower() or "mysql" in service.lower() or "postgres" in service.lower():
                self._create_shared_db_edges(hosts, service)

            # File share correlation
            if "smb" in service.lower() or "nfs" in service.lower():
                self._create_shared_storage_edges(hosts, service)

    def _create_shared_db_edges(self, hosts: List[str], service: str):
        """Create edges for shared database access."""
        for i, host1 in enumerate(hosts):
            for host2 in hosts[i+1:]:
                # Credential reuse via DB links
                edge = MovementEdge(
                    edge_id=f"db_link_{host1}_{host2}_{service}",
                    source_host=host1,
                    target_host=host2,
                    movement_type=MovementType.PIVOT,
                    success_probability=0.4,
                    stealth_score=0.6,
                    resulting_privilege=PrivilegeType.SERVICE_ACCOUNT
                )
                self.add_movement_edge(edge)

    def _create_shared_storage_edges(self, hosts: List[str], service: str):
        """Create edges for shared storage access."""
        for i, host1 in enumerate(hosts):
            for host2 in hosts[i+1:]:
                edge = MovementEdge(
                    edge_id=f"share_{host1}_{host2}_{service}",
                    source_host=host1,
                    target_host=host2,
                    movement_type=MovementType.SMBEXEC if "smb" in service.lower() else MovementType.SSH,
                    success_probability=0.5,
                    stealth_score=0.5,
                    resulting_privilege=PrivilegeType.USER
                )
                self.add_movement_edge(edge)

    # === Trust Relationships ===

    def add_domain_trust(self, domain1: str, domain2: str, bidirectional: bool = False):
        """Add a trust relationship between domains."""
        self._domain_trusts[domain1.lower()].add(domain2.lower())
        if bidirectional:
            self._domain_trusts[domain2.lower()].add(domain1.lower())

    def find_cross_trust_paths(self, start_host: str) -> List[PrivilegeChain]:
        """Find attack paths that cross domain trusts."""
        start = self.hosts.get(start_host)
        if not start or not start.domain:
            return []

        # Find hosts in trusted domains
        trusted_domains = self._domain_trusts.get(start.domain.lower(), set())
        cross_domain_hosts = [
            h for h in self.hosts.values()
            if h.domain and h.domain.lower() in trusted_domains
        ]

        chains = []
        for target in cross_domain_hosts:
            target_chains = self.find_privilege_chain(
                start_host,
                target.host_id,
                PrivilegeType.DOMAIN_USER
            )
            chains.extend(target_chains)

        return chains

    # === Analysis ===

    def analyze_attack_surface(self) -> Dict[str, Any]:
        """Analyze the overall attack surface of the graph."""
        return {
            "hosts": len(self.hosts),
            "credentials": len(self.credentials),
            "movement_edges": len(self.movement_edges),
            "privesc_edges": len(self.privesc_edges),
            "domain_controllers": sum(1 for h in self.hosts.values() if h.is_domain_controller),
            "cloud_hosts": sum(1 for h in self.hosts.values() if h.cloud_provider != CloudProvider.NONE),
            "credential_reuse_opportunities": sum(
                len(hosts) - 1 for hosts in self._cred_valid_on.values() if len(hosts) > 1
            ),
            "cross_domain_paths": len(self._domain_trusts),
        }

    def export_to_json(self) -> str:
        """Export graph to JSON for visualization."""
        data = {
            "hosts": [
                {
                    "id": h.host_id,
                    "hostname": h.hostname,
                    "ip": h.ip,
                    "os": h.os,
                    "domain": h.domain,
                    "privilege": h.current_privilege.name,
                    "is_dc": h.is_domain_controller,
                    "cloud": h.cloud_provider.value
                }
                for h in self.hosts.values()
            ],
            "credentials": [
                {
                    "id": c.cred_id,
                    "type": c.cred_type.value,
                    "user": c.username,
                    "domain": c.domain,
                    "privilege": c.privilege.name,
                    "valid_on": list(c.valid_hosts)
                }
                for c in self.credentials.values()
            ],
            "movement_edges": [
                {
                    "id": e.edge_id,
                    "source": e.source_host,
                    "target": e.target_host,
                    "type": e.movement_type.value,
                    "probability": e.success_probability
                }
                for e in self.movement_edges.values()
            ],
            "privesc_edges": [
                {
                    "id": e.edge_id,
                    "host": e.host,
                    "type": e.privesc_type.value,
                    "from": e.required_privilege.name,
                    "to": e.resulting_privilege.name
                }
                for e in self.privesc_edges.values()
            ]
        }
        return json.dumps(data, indent=2)


# Builder function
def build_privilege_graph_from_scan(hosts: List[HostNode],
                                    credentials: List[CredentialNode]) -> PrivilegeGraph:
    """
    Build a privilege graph from scan results.
    Auto-generates edges based on services and credentials.
    """
    graph = PrivilegeGraph()

    # Add hosts
    for host in hosts:
        graph.add_host(host)

    # Add credentials and model reuse
    for cred in credentials:
        graph.add_credential(cred)
        graph.model_credential_reuse(cred, hosts)

    # Auto-generate privesc edges based on OS
    for host in hosts:
        _add_common_privesc_edges(graph, host)

    # Correlate shared services
    graph.correlate_shared_services()

    return graph


def _add_common_privesc_edges(graph: PrivilegeGraph, host: HostNode):
    """Add common privilege escalation edges for a host."""
    if "windows" in host.os.lower():
        # Common Windows privesc
        privescs = [
            (PrivescType.TOKEN_IMPERSONATION, 0.7, PrivilegeType.SYSTEM),
            (PrivescType.POTATO, 0.6, PrivilegeType.SYSTEM),
            (PrivescType.UAC_BYPASS, 0.5, PrivilegeType.LOCAL_ADMIN),
            (PrivescType.SERVICE_MISCONFIGURATION, 0.4, PrivilegeType.SYSTEM),
        ]
    elif "linux" in host.os.lower():
        privescs = [
            (PrivescType.SUID_BINARY, 0.5, PrivilegeType.SYSTEM),
            (PrivescType.SUDO_MISCONFIGURATION, 0.4, PrivilegeType.SYSTEM),
            (PrivescType.CAPABILITIES, 0.3, PrivilegeType.SYSTEM),
        ]
    else:
        privescs = []

    for privesc_type, prob, result_priv in privescs:
        edge = PrivescEdge(
            edge_id=f"privesc_{host.host_id}_{privesc_type.value}",
            host=host.host_id,
            privesc_type=privesc_type,
            required_privilege=PrivilegeType.USER,
            success_probability=prob,
            stealth_score=0.4,
            resulting_privilege=result_priv
        )
        graph.add_privesc_edge(edge)
