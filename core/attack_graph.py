#!/usr/bin/env python3
"""
attack_graph.py - Graph-Based Attack Path Computation
======================================================
Proper graph algorithms for:
- Multi-hop attack path computation
- Privilege escalation chains
- Credential-based lateral movement
- Optimal attack route selection
"""

import heapq
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Set, Optional, Any, Tuple
from dataclasses import dataclass, field, asdict
from enum import Enum

from .types import (
    Host, Service, Credential, Session, Platform, RiskLevel
)
from .state import get_state_store, get_event_bus, EventType


###############################################################################
# ATTACK GRAPH NODE TYPES
###############################################################################

class NodeType(Enum):
    """Types of nodes in attack graph"""
    HOST = "host"
    SERVICE = "service"
    CREDENTIAL = "credential"
    SESSION = "session"
    PRIVILEGE = "privilege"
    DATA = "data"


class EdgeType(Enum):
    """Types of edges (attack techniques)"""
    EXPLOIT = "exploit"
    CREDENTIAL_USE = "credential_use"
    LATERAL_MOVE = "lateral_move"
    PRIVESC = "privilege_escalation"
    CREDENTIAL_DUMP = "credential_dump"
    PIVOT = "pivot"
    DATA_ACCESS = "data_access"


class PrivilegeLevel(Enum):
    """Privilege levels on a host"""
    NONE = 0
    USER = 1
    LOCAL_ADMIN = 2
    DOMAIN_USER = 3
    DOMAIN_ADMIN = 4
    ENTERPRISE_ADMIN = 5
    SYSTEM = 6


###############################################################################
# ATTACK GRAPH STRUCTURES
###############################################################################

@dataclass
class AttackNode:
    """Node in the attack graph"""
    id: str
    node_type: NodeType
    host_ip: str = ""
    data: Dict = field(default_factory=dict)

    # For privilege nodes
    privilege_level: PrivilegeLevel = PrivilegeLevel.NONE

    # Scoring
    value: float = 0.0  # How valuable is reaching this node
    difficulty: float = 0.0  # How hard to reach

    def __hash__(self):
        return hash(self.id)

    def __eq__(self, other):
        return self.id == other.id


@dataclass
class AttackEdge:
    """Edge in the attack graph (attack technique)"""
    source: str  # Node ID
    target: str  # Node ID
    edge_type: EdgeType
    technique: str = ""
    exploit_id: str = ""
    cve: str = ""

    # Requirements
    requires_credential: bool = False
    credential_id: str = ""
    requires_session: bool = False
    session_id: str = ""

    # Scoring
    success_probability: float = 0.8
    difficulty: float = 1.0  # 1-10
    stealth: float = 5.0  # 1-10 (higher = stealthier)

    # MITRE ATT&CK
    mitre_technique: str = ""
    mitre_tactic: str = ""

    def cost(self) -> float:
        """Calculate edge cost for pathfinding"""
        # Lower cost = better path
        # Factor in difficulty and inverse of success probability
        return self.difficulty * (1.0 / max(0.1, self.success_probability))


@dataclass
class AttackPathResult:
    """Result of attack path computation"""
    id: str
    path: List[str]  # Node IDs
    edges: List[AttackEdge]
    total_cost: float
    success_probability: float
    stealth_score: float
    techniques: List[str]
    entry_point: str
    final_target: str
    privilege_gained: PrivilegeLevel = PrivilegeLevel.NONE
    credentials_needed: List[str] = field(default_factory=list)
    credentials_gained: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        d = asdict(self)
        d['privilege_gained'] = self.privilege_gained.name
        d['edges'] = [asdict(e) for e in self.edges]
        return d


###############################################################################
# ATTACK GRAPH
###############################################################################

class AttackGraph:
    """
    Graph-based attack modeling.

    Builds a directed graph where:
    - Nodes = hosts, services, credentials, sessions, privileges
    - Edges = attack techniques (exploits, lateral movement, privesc)

    Uses Dijkstra's algorithm to find optimal attack paths.
    """

    def __init__(self):
        self.nodes: Dict[str, AttackNode] = {}
        self.edges: Dict[str, List[AttackEdge]] = defaultdict(list)  # source -> edges
        self.reverse_edges: Dict[str, List[AttackEdge]] = defaultdict(list)  # target -> edges
        self.state = get_state_store()
        self.event_bus = get_event_bus()

        # Track compromised state
        self.compromised_hosts: Set[str] = set()
        self.obtained_credentials: Dict[str, Credential] = {}
        self.active_sessions: Dict[str, Session] = {}
        self.current_privileges: Dict[str, PrivilegeLevel] = {}  # host -> privilege

    def clear(self):
        """Clear the graph"""
        self.nodes.clear()
        self.edges.clear()
        self.reverse_edges.clear()

    # -------------------------------------------------------------------------
    # GRAPH BUILDING
    # -------------------------------------------------------------------------

    def add_node(self, node: AttackNode):
        """Add a node to the graph"""
        self.nodes[node.id] = node

    def add_edge(self, edge: AttackEdge):
        """Add an edge to the graph"""
        self.edges[edge.source].append(edge)
        self.reverse_edges[edge.target].append(edge)

    def build_from_hosts(self, hosts: List[Host], credentials: List[Credential] = None):
        """
        Build attack graph from discovered hosts.

        Creates nodes for:
        - Each host
        - Each service on each host
        - Each privilege level on each host
        - Each credential

        Creates edges for:
        - Exploits (service -> privilege)
        - Lateral movement (host -> host via shared creds/services)
        - Privilege escalation (low priv -> high priv)
        """
        self.clear()
        credentials = credentials or []

        # Create host and service nodes
        for host in hosts:
            # Host node
            host_node = AttackNode(
                id=f"host:{host.ip}",
                node_type=NodeType.HOST,
                host_ip=host.ip,
                data={"hostname": host.hostname, "os": host.os},
                value=host.total_risk
            )
            self.add_node(host_node)

            # Privilege level nodes for this host
            for priv in [PrivilegeLevel.USER, PrivilegeLevel.LOCAL_ADMIN, PrivilegeLevel.SYSTEM]:
                priv_node = AttackNode(
                    id=f"priv:{host.ip}:{priv.name}",
                    node_type=NodeType.PRIVILEGE,
                    host_ip=host.ip,
                    privilege_level=priv,
                    value=priv.value * 10,
                    difficulty=priv.value
                )
                self.add_node(priv_node)

            # Service nodes
            for svc in host.services:
                svc_node = AttackNode(
                    id=f"svc:{host.ip}:{svc.port}",
                    node_type=NodeType.SERVICE,
                    host_ip=host.ip,
                    data={
                        "port": svc.port,
                        "service": svc.service_name,
                        "version": svc.version,
                        "cves": svc.cves
                    },
                    value=svc.risk_score,
                    difficulty=10 - svc.risk_score
                )
                self.add_node(svc_node)

                # Add exploit edges from service to privilege
                self._add_exploit_edges(host, svc)

            # Add privilege escalation edges
            self._add_privesc_edges(host)

        # Add credential nodes and edges
        for cred in credentials:
            cred_node = AttackNode(
                id=f"cred:{cred.id}",
                node_type=NodeType.CREDENTIAL,
                data={
                    "username": cred.username,
                    "domain": cred.domain,
                    "type": cred.credential_type
                },
                value=self._credential_value(cred)
            )
            self.add_node(cred_node)

        # Add lateral movement edges between hosts
        self._add_lateral_movement_edges(hosts, credentials)

        # Add domain controller edges if present
        self._add_domain_edges(hosts)

    def _add_exploit_edges(self, host: Host, service: Service):
        """Add edges for exploiting a service"""
        from .attack_planner import CVE_EXPLOIT_MAP, SERVICE_AUX_MAP

        # CVE-based exploits
        for cve in service.cves:
            if cve in CVE_EXPLOIT_MAP:
                for exploit_id in CVE_EXPLOIT_MAP[cve]:
                    # Determine target privilege
                    if "local" in exploit_id.lower():
                        target_priv = PrivilegeLevel.LOCAL_ADMIN
                    elif any(x in exploit_id.lower() for x in ["system", "root", "kernel"]):
                        target_priv = PrivilegeLevel.SYSTEM
                    else:
                        target_priv = PrivilegeLevel.USER

                    edge = AttackEdge(
                        source=f"svc:{host.ip}:{service.port}",
                        target=f"priv:{host.ip}:{target_priv.name}",
                        edge_type=EdgeType.EXPLOIT,
                        technique=f"Exploit {service.service_name}",
                        exploit_id=exploit_id,
                        cve=cve,
                        success_probability=0.8 if service.exploitable else 0.5,
                        difficulty=max(1, 10 - service.risk_score),
                        stealth=3.0,
                        mitre_tactic="Initial Access" if target_priv == PrivilegeLevel.USER else "Privilege Escalation"
                    )
                    self.add_edge(edge)

        # Service-based auxiliary modules
        svc_lower = service.service_name.lower()
        if svc_lower in SERVICE_AUX_MAP:
            for aux_id in SERVICE_AUX_MAP[svc_lower]:
                if "login" in aux_id:
                    # Credential-based access
                    edge = AttackEdge(
                        source=f"svc:{host.ip}:{service.port}",
                        target=f"priv:{host.ip}:USER",
                        edge_type=EdgeType.CREDENTIAL_USE,
                        technique=f"Authenticate to {service.service_name}",
                        exploit_id=aux_id,
                        requires_credential=True,
                        success_probability=0.7,
                        difficulty=3.0,
                        stealth=7.0,
                        mitre_tactic="Credential Access"
                    )
                    self.add_edge(edge)

    def _add_privesc_edges(self, host: Host):
        """Add privilege escalation edges within a host"""
        # USER -> LOCAL_ADMIN
        edge = AttackEdge(
            source=f"priv:{host.ip}:USER",
            target=f"priv:{host.ip}:LOCAL_ADMIN",
            edge_type=EdgeType.PRIVESC,
            technique="Local Privilege Escalation",
            difficulty=5.0,
            success_probability=0.6,
            stealth=5.0,
            mitre_tactic="Privilege Escalation"
        )
        self.add_edge(edge)

        # LOCAL_ADMIN -> SYSTEM
        edge = AttackEdge(
            source=f"priv:{host.ip}:LOCAL_ADMIN",
            target=f"priv:{host.ip}:SYSTEM",
            edge_type=EdgeType.PRIVESC,
            technique="Escalate to SYSTEM",
            difficulty=3.0,
            success_probability=0.9,
            stealth=4.0,
            mitre_tactic="Privilege Escalation"
        )
        self.add_edge(edge)

        # Add credential dumping from admin
        edge = AttackEdge(
            source=f"priv:{host.ip}:LOCAL_ADMIN",
            target=f"host:{host.ip}",  # Represents cred dump
            edge_type=EdgeType.CREDENTIAL_DUMP,
            technique="Dump Credentials (mimikatz/hashdump)",
            difficulty=2.0,
            success_probability=0.95,
            stealth=3.0,
            mitre_tactic="Credential Access",
            mitre_technique="T1003"
        )
        self.add_edge(edge)

    def _add_lateral_movement_edges(self, hosts: List[Host], credentials: List[Credential]):
        """Add edges for lateral movement between hosts"""
        lateral_services = {"smb": 445, "winrm": 5985, "ssh": 22, "rdp": 3389, "wmi": 135}

        for src_host in hosts:
            for dst_host in hosts:
                if src_host.ip == dst_host.ip:
                    continue

                # Check if destination has lateral-capable services
                for svc in dst_host.services:
                    svc_name = svc.service_name.lower()
                    if svc_name in lateral_services:
                        # Create lateral movement edge
                        edge = AttackEdge(
                            source=f"priv:{src_host.ip}:LOCAL_ADMIN",
                            target=f"priv:{dst_host.ip}:USER",
                            edge_type=EdgeType.LATERAL_MOVE,
                            technique=f"Lateral via {svc_name.upper()}",
                            requires_credential=True,
                            success_probability=0.75,
                            difficulty=4.0,
                            stealth=5.0,
                            mitre_tactic="Lateral Movement",
                            mitre_technique=f"T1021.00{lateral_services[svc_name] % 10}"
                        )
                        self.add_edge(edge)

                        # Pass-the-Hash for Windows
                        if svc_name in ["smb", "winrm", "wmi"]:
                            edge = AttackEdge(
                                source=f"priv:{src_host.ip}:LOCAL_ADMIN",
                                target=f"priv:{dst_host.ip}:LOCAL_ADMIN",
                                edge_type=EdgeType.LATERAL_MOVE,
                                technique=f"Pass-the-Hash via {svc_name.upper()}",
                                requires_credential=True,
                                success_probability=0.8,
                                difficulty=3.0,
                                stealth=4.0,
                                mitre_tactic="Lateral Movement",
                                mitre_technique="T1550.002"
                            )
                            self.add_edge(edge)

    def _add_domain_edges(self, hosts: List[Host]):
        """Add edges related to domain controllers"""
        # Find domain controllers
        dcs = [h for h in hosts if h.is_dc or any(s.port == 88 for s in h.services)]

        for dc in dcs:
            # DCSync from domain admin
            edge = AttackEdge(
                source=f"priv:{dc.ip}:LOCAL_ADMIN",
                target=f"priv:{dc.ip}:SYSTEM",
                edge_type=EdgeType.PRIVESC,
                technique="DCSync - Dump Domain Credentials",
                difficulty=2.0,
                success_probability=0.95,
                stealth=3.0,
                mitre_tactic="Credential Access",
                mitre_technique="T1003.006"
            )
            self.add_edge(edge)

            # From DC, can reach all domain-joined hosts
            for host in hosts:
                if host.domain_joined and host.ip != dc.ip:
                    edge = AttackEdge(
                        source=f"priv:{dc.ip}:SYSTEM",
                        target=f"priv:{host.ip}:SYSTEM",
                        edge_type=EdgeType.LATERAL_MOVE,
                        technique="Domain Admin Lateral Movement",
                        success_probability=0.99,
                        difficulty=1.0,
                        stealth=6.0,
                        mitre_tactic="Lateral Movement"
                    )
                    self.add_edge(edge)

    def _credential_value(self, cred: Credential) -> float:
        """Calculate value of a credential"""
        value = 10.0
        if "admin" in cred.username.lower():
            value += 30
        if cred.domain:
            value += 20
        if cred.credential_type == "ntlm":
            value += 10  # Pass-the-hash capable
        return value

    # -------------------------------------------------------------------------
    # PATH FINDING
    # -------------------------------------------------------------------------

    def find_shortest_path(
        self,
        start_node: str,
        end_node: str
    ) -> Optional[AttackPathResult]:
        """
        Find shortest (lowest cost) path using Dijkstra's algorithm.
        """
        if start_node not in self.nodes or end_node not in self.nodes:
            return None

        # Distance and predecessor tracking
        distances = {node_id: float('inf') for node_id in self.nodes}
        distances[start_node] = 0
        predecessors: Dict[str, Tuple[str, AttackEdge]] = {}

        # Priority queue: (distance, node_id)
        pq = [(0, start_node)]
        visited = set()

        while pq:
            current_dist, current_node = heapq.heappop(pq)

            if current_node in visited:
                continue
            visited.add(current_node)

            if current_node == end_node:
                break

            # Explore neighbors
            for edge in self.edges.get(current_node, []):
                if edge.target in visited:
                    continue

                new_dist = current_dist + edge.cost()

                if new_dist < distances[edge.target]:
                    distances[edge.target] = new_dist
                    predecessors[edge.target] = (current_node, edge)
                    heapq.heappush(pq, (new_dist, edge.target))

        # Reconstruct path
        if end_node not in predecessors and start_node != end_node:
            return None

        path = []
        edges_used = []
        current = end_node

        while current in predecessors:
            prev_node, edge = predecessors[current]
            path.append(current)
            edges_used.append(edge)
            current = prev_node

        path.append(start_node)
        path.reverse()
        edges_used.reverse()

        # Calculate aggregate metrics
        total_success_prob = 1.0
        total_stealth = 0.0
        techniques = []
        creds_needed = []

        for edge in edges_used:
            total_success_prob *= edge.success_probability
            total_stealth += edge.stealth
            techniques.append(edge.technique)
            if edge.requires_credential:
                creds_needed.append(edge.credential_id or "any")

        return AttackPathResult(
            id=f"PATH-{hash(tuple(path)) % 10000:04d}",
            path=path,
            edges=edges_used,
            total_cost=distances[end_node],
            success_probability=total_success_prob,
            stealth_score=total_stealth / len(edges_used) if edges_used else 0,
            techniques=techniques,
            entry_point=start_node,
            final_target=end_node,
            credentials_needed=creds_needed
        )

    def find_all_paths_to_target(
        self,
        target_node: str,
        max_paths: int = 10,
        max_depth: int = 10
    ) -> List[AttackPathResult]:
        """
        Find all paths to a high-value target from any entry point.
        """
        paths = []

        # Find all service nodes (potential entry points)
        entry_points = [
            node_id for node_id, node in self.nodes.items()
            if node.node_type == NodeType.SERVICE
        ]

        for entry in entry_points:
            path = self.find_shortest_path(entry, target_node)
            if path and len(path.path) <= max_depth:
                paths.append(path)

        # Sort by success probability * (1/cost)
        paths.sort(key=lambda p: p.success_probability / max(0.1, p.total_cost), reverse=True)

        return paths[:max_paths]

    def find_paths_to_domain_admin(self, hosts: List[Host]) -> List[AttackPathResult]:
        """Find all paths to domain admin privileges"""
        paths = []

        # Find DCs
        dc_nodes = [
            f"priv:{h.ip}:SYSTEM"
            for h in hosts
            if h.is_dc or any(s.port == 88 for s in h.services)
        ]

        for dc_node in dc_nodes:
            dc_paths = self.find_all_paths_to_target(dc_node)
            paths.extend(dc_paths)

        return sorted(paths, key=lambda p: p.success_probability, reverse=True)

    def find_credential_chains(self, start_host: str) -> List[Dict]:
        """
        Find credential chaining opportunities.
        Identifies: compromise host A -> dump creds -> use to access host B -> dump more creds
        """
        chains = []
        visited = set()

        def dfs(current_host: str, chain: List[Dict], depth: int):
            if depth > 5 or current_host in visited:
                return

            visited.add(current_host)

            # Find credential dump edges
            priv_node = f"priv:{current_host}:LOCAL_ADMIN"
            for edge in self.edges.get(priv_node, []):
                if edge.edge_type == EdgeType.CREDENTIAL_DUMP:
                    chain.append({
                        "host": current_host,
                        "action": "credential_dump",
                        "technique": edge.technique
                    })

                    # Find lateral movement edges using creds
                    for lat_edge in self.edges.get(priv_node, []):
                        if lat_edge.edge_type == EdgeType.LATERAL_MOVE:
                            # Extract target host
                            target_host = lat_edge.target.split(":")[1]
                            chain.append({
                                "host": current_host,
                                "target": target_host,
                                "action": "lateral_move",
                                "technique": lat_edge.technique
                            })

                            # Recurse
                            dfs(target_host, chain.copy(), depth + 1)

            if len(chain) > 1:
                chains.append({
                    "chain": chain,
                    "length": len(chain),
                    "final_host": current_host
                })

            visited.remove(current_host)

        dfs(start_host, [], 0)

        return sorted(chains, key=lambda c: c["length"], reverse=True)

    # -------------------------------------------------------------------------
    # SCORING AND ANALYSIS
    # -------------------------------------------------------------------------

    def score_attack_path(self, path: AttackPathResult) -> Dict[str, float]:
        """Score an attack path on multiple dimensions"""
        return {
            "success_probability": path.success_probability,
            "stealth": path.stealth_score,
            "complexity": len(path.edges),
            "cost": path.total_cost,
            "value": self._path_value(path),
            "overall": self._calculate_overall_score(path)
        }

    def _path_value(self, path: AttackPathResult) -> float:
        """Calculate the value of reaching the path's target"""
        if path.final_target in self.nodes:
            return self.nodes[path.final_target].value
        return 0.0

    def _calculate_overall_score(self, path: AttackPathResult) -> float:
        """Calculate overall path score (higher = better)"""
        value = self._path_value(path)
        prob = path.success_probability
        stealth = path.stealth_score / 10.0
        complexity_penalty = 1.0 / (1 + len(path.edges) * 0.1)

        return value * prob * stealth * complexity_penalty

    def get_high_value_targets(self) -> List[AttackNode]:
        """Get list of high-value target nodes"""
        hvt = []
        for node in self.nodes.values():
            if node.value >= 30:
                hvt.append(node)
            elif node.node_type == NodeType.PRIVILEGE and node.privilege_level.value >= 4:
                hvt.append(node)

        return sorted(hvt, key=lambda n: n.value, reverse=True)

    def get_attack_surface_summary(self) -> Dict[str, Any]:
        """Get summary of the attack surface"""
        return {
            "total_nodes": len(self.nodes),
            "total_edges": sum(len(e) for e in self.edges.values()),
            "hosts": len([n for n in self.nodes.values() if n.node_type == NodeType.HOST]),
            "services": len([n for n in self.nodes.values() if n.node_type == NodeType.SERVICE]),
            "credentials": len([n for n in self.nodes.values() if n.node_type == NodeType.CREDENTIAL]),
            "high_value_targets": len(self.get_high_value_targets()),
            "exploit_edges": len([
                e for edges in self.edges.values()
                for e in edges if e.edge_type == EdgeType.EXPLOIT
            ]),
            "lateral_edges": len([
                e for edges in self.edges.values()
                for e in edges if e.edge_type == EdgeType.LATERAL_MOVE
            ])
        }


###############################################################################
# ATTACK CHAIN EXECUTOR
###############################################################################

class AttackChainExecutor:
    """
    Executes attack chains step by step.
    Tracks state and updates as each step completes.
    """

    def __init__(self, graph: AttackGraph):
        self.graph = graph
        self.state = get_state_store()
        self.event_bus = get_event_bus()
        self.execution_log: List[Dict] = []

    def execute_path(
        self,
        path: AttackPathResult,
        dry_run: bool = True
    ) -> Dict[str, Any]:
        """
        Execute an attack path step by step.

        Args:
            path: The attack path to execute
            dry_run: If True, only simulate execution

        Returns:
            Execution result with status of each step
        """
        result = {
            "path_id": path.id,
            "dry_run": dry_run,
            "steps": [],
            "success": False,
            "stopped_at": None,
            "credentials_obtained": [],
            "sessions_obtained": []
        }

        for i, edge in enumerate(path.edges):
            step_result = {
                "step": i + 1,
                "technique": edge.technique,
                "source": edge.source,
                "target": edge.target,
                "status": "pending",
                "output": ""
            }

            if dry_run:
                step_result["status"] = "simulated"
                step_result["output"] = f"Would execute: {edge.technique}"
            else:
                # Actual execution would happen here
                # This would call into exploit_framework
                step_result["status"] = "executed"
                step_result["output"] = "Execution result placeholder"

                # Emit event
                self.event_bus.emit(
                    EventType.EXPLOIT_STARTED,
                    "attack_chain",
                    {
                        "path_id": path.id,
                        "step": i + 1,
                        "technique": edge.technique,
                        "target": edge.target
                    }
                )

            result["steps"].append(step_result)
            self.execution_log.append(step_result)

        result["success"] = all(s["status"] in ["simulated", "executed"] for s in result["steps"])

        return result


###############################################################################
# CONVENIENCE FUNCTIONS
###############################################################################

def build_attack_graph(hosts: List[Host], credentials: List[Credential] = None) -> AttackGraph:
    """Build an attack graph from hosts"""
    graph = AttackGraph()
    graph.build_from_hosts(hosts, credentials or [])
    return graph


def find_best_attack_path(
    hosts: List[Host],
    target_ip: str,
    target_privilege: str = "SYSTEM"
) -> Optional[AttackPathResult]:
    """Find the best path to a specific target"""
    graph = build_attack_graph(hosts)
    target_node = f"priv:{target_ip}:{target_privilege}"
    paths = graph.find_all_paths_to_target(target_node)
    return paths[0] if paths else None


def get_domain_compromise_paths(hosts: List[Host]) -> List[AttackPathResult]:
    """Get all paths to domain admin"""
    graph = build_attack_graph(hosts)
    return graph.find_paths_to_domain_admin(hosts)
