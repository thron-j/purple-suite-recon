#!/usr/bin/env python3
"""
smart_orchestrator.py - Intelligent Attack Chain Orchestration
===============================================================
Smarter attack selection and chaining based on:
- Exploit success rates (historical data)
- CVE CVSS/EPSS scores
- Service version fingerprinting
- Network topology analysis
- Credential availability
- Lateral movement likelihood
"""

import logging
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime
import heapq
import json

logger = logging.getLogger(__name__)


###############################################################################
# ATTACK CHAIN OPTIMIZATION
###############################################################################

class ExploitRank(Enum):
    """Ranking criteria for exploit selection"""
    CVSS_SCORE = "cvss"
    EPSS_SCORE = "epss"
    SUCCESS_RATE = "success_rate"
    TIME_TO_EXPLOIT = "time"
    STEALTH = "stealth"
    ACCESS_LEVEL = "access"


@dataclass
class ExploitCandidate:
    """Candidate exploit for a vulnerability"""
    exploit_id: str
    target_service: str
    target_version: str
    cvss_score: float = 0.0
    epss_score: float = 0.0
    success_rate: float = 0.0
    est_time: int = 10
    access_level: str = "low"
    requires_auth: bool = False
    requires_interaction: bool = False
    reliability: str = "normal"
    
    def calculate_priority(self) -> float:
        """
        Calculate exploit priority score (higher = better).
        Weights: EPSS (40%), CVSS (30%), Success Rate (20%), Stealth (10%)
        """
        score = (
            (self.epss_score * 0.40) +
            ((self.cvss_score / 10.0) * 0.30) +
            (self.success_rate * 0.20)
        )
        
        if self.reliability == "excellent":
            score *= 1.2
        elif self.reliability == "good":
            score *= 1.0
        elif self.reliability == "normal":
            score *= 0.8
        
        return min(score, 10.0)


@dataclass
class AttackChain:
    """Ordered sequence of attacks to compromise a network"""
    chain_id: str
    initial_target: str
    exploits: List[ExploitCandidate] = field(default_factory=list)
    estimated_success: float = 0.0
    estimated_time: int = 0
    lateral_moves: List[Dict] = field(default_factory=list)
    persistence_methods: List[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.now)
    
    def to_dict(self):
        return {
            "chain_id": self.chain_id,
            "target": self.initial_target,
            "exploits": [
                {
                    "id": e.exploit_id,
                    "service": e.target_service,
                    "cvss": e.cvss_score,
                    "priority": e.calculate_priority()
                }
                for e in self.exploits
            ],
            "success_probability": self.estimated_success,
            "time_minutes": self.estimated_time // 60,
        }


###############################################################################
# SMART ORCHESTRATOR ENGINE
###############################################################################

class SmartOrchestrator:
    """
    Intelligently plans and orders attack chains.
    Learns from previous exploitation attempts.
    """
    
    def __init__(self):
        self.exploit_history = {}
        self.network_topology = {}
        self.credential_pool = []
        self.active_exploits = []
        logger.info("SmartOrchestrator initialized")

    def plan_attack_chain(
        self,
        target: str,
        discovered_services: List[Dict],
        available_exploits: List[ExploitCandidate]
    ) -> AttackChain:
        """
        Plan the optimal attack chain for a target.
        
        Considers:
        1. Exploit priority (CVSS/EPSS/success rate)
        2. Access escalation path (low→high privilege)
        3. Lateral movement opportunities
        4. Credential reuse possibilities
        5. Stealth (time-based noise profile)
        """
        chain = AttackChain(chain_id=f"{target}_{datetime.now().timestamp()}", initial_target=target)
        
        logger.info(f"Planning attack chain for {target}")
        logger.debug(f"Discovered services: {len(discovered_services)}")
        logger.debug(f"Available exploits: {len(available_exploits)}")
        
        for service in discovered_services:
            service_name = service.get('name', 'unknown')
            service_version = service.get('version', '')
            port = service.get('port', 0)
            
            matching_exploits = [
                e for e in available_exploits
                if e.target_service.lower() == service_name.lower()
            ]
            
            if matching_exploits:
                matching_exploits.sort(key=lambda e: e.calculate_priority(), reverse=True)
                for exploit in matching_exploits[:3]:
                    chain.exploits.append(exploit)
                    chain.estimated_time += exploit.est_time
        
        chain.exploits.sort(key=lambda e: e.calculate_priority(), reverse=True)
        
        chain.estimated_success = self._calculate_chain_probability(chain.exploits)
        
        logger.info(f"✓ Planned {len(chain.exploits)} exploits, success probability: {chain.estimated_success:.1%}")
        
        return chain

    def rank_exploits_by_impact(
        self,
        exploits: List[ExploitCandidate]
    ) -> List[Tuple[ExploitCandidate, float]]:
        """
        Rank exploits by potential impact on the network.
        Higher impact = closer to Domain Admin/System access.
        """
        ranked = []
        
        for exploit in exploits:
            impact_score = 0.0
            
            access_weights = {
                "system": 100.0,
                "admin": 80.0,
                "root": 100.0,
                "user": 30.0,
                "guest": 10.0
            }
            impact_score += access_weights.get(exploit.access_level.lower(), 20.0)
            
            lateral_weight = 20.0 if exploit.target_service.lower() in ['smb', 'ssh', 'rdp', 'wmi'] else 0.0
            impact_score += lateral_weight
            
            persistence_weight = 15.0 if exploit.exploit_id.startswith('exploit/') else 0.0
            impact_score += persistence_weight
            
            ranked.append((exploit, impact_score))
        
        return sorted(ranked, key=lambda x: x[1], reverse=True)

    def select_pivot_points(
        self,
        network_hosts: List[Dict],
        compromised_hosts: List[str]
    ) -> List[Dict]:
        """
        Identify high-value pivot points for lateral movement.
        
        Criteria:
        - Central network position (many connections)
        - High privilege level
        - Multiple outbound connections
        - Shared credentials with other systems
        """
        pivot_candidates = []
        
        for host in network_hosts:
            if host['ip'] in compromised_hosts:
                continue
            
            score = 0.0
            
            if host.get('services'):
                lateral_services = [
                    s for s in host['services']
                    if s.lower() in ['smb', 'ssh', 'rdp', 'wmi', 'winrm']
                ]
                score += len(lateral_services) * 10
            
            if host.get('probable_role') == 'domain_controller':
                score += 100
            elif host.get('probable_role') == 'server':
                score += 50
            
            if host.get('shared_credentials'):
                score += host['shared_credentials'] * 5
            
            if score > 0:
                pivot_candidates.append({
                    'host': host['ip'],
                    'score': score,
                    'reason': host.get('probable_role', 'standard'),
                    'lateral_services': lateral_services
                })
        
        return sorted(pivot_candidates, key=lambda x: x['score'], reverse=True)

    def optimize_lateral_movement(
        self,
        source_host: str,
        target_hosts: List[str],
        available_credentials: List[Dict]
    ) -> List[Tuple[str, str, Dict]]:
        """
        Determine optimal lateral movement paths.
        Returns: List of (source, target, method) tuples.
        """
        paths = []
        
        for target in target_hosts:
            for cred in available_credentials:
                methods = self._determine_movement_methods(source_host, target, cred)
                for method in methods:
                    paths.append((source_host, target, method))
        
        return sorted(paths, key=lambda x: x[2].get('priority', 0), reverse=True)

    def _determine_movement_methods(
        self,
        source: str,
        target: str,
        credential: Dict
    ) -> List[Dict]:
        """Determine available movement methods given credentials and hosts."""
        methods = []
        
        method_map = {
            'password': [
                {'name': 'SMB PsExec', 'protocol': 'smb', 'port': 445, 'priority': 90},
                {'name': 'SSH', 'protocol': 'ssh', 'port': 22, 'priority': 85},
                {'name': 'RDP', 'protocol': 'rdp', 'port': 3389, 'priority': 80},
                {'name': 'WinRM', 'protocol': 'winrm', 'port': 5985, 'priority': 75},
            ],
            'hash': [
                {'name': 'Pass-the-Hash', 'protocol': 'smb', 'port': 445, 'priority': 80},
                {'name': 'NTLM Relay', 'protocol': 'smb', 'port': 445, 'priority': 70},
            ],
            'key': [
                {'name': 'SSH Key Auth', 'protocol': 'ssh', 'port': 22, 'priority': 95},
            ],
            'token': [
                {'name': 'Token Impersonation', 'protocol': 'win', 'port': 0, 'priority': 85},
            ]
        }
        
        cred_type = credential.get('type', 'password')
        return method_map.get(cred_type, [])

    def _calculate_chain_probability(self, exploits: List[ExploitCandidate]) -> float:
        """Calculate overall success probability of exploit chain."""
        if not exploits:
            return 0.0
        
        prob_success = 1.0
        for exploit in exploits[:3]:
            exploit_prob = max(exploit.success_rate, 0.3)
            prob_success *= exploit_prob
        
        return min(prob_success, 0.95)

    def learn_from_results(
        self,
        exploit_id: str,
        target_service: str,
        success: bool,
        time_taken: int
    ):
        """Update success rates based on exploitation results."""
        key = f"{exploit_id}_{target_service}"
        
        if key not in self.exploit_history:
            self.exploit_history[key] = {
                "attempts": 0,
                "successes": 0,
                "total_time": 0
            }
        
        self.exploit_history[key]["attempts"] += 1
        if success:
            self.exploit_history[key]["successes"] += 1
        self.exploit_history[key]["total_time"] += time_taken
        
        success_rate = self.exploit_history[key]["successes"] / self.exploit_history[key]["attempts"]
        logger.debug(f"Updated {key}: {success_rate:.1%} success rate ({self.exploit_history[key]['attempts']} attempts)")

    def get_exploit_success_rate(self, exploit_id: str, target_service: str) -> float:
        """Get historical success rate for an exploit."""
        key = f"{exploit_id}_{target_service}"
        if key not in self.exploit_history:
            return 0.5
        
        stats = self.exploit_history[key]
        if stats["attempts"] == 0:
            return 0.5
        
        return stats["successes"] / stats["attempts"]


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    
    orchestrator = SmartOrchestrator()
    
    exploits = [
        ExploitCandidate(
            exploit_id="exploit/windows/smb/ms17_010",
            target_service="smb",
            target_version="1",
            cvss_score=9.8,
            epss_score=0.97,
            success_rate=0.85,
            reliability="great"
        ),
        ExploitCandidate(
            exploit_id="auxiliary/scanner/ssh/ssh_login",
            target_service="ssh",
            target_version="7.4",
            cvss_score=0.0,
            epss_score=0.0,
            success_rate=0.5,
            reliability="normal"
        ),
    ]
    
    chain = orchestrator.plan_attack_chain(
        "192.168.1.100",
        [{"name": "smb", "version": "1", "port": 445}],
        exploits
    )
    
    print(json.dumps(chain.to_dict(), indent=2))
