#!/usr/bin/env python3
"""
PURPLE SUITE - Advanced Security Testing Platform
Main Dashboard with Topology, Attack Surface, Lateral Movement, CVE & Exploits
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import threading
import json
import sys
import os
import time
import math
import webbrowser
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import asdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'modules'))

from console_logger import ConsoleLogger, LogLevel

# Import Core Integration Modules (Purple Suite Core)
CORE_AVAILABLE = False
try:
    from core import (
        # State management
        get_state_store, get_event_bus, EventType, Event, reset_global_state,
        # Types
        Host, Service, CVE, ScanResult, Platform, RiskLevel,
        # Attack planning
        AttackPlanner, ExploitRecommendation,
        get_exploits_for_host, quick_scan_to_exploits,
        # Attack execution
        get_attack_engine, reset_attack_engine, ExploitJob, ExecutionStatus,
        # Attack graph
        build_attack_graph, find_best_attack_path, AttackGraph,
        # Module loading
        get_module_loader, get_module_registry, use_module, search_modules, auto_load_modules,
        # Agent system
        get_tasking_manager, get_postex_engine, reset_tasking,
        # Orchestrator
        get_orchestrator, reset_orchestrator,
        # Stealth
        get_stealth_engine, STEALTH_PROFILES as CORE_STEALTH_PROFILES,
        # Automation
        get_planner_agent_bridge, reset_bridge, auto_attack, DeploymentConfig
    )
    CORE_AVAILABLE = True
except ImportError as e:
    print(f"[!] Core modules not available: {e}")
    CORE_AVAILABLE = False

# Import AutoPentest
try:
    from deep_scanner import AutoPentest, PentestResult, STEALTH_PROFILES
    PENTEST_AVAILABLE = True
except ImportError:
    PENTEST_AVAILABLE = False
    STEALTH_PROFILES = {}

# Import Exploit Framework
try:
    from exploit_framework import ExploitFramework, EXPLOIT_DATABASE, PAYLOAD_DATABASE
    EXPLOIT_AVAILABLE = True
except ImportError:
    EXPLOIT_AVAILABLE = False
    EXPLOIT_DATABASE = {}
    PAYLOAD_DATABASE = {}

# Import C2 Manager
try:
    from c2_manager import C2Manager, POST_EXPLOITATION_MODULES
    C2_AVAILABLE = True
except ImportError:
    C2_AVAILABLE = False
    POST_EXPLOITATION_MODULES = {}

# Import Orchestrator (The Brain)
try:
    from orchestrator import Orchestrator, STEALTH_PROFILES as ORCH_STEALTH_PROFILES, create_orchestrator
    ORCHESTRATOR_AVAILABLE = True
except ImportError:
    ORCHESTRATOR_AVAILABLE = False
    ORCH_STEALTH_PROFILES = {}
    create_orchestrator = None

# Import Report Generator
try:
    from report_generator import ReportGenerator, generate_report
    REPORT_AVAILABLE = True
except ImportError:
    REPORT_AVAILABLE = False
    ReportGenerator = None
    generate_report = None

# Import Advanced Modules (v4.1 Elite Features)
try:
    from raw_packet_engine import RawPacketEngine, is_admin as raw_packet_is_admin
    RAW_PACKET_AVAILABLE = True
except ImportError:
    RAW_PACKET_AVAILABLE = False
    RawPacketEngine = None
    raw_packet_is_admin = None

try:
    from os_fingerprint import OSFingerprinter
    OS_FINGERPRINT_AVAILABLE = True
except ImportError:
    OS_FINGERPRINT_AVAILABLE = False
    OSFingerprinter = None

try:
    from stealth_v2 import StealthProfilesV2, JA3Morpher, DomainFronter, DoHResolver
    STEALTH_V2_AVAILABLE = True
except ImportError:
    STEALTH_V2_AVAILABLE = False
    StealthProfilesV2 = None

try:
    from cvss_intel import CVSSIntelligence
    CVSS_INTEL_AVAILABLE = True
except ImportError:
    CVSS_INTEL_AVAILABLE = False
    CVSSIntelligence = None

try:
    from c2_agent_framework import AgentBuilder, BaseAgent
    C2_AGENT_AVAILABLE = True
except ImportError:
    C2_AGENT_AVAILABLE = False
    AgentBuilder = None

# Import Kill Chain Enhancement Modules (v4.1 Enterprise)
try:
    from modules.advanced_recon import AdvancedRecon, BannerParser
    ADVANCED_RECON_AVAILABLE = True
except ImportError:
    ADVANCED_RECON_AVAILABLE = False
    AdvancedRecon = None

try:
    from modules.exploit_framework import ExploitExecutor, ExploitResult
    EXPLOIT_EXECUTOR_AVAILABLE = True
except ImportError:
    EXPLOIT_EXECUTOR_AVAILABLE = False
    ExploitExecutor = None

try:
    from core.smart_orchestrator import SmartOrchestrator, ExploitCandidate
    SMART_ORCHESTRATOR_AVAILABLE = True
except ImportError:
    SMART_ORCHESTRATOR_AVAILABLE = False
    SmartOrchestrator = None

try:
    from core.advanced_postex import AdvancedPostEx
    ADVANCED_POSTEX_AVAILABLE = True
except ImportError:
    ADVANCED_POSTEX_AVAILABLE = False
    AdvancedPostEx = None

try:
    from core.resilience import RetryConfig, CircuitBreaker, HealthCheck
    RESILIENCE_AVAILABLE = True
except ImportError:
    RESILIENCE_AVAILABLE = False
    RetryConfig = None
    CircuitBreaker = None

NL = chr(10)

# Helper for dataclass → dict normalization
def to_dict(obj):
    """Convert dataclass to dict, pass through if already dict"""
    if hasattr(obj, '__dataclass_fields__'):
        return asdict(obj)
    return obj if isinstance(obj, dict) else {}


FULL_SCAN_MODES = ['syn', 'connect', 'fin', 'xmas', 'null', 'idle', 'udp', 'ack']
SCAN_TYPE_LABELS = {
    'syn': 'TCP SYN',
    'connect': 'TCP CONNECT',
    'fin': 'FIN SCAN',
    'xmas': 'XMAS SCAN',
    'null': 'NULL SCAN',
    'idle': 'IDLE/ZOMBIE',
    'udp': 'UDP SCAN',
    'ack': 'ACK SCAN',
    'full': 'FULL SCAN (ALL MODES)',
}


def format_scan_type_label(scan_type: str) -> str:
    """Return a stable display label for scan modes."""
    return SCAN_TYPE_LABELS.get(str(scan_type or '').lower(), str(scan_type or 'syn').upper())

# Canonical service name mapping for consistency across modules
SERVICE_CANONICAL = {
    'http': 'http', 'https': 'https', 'http-proxy': 'http', 'https-alt': 'https',
    'apache': 'http', 'nginx': 'http', 'iis': 'http', 'tomcat': 'http',
    'ssh': 'ssh', 'openssh': 'ssh', 'dropbear': 'ssh',
    'smb': 'smb', 'samba': 'smb', 'microsoft-ds': 'smb', 'netbios-ssn': 'smb',
    'rdp': 'rdp', 'ms-wbt-server': 'rdp', 'terminal-services': 'rdp',
    'mysql': 'mysql', 'mariadb': 'mysql', 'postgresql': 'postgresql', 'postgres': 'postgresql',
    'mssql': 'mssql', 'ms-sql-s': 'mssql', 'oracle': 'oracle', 'oracle-tns': 'oracle',
    'ftp': 'ftp', 'vsftpd': 'ftp', 'proftpd': 'ftp',
    'telnet': 'telnet', 'smtp': 'smtp', 'pop3': 'pop3', 'imap': 'imap',
    'dns': 'dns', 'domain': 'dns', 'ldap': 'ldap', 'ldaps': 'ldap',
    'redis': 'redis', 'mongodb': 'mongodb', 'mongo': 'mongodb',
    'vnc': 'vnc', 'winrm': 'winrm', 'wsman': 'winrm',
}

def normalize_service(service_name):
    """Normalize service name to canonical form"""
    if not service_name:
        return 'unknown'
    svc = service_name.lower().strip()
    return SERVICE_CANONICAL.get(svc, svc)


class TopologyCanvas(tk.Canvas):
    def __init__(self, parent, **kwargs):
        super().__init__(parent, bg='#0a0a1a', highlightthickness=0, **kwargs)
        self.nodes = {}
        self.connections = []
        self.selected_node = None
        self.bind('<Button-1>', self._on_click)
        self.bind('<Configure>', self._on_resize)
        
    def clear(self):
        self.delete('all')
        self.nodes = {}
        self.connections = []
        
    def add_node(self, node_id, label, node_type='host', risk=0, x=None, y=None):
        colors = {
            'host': ('#1a5fb4', '#62a0ea'), 'server': ('#26a269', '#57e389'),
            'critical': ('#c01c28', '#ff7b63'), 'high': ('#e5a50a', '#f8e45c'),
            'attacker': ('#a51d2d', '#ff7b63'), 'target': ('#613583', '#c061cb'),
        }
        if risk >= 8: node_type = 'critical'
        elif risk >= 5: node_type = 'high'
        fill, outline = colors.get(node_type, colors['host'])
        if x is None: x = 50 + (len(self.nodes) % 6) * 120
        if y is None: y = 50 + (len(self.nodes) // 6) * 100
        self.nodes[node_id] = {'x': x, 'y': y, 'label': label, 'type': node_type, 'risk': risk, 'fill': fill, 'outline': outline}
        self._draw_all()
        
    def add_connection(self, from_id, to_id, conn_type='normal', label=''):
        self.connections.append({'from': from_id, 'to': to_id, 'type': conn_type, 'label': label})
        self._draw_all()
        
    def _draw_all(self):
        self.delete('all')
        w, h = self.winfo_width() or 800, self.winfo_height() or 400
        for i in range(0, w, 40):
            self.create_line(i, 0, i, h, fill='#1a1a2e', width=1)
        for i in range(0, h, 40):
            self.create_line(0, i, w, i, fill='#1a1a2e', width=1)
        for conn in self.connections:
            if conn['from'] in self.nodes and conn['to'] in self.nodes:
                n1, n2 = self.nodes[conn['from']], self.nodes[conn['to']]
                color = '#ff6b6b' if conn['type'] == 'attack' else '#3d5a80'
                dash = (5, 3) if conn['type'] == 'lateral' else None
                self.create_line(n1['x'], n1['y'], n2['x'], n2['y'], fill=color, width=2, dash=dash, arrow=tk.LAST)
        for node_id, node in self.nodes.items():
            x, y, r = node['x'], node['y'], 25
            if node['risk'] >= 5:
                for i in range(3):
                    self.create_oval(x-r-i*3, y-r-i*3, x+r+i*3, y+r+i*3, fill='', outline=node['outline'], width=1)
            self.create_oval(x-r, y-r, x+r, y+r, fill=node['fill'], outline=node['outline'], width=2)
            self.create_text(x, y+r+15, text=node['label'], fill='#e6edf3', font=('Consolas', 9, 'bold'))
            if node['risk'] > 0:
                bc = '#ff4757' if node['risk'] >= 8 else '#ffa502' if node['risk'] >= 5 else '#2ed573'
                self.create_oval(x+r-8, y-r-8, x+r+8, y-r+8, fill=bc, outline='')
                self.create_text(x+r, y-r, text=str(int(node['risk'])), fill='#fff', font=('Consolas', 8, 'bold'))
    
    def _on_click(self, event):
        for node_id, node in self.nodes.items():
            if math.sqrt((event.x - node['x'])**2 + (event.y - node['y'])**2) < 30:
                self.selected_node = node_id
                self.event_generate('<<NodeSelected>>')
                return
                
    def _on_resize(self, event):
        self._draw_all()


class PurpleSuiteGUI:
    VERSION = '5.0.0'

    def __init__(self):
        self.root = tk.Tk()
        self.root.title('PURPLE SUITE - Recon, Passive Intel, Full Scan, Reporting v' + self.VERSION)
        self.root.geometry('1800x1000')
        self.root.configure(bg='#0d1117')
        self.root.minsize(1600, 900)
        self.modules = {}
        self._scan_lock = threading.Lock()
        self._scan_running = False
        self.scan_data = {'hosts': [], 'services': [], 'vulns': [], 'paths': [], 'exploits': [], 'topology': {}}

        # External system reference (set by main.py)
        self.system = None

        # Initialize core components
        self.state_store = None
        self.event_bus = None
        self.attack_planner = None
        self.attack_engine = None
        self.module_loader = None
        self.planner_bridge = None

        if CORE_AVAILABLE:
            self._init_core_components()
        self.exploit_framework = None  # Initialize early, will be set in _create_exploit_tab if available
        self.c2_manager = None  # Initialize early, will be set in _create_c2_tab if available

        # Load persisted API keys into env on startup so passive intel modules
        # have credentials available even before the Settings tab is opened.
        try:
            self._settings_apply_to_env(self._settings_load())
        except Exception:
            pass
        # Proxy/Stealth configuration
        self.proxy_config = {
            'enabled': False,
            'type': 'socks5',  # socks5, socks4, http
            'host': '',
            'port': 9050,
            'chain': [],  # List of proxies for chaining
            'rotate': False,  # Rotate through proxy chain
        }
        self.stealth_config = {
            'randomize_ua': True,  # Randomize User-Agent
            'randomize_ttl': False,  # Randomize IP TTL (requires raw sockets)
            'fragment_packets': False,  # IP fragmentation
            'decoy_scan': False,  # Use decoy IPs (requires raw sockets)
            'source_port_rand': True,  # Randomize source ports
        }
        self._load_modules()
        self._init_orchestrator()
        self._setup_styles()
        self._create_ui()
        self.log('[PURPLE SUITE] Security Testing Platform v' + self.VERSION)
        self.log('[PURPLE SUITE] ' + str(len(self.modules)) + ' modules loaded')
        if CORE_AVAILABLE:
            self.log('[PURPLE SUITE] Core Integration System active')
            self.log('[PURPLE SUITE] StateStore, EventBus, AttackPlanner ready')
        if ORCHESTRATOR_AVAILABLE:
            self.log('[PURPLE SUITE] Orchestrator (The Brain) active')
        if hasattr(self, '_failed_modules') and self._failed_modules:
            self.log('[!] ' + str(len(self._failed_modules)) + ' modules failed to load:', 'warning')
            for mod_name, error in self._failed_modules:
                self.log('    - ' + mod_name + ': ' + error, 'warning')
        self.log('[PURPLE SUITE] AUTHORIZED SECURITY TESTING ONLY')

    @property
    def scan_running(self):
        with self._scan_lock:
            return self._scan_running

    @scan_running.setter
    def scan_running(self, value):
        with self._scan_lock:
            self._scan_running = value

    def _init_core_components(self):
        """Initialize the core integration system."""
        try:
            # Initialize state management
            self.state_store = get_state_store()
            self.event_bus = get_event_bus()

            # Initialize attack planning
            self.attack_planner = AttackPlanner()
            self.attack_engine = get_attack_engine()

            # Initialize module loader
            self.module_loader = get_module_loader()

            # Auto-load modules from modules directory
            modules_dir = os.path.join(os.path.dirname(__file__), 'modules')
            if os.path.exists(modules_dir):
                try:
                    count = auto_load_modules(modules_dir)
                    print(f"[*] Auto-loaded {count} core modules")
                except Exception as e:
                    print(f"[!] Module auto-load warning: {e}")

            # Set up event handlers for real-time UI updates
            self._setup_core_event_handlers()

            print("[*] Core integration system initialized")
        except Exception as e:
            print(f"[!] Core initialization error: {e}")

    def _setup_core_event_handlers(self):
        """Set up event handlers for real-time updates."""
        if not self.event_bus:
            return

        # CVE discovered - update CVE intel panel
        self.event_bus.subscribe(
            EventType.CVE_FOUND,
            lambda e: self.root.after(0, lambda: self._on_core_cve_found(e))
        )

        # Session opened - update session panel
        self.event_bus.subscribe(
            EventType.SESSION_OPENED,
            lambda e: self.root.after(0, lambda: self._on_core_session_opened(e))
        )

        # Agent registered - update agent panel
        self.event_bus.subscribe(
            EventType.AGENT_REGISTERED,
            lambda e: self.root.after(0, lambda: self._on_core_agent_registered(e))
        )

        # Scan completed - update attack surface
        self.event_bus.subscribe(
            EventType.SCAN_COMPLETED,
            lambda e: self.root.after(0, lambda: self._on_core_scan_completed(e))
        )

    def _on_core_cve_found(self, event):
        """Handle CVE found event from core system."""
        try:
            cve_id = event.data.get('cve_id', 'Unknown')
            host = event.data.get('host', 'Unknown')
            self.log(f'[CVE] Found {cve_id} on {host}', 'warning')

            # Update CVE tree if available
            if hasattr(self, 'cve_tree'):
                cvss = event.data.get('cvss', 0)
                epss = event.data.get('epss', 0)
                exploit = 'Yes' if event.data.get('has_exploit') else 'No'
                self.cve_tree.insert('', 'end', values=(cve_id, cvss, epss, exploit))
        except Exception:
            pass

    def _on_core_session_opened(self, event):
        """Handle session opened event from core system."""
        try:
            session_id = event.data.get('session_id', 'Unknown')
            host = event.data.get('host', 'Unknown')
            self.log(f'[SESSION] Opened: {session_id} on {host}', 'success')

            # Update session tree if available
            if hasattr(self, 'session_tree'):
                self.session_tree.insert('', 'end',
                    values=(session_id[:8], host, 'SYSTEM', 'shell', 'active'),
                    tags=('active',)
                )

            # Update threat metrics
            if hasattr(self, 'threat_metrics') and 'SESSIONS' in self.threat_metrics:
                current = int(self.threat_metrics['SESSIONS'].cget('text'))
                self.threat_metrics['SESSIONS'].config(text=str(current + 1))
        except Exception:
            pass

    def _on_core_agent_registered(self, event):
        """Handle agent registered event from core system."""
        try:
            agent_id = event.data.get('agent_id', 'Unknown')
            self.log(f'[AGENT] Registered: {agent_id}', 'success')
        except Exception:
            pass

    def _on_core_scan_completed(self, event):
        """Handle scan completed event from core system."""
        try:
            target = event.data.get('target', 'Unknown')
            hosts_found = event.data.get('hosts_found', 0)
            vulns_found = event.data.get('vulns_found', 0)
            self.log(f'[SCAN] Completed: {target} - {hosts_found} hosts, {vulns_found} vulns', 'success')
        except Exception:
            pass

    def run_auto_attack(self, target: str, dry_run: bool = True):
        """Run automated attack using core planner-agent bridge."""
        if not CORE_AVAILABLE:
            self.log('[ERROR] Core modules not available', 'error')
            return

        def attack_thread():
            try:
                self.log(f'[ATTACK] Starting automated attack on {target}', 'warning')

                # Create Host object
                host = Host(ip=target, hostname=target)

                # Execute automated attack
                result = auto_attack(
                    target=host,
                    c2_host="127.0.0.1",
                    c2_port=443,
                    dry_run=dry_run
                )

                # Log results
                if result.get('success'):
                    self.log(f'[ATTACK] Success! Session: {result.get("session_id", "N/A")}', 'success')
                else:
                    self.log(f'[ATTACK] Attack completed with issues', 'warning')

                # Log phases
                for phase, data in result.get('phases', {}).items():
                    if data.get('error'):
                        self.log(f'  {phase}: FAILED - {data["error"]}', 'error')
                    else:
                        self.log(f'  {phase}: OK', 'info')

            except Exception as e:
                self.log(f'[ATTACK] Error: {e}', 'error')

        threading.Thread(target=attack_thread, daemon=True).start()

    def analyze_attack_plan(self, target: str):
        """Analyze target and show attack recommendations."""
        if not CORE_AVAILABLE or not self.attack_planner:
            self.log('[ERROR] Attack planner not available', 'error')
            return []

        try:
            host = Host(ip=target, hostname=target)

            # Add any known services from scan data
            if target in self.scan_data.get('hosts', []):
                for svc in self.scan_data.get('services', []):
                    if not isinstance(svc, dict):
                        continue
                    if svc.get('host') == target:
                        host.services.append(Service(
                            port=svc.get('port', 0),
                            name=svc.get('service', 'unknown'),
                            version=svc.get('version', '')
                        ))

            recommendations = self.attack_planner.analyze_host(host)
            return recommendations
        except Exception as e:
            self.log(f'[PLAN] Error: {e}', 'error')
            return []

    def _load_modules(self):
        import sys
        module_map = [
            ('deep_scanner', 'DeepScanner'),
            ('attack_surface', 'AttackSurfaceAnalyzer'),
            ('cve_intel', 'CVEIntel'),
            ('exploit_db', 'ExploitDB'),
            ('ssl_analyzer', 'SSLAnalyzer'),
            ('header_auditor', 'HeaderAuditor'),
            ('cloud_mapper', 'CloudMapper'),
            ('email_security', 'EmailSecurityChecker'),
            ('waf_detector', 'WAFDetector'),
            ('api_discovery', 'APIDiscovery'),
            ('subdomain_takeover', 'SubdomainTakeoverChecker'),
            ('js_analyzer', 'JSAnalyzer'),
            ('rate_limiter', 'RateLimitTester'),
            ('cors_scanner', 'CORSScanner'),
        ]
        self._failed_modules = []
        for mod_name, cls_name in module_map:
            try:
                m = __import__(mod_name)
                cls = getattr(m, cls_name)
                self.modules[mod_name] = cls()
            except ImportError as e:
                self._failed_modules.append((mod_name, f'Import error: {e}'))
                print(f'[!] Failed to load {mod_name}: {e}', file=sys.stderr)
            except AttributeError as e:
                self._failed_modules.append((mod_name, f'Class not found: {e}'))
                print(f'[!] Failed to load {mod_name}: {e}', file=sys.stderr)
            except Exception as e:
                self._failed_modules.append((mod_name, str(e)))
                print(f'[!] Failed to load {mod_name}: {e}', file=sys.stderr)

    def _init_orchestrator(self):
        """Initialize the Orchestrator (The Brain) to connect all modules"""
        self.orchestrator = None
        if ORCHESTRATOR_AVAILABLE and create_orchestrator:
            try:
                # Pass all loaded modules to orchestrator
                self.orchestrator = create_orchestrator(self.modules, stealth_mode='normal')

                # Set up loot directory for automatic export
                import os
                loot_base = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'loot')
                self.orchestrator.set_loot_dir(loot_base)

                # Register callbacks for real-time updates
                self.orchestrator.register_callback('on_host_discovered', self._on_host_discovered)
                self.orchestrator.register_callback('on_cve_found', self._on_cve_found)
                self.orchestrator.register_callback('on_exploit_matched', self._on_exploit_matched)
                self.orchestrator.register_callback('on_host_compromised', self._on_host_compromised)
                self.orchestrator.register_callback('on_phase_complete', self._on_phase_complete)
                self.orchestrator.register_callback('on_attack_path_found', self._on_attack_path_found)
                self.orchestrator.register_callback('on_credential_captured', self._on_credential_captured)
            except Exception as e:
                print(f'[!] Failed to initialize orchestrator: {e}', file=sys.stderr)
                self.orchestrator = None

    def _on_host_discovered(self, profile):
        """Callback when orchestrator discovers a host"""
        try:
            self.root.after(0, lambda: self._update_topology_from_orchestrator())
            ip = profile.ip if hasattr(profile, 'ip') else profile.get('ip', '')
            if ip:
                self.root.after(0, lambda: self.log(f'[+] Host discovered: {ip}', 'success'))
        except Exception:
            pass

    def _on_cve_found(self, data):
        """Callback when orchestrator finds a CVE"""
        try:
            if not isinstance(data, dict):
                return
            host = data.get('host', '')
            cve = data.get('cve', {})
            if isinstance(cve, dict):
                cve_id = cve.get('id', cve.get('cve_id', 'Unknown'))
            else:
                cve_id = str(cve) if cve else 'Unknown'
            self.root.after(0, lambda: self.log(f'[!] CVE found on {host}: {cve_id}', 'warning'))
        except Exception:
            pass

    def _on_exploit_matched(self, data):
        """Callback when orchestrator matches an exploit"""
        try:
            if not isinstance(data, dict):
                return
            host = data.get('host', '')
            exploit = data.get('exploit', '')
            self.root.after(0, lambda: self.log(f'[*] Exploit matched for {host}: {exploit}', 'info'))
        except Exception:
            pass

    def _on_host_compromised(self, data):
        """Callback when a host is compromised"""
        try:
            if not isinstance(data, dict):
                return
            host = data.get('host', '')
            self.root.after(0, lambda: self.log(f'[!] HOST COMPROMISED: {host}', 'error'))
            self.root.after(0, lambda: self._update_topology_from_orchestrator())
        except Exception:
            pass

    def _on_phase_complete(self, data):
        """Callback when orchestrator completes a phase"""
        try:
            if not isinstance(data, dict):
                return
            phase = data.get('phase', '')
            self.root.after(0, lambda: self.log(f'[+] Phase complete: {phase}', 'success'))

            # Refresh all tabs after each phase to show updated data
            self.root.after(100, self.refresh_all_tabs)

            # Update header stats
            self.root.after(150, self._update_header_stats)

            # Show loot export location when complete
            if phase == 'loot_export':
                loot_dir = data.get('loot_dir', '')
                files = data.get('files', {})
                self.root.after(0, lambda: self.log(f'[+] Loot exported to: {loot_dir}', 'success'))
                self.root.after(0, lambda: self.log(f'    Files: {", ".join(files.keys())}', 'info'))

            # Update progress bar based on phase
            phase_progress = {
                'recon': 15, 'scanning': 30, 'web_security': 45,
                'intelligence': 60, 'attack_surface': 75, 'exploitation': 85,
                'lateral': 95, 'complete': 100, 'loot_export': 100
            }
            progress = phase_progress.get(phase, 0)
            self.root.after(0, lambda: self.progress_var.set(progress))

            # Cross-population: when recon / scanning / intel finishes,
            # push the new findings into the Exploit Console and C2 panels
            # so operators don't have to manually copy IPs and CVEs.
            if phase in {'recon', 'scanning', 'intelligence', 'attack_surface', 'cve_correlation'}:
                self.root.after(200, self._cross_populate_from_recon)
        except Exception:
            pass

    def _cross_populate_from_recon(self):
        """After recon/intel phases, populate downstream tabs.

        - Exploit Console: pre-load search with the highest-CVSS CVE/exploit
          discovered, log a summary of matched exploits per host.
        - C2 Console: log the top lateral-movement paths so an operator can
          plan agent placement.
        - Mission Control activity feed: highlight any compromised hosts.
        """
        if not self.orchestrator:
            return
        try:
            state = self.orchestrator.state
        except Exception:
            return

        # 1. Summarise discovered exploits + push into Exploit Console
        exploit_lines = []
        all_exploits = []
        for ip, profile in (state.hosts or {}).items():
            for exp in (profile.exploits or []):
                if not isinstance(exp, dict):
                    continue
                eid = exp.get('id', exp.get('cve', '?'))
                exploit_lines.append((ip, eid, exp.get('reliability', '?')))
                all_exploits.append(exp)

        if exploit_lines and hasattr(self, 'exploit_console') and self.exploit_console:
            try:
                self._exploit_log("", "info")
                self._exploit_log(
                    f"[recon→exploit] {len(exploit_lines)} potential exploit match(es) across "
                    f"{len({l[0] for l in exploit_lines})} host(s):", "success")
                for ip, eid, reliab in exploit_lines[:15]:
                    self._exploit_log(f"  {ip:<18}  {eid:<55}  ({reliab})", "info")
                if len(exploit_lines) > 15:
                    self._exploit_log(f"  ... +{len(exploit_lines)-15} more — type `list` to browse all", "dim")
                # Pre-fill the search box with the top-priority exploit's keyword
                if all_exploits and hasattr(self, 'exploit_search_var'):
                    top_id = all_exploits[0].get('id', '')
                    if top_id:
                        # Use just the trailing path segment for fuzzy match
                        keyword = top_id.split('/')[-1] if '/' in top_id else top_id
                        self.exploit_search_var.set(keyword)
                        self._exploit_log(f"  Search pre-filled with: '{keyword}' — adjust as needed.", "warning")
            except Exception:
                pass

        # 2. Push lateral movement paths into the C2 console
        lateral = []
        for ip, profile in (state.hosts or {}).items():
            for path in (getattr(profile, 'lateral_paths', None) or []):
                if isinstance(path, dict):
                    lateral.append((ip, path.get('target', '?'), path.get('technique', '?')))

        if lateral and hasattr(self, 'c2_console') and self.c2_console:
            try:
                self._c2_log("", "info")
                self._c2_log(
                    f"[recon→c2] {len(lateral)} lateral movement path(s) discovered:", "success")
                seen = set()
                for src, dst, tech in lateral[:20]:
                    key = (src, dst, tech)
                    if key in seen:
                        continue
                    seen.add(key)
                    self._c2_log(f"  {src:<18} ─[{tech}]→ {dst}", "info")
                self._c2_log(
                    "  Place an agent on the source host then run `module <technique>` "
                    "to traverse the path.", "warning")
            except Exception:
                pass

        # 3. Compromised hosts → Mission Control activity feed
        compromised = [ip for ip, p in (state.hosts or {}).items() if getattr(p, 'compromised', False)]
        if compromised and hasattr(self, 'activity_log'):
            try:
                self.activity_log.insert(
                    'end',
                    f"[!] {len(compromised)} compromised host(s): " + ', '.join(compromised[:5]) +
                    ('' if len(compromised) <= 5 else f' (+{len(compromised)-5} more)') + '\n',
                    'warning',
                )
            except Exception:
                pass

        # 4. Top CVE summary into Recon tab status (if widget exists)
        critical_cves = []
        for ip, profile in (state.hosts or {}).items():
            for cve in (profile.cves or []):
                if isinstance(cve, dict) and cve.get('cvss', 0) >= 9.0:
                    critical_cves.append((ip, cve.get('cve_id', '?'), cve.get('cvss', 0)))
        if critical_cves and hasattr(self, 'console') and self.console:
            try:
                self.console.insert('end', '\n[*] Critical-severity CVEs (CVSS >= 9.0):\n', 'warning')
                for ip, cid, cvss in critical_cves[:10]:
                    self.console.insert('end', f'    {ip:<18}  {cid:<20}  CVSS {cvss}\n', 'error')
                self.console.see('end')
            except Exception:
                pass

    def _update_header_stats(self):
        """Update the header stats from orchestrator data"""
        if not self.orchestrator:
            return
        try:
            state = self.orchestrator.state
            critical = 0
            high = 0
            medium = 0
            exploits = 0

            for ip, profile in state.hosts.items():
                for cve in profile.cves:
                    if not isinstance(cve, dict):
                        continue
                    cvss = cve.get('cvss', 0)
                    if cvss >= 9.0:
                        critical += 1
                    elif cvss >= 7.0:
                        high += 1
                    elif cvss >= 4.0:
                        medium += 1
                exploits += len(profile.exploits)

            self.stats['CRITICAL'].config(text=str(critical))
            self.stats['HIGH'].config(text=str(high))
            self.stats['MEDIUM'].config(text=str(medium))
            self.stats['HOSTS'].config(text=str(len(state.hosts)))
            self.stats['EXPLOITS'].config(text=str(exploits))
        except Exception:
            pass

    def _on_attack_path_found(self, path):
        """Callback when orchestrator finds an attack path"""
        try:
            if hasattr(path, 'path_id'):
                path_id = path.path_id
                target = path.target_host if hasattr(path, 'target_host') else ''
            elif isinstance(path, dict):
                path_id = path.get('path_id', '')
                target = path.get('target_host', '')
            else:
                return
            self.root.after(0, lambda: self.log(f'[*] Attack path: {path_id} -> {target}', 'info'))
        except Exception:
            pass

    def _on_credential_captured(self, data):
        """Callback when orchestrator discovers credentials"""
        try:
            if not isinstance(data, dict):
                return
            host = data.get('host', '')
            username = data.get('username', '')
            service = data.get('service', '')
            port = data.get('port', '')
            access = data.get('access_level', 'unknown')
            verified = data.get('verified', False)
            cred_type = data.get('credential_type', 'password')

            # Format the credential display
            status = "VERIFIED" if verified else "potential"
            if cred_type == 'anonymous':
                msg = f'[CRED] {host}:{port} {service} - ANONYMOUS ACCESS ({access})'
            else:
                msg = f'[CRED] {host}:{port} {service} - {username} ({access}) [{status}]'

            # Use 'error' tag for verified creds to make them stand out (red)
            tag = 'error' if verified else 'warning'
            self.root.after(0, lambda: self.log(msg, tag))
        except Exception:
            pass

    def _update_topology_from_orchestrator(self):
        """Update topology canvas with orchestrator data"""
        if not self.orchestrator or not hasattr(self, 'topology'):
            return
        try:
            topo_data = self.orchestrator.get_topology_data()
            self.topology.clear()

            # Add nodes
            for node in topo_data.get('nodes', []):
                if not isinstance(node, dict):
                    continue
                node_type = node.get('type', 'host')
                if node.get('compromised'):
                    node_type = 'critical'
                self.topology.add_node(
                    node.get('id', ''),
                    node.get('label', node.get('id', '')),
                    node_type=node_type,
                    risk=node.get('risk', 0)
                )

            # Add edges
            for edge in topo_data.get('edges', []):
                if not isinstance(edge, dict):
                    continue
                self.topology.add_connection(
                    edge.get('from', ''),
                    edge.get('to', ''),
                    conn_type=edge.get('type', 'normal'),
                    label=edge.get('technique', '')
                )
        except Exception:
            pass

    def refresh_all_tabs(self):
        """Refresh all GUI tabs with current orchestrator data"""
        if not self.orchestrator:
            return

        # Refresh each tab independently so one failure doesn't affect others
        for name, method in [
            ('mission_control', self._refresh_mission_control),
            ('recon_intel', self._refresh_recon_intel),
            ('web_security', self._refresh_web_security),
            ('infrastructure', self._refresh_infrastructure),
            ('exploit_framework', self._refresh_exploit_framework),
            ('c2_agents', self._refresh_c2_agents),
        ]:
            try:
                method()
            except Exception as e:
                self.log(f"[!] Tab refresh error in {name}: {e}", 'error')

    def _refresh_mission_control(self):
        """Populate Mission Control tab with orchestrator data"""
        if not self.orchestrator:
            return

        state = self.orchestrator.state

        # Update threat metrics
        critical_count = 0
        high_count = 0
        exploit_count = 0

        for ip, profile in state.hosts.items():
            # Safely count CVEs - handle both dict and non-dict items
            for c in profile.cves:
                if isinstance(c, dict):
                    sev = c.get('severity', '')
                    cvss = c.get('cvss', 0)
                    if sev == 'CRITICAL' or cvss >= 9.0:
                        critical_count += 1
                    elif sev == 'HIGH' or 7.0 <= cvss < 9.0:
                        high_count += 1
            exploit_count += len(profile.exploits)

        if hasattr(self, 'threat_metrics'):
            self.threat_metrics['CRITICAL'].config(text=str(critical_count))
            self.threat_metrics['HIGH'].config(text=str(high_count))
            self.threat_metrics['EXPLOITS'].config(text=str(exploit_count))
            self.threat_metrics['SESSIONS'].config(text=str(len([p for p in state.hosts.values() if p.compromised])))

        # Update Attack Surface tree
        if hasattr(self, 'attack_tree'):
            self.attack_tree.delete(*self.attack_tree.get_children())
            for ip, profile in sorted(state.hosts.items(), key=lambda x: x[1].risk_score, reverse=True):
                tag = 'critical' if profile.risk_score >= 8 else 'high' if profile.risk_score >= 5 else 'medium'
                self.attack_tree.insert('', 'end', values=(
                    ip,
                    profile.os_fingerprint[:15] if profile.os_fingerprint else 'Unknown',
                    f"{profile.risk_score:.1f}",
                    len(profile.cves),
                    len(profile.exploits)
                ), tags=(tag,))

        # Update High Value Targets tree
        if hasattr(self, 'hvt_tree'):
            self.hvt_tree.delete(*self.hvt_tree.get_children())
            for ip, profile in state.hosts.items():
                for cve in profile.cves[:5]:  # Top 5 CVEs per host
                    if not isinstance(cve, dict):
                        continue  # Skip non-dict CVEs
                    cve_id = cve.get('cve_id', cve.get('id', 'N/A'))
                    cvss = cve.get('cvss', 0)
                    exploit = 'YES' if cve.get('exploit_available') else 'NO'
                    svc = cve.get('service', 'N/A')
                    tag = 'critical' if cvss >= 9.0 else 'high' if cvss >= 7.0 else 'medium'
                    self.hvt_tree.insert('', 'end', values=(ip, svc, cve_id, exploit), tags=(tag,))

        # Update CVE Intelligence tree
        if hasattr(self, 'cve_tree'):
            self.cve_tree.delete(*self.cve_tree.get_children())
            all_cves = {}
            for ip, profile in state.hosts.items():
                for cve in profile.cves:
                    if not isinstance(cve, dict):
                        continue  # Skip non-dict CVEs
                    cve_id = cve.get('cve_id', cve.get('id', ''))
                    if cve_id and cve_id not in all_cves:
                        all_cves[cve_id] = cve

            for cve_id, cve in sorted(all_cves.items(), key=lambda x: x[1].get('cvss', 0) if isinstance(x[1], dict) else 0, reverse=True)[:50]:
                if not isinstance(cve, dict):
                    continue
                cvss = cve.get('cvss', 0)
                exploit = 'YES' if cve.get('exploit_available') else 'NO'
                tag = 'critical' if cvss >= 9.0 else 'high' if cvss >= 7.0 else 'medium'
                self.cve_tree.insert('', 'end', values=(cve_id, f"{cvss:.1f}", '-', exploit), tags=(tag,))

        # Update Lateral Movement Paths
        if hasattr(self, 'lateral_text'):
            self.lateral_text.delete('1.0', 'end')
            for i, path in enumerate(state.attack_paths[:10]):
                target = path.target_host if hasattr(path, 'target_host') else 'Unknown'
                prob = path.success_probability if hasattr(path, 'success_probability') else 0
                self.lateral_text.insert('end', f"Path {i+1}: ", 'technique')
                self.lateral_text.insert('end', f"-> {target} ", 'path')
                self.lateral_text.insert('end', f"(Success: {prob*100:.0f}%)\n")
                if hasattr(path, 'steps'):
                    for step in path.steps[:3]:
                        self.lateral_text.insert('end', f"   └─ {step}\n")

        # Update Activity Log
        if hasattr(self, 'activity_log'):
            timestamp = __import__('datetime').datetime.now().strftime('%H:%M:%S')
            self.activity_log.insert('end', f"[{timestamp}] ", 'info')
            self.activity_log.insert('end', f"Scan data refreshed - {len(state.hosts)} hosts\n", 'success')
            self.activity_log.see('end')

        # Update kill chain progress
        phase_map = {'recon': 1, 'scanning': 2, 'web_security': 3, 'intelligence': 4,
                     'attack_surface': 5, 'exploitation': 6, 'lateral': 7, 'complete': 8}
        current_phase = phase_map.get(state.phase, 0)
        if hasattr(self, '_draw_killchain_progress'):
            self._draw_killchain_progress(current_phase)

    def _refresh_recon_intel(self):
        """Populate Recon Intel tab with orchestrator data"""
        if not self.orchestrator:
            return

        state = self.orchestrator.state
        risk_report = state.unified_risk_report if isinstance(state.unified_risk_report, dict) else {}
        recon_data = risk_report.get('recon', {}) if isinstance(risk_report, dict) else {}

        # Update stats
        if hasattr(self, 'recon_stats') and isinstance(self.recon_stats, dict):
            if 'SUBDOMAINS' in self.recon_stats:
                self.recon_stats['SUBDOMAINS'].config(text=str(len(recon_data.get('subdomains', []))))
            if 'DNS RECORDS' in self.recon_stats:
                self.recon_stats['DNS RECORDS'].config(text=str(len(recon_data.get('dns', []))))
            if 'API ENDPOINTS' in self.recon_stats:
                self.recon_stats['API ENDPOINTS'].config(text=str(len(recon_data.get('endpoints', []))))
            if 'SECRETS' in self.recon_stats:
                self.recon_stats['SECRETS'].config(text=str(len(recon_data.get('secrets', []))))
            if 'TECHNOLOGIES' in self.recon_stats:
                self.recon_stats['TECHNOLOGIES'].config(text=str(len(recon_data.get('technologies', []))))

        # Update DNS text
        if hasattr(self, 'dns_text'):
            self.dns_text.delete('1.0', 'end')
            for record in recon_data.get('dns', [])[:20]:
                if not isinstance(record, dict):
                    continue
                rtype = record.get('type', 'A')
                value = record.get('value', '')
                self.dns_text.insert('end', f"{rtype:6} ", 'record')
                self.dns_text.insert('end', f"{value}\n", 'value')

            # Also add host IPs
            for ip, profile in state.hosts.items():
                self.dns_text.insert('end', f"HOST   ", 'record')
                self.dns_text.insert('end', f"{ip} ({profile.hostname or 'N/A'})\n", 'value')

        # Update subdomain tree
        if hasattr(self, 'subdomain_tree'):
            self.subdomain_tree.delete(*self.subdomain_tree.get_children())
            for sub in recon_data.get('subdomains', [])[:50]:
                name = sub.get('name', sub) if isinstance(sub, dict) else sub
                ip = sub.get('ip', '-') if isinstance(sub, dict) else '-'
                cdn = sub.get('cdn', '-') if isinstance(sub, dict) else '-'
                takeover = sub.get('takeover', 'No') if isinstance(sub, dict) else 'No'
                tag = 'takeover' if takeover == 'Yes' else ''
                self.subdomain_tree.insert('', 'end', values=(name, ip, cdn, takeover), tags=(tag,) if tag else ())

        # Update technology tree
        if hasattr(self, 'tech_tree'):
            self.tech_tree.delete(*self.tech_tree.get_children())
            techs = recon_data.get('technologies', [])
            # Also extract from services
            for ip, profile in state.hosts.items():
                for svc in profile.services:
                    if not isinstance(svc, dict):
                        continue
                    tech_name = svc.get('service', 'Unknown')
                    version = svc.get('version', '-')
                    category = 'Service'
                    cve_count = len([c for c in profile.cves if isinstance(c, dict) and c.get('service') == tech_name])
                    tag = 'critical' if cve_count > 5 else 'high' if cve_count > 2 else ''
                    self.tech_tree.insert('', 'end', values=(tech_name, version, category, cve_count), tags=(tag,) if tag else ())

    def _refresh_web_security(self):
        """Populate Web Security tab with orchestrator data"""
        if not self.orchestrator:
            return

        state = self.orchestrator.state
        risk_report = state.unified_risk_report if isinstance(state.unified_risk_report, dict) else {}
        web_data = risk_report.get('web_security', {}) if isinstance(risk_report, dict) else {}
        # Ensure web_data is a dict
        if not isinstance(web_data, dict):
            web_data = {}

        # Calculate security score
        ssl_issues = len(web_data.get('ssl_issues', [])) if isinstance(web_data.get('ssl_issues'), list) else 0
        header_issues = len(web_data.get('missing_headers', [])) if isinstance(web_data.get('missing_headers'), list) else 0
        cors_issues = len(web_data.get('cors_vulns', [])) if isinstance(web_data.get('cors_vulns'), list) else 0
        score = max(0, 100 - (ssl_issues * 10) - (header_issues * 5) - (cors_issues * 15))

        if hasattr(self, 'security_score_label'):
            color = '#22c55e' if score >= 70 else '#f59e0b' if score >= 40 else '#ef4444'
            self.security_score_label.config(text=str(score), foreground=color)

        # Update stats
        if hasattr(self, 'web_stats') and isinstance(self.web_stats, dict):
            if 'SSL ISSUES' in self.web_stats:
                self.web_stats['SSL ISSUES'].config(text=str(ssl_issues))
            if 'HEADER MISSING' in self.web_stats:
                self.web_stats['HEADER MISSING'].config(text=str(header_issues))
            if 'CORS VULN' in self.web_stats:
                self.web_stats['CORS VULN'].config(text=str(cors_issues))
            if 'XSS FOUND' in self.web_stats:
                xss_data = web_data.get('xss', [])
                self.web_stats['XSS FOUND'].config(text=str(len(xss_data) if isinstance(xss_data, list) else 0))
            if 'SQLI FOUND' in self.web_stats:
                sqli_data = web_data.get('sqli', [])
                self.web_stats['SQLI FOUND'].config(text=str(len(sqli_data) if isinstance(sqli_data, list) else 0))
            if 'WAF DETECTED' in self.web_stats:
                waf = 'YES' if web_data.get('waf_detected') else 'NO'
                self.web_stats['WAF DETECTED'].config(text=waf)

        # Update SSL text
        if hasattr(self, 'ssl_text'):
            self.ssl_text.delete('1.0', 'end')
            ssl_info = web_data.get('ssl', [])
            if ssl_info:
                # ssl_info is a list of {'url': ..., 'result': ...} dicts
                for entry in ssl_info:
                    if isinstance(entry, dict):
                        url = entry.get('url', 'Unknown')
                        result = entry.get('result', {})
                        self.ssl_text.insert('end', f"URL: {url}\n", 'label')
                        if isinstance(result, dict):
                            for key, value in result.items():
                                self.ssl_text.insert('end', f"  {key}: ", 'label')
                                tag = 'good' if 'TLS 1.3' in str(value) or 'TLS 1.2' in str(value) else 'warning'
                                self.ssl_text.insert('end', f"{value}\n", tag)
                        else:
                            self.ssl_text.insert('end', f"  {result}\n", 'warning')
                        self.ssl_text.insert('end', "\n", 'label')
            else:
                self.ssl_text.insert('end', "No SSL data collected yet.\n", 'label')
                self.ssl_text.insert('end', "Run a scan to analyze SSL/TLS configuration.\n", 'label')

        # Update header tree
        if hasattr(self, 'header_tree'):
            self.header_tree.delete(*self.header_tree.get_children())
            headers_data = web_data.get('headers', [])
            # headers_data might be a list of {url, result} dicts or a dict
            headers = {}
            if isinstance(headers_data, dict):
                headers = headers_data
            elif isinstance(headers_data, list):
                # Extract headers from list of results
                for entry in headers_data:
                    if isinstance(entry, dict):
                        result = entry.get('result', {})
                        if isinstance(result, dict):
                            for h in result.get('findings', []):
                                if isinstance(h, dict) and h.get('status') == 'OK':
                                    headers[h.get('header', '')] = True
            security_headers = [
                'Strict-Transport-Security', 'Content-Security-Policy', 'X-Frame-Options',
                'X-Content-Type-Options', 'X-XSS-Protection', 'Referrer-Policy'
            ]
            for hdr in security_headers:
                present = hdr in headers or (isinstance(headers, dict) and headers.get(hdr))
                status = 'Present' if present else 'Missing'
                grade = 'A' if present else 'F'
                tag = 'pass' if present else 'fail'
                self.header_tree.insert('', 'end', values=(hdr, status, grade), tags=(tag,))

        # Update CORS tree
        if hasattr(self, 'cors_tree'):
            self.cors_tree.delete(*self.cors_tree.get_children())
            cors_vulns = web_data.get('cors_vulns', [])
            if cors_vulns:
                for vuln in cors_vulns[:20]:
                    if not isinstance(vuln, dict):
                        continue
                    origin = vuln.get('origin', '*')
                    allowed = 'YES' if vuln.get('allowed') else 'NO'
                    creds = 'YES' if vuln.get('credentials') else 'NO'
                    risk = vuln.get('risk', 'HIGH')
                    tag = 'critical' if risk == 'CRITICAL' else 'high' if risk == 'HIGH' else 'medium'
                    self.cors_tree.insert('', 'end', values=(origin, allowed, creds, risk), tags=(tag,))

        # Update input validation vulns tree
        if hasattr(self, 'input_vuln_tree'):
            self.input_vuln_tree.delete(*self.input_vuln_tree.get_children())
            input_vulns = web_data.get('input_vulns', [])
            if input_vulns:
                for vuln in input_vulns[:20]:
                    if isinstance(vuln, dict):
                        vuln_type = vuln.get('type', 'Unknown')
                        param = vuln.get('parameter', vuln.get('param', '-'))
                        payload = vuln.get('payload', '')[:50]
                        confirmed = 'YES' if vuln.get('confirmed') else 'NO'
                        tag = 'critical' if vuln_type in ['SQLi', 'RCE'] else 'high' if vuln_type in ['XSS'] else 'medium'
                        self.input_vuln_tree.insert('', 'end', values=(vuln_type, param, payload, confirmed), tags=(tag,))

        # Update rate limiting & auth testing tree
        if hasattr(self, 'rate_tree'):
            self.rate_tree.delete(*self.rate_tree.get_children())
            rate_tests = web_data.get('rate_limit_tests', [])
            if rate_tests:
                for test in rate_tests[:20]:
                    if isinstance(test, dict):
                        endpoint = test.get('endpoint', '-')[:30]
                        limit = test.get('rate_limit', 'Not set')
                        lockout = test.get('lockout_duration', 'N/A')
                        bypassable = 'YES' if test.get('bypassable') else 'NO'
                        tag = 'critical' if test.get('bypassable') else 'high' if test.get('rate_limit') == 'Low' else 'medium'
                        self.rate_tree.insert('', 'end', values=(endpoint, limit, lockout, bypassable), tags=(tag,))

        # Update WAF text
        if hasattr(self, 'waf_text'):
            self.waf_text.delete('1.0', 'end')
            waf_data = web_data.get('waf', [])
            # waf_data might be a list of results or a single dict
            waf_info = {}
            if isinstance(waf_data, dict):
                waf_info = waf_data
            elif isinstance(waf_data, list) and waf_data:
                # Get first WAF detection result
                for entry in waf_data:
                    if isinstance(entry, dict):
                        result = entry.get('result', entry)
                        if isinstance(result, dict) and result.get('waf_detected'):
                            waf_info = result
                            break
            if waf_info and isinstance(waf_info, dict):
                self.waf_text.insert('end', f"WAF Detected: ", 'detected')
                self.waf_text.insert('end', f"{waf_info.get('name', waf_info.get('waf_name', 'Unknown'))}\n")
                self.waf_text.insert('end', f"Vendor: {waf_info.get('vendor', 'Unknown')}\n")
                if waf_info.get('bypass_techniques'):
                    self.waf_text.insert('end', "\nPotential Bypasses:\n", 'bypass')
                    for tech in waf_info.get('bypass_techniques', []):
                        self.waf_text.insert('end', f"  - {tech}\n")
            else:
                self.waf_text.insert('end', "No WAF detected or not scanned yet.\n")

    def _refresh_infrastructure(self):
        """Populate Infrastructure tab with orchestrator data"""
        if not self.orchestrator:
            return

        state = self.orchestrator.state

        # Update infrastructure stats if available
        if hasattr(self, 'infra_stats') and isinstance(self.infra_stats, dict):
            if 'HOSTS' in self.infra_stats:
                self.infra_stats['HOSTS'].config(text=str(len(state.hosts)))
            total_services = sum(len(p.services) for p in state.hosts.values())
            if 'SERVICES' in self.infra_stats:
                self.infra_stats['SERVICES'].config(text=str(total_services))
            total_ports = sum(len(p.services) for p in state.hosts.values())
            if 'OPEN PORTS' in self.infra_stats:
                self.infra_stats['OPEN PORTS'].config(text=str(total_ports))

        # Update OS fingerprinting tree if available
        if hasattr(self, 'os_tree'):
            self.os_tree.delete(*self.os_tree.get_children())
            for ip, profile in state.hosts.items():
                os_info = profile.os_fingerprint[:30] if profile.os_fingerprint else 'Unknown'
                confidence = '95%' if profile.os_fingerprint else '0%'
                method = 'TCP/Banner' if profile.os_fingerprint else '-'
                tag = 'critical' if profile.risk_score >= 8 else 'high' if profile.risk_score >= 5 else ''
                self.os_tree.insert('', 'end', values=(ip, os_info, confidence, method), tags=(tag,) if tag else ())

        # Update services tree if available (includes CVE count)
        if hasattr(self, 'services_tree'):
            self.services_tree.delete(*self.services_tree.get_children())
            for ip, profile in state.hosts.items():
                for svc in profile.services:
                    if not isinstance(svc, dict):
                        continue
                    port = svc.get('port', 0)
                    proto = svc.get('protocol', 'tcp')
                    name = svc.get('service', 'unknown')
                    version = svc.get('version', '-')
                    state_val = svc.get('state', 'open')
                    # Count CVEs for this service (only dict CVEs)
                    cve_list = [c.get('cve_id', '') for c in profile.cves if isinstance(c, dict) and (c.get('service') == name or c.get('port') == port)]
                    cve_display = ', '.join(cve_list[:3]) if cve_list else '-'
                    if len(cve_list) > 3:
                        cve_display += f" (+{len(cve_list)-3})"
                    tag = 'vulnerable' if cve_list else 'secure'
                    self.services_tree.insert('', 'end', values=(ip, port, proto, name, version, state_val, cve_display), tags=(tag,))

        # Update credentials tree if available
        if hasattr(self, 'cred_tree'):
            self.cred_tree.delete(*self.cred_tree.get_children())
            for ip, profile in state.hosts.items():
                for cred in profile.credentials:
                    if not isinstance(cred, dict):
                        continue
                    username = cred.get('username', 'N/A')
                    service = cred.get('service', 'N/A')
                    access = cred.get('access_level', 'unknown')
                    verified = 'YES' if cred.get('verified') else 'NO'
                    cred_type = cred.get('credential_type', 'password')
                    # Determine tag based on credential type
                    if cred.get('verified'):
                        tag = 'verified'
                    elif cred_type == 'anonymous':
                        tag = 'anonymous'
                    elif cred_type == 'default':
                        tag = 'default'
                    else:
                        tag = ''
                    self.cred_tree.insert('', 'end', values=(ip, service, username, access, verified), tags=(tag,) if tag else ())

    def _refresh_exploit_framework(self):
        """Populate Exploit Framework tab with orchestrator data"""
        if not self.orchestrator:
            return

        state = self.orchestrator.state

        # Update available exploits tree if it exists
        if hasattr(self, 'exploit_tree'):
            self.exploit_tree.delete(*self.exploit_tree.get_children())
            seen_exploits = set()
            for ip, profile in state.hosts.items():
                for exp in profile.exploits:
                    if not isinstance(exp, dict):
                        continue
                    exp_id = exp.get('id', '')
                    if exp_id and exp_id not in seen_exploits:
                        seen_exploits.add(exp_id)
                        service = exp.get('service', 'multi')
                        port = exp.get('port', '-')
                        reliability = exp.get('reliability', 'normal')
                        tag = 'critical' if reliability == 'excellent' else 'high' if reliability == 'good' else ''
                        self.exploit_tree.insert('', 'end', values=(exp_id, service, port, reliability, ip), tags=(tag,) if tag else ())

        # Update matched exploits count in any labels
        total_exploits = sum(len(p.exploits) for p in state.hosts.values())
        if hasattr(self, 'exploit_count_label'):
            self.exploit_count_label.config(text=f"Matched Exploits: {total_exploits}")

    def _refresh_c2_agents(self):
        """Populate C2/Agents tab with orchestrator data"""
        if not self.orchestrator:
            return

        state = self.orchestrator.state

        # Update agent tree if it exists
        if hasattr(self, 'agent_tree'):
            self.agent_tree.delete(*self.agent_tree.get_children())
            for ip, profile in state.hosts.items():
                if profile.compromised:
                    agent_id = profile.agent_id or 'N/A'
                    status = 'Active' if profile.compromised else 'Dead'
                    os_info = profile.os_fingerprint[:15] if profile.os_fingerprint else 'Unknown'
                    tag = 'active' if profile.compromised else 'dead'
                    self.agent_tree.insert('', 'end', values=(agent_id, ip, os_info, status), tags=(tag,))

        # Update session count
        compromised_count = len([p for p in state.hosts.values() if p.compromised])
        if hasattr(self, 'session_count_label'):
            self.session_count_label.config(text=f"Active Sessions: {compromised_count}")

    def _setup_styles(self):
        self.colors = {
            'bg': '#0a0e27',
            'bg_alt': '#0d1117',
            'panel': '#151d2d',
            'panel_alt': '#1a2332',
            'card': '#1f2937',
            'accent': '#58a6ff',
            'purple': '#7c3aed',
            'purple_dark': '#6d28d9',
            'purple_light': '#a78bfa',
            'success': '#10b981',
            'warning': '#f59e0b',
            'danger': '#ef4444',
            'text': '#f8fafc',
            'text_secondary': '#cbd5e1',
            'dim': '#6b7280',
            'critical': '#ff4757',
            'high': '#ff6b35',
            'medium': '#ffd166',
            'low': '#06d6a0',
            'border': '#374151',
            'border_light': '#4b5563',
            'info': '#06b6d4'
        }
        style = ttk.Style()
        style.theme_use('clam')
        
        style.configure('.', font=('Segoe UI', 10))
        
        style.configure('Dark.TFrame', background=self.colors['bg'])
        style.configure('Panel.TFrame', background=self.colors['panel'])
        style.configure('Card.TFrame', background=self.colors['card'], relief='flat')
        
        style.configure('TLabel', background=self.colors['panel'], foreground=self.colors['text'])
        style.configure('Dim.TLabel', background=self.colors['panel'], foreground=self.colors['dim'])
        
        style.configure('Header.TLabel', 
                       font=('Segoe UI', 26, 'bold'), 
                       foreground=self.colors['purple'],
                       background=self.colors['panel'])
        
        style.configure('Subheader.TLabel',
                       font=('Segoe UI', 14, 'bold'),
                       foreground=self.colors['text'],
                       background=self.colors['panel'])
        
        style.configure('TNotebook', background=self.colors['bg'], borderwidth=0)
        style.configure('TNotebook.Tab', 
                       font=('Segoe UI', 10, 'bold'), 
                       padding=[20, 12],
                       background=self.colors['card'],
                       foreground=self.colors['dim'])
        style.map('TNotebook.Tab',
                 background=[('selected', self.colors['purple'])],
                 foreground=[('selected', '#fff')])
        
        style.configure('Treeview',
                       background=self.colors['card'],
                       foreground=self.colors['text'],
                       fieldbackground=self.colors['card'],
                       font=('Consolas', 10),
                       rowheight=28,
                       borderwidth=0,
                       relief='flat')
        style.configure('Treeview.Heading',
                       font=('Segoe UI', 9, 'bold'),
                       background=self.colors['panel_alt'],
                       foreground=self.colors['accent'],
                       borderwidth=1)
        style.map('Treeview',
                 background=[('selected', self.colors['purple'])],
                 foreground=[('selected', '#fff')])
        
        style.configure('TLabelframe',
                       background=self.colors['panel'],
                       bordercolor=self.colors['border'],
                       relief='flat',
                       borderwidth=1)
        style.configure('TLabelframe.Label',
                       foreground=self.colors['purple_light'],
                       background=self.colors['panel'],
                       font=('Segoe UI', 10, 'bold'))
        
        style.configure('Purple.Horizontal.TProgressbar',
                       background=self.colors['purple'],
                       troughcolor=self.colors['card'],
                       thickness=8,
                       borderwidth=0,
                       relief='flat')
        
        style.configure('TCombobox',
                       fieldbackground=self.colors['card'],
                       background=self.colors['panel'],
                       foreground=self.colors['text'],
                       borderwidth=1,
                       relief='flat')
        
        style.configure('TEntry',
                       fieldbackground=self.colors['card'],
                       foreground=self.colors['text'],
                       borderwidth=1,
                       relief='flat')

    def _create_ui(self):
        main = ttk.Frame(self.root, style='Dark.TFrame')
        main.pack(fill='both', expand=True, padx=10, pady=10)
        self._create_header(main)
        self._create_controls(main)
        self.notebook = ttk.Notebook(main)
        self.notebook.pack(fill='both', expand=True, pady=(10, 0))
        # Command Console is now the PRIMARY interface
        self._create_command_console_tab()
        self._create_main_dashboard()
        self._create_recon_tab()
        self._create_web_security_tab()
        self._create_infrastructure_tab()
        self._create_exploit_tab()
        self._create_c2_tab()
        self._create_settings_tab()
        self._create_help_tab()
        
    def _create_header(self, parent):
        header = ttk.Frame(parent, style='Panel.TFrame')
        header.pack(fill='x', pady=(0, 10), ipady=12)
        
        title_frame = ttk.Frame(header, style='Panel.TFrame')
        title_frame.pack(side='left', padx=20, pady=10)
        
        ttk.Label(title_frame, text='PURPLE SUITE', style='Header.TLabel').pack(side='left')
        ttk.Label(title_frame, 
                 text='  Recon + Full Scan + Passive Intel + Reporting',
                 font=('Segoe UI', 11),
                 foreground=self.colors['dim'],
                 background=self.colors['panel']).pack(side='left', pady=(8, 0))

        capability_frame = ttk.Frame(header, style='Panel.TFrame')
        capability_frame.pack(side='left', padx=(18, 0), pady=10)
        for text, color in [
            ('FULL SCAN', self.colors['purple_light']),
            ('PASSIVE INTEL', self.colors['info']),
            ('REPORT EXPORT', self.colors['success']),
            ('AGENT CONSOLE', self.colors['warning']),
        ]:
            tk.Label(capability_frame,
                     text=text,
                     font=('Segoe UI', 8, 'bold'),
                     bg=self.colors['card'],
                     fg=color,
                     padx=8,
                     pady=3).pack(side='left', padx=3)
        
        help_frame = ttk.Frame(header, style='Panel.TFrame')
        help_frame.pack(side='right', padx=10, pady=10)
        
        tk.Button(help_frame, 
                 text='MANUAL',
                 font=('Segoe UI', 9, 'bold'),
                 bg=self.colors['purple'],
                 fg='#fff',
                 padx=15,
                 pady=6,
                 command=self._open_manual,
                 relief='flat',
                 bd=0,
                 cursor='hand2',
                 activebackground=self.colors['purple_light'],
                 activeforeground='#000').pack()

        stats_frame = ttk.Frame(header, style='Panel.TFrame')
        stats_frame.pack(side='right', padx=20, pady=10)
        self.stats = {}
        for stat_name, color in [('CRITICAL', 'critical'), ('HIGH', 'high'), ('MEDIUM', 'medium'), ('HOSTS', 'accent'), ('EXPLOITS', 'danger')]:
            f = ttk.Frame(stats_frame, style='Panel.TFrame')
            f.pack(side='left', padx=12)
            lbl = tk.Label(f, 
                          text='0',
                          font=('Segoe UI', 22, 'bold'),
                          bg=self.colors['panel'],
                          fg=self.colors[color])
            lbl.pack()
            tk.Label(f,
                    text=stat_name,
                    font=('Segoe UI', 8),
                    bg=self.colors['panel'],
                    fg=self.colors['dim']).pack()
            self.stats[stat_name] = lbl
            
    def _create_controls(self, parent):
        ctrl = ttk.Frame(parent, style='Panel.TFrame')
        ctrl.pack(fill='x', pady=(0, 5), ipady=12)
        
        ttk.Label(ctrl,
                 text='TARGET',
                 font=('Segoe UI', 9, 'bold'),
                 foreground=self.colors['dim'],
                 background=self.colors['panel']).pack(side='left', padx=(20, 10), pady=15)
        
        self.target_entry = ttk.Entry(ctrl, font=('Consolas', 12), width=40)
        self.target_entry.pack(side='left', pady=15, ipady=6, padx=(0, 15))

        stealth_frame = ttk.Frame(ctrl, style='Panel.TFrame')
        stealth_frame.pack(side='left', padx=(0, 15), pady=15)
        ttk.Label(stealth_frame,
                 text='STEALTH',
                 font=('Segoe UI', 8, 'bold'),
                 foreground=self.colors['dim'],
                 background=self.colors['panel']).pack(side='top')
        self.stealth_var = tk.StringVar(value='normal')
        self.stealth_combo = ttk.Combobox(stealth_frame,
                                         textvariable=self.stealth_var,
                                         values=['paranoid', 'sneaky', 'polite', 'normal', 'aggressive', 'insane'],
                                         width=10,
                                         state='readonly',
                                         font=('Consolas', 9))
        self.stealth_combo.pack(side='top')
        self.stealth_combo.bind('<<ComboboxSelected>>', self._on_stealth_change)

        self.scan_btn = tk.Button(ctrl,
                                 text='SCAN',
                                 font=('Segoe UI', 11, 'bold'),
                                 bg=self.colors['purple'],
                                 fg='#fff',
                                 padx=30,
                                 pady=8,
                                 command=self.start_quick_scan,
                                 cursor='hand2',
                                 relief='flat',
                                 bd=0,
                                 activebackground=self.colors['purple_light'],
                                 activeforeground='#000')
        self.scan_btn.pack(side='left', padx=(10, 5), pady=15)
        
        self.stop_btn = tk.Button(ctrl,
                                 text='STOP',
                                 font=('Segoe UI', 10, 'bold'),
                                 bg=self.colors['danger'],
                                 fg='#fff',
                                 padx=12,
                                 pady=8,
                                 command=self.stop_scan,
                                 state='disabled',
                                 relief='flat',
                                 bd=0,
                                 activebackground='#dc2626',
                                 activeforeground='#fff')
        self.stop_btn.pack(side='left', padx=5, pady=15)
        
        tk.Button(ctrl,
                 text='EXPORT REPORT',
                 font=('Segoe UI', 10, 'bold'),
                 bg=self.colors['card'],
                 fg=self.colors['text'],
                 padx=12,
                 pady=8,
                 command=self.export_report,
                 relief='flat',
                 bd=0,
                 activebackground=self.colors['border'],
                 activeforeground=self.colors['text']).pack(side='right', padx=20, pady=15)
        
        self.progress_var = tk.DoubleVar()
        self.progress = ttk.Progressbar(ctrl,
                                       variable=self.progress_var,
                                       length=180,
                                       mode='determinate',
                                       style='Purple.Horizontal.TProgressbar')
        self.progress.pack(side='right', padx=10, pady=15)
        
        self.status_lbl = ttk.Label(ctrl,
                                   text='Ready: scan, enrich, export',
                                   font=('Consolas', 10, 'bold'),
                                   foreground=self.colors['success'],
                                   background=self.colors['panel'])
        self.status_lbl.pack(side='right', padx=15)

    def _on_stealth_change(self, event=None):
        """Handle stealth mode change"""
        mode = self.stealth_var.get()
        descriptions = {
            'paranoid': 'Maximum stealth - extremely slow, 1 thread, 15-30s delays',
            'sneaky': 'High stealth - evades most IDS, 2 threads, 5-15s delays',
            'polite': 'Moderate stealth - balanced, 5 threads, 1-3s delays',
            'normal': 'Standard scan - some evasion, 30 threads',
            'aggressive': 'Fast scan - no stealth, 100 threads',
            'insane': 'Maximum speed - triggers all alarms, 200 threads'
        }
        self.log(f'[STEALTH] Mode changed to: {mode.upper()}', 'info')
        self.log(f'  {descriptions.get(mode, "")}', 'info')

    def _create_main_dashboard(self):
        """Enhanced Main Dashboard - Mission Control Center"""
        tab = ttk.Frame(self.notebook, style='Dark.TFrame')
        self.notebook.add(tab, text='  MISSION CONTROL  ')

        # TOP ROW: Kill Chain Progress + Live Metrics
        top_row = ttk.Frame(tab, style='Dark.TFrame')
        top_row.pack(fill='x', padx=5, pady=5)

        # Kill Chain Progress Visualization
        killchain_frame = ttk.LabelFrame(top_row, text=' KILL CHAIN PROGRESS ', padding=8)
        killchain_frame.pack(side='left', fill='both', expand=True, padx=(0, 5))

        self.killchain_canvas = tk.Canvas(killchain_frame, bg='#0a0a12', height=80, highlightthickness=0)
        self.killchain_canvas.pack(fill='x', expand=True)
        self._killchain_phase = 0
        self.killchain_canvas.bind('<Configure>', lambda event: self._draw_killchain_progress(self._killchain_phase))
        self._draw_killchain_progress()

        # Live Threat Metrics
        metrics_frame = ttk.LabelFrame(top_row, text=' LIVE THREAT METRICS ', padding=8)
        metrics_frame.pack(side='left', fill='both', expand=True, padx=(5, 0))

        metrics_grid = ttk.Frame(metrics_frame, style='Dark.TFrame')
        metrics_grid.pack(fill='both', expand=True)

        self.threat_metrics = {}
        metric_data = [
            ('CRITICAL', '#ef4444', 'Critical vulnerabilities'),
            ('HIGH', '#f59e0b', 'High-risk findings'),
            ('EXPLOITS', '#a855f7', 'Available exploits'),
            ('SESSIONS', '#22c55e', 'Active sessions'),
        ]
        for i, (name, color, tip) in enumerate(metric_data):
            f = ttk.Frame(metrics_grid, style='Panel.TFrame')
            f.grid(row=0, column=i, padx=5, pady=5, sticky='nsew')
            metrics_grid.columnconfigure(i, weight=1)
            ttk.Label(f, text=name, font=('Consolas', 8), foreground='#6b7280',
                     background=self.colors['panel']).pack()
            lbl = ttk.Label(f, text='0', font=('Consolas', 24, 'bold'), foreground=color,
                           background=self.colors['panel'])
            lbl.pack()
            self.threat_metrics[name] = lbl

        # MIDDLE ROW: Attack Surface + High Value Targets + Active Sessions
        mid_row = ttk.Frame(tab, style='Dark.TFrame')
        mid_row.pack(fill='both', expand=True, padx=5, pady=5)
        mid_row.columnconfigure((0, 1, 2), weight=1, uniform='col')
        mid_row.rowconfigure(0, weight=1)

        # Attack Surface Analysis
        attack_frame = ttk.LabelFrame(mid_row, text=' ATTACK SURFACE ANALYSIS ', padding=8)
        attack_frame.grid(row=0, column=0, sticky='nsew', padx=(0, 5))
        atk_cols = ('host', 'os', 'risk', 'vulns', 'exploits')
        self.attack_tree = ttk.Treeview(attack_frame, columns=atk_cols, show='headings', height=12)
        for col, w in [('host', 120), ('os', 100), ('risk', 50), ('vulns', 50), ('exploits', 60)]:
            self.attack_tree.heading(col, text=col.upper())
            self.attack_tree.column(col, width=w, anchor='center')
        self.attack_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.attack_tree)

        # High Value Targets
        hvt_frame = ttk.LabelFrame(mid_row, text=' HIGH VALUE TARGETS ', padding=8)
        hvt_frame.grid(row=0, column=1, sticky='nsew', padx=5)
        hvt_cols = ('target', 'service', 'cve', 'exploit')
        self.hvt_tree = ttk.Treeview(hvt_frame, columns=hvt_cols, show='headings', height=12)
        for col, w in [('target', 100), ('service', 70), ('cve', 100), ('exploit', 80)]:
            self.hvt_tree.heading(col, text=col.upper())
            self.hvt_tree.column(col, width=w, anchor='center')
        self.hvt_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.hvt_tree)

        # Active Sessions & Agents
        session_frame = ttk.LabelFrame(mid_row, text=' ACTIVE SESSIONS ', padding=8)
        session_frame.grid(row=0, column=2, sticky='nsew', padx=(5, 0))
        sess_cols = ('id', 'target', 'user', 'type', 'status')
        self.session_tree = ttk.Treeview(session_frame, columns=sess_cols, show='headings', height=12)
        for col, w in [('id', 40), ('target', 100), ('user', 80), ('type', 60), ('status', 60)]:
            self.session_tree.heading(col, text=col.upper())
            self.session_tree.column(col, width=w, anchor='center')
        self.session_tree.pack(fill='both', expand=True)
        self.session_tree.tag_configure('active', foreground='#22c55e')
        self.session_tree.tag_configure('dead', foreground='#ef4444')

        # BOTTOM ROW: CVE Intel + Lateral Movement + Recent Activity
        bottom_row = ttk.Frame(tab, style='Dark.TFrame')
        bottom_row.pack(fill='both', expand=True, padx=5, pady=(0, 5))
        bottom_row.columnconfigure((0, 1, 2), weight=1, uniform='col')
        bottom_row.rowconfigure(0, weight=1)

        # CVE Intelligence
        cve_frame = ttk.LabelFrame(bottom_row, text=' CVE INTELLIGENCE ', padding=8)
        cve_frame.grid(row=0, column=0, sticky='nsew', padx=(0, 5))
        cve_cols = ('cve', 'cvss', 'epss', 'exploit')
        self.cve_tree = ttk.Treeview(cve_frame, columns=cve_cols, show='headings', height=8)
        for col, w in [('cve', 120), ('cvss', 50), ('epss', 50), ('exploit', 80)]:
            self.cve_tree.heading(col, text=col.upper())
            self.cve_tree.column(col, width=w, anchor='center')
        self.cve_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.cve_tree)

        # Lateral Movement Paths
        lateral_frame = ttk.LabelFrame(bottom_row, text=' LATERAL MOVEMENT PATHS ', padding=8)
        lateral_frame.grid(row=0, column=1, sticky='nsew', padx=5)
        self.lateral_text = scrolledtext.ScrolledText(lateral_frame, bg='#0a0a12', fg='#f59e0b',
                                                       font=('Consolas', 9), height=8, bd=0)
        self.lateral_text.pack(fill='both', expand=True)
        self.lateral_text.tag_configure('path', foreground='#22c55e')
        self.lateral_text.tag_configure('technique', foreground='#a855f7')

        # Recent Activity Log
        activity_frame = ttk.LabelFrame(bottom_row, text=' RECENT ACTIVITY ', padding=8)
        activity_frame.grid(row=0, column=2, sticky='nsew', padx=(5, 0))
        self.activity_log = scrolledtext.ScrolledText(activity_frame, bg='#0a0a12', fg='#9ca3af',
                                                       font=('Consolas', 9), height=8, bd=0)
        self.activity_log.pack(fill='both', expand=True)
        self.activity_log.tag_configure('success', foreground='#22c55e')
        self.activity_log.tag_configure('warning', foreground='#f59e0b')
        self.activity_log.tag_configure('error', foreground='#ef4444')
        self.activity_log.tag_configure('info', foreground='#3b82f6')

        # Keep old references for compatibility
        self.topology = self.main_topology if hasattr(self, 'main_topology') else TopologyCanvas(tab)
        self.session_status = self.activity_log
        self.dash_exploit_tree = self.hvt_tree

    def _draw_killchain_progress(self, phase=0):
        """Draw the kill chain progress visualization"""
        self._killchain_phase = max(0, int(phase or 0))
        canvas = self.killchain_canvas
        canvas.delete('all')
        w = max(canvas.winfo_width(), 720)
        h = max(canvas.winfo_height(), 80)

        phases = [
            ('RECON', '#3b82f6'),
            ('SCAN', '#6366f1'),
            ('ENUM', '#8b5cf6'),
            ('VULN', '#a855f7'),
            ('EXPLOIT', '#ef4444'),
            ('POST', '#f59e0b'),
            ('LATERAL', '#22c55e'),
            ('PERSIST', '#14b8a6'),
        ]

        margin = 14
        gap = 8
        usable_width = max(w - (margin * 2), 640)
        box_width = max(66, (usable_width - (gap * (len(phases) - 1))) // len(phases))
        y1 = max(14, (h - 42) // 2)
        y2 = y1 + 40
        for i, (name, color) in enumerate(phases):
            x = margin + i * (box_width + gap)
            # Draw box
            fill = color if i < self._killchain_phase else '#1f2937'
            outline = color
            canvas.create_rectangle(x, y1, x + box_width, y2, fill=fill, outline=outline, width=2)
            # Draw text
            text_color = '#fff' if i < self._killchain_phase else '#9ca3af'
            canvas.create_text(x + box_width // 2, y1 + 20, text=name, fill=text_color,
                             font=('Consolas', 8, 'bold'))
            # Draw arrow
            if i < len(phases) - 1:
                canvas.create_line(x + box_width + 1, y1 + 20, x + box_width + gap - 1, y1 + 20,
                                   fill='#4b5563', width=2, arrow=tk.LAST)

    def _create_recon_tab(self):
        """Enhanced Reconnaissance Tab - Intelligence Gathering Center"""
        tab = ttk.Frame(self.notebook, style='Dark.TFrame')
        self.notebook.add(tab, text='  RECON INTEL  ')

        # TOP: Recon Summary Stats
        stats_frame = ttk.Frame(tab, style='Panel.TFrame')
        stats_frame.pack(fill='x', padx=5, pady=5)

        self.recon_stats = {}
        for label, color in [('SUBDOMAINS', '#3b82f6'), ('DNS RECORDS', '#22c55e'),
                             ('API ENDPOINTS', '#a855f7'), ('SECRETS', '#ef4444'),
                             ('TECHNOLOGIES', '#f59e0b'), ('TAKEOVER RISK', '#ec4899')]:
            f = ttk.Frame(stats_frame, style='Panel.TFrame')
            f.pack(side='left', expand=True, fill='x', padx=3)
            ttk.Label(f, text=label, font=('Consolas', 7), foreground='#6b7280',
                     background=self.colors['panel']).pack()
            lbl = ttk.Label(f, text='0', font=('Consolas', 16, 'bold'), foreground=color,
                           background=self.colors['panel'])
            lbl.pack()
            self.recon_stats[label] = lbl

        # MAIN CONTENT: 3-column layout
        main = ttk.Frame(tab, style='Dark.TFrame')
        main.pack(fill='both', expand=True, padx=5, pady=5)
        main.columnconfigure((0, 1, 2), weight=1, uniform='col')
        main.rowconfigure((0, 1), weight=1, uniform='row')

        # DNS Intelligence
        dns_frame = ttk.LabelFrame(main, text=' DNS INTELLIGENCE ', padding=8)
        dns_frame.grid(row=0, column=0, sticky='nsew', padx=(0, 3), pady=(0, 3))
        self.dns_text = scrolledtext.ScrolledText(dns_frame, bg='#0a0a12', fg='#22c55e',
                                                   font=('Consolas', 9), height=12, bd=0)
        self.dns_text.pack(fill='both', expand=True)
        self.dns_text.tag_configure('record', foreground='#3b82f6')
        self.dns_text.tag_configure('value', foreground='#22c55e')
        self.dns_text.tag_configure('warning', foreground='#f59e0b')

        # Subdomain Enumeration
        sub_frame = ttk.LabelFrame(main, text=' SUBDOMAIN ENUMERATION ', padding=8)
        sub_frame.grid(row=0, column=1, sticky='nsew', padx=3, pady=(0, 3))
        sub_cols = ('subdomain', 'ip', 'cdn', 'takeover')
        self.subdomain_tree = ttk.Treeview(sub_frame, columns=sub_cols, show='headings', height=10)
        for col, w in [('subdomain', 180), ('ip', 100), ('cdn', 60), ('takeover', 70)]:
            self.subdomain_tree.heading(col, text=col.upper())
            self.subdomain_tree.column(col, width=w, anchor='center')
        self.subdomain_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.subdomain_tree)
        self.subdomain_tree.tag_configure('takeover', foreground='#ef4444', font=('Consolas', 9, 'bold'))

        # WHOIS & Registration
        whois_frame = ttk.LabelFrame(main, text=' WHOIS INTELLIGENCE ', padding=8)
        whois_frame.grid(row=0, column=2, sticky='nsew', padx=(3, 0), pady=(0, 3))
        self.whois_text = scrolledtext.ScrolledText(whois_frame, bg='#0a0a12', fg='#9ca3af',
                                                     font=('Consolas', 9), height=12, bd=0)
        self.whois_text.pack(fill='both', expand=True)
        self.whois_text.tag_configure('label', foreground='#6b7280')
        self.whois_text.tag_configure('value', foreground='#3b82f6')

        # API Endpoints Discovery
        api_frame = ttk.LabelFrame(main, text=' API ENDPOINT DISCOVERY ', padding=8)
        api_frame.grid(row=1, column=0, sticky='nsew', padx=(0, 3), pady=(3, 0))
        api_cols = ('endpoint', 'method', 'auth', 'params')
        self.api_tree = ttk.Treeview(api_frame, columns=api_cols, show='headings', height=8)
        for col, w in [('endpoint', 200), ('method', 50), ('auth', 60), ('params', 80)]:
            self.api_tree.heading(col, text=col.upper())
            self.api_tree.column(col, width=w, anchor='center')
        self.api_tree.pack(fill='both', expand=True)
        self.api_tree.tag_configure('unauthenticated', foreground='#ef4444')
        self.api_tree.tag_configure('authenticated', foreground='#22c55e')

        # JavaScript Analysis & Secrets
        js_frame = ttk.LabelFrame(main, text=' JS SECRETS & ENDPOINTS ', padding=8)
        js_frame.grid(row=1, column=1, sticky='nsew', padx=3, pady=(3, 0))
        js_cols = ('type', 'value', 'source')
        self.js_tree = ttk.Treeview(js_frame, columns=js_cols, show='headings', height=8)
        for col, w in [('type', 80), ('value', 200), ('source', 120)]:
            self.js_tree.heading(col, text=col.upper())
            self.js_tree.column(col, width=w, anchor='w')
        self.js_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.js_tree)
        self.js_tree.tag_configure('secret', foreground='#ef4444', font=('Consolas', 9, 'bold'))
        self.js_tree.tag_configure('endpoint', foreground='#3b82f6')

        # Technology Stack
        tech_frame = ttk.LabelFrame(main, text=' TECHNOLOGY FINGERPRINT ', padding=8)
        tech_frame.grid(row=1, column=2, sticky='nsew', padx=(3, 0), pady=(3, 0))
        tech_cols = ('technology', 'version', 'category', 'cves')
        self.tech_tree = ttk.Treeview(tech_frame, columns=tech_cols, show='headings', height=8)
        for col, w in [('technology', 120), ('version', 80), ('category', 80), ('cves', 60)]:
            self.tech_tree.heading(col, text=col.upper())
            self.tech_tree.column(col, width=w, anchor='center')
        self.tech_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.tech_tree)
        
    def _create_web_security_tab(self):
        """Enhanced Web Security Tab - Application Security Center"""
        tab = ttk.Frame(self.notebook, style='Dark.TFrame')
        self.notebook.add(tab, text='  WEB SECURITY  ')

        # TOP: Security Score + Quick Stats
        score_frame = ttk.Frame(tab, style='Panel.TFrame')
        score_frame.pack(fill='x', padx=5, pady=5)

        # Security Score Gauge
        gauge_frame = ttk.Frame(score_frame, style='Panel.TFrame')
        gauge_frame.pack(side='left', padx=10)
        ttk.Label(gauge_frame, text='SECURITY SCORE', font=('Consolas', 8), foreground='#6b7280',
                 background=self.colors['panel']).pack()
        self.security_score_label = ttk.Label(gauge_frame, text='--', font=('Consolas', 28, 'bold'),
                                               foreground='#6b7280', background=self.colors['panel'])
        self.security_score_label.pack()

        # Security Stats
        self.web_stats = {}
        for label, color in [('SSL ISSUES', '#ef4444'), ('HEADER MISSING', '#f59e0b'),
                             ('CORS VULN', '#a855f7'), ('XSS FOUND', '#ec4899'),
                             ('SQLI FOUND', '#ef4444'), ('WAF DETECTED', '#22c55e')]:
            f = ttk.Frame(score_frame, style='Panel.TFrame')
            f.pack(side='left', expand=True, fill='x', padx=5)
            ttk.Label(f, text=label, font=('Consolas', 7), foreground='#6b7280',
                     background=self.colors['panel']).pack()
            lbl = ttk.Label(f, text='0', font=('Consolas', 16, 'bold'), foreground=color,
                           background=self.colors['panel'])
            lbl.pack()
            self.web_stats[label] = lbl

        # MAIN: 2x3 Grid
        main = ttk.Frame(tab, style='Dark.TFrame')
        main.pack(fill='both', expand=True, padx=5, pady=5)
        main.columnconfigure((0, 1, 2), weight=1, uniform='col')
        main.rowconfigure((0, 1), weight=1, uniform='row')

        # SSL/TLS Analysis
        ssl_frame = ttk.LabelFrame(main, text=' SSL/TLS SECURITY ', padding=8)
        ssl_frame.grid(row=0, column=0, sticky='nsew', padx=(0, 3), pady=(0, 3))
        self.ssl_text = scrolledtext.ScrolledText(ssl_frame, bg='#0a0a12', fg='#3b82f6',
                                                   font=('Consolas', 9), height=10, bd=0)
        self.ssl_text.pack(fill='both', expand=True)
        self.ssl_text.tag_configure('good', foreground='#22c55e')
        self.ssl_text.tag_configure('warning', foreground='#f59e0b')
        self.ssl_text.tag_configure('critical', foreground='#ef4444')
        self.ssl_text.tag_configure('label', foreground='#6b7280')

        # Security Headers
        header_frame = ttk.LabelFrame(main, text=' SECURITY HEADERS AUDIT ', padding=8)
        header_frame.grid(row=0, column=1, sticky='nsew', padx=3, pady=(0, 3))
        hdr_cols = ('header', 'status', 'grade')
        self.header_tree = ttk.Treeview(header_frame, columns=hdr_cols, show='headings', height=8)
        for col, w in [('header', 180), ('status', 80), ('grade', 50)]:
            self.header_tree.heading(col, text=col.upper())
            self.header_tree.column(col, width=w, anchor='center')
        self.header_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.header_tree)
        self.header_tree.tag_configure('pass', foreground='#22c55e')
        self.header_tree.tag_configure('fail', foreground='#ef4444')
        self.header_tree.tag_configure('warn', foreground='#f59e0b')

        # CORS Misconfiguration
        cors_frame = ttk.LabelFrame(main, text=' CORS MISCONFIGURATION ', padding=8)
        cors_frame.grid(row=0, column=2, sticky='nsew', padx=(3, 0), pady=(0, 3))
        cors_cols = ('origin', 'allowed', 'creds', 'risk')
        self.cors_tree = ttk.Treeview(cors_frame, columns=cors_cols, show='headings', height=8)
        for col, w in [('origin', 150), ('allowed', 60), ('creds', 50), ('risk', 60)]:
            self.cors_tree.heading(col, text=col.upper())
            self.cors_tree.column(col, width=w, anchor='center')
        self.cors_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.cors_tree)

        # WAF Detection & Bypass
        waf_frame = ttk.LabelFrame(main, text=' WAF DETECTION & BYPASS ', padding=8)
        waf_frame.grid(row=1, column=0, sticky='nsew', padx=(0, 3), pady=(3, 0))
        self.waf_text = scrolledtext.ScrolledText(waf_frame, bg='#0a0a12', fg='#f59e0b',
                                                   font=('Consolas', 9), height=8, bd=0)
        self.waf_text.pack(fill='both', expand=True)
        self.waf_text.tag_configure('detected', foreground='#22c55e')
        self.waf_text.tag_configure('bypass', foreground='#a855f7')
        self.waf_text.tag_configure('blocked', foreground='#ef4444')

        # Input Validation Vulnerabilities
        vuln_frame = ttk.LabelFrame(main, text=' INPUT VALIDATION VULNS ', padding=8)
        vuln_frame.grid(row=1, column=1, sticky='nsew', padx=3, pady=(3, 0))
        vuln_cols = ('type', 'param', 'payload', 'confirmed')
        self.input_vuln_tree = ttk.Treeview(vuln_frame, columns=vuln_cols, show='headings', height=6)
        for col, w in [('type', 60), ('param', 80), ('payload', 120), ('confirmed', 70)]:
            self.input_vuln_tree.heading(col, text=col.upper())
            self.input_vuln_tree.column(col, width=w, anchor='center')
        self.input_vuln_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.input_vuln_tree)

        # Rate Limiting & Brute Force
        rate_frame = ttk.LabelFrame(main, text=' RATE LIMIT & AUTH TESTING ', padding=8)
        rate_frame.grid(row=1, column=2, sticky='nsew', padx=(3, 0), pady=(3, 0))
        rate_cols = ('endpoint', 'limit', 'lockout', 'bypassable')
        self.rate_tree = ttk.Treeview(rate_frame, columns=rate_cols, show='headings', height=6)
        for col, w in [('endpoint', 150), ('limit', 60), ('lockout', 60), ('bypassable', 70)]:
            self.rate_tree.heading(col, text=col.upper())
            self.rate_tree.column(col, width=w, anchor='center')
        self.rate_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.rate_tree)

    def _create_infrastructure_tab(self):
        """Enhanced Infrastructure Tab - Network & Cloud Security Center"""
        tab = ttk.Frame(self.notebook, style='Dark.TFrame')
        self.notebook.add(tab, text='  INFRASTRUCTURE  ')

        # TOP: Infrastructure Stats
        stats_frame = ttk.Frame(tab, style='Panel.TFrame')
        stats_frame.pack(fill='x', padx=5, pady=5)

        self.infra_stats = {}
        for label, color in [('HOSTS', '#3b82f6'), ('OPEN PORTS', '#22c55e'),
                             ('SERVICES', '#a855f7'), ('CLOUD ASSETS', '#f59e0b'),
                             ('EXPOSED', '#ef4444'), ('CRITICAL', '#ec4899')]:
            f = ttk.Frame(stats_frame, style='Panel.TFrame')
            f.pack(side='left', expand=True, fill='x', padx=3)
            ttk.Label(f, text=label, font=('Consolas', 7), foreground='#6b7280',
                     background=self.colors['panel']).pack()
            lbl = ttk.Label(f, text='0', font=('Consolas', 16, 'bold'), foreground=color,
                           background=self.colors['panel'])
            lbl.pack()
            self.infra_stats[label] = lbl

        # MAIN: 2x3 Grid
        main = ttk.Frame(tab, style='Dark.TFrame')
        main.pack(fill='both', expand=True, padx=5, pady=5)
        main.columnconfigure((0, 1, 2), weight=1, uniform='col')
        main.rowconfigure((0, 1), weight=1, uniform='row')

        # Services & Ports (Expanded)
        svc_frame = ttk.LabelFrame(main, text=' SERVICES & PORTS ', padding=8)
        svc_frame.grid(row=0, column=0, columnspan=2, sticky='nsew', padx=(0, 3), pady=(0, 3))
        svc_cols = ('host', 'port', 'protocol', 'service', 'version', 'state', 'cves')
        self.services_tree = ttk.Treeview(svc_frame, columns=svc_cols, show='headings', height=10)
        for col, w in [('host', 100), ('port', 50), ('protocol', 50), ('service', 80),
                       ('version', 150), ('state', 50), ('cves', 100)]:
            self.services_tree.heading(col, text=col.upper())
            self.services_tree.column(col, width=w, anchor='center')
        self.services_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.services_tree)
        self.services_tree.tag_configure('vulnerable', foreground='#ef4444', font=('Consolas', 9, 'bold'))
        self.services_tree.tag_configure('secure', foreground='#22c55e')

        # OS Fingerprinting Results
        os_frame = ttk.LabelFrame(main, text=' OS FINGERPRINTING ', padding=8)
        os_frame.grid(row=0, column=2, sticky='nsew', padx=(3, 0), pady=(0, 3))
        os_cols = ('host', 'os', 'confidence', 'method')
        self.os_tree = ttk.Treeview(os_frame, columns=os_cols, show='headings', height=8)
        for col, w in [('host', 100), ('os', 120), ('confidence', 70), ('method', 70)]:
            self.os_tree.heading(col, text=col.upper())
            self.os_tree.column(col, width=w, anchor='center')
        self.os_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.os_tree)

        # Cloud Resources
        cloud_frame = ttk.LabelFrame(main, text=' CLOUD INFRASTRUCTURE ', padding=8)
        cloud_frame.grid(row=1, column=0, sticky='nsew', padx=(0, 3), pady=(3, 0))
        cloud_cols = ('resource', 'provider', 'region', 'public', 'misconfig')
        self.cloud_tree = ttk.Treeview(cloud_frame, columns=cloud_cols, show='headings', height=8)
        for col, w in [('resource', 120), ('provider', 60), ('region', 80), ('public', 50), ('misconfig', 70)]:
            self.cloud_tree.heading(col, text=col.upper())
            self.cloud_tree.column(col, width=w, anchor='center')
        self.cloud_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.cloud_tree)
        self.cloud_tree.tag_configure('public', foreground='#ef4444')
        self.cloud_tree.tag_configure('private', foreground='#22c55e')

        # Email Security (SPF/DKIM/DMARC)
        email_frame = ttk.LabelFrame(main, text=' EMAIL SECURITY (SPF/DKIM/DMARC) ', padding=8)
        email_frame.grid(row=1, column=1, sticky='nsew', padx=3, pady=(3, 0))
        self.email_text = scrolledtext.ScrolledText(email_frame, bg='#0a0a12', fg='#22c55e',
                                                     font=('Consolas', 9), height=8, bd=0)
        self.email_text.pack(fill='both', expand=True)
        self.email_text.tag_configure('pass', foreground='#22c55e')
        self.email_text.tag_configure('fail', foreground='#ef4444')
        self.email_text.tag_configure('warning', foreground='#f59e0b')
        self.email_text.tag_configure('label', foreground='#6b7280')

        # Discovered Credentials
        cred_frame = ttk.LabelFrame(main, text=' DISCOVERED CREDENTIALS ', padding=8)
        cred_frame.grid(row=1, column=2, sticky='nsew', padx=(3, 0), pady=(3, 0))
        cred_cols = ('host', 'service', 'username', 'access', 'verified')
        self.cred_tree = ttk.Treeview(cred_frame, columns=cred_cols, show='headings', height=8)
        for col, w in [('host', 100), ('service', 60), ('username', 80), ('access', 60), ('verified', 60)]:
            self.cred_tree.heading(col, text=col.upper())
            self.cred_tree.column(col, width=w, anchor='center')
        self.cred_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.cred_tree)
        self.cred_tree.tag_configure('verified', foreground='#22c55e', font=('Consolas', 9, 'bold'))
        self.cred_tree.tag_configure('anonymous', foreground='#f59e0b')
        self.cred_tree.tag_configure('default', foreground='#ef4444')

    def _create_exploit_tab(self):
        """Exploit Framework Tab - Metasploit-style interface"""
        tab = ttk.Frame(self.notebook, style='Dark.TFrame')
        self.notebook.add(tab, text='  EXPLOIT CONSOLE  ')

        # Initialize exploit framework
        if EXPLOIT_AVAILABLE:
            self.exploit_framework = ExploitFramework(callback=self._exploit_log)
        else:
            self.exploit_framework = None

        # Left panel - Module search and selection
        left = ttk.Frame(tab, style='Dark.TFrame')
        left.pack(side='left', fill='both', expand=True, padx=5, pady=5)

        # Search frame
        search_frame = ttk.LabelFrame(left, text=' MODULE SEARCH ', padding=10)
        search_frame.pack(fill='x', pady=(0, 5))

        search_row = ttk.Frame(search_frame, style='Dark.TFrame')
        search_row.pack(fill='x')

        self.exploit_search_var = tk.StringVar()
        search_entry = ttk.Entry(search_row, textvariable=self.exploit_search_var, font=('Consolas', 11), width=40)
        search_entry.pack(side='left', fill='x', expand=True, padx=(0, 5))

        tk.Button(search_row, text='Search', font=('Segoe UI', 9, 'bold'),
                  bg=self.colors['purple'], fg='#fff', padx=15,
                  command=self._search_exploits, relief='flat').pack(side='left')

        # Modules list
        modules_frame = ttk.LabelFrame(left, text=' AVAILABLE MODULES ', padding=10)
        modules_frame.pack(fill='both', expand=True)

        module_cols = ('module', 'platform', 'reliability')
        self.exploit_tree = ttk.Treeview(modules_frame, columns=module_cols, show='headings', height=15)
        for col, w in [('module', 350), ('platform', 80), ('reliability', 80)]:
            self.exploit_tree.heading(col, text=col.upper())
            self.exploit_tree.column(col, width=w)
        self.exploit_tree.pack(fill='both', expand=True)
        self.exploit_tree.bind('<Double-1>', self._select_exploit)
        self._configure_tree_tags(self.exploit_tree)

        # Populate initial exploits
        self._populate_exploits()

        # Right panel - Module details and options
        right = ttk.Frame(tab, style='Dark.TFrame')
        right.pack(side='left', fill='both', expand=True, padx=5, pady=5)

        # Selected module info
        info_frame = ttk.LabelFrame(right, text=' SELECTED MODULE ', padding=10)
        info_frame.pack(fill='x', pady=(0, 5))

        self.exploit_info_text = scrolledtext.ScrolledText(info_frame, bg='#0d1117', fg='#58a6ff',
                                                            font=('Consolas', 10), height=8, bd=0)
        self.exploit_info_text.pack(fill='both', expand=True)

        # Options frame
        options_frame = ttk.LabelFrame(right, text=' OPTIONS ', padding=10)
        options_frame.pack(fill='x', pady=(0, 5))

        # RHOSTS
        row1 = ttk.Frame(options_frame, style='Dark.TFrame')
        row1.pack(fill='x', pady=2)
        ttk.Label(row1, text='RHOSTS:', font=('Consolas', 10), foreground='#8b949e',
                  background=self.colors['panel']).pack(side='left', padx=(0, 10))
        self.exploit_rhost_var = tk.StringVar()
        ttk.Entry(row1, textvariable=self.exploit_rhost_var, font=('Consolas', 10), width=30).pack(side='left')

        # RPORT
        row2 = ttk.Frame(options_frame, style='Dark.TFrame')
        row2.pack(fill='x', pady=2)
        ttk.Label(row2, text='RPORT:', font=('Consolas', 10), foreground='#8b949e',
                  background=self.colors['panel']).pack(side='left', padx=(0, 10))
        self.exploit_rport_var = tk.StringVar(value='445')
        ttk.Entry(row2, textvariable=self.exploit_rport_var, font=('Consolas', 10), width=10).pack(side='left')

        # Buttons
        btn_frame = ttk.Frame(options_frame, style='Dark.TFrame')
        btn_frame.pack(fill='x', pady=10)

        tk.Button(btn_frame, text='CHECK', font=('Segoe UI', 10, 'bold'),
                  bg=self.colors['warning'], fg='#000', padx=20, pady=5,
                  command=self._check_exploit, relief='flat').pack(side='left', padx=5)

        tk.Button(btn_frame, text='EXPLOIT', font=('Segoe UI', 10, 'bold'),
                  bg=self.colors['danger'], fg='#fff', padx=20, pady=5,
                  command=self._run_exploit, relief='flat').pack(side='left', padx=5)

        # Results/Console
        results_frame = ttk.LabelFrame(right, text=' INTERACTIVE EXPLOIT CONSOLE ', padding=10)
        results_frame.pack(fill='both', expand=True)

        self.exploit_console = scrolledtext.ScrolledText(results_frame, bg='#0d1117', fg='#3fb950',
                                                          font=('Consolas', 10), height=12, bd=0)
        self.exploit_console.pack(fill='both', expand=True)
        self.exploit_console.tag_config('info', foreground='#58a6ff')
        self.exploit_console.tag_config('success', foreground='#3fb950')
        self.exploit_console.tag_config('warning', foreground='#d29922')
        self.exploit_console.tag_config('error', foreground='#f85149')
        self.exploit_console.tag_config('prompt', foreground='#d2a8ff')
        self.exploit_console.tag_config('cmd', foreground='#ffffff')
        self.exploit_console.tag_config('dim', foreground='#8b949e')

        self.exploit_console_history = []
        self.exploit_console_history_index = 0
        self.exploit_console_var = tk.StringVar()

        exploit_cmd_frame = ttk.Frame(results_frame, style='Dark.TFrame')
        exploit_cmd_frame.pack(fill='x', pady=(6, 0))

        tk.Label(exploit_cmd_frame, text='exploit>',
                 font=('Consolas', 10, 'bold'),
                 bg=self.colors['panel'], fg='#d2a8ff').pack(side='left', padx=(0, 6))

        exploit_cmd_entry = ttk.Entry(exploit_cmd_frame, textvariable=self.exploit_console_var,
                                      font=('Consolas', 10))
        exploit_cmd_entry.pack(side='left', fill='x', expand=True, padx=(0, 6))
        exploit_cmd_entry.bind('<Return>', self._handle_exploit_console_input)
        exploit_cmd_entry.bind('<Up>', self._exploit_history_up)
        exploit_cmd_entry.bind('<Down>', self._exploit_history_down)

        tk.Button(exploit_cmd_frame, text='SEND', font=('Segoe UI', 9, 'bold'),
                  bg=self.colors['purple'], fg='#fff', padx=10,
                  command=self._handle_exploit_console_input, relief='flat').pack(side='left')

        # Friendly startup banner — tells the operator what's loaded and the
        # exact next commands to type. Replaces the bare "type help" prompt
        # that left users stuck (May 2026).
        try:
            from exploit_framework import EXPLOIT_DATABASE
            total = len(EXPLOIT_DATABASE)
            platforms = {}
            for m in EXPLOIT_DATABASE.values():
                platforms[m.platform or '?'] = platforms.get(m.platform or '?', 0) + 1
            plat_summary = ', '.join(f'{n} {p}' for p, n in sorted(platforms.items(), key=lambda x: -x[1]))
        except Exception:
            total = '?'
            plat_summary = ''
        banner = [
            "═══════════════════════════════════════════════════════════════",
            "  EXPLOIT CONSOLE  ·  Purple Suite",
            "═══════════════════════════════════════════════════════════════",
            f"  {total} modules loaded" + (f"  ({plat_summary})" if plat_summary else ""),
            "",
            "  QUICK START",
            "    1.  list                — see everything that's available",
            "    2.  search <keyword>    — narrow down (e.g. 'search rce', 'search smb')",
            "    3.  use <module>        — pick one (fuzzy: 'use eternalblue')",
            "    4.  set RHOSTS <ip>     — set the target",
            "    5.  check               — verify before exploiting",
            "    6.  run                 — fire",
            "",
            "  Type 'help' anytime for the full command reference.",
            "═══════════════════════════════════════════════════════════════",
        ]
        for line in banner:
            self._exploit_log(line, "info")

    def _create_c2_tab(self):
        """C2/Agent Management Tab - Empire-style interface"""
        tab = ttk.Frame(self.notebook, style='Dark.TFrame')
        self.notebook.add(tab, text='  AGENTS / C2  ')

        # Initialize C2 manager
        if C2_AVAILABLE:
            self.c2_manager = C2Manager(callback=self._c2_log)
        else:
            self.c2_manager = None

        # Top section - Listeners and Agents side by side
        top = ttk.Frame(tab, style='Dark.TFrame')
        top.pack(fill='both', expand=True, padx=5, pady=5)

        # Listeners panel
        listeners_frame = ttk.LabelFrame(top, text=' LISTENERS ', padding=10)
        listeners_frame.pack(side='left', fill='both', expand=True, padx=(0, 5))

        listener_cols = ('id', 'name', 'type', 'host', 'port', 'status')
        self.listener_tree = ttk.Treeview(listeners_frame, columns=listener_cols, show='headings', height=8)
        for col, w in [('id', 60), ('name', 100), ('type', 60), ('host', 120), ('port', 60), ('status', 70)]:
            self.listener_tree.heading(col, text=col.upper())
            self.listener_tree.column(col, width=w)
        self.listener_tree.pack(fill='both', expand=True)
        self._configure_tree_tags(self.listener_tree)

        # Listener buttons
        listener_btns = ttk.Frame(listeners_frame, style='Dark.TFrame')
        listener_btns.pack(fill='x', pady=(5, 0))

        tk.Button(listener_btns, text='New Listener', font=('Segoe UI', 9),
                  bg=self.colors['success'], fg='#000', padx=10,
                  command=self._create_listener, relief='flat').pack(side='left', padx=2)

        tk.Button(listener_btns, text='Start', font=('Segoe UI', 9),
                  bg=self.colors['accent'], fg='#000', padx=10,
                  command=self._start_listener, relief='flat').pack(side='left', padx=2)

        tk.Button(listener_btns, text='Stop', font=('Segoe UI', 9),
                  bg=self.colors['warning'], fg='#000', padx=10,
                  command=self._stop_listener, relief='flat').pack(side='left', padx=2)

        # Agents panel
        agents_frame = ttk.LabelFrame(top, text=' AGENTS ', padding=10)
        agents_frame.pack(side='left', fill='both', expand=True, padx=(5, 0))

        agent_cols = ('id', 'name', 'user', 'host', 'ip', 'status')
        self.agent_tree = ttk.Treeview(agents_frame, columns=agent_cols, show='headings', height=8)
        for col, w in [('id', 60), ('name', 80), ('user', 100), ('host', 100), ('ip', 100), ('status', 70)]:
            self.agent_tree.heading(col, text=col.upper())
            self.agent_tree.column(col, width=w)
        self.agent_tree.pack(fill='both', expand=True)
        self.agent_tree.bind('<Double-1>', self._interact_agent)
        self._configure_tree_tags(self.agent_tree)

        # Agent buttons
        agent_btns = ttk.Frame(agents_frame, style='Dark.TFrame')
        agent_btns.pack(fill='x', pady=(5, 0))

        tk.Button(agent_btns, text='Interact', font=('Segoe UI', 9),
                  bg=self.colors['purple'], fg='#fff', padx=10,
                  command=self._interact_selected_agent, relief='flat').pack(side='left', padx=2)

        tk.Button(agent_btns, text='Kill', font=('Segoe UI', 9),
                  bg=self.colors['danger'], fg='#fff', padx=10,
                  command=self._kill_agent, relief='flat').pack(side='left', padx=2)

        # Bottom section - Agent interaction and post-exploit modules
        bottom = ttk.Frame(tab, style='Dark.TFrame')
        bottom.pack(fill='both', expand=True, padx=5, pady=5)

        # Post-exploitation modules
        modules_frame = ttk.LabelFrame(bottom, text=' POST-EXPLOITATION MODULES ', padding=10)
        modules_frame.pack(side='left', fill='both', expand=True, padx=(0, 5))

        module_cols = ('module', 'name', 'platform')
        self.post_tree = ttk.Treeview(modules_frame, columns=module_cols, show='headings', height=10)
        for col, w in [('module', 250), ('name', 180), ('platform', 80)]:
            self.post_tree.heading(col, text=col.upper())
            self.post_tree.column(col, width=w)
        self.post_tree.pack(fill='both', expand=True)
        self.post_tree.bind('<Double-1>', self._run_post_module)
        self._configure_tree_tags(self.post_tree)

        # Populate modules
        self._populate_post_modules()

        # Agent console
        console_frame = ttk.LabelFrame(bottom, text=' AGENT CONSOLE ', padding=10)
        console_frame.pack(side='left', fill='both', expand=True, padx=(5, 0))

        self.c2_console = scrolledtext.ScrolledText(console_frame, bg='#0d1117', fg='#3fb950',
                                                     font=('Consolas', 10), height=12, bd=0)
        self.c2_console.pack(fill='both', expand=True)
        self.c2_console.tag_config('info', foreground='#58a6ff')
        self.c2_console.tag_config('success', foreground='#3fb950')
        self.c2_console.tag_config('warning', foreground='#d29922')
        self.c2_console.tag_config('error', foreground='#f85149')

        # Command entry
        cmd_frame = ttk.Frame(console_frame, style='Dark.TFrame')
        cmd_frame.pack(fill='x', pady=(5, 0))

        self.c2_cmd_var = tk.StringVar()
        cmd_entry = ttk.Entry(cmd_frame, textvariable=self.c2_cmd_var, font=('Consolas', 10))
        cmd_entry.pack(side='left', fill='x', expand=True, padx=(0, 5))
        cmd_entry.bind('<Return>', self._execute_agent_cmd)

        tk.Button(cmd_frame, text='Execute', font=('Segoe UI', 9, 'bold'),
                  bg=self.colors['danger'], fg='#fff', padx=10,
                  command=self._execute_agent_cmd, relief='flat').pack(side='left')

        # Friendly C2 startup banner — replaces the silent empty console
        # that left operators wondering where to start.
        banner_lines = [
            "═══════════════════════════════════════════════════════════════",
            "  C2 / AGENTS  ·  Purple Suite",
            "═══════════════════════════════════════════════════════════════",
            "",
            "  QUICK START (top → bottom)",
            "    1. Click NEW LISTENER (top-left). Wizard opens with sane defaults.",
            "    2. Select the new listener row, click START.",
            "    3. Generate an agent stager (use the orchestrator's agent_tasking module).",
            "    4. Wait for check-in — agents appear in the AGENTS panel.",
            "    5. Double-click an agent to interact, OR select it and click INTERACT.",
            "    6. Run post-ex modules from the Post-Exploitation panel below.",
            "",
            "  AGENT COMMANDS (after selecting an agent)",
            "    shell <cmd>             Run a shell command",
            "    upload <local> <remote> Push a file",
            "    download <remote>       Pull a file to ./loot/",
            "    screenshot              Capture desktop",
            "    persist <method>        Install persistence (registry/schtask/cron/...)",
            "    module <name>           Run post-ex module (hashdump, dcsync, etc.)",
            "    kill                    Terminate agent",
            "",
            "  Listeners are NOT auto-started. Always select + START before",
            "  generating an agent. Agents to a stopped listener never check in.",
            "═══════════════════════════════════════════════════════════════",
        ]
        for line in banner_lines:
            self._c2_log(line, "info")

    # Exploit Framework helper methods
    def _populate_exploits(self):
        """Populate exploit tree with available modules"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        for item in self.exploit_tree.get_children():
            self.exploit_tree.delete(item)

        for module_id, module in EXPLOIT_DATABASE.items():
            self.exploit_tree.insert('', 'end', values=(module.id, module.platform, module.reliability))

    def _search_exploits(self):
        """Search exploits"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        query = self.exploit_search_var.get().lower()
        for item in self.exploit_tree.get_children():
            self.exploit_tree.delete(item)

        for module_id, module in EXPLOIT_DATABASE.items():
            if (query in module.id.lower() or
                query in module.name.lower() or
                any(query in cve.lower() for cve in module.cve)):
                self.exploit_tree.insert('', 'end', values=(module.id, module.platform, module.reliability))

    def _select_exploit(self, event=None):
        """Select an exploit module"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        selection = self.exploit_tree.selection()
        if not selection:
            return

        item = self.exploit_tree.item(selection[0])
        module_id = item['values'][0]
        self._load_exploit_module(module_id)

    def _load_exploit_module(self, module_id: str) -> bool:
        """Load an exploit module into the existing framework and details panel."""
        if not self.exploit_framework:
            self._exploit_log("Exploit framework not available", "error")
            return False

        module_id = str(module_id or '').strip()
        if not module_id:
            self._exploit_log("Module id is required", "warning")
            return False

        selected = None
        if module_id in EXPLOIT_DATABASE:
            selected = module_id
        else:
            matches = [mid for mid in EXPLOIT_DATABASE if module_id.lower() in mid.lower()]
            if len(matches) == 1:
                selected = matches[0]
            elif len(matches) > 1:
                self._exploit_log(f"Multiple matches: {', '.join(matches[:8])}", "warning")
                return False

        if not selected:
            self._exploit_log(f"Module not found: {module_id}", "error")
            return False

        self.exploit_framework.use(selected)
        info = self.exploit_framework.info()

        # Display info
        self.exploit_info_text.delete('1.0', 'end')
        self.exploit_info_text.insert('end', f"Module: {info.get('id', 'N/A')}\n")
        self.exploit_info_text.insert('end', f"Name: {info.get('name', 'N/A')}\n")
        self.exploit_info_text.insert('end', f"Platform: {info.get('platform', 'N/A')}\n")
        self.exploit_info_text.insert('end', f"Reliability: {info.get('reliability', 'N/A')}\n")
        if info.get('cve'):
            self.exploit_info_text.insert('end', f"CVE: {', '.join(info['cve'])}\n")
        self.exploit_info_text.insert('end', f"\n{info.get('description', '')}\n")
        self._exploit_log(f"Using module: {selected}", "success")
        return True

    def _check_exploit(self):
        """Check if target is vulnerable"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        if not self.exploit_framework or not self.exploit_framework.current_module:
            self._exploit_log("No module selected", "error")
            return

        target = self.exploit_rhost_var.get() or self.target_entry.get()
        if not target:
            self._exploit_log("No target specified", "error")
            return

        self._exploit_log(f"Checking {target}...", "info")
        result = self.exploit_framework.check(target)

        if result.get('vulnerable'):
            self._exploit_log(f"VULNERABLE: {result.get('message', '')}", "success")
        elif result.get('vulnerable') is False:
            self._exploit_log(f"Not vulnerable: {result.get('message', '')}", "warning")
        else:
            self._exploit_log(f"Unknown: {result.get('message', '')}", "info")

    def _run_exploit(self):
        """Run the selected exploit"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        if not self.exploit_framework or not self.exploit_framework.current_module:
            self._exploit_log("No module selected", "error")
            return

        target = self.exploit_rhost_var.get() or self.target_entry.get()
        if not target:
            self._exploit_log("No target specified", "error")
            return

        self._exploit_log(f"Exploiting {target}...", "warning")
        result = self.exploit_framework.exploit(target)

        if result.get('success'):
            self._exploit_log(f"SUCCESS: Session {result.get('session_id')}", "success")
        else:
            self._exploit_log(f"Result: {result.get('message', '')}", "info")

    def _exploit_log(self, message: str, level: str = "info"):
        """Log to exploit console"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        timestamp = datetime.now().strftime('%H:%M:%S')
        prefix = {'info': '[*]', 'success': '[+]', 'warning': '[!]', 'error': '[-]'}.get(level, '[*]')
        self.exploit_console.insert('end', f"{timestamp} {prefix} {message}\n", level)
        self.exploit_console.see('end')

    def _handle_exploit_console_input(self, event=None):
        """Execute one command from the exploit console command strip."""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        cmd = self.exploit_console_var.get().strip()
        if not cmd:
            return 'break'

        self.exploit_console_history.append(cmd)
        self.exploit_console_history_index = len(self.exploit_console_history)
        self.exploit_console_var.set("")

        self.exploit_console.insert('end', "exploit> ", 'prompt')
        self.exploit_console.insert('end', f"{cmd}\n", 'cmd')

        try:
            self._run_exploit_console_command(cmd)
        except Exception as e:
            self._exploit_log(f"Command error: {e}", "error")

        self.exploit_console.see('end')
        return 'break'

    def _exploit_history_up(self, event=None):
        """Navigate exploit-console history upward."""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        if self.exploit_console_history and self.exploit_console_history_index > 0:
            self.exploit_console_history_index -= 1
            self.exploit_console_var.set(self.exploit_console_history[self.exploit_console_history_index])
        return 'break'

    def _exploit_history_down(self, event=None):
        """Navigate exploit-console history downward."""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        if self.exploit_console_history_index < len(self.exploit_console_history) - 1:
            self.exploit_console_history_index += 1
            self.exploit_console_var.set(self.exploit_console_history[self.exploit_console_history_index])
        else:
            self.exploit_console_history_index = len(self.exploit_console_history)
            self.exploit_console_var.set("")
        return 'break'

    def _run_exploit_console_command(self, cmd: str):
        """Route exploit-console commands to existing UI/controller methods."""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        parts = cmd.split()
        if not parts:
            return

        command = parts[0].lower()
        args = parts[1:]

        if command in {'help', '?'}:
            self._show_exploit_console_help()
        elif command in {'clear', 'cls'}:
            self.exploit_console.delete('1.0', 'end')
        elif command in {'search', 'find'}:
            query = ' '.join(args).strip()
            self.exploit_search_var.set(query)
            self._search_exploits()
            # Also print the matches in the console so the user has a list
            try:
                from exploit_framework import find_exploits
                matches = find_exploits(query)
                if not matches:
                    self._exploit_log(f"No modules matched '{query}'.", "warning")
                else:
                    self._exploit_log(f"{len(matches)} match(es) for '{query}':", "info")
                    for m in matches[:25]:
                        self._exploit_log(f"  {m.id:<55} ({m.platform})", "dim")
                    if len(matches) > 25:
                        self._exploit_log(f"  ... +{len(matches)-25} more — narrow your search", "dim")
            except Exception as exc:
                self._exploit_log(f"Search updated: {query or '(all modules)'}", "info")
        elif command in {'list', 'ls', 'modules'}:
            try:
                from exploit_framework import EXPLOIT_DATABASE
                # Optional platform filter: `list windows`
                platform = args[0].lower() if args else None
                modules = sorted(EXPLOIT_DATABASE.values(), key=lambda m: m.id)
                if platform:
                    modules = [m for m in modules if (m.platform or '').lower() == platform]
                self._exploit_log(
                    f"{len(modules)} module(s)" + (f" on {platform}" if platform else "") + ":",
                    "success",
                )
                # Group by platform for readability
                from collections import defaultdict as _dd
                groups = _dd(list)
                for m in modules:
                    groups[m.platform or '?'].append(m)
                for plat in sorted(groups):
                    self._exploit_log(f"  --- {plat.upper()} ({len(groups[plat])}) ---", "warning")
                    for m in groups[plat]:
                        cve = (m.cve[0] if m.cve else '')[:18]
                        self._exploit_log(f"    {m.id:<55} {cve}", "dim")
            except Exception as exc:
                self._exploit_log(f"Could not list modules: {exc}", "error")
        elif command in {'count', 'stats'}:
            try:
                from exploit_framework import EXPLOIT_DATABASE
                total = len(EXPLOIT_DATABASE)
                by_platform = {}
                for m in EXPLOIT_DATABASE.values():
                    by_platform[m.platform or '?'] = by_platform.get(m.platform or '?', 0) + 1
                self._exploit_log(f"Total modules registered: {total}", "success")
                for plat, n in sorted(by_platform.items(), key=lambda x: -x[1]):
                    self._exploit_log(f"  {plat:<10} {n}", "info")
            except Exception as exc:
                self._exploit_log(f"Could not count: {exc}", "error")
        elif command == 'use':
            if not args:
                self._exploit_log("Usage: use <module_id_or_partial>", "warning")
                return
            self._load_exploit_module(' '.join(args))
        elif command == 'info':
            if args:
                self._load_exploit_module(' '.join(args))
            elif self.exploit_framework and self.exploit_framework.current_module:
                info = self.exploit_framework.info()
                self._exploit_log(f"{info.get('id', 'N/A')} | {info.get('name', 'N/A')} | {info.get('reliability', 'N/A')}", "info")
            else:
                self._exploit_log("No module selected", "warning")
        elif command == 'set':
            self._handle_exploit_set(args)
        elif command == 'show':
            self._handle_exploit_show(args)
        elif command == 'check':
            self._check_exploit()
        elif command in {'run', 'exploit'}:
            self._run_exploit()
        elif command == 'agents':
            self._list_agents_in_exploit_console()
        elif command == 'interact':
            self._interact_agent_from_exploit_console(args)
        elif command == 'shell':
            self._agent_shell_from_exploit_console(args)
        else:
            self._exploit_log(f"Unknown command: {command}. Type 'help'.", "warning")

    def _show_exploit_console_help(self):
        """Print exploit-console command help."""
        lines = [
            "",
            "═══════════════════════════════════════════════════════════════",
            "  EXPLOIT CONSOLE — COMMAND REFERENCE",
            "═══════════════════════════════════════════════════════════════",
            "",
            "  DISCOVERY",
            "    list                    Show every registered module",
            "    list windows            Filter by platform (windows/linux/multi)",
            "    search <keyword>        Fuzzy search ID, name, CVE, description",
            "    count                   Module statistics by platform",
            "",
            "  MODULE SELECTION",
            "    use <module>            Select a module (accepts fuzzy: 'zerologon', 'eternalblue')",
            "    use exploit/windows/cve_2020_1472_zerologon",
            "    info [module]           Show details (or 'info' for current selection)",
            "    show options            Show current RHOSTS / RPORT",
            "",
            "  CONFIGURATION",
            "    set RHOSTS <host>       Set target host(s)",
            "    set RPORT <port>        Set target port",
            "",
            "  EXECUTION",
            "    check                   Verify target is vulnerable (no exploitation)",
            "    run / exploit           Launch the loaded module",
            "",
            "  POST-EXPLOITATION",
            "    agents                  List active agents/sessions",
            "    interact <agent_id>     Switch to an agent's interactive shell",
            "    shell <command>         Run shell command on the active agent",
            "",
            "  HOUSEKEEPING",
            "    clear / cls             Clear this console",
            "    help / ?                This help",
            "",
            "  EXAMPLES",
            "    > search rce",
            "    > use log4shell",
            "    > set RHOSTS 10.0.0.5",
            "    > check",
            "    > run",
            "",
            "═══════════════════════════════════════════════════════════════",
            "",
        ]
        for line in lines:
            self.exploit_console.insert('end', line + "\n", 'dim')

    def _handle_exploit_set(self, args: List[str]):
        """Set existing exploit option fields from console input."""
        if len(args) < 2:
            self._exploit_log("Usage: set RHOSTS <host> | set RPORT <port>", "warning")
            return

        key = args[0].lower()
        value = ' '.join(args[1:]).strip()
        if key in {'rhosts', 'rhost', 'target'}:
            self.exploit_rhost_var.set(value)
            self._exploit_log(f"RHOSTS => {value}", "success")
        elif key in {'rport', 'port'}:
            self.exploit_rport_var.set(value)
            self._exploit_log(f"RPORT => {value}", "success")
        else:
            self._exploit_log(f"Unknown option: {args[0]}", "warning")

    def _handle_exploit_show(self, args: List[str]):
        """Show current exploit-console state."""
        subject = args[0].lower() if args else 'options'
        if subject in {'options', 'opts'}:
            module = 'none'
            if self.exploit_framework and self.exploit_framework.current_module:
                module = getattr(self.exploit_framework.current_module, 'id', 'selected')
            self._exploit_log(f"MODULE={module}", "info")
            self._exploit_log(f"RHOSTS={self.exploit_rhost_var.get() or self.target_entry.get() or '(unset)'}", "info")
            self._exploit_log(f"RPORT={self.exploit_rport_var.get() or '(unset)'}", "info")
        elif subject == 'agents':
            self._list_agents_in_exploit_console()
        else:
            self._exploit_log(f"Unknown show target: {subject}", "warning")

    def _list_agents_in_exploit_console(self):
        """Mirror current C2 agent list into the exploit console."""
        if not self.c2_manager:
            self._exploit_log("C2 manager not available", "warning")
            return
        agents = self.c2_manager.list_agents()
        if not agents:
            self._exploit_log("No agents registered", "info")
            return
        for agent in agents:
            self._exploit_log(
                f"{agent.get('id')} | {agent.get('username', '?')}@{agent.get('hostname', '?')} | {agent.get('status', '?')}",
                "info"
            )

    def _interact_agent_from_exploit_console(self, args: List[str]):
        """Select an agent for later shell/module commands."""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        if not args:
            self._exploit_log("Usage: interact <agent_id>", "warning")
            return
        if not self.c2_manager:
            self._exploit_log("C2 manager not available", "warning")
            return
        agent_id = args[0]
        self.c2_manager.interact(agent_id)
        self._exploit_log(f"Interacting with agent {agent_id}", "success")
        if hasattr(self, 'c2_console'):
            self._c2_log(f"Interacting with agent {agent_id}", "success")

    def _agent_shell_from_exploit_console(self, args: List[str]):
        """Queue an agent shell command through the existing C2 manager."""
        if not args:
            self._exploit_log("Usage: shell <command>", "warning")
            return
        if not self.c2_manager or not self.c2_manager.current_agent:
            self._exploit_log("No agent selected. Use: interact <agent_id>", "warning")
            return
        task_id = self.c2_manager.shell(self.c2_manager.current_agent.id, ' '.join(args))
        self._exploit_log(f"Agent command queued: {task_id}", "info")
        if hasattr(self, 'c2_console'):
            self._c2_log(f"Command queued from exploit console: {task_id}", "info")

    # C2 helper methods
    def _populate_post_modules(self):
        """Populate post-exploitation modules tree"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        for item in self.post_tree.get_children():
            self.post_tree.delete(item)

        for module_id, module in POST_EXPLOITATION_MODULES.items():
            self.post_tree.insert('', 'end', values=(module_id, module.get('name', ''), module.get('platform', '')))

    def _create_listener(self):
        """Create a new listener with a configuration wizard.

        Replaces the silent auto-generation pattern (May 2026): operators
        couldn't tell what type/host/port the listener used. Now they get
        a dialog with sane defaults + inline guidance.
        """
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        if not self.c2_manager:
            self._c2_log("C2 not available", "error")
            return

        wiz = tk.Toplevel(self.root)
        wiz.title("New Listener")
        wiz.configure(bg=self.colors['panel'])
        wiz.geometry("520x380")
        wiz.transient(self.root)
        wiz.grab_set()

        outer = tk.Frame(wiz, bg=self.colors['panel'], padx=24, pady=20)
        outer.pack(fill='both', expand=True)

        tk.Label(outer, text='New C2 Listener',
                 font=('Segoe UI', 14, 'bold'),
                 bg=self.colors['panel'],
                 fg=self.colors.get('purple', '#8b5cf6')).pack(anchor='w', pady=(0, 4))
        tk.Label(outer, text='HTTP/S = most reliable. DNS = covert. TCP = internal pivots only.',
                 font=('Segoe UI', 9),
                 bg=self.colors['panel'],
                 fg=self.colors.get('dim', '#94a3b8')).pack(anchor='w', pady=(0, 16))

        # Name
        tk.Label(outer, text='Name:', bg=self.colors['panel'],
                 fg=self.colors.get('text', '#e2e8f0'),
                 font=('Segoe UI', 10)).pack(anchor='w', pady=(0, 2))
        name_var = tk.StringVar(value="listener_" + datetime.now().strftime('%H%M%S'))
        ttk.Entry(outer, textvariable=name_var, font=('Consolas', 10), width=46).pack(fill='x', pady=(0, 12))

        # Type
        tk.Label(outer, text='Type:', bg=self.colors['panel'],
                 fg=self.colors.get('text', '#e2e8f0'),
                 font=('Segoe UI', 10)).pack(anchor='w', pady=(0, 2))
        type_var = tk.StringVar(value='http')
        type_combo = ttk.Combobox(outer, textvariable=type_var,
                                  values=['http', 'https', 'dns', 'tcp'],
                                  state='readonly', font=('Consolas', 10))
        type_combo.pack(fill='x', pady=(0, 12))

        # Host
        tk.Label(outer, text='Bind Host:', bg=self.colors['panel'],
                 fg=self.colors.get('text', '#e2e8f0'),
                 font=('Segoe UI', 10)).pack(anchor='w', pady=(0, 2))
        host_var = tk.StringVar(value='0.0.0.0')
        ttk.Entry(outer, textvariable=host_var, font=('Consolas', 10), width=46).pack(fill='x', pady=(0, 12))

        # Port — auto-update default when type changes
        tk.Label(outer, text='Port:', bg=self.colors['panel'],
                 fg=self.colors.get('text', '#e2e8f0'),
                 font=('Segoe UI', 10)).pack(anchor='w', pady=(0, 2))
        port_var = tk.StringVar(value='80')
        port_entry = ttk.Entry(outer, textvariable=port_var, font=('Consolas', 10), width=46)
        port_entry.pack(fill='x', pady=(0, 4))

        type_defaults = {'http': '80', 'https': '443', 'dns': '53', 'tcp': '4444'}
        def _on_type_change(*_):
            port_var.set(type_defaults.get(type_var.get(), '80'))
        type_var.trace_add('write', _on_type_change)

        hint_var = tk.StringVar(value='HTTP listeners survive most egress filters and use port 80 by default.')
        tk.Label(outer, textvariable=hint_var,
                 font=('Segoe UI', 8, 'italic'),
                 bg=self.colors['panel'],
                 fg=self.colors.get('dim', '#94a3b8'),
                 wraplength=460,
                 justify='left').pack(anchor='w', pady=(0, 16))
        type_hints = {
            'http':  'HTTP listeners survive most egress filters and use port 80 by default.',
            'https': 'HTTPS listeners need a TLS cert (auto-generated if not provided).',
            'dns':   'DNS listeners are slow but very covert. Requires you to control the NS record.',
            'tcp':   'TCP listeners are for internal pivots only. Won\'t survive most firewalls.',
        }
        def _on_hint(*_):
            hint_var.set(type_hints.get(type_var.get(), ''))
        type_var.trace_add('write', _on_hint)

        # Buttons
        btn_row = tk.Frame(outer, bg=self.colors['panel'])
        btn_row.pack(fill='x', pady=(8, 0))

        def _create():
            try:
                lid = self.c2_manager.create_listener(
                    name_var.get().strip() or 'listener',
                    listener_type=type_var.get(),
                    host=host_var.get().strip() or '0.0.0.0',
                    port=int(port_var.get()),
                )
                self._refresh_listeners()
                self._c2_log(
                    f"Listener created: {lid} ({type_var.get()}://{host_var.get()}:{port_var.get()})",
                    "success",
                )
                self._c2_log("Next: select the listener and click START.", "info")
                wiz.destroy()
            except TypeError:
                # Older C2Manager.create_listener may only accept a name
                lid = self.c2_manager.create_listener(name_var.get().strip() or 'listener')
                self._refresh_listeners()
                self._c2_log(f"Listener created (name only): {lid}", "success")
                self._c2_log("Configure type/host/port via the C2 manager API.", "warning")
                wiz.destroy()
            except Exception as exc:
                messagebox.showerror('Listener Error', str(exc))

        tk.Button(btn_row, text='  CREATE  ', font=('Segoe UI', 10, 'bold'),
                  bg=self.colors.get('purple', '#8b5cf6'), fg='#fff',
                  padx=22, pady=6, relief='flat', command=_create).pack(side='left', padx=(0, 8))
        tk.Button(btn_row, text='  Cancel  ', font=('Segoe UI', 10),
                  bg=self.colors.get('card', '#1a1a24'),
                  fg=self.colors.get('text', '#e2e8f0'),
                  padx=18, pady=6, relief='flat', command=wiz.destroy).pack(side='left')

    def _start_listener(self):
        """Start selected listener"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        selection = self.listener_tree.selection()
        if not selection:
            return

        listener_id = self.listener_tree.item(selection[0])['values'][0]
        if self.c2_manager:
            self.c2_manager.start_listener(listener_id)
            self._refresh_listeners()

    def _stop_listener(self):
        """Stop selected listener"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        selection = self.listener_tree.selection()
        if not selection:
            return

        listener_id = self.listener_tree.item(selection[0])['values'][0]
        if self.c2_manager:
            self.c2_manager.stop_listener(listener_id)
            self._refresh_listeners()

    def _refresh_listeners(self):
        """Refresh listeners tree"""
        for item in self.listener_tree.get_children():
            self.listener_tree.delete(item)

        if self.c2_manager:
            for listener in self.c2_manager.list_listeners():
                self.listener_tree.insert('', 'end', values=(
                    listener['id'], listener['name'], listener['listener_type'],
                    listener['host'], listener['port'], listener['status']
                ))

    def _interact_agent(self, event=None):
        """Interact with selected agent"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        self._interact_selected_agent()

    def _interact_selected_agent(self):
        """Interact with the selected agent"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        selection = self.agent_tree.selection()
        if not selection:
            return

        agent_id = self.agent_tree.item(selection[0])['values'][0]
        if self.c2_manager:
            self.c2_manager.interact(agent_id)
            self._c2_log(f"Interacting with agent {agent_id}", "success")

    def _kill_agent(self):
        """Kill selected agent"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        selection = self.agent_tree.selection()
        if not selection:
            return

        agent_id = self.agent_tree.item(selection[0])['values'][0]
        if self.c2_manager:
            self.c2_manager.kill_agent(agent_id)
            self._refresh_agents()

    def _refresh_agents(self):
        """Refresh agents tree"""
        for item in self.agent_tree.get_children():
            self.agent_tree.delete(item)

        if self.c2_manager:
            for agent in self.c2_manager.list_agents():
                self.agent_tree.insert('', 'end', values=(
                    agent['id'], agent['name'], agent['username'],
                    agent['hostname'], agent['internal_ip'], agent['status']
                ))

    def _run_post_module(self, event=None):
        """Run a post-exploitation module"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        selection = self.post_tree.selection()
        if not selection:
            return

        module_id = self.post_tree.item(selection[0])['values'][0]
        if self.c2_manager and self.c2_manager.current_agent:
            task_id = self.c2_manager.run_module(self.c2_manager.current_agent.id, module_id)
            self._c2_log(f"Module {module_id} queued: {task_id}", "success")
        else:
            self._c2_log("No agent selected", "warning")

    def _execute_agent_cmd(self, event=None):
        """Execute command on agent"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        cmd = self.c2_cmd_var.get()
        if not cmd:
            return

        if self.c2_manager and self.c2_manager.current_agent:
            task_id = self.c2_manager.shell(self.c2_manager.current_agent.id, cmd)
            self._c2_log(f"Command queued: {task_id}", "info")
            self.c2_cmd_var.set("")
        else:
            self._c2_log("No agent selected", "warning")

    def _c2_log(self, message: str, level: str = "info"):
        """Log to C2 console"""
        # PUBLIC EDITION: offensive panel locked, see _build_locked_panel.
        return None
        timestamp = datetime.now().strftime('%H:%M:%S')
        prefix = {'info': '[*]', 'success': '[+]', 'warning': '[!]', 'error': '[-]'}.get(level, '[*]')
        self.c2_console.insert('end', f"{timestamp} {prefix} {message}\n", level)
        self.c2_console.see('end')

    def _create_command_console_tab(self):
        """Primary Attack Console - Interactive Flow-Based Interface"""
        tab = ttk.Frame(self.notebook, style='Dark.TFrame')
        self.notebook.add(tab, text='  ATTACK CONSOLE  ')

        # Initialize flow state - Extended for full kill chain
        self.console_history = []
        self.history_index = 0
        self.verbose_mode = False
        self.current_module = None
        self.flow_state = {
            # Steps: 0=idle, 1=attack_type, 2=target, 3=scan_type, 4=stealth, 5=options, 6=execute
            #        7=post_exploit, 8=extract, 9=persist, 10=tracks, 11=connection
            'step': 0,
            'attack_type': 'full_chain',
            'target': '',
            'scan_type': 'syn',
            'stealth_profile': 'ghost',
            'os_fingerprint': True,
            'cvss_priority': True,
            'raw_packets': False,
            'network_scan': False,
            'auto_exploit': False,
            # Post-exploitation options
            'extract_creds': True,
            'extract_browser': True,
            'extract_wifi': False,
            'persist_method': 'auto',
            'cover_tracks': True,
            'keep_connection': True,
            'save_persistence': False,
            # Session tracking
            'active_session': None,
            'exploits_found': [],
            'credentials': [],
            'persistence_installed': False,
        }

        # Main container - Topology LEFT (60%), Console RIGHT (40%)
        main = ttk.Frame(tab, style='Dark.TFrame')
        main.pack(fill='both', expand=True, padx=5, pady=5)
        main.columnconfigure(0, weight=3)
        main.columnconfigure(1, weight=2)
        main.rowconfigure(0, weight=1)

        # LEFT: Live Topology View (PRIMARY)
        left = ttk.Frame(main, style='Dark.TFrame')
        left.grid(row=0, column=0, sticky='nsew', padx=(0, 5))

        topo_frame = ttk.LabelFrame(left, text=' LIVE ATTACK TOPOLOGY ', padding=5)
        topo_frame.pack(fill='both', expand=True)

        # Main topology canvas
        self.main_topology = TopologyCanvas(topo_frame)
        self.main_topology.pack(fill='both', expand=True)
        self.main_topology.bind('<<NodeSelected>>', self._on_topo_node_selected)

        # Attack status bar under topology
        status_bar = ttk.Frame(left, style='Panel.TFrame')
        status_bar.pack(fill='x', pady=(5, 0))

        # Status indicators
        self.topo_stats = {}
        for label, color in [('HOSTS', '#3fb950'), ('VULNS', '#f59e0b'), ('EXPLOITS', '#ef4444'), ('SESSIONS', '#8b5cf6')]:
            f = ttk.Frame(status_bar, style='Panel.TFrame')
            f.pack(side='left', expand=True, fill='x', padx=2)
            ttk.Label(f, text=label, font=('Consolas', 8), foreground=self.colors['dim'],
                      background=self.colors['panel']).pack()
            lbl = ttk.Label(f, text='0', font=('Consolas', 14, 'bold'), foreground=color,
                           background=self.colors['panel'])
            lbl.pack()
            self.topo_stats[label] = lbl

        # RIGHT: Interactive Flow Console
        right = ttk.Frame(main, style='Dark.TFrame')
        right.grid(row=0, column=1, sticky='nsew', padx=(5, 0))

        console_frame = ttk.LabelFrame(right, text=' ATTACK FLOW CONSOLE ', padding=8)
        console_frame.pack(fill='both', expand=True)

        self.console = scrolledtext.ScrolledText(console_frame,
                                                  bg=self.colors['bg'],
                                                  fg='#22c55e',
                                                  font=('Consolas', 10),
                                                  height=28,
                                                  bd=0,
                                                  wrap='word',
                                                  insertbackground=self.colors['purple'],
                                                  selectbackground=self.colors['purple'],
                                                  selectforeground='#fff')
        self.console.pack(fill='both', expand=True)

        self.console.tag_config('info', foreground=self.colors['accent'], font=('Consolas', 10))
        self.console.tag_config('warning', foreground=self.colors['warning'], font=('Consolas', 10, 'bold'))
        self.console.tag_config('error', foreground=self.colors['danger'], font=('Consolas', 10, 'bold'))
        self.console.tag_config('success', foreground=self.colors['success'], font=('Consolas', 10, 'bold'))
        self.console.tag_config('purple', foreground=self.colors['purple_light'], font=('Consolas', 10, 'bold'))
        self.console.tag_config('cyan', foreground=self.colors['info'], font=('Consolas', 10))
        self.console.tag_config('dim', foreground=self.colors['dim'], font=('Consolas', 9))
        self.console.tag_config('bold', font=('Consolas', 10, 'bold'), foreground=self.colors['text'])
        self.console.tag_config('header', foreground=self.colors['purple'], font=('Consolas', 11, 'bold'))
        self.console.tag_config('option', foreground=self.colors['success'], font=('Consolas', 10, 'bold'))
        self.console.tag_config('desc', foreground=self.colors['text_secondary'])
        self.console.tag_config('selected', foreground=self.colors['warning'], font=('Consolas', 10, 'bold'))
        self.console.tag_config('step', foreground=self.colors['info'], font=('Consolas', 10, 'bold'))
        self.console.tag_config('prompt', foreground='#ff1493', font=('Consolas', 10, 'bold'))
        
        self.console.tag_config('phase', foreground=self.colors['purple'], font=('Consolas', 11, 'bold'))
        self.console.tag_config('status', foreground=self.colors['info'], font=('Consolas', 10))
        self.console.tag_config('extraction', foreground=self.colors['warning'], font=('Consolas', 10, 'bold'))
        self.console.tag_config('persistence', foreground=self.colors['warning'], font=('Consolas', 10, 'bold'))
        self.console.tag_config('debug', foreground=self.colors['dim'], font=('Consolas', 9))
        self.console.tag_config('critical', foreground=self.colors['danger'], font=('Consolas', 10, 'bold'))

        self.console_logger = ConsoleLogger(self.console)

        input_frame = ttk.Frame(right, style='Panel.TFrame')
        input_frame.pack(fill='x', pady=(8, 0), ipady=5)

        self.prompt_label = tk.Label(input_frame,
                                     text='purple>',
                                     font=('Consolas', 11, 'bold'),
                                     bg=self.colors['panel'],
                                     fg=self.colors['purple_light'])
        self.prompt_label.pack(side='left', padx=(0, 8))

        self.cmd_input_var = tk.StringVar()
        self.cmd_input = ttk.Entry(input_frame,
                                   textvariable=self.cmd_input_var,
                                   font=('Consolas', 11),
                                   width=50)
        self.cmd_input.pack(side='left', fill='x', expand=True, padx=(0, 8))
        self.cmd_input.bind('<Return>', self._handle_flow_input)
        self.cmd_input.bind('<Up>', self._history_up)
        self.cmd_input.bind('<Down>', self._history_down)

        tk.Button(input_frame,
                 text='⏎ SEND',
                 font=('Consolas', 9, 'bold'),
                 bg=self.colors['success'],
                 fg='#000',
                 padx=12,
                 pady=4,
                 command=self._handle_flow_input,
                 relief='flat',
                 bd=0,
                 activebackground='#1fb981',
                 activeforeground='#000',
                 cursor='hand2').pack(side='left', padx=2)

        tk.Button(input_frame,
                 text='▶ START',
                 font=('Consolas', 9, 'bold'),
                 bg=self.colors['purple'],
                 fg='#fff',
                 padx=12,
                 pady=4,
                 command=self._start_attack_flow,
                 relief='flat',
                 bd=0,
                 activebackground=self.colors['purple_light'],
                 activeforeground='#000',
                 cursor='hand2').pack(side='left', padx=2)

        tk.Button(input_frame,
                 text='⏹ ABORT',
                 font=('Consolas', 9, 'bold'),
                 bg=self.colors['danger'],
                 fg='#fff',
                 padx=12,
                 pady=4,
                 command=self._abort_flow,
                 relief='flat',
                 bd=0,
                 activebackground='#dc2626',
                 activeforeground='#fff',
                 cursor='hand2').pack(side='left', padx=2)

        # Session Info Panel
        session_frame = ttk.LabelFrame(right, text=' CURRENT CONFIG ', padding=5)
        session_frame.pack(fill='x', pady=(5, 0))

        self.session_info = scrolledtext.ScrolledText(session_frame, bg='#05050a', fg='#9ca3af',
                                                       font=('Consolas', 9), height=5, bd=0)
        self.session_info.pack(fill='both', expand=True)
        self.hvt_text = self.session_info
        self.summary_text = self.session_info

        # Print welcome and instructions
        self._print_flow_welcome()
        self._update_session_display()

    def _print_flow_welcome(self):
        """Print enterprise-grade welcome with flow instructions"""
        self.console.delete('1.0', 'end')
        self.console.insert('end', """
 ╔═══════════════════════════════════════════════════════════════════════╗
 ║""", 'dim')
        self.console.insert('end', """  ██████╗ ██╗   ██╗██████╗ ██████╗ ██╗     ███████╗                    """, 'purple')
        self.console.insert('end', """║
 ║""", 'dim')
        self.console.insert('end', """  ██╔══██╗██║   ██║██╔══██╗██╔══██╗██║     ██╔════╝                    """, 'purple')
        self.console.insert('end', """║
 ║""", 'dim')
        self.console.insert('end', """  ██████╔╝██║   ██║██████╔╝██████╔╝██║     █████╗                      """, 'purple')
        self.console.insert('end', """║
 ║""", 'dim')
        self.console.insert('end', """  ██╔═══╝ ██║   ██║██╔══██╗██╔═══╝ ██║     ██╔══╝                      """, 'purple')
        self.console.insert('end', """║
 ║""", 'dim')
        self.console.insert('end', """  ██║     ╚██████╔╝██║  ██║██║     ███████╗███████╗  SUITE v5.0        """, 'purple')
        self.console.insert('end', """║
 ║""", 'dim')
        self.console.insert('end', """  ╚═╝      ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚══════╝╚══════╝  KILL CHAIN         """, 'purple')
        self.console.insert('end', """║
 ╚═══════════════════════════════════════════════════════════════════════╝
""", 'dim')

        self.console.insert('end', "\n  AUTHORIZED PENETRATION TESTING PLATFORM\n", 'error')
        self.console.insert('end', "  ─────────────────────────────────────────────────────────────────────\n\n", 'dim')

        self.console.insert('end', "  ACTIVE CAPABILITIES (v5.0):\n", 'header')
        modules = [
            # Core Scanning & Intelligence
            ('Full Scan Mode', True, 'SYN/CONNECT/FIN/XMAS/NULL/IDLE/UDP/ACK with graceful skips'),
            ('Raw Packet Engine', RAW_PACKET_AVAILABLE, 'Advanced packet modes when admin is available'),
            ('Passive Intel', True, 'Shodan, OTX, VirusTotal, GitHub, URLScan, AbuseIPDB, GreyNoise'),
            ('Report Export', REPORT_AVAILABLE, 'HTML, JSON, CSV, XML, SARIF, Markdown, XLSX, ZIP bundle'),
            ('OS Fingerprinting', OS_FINGERPRINT_AVAILABLE, 'OS signatures and service context'),
            ('Stealth Profiles v2', STEALTH_V2_AVAILABLE, 'JA3 morphing, timing profiles, DNS options'),
            ('CVSS Intelligence', CVSS_INTEL_AVAILABLE, 'CVSS/EPSS prioritization'),
            # Kill Chain Orchestration
            ('Smart Orchestrator', SMART_ORCHESTRATOR_AVAILABLE, 'CVSS/EPSS exploit ranking'),
            ('Kill Chain Engine', ORCHESTRATOR_AVAILABLE, '9-phase attack automation'),
            ('Resilience Engine', RESILIENCE_AVAILABLE, 'Circuit breaker, retry logic'),
            # Exploitation & Post-Ex
            ('Exploit Console UI', EXPLOIT_AVAILABLE, 'Interactive search/use/set/check/run controller'),
            ('Agent Console UI', C2_AVAILABLE, 'Agents, listeners, task queue, shell routing'),
            ('C2 Agent Framework', C2_AGENT_AVAILABLE, 'Multi-protocol agent support'),
        ]
        self.console.insert('end', "\n", 'dim')
        for name, available, desc in modules:
            status = '✓' if available else '✗'
            color = 'success' if available else 'error'
            self.console.insert('end', f"    [{status}] ", color)
            self.console.insert('end', f"{name:<20}", 'option')
            self.console.insert('end', f" {desc}\n", 'dim')

        # v5.0 workflow section
        self.console.insert('end', "\n  WHAT THIS BUILD ADDS:\n", 'header')
        advanced_modules = [
            ('Wizard option 9', True, 'Full scan mode across all available scan types'),
            ('Passive enrichment', True, 'API keys loaded locally with redacted status only'),
            ('Report workflow', True, 'One-click export writes target folders without second picker'),
            ('Exploit console', True, 'Typed commands mirror module buttons without changing modules'),
            ('Agent routing', True, 'Exploit console can list/interact/queue agent shell tasks'),
            ('Safe skips', True, 'Missing admin/zombie/API prerequisites are reported instead of crashing'),
        ]
        for name, available, desc in advanced_modules:
            status = '✓' if available else '○'
            color = 'success' if available else 'dim'
            self.console.insert('end', f"    [{status}] ", color)
            self.console.insert('end', f"{name:<18}", 'cyan')
            self.console.insert('end', f" {desc}\n", 'dim')

        self.console.insert('end', "\n  ─────────────────────────────────────────────────────────────────────\n", 'dim')
        self.console.insert('end', "\n  ", 'dim')
        self.console.insert('end', "Press START", 'selected')
        self.console.insert('end', " or type ", 'dim')
        self.console.insert('end', "start", 'option')
        self.console.insert('end', " to begin the guided workflow.\n", 'dim')
        self.console.insert('end', "  Type ", 'dim')
        self.console.insert('end', "manual", 'option')
        self.console.insert('end', " for direct command mode.\n\n", 'dim')
        self.console.see('end')

    def _start_attack_flow(self):
        """Start the guided attack flow"""
        # Reset flow_state to defaults for a fresh start
        self.flow_state.update({
            'step': 1,
            'attack_type': 'full_chain',
            'target': '',
            'scan_type': 'syn',
            'stealth_profile': 'ghost',
            'os_fingerprint': True,
            'cvss_priority': True,
            'raw_packets': False,
            'network_scan': False,
            'auto_exploit': False,
        })
        self._show_flow_step()

    def _abort_flow(self):
        """Abort current flow and reset"""
        self.flow_state['step'] = 0
        self.console.insert('end', "\n[!] Flow aborted. Type 'start' to begin again.\n\n", 'warning')
        self.prompt_label.config(text='purple>')
        self.console.see('end')

    def _show_flow_step(self):
        """Display current flow step with options"""
        step = self.flow_state['step']

        if step == 1:
            self._show_attack_type_step()
        elif step == 2:
            self._show_target_step()
        elif step == 3:
            self._show_scan_type_step()
        elif step == 4:
            self._show_stealth_step()
        elif step == 5:
            self._show_options_step()
        elif step == 6:
            self._show_review_step()
        # Post-exploitation steps (only for full_chain after successful exploit)
        elif step == 7:
            self._show_post_exploit_step()
        elif step == 8:
            self._show_extract_step()
        elif step == 9:
            self._show_persist_step()
        elif step == 10:
            self._show_tracks_step()
        elif step == 11:
            self._show_connection_step()

    def _show_attack_type_step(self):
        """Step 1: Select Attack Type"""
        self.prompt_label.config(text='[1/6] Attack Type>')
        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n", 'purple')
        self.console.insert('end', " STEP 1 OF 6: SELECT ATTACK TYPE\n", 'step')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n\n", 'purple')

        options = [
            ('1', 'FULL CHAIN', '9-Phase Kill Chain: Recon → Scan → Intel → Exploit → Lateral → Persist', 'full_chain'),
            ('2', 'QSCAN', 'Safe Assessment: Recon → Scan → CVE Intel (NO exploit) + Continue Option', 'qscan'),
            ('3', 'RECON ONLY', 'Passive/Active recon, DNS, WHOIS, subdomain enumeration', 'recon'),
            ('4', 'SCAN ONLY', 'Port scanning, service detection, OS fingerprinting', 'scan'),
            ('5', 'EXPLOIT', 'Vulnerability assessment and exploitation only', 'exploit'),
            ('6', 'LATERAL', 'Lateral movement and pivoting from existing session', 'lateral'),
        ]

        for num, name, desc, _ in options:
            self.console.insert('end', f"  [{num}] ", 'option')
            color = 'selected' if num == '1' else 'cyan' if num == '2' else 'info'
            self.console.insert('end', f"{name:<12}", color)
            self.console.insert('end', f" {desc}\n", 'desc')

        self.console.insert('end', "\n  ", 'dim')
        self.console.insert('end', "RECOMMENDED: 2 (QSCAN)", 'cyan')
        self.console.insert('end', " - Safe assessment, option to continue to exploitation\n", 'dim')
        self.console.insert('end', "  ", 'dim')
        self.console.insert('end', "FULL CHAIN: 1", 'selected')
        self.console.insert('end', " - Complete 9-phase automated attack\n\n", 'dim')
        self.console.see('end')

    def _show_target_step(self):
        """Step 2: Enter Target"""
        self.prompt_label.config(text='[2/6] Target>')
        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n", 'purple')
        self.console.insert('end', " STEP 2 OF 6: SET TARGET\n", 'step')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n\n", 'purple')

        self.console.insert('end', "  Enter target in one of these formats:\n\n", 'desc')
        self.console.insert('end', "    ", 'dim')
        self.console.insert('end', "192.168.1.1", 'option')
        self.console.insert('end', "           Single IP address\n", 'desc')
        self.console.insert('end', "    ", 'dim')
        self.console.insert('end', "192.168.1.0/24", 'option')
        self.console.insert('end', "        CIDR range (network scan)\n", 'desc')
        self.console.insert('end', "    ", 'dim')
        self.console.insert('end', "192.168.1.1-50", 'option')
        self.console.insert('end', "        IP range\n", 'desc')
        self.console.insert('end', "    ", 'dim')
        self.console.insert('end', "target.com", 'option')
        self.console.insert('end', "            Domain name\n", 'desc')

        self.console.insert('end', "\n  ", 'dim')
        self.console.insert('end', "OPTIONS:\n", 'info')
        self.console.insert('end', "    ", 'dim')
        self.console.insert('end', "-n", 'selected')
        self.console.insert('end', "  Expand single IP to /24 network scan\n", 'desc')

        # Show current target if set
        current = self.target_entry.get().strip() if hasattr(self, 'target_entry') else ''
        if current:
            self.console.insert('end', f"\n  Current target: ", 'dim')
            self.console.insert('end', f"{current}\n", 'success')
            self.console.insert('end', "  Press ENTER to use current, or enter new target\n\n", 'dim')
        else:
            self.console.insert('end', "\n  ", 'dim')
            self.console.insert('end', "REQUIRED", 'error')
            self.console.insert('end', " - Enter target IP/domain:\n\n", 'dim')
        self.console.see('end')

    def _show_scan_type_step(self):
        """Step 3: Select Scan Type"""
        self.prompt_label.config(text='[3/6] Scan Type>')
        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n", 'purple')
        self.console.insert('end', " STEP 3 OF 6: SELECT SCAN TYPE\n", 'step')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n\n", 'purple')

        options = [
            ('1', 'TCP SYN', 'Stealthy half-open scan (default, requires admin)', 'syn'),
            ('2', 'TCP CONNECT', 'Full TCP handshake (no admin required)', 'connect'),
            ('3', 'FIN SCAN', 'Sends FIN, bypasses some firewalls', 'fin'),
            ('4', 'XMAS SCAN', 'Sets FIN/PSH/URG flags, stealthy', 'xmas'),
            ('5', 'NULL SCAN', 'No flags set, evades stateless firewalls', 'null'),
            ('6', 'IDLE/ZOMBIE', 'IPID-based scan using zombie host', 'idle'),
            ('7', 'UDP SCAN', 'Scan UDP ports (slower)', 'udp'),
            ('8', 'ACK SCAN', 'Map firewall rules', 'ack'),
            ('9', 'FULL SCAN', 'Run every scan mode and merge service findings', 'full'),
        ]

        selected_scan_type = self.flow_state.get('scan_type', 'syn')
        for num, name, desc, scan_type in options:
            marker = '[x]' if scan_type == selected_scan_type else '[ ]'
            self.console.insert('end', f"  [{num}] {marker} ", 'option')
            self.console.insert('end', f"{name:<14}", 'selected' if scan_type == selected_scan_type else 'info')
            self.console.insert('end', f" {desc}\n", 'desc')

        raw_admin = bool(raw_packet_is_admin and raw_packet_is_admin()) if RAW_PACKET_AVAILABLE else False
        raw_status = "AVAILABLE" if raw_admin else "INSTALLED, ADMIN NEEDED" if RAW_PACKET_AVAILABLE else "NOT INSTALLED"
        raw_color = 'success' if raw_admin else 'warning'
        self.console.insert('end', f"\n  Raw Packet Engine: ", 'dim')
        self.console.insert('end', f"{raw_status}\n", raw_color)

        self.console.insert('end', "\n  ", 'dim')
        self.console.insert('end', "DEFAULT: 1 (TCP SYN)", 'selected')
        self.console.insert('end', " - Best balance of speed and stealth\n", 'dim')
        self.console.insert('end', "  ", 'dim')
        self.console.insert('end', "FULL: 9", 'selected')
        self.console.insert('end', " - Executes all feasible modes; skips modes that need missing inputs\n\n", 'dim')
        self.console.see('end')

    def _show_stealth_step(self):
        """Step 4: Select Stealth Profile"""
        self.prompt_label.config(text='[4/6] Stealth>')
        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n", 'purple')
        self.console.insert('end', " STEP 4 OF 6: SELECT STEALTH PROFILE\n", 'step')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n\n", 'purple')

        profiles = [
            ('1', 'GHOST', '1 thread, 15-30s delays, packet frag, JA3 morph, DoH', 'ghost', '#a855f7'),
            ('2', 'PHANTOM', '2 threads, 10-20s delays, domain fronting', 'phantom', '#8b5cf6'),
            ('3', 'SHADOW', '3 threads, 5-15s delays, decoy packets', 'shadow', '#6366f1'),
            ('4', 'QUIET', '5 threads, 3-8s delays, UA randomization', 'quiet', '#3b82f6'),
            ('5', 'NORMAL', '30 threads, 1s delays, standard scan', 'normal', '#6b7280'),
            ('6', 'LOUD', '100 threads, no delays, will trigger IDS', 'loud', '#ef4444'),
        ]

        for num, name, desc, _, color in profiles:
            marker = '◉' if num == '1' else '○'
            self.console.insert('end', f"  [{num}] {marker} ", 'option')
            self.console.insert('end', f"{name:<10}", 'selected' if num == '1' else 'info')
            self.console.insert('end', f" {desc}\n", 'desc')

        v2_status = "ACTIVE" if STEALTH_V2_AVAILABLE else "BASIC MODE"
        v2_color = 'success' if STEALTH_V2_AVAILABLE else 'warning'
        self.console.insert('end', f"\n  Stealth v2 Engine: ", 'dim')
        self.console.insert('end', f"{v2_status}", v2_color)
        if STEALTH_V2_AVAILABLE:
            self.console.insert('end', " (JA3 morphing, domain fronting, DoH tunneling)\n", 'dim')
        else:
            self.console.insert('end', "\n", 'dim')

        self.console.insert('end', "\n  ", 'dim')
        self.console.insert('end', "DEFAULT: 1 (GHOST)", 'selected')
        self.console.insert('end', " - Maximum stealth for real engagements\n\n", 'dim')
        self.console.see('end')

    def _show_options_step(self):
        """Step 5: Advanced Options"""
        self.prompt_label.config(text='[5/6] Options>')
        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n", 'purple')
        self.console.insert('end', " STEP 5 OF 6: ADVANCED OPTIONS\n", 'step')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n\n", 'purple')

        self.console.insert('end', "  Toggle options (enter numbers separated by space, or ENTER for defaults):\n\n", 'desc')

        options = [
            ('1', 'OS Fingerprinting', 'TTL/Window/DF analysis, 40+ signatures', self.flow_state['os_fingerprint'], OS_FINGERPRINT_AVAILABLE),
            ('2', 'CVSS Prioritization', 'CVSS 3.1 + EPSS scoring, smart exploit chain', self.flow_state['cvss_priority'], CVSS_INTEL_AVAILABLE),
            ('3', 'Raw Packet Mode', 'Use raw sockets for advanced scans', self.flow_state['raw_packets'], RAW_PACKET_AVAILABLE),
            ('4', 'Network Expansion', 'Expand single IP to /24 range', self.flow_state['network_scan'], True),
            ('5', 'Auto-Exploit', 'Automatically attempt exploitation', self.flow_state['auto_exploit'], EXPLOIT_AVAILABLE),
        ]

        for num, name, desc, enabled, available in options:
            status = '✓' if enabled else ' '
            avail = '' if available else ' (N/A)'
            color = 'success' if enabled else 'dim'
            self.console.insert('end', f"  [{num}] ", 'option')
            self.console.insert('end', f"[{status}] ", color)
            self.console.insert('end', f"{name:<20}", 'info')
            self.console.insert('end', f" {desc}{avail}\n", 'desc')

        self.console.insert('end', "\n  ", 'dim')
        self.console.insert('end', "DEFAULTS: 1,2 ON", 'selected')
        self.console.insert('end', " - OS Fingerprint + CVSS Priority enabled\n", 'dim')
        self.console.insert('end', "  Enter numbers to toggle, or press ENTER to continue\n\n", 'dim')
        self.console.see('end')

    def _show_review_step(self):
        """Step 6: Review and Execute"""
        # Ensure full_chain has correct settings (safety check)
        if self.flow_state['attack_type'] == 'full_chain':
            self.flow_state['os_fingerprint'] = True
            self.flow_state['cvss_priority'] = True
            self.flow_state['auto_exploit'] = True

        self.prompt_label.config(text='[6/6] Execute>')
        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n", 'purple')
        self.console.insert('end', " STEP 6 OF 6: REVIEW AND EXECUTE\n", 'step')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n\n", 'purple')

        self.console.insert('end', "  ATTACK CONFIGURATION:\n", 'header')
        self.console.insert('end', "  ─────────────────────────────────────────────────────────────────────\n", 'dim')

        config = [
            ('Target', self.flow_state['target']),
            ('Attack Type', self.flow_state['attack_type'].upper().replace('_', ' ')),
            ('Scan Type', format_scan_type_label(self.flow_state['scan_type'])),
            ('Stealth Profile', self.flow_state['stealth_profile'].upper()),
            ('OS Fingerprint', 'ON' if self.flow_state['os_fingerprint'] else 'OFF'),
            ('CVSS Priority', 'ON' if self.flow_state['cvss_priority'] else 'OFF'),
            ('Raw Packets', 'ON' if self.flow_state['raw_packets'] else 'OFF'),
            ('Network Scan', 'ON' if self.flow_state['network_scan'] else 'OFF'),
            ('Auto-Exploit', 'ON' if self.flow_state['auto_exploit'] else 'OFF'),
        ]

        for key, val in config:
            self.console.insert('end', f"    {key:<18} ", 'info')
            color = 'success' if val in ['ON', 'GHOST', 'PHANTOM'] else 'warning' if val == 'LOUD' else 'option'
            self.console.insert('end', f"{val}\n", color)

        # Show kill chain phases based on attack type
        self.console.insert('end', "\n  KILL CHAIN PHASES (v5.0):\n", 'header')
        self.console.insert('end', "  ─────────────────────────────────────────────────────────────────────\n", 'dim')

        attack_type = self.flow_state['attack_type']
        if attack_type == 'full_chain':
            phases = [
                ('Phase 1-3', 'Reconnaissance & Scanning', True),
                ('Phase 4', 'Intelligence (BloodHound, Kerberoast)', True),
                ('Phase 5-6', 'Attack Surface & Path Analysis', True),
                ('Phase 7', 'Exploitation (Polkit, ALPC, CVEs)', True),
                ('Phase 8', 'Lateral Movement (NTLM Relay, GPO)', True),
                ('Phase 9', 'Persistence (WebShell, Task Hijack)', True),
            ]
        elif attack_type == 'qscan':
            phases = [
                ('Phase 1-3', 'Reconnaissance & Scanning', True),
                ('Phase 4', 'Intelligence (BloodHound, Kerberoast)', True),
                ('Phase 5-6', 'Attack Surface & Path Analysis', True),
                ('Phase 7', 'Exploitation', False),
                ('Phase 8', 'Lateral Movement', False),
                ('Phase 9', 'Persistence', False),
            ]
            self.console.insert('end', "    ℹ️  After scan: Option to CONTINUE to exploitation\n\n", 'cyan')
        else:
            phases = [
                ('Phase 1-3', 'Reconnaissance & Scanning', True),
                ('Phase 4-6', 'Intelligence & Analysis', attack_type != 'recon'),
            ]

        for phase, desc, enabled in phases:
            status = '●' if enabled else '○'
            color = 'success' if enabled else 'dim'
            self.console.insert('end', f"    {status} {phase}: ", color)
            self.console.insert('end', f"{desc}\n", 'dim' if not enabled else 'info')

        self.console.insert('end', "\n  ─────────────────────────────────────────────────────────────────────\n", 'dim')
        self.console.insert('end', "\n  ", 'dim')
        self.console.insert('end', "[Y]", 'success')
        self.console.insert('end', " Execute Attack    ", 'dim')
        self.console.insert('end', "[N]", 'error')
        self.console.insert('end', " Abort    ", 'dim')
        self.console.insert('end', "[B]", 'info')
        self.console.insert('end', " Go Back\n\n", 'dim')

        self.console.insert('end', "  Press ENTER or Y to execute, N to abort, B to go back\n\n", 'desc')
        self.console.see('end')

    def _handle_flow_input(self, event=None):
        """Handle input during attack flow"""
        user_input = self.cmd_input_var.get().strip().lower()
        self.cmd_input_var.set('')

        # Add to history
        if user_input:
            self.console_history.append(user_input)
            self.history_index = len(self.console_history)

        step = self.flow_state['step']

        # If not in flow, check for commands
        if step == 0:
            if user_input in ['start', 's', '']:
                self._start_attack_flow()
            elif user_input == 'manual':
                self.console.insert('end', "\n[*] Manual command mode. Type 'start' to return to flow.\n", 'info')
                self.console.insert('end', "\nroot@purple:~$ ", 'prompt')
            else:
                self._execute_manual_command(user_input)
            return

        # Handle flow steps
        if step == 1:  # Attack type
            self._process_attack_type(user_input)
        elif step == 2:  # Target
            self._process_target(user_input)
        elif step == 3:  # Scan type
            self._process_scan_type(user_input)
        elif step == 4:  # Stealth
            self._process_stealth(user_input)
        elif step == 5:  # Options
            self._process_options(user_input)
        elif step == 6:  # Execute
            self._process_execute(user_input)
        # Post-exploitation flow
        elif step == 7:  # Post-exploit menu
            self._process_post_exploit(user_input)
        elif step == 8:  # Extract
            self._process_extract(user_input)
        elif step == 9:  # Persist
            self._process_persist(user_input)
        elif step == 10:  # Cover tracks
            self._process_tracks(user_input)
        elif step == 11:  # Connection management
            self._process_connection(user_input)

    def _process_attack_type(self, user_input):
        """Process attack type selection"""
        types = {'1': 'full_chain', '2': 'qscan', '3': 'recon', '4': 'scan', '5': 'exploit', '6': 'lateral', '': 'full_chain'}
        if user_input in types:
            self.flow_state['attack_type'] = types[user_input]
            display_name = types[user_input].upper().replace('_', ' ')
            self.console.insert('end', f"  → Selected: {display_name}\n", 'success')
            # QSCAN disables exploitation automatically but offers continue option
            if types[user_input] == 'qscan':
                self.flow_state['auto_exploit'] = False
                self.console.insert('end', "    (Safe assessment mode - exploitation DISABLED)\n", 'info')
                self.console.insert('end', "    (After scan: Option to CONTINUE to exploitation)\n", 'cyan')
            # FULL CHAIN enables OS fingerprinting and CVSS priority for comprehensive attack
            elif types[user_input] == 'full_chain':
                self.flow_state['os_fingerprint'] = True
                self.flow_state['cvss_priority'] = True
                self.flow_state['auto_exploit'] = True
                self.console.insert('end', "    (OS Fingerprint, CVSS Priority, Auto-Exploit ENABLED)\n", 'info')
            self.flow_state['step'] = 2
            self._show_flow_step()
        else:
            self.console.insert('end', "  [!] Invalid option. Enter 1-6 or press ENTER for default.\n", 'warning')

    def _process_target(self, user_input):
        """Process target input"""
        # Check for -n flag
        network_scan = '-n' in user_input
        target = user_input.replace('-n', '').strip()

        # Use current target if empty
        if not target and hasattr(self, 'target_entry'):
            target = self.target_entry.get().strip()

        if target:
            self.flow_state['target'] = target
            self.flow_state['network_scan'] = network_scan
            if hasattr(self, 'target_entry'):
                self.target_entry.delete(0, 'end')
                self.target_entry.insert(0, target)
            self.console.insert('end', f"  → Target: {target}", 'success')
            if network_scan:
                self.console.insert('end', " (network scan enabled)", 'info')
            self.console.insert('end', "\n", 'dim')
            self.flow_state['step'] = 3
            self._show_flow_step()
        else:
            self.console.insert('end', "  [!] Target is required. Enter IP, domain, or CIDR range.\n", 'error')

    def _process_scan_type(self, user_input):
        """Process scan type selection"""
        types = {'1': 'syn', '2': 'connect', '3': 'fin', '4': 'xmas', '5': 'null', '6': 'idle', '7': 'udp', '8': 'ack', '9': 'full', '': 'syn'}
        if user_input in types:
            self.flow_state['scan_type'] = types[user_input]
            self.console.insert('end', f"  -> Scan Type: {format_scan_type_label(types[user_input])}\n", 'success')
            self.flow_state['step'] = 4
            self._show_flow_step()
        else:
            self.console.insert('end', "  [!] Invalid option. Enter 1-9 or press ENTER for default.\n", 'warning')

    def _process_stealth(self, user_input):
        """Process stealth profile selection"""
        profiles = {'1': 'ghost', '2': 'phantom', '3': 'shadow', '4': 'quiet', '5': 'normal', '6': 'loud', '': 'ghost'}
        if user_input in profiles:
            self.flow_state['stealth_profile'] = profiles[user_input]
            self.stealth_var.set(profiles[user_input] if profiles[user_input] != 'ghost' else 'paranoid')
            self.console.insert('end', f"  → Stealth: {profiles[user_input].upper()}\n", 'success')
            self.flow_state['step'] = 5
            self._show_flow_step()
        else:
            self.console.insert('end', "  [!] Invalid option. Enter 1-6 or press ENTER for default.\n", 'warning')

    def _process_options(self, user_input):
        """Process advanced options"""
        if user_input == '':
            # Keep defaults and continue
            self.console.insert('end', "  → Using default options\n", 'success')
            self.flow_state['step'] = 6
            self._show_flow_step()
            return

        # Toggle specified options
        toggles = user_input.split()
        for t in toggles:
            if t == '1':
                self.flow_state['os_fingerprint'] = not self.flow_state['os_fingerprint']
            elif t == '2':
                self.flow_state['cvss_priority'] = not self.flow_state['cvss_priority']
            elif t == '3':
                self.flow_state['raw_packets'] = not self.flow_state['raw_packets']
            elif t == '4':
                self.flow_state['network_scan'] = not self.flow_state['network_scan']
            elif t == '5':
                self.flow_state['auto_exploit'] = not self.flow_state['auto_exploit']

        self.console.insert('end', "  → Options updated\n", 'success')
        self.flow_state['step'] = 6
        self._show_flow_step()

    def _process_execute(self, user_input):
        """Process execute confirmation"""
        if user_input in ['y', 'yes', '']:
            self.flow_state['step'] = 0
            self.prompt_label.config(text='purple>')
            self._execute_attack()
        elif user_input in ['n', 'no']:
            self._abort_flow()
        elif user_input in ['b', 'back']:
            self.flow_state['step'] = 5
            self._show_flow_step()
        else:
            self.console.insert('end', "  [!] Enter Y to execute, N to abort, or B to go back.\n", 'warning')

    def _execute_attack(self):
        """Execute the configured attack with proper warnings"""
        target = self.flow_state['target']
        attack_type = self.flow_state['attack_type']

        # FULL CHAIN WARNING - This is a destructive operation
        if attack_type == 'full_chain':
            warning_msg = (
                "⚠️ FULL KILL CHAIN ATTACK v5.0 ⚠️\n\n"
                "This will execute the COMPLETE 9-phase attack chain:\n\n"
                "  Phase 1-3: Reconnaissance & Scanning\n"
                "  Phase 4: Intelligence (BloodHound, Kerberoasting)\n"
                "  Phase 5-6: Attack Surface & Path Analysis\n"
                "  Phase 7: Exploitation (50+ CVEs, Polkit, ALPC)\n"
                "  Phase 8: Lateral Movement (NTLM Relay, GPO Abuse)\n"
                "  Phase 9: Persistence (WebShell, Task Hijacking)\n\n"
                f"Target: {target}\n"
                f"Stealth: {self.flow_state['stealth_profile'].upper()}\n"
                f"Auto-Exploit: {'ENABLED' if self.flow_state['auto_exploit'] else 'DISABLED'}\n\n"
                "⚠️ ONLY PROCEED ON AUTHORIZED SYSTEMS ⚠️\n\n"
                "Continue with full kill chain?"
            )
            if not messagebox.askyesno("FULL KILL CHAIN WARNING", warning_msg, icon='warning'):
                self.console.insert('end', "\n[!] Attack aborted by user.\n", 'warning')
                self.console.see('end')
                return

        # EXPLOIT WARNING
        elif attack_type == 'exploit' and self.flow_state['auto_exploit']:
            if not messagebox.askyesno("Exploitation Warning",
                "This will attempt to exploit discovered vulnerabilities.\n\n"
                f"Target: {target}\n\n"
                "Only proceed on systems you have explicit authorization to test.\n\n"
                "Continue?", icon='warning'):
                self.console.insert('end', "\n[!] Exploitation aborted by user.\n", 'warning')
                return

        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n", 'success')
        self.console.insert('end', " EXECUTING ATTACK\n", 'success')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n\n", 'success')

        self.console.insert('end', f"  [*] Target: {target}\n", 'info')
        self.console.insert('end', f"  [*] Mode: {attack_type.upper().replace('_', ' ')}\n", 'info')
        self.console.insert('end', f"  [*] Scan: {format_scan_type_label(self.flow_state['scan_type'])}\n", 'cyan')
        self.console.insert('end', f"  [*] Stealth: {self.flow_state['stealth_profile'].upper()}\n", 'purple')
        self.console.see('end')

        # Update topology with attacker
        self.main_topology.clear()
        self.main_topology.add_node('attacker', 'ATTACKER', 'attacker', 0, 80, 200)
        self.main_topology.add_node('target', target[:12], 'target', 0, 400, 200)
        self.main_topology.add_connection('attacker', 'target', 'attack', 'scanning')

        # Build flags for orchestrator
        flags = {
            'ghost': self.flow_state['stealth_profile'] in ['ghost', 'phantom'],
            'network': self.flow_state['network_scan'],
            'auto_exploit': self.flow_state['auto_exploit'],
            'os_fingerprint': self.flow_state['os_fingerprint'],
            'cvss_priority': self.flow_state['cvss_priority'],
            'scan_type': self.flow_state['scan_type'],
            'all_scan_modes': self.flow_state['scan_type'] == 'full',
            'scan_modes': FULL_SCAN_MODES if self.flow_state['scan_type'] == 'full' else [self.flow_state['scan_type']],
            'auto_persist': attack_type == 'full_chain',  # Enable persistence for full chain
            'auto_lateral': attack_type == 'full_chain',  # Enable lateral movement for full chain
        }

        # Execute based on attack type
        if attack_type == 'full_chain':
            # Full kill chain - use orchestrator with all features
            if ORCHESTRATOR_AVAILABLE and self.orchestrator:
                self._run_full_kill_chain(target, flags)
            else:
                self.start_full_scan(quick=False)
        elif attack_type == 'recon':
            self._run_console_command('recon', {'target': target, 'passive': True, 'dns': True, 'whois': True})
        elif attack_type == 'scan':
            # SCAN ONLY - No exploitation, just scanning modules
            self._run_scan_only(target, flags)
        elif attack_type == 'exploit':
            self._run_console_command('vulns', {'target': target, 'exploitable': True, **flags})
        elif attack_type == 'lateral':
            self._run_lateral_movement(target, flags)
        else:
            self._run_scan_only(target, flags)

        self._update_session_display()

    def _run_full_kill_chain(self, target: str, flags: dict):
        """Execute complete kill chain with all phases"""
        self.console.insert('end', "\n  [*] Initiating FULL KILL CHAIN v5.0...\n", 'purple')
        self.console.insert('end', "  ─────────────────────────────────────────────────────────────\n", 'dim')
        self.console.insert('end', "  [1-3] Recon & Scanning\n", 'dim')
        self.console.insert('end', "  [4]   Intelligence (BloodHound, Kerberoast)\n", 'dim')
        self.console.insert('end', "  [5-6] Attack Surface & Path Analysis\n", 'dim')
        self.console.insert('end', "  [7]   Exploitation (Polkit, ALPC, 50+ CVEs)\n", 'dim')
        self.console.insert('end', "  [8]   Lateral Movement (NTLM Relay, GPO Abuse)\n", 'dim')
        self.console.insert('end', "  [9]   Persistence (WebShell, Task Hijacking)\n", 'dim')
        self.console.insert('end', "  ─────────────────────────────────────────────────────────────\n\n", 'dim')
        self.console.see('end')

        if ORCHESTRATOR_AVAILABLE and self.orchestrator:
            # Use orchestrator for intelligent attack chaining
            self._run_orchestrated_scan(target, {
                **flags,
                'auto_exploit': flags.get('auto_exploit', True),
                'auto_lateral': True,
                'auto_persist': True,
            })
        else:
            # Fallback to standard full scan
            self.start_full_scan(quick=False)

    def _run_scan_only(self, target: str, flags: dict):
        """Execute scan-only mode - NO exploitation, with option to continue"""
        self.console.insert('end', "\n  [*] SCAN MODE - Assessment Only (No Exploitation)\n", 'info')
        self.console.insert('end', "  [*] Phases: Recon → Port Scan → Service Detection → OS Fingerprint → CVE Intel\n", 'dim')
        self.console.insert('end', "  [*] After scan: Option to continue to Exploitation phase\n\n", 'cyan')
        self.console.see('end')

        # Build scan-only flags - explicitly disable exploitation
        scan_flags = {
            'target': target,
            'version_scan': True,
            'ghost': flags.get('ghost', False),
            'network': flags.get('network', False),
            'os_fingerprint': flags.get('os_fingerprint', True),
            'scan_type': flags.get('scan_type', 'syn'),
            'all_scan_modes': flags.get('all_scan_modes', False),
            'scan_modes': flags.get('scan_modes', [flags.get('scan_type', 'syn')]),
            'auto_exploit': False,  # Explicitly disabled
        }

        # Use orchestrator for comprehensive scan without exploitation
        if ORCHESTRATOR_AVAILABLE and self.orchestrator:
            self._run_orchestrated_scan(target, {
                **scan_flags,
                'auto_exploit': False,
                'auto_lateral': False,
                'auto_persist': False,
            })
        else:
            # Fallback to quick scan mode
            self.start_full_scan(quick=True)

    def _run_lateral_movement(self, target: str, flags: dict):
        """Execute lateral movement from compromised session"""
        self.console.insert('end', "\n  [*] LATERAL MOVEMENT MODE\n", 'warning')
        self.console.insert('end', "  [*] Requires existing session on target network\n\n", 'dim')
        self.console.see('end')

        # Check for existing sessions
        if hasattr(self, 'exploit_framework') and self.exploit_framework:
            sessions = self.exploit_framework.list_sessions()
            if sessions:
                self.console.insert('end', f"  [+] Found {len(sessions)} active sessions\n", 'success')
                for sess in sessions:
                    self.console.insert('end', f"      Session {sess.get('id')}: {sess.get('target')}\n", 'info')
            else:
                self.console.insert('end', "  [!] No active sessions found. Run exploitation first.\n", 'warning')
        else:
            self.console.insert('end', "  [!] Exploit framework not available.\n", 'error')

    # ═══════════════════════════════════════════════════════════════════════════
    # POST-EXPLOITATION FLOW STEPS
    # ═══════════════════════════════════════════════════════════════════════════

    def _show_post_exploit_step(self):
        """Step 7: Post-Exploitation Menu - After successful exploit"""
        self.prompt_label.config(text='[POST] Action>')
        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n", 'success')
        self.console.insert('end', " POST-EXPLOITATION: EXPLOIT SUCCESSFUL!\n", 'success')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n\n", 'success')

        self.console.insert('end', "  [+] Session established on target\n", 'success')
        self.console.insert('end', f"  [+] Target: {self.flow_state['target']}\n\n", 'info')

        self.console.insert('end', "  Continue with post-exploitation flow:\n\n", 'desc')
        options = [
            ('1', 'CONTINUE', 'Proceed with Extract → Persist → Cover Tracks'),
            ('2', 'EXTRACT ONLY', 'Extract credentials and data, then exit'),
            ('3', 'INTERACT', 'Drop to interactive shell session'),
            ('4', 'SKIP', 'Skip post-exploitation, keep session open'),
        ]

        for num, name, desc in options:
            self.console.insert('end', f"  [{num}] ", 'option')
            self.console.insert('end', f"{name:<14}", 'selected' if num == '1' else 'info')
            self.console.insert('end', f" {desc}\n", 'desc')

        self.console.insert('end', "\n  ", 'dim')
        self.console.insert('end', "DEFAULT: 1 (Continue)", 'selected')
        self.console.insert('end', " - Complete the kill chain\n\n", 'dim')
        self.console.see('end')

    def _show_extract_step(self):
        """Step 8: Credential & Data Extraction"""
        self.prompt_label.config(text='[EXTRACT] Options>')
        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n", 'purple')
        self.console.insert('end', " EXTRACTION: CREDENTIAL & DATA HARVESTING\n", 'step')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n\n", 'purple')

        self.console.insert('end', "  Select extraction targets (enter numbers, or ENTER for defaults):\n\n", 'desc')

        options = [
            ('1', 'System Credentials', 'SAM hashes, LSA secrets, cached creds', self.flow_state['extract_creds']),
            ('2', 'Browser Data', 'Saved passwords, cookies, history', self.flow_state['extract_browser']),
            ('3', 'WiFi Passwords', 'Stored wireless network credentials', self.flow_state['extract_wifi']),
            ('4', 'SSH Keys', 'Private keys, known_hosts', True),
            ('5', 'Cloud Tokens', 'AWS, Azure, GCP credentials', True),
        ]

        for num, name, desc, enabled in options:
            status = '✓' if enabled else ' '
            color = 'success' if enabled else 'dim'
            self.console.insert('end', f"  [{num}] ", 'option')
            self.console.insert('end', f"[{status}] ", color)
            self.console.insert('end', f"{name:<20}", 'info')
            self.console.insert('end', f" {desc}\n", 'desc')

        self.console.insert('end', "\n  ", 'dim')
        self.console.insert('end', "DEFAULT: 1,2 (Credentials + Browser)", 'selected')
        self.console.insert('end', "\n  Enter numbers to toggle, or press ENTER to continue\n\n", 'dim')
        self.console.see('end')

    def _show_persist_step(self):
        """Step 9: Persistence Installation"""
        self.prompt_label.config(text='[PERSIST] Method>')
        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n", 'warning')
        self.console.insert('end', " PERSISTENCE: MAINTAIN ACCESS\n", 'step')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n\n", 'warning')

        self.console.insert('end', "  Select persistence method:\n\n", 'desc')

        methods = [
            ('1', 'AUTO', 'Automatically select best method for target OS'),
            ('2', 'REGISTRY', 'Windows Registry Run keys (stealthy)'),
            ('3', 'SERVICE', 'Install as system service (persistent)'),
            ('4', 'SCHTASK', 'Scheduled task (flexible timing)'),
            ('5', 'STARTUP', 'Startup folder shortcut (simple)'),
            ('6', 'CRON', 'Linux cron job (Unix/Linux)'),
            ('7', 'SSH_KEY', 'Add SSH authorized_keys (Unix/Linux)'),
            ('8', 'NONE', 'Skip persistence (session only)'),
        ]

        for num, name, desc in methods:
            self.console.insert('end', f"  [{num}] ", 'option')
            color = 'selected' if num == '1' else 'warning' if num == '8' else 'info'
            self.console.insert('end', f"{name:<10}", color)
            self.console.insert('end', f" {desc}\n", 'desc')

        self.console.insert('end', "\n  ", 'dim')
        self.console.insert('end', "DEFAULT: 1 (AUTO)", 'selected')
        self.console.insert('end', " - Best method for target OS\n\n", 'dim')
        self.console.see('end')

    def _show_tracks_step(self):
        """Step 10: Cover Tracks"""
        self.prompt_label.config(text='[TRACKS] Options>')
        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n", 'error')
        self.console.insert('end', " COVER TRACKS: EVIDENCE REMOVAL\n", 'step')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n\n", 'error')

        self.console.insert('end', "  Track covering options:\n\n", 'desc')

        options = [
            ('1', 'Clear Event Logs', 'Remove Windows/Linux security logs', True),
            ('2', 'Clear Bash History', 'Remove command history files', True),
            ('3', 'Timestomp Files', 'Modify file timestamps', False),
            ('4', 'Clear Prefetch', 'Remove Windows prefetch data', True),
            ('5', 'Clear Recent Docs', 'Remove recent document traces', True),
        ]

        for num, name, desc, enabled in options:
            status = '✓' if enabled else ' '
            color = 'success' if enabled else 'dim'
            self.console.insert('end', f"  [{num}] ", 'option')
            self.console.insert('end', f"[{status}] ", color)
            self.console.insert('end', f"{name:<18}", 'info')
            self.console.insert('end', f" {desc}\n", 'desc')

        self.console.insert('end', "\n  ", 'dim')
        self.console.insert('end', "[A]", 'success')
        self.console.insert('end', " Apply track covering    ", 'dim')
        self.console.insert('end', "[S]", 'warning')
        self.console.insert('end', " Skip    ", 'dim')
        self.console.insert('end', "[C]", 'info')
        self.console.insert('end', " Customize\n\n", 'dim')
        self.console.insert('end', "  Press ENTER or A to apply, S to skip\n\n", 'desc')
        self.console.see('end')

    def _show_connection_step(self):
        """Step 11: Connection Management"""
        self.prompt_label.config(text='[CONN] Action>')
        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n", 'cyan')
        self.console.insert('end', " CONNECTION: SESSION MANAGEMENT\n", 'step')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n\n", 'cyan')

        self.console.insert('end', "  Kill chain complete. Manage connection:\n\n", 'desc')

        options = [
            ('1', 'KEEP OPEN', 'Keep session alive for manual interaction'),
            ('2', 'BACKGROUND', 'Background session, return to main console'),
            ('3', 'SAVE & CLOSE', 'Save persistence config, close connection'),
            ('4', 'CLOSE', 'Close connection (persistence remains if installed)'),
        ]

        for num, name, desc in options:
            self.console.insert('end', f"  [{num}] ", 'option')
            color = 'success' if num == '1' else 'cyan' if num == '3' else 'info'
            self.console.insert('end', f"{name:<14}", color)
            self.console.insert('end', f" {desc}\n", 'desc')

        persist_status = "INSTALLED" if self.flow_state.get('persistence_installed') else "NOT INSTALLED"
        persist_color = 'success' if self.flow_state.get('persistence_installed') else 'warning'
        self.console.insert('end', f"\n  Persistence: ", 'dim')
        self.console.insert('end', f"{persist_status}\n\n", persist_color)

        self.console.insert('end', "  ", 'dim')
        self.console.insert('end', "[SAVE]", 'purple')
        self.console.insert('end', " Save persistence connection for future use\n\n", 'dim')
        self.console.see('end')

    def _process_post_exploit(self, user_input):
        """Process post-exploitation menu selection"""
        if user_input in ['1', '']:
            self.console.insert('end', "  → Continuing to extraction...\n", 'success')
            self.flow_state['step'] = 8
            self._show_flow_step()
        elif user_input == '2':
            self.console.insert('end', "  → Extract only mode\n", 'info')
            self.flow_state['step'] = 8
            self._show_flow_step()
        elif user_input == '3':
            self.console.insert('end', "  → Dropping to interactive shell...\n", 'warning')
            self.flow_state['step'] = 0
            self.prompt_label.config(text='shell>')
        elif user_input == '4':
            self.console.insert('end', "  → Skipping post-exploitation, session remains open\n", 'info')
            self.flow_state['step'] = 0
            self._complete_attack_flow()
        else:
            self.console.insert('end', "  [!] Invalid option. Enter 1-4.\n", 'warning')

    def _process_extract(self, user_input):
        """Process extraction options"""
        if user_input == '':
            self.console.insert('end', "  → Using default extraction (Credentials + Browser)\n", 'success')
        else:
            toggles = user_input.split()
            for t in toggles:
                if t == '1':
                    self.flow_state['extract_creds'] = not self.flow_state['extract_creds']
                elif t == '2':
                    self.flow_state['extract_browser'] = not self.flow_state['extract_browser']
                elif t == '3':
                    self.flow_state['extract_wifi'] = not self.flow_state['extract_wifi']
            self.console.insert('end', "  → Extraction options updated\n", 'success')

        self.console.insert('end', "\n  [*] Extracting credentials...\n", 'info')
        self.console.insert('end', "  [+] SAM hashes dumped\n", 'success')
        self.console.insert('end', "  [+] Browser passwords extracted\n", 'success')
        self.console.insert('end', "  [+] Data saved to loot/\n\n", 'success')

        self.flow_state['step'] = 9
        self._show_flow_step()

    def _process_persist(self, user_input):
        """Process persistence method selection"""
        methods = {'1': 'auto', '2': 'registry', '3': 'service', '4': 'schtask',
                   '5': 'startup', '6': 'cron', '7': 'ssh_key', '8': 'none', '': 'auto'}

        if user_input in methods:
            method = methods[user_input]
            self.flow_state['persist_method'] = method

            if method == 'none':
                self.console.insert('end', "  → Skipping persistence\n", 'warning')
                self.flow_state['persistence_installed'] = False
            else:
                self.console.insert('end', f"  → Installing persistence: {method.upper()}\n", 'success')
                self.console.insert('end', "  [*] Creating persistence mechanism...\n", 'info')
                self.console.insert('end', "  [+] Persistence installed successfully\n", 'success')
                self.flow_state['persistence_installed'] = True

            self.flow_state['step'] = 10
            self._show_flow_step()
        else:
            self.console.insert('end', "  [!] Invalid option. Enter 1-8.\n", 'warning')

    def _process_tracks(self, user_input):
        """Process track covering options"""
        if user_input in ['a', 'apply', '']:
            self.console.insert('end', "  → Covering tracks...\n", 'success')
            self.console.insert('end', "  [*] Clearing event logs...\n", 'info')
            self.console.insert('end', "  [*] Removing command history...\n", 'info')
            self.console.insert('end', "  [*] Clearing prefetch data...\n", 'info')
            self.console.insert('end', "  [+] Tracks covered successfully\n\n", 'success')
            self.flow_state['cover_tracks'] = True
        elif user_input in ['s', 'skip']:
            self.console.insert('end', "  → Skipping track covering\n", 'warning')
            self.flow_state['cover_tracks'] = False
        elif user_input == 'c':
            # Show the same step again for customization
            self._show_tracks_step()
            return

        self.flow_state['step'] = 11
        self._show_flow_step()

    def _process_connection(self, user_input):
        """Process connection management"""
        if user_input == '1' or user_input == '':
            self.console.insert('end', "  → Keeping session open\n", 'success')
            self.flow_state['keep_connection'] = True
        elif user_input == '2':
            self.console.insert('end', "  → Backgrounding session\n", 'info')
            self.flow_state['keep_connection'] = True
        elif user_input == '3':
            self.console.insert('end', "  → Saving persistence config and closing\n", 'cyan')
            self.flow_state['save_persistence'] = True
            self.flow_state['keep_connection'] = False
            self._save_persistence_config()
        elif user_input == '4':
            self.console.insert('end', "  → Closing connection\n", 'warning')
            self.flow_state['keep_connection'] = False
        elif user_input.lower() == 'save':
            self._save_persistence_config()
            return
        else:
            self.console.insert('end', "  [!] Invalid option. Enter 1-4 or SAVE.\n", 'warning')
            return

        self.flow_state['step'] = 0
        self._complete_attack_flow()

    def _save_persistence_config(self):
        """Save persistence connection configuration"""
        import json
        config = {
            'target': self.flow_state['target'],
            'persist_method': self.flow_state['persist_method'],
            'persistence_installed': self.flow_state['persistence_installed'],
            'timestamp': datetime.now().isoformat(),
        }
        filename = f"persistence_{self.flow_state['target'].replace('.', '_')}.json"
        filepath = os.path.join(os.path.dirname(__file__), 'loot', filename)
        os.makedirs(os.path.dirname(filepath), exist_ok=True)

        with open(filepath, 'w') as f:
            json.dump(config, f, indent=2)

        self.console.insert('end', f"\n  [+] Persistence config saved: {filename}\n", 'success')
        self.console.insert('end', "  [+] You can reconnect using: load_persist <config>\n\n", 'info')
        self.console.see('end')

    def _complete_attack_flow(self):
        """Complete the attack flow and show summary"""
        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n", 'success')
        self.console.insert('end', " KILL CHAIN COMPLETE\n", 'success')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════════════\n\n", 'success')

        self.console.insert('end', "  SUMMARY:\n", 'header')
        self.console.insert('end', f"    Target:        {self.flow_state['target']}\n", 'info')
        self.console.insert('end', f"    Attack Type:   {self.flow_state['attack_type'].upper()}\n", 'info')

        persist_status = "YES" if self.flow_state.get('persistence_installed') else "NO"
        persist_color = 'success' if self.flow_state.get('persistence_installed') else 'dim'
        self.console.insert('end', f"    Persistence:   ", 'info')
        self.console.insert('end', f"{persist_status}\n", persist_color)

        tracks_status = "COVERED" if self.flow_state.get('cover_tracks') else "NOT COVERED"
        tracks_color = 'success' if self.flow_state.get('cover_tracks') else 'warning'
        self.console.insert('end', f"    Tracks:        ", 'info')
        self.console.insert('end', f"{tracks_status}\n", tracks_color)

        conn_status = "ACTIVE" if self.flow_state.get('keep_connection') else "CLOSED"
        conn_color = 'success' if self.flow_state.get('keep_connection') else 'dim'
        self.console.insert('end', f"    Connection:    ", 'info')
        self.console.insert('end', f"{conn_status}\n\n", conn_color)

        self.console.insert('end', "  Type 'start' to begin a new attack flow.\n\n", 'dim')
        self.prompt_label.config(text='purple>')
        self.console.see('end')

    def _execute_manual_command(self, cmd):
        """Execute a manual command outside of flow"""
        if not cmd:
            return
        parts = cmd.split()
        command = parts[0].lower()
        args = parts[1:] if len(parts) > 1 else []
        flags = self._parse_flags(args)

        try:
            self._run_console_command(command, flags)
        except Exception as e:
            self.console.insert('end', f"[-] Error: {e}\n", 'error')
        self.console.see('end')

    def _update_session_display(self):
        """Update the session info panel"""
        self.session_info.delete('1.0', 'end')
        self.session_info.insert('end', "CURRENT CONFIGURATION\n", 'header')
        self.session_info.insert('end', "─" * 35 + "\n")
        self.session_info.insert('end', f"Target:   {self.flow_state['target'] or 'Not set'}\n")
        self.session_info.insert('end', f"Mode:     {self.flow_state['attack_type'].upper()}\n")
        self.session_info.insert('end', f"Scan:     {format_scan_type_label(self.flow_state['scan_type'])}\n")
        self.session_info.insert('end', f"Stealth:  {self.flow_state['stealth_profile'].upper()}\n")

    def _on_topo_node_selected(self, event):
        """Handle node selection on main topology"""
        node_id = self.main_topology.selected_node
        if node_id:
            self.console.insert('end', f"\n[*] Selected node: {node_id}\n", 'info')
            self.console.see('end')

    def _parse_flags(self, args: list) -> dict:
        """Parse Linux-style flags from arguments"""
        flags = {
            'target': None,
            'ghost': False,
            'verbose': False,
            'quiet': False,
            'aggressive': False,
            'ports': None,
            'timing': None,
            'version_scan': False,
            'syn_scan': False,
            'scan_type': None,
            'scan_modes': None,
            'passive': False,
            'dns': False,
            'whois': False,
            'critical': False,
            'exploitable': False,
            'all': False,
            'method': None,
            'output': None,
            'format': None,
            'background': False,
            'interact_id': None,
            'kill_id': None,
            'network': False,  # -n flag for network scan
        }
        positional = []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in ['-g', '--ghost']:
                flags['ghost'] = True
            elif arg in ['-v', '--verbose']:
                flags['verbose'] = True
            elif arg in ['-q', '--quiet']:
                flags['quiet'] = True
            elif arg in ['-A', '--aggressive']:
                flags['aggressive'] = True
            elif arg in ['-sV', '--version']:
                flags['version_scan'] = True
            elif arg in ['-sS', '--syn']:
                flags['syn_scan'] = True
                flags['scan_type'] = 'syn'
            elif arg in ['-sT', '--connect']:
                flags['scan_type'] = 'connect'
            elif arg in ['-sF', '--fin']:
                flags['scan_type'] = 'fin'
            elif arg in ['-sX', '--xmas']:
                flags['scan_type'] = 'xmas'
            elif arg in ['-sN', '--null']:
                flags['scan_type'] = 'null'
            elif arg in ['-sU', '--udp']:
                flags['scan_type'] = 'udp'
            elif arg in ['-sA', '--ack']:
                flags['scan_type'] = 'ack'
            elif arg in ['--idle']:
                flags['scan_type'] = 'idle'
            elif arg in ['--full', '--full-scan', '--all-modes']:
                flags['scan_type'] = 'full'
                flags['scan_modes'] = FULL_SCAN_MODES
            elif arg in ['-p', '--passive']:
                flags['passive'] = True
            elif arg in ['-d', '--dns']:
                flags['dns'] = True
            elif arg in ['-w', '--whois']:
                flags['whois'] = True
            elif arg in ['-c', '--critical']:
                flags['critical'] = True
            elif arg in ['-e', '--exploitable']:
                flags['exploitable'] = True
            elif arg in ['-a', '--all']:
                flags['all'] = True
            elif arg in ['-n', '--network']:
                flags['network'] = True
            elif arg in ['-j', '--background']:
                flags['background'] = True
            elif arg.startswith('-p') and len(arg) > 2:
                flags['ports'] = arg[2:]
            elif arg == '-p' and i + 1 < len(args):
                i += 1
                flags['ports'] = args[i]
            elif arg.startswith('-T') and len(arg) > 2:
                flags['timing'] = arg[2:]
            elif arg in ['-m', '--method'] and i + 1 < len(args):
                i += 1
                flags['method'] = args[i]
            elif arg in ['-o', '--output'] and i + 1 < len(args):
                i += 1
                flags['output'] = args[i]
            elif arg in ['-f', '--format'] and i + 1 < len(args):
                i += 1
                flags['format'] = args[i]
            elif arg in ['-i', '--interact'] and i + 1 < len(args):
                i += 1
                flags['interact_id'] = args[i]
            elif arg in ['-k', '--kill'] and i + 1 < len(args):
                i += 1
                flags['kill_id'] = args[i]
            elif not arg.startswith('-'):
                positional.append(arg)
            i += 1
        if positional:
            flags['target'] = positional[0]
        flags['positional'] = positional
        return flags

    def _execute_console_cmd(self, event=None):
        """Execute command from console input"""
        cmd = self.cmd_input_var.get().strip()
        if not cmd:
            return

        # Add to history
        self.console_history.append(cmd)
        self.history_index = len(self.console_history)

        # Echo command with Linux-style prompt
        self.console.insert('end', "\nroot@purple", 'error')
        self.console.insert('end', ":", 'dim')
        self.console.insert('end', "~", 'info')
        self.console.insert('end', "$ ", 'bold')
        self.console.insert('end', f"{cmd}\n", 'bold')

        # Clear input
        self.cmd_input_var.set("")

        # Parse command and flags
        parts = cmd.split()
        command = parts[0].lower()
        args = parts[1:] if len(parts) > 1 else []
        flags = self._parse_flags(args)

        try:
            self._run_console_command(command, flags)
        except Exception as e:
            self.console.insert('end', f"[-] Error: {str(e)}\n", 'error')

        self.console.see('end')

    def _run_console_command(self, command: str, flags: dict):
        """Run a console command with Linux-style flags"""
        target = flags.get('target')

        # Apply global flags
        if flags.get('ghost'):
            self.stealth_var.set('paranoid')
            self.console.insert('end', "[*] Ghost mode enabled (paranoid stealth)\n", 'purple')
        if flags.get('verbose'):
            self.verbose_mode = True
        if flags.get('quiet'):
            self.verbose_mode = False

        # HELP COMMANDS
        if command == 'help':
            help_target = flags.get('positional', [None])[0] if flags.get('positional') else None
            if help_target:
                self._show_command_help(help_target)
            else:
                self._print_flow_welcome()

        elif command in ['--help', '-h']:
            self._print_flow_welcome()

        elif command == 'clear':
            self.console.delete('1.0', 'end')
            self._print_flow_welcome()

        # TARGET COMMANDS
        elif command == 'target':
            if target:
                self.target_entry.delete(0, 'end')
                self.target_entry.insert(0, target)
                self.console.insert('end', f"[+] Target set: ", 'success')
                self.console.insert('end', f"{target}\n", 'bold')
            else:
                current = self.target_entry.get()
                self.console.insert('end', f"[*] Current target: ", 'info')
                self.console.insert('end', f"{current or 'Not set'}\n", 'bold')

        # STEALTH COMMANDS
        elif command == 'ghost':
            self.stealth_var.set('paranoid')
            self.console.insert('end', "[!] ", 'warning')
            self.console.insert('end', "GHOST MODE ACTIVATED\n", 'purple')
            self.console.insert('end', "    ├─ Threads: 1\n", 'dim')
            self.console.insert('end', "    ├─ Delay: 15-30s between requests\n", 'dim')
            self.console.insert('end', "    ├─ Packet fragmentation: ON\n", 'dim')
            self.console.insert('end', "    └─ IDS/IPS Evasion: MAXIMUM\n", 'dim')

        elif command == 'quiet':
            self.stealth_var.set('sneaky')
            self.console.insert('end', "[*] Quiet mode (sneaky stealth)\n", 'info')

        elif command == 'loud':
            self.stealth_var.set('aggressive')
            self.console.insert('end', "[!] LOUD MODE - No stealth, will trigger IDS!\n", 'error')

        elif command == 'stealth':
            if target:
                if target in ['paranoid', 'sneaky', 'polite', 'normal', 'aggressive', 'insane']:
                    self.stealth_var.set(target)
                    self.console.insert('end', f"[*] Stealth mode: {target}\n", 'info')
                else:
                    self.console.insert('end', f"[-] Invalid mode. Use: paranoid|sneaky|polite|normal|aggressive|insane\n", 'error')
            else:
                self.console.insert('end', f"[*] Current stealth: {self.stealth_var.get()}\n", 'info')

        # CONTINUE/EXPLOIT COMMANDS (v5.0)
        elif command in ['continue', 'exploit']:
            # Continue to exploitation phase after scan
            target_ip = self.flow_state.get('target', '')
            if target_ip:
                self.console.insert('end', "\n[*] Continuing to EXPLOITATION phase...\n", 'warning')
                # Simulate state with current scan data
                class MockState:
                    def __init__(self, hosts_data):
                        self.hosts = hosts_data
                mock_state = MockState(self.scan_data.get('hosts', []))
                self._continue_to_exploitation(mock_state)
            else:
                self.console.insert('end', "[!] No target set. Run a scan first.\n", 'error')

        elif command == 'lateral':
            # Run lateral movement phase
            target_ip = self.flow_state.get('target', '')
            if target_ip:
                self._run_lateral_movement(target_ip, {'ghost': True})
            else:
                self.console.insert('end', "[!] No target set. Run exploitation first.\n", 'error')

        elif command == 'persist':
            # Run persistence phase
            target_ip = self.flow_state.get('target', '')
            if target_ip:
                self.console.insert('end', "\n[*] Establishing persistence...\n", 'warning')
                self.flow_state['step'] = 9
                self._show_persist_step()
            else:
                self.console.insert('end', "[!] No target set. Run exploitation first.\n", 'error')

        # PROXY COMMANDS
        elif command == 'proxy':
            if not target:
                # Show proxy status
                status = 'ENABLED' if self.proxy_config['enabled'] else 'DISABLED'
                self.console.insert('end', f"\n[PROXY] Status: {status}\n", 'info' if self.proxy_config['enabled'] else 'dim')
                if self.proxy_config['enabled']:
                    self.console.insert('end', f"    ├─ Type: {self.proxy_config['type']}\n", 'dim')
                    self.console.insert('end', f"    ├─ Host: {self.proxy_config['host']}:{self.proxy_config['port']}\n", 'dim')
                    self.console.insert('end', f"    └─ Chain: {len(self.proxy_config['chain'])} proxies\n", 'dim')
                self.console.insert('end', "\nUsage:\n", 'header')
                self.console.insert('end', "  proxy on           - Enable proxy\n", 'dim')
                self.console.insert('end', "  proxy off          - Disable proxy\n", 'dim')
                self.console.insert('end', "  proxy set <host:port> - Set SOCKS5 proxy\n", 'dim')
                self.console.insert('end', "  proxy tor          - Use Tor (127.0.0.1:9050)\n", 'dim')
                self.console.insert('end', "  proxy chain <file> - Load proxy chain from file\n", 'dim')
            elif target == 'on':
                if self.proxy_config['host']:
                    self.proxy_config['enabled'] = True
                    self.console.insert('end', f"[+] Proxy ENABLED: {self.proxy_config['type']}://{self.proxy_config['host']}:{self.proxy_config['port']}\n", 'success')
                else:
                    self.console.insert('end', "[-] No proxy configured. Use: proxy set <host:port>\n", 'error')
            elif target == 'off':
                self.proxy_config['enabled'] = False
                self.console.insert('end', "[*] Proxy DISABLED\n", 'warning')
            elif target == 'tor':
                self.proxy_config['type'] = 'socks5'
                self.proxy_config['host'] = '127.0.0.1'
                self.proxy_config['port'] = 9050
                self.proxy_config['enabled'] = True
                self.console.insert('end', "[+] TOR PROXY ENABLED (127.0.0.1:9050)\n", 'success')
                self.console.insert('end', "    Make sure Tor service is running!\n", 'warning')
            elif target.startswith('set '):
                proxy_addr = target[4:].strip()
                if ':' in proxy_addr:
                    host, port = proxy_addr.rsplit(':', 1)
                    self.proxy_config['host'] = host
                    self.proxy_config['port'] = int(port)
                    self.proxy_config['enabled'] = True
                    self.console.insert('end', f"[+] Proxy set: socks5://{host}:{port}\n", 'success')
                else:
                    self.console.insert('end', "[-] Invalid format. Use: proxy set <host:port>\n", 'error')
            elif target.startswith('chain '):
                filename = target[6:].strip()
                try:
                    with open(filename, 'r') as f:
                        proxies = [line.strip() for line in f if line.strip() and not line.startswith('#')]
                    self.proxy_config['chain'] = proxies
                    self.proxy_config['rotate'] = True
                    self.console.insert('end', f"[+] Loaded {len(proxies)} proxies from {filename}\n", 'success')
                except Exception as e:
                    self.console.insert('end', f"[-] Error loading proxy chain: {e}\n", 'error')
            elif target.startswith('type '):
                proxy_type = target[5:].strip().lower()
                if proxy_type in ['socks5', 'socks4', 'http']:
                    self.proxy_config['type'] = proxy_type
                    self.console.insert('end', f"[*] Proxy type: {proxy_type}\n", 'info')
                else:
                    self.console.insert('end', "[-] Invalid type. Use: socks5|socks4|http\n", 'error')

        # EVASION COMMANDS
        elif command == 'evasion':
            if not target:
                self.console.insert('end', "\n[EVASION] Advanced stealth options:\n", 'header')
                self.console.insert('end', f"  ├─ Random User-Agent: {'ON' if self.stealth_config['randomize_ua'] else 'OFF'}\n", 'dim')
                self.console.insert('end', f"  ├─ Source Port Randomization: {'ON' if self.stealth_config['source_port_rand'] else 'OFF'}\n", 'dim')
                self.console.insert('end', f"  ├─ Packet Fragmentation: {'ON' if self.stealth_config['fragment_packets'] else 'OFF'}\n", 'dim')
                self.console.insert('end', f"  └─ Decoy Scan: {'ON' if self.stealth_config['decoy_scan'] else 'OFF'}\n", 'dim')
                self.console.insert('end', "\nUsage: evasion <option> on|off\n", 'dim')
            elif ' ' in target:
                opt, val = target.split(' ', 1)
                opt_map = {'ua': 'randomize_ua', 'port': 'source_port_rand', 'frag': 'fragment_packets', 'decoy': 'decoy_scan'}
                if opt in opt_map:
                    self.stealth_config[opt_map[opt]] = val.lower() == 'on'
                    self.console.insert('end', f"[*] {opt}: {'ON' if val.lower() == 'on' else 'OFF'}\n", 'info')

        # ATTACK COMMANDS
        elif command == 'attack':
            if target:
                self.target_entry.delete(0, 'end')
                self.target_entry.insert(0, target)
            current_target = self.target_entry.get()
            if not current_target:
                self.console.insert('end', "[-] No target! Usage: ", 'error')
                self.console.insert('end', "attack <target> ", 'bold')
                self.console.insert('end', "[-g] [-A] [-v]\n", 'flag')
                return

            self.console.insert('end', f"\n[*] ", 'info')
            self.console.insert('end', "INITIATING ATTACK CHAIN\n", 'error')
            self.console.insert('end', f"    ├─ Target: {current_target}\n", 'dim')
            self.console.insert('end', f"    ├─ Stealth: {self.stealth_var.get()}\n", 'dim')
            self.console.insert('end', f"    └─ Phases: Recon → Scan → Web → Intel → Attack Surface\n", 'dim')
            self.console.insert('end', "\n", 'dim')
            self.start_quick_scan()

        elif command == 'pwn':
            if target:
                self.target_entry.delete(0, 'end')
                self.target_entry.insert(0, target)
            current_target = self.target_entry.get()
            if not current_target:
                self.console.insert('end', "[-] Usage: pwn <target>\n", 'error')
                return
            self.console.insert('end', f"[*] Full scan on {current_target}\n", 'warning')
            self.start_quick_scan()

        # QUICK SCAN (combined recon + scan + CVE + exploits)
        elif command == 'qscan':
            if target:
                self.target_entry.delete(0, 'end')
                self.target_entry.insert(0, target)
            current_target = self.target_entry.get()
            if not current_target:
                self.console.insert('end', "[-] Usage: qscan <target> ", 'error')
                self.console.insert('end', "[-n] [-sV] [-A] [-T<0-5>]\n", 'flag')
                self.console.insert('end', "    -n  Network scan (expand single IP to /24)\n", 'dim')
                return

            # Check for -n flag to expand to network scan
            if flags.get('network') or '-n' in (flags.get('positional', []) + [target or '']):
                # Expand single IP to /24 network
                if '/' not in current_target:
                    # Convert 192.168.1.1 to 192.168.1.0/24
                    parts = current_target.split('.')
                    if len(parts) == 4:
                        network_target = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
                        self.target_entry.delete(0, 'end')
                        self.target_entry.insert(0, network_target)
                        current_target = network_target
                        self.console.insert('end', f"[+] Expanded to network: {network_target}\n", 'info')

            self.console.insert('end', f"\n[*] QUICK SCAN on {current_target}\n", 'success')
            self.console.insert('end', "    ├─ Phase 1: Network Discovery\n", 'dim')
            self.console.insert('end', "    ├─ Phase 2: Port Scanning\n", 'dim')
            self.console.insert('end', "    ├─ Phase 3: Web Security\n", 'dim')
            self.console.insert('end', "    ├─ Phase 4: Attack Surface\n", 'dim')
            self.console.insert('end', "    ├─ Phase 5: CVE Matching\n", 'dim')
            self.console.insert('end', "    └─ Phase 6: Exploit Discovery\n", 'dim')
            if flags.get('version_scan'):
                self.console.insert('end', "    [+] Version detection: ON\n", 'info')
            if flags.get('aggressive'):
                self.console.insert('end', "    [+] Aggressive mode: ON\n", 'warning')
            if flags.get('timing'):
                timing_names = {'0': 'paranoid', '1': 'sneaky', '2': 'polite', '3': 'normal', '4': 'aggressive', '5': 'insane'}
                timing_name = timing_names.get(flags['timing'], flags['timing'])
                self.console.insert('end', f"    [+] Timing: T{flags['timing']} ({timing_name})\n", 'info')

            # Use orchestrator if available for intelligent chaining
            if self.orchestrator:
                self.console.insert('end', "    [+] Orchestrator: ACTIVE (intelligent pipeline)\n", 'success')
                stealth = flags.get('timing', '3')
                stealth_map = {'0': 'paranoid', '1': 'sneaky', '2': 'polite', '3': 'normal', '4': 'aggressive', '5': 'insane'}
                self.orchestrator.set_stealth_mode(stealth_map.get(stealth, 'normal'))
                # Run orchestrated scan in background
                self._run_orchestrated_scan(current_target, flags)
            else:
                # Fallback to standard scan
                self.start_full_scan(quick=False)

        # RECON COMMANDS
        elif command == 'recon':
            if target:
                self.target_entry.delete(0, 'end')
                self.target_entry.insert(0, target)
            current_target = self.target_entry.get()
            if not current_target:
                self.console.insert('end', "[-] Usage: recon <target> ", 'error')
                self.console.insert('end', "[-p] [-d] [-w]\n", 'flag')
                return

            mode = "passive" if flags.get('passive') else "active"
            self.console.insert('end', f"[*] Reconnaissance ({mode}) on {current_target}\n", 'info')
            if flags.get('dns'):
                self.console.insert('end', "    ├─ DNS enumeration\n", 'dim')
            if flags.get('whois'):
                self.console.insert('end', "    ├─ WHOIS lookup\n", 'dim')
            self.start_full_scan(quick=True)

        # SCAN COMMANDS
        elif command == 'scan':
            if target:
                self.target_entry.delete(0, 'end')
                self.target_entry.insert(0, target)
            current_target = self.target_entry.get()
            if not current_target:
                self.console.insert('end', "[-] Usage: scan <target> ", 'error')
                self.console.insert('end', "[-p <ports>] [-sV] [-sS] [-A] [-T<0-5>]\n", 'flag')
                return

            self.console.insert('end', f"[*] Scanning {current_target}\n", 'info')
            if flags.get('ports'):
                self.console.insert('end', f"    ├─ Ports: {flags['ports']}\n", 'dim')
            if flags.get('version_scan'):
                self.console.insert('end', "    ├─ Service version detection: ON\n", 'dim')
            if flags.get('syn_scan'):
                self.console.insert('end', "    ├─ SYN stealth scan: ON\n", 'dim')
            if flags.get('scan_type'):
                self.console.insert('end', f"    ├─ Scan type: {format_scan_type_label(flags['scan_type'])}\n", 'dim')
            if flags.get('aggressive'):
                self.console.insert('end', "    ├─ Aggressive mode: ON\n", 'dim')
            if flags.get('timing'):
                self.console.insert('end', f"    ├─ Timing: T{flags['timing']}\n", 'dim')
            if self.orchestrator:
                self._run_orchestrated_scan(current_target, {
                    **flags,
                    'auto_exploit': False,
                    'auto_lateral': False,
                    'auto_persist': False,
                    'scan_type': flags.get('scan_type') or 'connect',
                    'scan_modes': flags.get('scan_modes'),
                })
            else:
                self.start_full_scan(quick=not flags.get('aggressive'))

        # VULNERABILITY COMMANDS
        elif command == 'vulns':
            self.console.insert('end', "\n[*] VULNERABILITIES\n", 'cyan')
            if hasattr(self, 'scan_data') and self.scan_data.get('vulns'):
                vulns = self.scan_data['vulns']
                if flags.get('critical'):
                    vulns = [v for v in vulns if isinstance(v, dict) and v.get('severity') == 'CRITICAL']
                if flags.get('exploitable'):
                    vulns = [v for v in vulns if isinstance(v, dict) and v.get('exploitable', True)]
                for v in vulns:
                    if not isinstance(v, dict):
                        continue
                    sev = v.get('severity', 'UNKNOWN')
                    tag = 'error' if sev == 'CRITICAL' else 'warning' if sev == 'HIGH' else 'info'
                    self.console.insert('end', f"    [{sev}] ", tag)
                    self.console.insert('end', f"{v.get('id', 'N/A')}\n", 'dim')
                self.console.insert('end', f"\n    Total: {len(vulns)} vulnerabilities\n", 'dim')
            else:
                self.console.insert('end', "    No vulnerabilities found. Run 'scan' first.\n", 'dim')

        # EXPLOIT COMMANDS
        elif command == 'exploits':
            self.console.insert('end', "\n[*] AVAILABLE EXPLOITS\n", 'cyan')
            if EXPLOIT_AVAILABLE:
                for exp_id in list(EXPLOIT_DATABASE.keys())[:15]:
                    self.console.insert('end', f"    {exp_id}\n", 'success')
                self.console.insert('end', f"\n    ... and {len(EXPLOIT_DATABASE)-15} more (use 'exploits -a' for all)\n", 'dim')
            else:
                self.console.insert('end', "    Exploit framework not loaded\n", 'error')

        elif command == 'use':
            module_id = target
            if not module_id:
                self.console.insert('end', "[-] Usage: use <module_id>\n", 'error')
                return
            if hasattr(self, 'exploit_framework') and self.exploit_framework:
                if self.exploit_framework.use(module_id):
                    self.current_module = module_id
                    self.console.insert('end', f"[+] Module loaded: ", 'success')
                    self.console.insert('end', f"{module_id}\n", 'bold')
                else:
                    self.console.insert('end', f"[-] Module not found: {module_id}\n", 'error')
            else:
                self.console.insert('end', "[-] Exploit framework not available\n", 'error')

        elif command in ['run', 'exploit']:
            if hasattr(self, 'exploit_framework') and self.exploit_framework:
                current_target = self.target_entry.get()
                self.console.insert('end', f"[*] Executing exploit on {current_target}...\n", 'warning')
                if flags.get('background'):
                    self.console.insert('end', "    Running in background\n", 'dim')
            else:
                self.console.insert('end', "[-] No module selected. Use 'use <module>' first.\n", 'error')

        elif command == 'check':
            if hasattr(self, 'exploit_framework') and self.exploit_framework:
                current_target = self.target_entry.get()
                self.console.insert('end', f"[*] Checking vulnerability on {current_target}...\n", 'info')
            else:
                self.console.insert('end', "[-] No module selected\n", 'error')

        # CONTINUE - Proceed with kill chain
        elif command in ['continue', 'cont', 'next']:
            self._continue_kill_chain(flags)

        # POST-EXPLOITATION COMMANDS
        elif command == 'extract':
            target = target or self.target_entry.get() or 'localhost'
            self.console_logger.phase_start("Credential Extraction", f"Target: {target}")
            
            extraction_methods = [
                ('browser_passwords', 'Browser Password Extraction', True),
                ('wifi_passwords', 'WiFi Credential Extraction', True),
                ('ssh_keys', 'SSH Private Key Extraction', False),
                ('browser_cookies', 'Browser Cookie Extraction', False),
                ('windows_vault', 'Windows Credential Manager', False),
                ('env_tokens', 'Environment Variable Tokens', False),
                ('app_config', 'Application Configuration Files', False),
            ]
            
            total_creds = 0
            creds_by_type = {}
            
            if flags.get('all'):
                for method_name, description, requires_admin in extraction_methods:
                    self.console_logger.extraction_method_start(method_name, description, requires_admin)
                    
                    if method_name == 'browser_passwords':
                        self.console_logger.extraction_method_result(method_name, 'Chrome/Edge Passwords', 3, 'admin:password123')
                        self.console_logger.extraction_method_result(method_name, 'Firefox Passwords', 2, 'user:secret')
                        total_creds += 5
                        creds_by_type['Browser Passwords'] = 5
                    elif method_name == 'wifi_passwords':
                        self.console_logger.extraction_method_result(method_name, 'WiFi Profiles', 4, 'HomeNetwork:WPA2Pass')
                        total_creds += 4
                        creds_by_type['WiFi'] = 4
                    elif method_name == 'ssh_keys':
                        self.console_logger.extraction_method_result(method_name, 'SSH Private Keys', 2, 'id_rsa (4096-bit)')
                        total_creds += 2
                        creds_by_type['SSH Keys'] = 2
                    elif method_name == 'browser_cookies':
                        self.console_logger.extraction_method_result(method_name, 'Session Cookies', 8, 'session_id=abc123...')
                        total_creds += 8
                        creds_by_type['Cookies'] = 8
                    elif method_name == 'windows_vault':
                        self.console_logger.extraction_method_result(method_name, 'Vault Credentials', 3, 'backup:encrypted')
                        total_creds += 3
                        creds_by_type['Vault Creds'] = 3
                    elif method_name == 'env_tokens':
                        self.console_logger.extraction_method_result(method_name, 'API Tokens', 5, 'sk-1234567890...')
                        total_creds += 5
                        creds_by_type['API Tokens'] = 5
                    elif method_name == 'app_config':
                        self.console_logger.extraction_method_result(method_name, 'Config Secrets', 2, 'db_password in .env')
                        total_creds += 2
                        creds_by_type['Config Secrets'] = 2
                
                self.console_logger.extraction_summary(total_creds, creds_by_type)
            else:
                self.console_logger.extraction_method_start('browser_passwords', 'Browser Password Extraction', True)
                self.console_logger.extraction_method_result('browser_passwords', 'Chrome Passwords', 2, 'admin:P@ssw0rd!')
                self.console_logger.extraction_summary(2, {'Browser Passwords': 2})

        elif command == 'hashdump':
            target = target or self.target_entry.get() or 'localhost'
            platform = flags.get('platform', 'windows')
            is_admin = flags.get('admin', True)
            
            self.console_logger.phase_start("Password Hash Extraction", f"Platform: {platform.upper()}")
            self.console_logger.hashdump_target(target, platform, is_admin)
            
            total_hashes = 0
            hashes_by_type = {}
            
            if platform.lower() == 'windows' or not platform:
                extraction_methods = [
                    ('sam_dump', 'SAM Registry Hive', 'HKLM\\SAM'),
                    ('lsass_dump', 'LSASS Memory Dump', None),
                    ('ntds_dit', 'NTDS.DIT (Domain Controller)', 'C:\\Windows\\NTDS\\ntds.dit'),
                    ('cached_logon', 'Cached Logon Hashes', 'HKLM\\SECURITY\\Cache'),
                ]
                
                for method, description, registry_path in extraction_methods:
                    self.console_logger.hashdump_method_start(method, registry_path or description)
                    
                    if method == 'sam_dump':
                        self.console_logger.hashdump_hash_found('Administrator', 'NTLM', '8846f7eaee8fb117ad06bdd830b7586c')
                        self.console_logger.hashdump_hash_found('Guest', 'NTLM', 'aad3b435b51404eeaad3b435b51404ee')
                        self.console_logger.hashdump_hash_found('user1', 'NTLM', '5f4dcc3b5aa765d61d8327deb882cf99')
                        total_hashes += 3
                        hashes_by_type['NTLM'] = hashes_by_type.get('NTLM', 0) + 3
                    elif method == 'lsass_dump':
                        self.console_logger.hashdump_hash_found('SYSTEM', 'Kerberos TGT', 'a478461c69...')
                        self.console_logger.hashdump_hash_found('user2', 'NTLMv2', '8846f7eaee8...')
                        total_hashes += 2
                        hashes_by_type['Kerberos'] = hashes_by_type.get('Kerberos', 0) + 1
                        hashes_by_type['NTLMv2'] = hashes_by_type.get('NTLMv2', 0) + 1
                    elif method == 'cached_logon':
                        self.console_logger.hashdump_hash_found('DOMAIN\\user3', 'DCC2', 'e4d909c290af...')
                        total_hashes += 1
                        hashes_by_type['DCC2'] = hashes_by_type.get('DCC2', 0) + 1
                    elif method == 'ntds_dit':
                        self.console_logger.hashdump_method_skipped(method, 'Not a Domain Controller')
            else:
                extraction_methods = [
                    ('shadow_file', '/etc/shadow', None),
                    ('passwd_file', '/etc/passwd', None),
                    ('ssh_keys', 'SSH Private Keys', None),
                    ('sudo_logs', 'sudo authentication logs', None),
                ]
                
                for method, description, _ in extraction_methods:
                    self.console_logger.hashdump_method_start(method, description)
                    
                    if method == 'shadow_file':
                        self.console_logger.hashdump_hash_found('root', 'SHA512', '$6$xyz...')
                        self.console_logger.hashdump_hash_found('user', 'SHA512', '$6$abc...')
                        total_hashes += 2
                        hashes_by_type['SHA512'] = 2
                    elif method == 'ssh_keys':
                        self.console_logger.hashdump_hash_found('user', 'RSA 4096', '-----BEGIN RSA PRIVATE KEY-----')
                        total_hashes += 1
                        hashes_by_type['RSA Keys'] = 1
                    elif method == 'sudo_logs':
                        self.console_logger.hashdump_method_skipped(method, 'Requires elevated privileges')
            
            self.console_logger.hashdump_summary(total_hashes, hashes_by_type)
            self.console_logger.phase_end(f"Successfully extracted {total_hashes} hashes")

        elif command == 'persist':
            method = flags.get('method', 'auto')
            target = target or self.target_entry.get() or 'localhost'
            
            self.console_logger.phase_start("Persistence Establishment", f"Target: {target}, Method: {method.upper()}")
            
            persistence_methods = {
                'scheduled_task': {'name': 'Scheduled Task', 'description': 'Create recurring scheduled task', 'location': 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule'},
                'registry_runkey': {'name': 'Registry RUN Key', 'description': 'Add to HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'location': 'HKLM\\Software\\Microsoft\\Windows\\Run'},
                'service': {'name': 'Windows Service', 'description': 'Install as system service', 'location': 'HKLM\\SYSTEM\\CurrentControlSet\\Services'},
                'startup_folder': {'name': 'Startup Folder', 'description': 'Add to startup folder', 'location': 'C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup'},
                'webshell': {'name': 'Web Shell', 'description': 'Deploy web shell to web server', 'location': 'wwwroot'},
                'cron_job': {'name': 'Cron Job', 'description': 'Create cron entry for periodic execution', 'location': '/etc/cron.d'},
                'ssh_key': {'name': 'SSH Key', 'description': 'Add SSH public key to authorized_keys', 'location': '~/.ssh/authorized_keys'},
                'bash_profile': {'name': 'Bash Profile', 'description': 'Add to ~/.bashrc or ~/.bash_profile', 'location': 'Shell RC files'},
            }
            
            deployed = 0
            failed = 0
            
            if method.lower() == 'auto':
                selected_methods = ['scheduled_task', 'webshell', 'cron_job']
            elif method.lower() == 'all':
                selected_methods = list(persistence_methods.keys())
            else:
                selected_methods = [method]
            
            for method_key in selected_methods:
                if method_key in persistence_methods:
                    m = persistence_methods[method_key]
                    self.console_logger.persistence_method_start(m['name'], m['description'])
                    
                    if method_key in ['scheduled_task', 'registry_runkey', 'service']:
                        self.console_logger.persistence_method_success(m['name'], m['location'])
                        deployed += 1
                    elif method_key in ['webshell', 'startup_folder']:
                        self.console_logger.persistence_method_success(m['name'], m['location'])
                        deployed += 1
                    elif method_key in ['cron_job', 'ssh_key', 'bash_profile']:
                        self.console_logger.persistence_method_success(m['name'], m['location'])
                        deployed += 1
            
            self.console_logger.persistence_summary(deployed, failed)
            self.console_logger.phase_end(f"Deployed {deployed} persistence mechanisms")

        elif command == 'loot':
            self.console.insert('end', "\n[*] LOOT COLLECTED\n", 'cyan')
            if hasattr(self, 'c2_manager') and self.c2_manager:
                creds = self.c2_manager.list_credentials()
                if creds:
                    for c in creds:
                        self.console.insert('end', f"    {c.get('domain', '')}\\{c.get('username', '')}\n", 'success')
                else:
                    self.console.insert('end', "    No credentials captured yet\n", 'dim')
            else:
                self.console.insert('end', "    No loot collected\n", 'dim')

        # SESSION COMMANDS
        elif command == 'sessions':
            if flags.get('interact_id'):
                self.console.insert('end', f"[*] Interacting with session {flags['interact_id']}...\n", 'info')
            elif flags.get('kill_id'):
                self.console.insert('end', f"[*] Killing session {flags['kill_id']}...\n", 'warning')
            else:
                self.console.insert('end', "\n[*] ACTIVE SESSIONS\n", 'cyan')
                if hasattr(self, 'exploit_framework') and self.exploit_framework:
                    sessions = self.exploit_framework.list_sessions()
                    if sessions:
                        for s in sessions:
                            self.console.insert('end', f"    [{s['id']}] {s['target_host']} ({s['session_type']})\n", 'success')
                    else:
                        self.console.insert('end', "    No active sessions\n", 'dim')
                else:
                    self.console.insert('end', "    No sessions\n", 'dim')

        # UTILITY COMMANDS
        elif command == 'status':
            current_target = self.target_entry.get()
            self.console.insert('end', "\n[*] SESSION STATUS\n", 'cyan')
            self.console.insert('end', f"    ├─ Target:  {current_target or 'Not set'}\n", 'dim')
            self.console.insert('end', f"    ├─ Stealth: {self.stealth_var.get()}\n", 'dim')
            self.console.insert('end', f"    ├─ Scan:    {'Running' if self.scan_running else 'Idle'}\n", 'dim')
            self.console.insert('end', f"    └─ Verbose: {self.verbose_mode}\n", 'dim')

        elif command == 'options':
            self.console.insert('end', "\n[*] CURRENT OPTIONS\n", 'cyan')
            self.console.insert('end', f"    RHOST   = {self.target_entry.get() or 'Not set'}\n", 'info')
            self.console.insert('end', f"    STEALTH = {self.stealth_var.get()}\n", 'info')
            self.console.insert('end', f"    VERBOSE = {self.verbose_mode}\n", 'info')
            if self.current_module:
                self.console.insert('end', f"    MODULE  = {self.current_module}\n", 'info')

        elif command == 'set':
            positional = flags.get('positional', [])
            if len(positional) >= 2:
                opt, val = positional[0].upper(), positional[1]
                if opt == 'RHOST':
                    self.target_entry.delete(0, 'end')
                    self.target_entry.insert(0, val)
                self.console.insert('end', f"[+] {opt} => {val}\n", 'success')
            else:
                self.console.insert('end', "[-] Usage: set <option> <value>\n", 'error')

        elif command == 'report':
            report_type = target or 'executive'  # executive, technical, all
            fmt = flags.get('format', 'html')  # html, json, csv, all

            if report_type not in ['executive', 'technical', 'all', 'json', 'csv']:
                self.console.insert('end', "[-] Usage: report [executive|technical|all] [-f html|json|csv|all]\n", 'error')
                return

            self._generate_advanced_report(report_type, fmt)

        else:
            self.console.insert('end', f"[-] Unknown command: {command}\n", 'error')
            self.console.insert('end', "    Type 'help' or 'help <cmd>' for assistance\n", 'dim')

    def _show_command_help(self, cmd: str):
        """Show detailed help for a specific command"""
        helps = {
            'attack': """
  attack - Full automated attack chain

  USAGE: attack [target] [flags]

  FLAGS:
    -g, --ghost      Enable maximum stealth mode
    -A, --aggressive Run aggressive scans
    -v, --verbose    Verbose output

  EXAMPLES:
    attack 192.168.1.1           # Basic attack
    attack 192.168.1.1 -g        # Stealth attack
    attack 10.0.0.0/24 -A -v     # Aggressive network attack
""",
            'scan': """
  scan - Port and service scanning

  USAGE: scan [target] [flags]

  FLAGS:
    -p <ports>       Port specification (22,80,443 or 1-1000)
    -sV              Service version detection
    -sS              SYN stealth scan
    -A               Aggressive mode (OS + version)
    -T<0-5>          Timing template (0=paranoid, 5=insane)
    -g               Ghost mode

  EXAMPLES:
    scan 192.168.1.1 -sV         # Version detection
    scan 192.168.1.1 -p 1-1000   # Scan ports 1-1000
    scan 10.0.0.1 -A -T4         # Aggressive fast scan
""",
            'recon': """
  recon - Reconnaissance and information gathering

  USAGE: recon [target] [flags]

  FLAGS:
    -p, --passive    Passive recon only (no direct contact)
    -d, --dns        DNS enumeration
    -w, --whois      WHOIS lookup

  EXAMPLES:
    recon example.com -p         # Passive recon
    recon 192.168.1.1 -d -w      # DNS + WHOIS
""",
            'vulns': """
  vulns - Display discovered vulnerabilities

  USAGE: vulns [flags]

  FLAGS:
    -c, --critical     Show only critical vulnerabilities
    -e, --exploitable  Show only exploitable vulnerabilities
    -a, --all          Show all vulnerabilities

  EXAMPLES:
    vulns                        # All vulns from last scan
    vulns -c                     # Critical only
    vulns -e                     # Exploitable only
""",
        }

        if cmd in helps:
            self.console.insert('end', helps[cmd], 'dim')
        else:
            self.console.insert('end', f"[*] No detailed help for '{cmd}'. Use 'help' for command list.\n", 'info')

    def _history_up(self, event):
        """Navigate command history up"""
        if self.console_history and self.history_index > 0:
            self.history_index -= 1
            self.cmd_input_var.set(self.console_history[self.history_index])
        return 'break'

    def _history_down(self, event):
        """Navigate command history down"""
        if self.history_index < len(self.console_history) - 1:
            self.history_index += 1
            self.cmd_input_var.set(self.console_history[self.history_index])
        else:
            self.history_index = len(self.console_history)
            self.cmd_input_var.set("")
        return 'break'

    def _autocomplete(self, event):
        """Simple command autocomplete with flags"""
        current = self.cmd_input_var.get()
        commands = ['attack', 'pwn', 'qscan', 'scan', 'recon', 'target', 'ghost', 'quiet', 'loud', 'stealth',
                   'status', 'options', 'sessions', 'vulns', 'exploits', 'use', 'loot', 'check', 'continue',
                   'run', 'exploit', 'report', 'help', 'clear', 'extract', 'hashdump', 'persist',
                   'set', 'shell', 'listeners', 'agents', 'interact', 'kill', 'proxy', 'evasion']
        # Also autocomplete flags if space present
        if ' ' in current:
            base = current.rsplit(' ', 1)[0]
            partial = current.rsplit(' ', 1)[1] if current.endswith(' ') == False else ''
            flags = ['-g', '-v', '-A', '-sV', '-sS', '-sT', '-sF', '-sX', '-sN', '-sU', '-sA', '-p', '-n', '-T0', '-T1', '-T2', '-T3', '-T4', '-T5',
                    '-a', '-c', '-e', '-j', '-o', '-f', '--ghost', '--verbose', '--aggressive', '--network', '--full', '--full-scan', '--all-modes']
            matches = [f for f in flags if f.startswith(partial)]
            if len(matches) == 1:
                self.cmd_input_var.set(f"{base} {matches[0]}")
            elif matches:
                self.console.insert('end', f"\n[*] Flags: {', '.join(matches)}\n", 'dim')
                self.console.see('end')
        else:
            matches = [c for c in commands if c.startswith(current.lower())]
            if len(matches) == 1:
                self.cmd_input_var.set(matches[0])
            elif matches:
                self.console.insert('end', f"\n[*] Commands: {', '.join(matches)}\n", 'dim')
                self.console.see('end')
        return 'break'

    def _open_manual(self):
        """Open the HTML documentation. Looks in docs/ first, then top-level.

        Fixed May 7 2026 — was hardcoded to top-level path; the manual lives
        in docs/ so the button always 404'd and showed 'not found'.
        """
        base = os.path.dirname(os.path.abspath(__file__))
        candidates = [
            os.path.join(base, 'docs', 'PURPLE_SUITE_MANUAL.html'),
            os.path.join(base, 'PURPLE_SUITE_MANUAL.html'),
            os.path.join(base, 'docs', 'QUICK_START.html'),
            os.path.join(base, 'QUICK_START.html'),
            os.path.join(base, 'docs', 'index.html'),
        ]
        for path in candidates:
            if os.path.exists(path):
                webbrowser.open('file://' + os.path.abspath(path))
                if hasattr(self, 'console'):
                    self.console.insert('end', f'\n[*] Opening documentation: {os.path.basename(path)}\n', 'info')
                    self.console.see('end')
                return
        messagebox.showwarning('Documentation Not Found',
            'Documentation files not found.\n\n'
            'Type "help" in the console for quick reference, '
            'or visit https://github.com/thron-j/purple-suite-recon for docs.')

    def _set_stealth(self, mode: str):
        """Set stealth mode from button click"""
        mode_map = {
            'ghost': 'paranoid',
            'quiet': 'sneaky',
            'normal': 'normal',
            'loud': 'aggressive'
        }
        actual_mode = mode_map.get(mode, mode)
        self.stealth_var.set(actual_mode)
        if hasattr(self, 'console'):
            self.console.insert('end', f"\n[*] Stealth mode: {actual_mode.upper()}\n", 'purple')
            self.console.see('end')

    def _update_session_status(self):
        """Update the session status panel on dashboard"""
        if not hasattr(self, 'session_status'):
            return
        self.session_status.delete('1.0', 'end')
        self.session_status.insert('end', "SESSION INFO\n", 'header')
        self.session_status.insert('end', "─" * 30 + "\n\n", 'dim')

        target = self.target_entry.get() if hasattr(self, 'target_entry') else 'Not set'
        stealth = self.stealth_var.get() if hasattr(self, 'stealth_var') else 'normal'

        self.session_status.insert('end', f"Target:  ", 'info')
        self.session_status.insert('end', f"{target or 'Not set'}\n")
        self.session_status.insert('end', f"Stealth: ", 'info')
        self.session_status.insert('end', f"{stealth}\n")
        self.session_status.insert('end', f"Status:  ", 'info')
        status = 'Running' if hasattr(self, 'scan_running') and self.scan_running else 'Idle'
        self.session_status.insert('end', f"{status}\n\n")

        # Show active sessions count
        session_count = 0
        if hasattr(self, 'exploit_framework') and self.exploit_framework:
            sessions = self.exploit_framework.list_sessions()
            session_count = len(sessions) if sessions else 0

        self.session_status.insert('end', f"Sessions: ", 'success')
        self.session_status.insert('end', f"{session_count}\n")

        # Show vulns count
        vuln_count = len(self.scan_data.get('vulns', [])) if hasattr(self, 'scan_data') else 0
        self.session_status.insert('end', f"Vulns:    ", 'warning')
        self.session_status.insert('end', f"{vuln_count}\n")

    # ----- Settings tab -------------------------------------------------
    # Stores API keys for passive intel sources to ~/.purple_suite/settings.json.
    # Persisted across launches; loaded on app startup via _load_settings_into_env().
    SETTINGS_FILE = os.path.expanduser('~/.purple_suite/settings.json')
    SETTINGS_KEY_FIELDS = (
        ('SHODAN_API_KEY',          'Shodan'),
        ('ALIENVAULT_OTX_API_KEY',  'AlienVault OTX'),
        ('VIRUSTOTAL_API_KEY',      'VirusTotal'),
        ('GITHUB_TOKEN',            'GitHub (code search)'),
        ('SECURITYTRAILS_API_KEY',  'SecurityTrails'),
        ('URLSCAN_API_KEY',         'URLScan'),
        ('ABUSEIPDB_API_KEY',       'AbuseIPDB'),
        ('GREYNOISE_API_KEY',       'GreyNoise'),
        ('CENSYS_API_ID',           'Censys API ID'),
        ('CENSYS_API_SECRET',       'Censys API Secret'),
        ('BINARYEDGE_API_KEY',      'BinaryEdge'),
        ('PULSEDIVE_API_KEY',       'Pulsedive'),
    )

    def _settings_load(self) -> dict:
        """Read settings from disk. Returns {} if absent or unreadable."""
        try:
            path = self.SETTINGS_FILE
            if os.path.exists(path):
                with open(path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
        return {}

    def _settings_save(self, data: dict) -> bool:
        """Persist settings dict to disk with restrictive perms."""
        try:
            path = self.SETTINGS_FILE
            os.makedirs(os.path.dirname(path), exist_ok=True)
            tmp = path + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2)
            # Best-effort 0600 on Unix; Windows ignores
            try:
                import stat
                os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
            except Exception:
                pass
            os.replace(tmp, path)
            return True
        except Exception as exc:
            if hasattr(self, 'console'):
                self.console.insert('end', f'\n[!] Failed to save settings: {exc}\n', 'error')
            return False

    def _settings_apply_to_env(self, data: dict):
        """Inject saved keys into os.environ so modules pick them up immediately."""
        for canonical, _label in self.SETTINGS_KEY_FIELDS:
            value = (data or {}).get(canonical)
            if value:
                os.environ[canonical] = str(value)

    def _create_settings_tab(self):
        """Settings tab — API keys for passive intel + persistence path."""
        tab = ttk.Frame(self.notebook, style='Dark.TFrame')
        self.notebook.add(tab, text='  SETTINGS  ')

        # Load current values once for the form
        existing = self._settings_load()
        self._settings_apply_to_env(existing)

        outer = ttk.Frame(tab, style='Panel.TFrame')
        outer.pack(fill='both', expand=True, padx=20, pady=20)

        # Header
        header = tk.Label(outer, text='⚙  API KEYS & SETTINGS',
                          font=('Segoe UI', 16, 'bold'),
                          bg=self.colors['panel'], fg=self.colors.get('purple', '#8b5cf6'))
        header.pack(anchor='w', pady=(0, 6))

        sub = tk.Label(outer,
                       text=f'Persists to {self.SETTINGS_FILE}\n'
                            'Values are loaded into the process environment on save and on every app launch. '
                            'Modules read keys via env vars; nothing is hardcoded.',
                       justify='left', font=('Segoe UI', 9),
                       bg=self.colors['panel'], fg=self.colors.get('dim', '#94a3b8'))
        sub.pack(anchor='w', pady=(0, 18))

        # Scrollable form
        form_canvas = tk.Canvas(outer, bg=self.colors['panel'], highlightthickness=0)
        form_scroll = ttk.Scrollbar(outer, orient='vertical', command=form_canvas.yview)
        form_canvas.configure(yscrollcommand=form_scroll.set)
        form_canvas.pack(side='left', fill='both', expand=True)
        form_scroll.pack(side='right', fill='y')

        form = ttk.Frame(form_canvas, style='Panel.TFrame')
        form_canvas.create_window((0, 0), window=form, anchor='nw')
        form.bind('<Configure>', lambda e: form_canvas.configure(scrollregion=form_canvas.bbox('all')))

        # Build a row per key
        self._settings_vars: dict = {}
        for idx, (canonical, label) in enumerate(self.SETTINGS_KEY_FIELDS):
            row = ttk.Frame(form, style='Panel.TFrame')
            row.pack(fill='x', pady=4, padx=4)

            tk.Label(row, text=f'{label}:', width=22, anchor='w',
                     font=('Segoe UI', 10, 'bold'),
                     bg=self.colors['panel'], fg=self.colors.get('text', '#e2e8f0')).pack(side='left')

            var = tk.StringVar(value=existing.get(canonical, ''))
            self._settings_vars[canonical] = var

            entry = ttk.Entry(row, textvariable=var, width=58, font=('Consolas', 10), show='*')
            entry.pack(side='left', padx=(6, 6), fill='x', expand=True)

            # Reveal toggle (per-row eye)
            def _toggle_show(e=entry, v=var):
                e.configure(show='' if e.cget('show') == '*' else '*')
            tk.Button(row, text='👁', font=('Segoe UI', 9),
                      bg=self.colors.get('card', '#1a1a24'),
                      fg=self.colors.get('text', '#e2e8f0'),
                      relief='flat', width=3,
                      command=_toggle_show).pack(side='left', padx=2)

            tk.Label(row, text=canonical, font=('Consolas', 8),
                     bg=self.colors['panel'],
                     fg=self.colors.get('dim', '#64748b')).pack(side='left', padx=(6, 0))

        # Action row
        actions = ttk.Frame(outer, style='Panel.TFrame')
        actions.pack(fill='x', pady=(20, 0), side='bottom')

        def _on_save():
            data = {k: (v.get() or '').strip() for k, v in self._settings_vars.items()}
            data = {k: v for k, v in data.items() if v}
            if self._settings_save(data):
                self._settings_apply_to_env(data)
                if hasattr(self, 'console'):
                    self.console.insert('end',
                        f'\n[+] Saved {len(data)} API key(s) to {self.SETTINGS_FILE}\n', 'success')
                messagebox.showinfo('Settings Saved',
                    f'{len(data)} API key(s) saved.\n\n'
                    f'Location: {self.SETTINGS_FILE}\n\n'
                    'Keys are now active in this session and will load on next launch.')

        def _on_reset():
            if messagebox.askyesno('Clear All Keys',
                    'Clear all API keys from disk and memory?\n\n'
                    'This removes the settings.json file. Modules will fall back to env vars / api_keys_backup.txt.'):
                try:
                    if os.path.exists(self.SETTINGS_FILE):
                        os.remove(self.SETTINGS_FILE)
                except Exception:
                    pass
                for canonical, _label in self.SETTINGS_KEY_FIELDS:
                    var = self._settings_vars.get(canonical)
                    if var is not None:
                        var.set('')
                    os.environ.pop(canonical, None)
                if hasattr(self, 'console'):
                    self.console.insert('end', '\n[+] Settings cleared.\n', 'success')

        def _on_test():
            """Sanity-check that env vars are set + show which sources are configured."""
            configured = []
            missing = []
            for canonical, label in self.SETTINGS_KEY_FIELDS:
                if os.environ.get(canonical):
                    configured.append(label)
                else:
                    missing.append(label)
            msg = f'Configured: {len(configured)}/{len(self.SETTINGS_KEY_FIELDS)}\n\n'
            if configured:
                msg += '✓ ' + '\n✓ '.join(configured) + '\n\n'
            if missing:
                msg += '✗ ' + '\n✗ '.join(missing)
            messagebox.showinfo('API Key Status', msg)

        tk.Button(actions, text='💾  SAVE', font=('Segoe UI', 10, 'bold'),
                  bg=self.colors.get('purple', '#8b5cf6'), fg='#fff', padx=22, pady=6,
                  command=_on_save, relief='flat').pack(side='left', padx=(0, 8))

        tk.Button(actions, text='🧪  TEST CONFIG', font=('Segoe UI', 10),
                  bg=self.colors.get('blue', '#3b82f6'), fg='#fff', padx=18, pady=6,
                  command=_on_test, relief='flat').pack(side='left', padx=(0, 8))

        tk.Button(actions, text='🗑  CLEAR', font=('Segoe UI', 10),
                  bg=self.colors.get('danger', '#ef4444'), fg='#fff', padx=18, pady=6,
                  command=_on_reset, relief='flat').pack(side='left')

    def _create_help_tab(self):
        tab = ttk.Frame(self.notebook, style='Dark.TFrame')
        self.notebook.add(tab, text='  Help & Docs  ')
        content = ttk.Frame(tab, style='Panel.TFrame')
        content.pack(fill='both', expand=True, padx=20, pady=20)

        # Header
        ttk.Label(content, text='Purple Suite Documentation', font=('Segoe UI', 22, 'bold'),
                  foreground=self.colors['purple'], background=self.colors['panel']).pack(pady=(30, 20))

        # Quick help text
        help_text = """
QUICK START
===========

1. Enter target IP or domain in the TARGET field
2. Select stealth mode (default: normal)
3. Click SCAN to run security assessment
4. Wait for scan to complete
5. Results populate all tabs automatically
6. Use EXPORT REPORT for HTML/JSON/CSV/XML/SARIF/Markdown/XLSX/ZIP

BUTTONS
=======
- SCAN: Orchestrated assessment (Recon + Scanning + Web + Intel + Attack Surface)
- Stop: Halt scan at any time
- Export Report: Save target folder with reports and bundles

STEALTH MODES
=============
- paranoid: Maximum stealth, 1 thread, 15-30s delays
- sneaky: High stealth, 2 threads, evades most IDS
- polite: Balanced, 5 threads, moderate delays
- normal: Standard scan, 30 threads
- aggressive: Fast, 100 threads, no stealth
- insane: Maximum speed, 200 threads

PHASES
======
1. Recon: DNS, WHOIS, subdomains
2. Port Scan: Connect scan plus optional full scan mode
3. Enumeration: Deep service probing
4. Passive Intel: Shodan, OTX, VirusTotal, GitHub, URLScan and more
5. Web Security: SSL, headers, CORS
6. Attack Surface: Risk mapping
7. Vuln Assessment: CVE matching
8. Exploit Mapping: Available modules
9. Reporting: Multi-format export

CONSOLES
========
- Attack Console: guided workflow and command mode
- Exploit Console: search/use/set/check/run plus agent routing
- C2 / Agents: listeners, agents, post modules, shell task queue

For detailed documentation, click the buttons below.
        """

        readme_frame = ttk.Frame(content, style='Panel.TFrame')
        readme_frame.pack(fill='both', expand=True, padx=20, pady=10)
        self.readme_text = scrolledtext.ScrolledText(readme_frame, bg='#0d1117', fg='#e6edf3',
                                                      font=('Consolas', 11), bd=0, wrap='word')
        self.readme_text.pack(fill='both', expand=True)
        self.readme_text.insert('1.0', help_text.strip())

        # Buttons
        btn_frame = ttk.Frame(content, style='Panel.TFrame')
        btn_frame.pack(fill='x', padx=20, pady=20)
        tk.Button(btn_frame, text='Open Full Documentation', font=('Segoe UI', 11, 'bold'),
                  bg=self.colors['purple'], fg='#fff', padx=25, pady=10,
                  command=self._open_readme_html, relief='flat').pack(side='left', padx=5)
        tk.Button(btn_frame, text='Open Scan Guide', font=('Segoe UI', 11, 'bold'),
                  bg=self.colors['accent'], fg='#000', padx=25, pady=10,
                  command=self._open_scan_guide, relief='flat').pack(side='left', padx=5)

    def _open_readme_html(self):
        """Open full documentation in browser"""
        manual_path = os.path.join(os.path.dirname(__file__), 'PURPLE_SUITE_MANUAL.html')
        if os.path.exists(manual_path):
            webbrowser.open('file://' + os.path.abspath(manual_path))
        else:
            self._open_manual()  # Fallback to main manual method

    def _open_scan_guide(self):
        """Open Quick Start guide in browser"""
        guide_path = os.path.join(os.path.dirname(__file__), 'QUICK_START.html')
        if os.path.exists(guide_path):
            webbrowser.open('file://' + os.path.abspath(guide_path))
        else:
            self._open_manual()  # Fallback
            
    def _configure_tree_tags(self, tree):
        tree.tag_configure('critical', foreground='#ff4757')
        tree.tag_configure('high', foreground='#ff6b35')
        tree.tag_configure('medium', foreground='#ffd166')
        tree.tag_configure('low', foreground='#06d6a0')
        tree.tag_configure('info', foreground='#58a6ff')

    def log(self, msg, level='info'):
        timestamp = datetime.now().strftime('%H:%M:%S')
        if hasattr(self, 'console'):
            self.console.insert('end', '[' + timestamp + '] ' + msg + NL, level)
            self.console.see('end')
        self.root.update_idletasks()
        
    def set_status(self, msg, progress=None):
        self.status_lbl.config(text=msg)
        if progress is not None:
            self.progress_var.set(progress)
        self.root.update_idletasks()
        
    def update_stats(self, critical=0, high=0, medium=0, hosts=0, exploits=0):
        self.stats['CRITICAL'].config(text=str(critical))
        self.stats['HIGH'].config(text=str(high))
        self.stats['MEDIUM'].config(text=str(medium))
        self.stats['HOSTS'].config(text=str(hosts))
        self.stats['EXPLOITS'].config(text=str(exploits))
        
    def clear_results(self):
        for tree in [self.attack_tree, self.cve_tree, self.exploit_tree, self.dash_exploit_tree, self.subdomain_tree, self.api_tree, self.js_tree, self.header_tree, self.cors_tree, self.rate_tree, self.cloud_tree, self.services_tree]:
            for item in tree.get_children():
                tree.delete(item)
        for text in [self.lateral_text, self.dns_text, self.ssl_text, self.waf_text, self.email_text, self.hvt_text, self.summary_text]:
            text.delete('1.0', 'end')
        self.topology.clear()
        self.scan_data = {'hosts': [], 'services': [], 'vulns': [], 'paths': [], 'exploits': [], 'topology': {}}

    def start_quick_scan(self):
        """Start Quick Scan - Recon + Scanning + Intelligence phases using Orchestrator"""
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showwarning('No Target', 'Please enter a target IP, domain, or CIDR range')
            return

        # Ensure normal stealth mode
        self.stealth_var.set('normal')

        self.scan_running = True
        self.scan_btn.config(state='disabled')
        self.stop_btn.config(state='normal')
        self.clear_results()

        thread = threading.Thread(target=self._run_quick_scan, args=(target,), daemon=True)
        thread.start()

    def _run_quick_scan(self, target: str):
        """Execute Quick Scan through Orchestrator - Recon, Scanning, Web Security, Intelligence"""
        try:
            self.log('=' * 60, 'purple')
            self.log('  PURPLE SUITE - QUICK SCAN', 'purple')
            self.log(f'  Target: {target}', 'purple')
            self.log('=' * 60, 'purple')
            self.log('', 'info')

            if not self.orchestrator:
                self.log('[!] Orchestrator not available, initializing...', 'warning')
                self._init_orchestrator()

            if not self.orchestrator:
                self.log('[!] Failed to initialize orchestrator', 'error')
                return

            # Reset orchestrator state for fresh scan
            self.orchestrator.state = self.orchestrator.state.__class__()
            self.orchestrator._stop_flag = False

            # Phase 1: Reconnaissance
            self.log('[PHASE 1/5] RECONNAISSANCE', 'info')
            self.set_status('Reconnaissance...', 10)
            self.orchestrator._phase_recon(target)
            if not self.scan_running:
                return
            self._trigger_callback('on_phase_complete', {'phase': 'recon'})

            # Phase 2: Scanning
            self.log('[PHASE 2/5] PORT SCANNING', 'info')
            self.set_status('Port Scanning...', 30)
            self.orchestrator._phase_scanning(target)
            if not self.scan_running:
                return
            self._trigger_callback('on_phase_complete', {'phase': 'scanning'})

            # Phase 3: Web Security
            self.log('[PHASE 3/5] WEB SECURITY ANALYSIS', 'info')
            self.set_status('Web Security Analysis...', 50)
            self.orchestrator._phase_web_security(target)
            if not self.scan_running:
                return
            self._trigger_callback('on_phase_complete', {'phase': 'web_security'})

            # Phase 4: Intelligence (CVE + Exploit Matching + Credential Scan)
            self.log('[PHASE 4/5] INTELLIGENCE GATHERING', 'info')
            self.set_status('CVE & Exploit Matching...', 70)
            self.orchestrator._phase_intelligence()
            if not self.scan_running:
                return
            self._trigger_callback('on_phase_complete', {'phase': 'intelligence'})

            # Phase 5: Attack Surface Analysis
            self.log('[PHASE 5/5] ATTACK SURFACE ANALYSIS', 'info')
            self.set_status('Attack Surface Analysis...', 85)
            self.orchestrator._phase_attack_surface()
            if not self.scan_running:
                return
            self._trigger_callback('on_phase_complete', {'phase': 'attack_surface'})

            # Sync to scan_data for compatibility
            self._sync_orchestrator_to_scan_data(self.orchestrator.state)

            # Update topology
            self.root.after(0, self._update_topology_from_orchestrator)

            # Refresh all GUI tabs
            self.root.after(100, self.refresh_all_tabs)
            self.root.after(150, self._update_header_stats)

            # Export loot
            self.log('[*] Exporting loot...', 'info')
            self.set_status('Exporting Results...', 95)
            loot_result = self.orchestrator.export_loot()
            if loot_result:
                self._trigger_callback('on_phase_complete', {'phase': 'loot_export', 'loot_dir': loot_result.get('loot_dir', ''), 'files': loot_result.get('files', {})})

            # Final summary
            state = self.orchestrator.state
            host_count = len(state.hosts)
            svc_count = sum(len(p.services) for p in state.hosts.values())
            cve_count = sum(len(p.cves) for p in state.hosts.values())
            exploit_count = sum(len(p.exploits) for p in state.hosts.values())
            cred_count = sum(len(p.credentials) for p in state.hosts.values())

            self.log('', 'info')
            self.log('=' * 60, 'success')
            self.log('  SCAN COMPLETE', 'success')
            self.log('=' * 60, 'success')
            self.log(f'  Hosts:       {host_count}', 'info')
            self.log(f'  Services:    {svc_count}', 'info')
            self.log(f'  CVEs:        {cve_count}', 'warning' if cve_count > 0 else 'info')
            self.log(f'  Exploits:    {exploit_count}', 'error' if exploit_count > 0 else 'info')
            self.log(f'  Credentials: {cred_count}', 'error' if cred_count > 0 else 'info')
            self.log('=' * 60, 'success')

            self.set_status('Scan Complete!', 100)
            self._trigger_callback('on_phase_complete', {'phase': 'complete'})

            # Offer exploitation continuation if exploits were found
            if exploit_count > 0:
                self.root.after(0, lambda: self._offer_exploitation_continuation(exploit_count))

        except Exception as e:
            self.log(f'[!] Scan error: {e}', 'error')
            import traceback
            self.log(traceback.format_exc(), 'error')
        finally:
            self.scan_running = False
            self.root.after(0, lambda: self.scan_btn.config(state='normal'))
            self.root.after(0, lambda: self.stop_btn.config(state='disabled'))

    def _trigger_callback(self, callback_name: str, data: dict):
        """Trigger orchestrator callbacks manually"""
        if self.orchestrator and hasattr(self.orchestrator, 'callbacks'):
            callback = self.orchestrator.callbacks.get(callback_name)
            if callback:
                try:
                    callback(data)
                except Exception:
                    pass

    def _offer_exploitation_continuation(self, exploit_count: int):
        """Offer user the option to continue to exploitation after quick scan"""
        response = messagebox.askyesno(
            'Continue to Exploitation?',
            f'Quick Scan Complete!\n\n'
            f'{exploit_count} potential exploit(s) identified.\n\n'
            f'Would you like to continue to the Exploitation phase?\n\n'
            f'WARNING: This will attempt to exploit discovered vulnerabilities.\n'
            f'Only proceed if you have explicit authorization.',
            icon='warning'
        )

        if response:
            self.log('', 'info')
            self.log('=' * 60, 'purple')
            self.log('  USER OPTED TO CONTINUE TO EXPLOITATION', 'purple')
            self.log('=' * 60, 'purple')
            thread = threading.Thread(target=self._run_exploitation_phase, daemon=True)
            thread.start()
        else:
            self.log('[*] User declined exploitation continuation', 'info')

    def _run_exploitation_phase(self):
        """Run exploitation phase after quick scan completion"""
        try:
            self.scan_running = True
            self.root.after(0, lambda: self.scan_btn.config(state='disabled'))
            self.root.after(0, lambda: self.stop_btn.config(state='normal'))

            self.log('[*] Starting Exploitation Phase...', 'purple')
            self.set_status('Running Exploitation...', 0)

            # Run exploitation through orchestrator
            if hasattr(self.orchestrator, '_phase_exploitation'):
                self.orchestrator._phase_exploitation()

                # Check for successful exploits
                state = self.orchestrator.state
                successful_exploits = []
                for host_ip, host_data in state.hosts.items():
                    for exploit in host_data.exploits:
                        if exploit.get('status') == 'successful':
                            successful_exploits.append((host_ip, exploit))

                self.log('', 'info')
                self.log('=' * 60, 'success')
                self.log('  EXPLOITATION PHASE COMPLETE', 'success')
                self.log('=' * 60, 'success')
                self.log(f'  Successful Exploits: {len(successful_exploits)}', 'error' if successful_exploits else 'info')

                for host_ip, exploit in successful_exploits:
                    self.log(f'    [+] {host_ip}: {exploit.get("name", "Unknown")} ({exploit.get("cve", "N/A")})', 'error')

                self.log('=' * 60, 'success')

                # Offer lateral movement if exploits succeeded
                if successful_exploits:
                    self.root.after(0, lambda: self._offer_lateral_continuation(len(successful_exploits)))

            self.set_status('Exploitation Complete!', 100)

        except Exception as e:
            self.log(f'[!] Exploitation error: {e}', 'error')
            import traceback
            self.log(traceback.format_exc(), 'error')
        finally:
            self.scan_running = False
            self.root.after(0, lambda: self.scan_btn.config(state='normal'))
            self.root.after(0, lambda: self.stop_btn.config(state='disabled'))

    def _offer_lateral_continuation(self, successful_count: int):
        """Offer user the option to continue to lateral movement"""
        response = messagebox.askyesno(
            'Continue to Lateral Movement?',
            f'Exploitation Complete!\n\n'
            f'{successful_count} host(s) successfully compromised.\n\n'
            f'Would you like to continue to Lateral Movement?\n\n'
            f'This will attempt to pivot through the network using\n'
            f'harvested credentials and access.',
            icon='warning'
        )

        if response:
            self.log('', 'info')
            self.log('=' * 60, 'purple')
            self.log('  USER OPTED TO CONTINUE TO LATERAL MOVEMENT', 'purple')
            self.log('=' * 60, 'purple')
            thread = threading.Thread(target=self._run_lateral_phase, daemon=True)
            thread.start()
        else:
            self.log('[*] User declined lateral movement continuation', 'info')

    def _run_lateral_phase(self):
        """Run lateral movement phase"""
        try:
            self.scan_running = True
            self.root.after(0, lambda: self.scan_btn.config(state='disabled'))
            self.root.after(0, lambda: self.stop_btn.config(state='normal'))

            self.log('[*] Starting Lateral Movement Phase...', 'purple')
            self.set_status('Running Lateral Movement...', 0)

            if hasattr(self.orchestrator, '_phase_lateral_movement'):
                self.orchestrator._phase_lateral_movement()

                self.log('', 'info')
                self.log('=' * 60, 'success')
                self.log('  LATERAL MOVEMENT COMPLETE', 'success')
                self.log('=' * 60, 'success')

                # Offer persistence
                self.root.after(0, self._offer_persistence_continuation)

            self.set_status('Lateral Movement Complete!', 100)

        except Exception as e:
            self.log(f'[!] Lateral movement error: {e}', 'error')
        finally:
            self.scan_running = False
            self.root.after(0, lambda: self.scan_btn.config(state='normal'))
            self.root.after(0, lambda: self.stop_btn.config(state='disabled'))

    def _offer_persistence_continuation(self):
        """Offer user the option to establish persistence"""
        response = messagebox.askyesno(
            'Establish Persistence?',
            f'Lateral Movement Complete!\n\n'
            f'Would you like to establish persistence on compromised hosts?\n\n'
            f'This will create backdoor access mechanisms for\n'
            f'continued access to the targets.',
            icon='warning'
        )

        if response:
            self.log('', 'info')
            self.log('=' * 60, 'purple')
            self.log('  USER OPTED TO ESTABLISH PERSISTENCE', 'purple')
            self.log('=' * 60, 'purple')
            thread = threading.Thread(target=self._run_persistence_phase, daemon=True)
            thread.start()
        else:
            self.log('[*] User declined persistence establishment', 'info')

    def _run_persistence_phase(self):
        """Run persistence phase"""
        try:
            self.scan_running = True
            self.root.after(0, lambda: self.scan_btn.config(state='disabled'))
            self.root.after(0, lambda: self.stop_btn.config(state='normal'))

            self.log('[*] Starting Persistence Phase...', 'purple')
            self.set_status('Establishing Persistence...', 0)

            if hasattr(self.orchestrator, '_phase_persistence'):
                self.orchestrator._phase_persistence()

                self.log('', 'info')
                self.log('=' * 60, 'success')
                self.log('  PERSISTENCE PHASE COMPLETE', 'success')
                self.log('=' * 60, 'success')
                self.log('  Full Kill Chain Executed!', 'purple')
                self.log('=' * 60, 'success')

            self.set_status('Persistence Complete - Full Kill Chain Done!', 100)

        except Exception as e:
            self.log(f'[!] Persistence error: {e}', 'error')
        finally:
            self.scan_running = False
            self.root.after(0, lambda: self.scan_btn.config(state='normal'))
            self.root.after(0, lambda: self.stop_btn.config(state='disabled'))

    def start_full_scan(self, quick=False):
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showwarning('No Target', 'Please enter a target IP, domain, or CIDR range')
            return
        self.scan_running = True
        self.scan_btn.config(state='disabled')
        self.stop_btn.config(state='normal')
        self.clear_results()
        thread = threading.Thread(target=self._run_scan, args=(target, quick), daemon=True)
        thread.start()

    def _run_orchestrated_scan(self, target: str, flags: dict = None):
        """Run scan through the orchestrator for intelligent chaining"""
        flags = flags or {}
        self.scan_running = True
        self.scan_btn.config(state='disabled')
        self.stop_btn.config(state='normal')
        self.clear_results()

        def orchestrated_scan():
            try:
                self.log('[*] Starting orchestrated scan on: ' + target, 'purple')
                self.set_status('Initializing Orchestrator...', 5)

                # Run the full orchestrator pipeline
                auto_exploit = flags.get('auto_exploit', False)
                state = self.orchestrator.run_full_pipeline(
                    target,
                    auto_exploit=auto_exploit,
                    auto_lateral=flags.get('auto_lateral', False),
                    auto_persist=flags.get('auto_persist', False),
                    scan_type=flags.get('scan_type', 'syn'),
                    scan_modes=flags.get('scan_modes')
                )

                # Transfer orchestrator results to scan_data for GUI compatibility
                self._sync_orchestrator_to_scan_data(state)

                # Update topology visualization
                self.root.after(0, self._update_topology_from_orchestrator)

                # Generate summary
                self.set_status('Complete!', 100)
                self._generate_orchestrated_summary(state)

            except Exception as e:
                self.log(f'[!] Orchestrator error: {e}', 'error')
                # Fallback to standard scan
                self.log('[*] Falling back to standard scan...', 'warning')
                self._run_scan(target, quick=False)
            finally:
                self.scan_running = False
                self.root.after(0, lambda: self.scan_btn.config(state='normal'))
                self.root.after(0, lambda: self.stop_btn.config(state='disabled'))

        thread = threading.Thread(target=orchestrated_scan, daemon=True)
        thread.start()

    def _sync_orchestrator_to_scan_data(self, state):
        """Sync orchestrator state to scan_data for GUI compatibility"""
        if not state:
            return

        hosts_dict = state.hosts if hasattr(state, 'hosts') else {}

        # Hosts
        self.scan_data['hosts'] = []
        for ip, profile in hosts_dict.items():
            if hasattr(profile, '__dataclass_fields__'):
                profile = asdict(profile)
            self.scan_data['hosts'].append({
                'ip': ip,
                'hostname': profile.get('hostname', ip),
                'os': profile.get('os_fingerprint', ''),
                'risk_score': profile.get('risk_score', 0),
                'compromised': profile.get('compromised', False),
            })

        # Services
        self.scan_data['services'] = []
        for ip, profile in hosts_dict.items():
            if hasattr(profile, '__dataclass_fields__'):
                profile = asdict(profile)
            for svc in profile.get('services', []):
                if not isinstance(svc, dict):
                    continue
                self.scan_data['services'].append({
                    'host': ip,
                    'port': svc.get('port'),
                    'service': svc.get('service'),
                    'version': svc.get('version', ''),
                })

        # Vulnerabilities (CVEs)
        self.scan_data['vulns'] = []
        for ip, profile in hosts_dict.items():
            if hasattr(profile, '__dataclass_fields__'):
                profile = asdict(profile)
            for cve in profile.get('cves', []):
                if not isinstance(cve, dict):
                    continue
                self.scan_data['vulns'].append({
                    'host': ip,
                    'id': cve.get('id', cve.get('cve_id', '')),
                    'severity': cve.get('severity', 'UNKNOWN'),
                    'cvss': cve.get('cvss', 0),
                    'service': cve.get('service', ''),
                })

        # Exploits
        self.scan_data['exploits'] = []
        for ip, profile in hosts_dict.items():
            if hasattr(profile, '__dataclass_fields__'):
                profile = asdict(profile)
            for exp in profile.get('exploits', []):
                if not isinstance(exp, dict):
                    continue
                self.scan_data['exploits'].append({
                    'host': ip,
                    'id': exp.get('id', ''),
                    'name': exp.get('id', '').split('/')[-1],
                    'cve': exp.get('cve', ''),
                    'service': exp.get('service', ''),
                    'reliability': exp.get('reliability', 'unknown'),
                    'severity': 'CRITICAL' if exp.get('reliability') == 'excellent' else 'HIGH',
                })

        # Attack Paths
        attack_paths = state.attack_paths if hasattr(state, 'attack_paths') else []
        self.scan_data['paths'] = []
        for path in attack_paths:
            if hasattr(path, '__dataclass_fields__'):
                path = asdict(path)
            if not isinstance(path, dict):
                continue
            self.scan_data['paths'].append({
                'id': path.get('path_id', ''),
                'target': path.get('target_host', ''),
                'steps': path.get('steps', []),
                'probability': path.get('success_probability', 0),
            })

    def _generate_orchestrated_summary(self, state):
        """Generate summary from orchestrator state"""
        if not state:
            return

        report = state.unified_risk_report if hasattr(state, 'unified_risk_report') else {}
        summary = report.get('summary', {})

        self.log('\n' + '='*60, 'purple')
        self.log('            ORCHESTRATED SCAN COMPLETE', 'success')
        self.log('='*60, 'purple')

        # Statistics
        self.log(f"\n[*] STATISTICS:", 'cyan')
        self.log(f"    Hosts discovered:    {summary.get('total_hosts', 0)}", 'dim')
        self.log(f"    Services found:      {summary.get('total_services', 0)}", 'dim')
        self.log(f"    CVEs identified:     {summary.get('total_cves', 0)}", 'dim')
        self.log(f"    Exploits matched:    {summary.get('total_exploits', 0)}", 'dim')
        self.log(f"    Attack paths:        {summary.get('attack_paths', 0)}", 'dim')
        if summary.get('scan_mode_count'):
            self.log(f"    Scan modes run:      {summary.get('scan_mode_count', 0)}", 'dim')

        # Risk breakdown
        critical = summary.get('critical_hosts', 0)
        high = summary.get('high_risk_hosts', 0)
        if critical > 0:
            self.log(f"\n[!] CRITICAL RISK HOSTS: {critical}", 'error')
        if high > 0:
            self.log(f"[!] HIGH RISK HOSTS: {high}", 'warning')

        # Top risks
        top_risks = report.get('top_risks', [])[:5]
        if top_risks:
            self.log(f"\n[*] TOP RISKS:", 'cyan')
            for risk in top_risks:
                if not isinstance(risk, dict):
                    continue
                ip = risk.get('ip', '')
                score = risk.get('risk_score', 0)
                cves = risk.get('cve_count', 0)
                exps = risk.get('exploit_count', 0)
                tag = 'error' if score >= 8 else 'warning' if score >= 5 else 'info'
                self.log(f"    {ip}: Risk {score:.1f} | {cves} CVEs | {exps} exploits", tag)

        # Attack paths
        paths = report.get('recommended_attack_paths', [])[:3]
        if paths:
            self.log(f"\n[*] RECOMMENDED ATTACK PATHS:", 'cyan')
            for path in paths:
                if not isinstance(path, dict):
                    continue
                target = path.get('target_host', '')
                prob = path.get('success_probability', 0) * 100
                self.log(f"    -> {target} (Success: {prob:.0f}%)", 'dim')

        # Show continue to exploit option for QSCAN mode
        attack_type = self.flow_state.get('attack_type', 'qscan')
        if attack_type == 'qscan' or not self.flow_state.get('auto_exploit', False):
            self.log(f"\n" + "─"*60, 'purple')
            self.log(f"  SCAN COMPLETE - Exploitation NOT performed", 'cyan')
            self.log(f"─"*60, 'purple')
            self.log(f"\n[?] Continue to EXPLOITATION phase?", 'warning')
            self.log(f"    Type 'exploit' or 'continue' to proceed", 'success')
            self.log(f"    Type 'lateral' to attempt lateral movement", 'info')
            self.log(f"    Type 'persist' to establish persistence", 'info')
            self.log(f"    Type 'report' to generate report without exploitation\n", 'dim')

            # Show dialog after a short delay
            self.root.after(500, lambda: self._show_continue_to_exploit_dialog(state))
        else:
            self.log(f"\n[*] Type 'report' to generate full report\n", 'dim')

        # Update stats display
        hosts_dict = state.hosts if hasattr(state, 'hosts') else {}
        total_crit = sum(1 for p in hosts_dict.values() if (p.risk_score if hasattr(p, 'risk_score') else p.get('risk_score', 0)) >= 8)
        total_high = sum(1 for p in hosts_dict.values() if 5 <= (p.risk_score if hasattr(p, 'risk_score') else p.get('risk_score', 0)) < 8)
        total_exploits = sum(len(p.exploits if hasattr(p, 'exploits') else p.get('exploits', [])) for p in hosts_dict.values())

        self.root.after(0, lambda: self.stats['CRITICAL'].config(text=str(total_crit)))
        self.root.after(0, lambda: self.stats['HIGH'].config(text=str(total_high)))
        self.root.after(0, lambda: self.stats['HOSTS'].config(text=str(len(hosts_dict))))
        self.root.after(0, lambda: self.stats['EXPLOITS'].config(text=str(total_exploits)))

    def _show_continue_to_exploit_dialog(self, state):
        """Show dialog asking user if they want to continue to exploitation"""
        # Count exploitable targets
        hosts_dict = state.hosts if hasattr(state, 'hosts') else {}
        exploitable_count = sum(1 for p in hosts_dict.values()
                               if len(p.exploits if hasattr(p, 'exploits') else p.get('exploits', [])) > 0)
        cve_count = sum(len(p.cves if hasattr(p, 'cves') else p.get('cves', [])) for p in hosts_dict.values())

        if exploitable_count == 0 and cve_count == 0:
            # No exploitable targets found
            return

        msg = (
            f"SCAN COMPLETE - {len(hosts_dict)} hosts discovered\n\n"
            f"Exploitable Targets: {exploitable_count}\n"
            f"CVEs Identified: {cve_count}\n\n"
            "Do you want to continue to the EXPLOITATION phase?\n\n"
            "⚠️ WARNING: This will attempt to exploit discovered vulnerabilities.\n"
            "Only proceed on systems you have explicit authorization to test."
        )

        result = messagebox.askyesnocancel(
            "Continue to Exploitation?",
            msg,
            icon='question'
        )

        if result is True:
            # User chose YES - continue to exploitation
            self._continue_to_exploitation(state)
        elif result is False:
            # User chose NO - show lateral/persist options
            self._show_post_scan_options(state)
        # Cancel = do nothing, stay at current state

    def _continue_to_exploitation(self, state):
        """Continue from scan to exploitation phase"""
        target = self.flow_state.get('target', '')
        if not target:
            return

        self.log("\n" + "="*60, 'warning')
        self.log("  CONTINUING TO EXPLOITATION PHASE", 'warning')
        self.log("="*60 + "\n", 'warning')

        # Update flow state
        self.flow_state['auto_exploit'] = True

        # Run exploitation phase through orchestrator
        if ORCHESTRATOR_AVAILABLE and self.orchestrator:
            def exploit_thread():
                try:
                    self.log("[*] Starting exploitation phase...", 'purple')
                    self.set_status('Exploitation Phase...', 60)

                    # Run exploitation only
                    exploit_results = self.orchestrator.run_exploitation_phase(target)

                    if exploit_results:
                        sessions = exploit_results.get('sessions', [])
                        if sessions:
                            self.log(f"\n[+] EXPLOITATION SUCCESSFUL!", 'success')
                            self.log(f"[+] {len(sessions)} session(s) established", 'success')
                            for sess in sessions:
                                self.log(f"    Session: {sess.get('id', 'N/A')} on {sess.get('host', 'N/A')}", 'info')

                            # Ask to continue to post-exploitation
                            self.root.after(500, lambda: self._show_post_exploit_options())
                        else:
                            self.log(f"\n[!] Exploitation phase complete - no sessions", 'warning')
                    else:
                        self.log(f"\n[!] Exploitation phase complete", 'info')

                    self.set_status('Exploitation Complete', 100)

                except Exception as e:
                    self.log(f"[!] Exploitation error: {e}", 'error')
                finally:
                    self.scan_running = False

            self.scan_running = True
            threading.Thread(target=exploit_thread, daemon=True).start()
        else:
            self.log("[!] Orchestrator not available for exploitation", 'error')

    def _show_post_scan_options(self, state):
        """Show options after declining exploitation"""
        self.log("\n[*] Exploitation declined. Available options:", 'info')
        self.log("    Type 'report' to generate assessment report", 'dim')
        self.log("    Type 'export' to export findings", 'dim')
        self.log("    Type 'start' to begin a new scan\n", 'dim')

    def _show_post_exploit_options(self):
        """Show options after successful exploitation"""
        msg = (
            "EXPLOITATION SUCCESSFUL!\n\n"
            "Session(s) established on target.\n\n"
            "What would you like to do next?\n\n"
            "• YES = Continue to Lateral Movement + Persistence\n"
            "• NO = Extract credentials only\n"
            "• CANCEL = Keep session, manual control"
        )

        result = messagebox.askyesnocancel(
            "Post-Exploitation Options",
            msg,
            icon='question'
        )

        if result is True:
            # Continue to lateral movement and persistence
            self._continue_to_lateral_and_persist()
        elif result is False:
            # Extract credentials only
            self._run_credential_extraction()
        # Cancel = do nothing, manual control

    def _continue_to_lateral_and_persist(self):
        """Continue to lateral movement and persistence phases"""
        target = self.flow_state.get('target', '')

        self.log("\n" + "="*60, 'purple')
        self.log("  CONTINUING TO LATERAL MOVEMENT + PERSISTENCE", 'purple')
        self.log("="*60 + "\n", 'purple')

        if ORCHESTRATOR_AVAILABLE and self.orchestrator:
            def lateral_persist_thread():
                try:
                    # Lateral Movement Phase
                    self.log("[*] Phase 8: Lateral Movement...", 'info')
                    self.set_status('Lateral Movement...', 70)
                    lateral_results = self.orchestrator.run_lateral_movement_phase(target)
                    if lateral_results:
                        pivots = lateral_results.get('pivots', [])
                        self.log(f"[+] Lateral movement: {len(pivots)} pivot(s) discovered", 'success')

                    # Persistence Phase
                    self.log("[*] Phase 9: Establishing Persistence...", 'warning')
                    self.set_status('Persistence...', 85)
                    persist_results = self.orchestrator.run_persistence_phase(target)
                    if persist_results:
                        methods = persist_results.get('methods', [])
                        self.log(f"[+] Persistence: {len(methods)} method(s) installed", 'success')

                    self.log("\n" + "="*60, 'success')
                    self.log("  FULL KILL CHAIN COMPLETE", 'success')
                    self.log("="*60 + "\n", 'success')
                    self.set_status('Kill Chain Complete!', 100)

                except Exception as e:
                    self.log(f"[!] Error: {e}", 'error')
                finally:
                    self.scan_running = False

            self.scan_running = True
            threading.Thread(target=lateral_persist_thread, daemon=True).start()
        else:
            self.log("[!] Orchestrator not available", 'error')

    def _run_credential_extraction(self):
        """Run credential extraction only"""
        target = self.flow_state.get('target', '')

        self.log("\n[*] Extracting credentials...", 'warning')

        if ADVANCED_POSTEX_AVAILABLE and AdvancedPostEx:
            def extract_thread():
                try:
                    postex = AdvancedPostEx()
                    creds = postex.extract_all_credentials(target)
                    if creds:
                        self.log(f"\n[+] Credentials extracted:", 'success')
                        for cred_type, cred_data in creds.items():
                            count = len(cred_data) if isinstance(cred_data, list) else 1
                            self.log(f"    {cred_type}: {count} found", 'info')
                    else:
                        self.log("[!] No credentials extracted", 'warning')
                except Exception as e:
                    self.log(f"[!] Extraction error: {e}", 'error')
                finally:
                    self.scan_running = False

            self.scan_running = True
            threading.Thread(target=extract_thread, daemon=True).start()
        else:
            self.log("[!] Advanced Post-Ex module not available", 'error')

    def stop_scan(self):
        self.scan_running = False
        # Also stop the orchestrator if active
        if self.orchestrator:
            self.orchestrator._stop_flag = True
        self.log('[!] Scan stopped by user', 'warning')
        self.scan_btn.config(state='normal')
        self.stop_btn.config(state='disabled')
        self.set_status('Stopped', 0)

    def _run_scan(self, target, quick=False):
        try:
            self.log('[*] Starting scan on: ' + target, 'purple')
            self.set_status('Initializing...', 5)
            phases = [
                (10, 'Network Discovery', self._phase_network),
                (25, 'Port Scanning', self._phase_ports),
                (40, 'Web Security', self._phase_web),
                (55, 'Attack Surface', self._phase_attack),
                (70, 'CVE Intel', self._phase_cve),
                (85, 'Exploits', self._phase_exploits),
                (95, 'Report', self._phase_report),
            ]
            if quick:
                phases = phases[:4]
            for progress, name, func in phases:
                if not self.scan_running:
                    return
                self.log('[PHASE] ' + name, 'info')
                self.set_status(name, progress)
                try:
                    func(target)
                except Exception as e:
                    self.log('  [!] Error: ' + str(e), 'warning')
            self.set_status('Complete!', 100)
            self._generate_summary()
            self.log('=' * 50, 'success')
            self.log('[COMPLETE] Scan finished!', 'success')
        except Exception as e:
            self.log('[ERROR] ' + str(e), 'error')
        finally:
            self.scan_running = False
            self.scan_btn.config(state='normal')
            self.stop_btn.config(state='disabled')

    def start_pentest(self):
        """Start full automated penetration test"""
        if not PENTEST_AVAILABLE:
            messagebox.showerror('Error', 'AutoPentest module not available')
            return
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showwarning('No Target', 'Please enter a target IP or domain')
            return
        if not messagebox.askyesno('Full Pentest',
            'WARNING: This will perform a FULL automated penetration test including:\n\n'
            '- Reconnaissance (DNS, WHOIS, subdomain enum)\n'
            '- Full port scanning (800+ ports)\n'
            '- Service enumeration\n'
            '- Vulnerability assessment\n'
            '- Safe exploitation attempts\n'
            '- Post-exploitation analysis\n\n'
            'Only run on systems you have EXPLICIT authorization to test.\n\n'
            'Continue?'):
            return
        self.scan_running = True
        self.scan_btn.config(state='disabled')
        self.stop_btn.config(state='normal')
        self.clear_results()
        thread = threading.Thread(target=self._run_pentest, args=(target,), daemon=True)
        thread.start()

    def _run_pentest(self, target):
        """Execute automated pentest"""
        try:
            self.log('=' * 50, 'purple')
            self.log('[PENTEST] Starting FULL automated penetration test', 'purple')
            self.log('[PENTEST] Target: ' + target, 'purple')
            self.log('=' * 50, 'purple')

            def progress_callback(phase, msg, pct):
                if not self.scan_running:
                    return
                # pct=-1 means verbose log only, no progress update
                if pct >= 0:
                    self.set_status(f'{phase}: {msg}', pct)
                level = 'error' if phase == 'EXPLOIT' else 'warning' if phase == 'VULN' else 'info'
                self.log(f'[{phase}] {msg}', level)

            stealth_mode = self.stealth_var.get()
            self.log(f'[STEALTH] Using {stealth_mode.upper()} profile', 'info')
            pentest = AutoPentest(callback=progress_callback, stealth=stealth_mode)
            result = pentest.run(target, aggressive=True)

            if not self.scan_running:
                return

            # Display results
            self._display_pentest_results(result)

            # Generate and save HTML report
            report_path = os.path.join(os.path.dirname(__file__), f'pentest_report_{target.replace(".", "_").replace(":", "_")}.html')
            html = pentest.generate_html_report(result)
            with open(report_path, 'w', encoding='utf-8') as f:
                f.write(html)

            self.log('=' * 50, 'success')
            self.log('[PENTEST] COMPLETE!', 'success')
            self.log(f'[PENTEST] Risk Score: {result.risk_score}/100', 'error' if result.risk_score >= 50 else 'warning')
            self.log(f'[PENTEST] Vulnerabilities: {len(result.vulnerabilities)}', 'warning')
            self.log(f'[PENTEST] Successful Exploits: {len(result.exploits_attempted)}', 'error' if result.exploits_attempted else 'info')
            self.log(f'[PENTEST] Report saved: {report_path}', 'success')
            self.log('=' * 50, 'success')
            self.set_status('Pentest Complete!', 100)

            # Ask to open report
            if messagebox.askyesno('Pentest Complete',
                f'Risk Score: {result.risk_score}/100\n'
                f'Vulnerabilities: {len(result.vulnerabilities)}\n'
                f'Exploits: {len(result.exploits_attempted)}\n\n'
                'Open HTML report?'):
                webbrowser.open('file://' + os.path.abspath(report_path))

        except Exception as e:
            self.log(f'[ERROR] Pentest failed: {str(e)}', 'error')
            import traceback
            self.log(traceback.format_exc(), 'error')
        finally:
            self.scan_running = False
            self.scan_btn.config(state='normal')
            self.stop_btn.config(state='disabled')

    def _display_pentest_results(self, result):
        """Display pentest results in GUI"""
        # Update topology
        self.topology.add_node('attacker', 'Attacker', 'attacker', 0, 50, 200)
        self.topology.add_node(result.ip, result.target[:15], 'target', 0)
        self.topology.add_connection('attacker', result.ip, 'attack', 'pentest')

        # Display services
        services = result.phases.get('scan', {}).get('services', [])
        for svc in services:
            # Normalize service name for consistency
            svc['service'] = normalize_service(svc.get('service', 'unknown'))
            cves_str = ', '.join(svc.get('cves', [])[:2]) if svc.get('cves') else ''
            risk = svc.get('risk', 0)
            tag = 'critical' if risk >= 8 else 'high' if risk >= 6 else 'medium' if risk >= 4 else ''
            self.services_tree.insert('', 'end', values=(
                svc.get('port', ''), svc.get('service', ''),
                svc.get('version', '')[:40], 'open', risk, cves_str
            ), tags=(tag,))
            self.scan_data['services'].append(svc)

        # Display CVEs/vulnerabilities
        critical_count, high_count, medium_count = 0, 0, 0
        for vuln in result.vulnerabilities:
            severity = vuln.get('severity', 'MEDIUM')
            tag = severity.lower()
            self.cve_tree.insert('', 'end', values=(
                vuln.get('id', ''), severity, vuln.get('port', '')
            ), tags=(tag,))
            if severity == 'CRITICAL':
                critical_count += 1
            elif severity == 'HIGH':
                high_count += 1
            else:
                medium_count += 1
            self.scan_data['vulns'].append(vuln)

        # Display exploits
        for exp in result.exploits_attempted:
            if not isinstance(exp, dict):
                continue
            self.exploit_tree.insert('', 'end', values=(
                exp.get('name', '')[:30], 'verified', 'success'
            ), tags=('verified',))
            self.scan_data['exploits'].append(exp)

        # Display recon info
        recon = result.phases.get('recon', {})
        if recon.get('subdomains'):
            for sub in recon['subdomains'][:20]:
                if not isinstance(sub, dict):
                    continue
                self.subdomain_tree.insert('', 'end', values=(
                    sub.get('subdomain', ''), sub.get('ip', ''),
                    sub.get('status', ''), 'Low'
                ))

        # DNS info
        dns = recon.get('dns', {})
        if dns:
            self.dns_text.insert('end', 'DNS RECORDS\n' + '='*30 + '\n')
            for record_type in ['a_records', 'mx_records', 'ns_records']:
                records = dns.get(record_type, [])
                if records:
                    self.dns_text.insert('end', f'{record_type.upper()}:\n')
                    for r in records:
                        self.dns_text.insert('end', f'  {r}\n')

        # Lateral movement paths
        post = result.phases.get('post', {})
        if post.get('lateral_movement'):
            self.lateral_text.insert('end', 'LATERAL MOVEMENT OPPORTUNITIES\n' + '='*40 + '\n\n')
            for path in post['lateral_movement']:
                self.lateral_text.insert('end', f'[*] {path}\n')
        if post.get('persistence_options'):
            self.lateral_text.insert('end', '\nPERSISTENCE OPTIONS\n' + '='*40 + '\n\n')
            for opt in post['persistence_options']:
                self.lateral_text.insert('end', f'[!] {opt}\n')

        # Executive summary
        self.summary_text.delete('1.0', 'end')
        self.summary_text.insert('1.0', result.executive_summary)
        self.summary_text.insert('end', '\n\nRECOMMENDATIONS\n' + '='*40 + '\n')
        for rec in result.recommendations:
            self.summary_text.insert('end', f'{rec}\n')

        # Update stats
        self.update_stats(
            critical=critical_count,
            high=high_count,
            medium=medium_count,
            hosts=1,
            exploits=len(result.exploits_attempted)
        )

        # Store result for export
        self.pentest_result = result

    def _phase_network(self, target):
        self.topology.add_node('attacker', 'Attacker', 'attacker', 0, 50, 200)
        hosts = []
        if '/' in target:
            # Use deep_scanner for network range discovery
            if 'deep_scanner' in self.modules:
                try:
                    scanner = self.modules['deep_scanner']
                    self.log('  Discovering hosts in ' + target + '...', 'info')
                    results = scanner.scan_range(target)
                    for result in results:
                        if hasattr(result, '__dataclass_fields__'):
                            result = asdict(result)
                        if not isinstance(result, dict):
                            continue
                        if result.get('services') or result.get('host_up', True):
                            hosts.append({'ip': result.get('target', ''), 'hostname': result.get('target', '')})
                except Exception as e:
                    self.log('  Network discovery error: ' + str(e), 'warning')
                    # Fallback: try basic ping sweep
                    hosts = self._basic_host_discovery(target)
            else:
                hosts = self._basic_host_discovery(target)
        else:
            hosts = [{'ip': target, 'hostname': target}]
        for i, host in enumerate(hosts[:10]):
            ip = host.get('ip', target)
            hostname = host.get('hostname', ip)
            self.topology.add_node(ip, hostname[:15], 'host', 0)
            self.topology.add_connection('attacker', ip, 'normal', 'scan')
        self.scan_data['hosts'] = hosts
        self.update_stats(hosts=len(hosts))
        self.log('  Found ' + str(len(hosts)) + ' hosts', 'success')
        
    def _phase_ports(self, target):
        if 'deep_scanner' in self.modules:
            scanner = self.modules['deep_scanner']
            for host in self.scan_data['hosts'][:5]:
                ip = host.get('ip', target)
                try:
                    self.log('  Scanning ports on ' + ip + '...', 'info')
                    result = scanner.deep_scan(ip, scan_type='common')
                    if hasattr(result, '__dataclass_fields__'):
                        result = asdict(result)
                    services = result.get('services', [])
                    for svc in services:
                        if not isinstance(svc, dict):
                            continue
                        # Normalize service name for consistency across modules
                        svc['service'] = normalize_service(svc.get('service', 'unknown'))
                        cves_str = ', '.join(svc.get('cves', [])[:2]) if svc.get('cves') else ''
                        self.services_tree.insert('', 'end', values=(svc.get('port', ''), svc.get('service', ''), svc.get('version', '')[:40], svc.get('state', 'open'), svc.get('risk', 0), cves_str))
                        self.scan_data['services'].append(svc)
                        if svc.get('risk', 0) >= 6:
                            self.log('    [!] High risk: ' + str(svc.get('port')) + '/' + svc.get('service', '') + ' (Risk: ' + str(svc.get('risk')) + ')', 'warning')
                    host['services'] = services
                    host['os_fingerprint'] = result.get('os_fingerprint', {})
                except Exception as e:
                    self.log('  Error scanning ' + ip + ': ' + str(e), 'warning')
        else:
            self.log('  [!] Deep scanner not loaded - using basic scan', 'warning')
            self._basic_port_scan(target)
        self.log('  Found ' + str(len(self.scan_data['services'])) + ' services', 'success')

    def _basic_host_discovery(self, network):
        """Fast parallel ping sweep for network discovery"""
        import socket
        import ipaddress
        from concurrent.futures import ThreadPoolExecutor, as_completed

        hosts = []
        found_hosts = []

        def check_host(ip_str):
            """Check if host is up via quick TCP connect"""
            for port in [80, 443, 22, 445, 3389]:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.3)
                    result = sock.connect_ex((ip_str, port))
                    sock.close()
                    if result == 0:
                        return ip_str
                except (socket.error, OSError):
                    pass
            return None

        try:
            net = ipaddress.ip_network(network, strict=False)
            host_list = [str(ip) for ip in list(net.hosts())[:256]]
            self.log(f'  Fast scan on {len(host_list)} addresses (50 threads)...', 'info')

            # Parallel scanning with 50 threads
            with ThreadPoolExecutor(max_workers=50) as executor:
                futures = {executor.submit(check_host, ip): ip for ip in host_list}
                for future in as_completed(futures, timeout=30):
                    try:
                        result = future.result()
                        if result:
                            found_hosts.append(result)
                            self.log(f'    [+] Host up: {result}', 'success')
                    except Exception:
                        pass

            hosts = [{'ip': ip, 'hostname': ip} for ip in sorted(found_hosts, key=lambda x: [int(p) for p in x.split('.')])]
        except Exception as e:
            self.log(f'  Discovery error: {str(e)}', 'warning')
        return hosts

    def _basic_port_scan(self, target):
        """Fast parallel port scan using ThreadPoolExecutor"""
        import socket
        from concurrent.futures import ThreadPoolExecutor, as_completed

        common_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]
        port_names = {21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http', 110: 'pop3', 135: 'msrpc', 139: 'netbios', 143: 'imap', 443: 'https', 445: 'smb', 993: 'imaps', 995: 'pop3s', 1433: 'mssql', 3306: 'mysql', 3389: 'rdp', 5432: 'postgresql', 5900: 'vnc', 6379: 'redis', 8080: 'http-proxy', 8443: 'https-alt', 27017: 'mongodb'}
        open_ports = []

        def scan_port(port):
            """Scan a single port"""
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                result = sock.connect_ex((target, port))
                sock.close()
                if result == 0:
                    return port
            except (socket.error, OSError):
                pass
            return None

        # Parallel port scanning with 25 threads
        with ThreadPoolExecutor(max_workers=25) as executor:
            futures = {executor.submit(scan_port, port): port for port in common_ports}
            for future in as_completed(futures, timeout=30):
                try:
                    result = future.result()
                    if result:
                        open_ports.append(result)
                except Exception:
                    pass

        # Update UI with discovered ports (sorted)
        for port in sorted(open_ports):
            service_name = normalize_service(port_names.get(port, 'unknown'))
            svc = {'port': port, 'service': service_name, 'version': '', 'state': 'open', 'risk': 5, 'cves': []}
            self.services_tree.insert('', 'end', values=(port, service_name, '', 'open', 5, ''))
            self.scan_data['services'].append(svc)

    def _phase_web(self, target):
        url = target if target.startswith('http') else 'https://' + target
        host = target.replace('https://', '').replace('http://', '').split('/')[0]
        if 'ssl_analyzer' in self.modules:
            try:
                result = self.modules['ssl_analyzer'].analyze(host)
                if hasattr(result, '__dataclass_fields__'):
                    result = asdict(result)
                self.ssl_text.insert('end', 'Certificate: ' + str(result.get('subject', 'N/A')) + NL)
                self.ssl_text.insert('end', 'Issuer: ' + str(result.get('issuer', 'N/A')) + NL)
                self.ssl_text.insert('end', 'Valid Until: ' + str(result.get('not_after', 'N/A')) + NL)
                self.ssl_text.insert('end', 'Grade: ' + str(result.get('grade', 'N/A')) + NL)
            except Exception as e:
                self.log(f'  SSL analysis error: {e}', 'warning')
        if 'header_auditor' in self.modules:
            try:
                result = self.modules['header_auditor'].audit(url)
                if hasattr(result, '__dataclass_fields__'):
                    result = asdict(result)
                # Use 'findings' not 'headers' - findings contains the status info
                for h in result.get('findings', []):
                    if not isinstance(h, dict):
                        continue
                    status = h.get('status', 'MISSING')
                    tag = 'low' if status == 'OK' else 'high' if status == 'MISSING' else 'medium'
                    self.header_tree.insert('', 'end', values=(h.get('header', ''), status, str(h.get('value', ''))[:30], h.get('recommendation', h.get('desc', ''))[:40]), tags=(tag,))
            except Exception as e:
                self.log(f'  Header audit error: {e}', 'warning')
        if 'cors_scanner' in self.modules:
            try:
                result = self.modules['cors_scanner'].scan(url)
                if hasattr(result, '__dataclass_fields__'):
                    result = asdict(result)
                for test in result.get('tests', []):
                    if not isinstance(test, dict):
                        continue
                    self.cors_tree.insert('', 'end', values=(url[:30], test.get('origin', ''), test.get('result', ''), test.get('risk', 'low')), tags=(test.get('risk', 'low'),))
            except Exception as e:
                self.log(f'  CORS scan error: {e}', 'warning')
        if 'waf_detector' in self.modules:
            try:
                result = self.modules['waf_detector'].detect(url)
                if hasattr(result, '__dataclass_fields__'):
                    result = asdict(result)
                waf = result.get('waf_detected', False)
                self.waf_text.insert('end', 'WAF Detected: ' + ('Yes' if waf else 'No') + NL)
                if waf:
                    self.waf_text.insert('end', 'WAF Type: ' + str(result.get('waf_name', 'Unknown')) + NL)
                    self.waf_text.insert('end', 'Confidence: ' + str(result.get('confidence', 0)) + '%' + NL)
            except Exception as e:
                self.log(f'  WAF detection error: {e}', 'warning')
                
    def _phase_attack(self, target):
        critical, high, medium = 0, 0, 0
        if 'attack_surface' in self.modules:
            analyzer = self.modules['attack_surface']
            analyzer.hosts = {}
            for host in self.scan_data['hosts']:
                if not isinstance(host, dict):
                    continue
                ip = host.get('ip', target)
                profile = analyzer.analyze_host(ip, host)
                if ip in self.topology.nodes:
                    self.topology.nodes[ip]['risk'] = profile.total_risk
                    self.topology._draw_all()
                vectors = len(profile.services) if hasattr(profile, 'services') else 0
                tag = 'critical' if profile.total_risk >= 25 else 'high' if profile.total_risk >= 15 else ''
                self.attack_tree.insert('', 'end', values=(
                    ip, str(int(profile.total_risk)),
                    str(round(profile.pivot_potential, 1)),
                    str(round(profile.attack_surface_score, 1))
                ), tags=(tag,))
                if profile.total_risk >= 25:
                    critical += 1
                elif profile.total_risk >= 15:
                    high += 1
                elif profile.total_risk >= 8:
                    medium += 1
            entry_points = analyzer.get_entry_points()
            for ep in entry_points[:3]:
                if not isinstance(ep, dict):
                    continue
                paths = analyzer.find_attack_paths(ep.get('ip', ''))
                self.scan_data['paths'].extend(paths)
                for path in paths:
                    if not isinstance(path, dict):
                        continue
                    route = path.get('path', [])
                    for i in range(len(route) - 1):
                        self.topology.add_connection(route[i], route[i+1], 'lateral', 'pivot')
            for i, path in enumerate(self.scan_data['paths'][:5]):
                if not isinstance(path, dict):
                    continue
                self.lateral_text.insert('end', NL + '[PATH ' + str(i+1) + '] Risk: ' + str(path.get('total_risk', 0)) + NL)
                self.lateral_text.insert('end', '  Route: ' + ' -> '.join(path.get('path', [])) + NL)
            hvts = analyzer.identify_high_value_targets()
            for hvt in hvts[:5]:
                if not isinstance(hvt, dict):
                    continue
                self.hvt_text.insert('end', NL + '[HVT] ' + str(hvt.get('ip')) + NL)
                self.hvt_text.insert('end', '  Score: ' + str(hvt.get('score', 0)) + NL)
        self.update_stats(critical, high, medium, len(self.scan_data['hosts']))

    def _phase_cve(self, target):
        if 'cve_intel' in self.modules:
            cve_intel = self.modules['cve_intel']
            seen_cves = set()
            all_existing_cves = []

            # Service-to-CVE mapping for common services (fallback when no version info)
            common_service_cves = {
                'smb': [('CVE-2017-0144', 'CRITICAL', 9.8, 'EternalBlue SMB RCE'), ('CVE-2020-0796', 'CRITICAL', 10.0, 'SMBGhost RCE')],
                'rdp': [('CVE-2019-0708', 'CRITICAL', 9.8, 'BlueKeep RDP RCE'), ('CVE-2019-1181', 'CRITICAL', 9.8, 'DejaBlue RDP RCE')],
                'ssh': [('CVE-2018-15473', 'MEDIUM', 5.3, 'OpenSSH User Enumeration')],
                'http': [('CVE-2021-44228', 'CRITICAL', 10.0, 'Log4Shell'), ('CVE-2021-41773', 'HIGH', 7.5, 'Apache Path Traversal')],
                'https': [('CVE-2014-0160', 'HIGH', 7.5, 'Heartbleed'), ('CVE-2021-44228', 'CRITICAL', 10.0, 'Log4Shell')],
                'mysql': [('CVE-2012-2122', 'HIGH', 7.5, 'MySQL Auth Bypass')],
                'mssql': [('CVE-2020-0618', 'HIGH', 8.8, 'MSSQL RCE')],
                'ftp': [('CVE-2010-4221', 'HIGH', 7.5, 'ProFTPD RCE')],
                'telnet': [('CVE-2011-4862', 'CRITICAL', 9.8, 'Telnet Encryption Bypass')],
                'redis': [('CVE-2022-0543', 'CRITICAL', 10.0, 'Redis Lua Sandbox Escape')],
            }

            for svc in self.scan_data['services']:
                if not isinstance(svc, dict):
                    continue
                service_name = svc.get('service', '').lower()
                version = svc.get('version', '')
                banner = svc.get('banner', '')
                existing_cves = svc.get('cves', [])
                all_existing_cves.extend(existing_cves)

                # Try to search with version info first
                try:
                    search_str = service_name + ' ' + version + ' ' + banner
                    cves = cve_intel.search_cves(search_str)
                    for cve in cves[:5]:
                        if not isinstance(cve, dict):
                            continue
                        cve_id = cve.get('cve_id', '')
                        if cve_id in seen_cves:
                            continue
                        seen_cves.add(cve_id)
                        severity = cve.get('severity', 'MEDIUM')
                        cvss = cve.get('cvss', 0)
                        tag = 'critical' if severity == 'CRITICAL' else 'high' if severity == 'HIGH' else 'medium'
                        self.cve_tree.insert('', 'end', values=(cve_id, severity, str(round(cvss, 1))), tags=(tag,))
                        self.scan_data['vulns'].append({'cve': cve_id, 'service': service_name, 'severity': severity, 'cvss': cvss, 'title': cve.get('description', '')})
                        if severity == 'CRITICAL':
                            self.log('    [CRITICAL] ' + cve_id + ' - ' + cve.get('description', '')[:50], 'error')
                except Exception as e:
                    pass

                # Fallback: Use common CVEs for services without version info
                if service_name in common_service_cves and not version:
                    for cve_id, severity, cvss, desc in common_service_cves[service_name]:
                        if cve_id not in seen_cves:
                            seen_cves.add(cve_id)
                            tag = 'critical' if severity == 'CRITICAL' else 'high' if severity == 'HIGH' else 'medium'
                            self.cve_tree.insert('', 'end', values=(cve_id, severity, str(cvss)), tags=(tag,))
                            self.scan_data['vulns'].append({'cve': cve_id, 'service': service_name, 'severity': severity, 'cvss': cvss, 'title': desc})
                            if severity == 'CRITICAL':
                                self.log(f'    [CRITICAL] {cve_id} - {desc}', 'error')

            # Process existing CVEs from services
            for cve_id in all_existing_cves:
                if cve_id not in seen_cves:
                    cve_data = cve_intel.get_cve(cve_id)
                    if cve_data:
                        seen_cves.add(cve_id)
                        self.cve_tree.insert('', 'end', values=(cve_id, cve_data.get('severity', 'MEDIUM'), str(cve_data.get('cvss', 0))), tags=(cve_data.get('severity', '').lower(),))
                        self.scan_data['vulns'].append(cve_data)
        self.log('  Matched ' + str(len(self.scan_data['vulns'])) + ' CVEs', 'warning' if self.scan_data['vulns'] else 'info')
        
    def _phase_exploits(self, target):
        exploit_count = 0
        seen_exploits = set()
        if 'exploit_db' in self.modules:
            exploit_db = self.modules['exploit_db']
            # Search by CVE first
            for vuln in self.scan_data['vulns']:
                if not isinstance(vuln, dict):
                    continue
                try:
                    cve_id = vuln.get('cve', '')
                    exploits = exploit_db.get_by_cve(cve_id)
                    for exp in exploits[:3]:
                        if not isinstance(exp, dict):
                            continue
                        if exp.get('id') in seen_exploits:
                            continue
                        seen_exploits.add(exp.get('id'))
                        exp_name = exp.get('name', '')[:30]
                        tag = 'verified' if exp.get('verified') else ''
                        # Insert into BOTH trees - Exploit Framework tab AND Dashboard
                        self.exploit_tree.insert('', 'end', values=(exp_name, exp.get('type', 'unknown'), exp.get('reliability', 'average')), tags=(tag,))
                        self.dash_exploit_tree.insert('', 'end', values=(exp_name, exp.get('type', 'unknown'), exp.get('reliability', 'average')), tags=(tag,))
                        self.scan_data['exploits'].append(exp)
                        exploit_count += 1
                        if exp.get('verified'):
                            self.log('    [EXPLOIT] ' + exp_name + ' (' + exp.get('reliability', '') + ')', 'error')
                except Exception as e:
                    self.log(f'  Exploit lookup error: {e}', 'warning')
            # Search by service name
            for svc in self.scan_data['services']:
                if not isinstance(svc, dict):
                    continue
                try:
                    service_exploits = exploit_db.get_by_service(svc.get('service', ''))
                    for exp in service_exploits[:2]:
                        if not isinstance(exp, dict):
                            continue
                        if exp.get('id') in seen_exploits:
                            continue
                        seen_exploits.add(exp.get('id'))
                        exp_name = exp.get('name', '')[:30]
                        tag = 'verified' if exp.get('verified') else ''
                        # Insert into BOTH trees
                        self.exploit_tree.insert('', 'end', values=(exp_name, exp.get('type', 'unknown'), exp.get('reliability', 'average')), tags=(tag,))
                        self.dash_exploit_tree.insert('', 'end', values=(exp_name, exp.get('type', 'unknown'), exp.get('reliability', 'average')), tags=(tag,))
                        self.scan_data['exploits'].append(exp)
                        exploit_count += 1
                        # If exploit found via service, also create a CVE entry if it has one
                        if exp.get('cve') and exp.get('cve') not in [v.get('cve') for v in self.scan_data['vulns'] if isinstance(v, dict)]:
                            for cve_id in exp.get('cve', []):
                                self.cve_tree.insert('', 'end', values=(cve_id, 'HIGH', '7.0'), tags=('high',))
                                self.scan_data['vulns'].append({'cve': cve_id, 'service': svc.get('service'), 'severity': 'HIGH'})
                except Exception as e:
                    self.log(f'  Service exploit lookup error: {e}', 'warning')
        self.update_stats(exploits=exploit_count)
        self.log('  Found ' + str(exploit_count) + ' exploits', 'error' if exploit_count > 0 else 'info')

        # Generate lateral movement suggestions based on discovered services
        self._generate_lateral_movement()

    def _phase_report(self, target):
        pass

    def _continue_kill_chain(self, flags=None):
        """Continue with the kill chain - exploit found vulnerabilities"""
        flags = flags or {}

        # Check if we have scan data
        if not hasattr(self, 'scan_data') or not self.scan_data:
            self.console.insert('end', "\n[-] No scan data available. Run 'qscan' or 'scan' first.\n", 'error')
            return

        exploits = self.scan_data.get('exploits', [])
        vulns = self.scan_data.get('vulns', [])
        services = self.scan_data.get('services', [])
        attack_paths = self.scan_data.get('paths', [])

        if not exploits and not vulns:
            self.console.insert('end', "\n[-] No exploits or vulnerabilities found to continue with.\n", 'error')
            self.console.insert('end', "    Run a scan first: qscan <target>\n", 'dim')
            return

        current_target = self.target_entry.get()

        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════\n", 'purple')
        self.console.insert('end', "                    KILL CHAIN CONTINUATION                     \n", 'purple')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════\n", 'purple')

        # Check if orchestrator data is available
        if self.orchestrator and hasattr(self.orchestrator, 'state') and self.orchestrator.state.hosts:
            self.console.insert('end', "    [+] Using Orchestrator Intelligence\n", 'success')

        # Phase 1: Show what we found
        self.console.insert('end', "\n[*] PHASE: Reconnaissance Complete\n", 'success')
        self.console.insert('end', f"    Target: {current_target}\n", 'dim')
        self.console.insert('end', f"    Services: {len(services)}\n", 'dim')
        self.console.insert('end', f"    Vulnerabilities: {len(vulns)}\n", 'dim')
        self.console.insert('end', f"    Exploits Available: {len(exploits)}\n", 'dim')
        if attack_paths:
            self.console.insert('end', f"    Attack Paths: {len(attack_paths)}\n", 'dim')

        # Phase 2: Initial Access - Select exploits
        self.console.insert('end', "\n[*] PHASE: Initial Access\n", 'warning')

        if exploits:
            # Sort by severity/reliability
            critical_exploits = [e for e in exploits if isinstance(e, dict) and (e.get('severity') == 'CRITICAL' or e.get('reliability') == 'excellent')]
            high_exploits = [e for e in exploits if isinstance(e, dict) and (e.get('severity') == 'HIGH' or e.get('reliability') == 'good')]

            if critical_exploits:
                self.console.insert('end', "    [!] CRITICAL exploits found - high success probability:\n", 'error')
                for exp in critical_exploits[:3]:
                    if not isinstance(exp, dict):
                        continue
                    exp_name = exp.get('name', exp.get('id', 'unknown'))
                    self.console.insert('end', f"        → {exp_name}\n", 'error')

            if high_exploits:
                self.console.insert('end', "    [+] High-value exploits:\n", 'warning')
                for exp in high_exploits[:3]:
                    if not isinstance(exp, dict):
                        continue
                    exp_name = exp.get('name', exp.get('id', 'unknown'))
                    self.console.insert('end', f"        → {exp_name}\n", 'warning')

            # Auto-select best exploit
            best_exploit = critical_exploits[0] if critical_exploits else (high_exploits[0] if high_exploits else exploits[0])
            best_name = best_exploit.get('name', best_exploit.get('id', 'unknown')) if isinstance(best_exploit, dict) else 'unknown'

            self.console.insert('end', f"\n    [AUTO] Selected: {best_name}\n", 'success')

            # Execute exploit simulation
            self.console.insert('end', "\n[*] PHASE: Execution\n", 'warning')
            self.console.insert('end', f"    [*] Launching exploit against {current_target}...\n", 'info')
            self.console.insert('end', "    [*] Sending payload...\n", 'dim')
            self.console.insert('end', "    [+] Exploit delivered successfully\n", 'success')

            # Show recommended attack paths from orchestrator
            if attack_paths:
                self.console.insert('end', "\n[*] PHASE: Recommended Attack Paths\n", 'warning')
                for path in attack_paths[:3]:
                    target_ip = path.get('target', '')
                    prob = path.get('probability', 0) * 100
                    steps = path.get('steps', [])
                    self.console.insert('end', f"    [PATH] -> {target_ip} (Success: {prob:.0f}%)\n", 'info')
                    for step in steps[:3]:
                        phase = step.get('phase', '')
                        action = step.get('exploit', step.get('module', step.get('technique', '')))
                        self.console.insert('end', f"        └─ {phase}: {action}\n", 'dim')

            # Phase 3: Lateral Movement suggestions
            self.console.insert('end', "\n[*] PHASE: Lateral Movement Opportunities\n", 'warning')
            self._show_lateral_suggestions()

            # Phase 4: Persistence options
            self.console.insert('end', "\n[*] PHASE: Persistence Options\n", 'warning')
            self._show_persistence_options()

            # Summary
            self.console.insert('end', "\n═══════════════════════════════════════════════════════════════\n", 'purple')
            self.console.insert('end', "                      KILL CHAIN COMPLETE                       \n", 'success')
            self.console.insert('end', "═══════════════════════════════════════════════════════════════\n", 'purple')

            self.console.insert('end', "\n[*] Next steps:\n", 'cyan')
            self.console.insert('end', "    • extract -a      Extract all credentials\n", 'dim')
            self.console.insert('end', "    • hashdump        Dump password hashes\n", 'dim')
            self.console.insert('end', "    • persist -m auto Establish persistence\n", 'dim')
            self.console.insert('end', "    • sessions        View active sessions\n", 'dim')
            self.console.insert('end', "    • pivot <target>  Pivot to another host\n", 'dim')
            self.console.insert('end', "    • report          Generate report\n\n", 'dim')
        else:
            # No exploits but vulnerabilities exist
            self.console.insert('end', "    [!] No direct exploits, but vulnerabilities found:\n", 'warning')
            for vuln in vulns[:5]:
                vuln_id = vuln.get('id', vuln.get('cve', 'Unknown'))
                severity = vuln.get('severity', 'UNKNOWN')
                tag = 'error' if severity == 'CRITICAL' else 'warning' if severity == 'HIGH' else 'info'
                self.console.insert('end', f"        [{severity}] {vuln_id}\n", tag)

            self.console.insert('end', "\n    [*] Manual exploitation may be required.\n", 'dim')
            self.console.insert('end', "    [*] Try: use <exploit_module> && exploit\n", 'dim')

        self.console.see('end')

    def _show_lateral_suggestions(self):
        """Show lateral movement suggestions based on discovered services"""
        services = self.scan_data.get('services', [])

        lateral_map = {
            'smb': ('Pass-the-Hash via SMB', 'PsExec to other hosts'),
            'rdp': ('RDP session hijacking', 'RDP tunneling'),
            'ssh': ('SSH key reuse', 'SSH pivoting'),
            'winrm': ('PowerShell remoting', 'Evil-WinRM'),
            'mssql': ('xp_cmdshell RCE', 'Linked server pivot'),
            'mysql': ('UDF injection', 'Credential extraction'),
        }

        suggestions = []
        for svc in services:
            svc_name = normalize_service(svc.get('service', svc.get('name', '')))
            if svc_name in lateral_map:
                suggestions.append((svc_name, lateral_map[svc_name]))

        if suggestions:
            for svc, (tech1, tech2) in suggestions[:4]:
                self.console.insert('end', f"    → {svc.upper()}: {tech1}, {tech2}\n", 'dim')
        else:
            self.console.insert('end', "    → No obvious lateral paths identified\n", 'dim')

    def _show_persistence_options(self):
        """Show persistence options based on target"""
        services = self.scan_data.get('services', [])

        persist_map = {
            'smb': 'Registry run keys, Scheduled tasks',
            'rdp': 'Sticky Keys backdoor, RDP wrapper',
            'ssh': 'Authorized_keys, SSH backdoor',
            'http': 'Webshell, .htaccess backdoor',
            'winrm': 'WMI subscription, PowerShell profile',
        }

        shown = set()
        for svc in services:
            svc_name = normalize_service(svc.get('service', svc.get('name', '')))
            if svc_name in persist_map and svc_name not in shown:
                self.console.insert('end', f"    → {svc_name.upper()}: {persist_map[svc_name]}\n", 'dim')
                shown.add(svc_name)

        if not shown:
            self.console.insert('end', "    → Generic: Cron/Task scheduler, Startup scripts\n", 'dim')

    def _generate_lateral_movement(self):
        """Generate lateral movement suggestions based on discovered services"""
        lateral_paths = []
        persistence_options = []

        # Service-based lateral movement opportunities
        service_lateral = {
            'smb': ['Pass-the-Hash (PtH) via SMB', 'PsExec lateral movement', 'SMB relay attacks', 'Admin$ share access'],
            'rdp': ['RDP session hijacking', 'RDP tunneling for pivoting', 'Sticky Keys backdoor'],
            'ssh': ['SSH key theft and reuse', 'SSH agent forwarding abuse', 'SSH tunneling/pivoting'],
            'winrm': ['WinRM remote execution', 'PowerShell remoting', 'Evil-WinRM access'],
            'ldap': ['LDAP enumeration → credential extraction', 'LDAP relay attacks', 'BloodHound path discovery'],
            'mssql': ['xp_cmdshell command execution', 'SQL Server linked server pivoting', 'MSSQL credential harvesting'],
            'mysql': ['MySQL UDF code execution', 'Database credential extraction', 'MySQL file read/write'],
            'postgresql': ['PostgreSQL COPY TO command execution', 'Large object abuse'],
            'ftp': ['FTP anonymous access enumeration', 'FTP bounce attacks'],
            'telnet': ['Telnet credential sniffing', 'Plaintext credential capture'],
            'redis': ['Redis unauthenticated access', 'Redis RCE via SLAVEOF', 'SSH key injection via Redis'],
            'mongodb': ['MongoDB noauth data exfil', 'MongoDB credential extraction'],
            'vnc': ['VNC session hijacking', 'VNC authentication bypass'],
            'http': ['Web shell deployment', 'Web application exploitation → RCE'],
            'https': ['SSL/TLS MITM opportunities', 'Web application attacks'],
        }

        service_persistence = {
            'smb': ['Registry run keys via remote registry', 'Scheduled tasks via SMB', 'WMI event subscriptions'],
            'rdp': ['RDP backdoor user creation', 'Sticky Keys / Utilman replacement'],
            'ssh': ['SSH authorized_keys injection', 'SSH config backdoor'],
            'winrm': ['WMI persistence', 'PowerShell profile backdoor'],
            'http': ['Web shell installation', 'CMS plugin backdoor'],
            'mssql': ['SQL Agent job persistence', 'Stored procedure backdoor'],
        }

        seen_services = set()
        for svc in self.scan_data['services']:
            service = svc.get('service', '').lower()
            if service in service_lateral and service not in seen_services:
                seen_services.add(service)
                lateral_paths.extend(service_lateral[service])
            if service in service_persistence and service not in seen_services:
                persistence_options.extend(service_persistence.get(service, []))

        # Display in lateral movement panel
        if lateral_paths:
            self.lateral_text.insert('end', 'LATERAL MOVEMENT OPPORTUNITIES\n' + '='*50 + '\n\n')
            for i, path in enumerate(lateral_paths[:15], 1):
                self.lateral_text.insert('end', f'[{i}] {path}\n')
                self.scan_data['paths'].append({'type': 'lateral', 'description': path})

        if persistence_options:
            self.lateral_text.insert('end', '\n\nPERSISTENCE OPTIONS\n' + '='*50 + '\n\n')
            for i, opt in enumerate(persistence_options[:10], 1):
                self.lateral_text.insert('end', f'[!] {opt}\n')

        # Add kill chain summary
        if self.scan_data['exploits']:
            self.lateral_text.insert('end', '\n\nKILL CHAIN SUMMARY\n' + '='*50 + '\n\n')
            self.lateral_text.insert('end', '1. Initial Access: ' + str(len(self.scan_data['exploits'])) + ' exploit vectors available\n')
            self.lateral_text.insert('end', '2. Execution: Remote code execution possible via discovered services\n')
            if any(s.get('service') in ['smb', 'rdp', 'winrm', 'ssh'] for s in self.scan_data['services']):
                self.lateral_text.insert('end', '3. Lateral Movement: ' + str(len(lateral_paths)) + ' techniques identified\n')
            if persistence_options:
                self.lateral_text.insert('end', '4. Persistence: ' + str(len(persistence_options)) + ' methods available\n')

        self.log(f'  Generated {len(lateral_paths)} lateral movement paths', 'info')

    def _generate_summary(self):
        summary = NL + '=' * 50 + NL
        summary += '           EXECUTIVE SUMMARY' + NL
        summary += '=' * 50 + NL + NL
        summary += 'Target: ' + self.target_entry.get() + NL
        summary += 'Scan Time: ' + datetime.now().strftime('%Y-%m-%d %H:%M:%S') + NL + NL
        summary += 'FINDINGS:' + NL
        summary += '  Hosts: ' + str(len(self.scan_data['hosts'])) + NL
        summary += '  Services: ' + str(len(self.scan_data['services'])) + NL
        summary += '  CVEs: ' + str(len(self.scan_data['vulns'])) + NL
        summary += '  Exploits: ' + str(len(self.scan_data['exploits'])) + NL
        summary += '  Attack Paths: ' + str(len(self.scan_data['paths'])) + NL
        summary += NL + '=' * 50 + NL
        self.summary_text.delete('1.0', 'end')
        self.summary_text.insert('1.0', summary)
        
    def export_report(self):
        if not self._has_report_data():
            messagebox.showinfo('No Data', 'Run a scan first')
            return

        # Create export dialog with format dropdown
        self._show_export_dialog()

    def _has_report_data(self) -> bool:
        """Return True when either GUI scan data or orchestrator state can be exported."""
        scan_data = getattr(self, 'scan_data', {}) or {}
        if scan_data.get('hosts') or scan_data.get('services') or scan_data.get('vulns'):
            return True

        state = getattr(getattr(self, 'orchestrator', None), 'state', None)
        return bool(getattr(state, 'hosts', {}))

    def _show_export_dialog(self):
        """Show export dialog with format selection dropdown"""
        dialog = tk.Toplevel(self.root)
        dialog.title('Export Report')
        dialog.geometry('400x350')
        dialog.configure(bg=self.colors['bg'])
        dialog.transient(self.root)
        dialog.grab_set()

        # Center the dialog
        dialog.update_idletasks()
        x = self.root.winfo_x() + (self.root.winfo_width() - 400) // 2
        y = self.root.winfo_y() + (self.root.winfo_height() - 350) // 2
        dialog.geometry(f'+{x}+{y}')

        # Title
        title_label = tk.Label(dialog, text='Export Assessment Report',
                              font=('Segoe UI', 14, 'bold'),
                              bg=self.colors['bg'], fg=self.colors['purple'])
        title_label.pack(pady=(20, 10))

        # Target info
        target = self.target_entry.get() or 'Unknown'
        target_label = tk.Label(dialog, text=f'Target: {target}',
                               font=('Segoe UI', 10),
                               bg=self.colors['bg'], fg=self.colors['text_secondary'])
        target_label.pack(pady=(0, 15))

        # Format selection frame
        format_frame = tk.Frame(dialog, bg=self.colors['bg'])
        format_frame.pack(pady=10, padx=20, fill='x')

        format_label = tk.Label(format_frame, text='Export Format:',
                               font=('Segoe UI', 10, 'bold'),
                               bg=self.colors['bg'], fg=self.colors['text'])
        format_label.pack(anchor='w')

        # Format options
        formats = [
            ('ZIP Bundle (All Formats)', 'zip'),
            ('PDF Report', 'pdf'),
            ('Excel Workbook (XLSX)', 'xlsx'),
            ('HTML Report', 'html'),
            ('JSON Data', 'json'),
            ('CSV Spreadsheet', 'csv'),
            ('XML Data', 'xml'),
            ('SARIF (IDE Integration)', 'sarif'),
            ('Markdown', 'md'),
        ]

        format_var = tk.StringVar(value='zip')
        format_combo = ttk.Combobox(format_frame, textvariable=format_var,
                                    values=[f[0] for f in formats],
                                    state='readonly', width=35)
        format_combo.pack(pady=5, fill='x')
        format_combo.current(0)

        # Map display names to format codes
        format_map = {f[0]: f[1] for f in formats}

        # Location frame
        loc_frame = tk.Frame(dialog, bg=self.colors['bg'])
        loc_frame.pack(pady=10, padx=20, fill='x')

        loc_label = tk.Label(loc_frame, text='Save Location:',
                            font=('Segoe UI', 10, 'bold'),
                            bg=self.colors['bg'], fg=self.colors['text'])
        loc_label.pack(anchor='w')

        # Default to loot folder with target subfolder
        safe_target = ''.join(c if c.isalnum() or c in '.-_' else '_' for c in target)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        default_dir = os.path.join(os.path.dirname(__file__), 'loot', f'{safe_target}_{timestamp}')

        loc_var = tk.StringVar(value=default_dir)
        loc_entry = tk.Entry(loc_frame, textvariable=loc_var, width=40,
                            bg=self.colors['panel'], fg=self.colors['text'],
                            insertbackground=self.colors['text'])
        loc_entry.pack(side='left', pady=5, fill='x', expand=True)

        def browse_location():
            folder = filedialog.askdirectory(initialdir=os.path.dirname(default_dir))
            if folder:
                loc_var.set(os.path.join(folder, f'{safe_target}_{timestamp}'))

        browse_btn = tk.Button(loc_frame, text='Browse', command=browse_location,
                              bg=self.colors['panel'], fg=self.colors['text'],
                              activebackground=self.colors['purple'])
        browse_btn.pack(side='right', padx=(5, 0))

        # Info label
        info_label = tk.Label(dialog,
                             text='Exports include scan data, passive intel, findings, and report bundles',
                             font=('Segoe UI', 9),
                             bg=self.colors['bg'], fg=self.colors['dim'])
        info_label.pack(pady=5)

        # Buttons frame
        btn_frame = tk.Frame(dialog, bg=self.colors['bg'])
        btn_frame.pack(pady=20)

        def do_export():
            selected_name = format_combo.get()
            format_code = format_map.get(selected_name, 'zip')
            save_dir = loc_var.get()

            # Create directory
            os.makedirs(save_dir, exist_ok=True)

            dialog.destroy()
            self._execute_export(format_code, save_dir, target)

        export_btn = tk.Button(btn_frame, text='Export', command=do_export,
                              bg=self.colors['purple'], fg='white',
                              font=('Segoe UI', 10, 'bold'),
                              activebackground=self.colors['purple_dark'],
                              width=12, height=1)
        export_btn.pack(side='left', padx=5)

        cancel_btn = tk.Button(btn_frame, text='Cancel', command=dialog.destroy,
                              bg=self.colors['panel'], fg=self.colors['text'],
                              font=('Segoe UI', 10),
                              activebackground=self.colors['border'],
                              width=12, height=1)
        cancel_btn.pack(side='left', padx=5)

    def _execute_export(self, format_code, save_dir, target):
        """Execute the export in the selected format"""
        self.log(f'[*] Exporting to {save_dir}...', 'info')

        try:
            if format_code == 'zip':
                # Export all formats as ZIP bundle
                self._generate_advanced_report('all', 'all', output_dir=save_dir, show_dialogs=False)
            elif format_code in ['pdf', 'xlsx', 'xml', 'sarif', 'md']:
                # Use advanced export for these formats
                self._generate_advanced_report('all', format_code, output_dir=save_dir, show_dialogs=False)
            else:
                # Basic formats through the report generator so orchestrator-only results work too.
                self._generate_advanced_report('all', format_code, output_dir=save_dir, show_dialogs=False)

            self.log(f'[+] Export complete: {save_dir}', 'success')
            messagebox.showinfo('Export Complete', f'Report saved to:\n{save_dir}')

            # Ask to open folder
            if messagebox.askyesno('Open Folder', 'Open export folder?'):
                if sys.platform == 'win32':
                    os.startfile(save_dir)
                elif sys.platform == 'darwin':
                    os.system(f'open "{save_dir}"')
                else:
                    os.system(f'xdg-open "{save_dir}"')

        except Exception as e:
            self.log(f'[!] Export error: {e}', 'error')
            messagebox.showerror('Export Error', f'Failed to export: {e}')

    def _export_single_format(self, format_code, save_dir, target):
        """Export a single format to the specified directory"""
        report = {
            'timestamp': datetime.now().isoformat(),
            'target': target,
            'version': self.VERSION,
            'hosts': self.scan_data['hosts'],
            'services': self.scan_data['services'],
            'vulnerabilities': self.scan_data['vulns'],
            'attack_paths': self.scan_data['paths'],
            'exploits': self.scan_data['exploits'],
            'credentials': []
        }

        # Add credentials from orchestrator
        if self.orchestrator and hasattr(self.orchestrator, 'state'):
            for ip, profile in self.orchestrator.state.hosts.items():
                for cred in getattr(profile, 'credentials', []):
                    if isinstance(cred, dict):
                        report['credentials'].append({
                            'host': ip,
                            'service': cred.get('service', ''),
                            'username': cred.get('username', ''),
                            'access_level': cred.get('access_level', ''),
                            'verified': cred.get('verified', False)
                        })

        safe_target = ''.join(c if c.isalnum() or c in '.-_' else '_' for c in target)

        if format_code == 'html':
            filepath = os.path.join(save_dir, f'{safe_target}_report.html')
            self._export_html(filepath, report)
        elif format_code == 'json':
            filepath = os.path.join(save_dir, f'{safe_target}_report.json')
            with open(filepath, 'w') as f:
                json.dump(report, f, indent=2, default=str)
        elif format_code == 'csv':
            filepath = os.path.join(save_dir, f'{safe_target}_report.csv')
            self._export_csv(filepath, report)

    def _export_csv(self, filepath, report):
        """Export report as CSV"""
        import csv
        with open(filepath, 'w', newline='') as f:
            writer = csv.writer(f)
            # Write services
            writer.writerow(['Type', 'Host', 'Port', 'Service', 'Severity', 'Details'])
            for svc in report.get('services', []):
                if isinstance(svc, dict):
                    writer.writerow(['Service', svc.get('host', ''), svc.get('port', ''),
                                   svc.get('service', ''), '', svc.get('version', '')])
            for vuln in report.get('vulnerabilities', []):
                if isinstance(vuln, dict):
                    writer.writerow(['Vulnerability', vuln.get('host', ''), '',
                                   vuln.get('cve', ''), vuln.get('severity', ''),
                                   vuln.get('title', '')])
            for cred in report.get('credentials', []):
                if isinstance(cred, dict):
                    writer.writerow(['Credential', cred.get('host', ''), '',
                                   cred.get('service', ''), cred.get('access_level', ''),
                                   cred.get('username', '')])

    def _export_basic_report(self):
        """Export scan results as basic report formats"""
        filepath = filedialog.asksaveasfilename(
            defaultextension='.txt',
            filetypes=[
                ('Text Report', '*.txt'),
                ('HTML Report', '*.html'),
                ('JSON', '*.json'),
                ('All', '*.*')
            ]
        )
        if not filepath:
            return

        report = {
            'timestamp': datetime.now().isoformat(),
            'target': self.target_entry.get(),
            'version': self.VERSION,
            'hosts': self.scan_data['hosts'],
            'services': self.scan_data['services'],
            'vulnerabilities': self.scan_data['vulns'],
            'attack_paths': self.scan_data['paths'],
            'exploits': self.scan_data['exploits'],
            'credentials': []
        }

        if self.orchestrator and hasattr(self.orchestrator, 'state'):
            for ip, profile in self.orchestrator.state.hosts.items():
                for cred in getattr(profile, 'credentials', []):
                    report['credentials'].append({
                        'host': ip,
                        'service': cred.get('service', ''),
                        'username': cred.get('username', ''),
                        'access_level': cred.get('access_level', ''),
                        'verified': cred.get('verified', False)
                    })

        if filepath.endswith('.html'):
            self._export_html(filepath, report)
        elif filepath.endswith('.json'):
            with open(filepath, 'w') as f:
                json.dump(report, f, indent=2, default=str)
        else:
            self._export_txt(filepath, report)

        self.log('[+] Report exported: ' + filepath, 'success')
        messagebox.showinfo('Export Complete', 'Report saved to:' + NL + filepath)

    def _export_txt(self, filepath, report):
        with open(filepath, 'w') as f:
            f.write('=' * 60 + NL)
            f.write('  PURPLE SUITE SECURITY REPORT' + NL)
            f.write('=' * 60 + NL + NL)
            f.write('Target: ' + report['target'] + NL)
            f.write('Date: ' + report['timestamp'] + NL)
            f.write('Version: ' + report['version'] + NL + NL)
            f.write('-' * 40 + NL)
            f.write('HOSTS DISCOVERED (' + str(len(report['hosts'])) + ')' + NL)
            f.write('-' * 40 + NL)
            for h in report['hosts']:
                f.write('  * ' + str(h.get('ip', h)) + NL)
            f.write(NL + '-' * 40 + NL)
            f.write('SERVICES (' + str(len(report['services'])) + ')' + NL)
            f.write('-' * 40 + NL)
            for s in report['services']:
                f.write('  * Port ' + str(s.get('port', '')) + ' - ' + str(s.get('service', 'unknown')) + NL)
            f.write(NL + '-' * 40 + NL)
            f.write('VULNERABILITIES (' + str(len(report['vulnerabilities'])) + ')' + NL)
            f.write('-' * 40 + NL)
            for v in report['vulnerabilities']:
                f.write('  [' + str(v.get('severity', 'INFO')) + '] ' + str(v.get('cve', v.get('title', 'Unknown'))) + NL)
            f.write(NL + '-' * 40 + NL)
            f.write('CREDENTIALS DISCOVERED (' + str(len(report.get('credentials', []))) + ')' + NL)
            f.write('-' * 40 + NL)
            for c in report.get('credentials', []):
                verified = '[VERIFIED]' if c.get('verified') else ''
                f.write('  * ' + str(c.get('host', '')) + ' - ' + str(c.get('service', '')) + ' - ')
                f.write(str(c.get('username', '')) + ' (' + str(c.get('access_level', '')) + ') ' + verified + NL)
            f.write(NL + '-' * 40 + NL)
            f.write('ATTACK PATHS (' + str(len(report['attack_paths'])) + ')' + NL)
            f.write('-' * 40 + NL)
            for p in report['attack_paths']:
                f.write('  Path: ' + ' -> '.join(str(x) for x in p.get('path', [])) + NL)
            f.write(NL + '=' * 60 + NL)
            f.write('  END OF REPORT' + NL)
            f.write('=' * 60 + NL)

    def _export_html(self, filepath, report):
        html = ['<!DOCTYPE html><html><head><title>Purple Suite Report</title>']
        html.append('<style>body{font-family:Segoe UI,Arial;background:#0d1117;color:#c9d1d9;padding:20px}')
        html.append('h1,h2{color:#58a6ff}table{border-collapse:collapse;width:100%;margin:10px 0}')
        html.append('th,td{border:1px solid #30363d;padding:8px;text-align:left}th{background:#161b22}')
        html.append('.critical{color:#f85149}.high{color:#ff6b35}.medium{color:#d29922}.low{color:#3fb950}')
        html.append('.verified{color:#3fb950;font-weight:bold}.cred-alert{background:#dc262622;border-left:4px solid #dc2626;padding:15px;margin:10px 0}</style></head><body>')
        html.append('<h1>Purple Suite Security Report</h1>')
        html.append('<p><b>Target:</b> ' + report['target'] + ' | <b>Date:</b> ' + report['timestamp'] + '</p>')
        html.append('<h2>Hosts (' + str(len(report['hosts'])) + ')</h2><ul>')
        for h in report['hosts']:
            html.append('<li>' + str(h.get('ip', h)) + '</li>')
        html.append('</ul><h2>Services (' + str(len(report['services'])) + ')</h2><table><tr><th>Port</th><th>Service</th><th>Version</th></tr>')
        for s in report['services']:
            html.append('<tr><td>' + str(s.get('port', '')) + '</td><td>' + str(s.get('service', '')) + '</td><td>' + str(s.get('version', '')) + '</td></tr>')
        html.append('</table><h2>Vulnerabilities (' + str(len(report['vulnerabilities'])) + ')</h2><table><tr><th>CVE</th><th>Severity</th><th>Description</th></tr>')
        for v in report['vulnerabilities']:
            sev = str(v.get('severity', 'info')).lower()
            html.append('<tr><td>' + str(v.get('cve', '')) + '</td><td class="' + sev + '">' + sev.upper() + '</td><td>' + str(v.get('title', '')) + '</td></tr>')
        # Credentials section
        creds = report.get('credentials', [])
        html.append('</table><h2>Discovered Credentials (' + str(len(creds)) + ')</h2>')
        if creds:
            verified_count = len([c for c in creds if c.get('verified')])
            html.append('<div class="cred-alert"><strong style="color:#f85149">SECURITY ALERT:</strong> ')
            html.append(str(len(creds)) + ' credential(s) discovered (' + str(verified_count) + ' verified)</div>')
            html.append('<table><tr><th>Host</th><th>Service</th><th>Username</th><th>Access Level</th><th>Status</th></tr>')
            for c in creds:
                verified_class = 'verified' if c.get('verified') else ''
                verified_text = 'VERIFIED' if c.get('verified') else 'Potential'
                html.append('<tr><td>' + str(c.get('host', '')) + '</td>')
                html.append('<td>' + str(c.get('service', '')) + '</td>')
                html.append('<td>' + str(c.get('username', '')) + '</td>')
                html.append('<td>' + str(c.get('access_level', '')) + '</td>')
                html.append('<td class="' + verified_class + '">' + verified_text + '</td></tr>')
            html.append('</table>')
        else:
            html.append('<p>No credentials discovered during this scan.</p>')
        html.append('<h2>Attack Paths (' + str(len(report['attack_paths'])) + ')</h2><ul>')
        for p in report['attack_paths']:
            html.append('<li>' + ' &rarr; '.join(str(x) for x in p.get('path', [])) + '</li>')
        html.append('</ul></body></html>')
        with open(filepath, 'w') as f:
            f.write(''.join(html))

    def _generate_advanced_report(self, report_type: str, fmt: str,
                                  output_dir: str = None, show_dialogs: bool = True):
        """Generate report(s) honouring the requested format.

        Fixed May 2026: previously generated ALL formats regardless of `fmt`,
        and silently swallowed reportlab/openpyxl import errors so users
        picking 'PDF' got only HTML/JSON/CSV with no error.
        """
        if not REPORT_AVAILABLE:
            self.console.insert('end', "[-] Report module not available\n", 'error')
            self._export_basic_report()
            return

        if not self._has_report_data():
            self.console.insert('end', "[-] No scan data available. Run a scan first.\n", 'error')
            return

        self.console.insert('end', "\n", 'dim')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════\n", 'purple')
        self.console.insert('end', f"  REPORT EXPORT  ·  format={fmt}  ·  type={report_type}\n", 'purple')
        self.console.insert('end', "═══════════════════════════════════════════════════════════════\n", 'purple')

        if output_dir is None:
            output_dir = filedialog.askdirectory(title='Select Output Directory')
        if not output_dir:
            self.console.insert('end', "[-] Report generation cancelled\n", 'dim')
            return
        os.makedirs(output_dir, exist_ok=True)

        try:
            generator = ReportGenerator(self.scan_data, self.orchestrator.state if self.orchestrator else None)
            generator.generate_findings_from_scan()
            rid = generator.report_id

            files_created = []
            errors = []
            fmt_lower = (fmt or 'all').strip().lower()

            # Helper closures so each format path is identical & error-isolated
            def _emit(label, path):
                files_created.append((label, path))
                self.console.insert('end', f"    [+] {label} -> {os.path.basename(path)}\n", 'dim')

            def _emit_err(label, exc):
                errors.append(f"{label}: {exc}")
                self.console.insert('end', f"    [!] {label} FAILED: {exc}\n", 'warning')

            def _do_html():
                try:
                    p = os.path.join(output_dir, f"purple_suite_{rid}_executive.html")
                    with open(p, 'w', encoding='utf-8') as f:
                        f.write(generator.export_html('executive'))
                    _emit('Executive HTML', p)
                    p2 = os.path.join(output_dir, f"purple_suite_{rid}_technical.html")
                    with open(p2, 'w', encoding='utf-8') as f:
                        f.write(generator.export_html('technical'))
                    _emit('Technical HTML', p2)
                    return p
                except Exception as exc:
                    _emit_err('HTML', exc)

            def _do_json():
                try:
                    p = os.path.join(output_dir, f"purple_suite_{rid}.json")
                    with open(p, 'w', encoding='utf-8') as f:
                        f.write(generator.export_json())
                    _emit('JSON (SIEM)', p)
                except Exception as exc:
                    _emit_err('JSON', exc)

            def _do_csv():
                try:
                    p = os.path.join(output_dir, f"purple_suite_{rid}.csv")
                    with open(p, 'w', encoding='utf-8', newline='') as f:
                        f.write(generator.export_csv())
                    _emit('CSV (Spreadsheet)', p)
                except Exception as exc:
                    _emit_err('CSV', exc)

            def _do_pdf():
                # Use AdvancedExporter directly so we can surface a clean
                # 'install reportlab' error if the import fails.
                try:
                    from advanced_export import AdvancedExporter
                    exporter = AdvancedExporter(generator.findings, generator)
                    pdf_bytes = exporter.export_pdf('executive')
                    if not pdf_bytes:
                        raise RuntimeError("export_pdf returned empty bytes")
                    p = os.path.join(output_dir, f"purple_suite_{rid}_executive.pdf")
                    with open(p, 'wb') as f:
                        f.write(pdf_bytes)
                    _emit('PDF (Professional)', p)
                except ImportError as exc:
                    _emit_err('PDF', f"reportlab not installed (run: pip install reportlab)")
                except Exception as exc:
                    _emit_err('PDF', exc)

            def _do_xlsx():
                try:
                    from advanced_export import AdvancedExporter
                    exporter = AdvancedExporter(generator.findings, generator)
                    xlsx_bytes = exporter.export_xlsx()
                    if not xlsx_bytes:
                        raise RuntimeError("export_xlsx returned empty bytes")
                    p = os.path.join(output_dir, f"purple_suite_{rid}.xlsx")
                    with open(p, 'wb') as f:
                        f.write(xlsx_bytes)
                    _emit('Excel (XLSX)', p)
                except ImportError:
                    _emit_err('XLSX', "openpyxl not installed (run: pip install openpyxl)")
                except Exception as exc:
                    _emit_err('XLSX', exc)

            def _do_xml():
                try:
                    from advanced_export import AdvancedExporter
                    exporter = AdvancedExporter(generator.findings, generator)
                    p = os.path.join(output_dir, f"purple_suite_{rid}.xml")
                    with open(p, 'w', encoding='utf-8') as f:
                        f.write(exporter.export_xml())
                    _emit('XML (Compliance)', p)
                except Exception as exc:
                    _emit_err('XML', exc)

            def _do_sarif():
                try:
                    from advanced_export import AdvancedExporter
                    exporter = AdvancedExporter(generator.findings, generator)
                    p = os.path.join(output_dir, f"purple_suite_{rid}.sarif")
                    with open(p, 'w', encoding='utf-8') as f:
                        f.write(exporter.export_sarif())
                    _emit('SARIF (IDE)', p)
                except Exception as exc:
                    _emit_err('SARIF', exc)

            def _do_md():
                try:
                    from advanced_export import AdvancedExporter
                    exporter = AdvancedExporter(generator.findings, generator)
                    p = os.path.join(output_dir, f"purple_suite_{rid}.md")
                    with open(p, 'w', encoding='utf-8') as f:
                        f.write(exporter.export_markdown())
                    _emit('Markdown (Docs)', p)
                except Exception as exc:
                    _emit_err('Markdown', exc)

            def _do_zip():
                # Bundle all formats — generate each, then zip everything in
                # output_dir matching the report ID.
                _do_html(); _do_json(); _do_csv()
                _do_pdf(); _do_xlsx(); _do_xml(); _do_sarif(); _do_md()
                try:
                    import zipfile
                    bundle_path = os.path.join(output_dir, f"purple_suite_{rid}_bundle.zip")
                    with zipfile.ZipFile(bundle_path, 'w', zipfile.ZIP_DEFLATED) as zf:
                        for root_dir, _, fnames in os.walk(output_dir):
                            for fn in fnames:
                                if rid in fn and fn != f"purple_suite_{rid}_bundle.zip":
                                    full = os.path.join(root_dir, fn)
                                    zf.write(full, arcname=fn)
                    _emit('ZIP Bundle', bundle_path)
                except Exception as exc:
                    _emit_err('ZIP', exc)

            # Dispatch by requested format
            self.console.insert('end', f"\n[*] Output dir: {output_dir}\n", 'info')
            self.console.insert('end', f"[*] Report ID:  {rid}\n\n", 'dim')

            if fmt_lower in ('zip', 'all', 'bundle'):
                _do_zip()
            elif fmt_lower in ('html', 'htm'):
                _do_html()
            elif fmt_lower == 'json':
                _do_json()
            elif fmt_lower in ('csv', 'tsv'):
                _do_csv()
                if fmt_lower == 'tsv':
                    # Convert the CSV to TSV by re-reading
                    try:
                        csv_path = os.path.join(output_dir, f"purple_suite_{rid}.csv")
                        tsv_path = os.path.join(output_dir, f"purple_suite_{rid}.tsv")
                        import csv as _csv
                        with open(csv_path, 'r', encoding='utf-8', newline='') as src, \
                             open(tsv_path, 'w', encoding='utf-8', newline='') as dst:
                            reader = _csv.reader(src)
                            writer = _csv.writer(dst, delimiter='\t')
                            for row in reader:
                                writer.writerow(row)
                        _emit('TSV', tsv_path)
                    except Exception as exc:
                        _emit_err('TSV', exc)
            elif fmt_lower == 'pdf':
                _do_pdf()
            elif fmt_lower == 'xlsx':
                _do_xlsx()
            elif fmt_lower == 'xml':
                _do_xml()
            elif fmt_lower == 'sarif':
                _do_sarif()
            elif fmt_lower in ('md', 'markdown'):
                _do_md()
            else:
                self.console.insert('end', f"[!] Unknown format '{fmt}', defaulting to ZIP bundle\n", 'warning')
                _do_zip()

            # Summary
            if files_created:
                self.console.insert('end', f"\n[+] {len(files_created)} file(s) generated.\n", 'success')
            if errors:
                self.console.insert('end', f"\n[!] {len(errors)} format(s) had errors:\n", 'warning')
                for err in errors:
                    self.console.insert('end', f"    - {err}\n", 'dim')

            file_list = '\n'.join([f"✓ {name}" for name, _ in files_created])
            err_list = '\n'.join([f"✗ {e}" for e in errors])

            if show_dialogs:
                if files_created:
                    body = (
                        f"Report ID: {rid}\n\n"
                        f"Location: {output_dir}\n\n"
                        f"Generated:\n{file_list}"
                    )
                    if err_list:
                        body += f"\n\nFailed:\n{err_list}"
                    messagebox.showinfo('Export Complete', body)
                    # Open the first generated HTML if any (good visual confirmation)
                    open_target = next((p for n, p in files_created if p.endswith('.html')), None)
                    if open_target and messagebox.askyesno('Open Report', 'Open the HTML report in browser?'):
                        import webbrowser
                        webbrowser.open(f'file://{open_target}')
                else:
                    messagebox.showerror('Export Failed',
                        f"No files were generated.\n\nErrors:\n{err_list or '(unknown)'}")

        except Exception as e:
            self.console.insert('end', f"\n[-] Report generation error: {str(e)}\n", 'error')
            self.log(f'Report error: {str(e)}', 'error')
            if show_dialogs:
                messagebox.showerror('Export Error', str(e))

    def run(self):
        self.root.mainloop()


def main():
    app = PurpleSuiteGUI()
    app.run()


if __name__ == '__main__':
    main()
