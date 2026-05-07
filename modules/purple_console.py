#!/usr/bin/env python3
"""
purple_console.py - Unified Purple Suite Console
All-in-one cybersecurity console combining scanning, exploitation, and C2

WARNING: This tool is for authorized security testing only.
Unauthorized access to computer systems is illegal.
"""

import sys
import os
import cmd
import readline
import time
from datetime import datetime
from typing import Dict, List, Any, Optional

# Import our modules
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Import core integration modules
CORE_AVAILABLE = False
try:
    from core import (
        # State management
        get_state_store, get_event_bus, EventType, Event,
        # Types
        Host, Service, CVE, ScanResult, Platform,
        # Attack planning
        AttackPlanner, ExploitRecommendation,
        get_exploits_for_host, quick_scan_to_exploits,
        # Attack execution
        get_attack_engine, ExploitJob,
        # Module loading
        get_module_loader, use_module, search_modules,
        # Agent system
        get_tasking_manager, get_postex_engine,
        # Automation
        get_planner_agent_bridge, auto_attack, DeploymentConfig
    )
    CORE_AVAILABLE = True
except ImportError as e:
    print(f"[!] Core modules not available: {e}")
    CORE_AVAILABLE = False

try:
    from deep_scanner import DeepScanner, AutoPentest, STEALTH_PROFILES
    SCANNER_AVAILABLE = True
except ImportError:
    SCANNER_AVAILABLE = False

try:
    from exploit_framework import ExploitFramework, ExploitConsole, EXPLOIT_DATABASE, PAYLOAD_DATABASE
    EXPLOIT_AVAILABLE = True
except ImportError:
    EXPLOIT_AVAILABLE = False

try:
    from c2_manager import C2Manager, C2Console, POST_EXPLOITATION_MODULES
    C2_AVAILABLE = True
except ImportError:
    C2_AVAILABLE = False


###############################################################################
# COLOR UTILITIES
###############################################################################

class Colors:
    """ANSI color codes"""
    PURPLE = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'

    @staticmethod
    def purple(text): return f"{Colors.PURPLE}{text}{Colors.END}"
    @staticmethod
    def blue(text): return f"{Colors.BLUE}{text}{Colors.END}"
    @staticmethod
    def cyan(text): return f"{Colors.CYAN}{text}{Colors.END}"
    @staticmethod
    def green(text): return f"{Colors.GREEN}{text}{Colors.END}"
    @staticmethod
    def yellow(text): return f"{Colors.YELLOW}{text}{Colors.END}"
    @staticmethod
    def red(text): return f"{Colors.RED}{text}{Colors.END}"
    @staticmethod
    def bold(text): return f"{Colors.BOLD}{text}{Colors.END}"


###############################################################################
# BANNER
###############################################################################

MAIN_BANNER = f"""
{Colors.PURPLE}╔═══════════════════════════════════════════════════════════════════════════════╗
║                                                                                 ║
║  {Colors.BOLD}██████╗ ██╗   ██╗██████╗ ██████╗ ██╗     ███████╗    ███████╗██╗   ██╗██╗████████╗███████╗{Colors.END}{Colors.PURPLE}  ║
║  {Colors.BOLD}██╔══██╗██║   ██║██╔══██╗██╔══██╗██║     ██╔════╝    ██╔════╝██║   ██║██║╚══██╔══╝██╔════╝{Colors.END}{Colors.PURPLE}  ║
║  {Colors.BOLD}██████╔╝██║   ██║██████╔╝██████╔╝██║     █████╗      ███████╗██║   ██║██║   ██║   █████╗{Colors.END}{Colors.PURPLE}    ║
║  {Colors.BOLD}██╔═══╝ ██║   ██║██╔══██╗██╔═══╝ ██║     ██╔══╝      ╚════██║██║   ██║██║   ██║   ██╔══╝{Colors.END}{Colors.PURPLE}    ║
║  {Colors.BOLD}██║     ╚██████╔╝██║  ██║██║     ███████╗███████╗    ███████║╚██████╔╝██║   ██║   ███████╗{Colors.END}{Colors.PURPLE}  ║
║  {Colors.BOLD}╚═╝      ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚══════╝╚══════╝    ╚══════╝ ╚═════╝ ╚═╝   ╚═╝   ╚══════╝{Colors.END}{Colors.PURPLE}  ║
║                                                                                 ║
║            {Colors.CYAN}UNIFIED CYBERSECURITY SUITE v4.0 - All-In-One Platform{Colors.END}{Colors.PURPLE}            ║
║                  {Colors.YELLOW}For Authorized Penetration Testing Only{Colors.END}{Colors.PURPLE}                    ║
╚═══════════════════════════════════════════════════════════════════════════════╝{Colors.END}
"""


###############################################################################
# UNIFIED CONSOLE
###############################################################################

class PurpleConsole(cmd.Cmd):
    """
    Unified Purple Suite Console - Red Team Attack Flow

    Streamlined workflow:
    1. RECON   - Scan & enumerate target
    2. EXPLOIT - Find and exploit vulnerabilities
    3. EXTRACT - Harvest credentials and data
    4. PERSIST - Maintain access

    All with built-in stealth/evasion capabilities
    """

    intro = MAIN_BANNER
    prompt = f"{Colors.PURPLE}purple{Colors.END} > "

    def __init__(self):
        super().__init__()

        # Initialize core components (new unified system)
        self.state_store = None
        self.event_bus = None
        self.attack_planner = None
        self.attack_engine = None
        self.module_loader = None
        self.tasking_manager = None
        self.postex_engine = None
        self.planner_bridge = None

        if CORE_AVAILABLE:
            try:
                self.state_store = get_state_store()
                self.event_bus = get_event_bus()
                self.attack_planner = AttackPlanner()
                self.attack_engine = get_attack_engine()
                self.module_loader = get_module_loader()
                self.tasking_manager = get_tasking_manager()
                self.postex_engine = get_postex_engine()

                # Subscribe to events for real-time feedback
                self._setup_event_handlers()
            except Exception as e:
                print(f"[!] Core initialization warning: {e}")

        # Initialize legacy components
        self.scanner = DeepScanner() if SCANNER_AVAILABLE else None
        self.pentest = None  # Initialized per-target
        self.exploit_framework = ExploitFramework(callback=self._log) if EXPLOIT_AVAILABLE else None
        self.exploit_console = ExploitConsole() if EXPLOIT_AVAILABLE else None
        self.c2_manager = C2Manager(callback=self._log) if C2_AVAILABLE else None
        self.c2_console = C2Console() if C2_AVAILABLE else None

        # External system reference (set by main.py)
        self.system = None

        # Current state
        self.current_module = None  # "scan", "exploit", "c2"
        self.current_target = None
        self.current_host = None  # Core Host object
        self.scan_results = {}
        self.workspace = "default"
        self.history = []
        self.attack_phase = "recon"  # recon -> exploit -> extract -> persist

        # Stealth settings - default to sneaky for evasion
        self.stealth_mode = "sneaky"
        self.threads = 10  # Lower threads = less detection
        self.timeout = 5.0  # Longer timeout = less noisy
        self.verbose = False  # Less output = less traces
        self.auto_cleanup = True  # Clean traces automatically
        self.randomize = True  # Randomize scan order

    def _setup_event_handlers(self):
        """Subscribe to core events for real-time feedback."""
        if not self.event_bus:
            return

        # Session opened
        self.event_bus.subscribe(
            EventType.SESSION_OPENED,
            lambda e: self._log(f"Session opened: {e.data.get('session_id', 'N/A')}", "success")
        )

        # Agent registered
        self.event_bus.subscribe(
            EventType.AGENT_REGISTERED,
            lambda e: self._log(f"Agent registered: {e.data.get('agent_id', 'N/A')}", "success")
        )

        # CVE found
        self.event_bus.subscribe(
            EventType.CVE_FOUND,
            lambda e: self._log(f"CVE found: {e.data.get('cve_id', 'N/A')}", "warning")
        )

        # Task completed
        self.event_bus.subscribe(
            EventType.TASK_COMPLETED,
            lambda e: self._log(f"Task completed: {e.data.get('task_id', 'N/A')}", "info")
        )

    def _log(self, message: str, level: str = "info"):
        """Unified logging"""
        prefixes = {
            "info": f"{Colors.BLUE}[*]{Colors.END}",
            "success": f"{Colors.GREEN}[+]{Colors.END}",
            "warning": f"{Colors.YELLOW}[!]{Colors.END}",
            "error": f"{Colors.RED}[-]{Colors.END}"
        }
        prefix = prefixes.get(level, "[*]")
        if self.verbose:
            print(f"{prefix} {message}")

    def _update_prompt(self):
        """Update prompt based on current state"""
        if self.current_module == "exploit" and self.exploit_framework and self.exploit_framework.current_module:
            module_name = self.exploit_framework.current_module.id.split("/")[-1]
            self.prompt = f"{Colors.PURPLE}purple{Colors.END} exploit({Colors.RED}{module_name}{Colors.END}) > "
        elif self.current_module == "c2" and self.c2_manager and self.c2_manager.current_agent:
            agent_name = self.c2_manager.current_agent.name
            self.prompt = f"{Colors.PURPLE}purple{Colors.END} c2({Colors.GREEN}{agent_name}{Colors.END}) > "
        elif self.current_target:
            self.prompt = f"{Colors.PURPLE}purple{Colors.END}({Colors.CYAN}{self.current_target}{Colors.END}) > "
        else:
            self.prompt = f"{Colors.PURPLE}purple{Colors.END} > "

    def emptyline(self):
        """Don't repeat last command on empty line"""
        pass

    def default(self, line):
        """Handle unknown commands"""
        # Try passing to current module console
        if self.current_module == "exploit" and self.exploit_console:
            output = self.exploit_console.execute_command(line)
            print(output)
            self._update_prompt()
            return

        if self.current_module == "c2" and self.c2_console:
            output = self.c2_console.execute_command(line)
            print(output)
            self._update_prompt()
            return

        print(f"{Colors.RED}Unknown command:{Colors.END} {line}")
        print("Type 'help' for available commands")

    # =========================================================================
    # HELP SYSTEM
    # =========================================================================

    def do_help(self, arg):
        """Show help menu"""
        if arg:
            # Specific command help
            cmd.Cmd.do_help(self, arg)
            return

        help_text = f"""
{Colors.BOLD}Purple Suite - Red Team Attack Flow{Colors.END}
{'=' * 60}

{Colors.RED}Quick Attack Flow (Stealth Mode: {self.stealth_mode}){Colors.END}
  attack <target>      Full automated attack chain
  pwn <target>         Quick scan + auto-exploit vulnerable services
  autoattack <target>  Fully automated via planner-agent bridge
  plan <target>        Analyze target and show attack plan
  graph                Show attack paths for current target
  modules [search]     Search/list available exploit modules

{Colors.CYAN}Phase 1: RECON{Colors.END}
  target <ip/host>     Set target
  recon                Quick stealth reconnaissance
  scan [type]          Port scan (quick/common/full)
  enum                 Deep service enumeration

{Colors.CYAN}Phase 2: EXPLOIT{Colors.END}
  vulns                List discovered vulnerabilities
  exploits             Show available exploits for target
  pwn                  Auto-exploit best vulnerability
  use <module>         Manual exploit selection
  run                  Execute selected exploit

{Colors.CYAN}Phase 3: EXTRACT (Post-Exploitation){Colors.END}
  extract              Auto-harvest credentials & data
  hashdump             Dump password hashes
  mimikatz             Run credential extraction
  loot                 Show all extracted data
  download <file>      Download file from target

{Colors.CYAN}Phase 4: PERSIST{Colors.END}
  persist              Establish persistence
  backdoor             Deploy backdoor
  pivot                Setup for lateral movement
  cleanup              Remove traces (careful!)

{Colors.CYAN}C2 & Sessions{Colors.END}
  sessions             List active sessions
  interact <id>        Interact with session
  shell <cmd>          Execute command on session

{Colors.CYAN}Stealth Settings{Colors.END}
  ghost                Maximum stealth mode (paranoid)
  quiet                Balanced stealth (sneaky)
  loud                 Fast but noisy (aggressive)
  stealth [mode]       Set stealth level

{Colors.CYAN}Utility{Colors.END}
  status               Current attack status
  options              Show all settings
  report               Generate report
  clear / exit
"""
        print(help_text)

    # =========================================================================
    # QUICK ATTACK COMMANDS
    # =========================================================================

    def do_attack(self, arg):
        """Full automated attack chain: attack <target>"""
        if arg:
            self.current_target = arg.strip()

        if not self.current_target:
            print("Usage: attack <target>")
            return

        print(f"\n{Colors.RED}{'='*60}{Colors.END}")
        print(f"{Colors.RED}    INITIATING FULL ATTACK CHAIN - STEALTH: {self.stealth_mode.upper()}{Colors.END}")
        print(f"{Colors.RED}{'='*60}{Colors.END}\n")

        # Phase 1: Recon
        print(f"{Colors.CYAN}[PHASE 1] RECONNAISSANCE{Colors.END}")
        self.do_recon("")

        # Phase 2: Exploit
        print(f"\n{Colors.CYAN}[PHASE 2] EXPLOITATION{Colors.END}")
        self.do_pwn("")

        # Phase 3: Extract
        if self._has_session():
            print(f"\n{Colors.CYAN}[PHASE 3] DATA EXTRACTION{Colors.END}")
            self.do_extract("")

            # Phase 4: Persist
            print(f"\n{Colors.CYAN}[PHASE 4] PERSISTENCE{Colors.END}")
            self.do_persist("")

        print(f"\n{Colors.GREEN}Attack chain complete. Use 'status' to view results.{Colors.END}\n")

    def do_autoattack(self, arg):
        """Automated attack using core planner-agent bridge: autoattack [target] [--dry-run]"""
        if not CORE_AVAILABLE:
            print(f"{Colors.RED}Core modules not available. Use 'attack' instead.{Colors.END}")
            return

        parts = arg.split()
        dry_run = "--dry-run" in parts or "-n" in parts
        target = None

        for p in parts:
            if not p.startswith("-"):
                target = p
                break

        if target:
            self.current_target = target
        elif not self.current_target:
            print("Usage: autoattack <target> [--dry-run]")
            return

        print(f"\n{Colors.RED}{'='*60}{Colors.END}")
        print(f"{Colors.RED}    AUTOMATED ATTACK - PLANNER-AGENT BRIDGE{Colors.END}")
        print(f"{Colors.RED}    Target: {self.current_target}{Colors.END}")
        print(f"{Colors.RED}    Dry Run: {dry_run}{Colors.END}")
        print(f"{Colors.RED}{'='*60}{Colors.END}\n")

        try:
            # Create Host object
            host = Host(ip=self.current_target, hostname=self.current_target)
            self.current_host = host

            # Execute automated attack
            result = auto_attack(
                target=host,
                c2_host="127.0.0.1",
                c2_port=443,
                dry_run=dry_run
            )

            # Display results
            print(f"\n{Colors.BOLD}Attack Results{Colors.END}")
            print("=" * 50)
            print(f"Target: {result.get('target', 'N/A')}")
            print(f"Success: {Colors.GREEN if result.get('success') else Colors.RED}{result.get('success', False)}{Colors.END}")

            if result.get('session_id'):
                print(f"Session ID: {Colors.GREEN}{result['session_id']}{Colors.END}")
            if result.get('agent_id'):
                print(f"Agent ID: {Colors.GREEN}{result['agent_id']}{Colors.END}")

            phases = result.get('phases', {})
            print(f"\n{Colors.CYAN}Phases:{Colors.END}")
            for phase_name, phase_data in phases.items():
                status = "OK" if not phase_data.get('error') else "FAILED"
                color = Colors.GREEN if status == "OK" else Colors.RED
                print(f"  {phase_name}: {color}{status}{Colors.END}")
                if phase_data.get('error'):
                    print(f"    Error: {phase_data['error']}")

        except Exception as e:
            print(f"{Colors.RED}Automated attack failed: {e}{Colors.END}")

    def do_plan(self, arg):
        """Analyze target and show attack plan: plan [target]"""
        if not CORE_AVAILABLE or not self.attack_planner:
            print(f"{Colors.RED}Attack planner not available{Colors.END}")
            return

        if arg:
            self.current_target = arg.strip()

        if not self.current_target:
            print("Usage: plan <target>")
            return

        print(f"\n{Colors.BOLD}Attack Plan for {self.current_target}{Colors.END}")
        print("=" * 50)

        # Create host and analyze
        try:
            host = Host(ip=self.current_target, hostname=self.current_target)

            # Get scan results if available
            if self.current_target in self.scan_results:
                result = self.scan_results[self.current_target]
                services = result.services if hasattr(result, 'services') else []

                # Add services to host
                for svc in services:
                    host.services.append(Service(
                        port=svc.get('port', 0),
                        protocol=svc.get('protocol', 'tcp'),
                        name=svc.get('service', 'unknown'),
                        version=svc.get('version', '')
                    ))

            # Analyze and get recommendations
            recommendations = self.attack_planner.analyze_host(host)

            if not recommendations:
                print(f"\n{Colors.YELLOW}No exploitable vulnerabilities identified.{Colors.END}")
                print("Try running a deeper scan first.")
                return

            print(f"\n{Colors.CYAN}Exploit Recommendations ({len(recommendations)}):{Colors.END}")
            for i, rec in enumerate(recommendations[:10], 1):
                risk_color = Colors.RED if rec.risk_level.value >= 4 else Colors.YELLOW
                print(f"\n  {i}. {Colors.BOLD}{rec.cve_id}{Colors.END}")
                print(f"     Exploit: {rec.exploit_module}")
                print(f"     Port: {rec.service_port or 'N/A'}")
                print(f"     Confidence: {rec.confidence:.0%}")
                print(f"     Risk: {risk_color}{rec.risk_level.name}{Colors.END}")

        except Exception as e:
            print(f"{Colors.RED}Planning failed: {e}{Colors.END}")

    def do_modules(self, arg):
        """Search and list available modules: modules [search_term]"""
        if not CORE_AVAILABLE or not self.module_loader:
            print(f"{Colors.RED}Module loader not available{Colors.END}")
            return

        if arg:
            # Search modules
            results = search_modules(arg)
            if not results:
                print(f"No modules found matching '{arg}'")
                return

            print(f"\n{Colors.BOLD}Modules matching '{arg}' ({len(results)}){Colors.END}")
            print("=" * 60)
            for mod in results[:20]:
                print(f"  {Colors.CYAN}{mod.path}{Colors.END}")
                print(f"    {mod.name} - {mod.description[:50]}...")
        else:
            # Show all categories
            registry = self.module_loader.get_registry()
            print(f"\n{Colors.BOLD}Module Categories{Colors.END}")
            print("=" * 40)
            for category in ['exploit', 'auxiliary', 'post', 'payload', 'evasion']:
                count = len(registry.find_by_category(category))
                print(f"  {category:<12} : {count} modules")
            print(f"\nUse 'modules <search>' to search for specific modules")

    def do_graph(self, arg):
        """Show attack graph for current target: graph"""
        if not CORE_AVAILABLE:
            print(f"{Colors.RED}Core modules not available{Colors.END}")
            return

        if not self.current_target:
            print("No target set. Use 'target <ip/host>' first.")
            return

        print(f"\n{Colors.BOLD}Attack Graph for {self.current_target}{Colors.END}")
        print("=" * 50)

        try:
            from core import build_attack_graph, find_best_attack_path

            # Build graph from current state
            if self.state_store:
                graph = build_attack_graph(self.state_store.hosts.values())
                paths = find_best_attack_path(graph, self.current_target)

                if paths:
                    print(f"\n{Colors.CYAN}Attack Paths Found: {len(paths)}{Colors.END}")
                    for i, path in enumerate(paths[:5], 1):
                        print(f"\n  Path {i}: (Score: {path.total_score:.2f})")
                        for node in path.nodes:
                            print(f"    -> {node.node_id} ({node.node_type.name})")
                else:
                    print(f"\n{Colors.YELLOW}No attack paths found.{Colors.END}")
            else:
                print("State store not available")

        except Exception as e:
            print(f"{Colors.RED}Graph generation failed: {e}{Colors.END}")

    def do_pwn(self, arg):
        """Quick scan and auto-exploit: pwn [target]"""
        if arg:
            self.current_target = arg.strip()

        if not self.current_target:
            if not arg:
                # Try to auto-exploit current target
                pass
            else:
                print("No target set")
                return

        self._log(f"PWN mode - scanning {self.current_target}...", "info")

        # Quick scan if no results
        if self.current_target not in self.scan_results:
            self.do_scan("quick")

        # Find vulnerabilities
        self.do_vulns("")

        # Auto-exploit
        if EXPLOIT_AVAILABLE and self.scan_results.get(self.current_target):
            result = self.scan_results[self.current_target]
            services = result.services if hasattr(result, 'services') else []

            # Try common exploit patterns
            exploited = False
            for svc in services:
                if svc['risk'] >= 7:
                    self._log(f"High-risk service found: {svc['service']} on port {svc['port']}", "warning")

                    # Try appropriate exploits
                    if svc['service'] == 'ftp':
                        self.exploit_framework.use("exploit/ftp/anonymous_access")
                        self.exploit_framework.set_option("RHOSTS", self.current_target)
                        self.exploit_framework.set_option("RPORT", svc['port'])
                        result = self.exploit_framework.exploit()
                        if result.get('success'):
                            self._log(f"Exploited FTP via anonymous access!", "success")
                            exploited = True
                            break

                    elif svc['service'] == 'smb' or svc['port'] == 445:
                        self.exploit_framework.use("exploit/windows/smb/ms17_010_eternalblue")
                        self.exploit_framework.set_option("RHOSTS", self.current_target)
                        check = self.exploit_framework.check()
                        if check.get('vulnerable'):
                            self._log(f"Target vulnerable to EternalBlue!", "success")
                            exploited = True
                            break

                    elif 'http' in svc['service']:
                        # Try common web exploits
                        for exp_id in ["exploit/multi/http/log4shell", "exploit/multi/http/apache_mod_cgi_bash_env_exec"]:
                            self.exploit_framework.use(exp_id)
                            self.exploit_framework.set_option("RHOSTS", self.current_target)
                            self.exploit_framework.set_option("RPORT", svc['port'])
                            check = self.exploit_framework.check()
                            if check.get('vulnerable'):
                                self._log(f"Vulnerable to {exp_id}!", "success")
                                exploited = True
                                break
                        if exploited:
                            break

            if not exploited:
                self._log("No auto-exploitable vulnerabilities found. Try manual exploitation.", "warning")

    def do_recon(self, arg):
        """Quick stealth reconnaissance"""
        if arg:
            self.current_target = arg.strip()

        if not self.current_target:
            print("No target set. Use 'target <ip/host>' first.")
            return

        self._log(f"Stealth recon on {self.current_target}...", "info")

        # Use current stealth settings
        self.do_scan("quick")

    def do_enum(self, arg):
        """Deep service enumeration"""
        if not self.current_target:
            print("No target set")
            return

        self._log(f"Deep enumeration on {self.current_target}...", "info")
        self.do_scan("common")

    # =========================================================================
    # VULNERABILITY COMMANDS
    # =========================================================================

    def do_vulns(self, arg):
        """List discovered vulnerabilities"""
        if not self.current_target or self.current_target not in self.scan_results:
            print("No scan results. Run 'scan' first.")
            return

        result = self.scan_results[self.current_target]

        print(f"\n{Colors.BOLD}Vulnerabilities - {self.current_target}{Colors.END}")
        print("=" * 60)

        if hasattr(result, 'vulnerabilities') and result.vulnerabilities:
            for vuln in result.vulnerabilities:
                sev = vuln.get('severity', 'UNKNOWN')
                color = Colors.RED if sev == 'CRITICAL' else Colors.YELLOW if sev == 'HIGH' else Colors.CYAN
                print(f"  {color}[{sev}]{Colors.END} {vuln.get('id', 'N/A')}")
                print(f"         {vuln.get('description', '')[:60]}")
                print(f"         Port: {vuln.get('port', 'N/A')} | Service: {vuln.get('service', 'N/A')}")
                print()
        else:
            # Check services for high-risk ones
            services = result.services if hasattr(result, 'services') else []
            high_risk = [s for s in services if s['risk'] >= 6]
            if high_risk:
                print(f"\n{Colors.YELLOW}High-Risk Services (potential vulns):{Colors.END}")
                for svc in high_risk:
                    print(f"  Port {svc['port']}: {svc['service']} - Risk {svc['risk']}/10")
                    if svc.get('cves'):
                        print(f"           CVEs: {', '.join(svc['cves'][:3])}")
            else:
                print("  No high-risk vulnerabilities discovered")

    def do_exploits(self, arg):
        """Show available exploits for target"""
        if not EXPLOIT_AVAILABLE:
            print("Exploit framework not available")
            return

        if not self.current_target or self.current_target not in self.scan_results:
            print("No scan results. Run 'scan' first.")
            return

        result = self.scan_results[self.current_target]
        services = result.services if hasattr(result, 'services') else []

        print(f"\n{Colors.BOLD}Available Exploits for {self.current_target}{Colors.END}")
        print("=" * 60)

        for svc in services:
            matches = []

            # Match service to exploits
            if svc['service'] == 'ftp':
                matches.append("exploit/ftp/anonymous_access")
            if svc['service'] == 'ssh':
                matches.append("auxiliary/scanner/ssh/ssh_login")
            if svc['service'] in ['smb', 'netbios'] or svc['port'] == 445:
                matches.extend(["exploit/windows/smb/ms17_010_eternalblue", "exploit/windows/smb/ms08_067_netapi"])
            if 'http' in svc['service']:
                matches.extend(["exploit/multi/http/log4shell", "exploit/multi/http/tomcat_mgr_upload"])
            if svc['service'] == 'mysql':
                matches.append("auxiliary/scanner/mysql/mysql_login")
            if svc['service'] == 'redis':
                matches.append("exploit/linux/redis/redis_unauth_exec")

            if matches:
                print(f"\n  {Colors.CYAN}Port {svc['port']} ({svc['service']}):{Colors.END}")
                for m in matches:
                    print(f"    - {m}")

    # =========================================================================
    # EXTRACTION COMMANDS
    # =========================================================================

    def do_extract(self, arg):
        """Auto-harvest credentials and data"""
        if not self._has_session():
            print("No active session. Exploit a target first.")
            return

        self._log("Extracting credentials and data...", "info")

        if C2_AVAILABLE and self.c2_manager.current_agent:
            # Run credential modules
            self.c2_manager.run_module(self.c2_manager.current_agent.id, "credentials/mimikatz/logonpasswords")
            self.c2_manager.run_module(self.c2_manager.current_agent.id, "credentials/mimikatz/sam")
            self._log("Credential extraction tasks queued", "success")

    def do_hashdump(self, arg):
        """Dump password hashes"""
        if not self._has_session():
            print("No active session")
            return

        if C2_AVAILABLE and self.c2_manager.current_agent:
            self.c2_manager.run_module(self.c2_manager.current_agent.id, "credentials/mimikatz/sam")
            self._log("Hash dump queued", "success")

    def do_mimikatz(self, arg):
        """Run Mimikatz credential extraction"""
        if not self._has_session():
            print("No active session")
            return

        if C2_AVAILABLE and self.c2_manager.current_agent:
            self.c2_manager.run_module(self.c2_manager.current_agent.id, "credentials/mimikatz/logonpasswords")
            self._log("Mimikatz queued", "success")

    def do_loot(self, arg):
        """Show all extracted data"""
        print(f"\n{Colors.BOLD}Loot Collected{Colors.END}")
        print("=" * 50)

        if C2_AVAILABLE:
            creds = self.c2_manager.list_credentials()
            if creds:
                print(f"\n{Colors.CYAN}Credentials ({len(creds)}):{Colors.END}")
                for c in creds:
                    print(f"  {c['domain']}\\{c['username']} : {c['password'] or c['password_hash'][:20]+'...'}")
            else:
                print("\n  No credentials captured yet")

        if EXPLOIT_AVAILABLE:
            sessions = self.exploit_framework.list_sessions()
            if sessions:
                print(f"\n{Colors.CYAN}Session Data:{Colors.END}")
                for s in sessions:
                    print(f"  Session {s['id']}: {s['target_host']}")

    def do_download(self, arg):
        """Download file from target: download <remote_path>"""
        if not arg:
            print("Usage: download <remote_path>")
            return

        if not self._has_session():
            print("No active session")
            return

        self._log(f"Download queued: {arg}", "info")

    # =========================================================================
    # PERSISTENCE COMMANDS
    # =========================================================================

    def do_persist(self, arg):
        """Establish persistence on target"""
        if not self._has_session():
            print("No active session")
            return

        self._log("Establishing persistence...", "info")

        if C2_AVAILABLE and self.c2_manager.current_agent:
            # Queue persistence modules
            self.c2_manager.run_module(self.c2_manager.current_agent.id, "persistence/elevated/registry")
            self._log("Persistence mechanism deployed", "success")

    def do_backdoor(self, arg):
        """Deploy backdoor on target"""
        if not self._has_session():
            print("No active session")
            return

        self._log("Deploying backdoor...", "info")
        # This would deploy a backdoor in a real implementation

    def do_pivot(self, arg):
        """Setup for lateral movement"""
        if not self._has_session():
            print("No active session")
            return

        self._log("Setting up pivot point...", "info")

        if C2_AVAILABLE and self.c2_manager.current_agent:
            # Network scan from compromised host
            self.c2_manager.run_module(self.c2_manager.current_agent.id, "situational_awareness/network/arpscan")
            self._log("Network scan from pivot queued", "success")

    def do_cleanup(self, arg):
        """Remove traces from target"""
        if not self._has_session():
            print("No active session")
            return

        print(f"{Colors.YELLOW}WARNING: This will remove persistence and traces.{Colors.END}")
        confirm = input("Continue? [y/N]: ")
        if confirm.lower() == 'y':
            self._log("Cleaning up traces...", "warning")
            # Cleanup would happen here

    # =========================================================================
    # STEALTH COMMANDS
    # =========================================================================

    def do_ghost(self, arg):
        """Maximum stealth mode (paranoid)"""
        self.stealth_mode = "paranoid"
        self.threads = 1
        self.timeout = 10.0
        self._log("GHOST MODE - Maximum stealth enabled", "warning")
        self._log("  - Single thread, 15-30s delays, full randomization", "info")

    def do_quiet(self, arg):
        """Balanced stealth mode (sneaky)"""
        self.stealth_mode = "sneaky"
        self.threads = 5
        self.timeout = 8.0
        self._log("QUIET MODE - Balanced stealth", "info")

    def do_loud(self, arg):
        """Fast but noisy mode (aggressive)"""
        self.stealth_mode = "aggressive"
        self.threads = 100
        self.timeout = 2.0
        print(f"{Colors.YELLOW}WARNING: Loud mode - Will likely trigger IDS/IPS{Colors.END}")
        self._log("LOUD MODE - Fast but noisy", "warning")

    def do_stealth(self, arg):
        """Set stealth level: stealth [paranoid|sneaky|polite|normal|aggressive|insane]"""
        if not arg:
            print(f"Current stealth: {Colors.CYAN}{self.stealth_mode}{Colors.END}")
            print("\nAvailable modes:")
            print("  paranoid   - Maximum stealth, extremely slow")
            print("  sneaky     - High stealth, evades most IDS")
            print("  polite     - Moderate stealth")
            print("  normal     - Standard scan")
            print("  aggressive - Fast, no stealth")
            print("  insane     - Maximum speed, triggers alarms")
            return

        if arg in STEALTH_PROFILES:
            self.stealth_mode = arg
            profile = STEALTH_PROFILES[arg]
            self.threads = profile.max_threads
            self.timeout = profile.timeout
            self._log(f"Stealth mode: {arg} - {profile.description}", "success")
        else:
            print(f"Unknown mode: {arg}")

    # =========================================================================
    # STATUS & UTILITY
    # =========================================================================

    def do_status(self, arg):
        """Current attack status"""
        print(f"\n{Colors.BOLD}Attack Status{Colors.END}")
        print("=" * 50)

        print(f"\n{Colors.CYAN}Target:{Colors.END} {self.current_target or 'Not set'}")
        print(f"{Colors.CYAN}Phase:{Colors.END}  {self.attack_phase.upper()}")
        print(f"{Colors.CYAN}Stealth:{Colors.END} {self.stealth_mode}")

        if self.current_target and self.current_target in self.scan_results:
            result = self.scan_results[self.current_target]
            services = result.services if hasattr(result, 'services') else []
            print(f"\n{Colors.CYAN}Scan Results:{Colors.END}")
            print(f"  Open Ports: {len(services)}")
            high_risk = len([s for s in services if s['risk'] >= 7])
            print(f"  High Risk:  {high_risk}")

        if EXPLOIT_AVAILABLE:
            sessions = self.exploit_framework.list_sessions()
            print(f"\n{Colors.CYAN}Sessions:{Colors.END} {len(sessions)}")

        if C2_AVAILABLE:
            agents = [a for a in self.c2_manager.list_agents() if a['status'] == 'active']
            creds = self.c2_manager.list_credentials()
            print(f"{Colors.CYAN}Agents:{Colors.END}   {len(agents)}")
            print(f"{Colors.CYAN}Creds:{Colors.END}    {len(creds)}")

        print()

    def _has_session(self) -> bool:
        """Check if we have an active session"""
        if EXPLOIT_AVAILABLE and self.exploit_framework.list_sessions():
            return True
        if C2_AVAILABLE and self.c2_manager.current_agent:
            return True
        return False

    # =========================================================================
    # CORE COMMANDS
    # =========================================================================

    def do_banner(self, arg):
        """Display the banner"""
        print(MAIN_BANNER)

    def do_clear(self, arg):
        """Clear the screen"""
        os.system('cls' if os.name == 'nt' else 'clear')

    def do_exit(self, arg):
        """Exit the console"""
        print(f"\n{Colors.PURPLE}Goodbye!{Colors.END}\n")
        return True

    def do_quit(self, arg):
        """Exit the console"""
        return self.do_exit(arg)

    def do_target(self, arg):
        """Set target for operations: target <ip/hostname>"""
        if not arg:
            if self.current_target:
                print(f"Current target: {Colors.CYAN}{self.current_target}{Colors.END}")
            else:
                print("Usage: target <ip/hostname>")
            return

        self.current_target = arg.strip()
        self._log(f"Target set: {self.current_target}", "success")

        # Also set in exploit framework if available
        if self.exploit_framework:
            self.exploit_framework.global_options["RHOSTS"] = self.current_target

        self._update_prompt()

    def do_set(self, arg):
        """Set an option: set <option> <value>"""
        parts = arg.split()
        if len(parts) < 2:
            print("Usage: set <option> <value>")
            print("Options: stealth, threads, timeout, verbose, lhost, lport")
            return

        option = parts[0].lower()
        value = " ".join(parts[1:])

        if option == "stealth":
            if value in STEALTH_PROFILES:
                self.stealth_mode = value
                self._log(f"Stealth mode set to: {value}", "success")
            else:
                print(f"Invalid stealth mode. Options: {', '.join(STEALTH_PROFILES.keys())}")

        elif option == "threads":
            try:
                self.threads = int(value)
                self._log(f"Threads set to: {self.threads}", "success")
            except ValueError:
                print("Threads must be a number")

        elif option == "timeout":
            try:
                self.timeout = float(value)
                self._log(f"Timeout set to: {self.timeout}", "success")
            except ValueError:
                print("Timeout must be a number")

        elif option == "verbose":
            self.verbose = value.lower() in ["true", "1", "yes", "on"]
            self._log(f"Verbose set to: {self.verbose}", "success")

        elif option in ["lhost", "lport", "rhosts", "rport"]:
            if self.exploit_framework:
                self.exploit_framework.global_options[option.upper()] = value
                self._log(f"{option.upper()} set to: {value}", "success")
        else:
            print(f"Unknown option: {option}")

    def do_options(self, arg):
        """Show current options"""
        print(f"""
{Colors.BOLD}Current Options{Colors.END}
{'=' * 40}

  Target:     {self.current_target or 'Not set'}
  Stealth:    {self.stealth_mode}
  Threads:    {self.threads}
  Timeout:    {self.timeout}s
  Verbose:    {self.verbose}
  Workspace:  {self.workspace}
""")

        if self.exploit_framework:
            print(f"  LHOST:      {self.exploit_framework.global_options.get('LHOST', 'auto')}")
            print(f"  LPORT:      {self.exploit_framework.global_options.get('LPORT', 4444)}")

    def do_workspace(self, arg):
        """Switch workspace: workspace <name>"""
        if not arg:
            print(f"Current workspace: {self.workspace}")
            return

        self.workspace = arg.strip()
        self._log(f"Workspace switched to: {self.workspace}", "success")

    # =========================================================================
    # SCANNING COMMANDS
    # =========================================================================

    def do_scan(self, arg):
        """Run port scan: scan [quick|common|full|all]"""
        if not SCANNER_AVAILABLE:
            print(f"{Colors.RED}Scanner module not available{Colors.END}")
            return

        if not self.current_target:
            print("No target set. Use 'target <ip/host>' first.")
            return

        scan_type = arg.strip() if arg else "common"
        if scan_type not in ["quick", "common", "full", "all"]:
            scan_type = "common"

        self._log(f"Scanning {self.current_target} ({scan_type} scan)...", "info")

        try:
            scanner = DeepScanner(
                timeout=self.timeout,
                threads=self.threads,
                stealth=self.stealth_mode
            )

            result = scanner.deep_scan(self.current_target, scan_type)
            self.scan_results[self.current_target] = result

            print(f"\n{Colors.BOLD}Scan Results: {self.current_target}{Colors.END}")
            print("=" * 50)
            print(f"Open Ports: {len(result.services)}")
            print(f"OS Detected: {result.os_fingerprint.get('os', 'Unknown')}")
            print(f"Scan Time: {result.scan_time:.2f}s")
            print()

            for svc in result.services:
                risk_color = Colors.RED if svc['risk'] >= 8 else Colors.YELLOW if svc['risk'] >= 5 else Colors.GREEN
                print(f"  {svc['port']}/tcp - {svc['service']:<15} {svc.get('version', ''):<20} {risk_color}Risk: {svc['risk']}/10{Colors.END}")
                if svc.get('cves'):
                    print(f"           CVEs: {', '.join(svc['cves'][:3])}")

            print()

        except Exception as e:
            self._log(f"Scan failed: {str(e)}", "error")

    def do_pentest(self, arg):
        """Run full automated penetration test"""
        if not SCANNER_AVAILABLE:
            print(f"{Colors.RED}Scanner module not available{Colors.END}")
            return

        if not self.current_target:
            print("No target set. Use 'target <ip/host>' first.")
            return

        self._log(f"Starting automated pentest against {self.current_target}...", "info")

        def progress_callback(phase, message, percent):
            bar_width = 30
            filled = int(bar_width * percent / 100)
            bar = "█" * filled + "░" * (bar_width - filled)
            print(f"\r  [{bar}] {percent:3d}% - {phase}: {message:<50}", end="", flush=True)
            if percent == 100:
                print()

        try:
            pentest = AutoPentest(callback=progress_callback, stealth=self.stealth_mode)
            result = pentest.run(self.current_target, aggressive=True)

            self.scan_results[self.current_target] = result

            print(f"\n{Colors.BOLD}Pentest Complete{Colors.END}")
            print("=" * 50)
            print(result.executive_summary)
            print(f"\n{Colors.BOLD}Risk Score: {result.risk_score}/100{Colors.END}")
            print(f"Vulnerabilities: {len(result.vulnerabilities)}")
            print(f"Successful Exploits: {len(result.exploits_attempted)}")

            # Save report
            report_file = f"pentest_{self.current_target.replace('.', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
            html = pentest.generate_html_report(result)
            with open(report_file, 'w', encoding='utf-8') as f:
                f.write(html)
            self._log(f"Report saved: {report_file}", "success")

        except Exception as e:
            self._log(f"Pentest failed: {str(e)}", "error")

    def do_report(self, arg):
        """Generate report from last scan: report [filename]"""
        if not self.current_target or self.current_target not in self.scan_results:
            print("No scan results available. Run 'scan' or 'pentest' first.")
            return

        filename = arg.strip() if arg else f"report_{self.current_target.replace('.', '_')}.html"

        try:
            result = self.scan_results[self.current_target]
            if hasattr(result, 'phases'):
                # Full pentest result
                pentest = AutoPentest(stealth=self.stealth_mode)
                html = pentest.generate_html_report(result)
            else:
                # Simple scan result
                html = self._generate_simple_report(result)

            with open(filename, 'w', encoding='utf-8') as f:
                f.write(html)

            self._log(f"Report saved: {filename}", "success")

        except Exception as e:
            self._log(f"Report generation failed: {str(e)}", "error")

    def _generate_simple_report(self, result) -> str:
        """Generate simple HTML report from scan result"""
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Scan Report - {self.current_target}</title>
    <style>
        body {{ font-family: 'Segoe UI', sans-serif; background: #1a1a2e; color: #eee; padding: 40px; }}
        .container {{ max-width: 1000px; margin: 0 auto; }}
        h1 {{ color: #9b59b6; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #333; }}
        th {{ background: #16213e; color: #9b59b6; }}
        .high {{ color: #e74c3c; }}
        .medium {{ color: #f1c40f; }}
        .low {{ color: #2ecc71; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Scan Report: {self.current_target}</h1>
        <p>Scan Time: {result.scan_time:.2f}s</p>
        <p>OS: {result.os_fingerprint.get('os', 'Unknown')}</p>

        <h2>Open Ports ({len(result.services)})</h2>
        <table>
            <tr><th>Port</th><th>Service</th><th>Version</th><th>Risk</th></tr>
"""
        for svc in result.services:
            risk_class = 'high' if svc['risk'] >= 7 else 'medium' if svc['risk'] >= 4 else 'low'
            html += f"<tr><td>{svc['port']}</td><td>{svc['service']}</td><td>{svc.get('version', 'N/A')}</td><td class='{risk_class}'>{svc['risk']}/10</td></tr>\n"

        html += """
        </table>
    </div>
</body>
</html>"""
        return html

    # =========================================================================
    # EXPLOIT FRAMEWORK COMMANDS
    # =========================================================================

    def do_exploit(self, arg):
        """Enter exploit framework mode"""
        if not EXPLOIT_AVAILABLE:
            print(f"{Colors.RED}Exploit framework not available{Colors.END}")
            return

        self.current_module = "exploit"
        print(f"\n{Colors.YELLOW}Entered exploit framework mode{Colors.END}")
        print("Type 'help' for exploit commands, 'back' to return\n")
        self._update_prompt()

    def do_search(self, arg):
        """Search for exploits: search <query>"""
        if not EXPLOIT_AVAILABLE:
            print(f"{Colors.RED}Exploit framework not available{Colors.END}")
            return

        if not arg:
            print("Usage: search <query>")
            return

        results = self.exploit_framework.search(arg)

        if not results:
            print(f"No modules found matching '{arg}'")
            return

        print(f"\n{Colors.BOLD}Matching Modules ({len(results)}){Colors.END}")
        print("=" * 60)

        for module in results:
            print(f"\n  {Colors.CYAN}{module.id}{Colors.END}")
            print(f"    Name: {module.name}")
            print(f"    Platform: {module.platform} | Reliability: {module.reliability}")
            if module.cve:
                print(f"    CVE: {', '.join(module.cve[:3])}")

    def do_use(self, arg):
        """Select an exploit module: use <module_id>"""
        if not EXPLOIT_AVAILABLE:
            print(f"{Colors.RED}Exploit framework not available{Colors.END}")
            return

        if not arg:
            print("Usage: use <module_id>")
            return

        if self.exploit_framework.use(arg):
            self.current_module = "exploit"
            if self.current_target:
                self.exploit_framework.set_option("RHOSTS", self.current_target)
            self._update_prompt()

    def do_check(self, arg):
        """Check if target is vulnerable"""
        if not EXPLOIT_AVAILABLE:
            print(f"{Colors.RED}Exploit framework not available{Colors.END}")
            return

        target = arg or self.current_target
        if not target:
            print("No target set. Use 'target <ip/host>' or provide target as argument.")
            return

        result = self.exploit_framework.check(target)

        if result.get("vulnerable"):
            print(f"\n{Colors.GREEN}[+] {target} - VULNERABLE{Colors.END}")
        elif result.get("vulnerable") is False:
            print(f"\n{Colors.RED}[-] {target} - Not vulnerable{Colors.END}")
        else:
            print(f"\n{Colors.YELLOW}[?] {target} - Status unknown{Colors.END}")

        print(f"    {result.get('message', '')}\n")

    def do_run(self, arg):
        """Run the selected exploit"""
        if not EXPLOIT_AVAILABLE:
            print(f"{Colors.RED}Exploit framework not available{Colors.END}")
            return

        target = arg or self.current_target
        result = self.exploit_framework.exploit(target)

        if result.get("success"):
            print(f"\n{Colors.GREEN}[+] Exploit successful!{Colors.END}")
            if result.get("session_id"):
                print(f"    Session: {result['session_id']}")
        else:
            print(f"\n{Colors.YELLOW}[*] {result.get('message', 'Exploit completed')}{Colors.END}")

    def do_back(self, arg):
        """Return from current module"""
        if self.current_module == "exploit" and self.exploit_framework:
            self.exploit_framework.current_module = None
        elif self.current_module == "c2" and self.c2_manager:
            self.c2_manager.current_agent = None

        self.current_module = None
        self._update_prompt()
        print("Returned to main menu")

    # =========================================================================
    # C2 COMMANDS
    # =========================================================================

    def do_c2(self, arg):
        """Enter C2/agent management mode"""
        if not C2_AVAILABLE:
            print(f"{Colors.RED}C2 module not available{Colors.END}")
            return

        self.current_module = "c2"
        print(f"\n{Colors.YELLOW}Entered C2 management mode{Colors.END}")
        print("Type 'help' for C2 commands, 'back' to return\n")
        self._update_prompt()

    def do_listeners(self, arg):
        """Manage C2 listeners"""
        if not C2_AVAILABLE:
            print(f"{Colors.RED}C2 module not available{Colors.END}")
            return

        listeners = self.c2_manager.list_listeners()

        if not listeners:
            print("No listeners configured. Use 'c2' mode to create listeners.")
            return

        print(f"\n{Colors.BOLD}Listeners{Colors.END}")
        print("=" * 60)
        print(f"  {'ID':<10} {'Name':<15} {'Type':<8} {'Host:Port':<25} Status")
        print("  " + "-" * 58)

        for l in listeners:
            status_color = Colors.GREEN if l['status'] == 'running' else Colors.RED
            print(f"  {l['id']:<10} {l['name']:<15} {l['listener_type']:<8} {l['host']}:{l['port']:<15} {status_color}{l['status']}{Colors.END}")

    def do_agents(self, arg):
        """List connected agents"""
        if not C2_AVAILABLE:
            print(f"{Colors.RED}C2 module not available{Colors.END}")
            return

        agents = self.c2_manager.list_agents()

        if not agents:
            print("No agents connected")
            return

        print(f"\n{Colors.BOLD}Agents{Colors.END}")
        print("=" * 70)
        print(f"  {'ID':<10} {'Name':<15} {'User@Host':<30} Status")
        print("  " + "-" * 68)

        for a in agents:
            user_host = f"{a['username']}@{a['hostname']}"
            status_color = Colors.GREEN if a['status'] == 'active' else Colors.RED
            integrity = f" {Colors.YELLOW}*{Colors.END}" if a['high_integrity'] else ""
            print(f"  {a['id']:<10} {a['name']:<15} {user_host:<30} {status_color}{a['status']}{Colors.END}{integrity}")

    def do_sessions(self, arg):
        """List active sessions"""
        if EXPLOIT_AVAILABLE:
            sessions = self.exploit_framework.list_sessions()
            if sessions:
                print(f"\n{Colors.BOLD}Exploit Sessions{Colors.END}")
                for s in sessions:
                    print(f"  {s['id']}: {s['target_host']}:{s['target_port']} ({s['session_type']})")

        if C2_AVAILABLE:
            agents = self.c2_manager.list_agents()
            active = [a for a in agents if a['status'] == 'active']
            if active:
                print(f"\n{Colors.BOLD}C2 Agents{Colors.END}")
                for a in active:
                    print(f"  {a['id']}: {a['username']}@{a['hostname']} ({a['language']})")

        if not (EXPLOIT_AVAILABLE or C2_AVAILABLE):
            print("No session/agent modules available")

    # =========================================================================
    # POST-EXPLOITATION
    # =========================================================================

    def do_modules(self, arg):
        """List post-exploitation modules: modules [category]"""
        if not C2_AVAILABLE:
            print(f"{Colors.RED}C2 module not available{Colors.END}")
            return

        category = arg.strip() if arg else None
        modules = self.c2_manager.list_modules(category)

        print(f"\n{Colors.BOLD}Post-Exploitation Modules ({len(modules)}){Colors.END}")
        print("=" * 60)

        current_cat = ""
        for m in sorted(modules, key=lambda x: x['id']):
            cat = "/".join(m['id'].split("/")[:2])
            if cat != current_cat:
                current_cat = cat
                print(f"\n{Colors.CYAN}{cat}{Colors.END}")

            print(f"  {m['id'].split('/')[-1]:<30} {m['description']}")

    def do_usemodule(self, arg):
        """Run a post-exploitation module: usemodule <module_id>"""
        if not C2_AVAILABLE:
            print(f"{Colors.RED}C2 module not available{Colors.END}")
            return

        if not arg:
            print("Usage: usemodule <module_id>")
            return

        if not self.c2_manager.current_agent:
            print("No agent selected. Use 'c2' mode and 'interact <agent_id>' first.")
            return

        task_id = self.c2_manager.run_module(self.c2_manager.current_agent.id, arg)
        if task_id:
            print(f"Module task queued: {task_id}")

    def do_creds(self, arg):
        """List captured credentials"""
        if not C2_AVAILABLE:
            print(f"{Colors.RED}C2 module not available{Colors.END}")
            return

        creds = self.c2_manager.list_credentials()

        if not creds:
            print("No credentials captured")
            return

        print(f"\n{Colors.BOLD}Captured Credentials{Colors.END}")
        print("=" * 70)
        _hdr = "Domain\\User"
        print(f"  {_hdr:<30} {'Type':<12} {'Host':<20}")
        print("  " + "-" * 68)

        for c in creds:
            user = f"{c['domain']}\\{c['username']}" if c['domain'] else c['username']
            print(f"  {user:<30} {c['credential_type']:<12} {c['host']:<20}")

    # =========================================================================
    # STATISTICS
    # =========================================================================

    def do_stats(self, arg):
        """Show suite statistics"""
        print(f"\n{Colors.BOLD}Purple Suite Statistics{Colors.END}")
        print("=" * 50)

        print(f"\n{Colors.CYAN}Modules Available:{Colors.END}")
        print(f"  Scanner:    {'Available' if SCANNER_AVAILABLE else 'Not Available'}")
        print(f"  Exploits:   {'Available' if EXPLOIT_AVAILABLE else 'Not Available'}")
        print(f"  C2:         {'Available' if C2_AVAILABLE else 'Not Available'}")

        if SCANNER_AVAILABLE:
            print(f"\n{Colors.CYAN}Scanner:{Colors.END}")
            print(f"  Stealth Profiles: {len(STEALTH_PROFILES)}")
            print(f"  Scans Completed:  {len(self.scan_results)}")

        if EXPLOIT_AVAILABLE:
            stats = self.exploit_framework.get_stats()
            print(f"\n{Colors.CYAN}Exploit Framework:{Colors.END}")
            print(f"  Total Modules:    {stats['total_modules']}")
            print(f"  Payloads:         {stats['payloads']}")
            print(f"  Active Sessions:  {stats['active_sessions']}")

        if C2_AVAILABLE:
            stats = self.c2_manager.get_stats()
            print(f"\n{Colors.CYAN}C2 Manager:{Colors.END}")
            print(f"  Listeners:        {stats['active_listeners']}/{stats['total_listeners']}")
            print(f"  Agents:           {stats['active_agents']}/{stats['total_agents']}")
            print(f"  Credentials:      {stats['total_credentials']}")
            print(f"  Post Modules:     {stats['available_modules']}")

        print()

    def do_export(self, arg):
        """Export all data: export [filename]"""
        filename = arg.strip() if arg else f"purple_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        data = {
            "timestamp": datetime.now().isoformat(),
            "workspace": self.workspace,
            "target": self.current_target,
            "settings": {
                "stealth": self.stealth_mode,
                "threads": self.threads,
                "timeout": self.timeout
            },
            "scan_results": {},
            "exploit_data": {},
            "c2_data": {}
        }

        # Add scan results
        for target, result in self.scan_results.items():
            if hasattr(result, 'services'):
                data["scan_results"][target] = {
                    "services": result.services,
                    "os": result.os_fingerprint,
                    "scan_time": result.scan_time
                }

        # Add exploit data
        if EXPLOIT_AVAILABLE:
            data["exploit_data"] = {
                "sessions": self.exploit_framework.list_sessions(),
                "listeners": self.exploit_framework.list_listeners()
            }

        # Add C2 data
        if C2_AVAILABLE:
            data["c2_data"] = {
                "listeners": self.c2_manager.list_listeners(),
                "agents": self.c2_manager.list_agents(),
                "credentials": self.c2_manager.list_credentials()
            }

        import json
        with open(filename, 'w') as f:
            json.dump(data, f, indent=2, default=str)

        self._log(f"Data exported to {filename}", "success")


###############################################################################
# MAIN
###############################################################################

def main():
    """Main entry point"""
    console = PurpleConsole()

    try:
        console.cmdloop()
    except KeyboardInterrupt:
        print(f"\n{Colors.PURPLE}Goodbye!{Colors.END}\n")


if __name__ == "__main__":
    main()
