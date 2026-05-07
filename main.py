#!/usr/bin/env python3
"""
PURPLE SUITE - Unified System Entry Point
==========================================
Central initialization and wiring for all Purple Suite components.

This module:
1. Initializes the core StateStore and EventBus
2. Loads all modules via the auto-loader
3. Wires up the attack planner and executor
4. Connects agent tasking to the C2 transport
5. Provides unified CLI and GUI entry points

Usage:
    python main.py              # Launch GUI
    python main.py --console    # Launch console
    python main.py --headless   # Headless automation mode
"""

import sys
import os
import argparse
import logging
from typing import Optional, Dict, Any

# Ensure paths are set up
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'modules'))

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('purple_suite')


class PurpleSuiteSystem:
    """
    Unified Purple Suite System Controller.
    Manages initialization and coordination of all components.
    """

    VERSION = "5.0.0"

    def __init__(self, mode: str = "full", stealth_level: str = "normal"):
        """
        Initialize the Purple Suite system.

        Args:
            mode: Initialization mode - "full", "scanner", "exploit", "c2"
            stealth_level: Stealth profile to use
        """
        self.mode = mode
        self.stealth_level = stealth_level
        self._initialized = False

        # Core components
        self.state_store = None
        self.event_bus = None
        self.orchestrator = None
        self.module_loader = None
        self.attack_engine = None
        self.postex_engine = None
        self.tasking_manager = None
        self.transport_manager = None
        self.planner_bridge = None

        # Legacy adapters
        self.scanner = None
        self.exploit_framework = None
        self.c2_manager = None

    def initialize(self) -> bool:
        """Initialize all system components."""
        if self._initialized:
            return True

        logger.info(f"Initializing Purple Suite v{self.VERSION}")
        logger.info(f"Mode: {self.mode}, Stealth: {self.stealth_level}")

        try:
            # Step 1: Initialize core state management
            self._init_core_state()

            # Step 2: Initialize stealth engine
            self._init_stealth()

            # Step 3: Auto-load modules
            self._init_modules()

            # Step 4: Initialize attack planning and execution
            self._init_attack_system()

            # Step 5: Initialize agent and C2 system
            self._init_agent_system()

            # Step 6: Wire up event handlers
            self._wire_event_handlers()

            # Step 7: Initialize orchestrator
            self._init_orchestrator()

            # Step 8: Load legacy adapters for backward compatibility
            self._init_legacy_adapters()

            self._initialized = True
            logger.info("Purple Suite initialization complete")
            return True

        except Exception as e:
            logger.error(f"Initialization failed: {e}")
            return False

    def _init_core_state(self):
        """Initialize StateStore and EventBus."""
        logger.info("Initializing core state management...")
        try:
            from core import get_state_store, get_event_bus, reset_global_state

            # Reset to ensure clean state
            reset_global_state()

            self.state_store = get_state_store()
            self.event_bus = get_event_bus()

            logger.info("Core state management initialized")
        except ImportError as e:
            logger.warning(f"Core state modules not available: {e}")

    def _init_stealth(self):
        """Initialize stealth engine."""
        logger.info("Initializing stealth engine...")
        try:
            from core import get_stealth_engine, STEALTH_PROFILES

            if self.stealth_level in STEALTH_PROFILES:
                config = STEALTH_PROFILES[self.stealth_level]
                self.stealth_engine = get_stealth_engine(config)
                logger.info(f"Stealth engine initialized: {self.stealth_level}")
            else:
                logger.warning(f"Unknown stealth level: {self.stealth_level}")
        except ImportError as e:
            logger.warning(f"Stealth engine not available: {e}")

    def _init_modules(self):
        """Auto-load all modules."""
        logger.info("Auto-loading modules...")
        try:
            from core import get_module_loader, auto_load_modules

            self.module_loader = get_module_loader()

            # Auto-discover and load modules from the modules directory
            modules_dir = os.path.join(os.path.dirname(__file__), 'modules')
            if os.path.exists(modules_dir):
                count = auto_load_modules(modules_dir)
                logger.info(f"Loaded {count} modules from {modules_dir}")
            else:
                logger.warning(f"Modules directory not found: {modules_dir}")

        except ImportError as e:
            logger.warning(f"Module loader not available: {e}")

    def _init_attack_system(self):
        """Initialize attack planning and execution."""
        logger.info("Initializing attack system...")
        try:
            from core import (
                get_attack_engine, reset_attack_engine,
                AttackPlanner, build_attack_graph, PrivilegeGraph
            )

            reset_attack_engine()
            self.attack_engine = get_attack_engine()
            self.attack_planner = AttackPlanner()

            logger.info("Attack system initialized")
        except ImportError as e:
            logger.warning(f"Attack system not available: {e}")

    def _init_agent_system(self):
        """Initialize agent tasking and transport."""
        logger.info("Initializing agent system...")
        try:
            from core import (
                get_tasking_manager, get_payload_generator, reset_tasking,
                TransportManager, get_postex_engine, reset_postex_engine
            )

            reset_tasking()
            reset_postex_engine()

            self.tasking_manager = get_tasking_manager()
            self.payload_generator = get_payload_generator()
            self.transport_manager = TransportManager()
            self.postex_engine = get_postex_engine()

            logger.info("Agent system initialized")
        except ImportError as e:
            logger.warning(f"Agent system not available: {e}")

    def _wire_event_handlers(self):
        """Wire up event handlers for automation."""
        logger.info("Wiring event handlers...")
        if not self.event_bus:
            return

        try:
            from core import EventType

            # Session opened -> Deploy agent
            self.event_bus.subscribe(
                EventType.SESSION_OPENED,
                self._on_session_opened
            )

            # Agent registered -> Start post-ex
            self.event_bus.subscribe(
                EventType.AGENT_REGISTERED,
                self._on_agent_registered
            )

            # Scan complete -> Analyze for exploits
            self.event_bus.subscribe(
                EventType.SCAN_COMPLETED,
                self._on_scan_completed
            )

            # CVE found -> Match exploits
            self.event_bus.subscribe(
                EventType.CVE_FOUND,
                self._on_cve_found
            )

            logger.info("Event handlers wired")
        except ImportError as e:
            logger.warning(f"Could not wire event handlers: {e}")

    def _init_orchestrator(self):
        """Initialize the unified orchestrator."""
        logger.info("Initializing orchestrator...")
        try:
            from core import get_orchestrator, reset_orchestrator

            reset_orchestrator()
            self.orchestrator = get_orchestrator()

            logger.info("Orchestrator initialized")
        except ImportError as e:
            logger.warning(f"Orchestrator not available: {e}")

    def _init_legacy_adapters(self):
        """Initialize legacy module adapters for backward compatibility."""
        logger.info("Initializing legacy adapters...")
        try:
            from core import (
                DeepScannerAdapter, ExploitFrameworkAdapter,
                C2ManagerAdapter, ScanToExploitPipeline
            )

            # Create adapters that wrap legacy modules
            self.scanner_adapter = DeepScannerAdapter()
            self.exploit_adapter = ExploitFrameworkAdapter()
            self.c2_adapter = C2ManagerAdapter()
            self.pipeline = ScanToExploitPipeline()

            logger.info("Legacy adapters initialized")
        except ImportError as e:
            logger.warning(f"Legacy adapters not available: {e}")

        # Also try to load actual legacy modules
        try:
            from deep_scanner import DeepScanner, AutoPentest
            self.scanner = DeepScanner()
            self.pentest = AutoPentest
            logger.info("Legacy scanner loaded")
        except ImportError:
            pass

        try:
            from exploit_framework import ExploitFramework
            self.exploit_framework = ExploitFramework()
            logger.info("Legacy exploit framework loaded")
        except ImportError:
            pass

        try:
            from c2_manager import C2Manager
            self.c2_manager = C2Manager()
            logger.info("Legacy C2 manager loaded")
        except ImportError:
            pass

    def _on_session_opened(self, event):
        """Handle session opened event."""
        logger.info(f"Session opened event: {event.data}")
        # Planner-Agent bridge handles this automatically

    def _on_agent_registered(self, event):
        """Handle agent registered event."""
        logger.info(f"Agent registered event: {event.data}")
        # Post-ex engine handles this automatically

    def _on_scan_completed(self, event):
        """Handle scan completed event."""
        logger.info(f"Scan completed event: {event.data}")
        # Trigger attack analysis

    def _on_cve_found(self, event):
        """Handle CVE found event."""
        logger.info(f"CVE found event: {event.data}")
        # Match to available exploits

    def get_planner_bridge(self, c2_host: str = "127.0.0.1", c2_port: int = 443):
        """Get the planner-agent bridge for automated attacks."""
        try:
            from core import get_planner_agent_bridge, DeploymentConfig

            config = DeploymentConfig(
                c2_host=c2_host,
                c2_port=c2_port,
                evasion_level=self.stealth_level
            )
            self.planner_bridge = get_planner_agent_bridge(config)
            return self.planner_bridge
        except ImportError:
            return None

    def auto_attack(self, target_ip: str, target_hostname: str = "",
                   dry_run: bool = False) -> Dict[str, Any]:
        """
        Execute automated attack chain on target.

        Args:
            target_ip: Target IP address
            target_hostname: Target hostname (optional)
            dry_run: If True, don't execute exploits

        Returns:
            Attack results dictionary
        """
        try:
            from core import Host, auto_attack

            target = Host(
                ip=target_ip,
                hostname=target_hostname or target_ip
            )

            return auto_attack(
                target=target,
                c2_host="127.0.0.1",
                c2_port=443,
                dry_run=dry_run
            )
        except ImportError as e:
            return {"error": str(e)}

    def shutdown(self):
        """Shutdown the system cleanly."""
        logger.info("Shutting down Purple Suite...")

        try:
            from core import reset_global_state, reset_orchestrator, reset_attack_engine

            reset_global_state()
            reset_orchestrator()
            reset_attack_engine()
        except:
            pass

        self._initialized = False
        logger.info("Purple Suite shutdown complete")


# Global system instance
_system: Optional[PurpleSuiteSystem] = None


def get_system(mode: str = "full", stealth: str = "normal") -> PurpleSuiteSystem:
    """Get or create the global system instance."""
    global _system
    if _system is None:
        _system = PurpleSuiteSystem(mode=mode, stealth_level=stealth)
        _system.initialize()
    return _system


def reset_system():
    """Reset the global system instance."""
    global _system
    if _system:
        _system.shutdown()
    _system = None


def launch_gui(system: PurpleSuiteSystem = None):
    """Launch the GUI interface."""
    if system is None:
        system = get_system()

    try:
        from purple_suite_gui import PurpleSuiteGUI

        # Inject system into GUI
        gui = PurpleSuiteGUI()
        gui.system = system  # Attach system reference
        gui.root.mainloop()
    except ImportError as e:
        logger.error(f"Could not launch GUI: {e}")
        print("GUI not available. Use --console for command line interface.")
        sys.exit(1)


def launch_console(system: PurpleSuiteSystem = None):
    """Launch the console interface."""
    if system is None:
        system = get_system()

    try:
        from modules.purple_console import PurpleConsole

        # Create console and inject system
        console = PurpleConsole()
        console.system = system  # Attach system reference
        console.cmdloop()
    except ImportError as e:
        logger.error(f"Could not launch console: {e}")
        print(f"Console not available: {e}")
        sys.exit(1)


def run_headless(target: str, system: PurpleSuiteSystem = None, dry_run: bool = True):
    """Run in headless automation mode."""
    if system is None:
        system = get_system()

    print(f"[*] Purple Suite Headless Mode")
    print(f"[*] Target: {target}")
    print(f"[*] Dry Run: {dry_run}")

    results = system.auto_attack(target, dry_run=dry_run)

    print("\n[*] Results:")
    import json
    print(json.dumps(results, indent=2, default=str))


def print_banner():
    """Print the Purple Suite banner."""
    banner = """
    \033[95m
    ██████╗ ██╗   ██╗██████╗ ██████╗ ██╗     ███████╗    ███████╗██╗   ██╗██╗████████╗███████╗
    ██╔══██╗██║   ██║██╔══██╗██╔══██╗██║     ██╔════╝    ██╔════╝██║   ██║██║╚══██╔══╝██╔════╝
    ██████╔╝██║   ██║██████╔╝██████╔╝██║     █████╗      ███████╗██║   ██║██║   ██║   █████╗
    ██╔═══╝ ██║   ██║██╔══██╗██╔═══╝ ██║     ██╔══╝      ╚════██║██║   ██║██║   ██║   ██╔══╝
    ██║     ╚██████╔╝██║  ██║██║     ███████╗███████╗    ███████║╚██████╔╝██║   ██║   ███████╗
    ╚═╝      ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚══════╝╚══════╝    ╚══════╝ ╚═════╝ ╚═╝   ╚═╝   ╚══════╝
    \033[0m
    \033[96mUNIFIED SECURITY TESTING PLATFORM v5.0\033[0m
    \033[93mFor Authorized Penetration Testing Only\033[0m
    """
    print(banner)


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Purple Suite - Unified Security Testing Platform"
    )
    parser.add_argument(
        "--console", "-c",
        action="store_true",
        help="Launch console interface"
    )
    parser.add_argument(
        "--headless", "-H",
        action="store_true",
        help="Run in headless mode"
    )
    parser.add_argument(
        "--target", "-t",
        type=str,
        help="Target for headless mode"
    )
    parser.add_argument(
        "--dry-run", "-n",
        action="store_true",
        help="Dry run (don't execute exploits)"
    )
    parser.add_argument(
        "--stealth", "-s",
        type=str,
        default="normal",
        choices=["paranoid", "sneaky", "polite", "normal", "aggressive", "insane"],
        help="Stealth level"
    )
    parser.add_argument(
        "--mode", "-m",
        type=str,
        default="full",
        choices=["full", "scanner", "exploit", "c2"],
        help="Initialization mode"
    )
    parser.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Suppress banner"
    )

    args = parser.parse_args()

    if not args.quiet:
        print_banner()

    # Initialize system
    system = get_system(mode=args.mode, stealth=args.stealth)

    if args.headless:
        if not args.target:
            print("Error: --target required for headless mode")
            sys.exit(1)
        run_headless(args.target, system, dry_run=args.dry_run)
    elif args.console:
        launch_console(system)
    else:
        launch_gui(system)


if __name__ == "__main__":
    main()
