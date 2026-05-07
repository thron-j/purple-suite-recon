#!/usr/bin/env python3
"""
PURPLE SUITE - Quick Start Integration Example
===============================================
Demonstrates the full attack pipeline using the unified core system.

This script shows how all components connect:
1. StateStore & EventBus for global state
2. Module auto-loading
3. Attack planning and execution
4. Agent deployment and tasking
5. Post-exploitation automation

Usage:
    python quickstart.py <target_ip> [--dry-run]
"""

import sys
import os
import argparse
from datetime import datetime

# Add paths
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'modules'))


def print_banner():
    """Print Purple Suite banner."""
    print("\033[95m")
    print("="*70)
    print("  PURPLE SUITE - Quick Start Integration Demo")
    print("  Unified Security Testing Platform v5.0")
    print("="*70)
    print("\033[0m")


def print_section(title):
    """Print section header."""
    print(f"\n\033[96m{'='*60}\033[0m")
    print(f"\033[96m  {title}\033[0m")
    print(f"\033[96m{'='*60}\033[0m\n")


def main():
    parser = argparse.ArgumentParser(description="Purple Suite Quick Start")
    parser.add_argument("target", help="Target IP address")
    parser.add_argument("--dry-run", "-n", action="store_true", help="Don't execute exploits")
    args = parser.parse_args()

    print_banner()
    print(f"Target: {args.target}")
    print(f"Dry Run: {args.dry_run}")
    print(f"Time: {datetime.now().isoformat()}")

    # Step 1: Initialize Core System
    print_section("STEP 1: Initializing Core System")
    try:
        from core import (
            get_state_store, get_event_bus, EventType, Event,
            Host, Service, Platform,
            AttackPlanner, get_attack_engine,
            get_module_loader, auto_load_modules,
            get_planner_agent_bridge, auto_attack, DeploymentConfig,
            STEALTH_PROFILES
        )
        print("[+] Core modules imported successfully")

        state_store = get_state_store()
        event_bus = get_event_bus()
        print("[+] StateStore and EventBus initialized")

        # Subscribe to events for demo
        event_bus.subscribe(EventType.SCAN_COMPLETED, lambda e: print(f"    [EVENT] Scan completed: {e.data}"))
        event_bus.subscribe(EventType.CVE_FOUND, lambda e: print(f"    [EVENT] CVE found: {e.data.get('cve_id')}"))
        event_bus.subscribe(EventType.SESSION_OPENED, lambda e: print(f"    [EVENT] Session opened: {e.data.get('session_id')}"))
        print("[+] Event handlers registered")

    except ImportError as e:
        print(f"[-] Core import failed: {e}")
        print("    Make sure you're running from the purple_surface_attack_scan directory")
        sys.exit(1)

    # Step 2: Load Modules
    print_section("STEP 2: Loading Modules")
    try:
        module_loader = get_module_loader()
        modules_dir = os.path.join(os.path.dirname(__file__), 'modules')

        if os.path.exists(modules_dir):
            count = auto_load_modules(modules_dir)
            print(f"[+] Auto-loaded {count} modules from {modules_dir}")
        else:
            print(f"[!] Modules directory not found: {modules_dir}")

        registry = module_loader.get_registry()
        print(f"[+] Module registry contains {len(registry.list_all())} modules")

    except Exception as e:
        print(f"[-] Module loading warning: {e}")

    # Step 3: Create Target Host
    print_section("STEP 3: Creating Target Host Object")
    target_host = Host(
        ip=args.target,
        hostname=args.target,
        platform=Platform.UNKNOWN
    )
    print(f"[+] Host object created: {target_host.ip}")

    # Add to state store
    state_store.add_host(target_host)
    print(f"[+] Host added to StateStore")

    # Step 4: Attack Planning
    print_section("STEP 4: Attack Planning")
    try:
        planner = AttackPlanner()
        print("[+] AttackPlanner initialized")

        # In a real scenario, we'd have scan results with services
        # For demo, add some example services
        target_host.services = [
            Service(port=445, name="smb", protocol="tcp", version="Microsoft Windows SMB"),
            Service(port=22, name="ssh", protocol="tcp", version="OpenSSH 7.9"),
            Service(port=80, name="http", protocol="tcp", version="Apache 2.4"),
        ]
        print(f"[+] Added {len(target_host.services)} example services for demo")

        recommendations = planner.analyze_host(target_host)
        print(f"\n[+] Attack Planner found {len(recommendations)} recommendations:")

        for i, rec in enumerate(recommendations[:5], 1):
            print(f"    {i}. {rec.cve_id}")
            print(f"       Exploit: {rec.exploit_module}")
            print(f"       Port: {rec.service_port}")
            print(f"       Confidence: {rec.confidence:.0%}")
            print()

    except Exception as e:
        print(f"[-] Planning error: {e}")

    # Step 5: Attack Execution
    print_section("STEP 5: Attack Execution")
    try:
        attack_engine = get_attack_engine()
        print("[+] AttackExecutionEngine initialized")

        if recommendations:
            best = recommendations[0]
            print(f"[+] Best recommendation: {best.cve_id} via {best.exploit_module}")

            # Create job
            job = attack_engine.create_job_from_recommendation(
                best,
                args.target,
                best.service_port or 445
            )

            if job:
                print(f"[+] Created ExploitJob: {job.job_id}")
                print(f"    Exploit: {job.exploit_path}")
                print(f"    Target: {job.target_host}:{job.target_port}")

                if args.dry_run:
                    print("\n[!] DRY RUN - Not executing exploit")
                else:
                    print("\n[*] Executing exploit...")
                    result = attack_engine.execute_now(job)
                    print(f"[+] Result: {'SUCCESS' if result.success else 'FAILED'}")
                    if result.session_id:
                        print(f"    Session: {result.session_id}")
            else:
                print("[-] Could not create exploit job")
        else:
            print("[!] No recommendations to execute")

    except Exception as e:
        print(f"[-] Execution error: {e}")

    # Step 6: Planner-Agent Bridge (Automated Pipeline)
    print_section("STEP 6: Planner-Agent Bridge (Full Automation)")
    try:
        config = DeploymentConfig(
            c2_host="127.0.0.1",
            c2_port=443,
            evasion_level="medium",
            auto_persist=False
        )
        print(f"[+] DeploymentConfig created:")
        print(f"    C2: {config.c2_host}:{config.c2_port}")
        print(f"    Evasion: {config.evasion_level}")

        bridge = get_planner_agent_bridge(config)
        print("[+] PlannerAgentBridge initialized")

        print("\n[*] Running auto_attack()...")
        result = auto_attack(
            target=target_host,
            c2_host=config.c2_host,
            c2_port=config.c2_port,
            dry_run=args.dry_run
        )

        print(f"\n[+] Attack Result:")
        print(f"    Success: {result.get('success', False)}")
        print(f"    Target: {result.get('target')}")

        if result.get('session_id'):
            print(f"    Session: {result['session_id']}")
        if result.get('agent_id'):
            print(f"    Agent: {result['agent_id']}")

        print("\n[+] Phases:")
        for phase, data in result.get('phases', {}).items():
            status = "FAILED" if data.get('error') else "OK"
            color = "\033[91m" if data.get('error') else "\033[92m"
            print(f"    {phase}: {color}{status}\033[0m")

    except Exception as e:
        print(f"[-] Bridge error: {e}")

    # Summary
    print_section("SUMMARY")
    print("[+] Integration Flow Completed")
    print()
    print("    The Purple Suite core provides:")
    print()
    print("    1. StateStore     - Global state management")
    print("    2. EventBus       - Pub/sub event system")
    print("    3. ModuleLoader   - Plugin auto-discovery")
    print("    4. AttackPlanner  - CVE-to-exploit matching")
    print("    5. AttackGraph    - Multi-hop path computation")
    print("    6. AttackEngine   - Exploit job scheduling")
    print("    7. PrivilegeGraph - Credential reuse modeling")
    print("    8. AgentTasking   - Agent-C2 binding")
    print("    9. Transport      - HTTP/DNS/TCP transport")
    print("   10. PostExEngine   - Automated post-exploitation")
    print("   11. PlannerBridge  - Full automation pipeline")
    print()
    print("    Launch methods:")
    print("      python main.py              # GUI")
    print("      python main.py --console    # Console")
    print("      python main.py --headless   # Automation")
    print()


if __name__ == "__main__":
    main()
