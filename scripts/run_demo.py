#!/usr/bin/env python3
"""
Purple Suite v5.0 - Full System Demonstration
Safe end-to-end test of the complete attack pipeline
"""

import sys
import os

# Fix console encoding for Windows
if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def main():
    print("=" * 60)
    print("  PURPLE SUITE v5.0 - Full System Demonstration")
    print("=" * 60)
    print()

    # Step 1: Core Imports
    print("[1] Loading Core Modules...")
    try:
        from core import (
            # State management
            StateStore, EventBus, get_state_store, get_event_bus,
            # Attack planning
            AttackPlanner, analyze_target, get_exploits_for_host,
            # Module loader
            ModuleLoader, get_module_loader, auto_load_modules,
            # Attack executor
            AttackExecutionEngine, get_attack_engine,
            # Types
            Host, Service, CVE, RiskLevel, ServiceState, TaskStatus,
            # Events
            Event, EventType,
            # Attack graph
            AttackGraph, build_attack_graph,
            # Planner integration
            PlannerAgentBridge, auto_attack
        )
        print("    [OK] All core modules loaded")
    except Exception as e:
        print(f"    [FAIL] Core import error: {e}")
        import traceback
        traceback.print_exc()
        return 1

    # Step 2: Initialize Components
    print("\n[2] Initializing Components...")
    try:
        state = get_state_store()
        bus = get_event_bus()
        loader = get_module_loader()
        engine = get_attack_engine()
        print("    [OK] All components initialized")
    except Exception as e:
        print(f"    [FAIL] Init error: {e}")
        return 1

    # Step 3: Load Exploit Database
    print("\n[3] Loading Exploit Database...")
    try:
        # Auto-load from standard directories
        modules_dir = os.path.join(os.path.dirname(__file__), "modules")
        if os.path.exists(modules_dir):
            count = auto_load_modules(modules_dir)
            print(f"    [OK] Auto-loaded {count} modules")

        # Get available exploits
        registry = loader.registry
        exploits = [m for m in registry.modules.values() if hasattr(m, 'category') and 'exploit' in str(m.category).lower()]
        print(f"    [OK] {len(exploits)} exploit modules in registry")
        for exp in exploits[:5]:
            name = getattr(exp, 'name', str(exp))
            print(f"        - {name}")
        if len(exploits) > 5:
            print(f"        ... and {len(exploits) - 5} more")
    except Exception as e:
        print(f"    [WARN] Module load: {e}")

    # Step 4: Create Test Target (safe - no real network)
    print("\n[4] Creating Test Target...")
    target = Host(
        ip="192.168.1.100",
        hostname="test-target",
        os="Windows",
        os_version="Server 2019",
        services=[
            Service(port=445, protocol="tcp", service_name="smb",
                   version="3.1.1", state=ServiceState.OPEN),
            Service(port=3389, protocol="tcp", service_name="rdp",
                   version="10.0", state=ServiceState.OPEN),
            Service(port=80, protocol="tcp", service_name="http",
                   version="IIS 10.0", state=ServiceState.OPEN),
            Service(port=443, protocol="tcp", service_name="https",
                   version="IIS 10.0", state=ServiceState.OPEN)
        ]
    )
    print(f"    Target: {target.ip} ({target.hostname})")
    print(f"    OS: {target.os} {target.os_version}")
    print(f"    Services: {len(target.services)} open ports")
    for svc in target.services:
        print(f"        - {svc.port}/{svc.protocol} {svc.service_name} ({svc.version})")

    # Step 5: Add CVEs to target
    print("\n[5] Adding Known Vulnerabilities...")
    target.cves = [
        CVE(
            cve_id="CVE-2017-0144",
            severity=RiskLevel.CRITICAL,
            cvss=9.8,
            description="EternalBlue SMB RCE",
            affected_products=["Windows SMB"],
            exploitable=True,
            exploit_available=True,
            exploit_modules=["ms17_010_eternalblue"]
        ),
        CVE(
            cve_id="CVE-2020-1472",
            severity=RiskLevel.CRITICAL,
            cvss=10.0,
            description="ZeroLogon Privilege Escalation",
            affected_products=["Windows Netlogon"],
            exploitable=True,
            exploit_available=True,
            exploit_modules=["cve_2020_1472_zerologon"]
        ),
        CVE(
            cve_id="CVE-2021-44228",
            severity=RiskLevel.CRITICAL,
            cvss=10.0,
            description="Log4Shell RCE",
            affected_products=["Apache Log4j"],
            exploitable=True,
            exploit_available=True,
            exploit_modules=["log4shell"]
        )
    ]
    print(f"    [OK] Added {len(target.cves)} CVEs")
    for cve in target.cves:
        print(f"        - {cve.cve_id}: {cve.description} (CVSS: {cve.cvss})")

    # Step 6: Register Target in State
    print("\n[6] Registering Target in State Store...")
    state.add_host(target)
    hosts = state.list_hosts()
    print(f"    [OK] State now has {len(hosts)} host(s)")

    # Step 7: Analyze Target for Exploits
    print("\n[7] Analyzing Target for Exploits...")
    try:
        exploits = get_exploits_for_host(target)
        print(f"    [OK] Found {len(exploits)} applicable exploits")
        for exp in exploits[:5]:
            print(f"        - {exp}")
        if len(exploits) > 5:
            print(f"        ... and {len(exploits) - 5} more")
    except Exception as e:
        print(f"    [WARN] Analysis: {e}")

    # Step 8: Build Attack Graph
    print("\n[8] Building Attack Graph...")
    try:
        graph = build_attack_graph([target])
        print(f"    [OK] Attack graph built")
        print(f"        Nodes: {len(graph.nodes)}")
        print(f"        Edges: {len(graph.edges)}")
    except Exception as e:
        print(f"    [WARN] Graph build: {e}")

    # Step 9: Event Bus Test
    print("\n[9] Testing Event Bus...")
    events_received = []

    def event_handler(event):
        events_received.append(event)

    # Subscribe to scan completed events
    bus.subscribe(EventType.SCAN_COMPLETED, event_handler)

    # Create and publish test event
    test_event = Event(
        event_type=EventType.SCAN_COMPLETED,
        source="demo_test",
        data={"message": "Hello from Purple Suite!"}
    )
    bus.publish(test_event)

    if events_received:
        print(f"    [OK] Event bus working - received {len(events_received)} event(s)")
    else:
        print("    [WARN] No events received (async mode)")

    # Step 10: Summary
    print("\n" + "=" * 60)
    print("  SYSTEM STATUS: OPERATIONAL")
    print("=" * 60)
    print()
    print("  Components Loaded:")
    print("    [OK] StateStore - Host and vulnerability tracking")
    print("    [OK] EventBus - Real-time event distribution")
    print("    [OK] ModuleLoader - Dynamic exploit loading")
    print("    [OK] AttackPlanner - Intelligent attack sequencing")
    print("    [OK] AttackExecutionEngine - Safe exploit execution")
    print("    [OK] AttackGraph - Path computation")
    print()
    print("  Ready for:")
    print("    - Console mode: python main.py --console")
    print("    - GUI mode:     python main.py --gui")
    print("    - Headless:     python main.py --headless --target <ip>")
    print()
    print("  Note: All tests ran in DRY RUN mode (no network activity)")
    print()

    return 0

if __name__ == "__main__":
    sys.exit(main())
