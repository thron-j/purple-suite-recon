#!/usr/bin/env python3
"""
integration_example.py - Example Integration Code
==================================================
Shows how to integrate existing modules with the new core components.

This file demonstrates:
1. How to use the unified pipeline
2. How to integrate with state store / event bus
3. How to use unified stealth
4. How to connect scanner -> attack planner -> exploit framework
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


###############################################################################
# EXAMPLE 1: Full Scan -> Exploit Pipeline
###############################################################################

def example_full_pipeline():
    """
    Example: Run deep scan -> analyze attack surface -> recommend exploits
    """
    from core.adapters import ScanToExploitPipeline, DeepScannerAdapter
    from core.state import get_state_store, get_event_bus, EventType

    # Set up event listener for real-time updates
    event_bus = get_event_bus()

    def on_event(event):
        print(f"[EVENT] {event.event_type.value}: {event.data}")

    event_bus.subscribe_all(on_event)

    # Initialize pipeline
    pipeline = ScanToExploitPipeline()

    # Example scan output (this would come from deep_scanner)
    example_scan = {
        "target": "192.168.1.100",
        "ip": "192.168.1.100",
        "timestamp": "2024-01-15T10:00:00",
        "services": [
            {
                "port": 22,
                "service": "ssh",
                "version": "OpenSSH 7.4",
                "banner": "SSH-2.0-OpenSSH_7.4",
                "state": "open",
                "protocol": "tcp",
                "risk": 4,
                "cves": []
            },
            {
                "port": 445,
                "service": "smb",
                "version": "Samba 4.7.1",
                "banner": "SMB",
                "state": "open",
                "protocol": "tcp",
                "risk": 7,
                "cves": ["CVE-2017-0144"]
            },
            {
                "port": 80,
                "service": "http",
                "version": "Apache/2.4.49",
                "banner": "Apache/2.4.49 (Ubuntu)",
                "state": "open",
                "protocol": "tcp",
                "risk": 8,
                "cves": ["CVE-2021-41773"]
            }
        ],
        "os_fingerprint": {
            "os": "Linux",
            "version": "Ubuntu 20.04",
            "confidence": 85
        },
        "scan_time": 45.2
    }

    # Process through pipeline
    result = pipeline.process_scan(example_scan)

    print("\n=== PIPELINE RESULT ===")
    print(f"Host: {result['host']}")
    print(f"Total Risk: {result['total_risk']}")
    print(f"CVEs Found: {len(result['cves'])}")
    print(f"Exploits Recommended: {len(result['exploits'])}")

    print("\n=== TOP EXPLOITS ===")
    for exploit in result['exploits'][:5]:
        print(f"  [{exploit['priority']}] {exploit['exploit_id']}")
        print(f"      CVE: {exploit['cve']} | CVSS: {exploit['cvss']}")
        print(f"      Reason: {exploit['reason']}")
        print()

    return result


###############################################################################
# EXAMPLE 2: Using Unified Stealth
###############################################################################

def example_stealthy_scan():
    """
    Example: Using unified stealth engine for scanning
    """
    from core.stealth_integration import (
        get_stealth_engine, create_stealthy_socket, stealthy_http_request
    )

    # Get engine with paranoid profile
    engine = get_stealth_engine("sneaky")

    print("\n=== STEALTH CONFIG ===")
    stats = engine.get_stats()
    print(f"Profile: {stats['config']['profile']}")
    print(f"Max RPS: {stats['config']['max_rps']}")
    print(f"JA3 Morphing: {stats['config']['morph_ja3']}")
    print(f"DoH Enabled: {stats['config']['use_doh']}")

    # Example: Making a stealthy HTTP request
    print("\n=== MAKING STEALTHY REQUEST ===")

    # Prepare headers with stealth
    headers = engine.prepare_request_headers()
    print(f"User-Agent: {headers.get('User-Agent', '')[:60]}...")

    # In real use:
    # response = stealthy_http_request("https://target.com/api", profile="sneaky")

    return engine


###############################################################################
# EXAMPLE 3: C2 Protocol Usage
###############################################################################

def example_c2_protocol():
    """
    Example: Using unified C2 protocol for agent communication
    """
    from core.protocol import (
        MessageCodec, C2Message, MessageType,
        create_beacon_message, create_task_message, create_result_message,
        parse_beacon_message, parse_task_message
    )
    from core.types import AgentInfo, Task, TaskResult, TaskType

    # Create codec with shared key
    key = b'0123456789abcdef0123456789abcdef'  # 32 bytes for AES-256
    codec = MessageCodec(key)

    # --- Agent Side: Create beacon ---
    agent_info = AgentInfo(
        agent_id="AGENT-001",
        hostname="WORKSTATION-01",
        username="admin",
        os="Windows 10",
        arch="x64",
        internal_ip="192.168.1.50",
        is_admin=True
    )

    beacon = create_beacon_message(agent_info)
    encrypted_beacon = codec.encode(beacon)

    print("\n=== C2 PROTOCOL EXAMPLE ===")
    print(f"Original beacon: {beacon.to_json()[:100]}...")
    print(f"Encrypted (base64): {encrypted_beacon[:60]}...")

    # --- C2 Side: Receive beacon, send tasks ---
    received_beacon = codec.decode(encrypted_beacon)
    parsed_info = parse_beacon_message(received_beacon)
    print(f"\nDecrypted agent info: {parsed_info.hostname} ({parsed_info.os})")

    # Create task for agent
    task = Task(
        id="TASK-001",
        agent_id=agent_info.agent_id,
        task_type=TaskType.SHELL,
        command="whoami /all"
    )

    task_msg = create_task_message(agent_info.agent_id, [task])
    encrypted_task = codec.encode(task_msg)
    print(f"\nTask message encrypted: {encrypted_task[:60]}...")

    # --- Agent Side: Receive task, send result ---
    received_task_msg = codec.decode(encrypted_task)
    tasks = parse_task_message(received_task_msg)
    print(f"Received {len(tasks)} task(s)")

    # Execute and return result
    result = TaskResult(
        task_id=task.id,
        agent_id=agent_info.agent_id,
        success=True,
        output="NT AUTHORITY\\SYSTEM"
    )

    result_msg = create_result_message(result)
    encrypted_result = codec.encode(result_msg)
    print(f"Result encrypted: {encrypted_result[:60]}...")

    return True


###############################################################################
# EXAMPLE 4: State Store and Event Bus
###############################################################################

def example_state_management():
    """
    Example: Using global state store for module communication
    """
    from core.state import get_state_store, get_event_bus, EventType, reset_global_state
    from core.types import Host, Service, Agent, AgentInfo, AgentStatus, ServiceState

    # Reset for clean demo
    reset_global_state()

    state = get_state_store()
    event_bus = get_event_bus()

    # Subscribe to events
    events_received = []

    def on_host_discovered(event):
        events_received.append(event)
        print(f"  [!] Host discovered: {event.data.get('host', {}).get('ip')}")

    def on_agent_registered(event):
        events_received.append(event)
        print(f"  [!] Agent registered: {event.data.get('agent', {}).get('id')}")

    event_bus.subscribe(EventType.HOST_DISCOVERED, on_host_discovered)
    event_bus.subscribe(EventType.AGENT_REGISTERED, on_agent_registered)

    print("\n=== STATE MANAGEMENT EXAMPLE ===")

    # Add a host (triggers event)
    host = Host(
        ip="10.0.0.5",
        hostname="dc01.corp.local",
        os="Windows Server 2019",
        services=[
            Service(port=88, service_name="kerberos", risk_score=5),
            Service(port=389, service_name="ldap", risk_score=6),
            Service(port=445, service_name="smb", risk_score=7)
        ],
        domain_joined=True,
        is_dc=True
    )
    host.calculate_risk()

    print("\nAdding host to state store...")
    state.add_host(host)

    # Register an agent
    agent = Agent(
        id="BEACON-A1B2C3",
        name="dc01_beacon",
        info=AgentInfo(
            agent_id="BEACON-A1B2C3",
            hostname="dc01.corp.local",
            username="CORP\\Administrator",
            os="Windows Server 2019",
            is_admin=True
        ),
        status=AgentStatus.ACTIVE
    )

    print("Registering agent...")
    state.register_agent(agent)

    # Query state
    print(f"\nState Stats: {state.get_stats()}")
    print(f"Events received: {len(events_received)}")

    return state


###############################################################################
# EXAMPLE 5: Attack Planning
###############################################################################

def example_attack_planning():
    """
    Example: Using attack planner for automated attack path generation
    """
    from core.attack_planner import AttackPlanner, get_exploits_for_host
    from core.types import Host, Service, ServiceState

    # Create sample hosts
    hosts = [
        Host(
            ip="192.168.1.10",
            hostname="web01",
            os="Linux",
            services=[
                Service(
                    port=80,
                    service_name="http",
                    version="Apache/2.4.49",
                    banner="Apache/2.4.49 (Ubuntu)",
                    risk_score=9,
                    cves=["CVE-2021-41773"]
                ),
                Service(
                    port=22,
                    service_name="ssh",
                    version="OpenSSH 8.0",
                    risk_score=3
                )
            ]
        ),
        Host(
            ip="192.168.1.20",
            hostname="db01",
            os="Linux",
            services=[
                Service(
                    port=3306,
                    service_name="mysql",
                    version="MySQL 5.7",
                    risk_score=5
                ),
                Service(
                    port=6379,
                    service_name="redis",
                    version="Redis 6.0",
                    banner="redis_version:6.0.9",
                    risk_score=8,
                    cves=[]
                )
            ]
        ),
        Host(
            ip="192.168.1.30",
            hostname="dc01",
            os="Windows Server 2016",
            services=[
                Service(
                    port=445,
                    service_name="smb",
                    version="Windows SMB",
                    risk_score=8,
                    cves=["CVE-2017-0144"]
                ),
                Service(
                    port=88,
                    service_name="kerberos",
                    risk_score=5
                )
            ],
            domain_joined=True,
            is_dc=True
        )
    ]

    # Calculate risks
    for host in hosts:
        host.calculate_risk()

    # Generate attack plan
    planner = AttackPlanner()
    plan = planner.generate_attack_plan(hosts)

    print("\n=== ATTACK PLAN ===")
    print(f"Total Hosts: {plan['total_hosts']}")
    print(f"Total CVEs: {plan['summary']['total_cves']}")
    print(f"Total Exploits: {plan['summary']['total_exploits']}")
    print(f"Critical Hosts: {plan['summary']['critical_hosts']}")

    print("\n=== PRIORITIZED TARGETS ===")
    for i, target in enumerate(plan['prioritized_targets'][:3], 1):
        print(f"{i}. {target['hostname']} ({target['host']})")
        print(f"   Risk: {target['total_risk']:.1f} | CVEs: {target['cve_count']} | Exploits: {target['exploit_count']}")

    print("\n=== TOP EXPLOIT CHAIN ===")
    for item in plan['exploit_chain'][:5]:
        print(f"  [{item['priority']}] {item['exploit']['exploit_id']}")
        print(f"      Target: {item['host']} | CVE: {item['exploit'].get('cve', 'N/A')}")

    print("\n=== ATTACK PATHS ===")
    for path in plan['attack_paths'][:3]:
        print(f"  Path {path['id']}: {' -> '.join(path['hops'])}")
        print(f"      Entry exploit: {path.get('entry_exploit', {}).get('exploit_id', 'N/A')}")
        print(f"      Total risk: {path['total_risk']:.1f}")

    return plan


###############################################################################
# MAIN DEMO
###############################################################################

def main():
    print("=" * 70)
    print("PURPLE SUITE - CORE INTEGRATION EXAMPLES")
    print("=" * 70)

    try:
        # Example 1: Full pipeline
        print("\n" + "=" * 70)
        print("EXAMPLE 1: Scan -> Exploit Pipeline")
        print("=" * 70)
        example_full_pipeline()

        # Example 2: Stealth
        print("\n" + "=" * 70)
        print("EXAMPLE 2: Unified Stealth Engine")
        print("=" * 70)
        example_stealthy_scan()

        # Example 3: C2 Protocol
        print("\n" + "=" * 70)
        print("EXAMPLE 3: C2 Protocol")
        print("=" * 70)
        example_c2_protocol()

        # Example 4: State Management
        print("\n" + "=" * 70)
        print("EXAMPLE 4: State Store & Event Bus")
        print("=" * 70)
        example_state_management()

        # Example 5: Attack Planning
        print("\n" + "=" * 70)
        print("EXAMPLE 5: Attack Planning")
        print("=" * 70)
        example_attack_planning()

        print("\n" + "=" * 70)
        print("ALL EXAMPLES COMPLETED SUCCESSFULLY")
        print("=" * 70)

    except Exception as e:
        print(f"\n[ERROR] {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()
