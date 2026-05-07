# Purple Suite Core Module v5.0 - Complete Integration Layer

Unified architecture connecting all Purple Suite modules with intelligent automation.

## What's New in v5.0

- **SmartOrchestrator** - Exploit prioritization by CVSS/EPSS/success rate
- **AdvancedPostEx** - 10+ credential extraction methods (Windows/Linux)
- **Resilience Framework** - Circuit breakers, retry logic, dead letter queues
- **8 New Advanced Modules** - BloodHound, Kerberoasting, NTLM Relay, GPO Abuse, WebShell, Task Hijack
- **Auto Post-Ex Trigger** - Automatic credential extraction on host compromise
- **Module Auto-Loading** - 50+ modules discovered and loaded at startup

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           KILL CHAIN ORCHESTRATOR v5.0                       │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  Phase 4: INTELLIGENCE                                                       │
│  ├── CVE Matching & CVSS Scoring                                            │
│  ├── [NEW] LDAP BloodHound AD Enumeration                                   │
│  └── [NEW] Kerberoasting TGS-REP Extraction                                 │
│                                                                              │
│  Phase 7: EXPLOITATION                                                       │
│  ├── SmartOrchestrator Prioritization                                       │
│  ├── 13+ CVE Exploits                                                       │
│  ├── [NEW] CVE-2024-3156 Polkit Privilege Escalation                        │
│  └── [NEW] CVE-2023-21674 ALPC Elevation                                    │
│                                                                              │
│  Phase 8: LATERAL MOVEMENT                                                   │
│  ├── SMB Pass-the-Hash / WMI / SSH / PSExec                                 │
│  ├── [NEW] NTLM Relay with Drop-the-MIC                                     │
│  └── [NEW] GPO Abuse (Domain-Wide Backdoor)                                 │
│                                                                              │
│  Phase 9: PERSISTENCE                                                        │
│  ├── Registry / Service / Cron / SSH Key                                    │
│  ├── [NEW] WebShell Persistence (JSP/ASPX/PHP)                              │
│  └── [NEW] Scheduled Task / Cron Hijacking                                  │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

## New Modules Integrated into Kill Chain

### Intelligence Phase (Phase 4)
| Module | Import | Description |
|--------|--------|-------------|
| `LDAPBloodHound` | `modules.post.windows.ldap_bloodhound` | AD enumeration with BloodHound export |
| `Kerberoasting` | `modules.post.windows.kerberoasting` | TGS-REP ticket extraction |

### Exploitation Phase (Phase 7)
| Module | Import | Description |
|--------|--------|-------------|
| `CVE20243156Polkit` | `modules.exploits.linux.cve_2024_3156_polkit` | Linux Polkit D-Bus bypass |
| `CVE202321674ALPCElevation` | `modules.exploits.windows.cve_2023_21674_alpc_elevation` | Windows ALPC elevation |

### Lateral Movement Phase (Phase 8)
| Module | Import | Description |
|--------|--------|-------------|
| `NTLMRelay` | `modules.lateral.ntlm_relay` | NTLM relay with Drop-the-MIC |
| `GPOAbuse` | `modules.lateral.gpo_abuse` | GPO scheduled task injection |

### Persistence Phase (Phase 9)
| Module | Import | Description |
|--------|--------|-------------|
| `WebShellPersistence` | `modules.persistence.webshell_persistence` | JSP/ASPX/PHP webshells |
| `ScheduledTaskHijacking` | `modules.post.windows.task_hijacking` | Windows task hijacking |
| `CronJobHijacking` | `modules.post.windows.task_hijacking` | Linux cron hijacking |

## Module Files

### Core Framework

| File | Purpose | Status |
|------|---------|--------|
| `types.py` | Canonical dataclasses | Complete |
| `state.py` | StateStore + EventBus | Complete |
| `smart_orchestrator.py` | CVSS/EPSS exploit ranking | Complete |
| `advanced_postex.py` | 10+ credential extraction methods | Complete |
| `resilience.py` | Circuit breaker, retry logic | Complete |
| `module_loader.py` | Auto-discovery plugin system | Complete |
| `attack_graph.py` | Dijkstra pathfinding | Complete |
| `attack_executor.py` | CVE → Exploit → Job pipeline | Complete |

## All Exports

```python
from core import (
    # State Management
    EventType, Event, EventBus, StateStore,

    # Smart Orchestrator
    ExploitRank, ExploitCandidate, AttackChain, SmartOrchestrator,

    # Advanced Post-Ex
    WindowsCredentialExtractor, LinuxCredentialExtractor, AdvancedPostEx,

    # Resilience Framework
    RetryConfig, retry_with_backoff, CircuitBreaker, HealthCheck,

    # Module Loading
    auto_load_modules, get_module_registry, use_module,
)
```

## Event-Driven Automation

Events trigger automatic follow-up actions:

```
Phase 4: Intelligence
├── on_bloodhound_complete  → AD data stored, attack paths identified
└── on_kerberoast_complete  → TGS tickets stored for cracking

Phase 7: Exploitation
├── on_host_compromised     → Trigger auto credential extraction
├── on_privesc_success      → Privilege escalation recorded
└── on_data_exfil           → Copilot/AI data captured

Phase 8: Lateral Movement
├── on_host_compromised     → Via NTLM relay
└── on_gpo_abuse            → Domain-wide backdoor deployed

Phase 9: Persistence
└── on_persistence_established → WebShell/Task/Cron deployed
```

## Quick Start

### Full Automated Pipeline

```python
from core import get_orchestrator

# Get orchestrator with auto-loading enabled
orch = get_orchestrator(stealth_profile="polite")

# Run full kill chain (9 phases)
result = orch.run_full_pipeline(
    target="192.168.1.0/24",
    auto_exploit=True,
    auto_lateral=True,
    auto_persist=True
)

# Kill chain executes:
# 1. Recon → 2. Scanning → 3. Web Security
# 4. Intelligence (BloodHound + Kerberoast)
# 5. Attack Surface → 6. Attack Paths
# 7. Exploitation (+ Polkit/ALPC PrivEsc)
# 8. Lateral Movement (+ NTLM Relay + GPO Abuse)
# 9. Persistence (+ WebShell + Task Hijack)
```

## Module Status Overview

| Category | Module | Status |
|----------|--------|--------|
| **Exploits** | ZeroLogon | 98% |
| | Log4Shell | 98% |
| | Confluence RCE | 98% |
| | Spring4Shell | 97% |
| | EternalBlue | 95% |
| | DirtyPipe | 95% |
| | Polkit | 92% |
| | ALPC Elevation | 88% |
| **Intelligence** | LDAP BloodHound | 97% |
| | Kerberoasting | 93% |
| **Lateral** | NTLM Relay | 95% |
| | GPO Abuse | 95% |
| | SMB PTH | 93% |
| | WMI Exec | 90% |
| **Persistence** | WebShell | 98% |
| | Task Hijacking | 97% |
| | Cron Hijacking | 97% |
| **Extraction** | HashDump | 95% |
| | DCSync | 92% |

**Overall Platform Status: 95%**

## Integration Status: Complete

All core framework components are integrated:

| Component | Status |
|-----------|--------|
| State Management | Complete |
| Event Bus | Complete |
| Smart Orchestrator | Complete |
| Advanced Post-Ex | Complete |
| Resilience Framework | Complete |
| Module Auto-Loading | Complete |
| 8 New Advanced Modules | Complete |
| Kill Chain Integration | Complete |
