#!/usr/bin/env python3
"""
Purple Suite Core Module
========================
Unified types, protocols, and integration layer for the entire suite.

Components:
- types: Canonical dataclasses (Host, Service, Agent, Task, etc.)
- protocol: Unified C2 wire protocol + encryption
- state: Global StateStore + EventBus
- attack_planner: CVE -> Exploit matching
- attack_graph: Graph-based attack path computation
- orchestrator: Module scheduler and coordinator
- adapters: Bridges to existing modules
- stealth_integration: Unified stealth engine
- module_wrappers: Wrapped modules with stealth + state
- module_loader: Automatic module discovery and plugin architecture
- attack_executor: CVE → Exploit → Job → Execution pipeline
- privilege_graph: Advanced privilege chains, lateral movement, credential reuse
- post_exploitation: Automated post-ex workflows
- agent_tasking: Agent ↔ C2 task binding
- transport: Network transport layer (HTTP, DNS, TCP)
- task_handlers: Shell, file, registry, process, network operations
- planner_agent_integration: Full attack automation pipeline
"""

# Core types
from .types import (
    # Enums
    ServiceState, RiskLevel, Platform, AgentStatus, TaskStatus, TaskType, CommProtocol,
    # Data classes
    Service, Host, CVE, ScanResult, AttackPath, AttackSurface,
    AgentInfo, Agent, Task, TaskResult, Credential,
    ExploitModule, ExploitResult, TargetProfile, Session, Listener
)

# C2 Protocol
from .protocol import (
    MessageType, C2Message, MessageCodec, EncryptionEngine,
    HTTPProfile, HTTP_PROFILES,
    create_beacon_message, parse_beacon_message,
    create_task_message, parse_task_message,
    create_result_message, parse_result_message
)

# State management
from .state import (
    EventType, Event, EventBus, StateStore,
    get_event_bus, get_state_store, reset_global_state
)

# Attack planning
from .attack_planner import (
    AttackPlanner, ExploitRecommendation,
    CVE_EXPLOIT_MAP, SERVICE_AUX_MAP,
    analyze_target, get_exploits_for_host, quick_scan_to_exploits
)

# Attack graph
from .attack_graph import (
    NodeType, EdgeType, PrivilegeLevel,
    AttackNode, AttackEdge, AttackPathResult,
    AttackGraph, AttackChainExecutor,
    build_attack_graph, find_best_attack_path, get_domain_compromise_paths
)

# Orchestrator
from .orchestrator import (
    ModuleType, ModuleStatus, ModuleJob, ModuleHooks,
    Orchestrator, get_orchestrator, reset_orchestrator
)

# Adapters
from .adapters import (
    DeepScannerAdapter, AttackSurfaceAdapter, CVEIntelAdapter,
    C2ManagerAdapter, AgentFrameworkAdapter, ExploitFrameworkAdapter,
    ScanToExploitPipeline
)

# Stealth
from .stealth_integration import (
    StealthConfig, STEALTH_PROFILES,
    UnifiedStealthEngine, get_stealth_engine, get_stealth_config,
    create_stealthy_socket, stealthy_http_request
)

# Module wrappers
from .module_wrappers import (
    with_stealth, with_state_hooks, wrapped_module,
    WrappedDeepScanner, WrappedAttackSurfaceAnalyzer,
    WrappedSubdomainScanner, WrappedAPIDiscovery,
    WrappedJSAnalyzer, WrappedSSLAnalyzer, WrappedWAFDetector,
    WrappedExploitFramework, WrappedC2Manager,
    ModuleFactory, get_module_factory
)

# Module auto-loader
from .module_loader import (
    ModuleCategory, ModulePlatform, ModuleRank,
    ModuleOption, ModuleReference, ModuleMetadata,
    BaseModule, ReconModule, ExploitModule, PostModule,
    AuxiliaryModule, EvasionModule, PayloadModule, CloudModule, LateralModule,
    LoadedModule, ModuleRegistry, ModuleLoader,
    get_module_registry, get_module_loader, auto_load_modules,
    use_module, search_modules, get_exploits_for_cve, register_module
)

# Attack executor
from .attack_executor import (
    ExecutionStatus, ExecutionPriority,
    ExploitJob, ExploitChain, ExecutionResult,
    ExploitExecutor, AttackExecutionEngine,
    get_attack_engine, reset_attack_engine
)

# Privilege graph
from .privilege_graph import (
    PrivilegeType, CredentialType, MovementType, PrivescType, CloudProvider,
    CredentialNode, HostNode, MovementEdge, PrivescEdge, CredentialEdge,
    PrivilegeChain, PrivilegeGraph,
    build_privilege_graph_from_scan
)

# Post-exploitation engine
from .post_exploitation import (
    PostExPhase, PostExPriority, PostExTaskStatus,
    PostExTask, PostExWorkflow, SessionContext,
    PhasePlanner, PostExploitationEngine,
    get_postex_engine, reset_postex_engine
)

# Agent tasking
from .agent_tasking import (
    CallbackType, EvasionTechnique, PersistenceMethod,
    CallbackConfig, AgentConfig, AgentTask, LoaderConfig,
    AgentRuntime, AgentTaskingManager,
    PayloadGenerator, PersistenceInstaller,
    get_tasking_manager, get_payload_generator, reset_tasking
)

# Transport layer
from .transport import (
    TransportType, TransportConfig,
    HTTPTransportConfig, DNSTransportConfig, TCPTransportConfig,
    BaseTransport, HTTPTransport, DNSTransport, TCPTransport,
    TransportManager, create_transport
)

# Task handlers
from .task_handlers import (
    TaskResultStatus, TaskOutput,
    BaseTaskHandler, ShellHandler, FileHandler, RegistryHandler,
    ProcessHandler, NetworkHandler, SystemInfoHandler,
    TASK_HANDLERS, get_handler, execute_task
)

# Planner-Agent integration
from .planner_agent_integration import (
    DeploymentConfig, DeploymentResult,
    AgentDeployer, PlannerAgentBridge,
    get_planner_agent_bridge, reset_bridge, auto_attack
)

# Smart Orchestrator - Exploit ranking and optimization
from .smart_orchestrator import (
    ExploitRank, ExploitCandidate, AttackChain, SmartOrchestrator
)

# Advanced Post-Exploitation - Credential extraction and persistence
from .advanced_postex import (
    CredentialType as PostExCredentialType, ExtractedCredential,
    WindowsCredentialExtractor, LinuxCredentialExtractor,
    PersistenceMethod as PostExPersistenceMethod, PersistencePayload,
    PersistenceGenerator, AdvancedPostEx
)

# Resilience Framework - Retry, circuit breaker, dead letter queue
from .resilience import (
    ErrorCategory, ErrorContext, RetryConfig, retry_with_backoff,
    calculate_backoff, CircuitBreakerState, CircuitBreaker,
    FailedTask, DeadLetterQueue, HealthCheck, HealthCheckMonitor
)

__all__ = [
    # Types
    'ServiceState', 'RiskLevel', 'Platform', 'AgentStatus', 'TaskStatus', 'TaskType', 'CommProtocol',
    'Service', 'Host', 'CVE', 'ScanResult', 'AttackPath', 'AttackSurface',
    'AgentInfo', 'Agent', 'Task', 'TaskResult', 'Credential',
    'ExploitModule', 'ExploitResult', 'TargetProfile', 'Session', 'Listener',
    # Protocol
    'MessageType', 'C2Message', 'MessageCodec', 'EncryptionEngine',
    'HTTPProfile', 'HTTP_PROFILES',
    # State
    'EventType', 'Event', 'EventBus', 'StateStore',
    'get_event_bus', 'get_state_store', 'reset_global_state',
    # Attack planning
    'AttackPlanner', 'ExploitRecommendation',
    'CVE_EXPLOIT_MAP', 'SERVICE_AUX_MAP',
    # Attack graph
    'NodeType', 'EdgeType', 'PrivilegeLevel',
    'AttackNode', 'AttackEdge', 'AttackPathResult',
    'AttackGraph', 'AttackChainExecutor',
    'build_attack_graph', 'find_best_attack_path', 'get_domain_compromise_paths',
    # Orchestrator
    'ModuleType', 'ModuleStatus', 'ModuleJob', 'ModuleHooks',
    'Orchestrator', 'get_orchestrator', 'reset_orchestrator',
    # Adapters
    'DeepScannerAdapter', 'AttackSurfaceAdapter', 'CVEIntelAdapter',
    'ScanToExploitPipeline',
    # Stealth
    'StealthConfig', 'STEALTH_PROFILES',
    'UnifiedStealthEngine', 'get_stealth_engine',
    'create_stealthy_socket', 'stealthy_http_request',
    # Module wrappers
    'ModuleFactory', 'get_module_factory',
    'WrappedDeepScanner', 'WrappedExploitFramework', 'WrappedC2Manager',

    # Module auto-loader
    'ModuleCategory', 'ModulePlatform', 'ModuleRank',
    'ModuleOption', 'ModuleReference', 'ModuleMetadata',
    'BaseModule', 'ReconModule', 'ExploitModule', 'PostModule',
    'AuxiliaryModule', 'EvasionModule', 'PayloadModule', 'CloudModule', 'LateralModule',
    'LoadedModule', 'ModuleRegistry', 'ModuleLoader',
    'get_module_registry', 'get_module_loader', 'auto_load_modules',
    'use_module', 'search_modules', 'get_exploits_for_cve', 'register_module',

    # Attack executor
    'ExecutionStatus', 'ExecutionPriority',
    'ExploitJob', 'ExploitChain', 'ExecutionResult',
    'ExploitExecutor', 'AttackExecutionEngine',
    'get_attack_engine', 'reset_attack_engine',

    # Privilege graph
    'PrivilegeType', 'CredentialType', 'MovementType', 'PrivescType', 'CloudProvider',
    'CredentialNode', 'HostNode', 'MovementEdge', 'PrivescEdge', 'CredentialEdge',
    'PrivilegeChain', 'PrivilegeGraph',
    'build_privilege_graph_from_scan',

    # Post-exploitation engine
    'PostExPhase', 'PostExPriority', 'PostExTaskStatus',
    'PostExTask', 'PostExWorkflow', 'SessionContext',
    'PhasePlanner', 'PostExploitationEngine',
    'get_postex_engine', 'reset_postex_engine',

    # Agent tasking
    'CallbackType', 'EvasionTechnique', 'PersistenceMethod',
    'CallbackConfig', 'AgentConfig', 'AgentTask', 'LoaderConfig',
    'AgentRuntime', 'AgentTaskingManager',
    'PayloadGenerator', 'PersistenceInstaller',
    'get_tasking_manager', 'get_payload_generator', 'reset_tasking',

    # Transport layer
    'TransportType', 'TransportConfig',
    'HTTPTransportConfig', 'DNSTransportConfig', 'TCPTransportConfig',
    'BaseTransport', 'HTTPTransport', 'DNSTransport', 'TCPTransport',
    'TransportManager', 'create_transport',

    # Task handlers
    'TaskResultStatus', 'TaskOutput',
    'ShellHandler', 'FileHandler', 'RegistryHandler',
    'ProcessHandler', 'NetworkHandler', 'SystemInfoHandler',
    'TASK_HANDLERS', 'get_handler', 'execute_task',

    # Planner-Agent integration
    'DeploymentConfig', 'DeploymentResult',
    'AgentDeployer', 'PlannerAgentBridge',
    'get_planner_agent_bridge', 'auto_attack',

    # Smart Orchestrator
    'ExploitRank', 'ExploitCandidate', 'AttackChain', 'SmartOrchestrator',

    # Advanced Post-Exploitation
    'PostExCredentialType', 'ExtractedCredential',
    'WindowsCredentialExtractor', 'LinuxCredentialExtractor',
    'PostExPersistenceMethod', 'PersistencePayload',
    'PersistenceGenerator', 'AdvancedPostEx',

    # Resilience Framework
    'ErrorCategory', 'ErrorContext', 'RetryConfig', 'retry_with_backoff',
    'calculate_backoff', 'CircuitBreakerState', 'CircuitBreaker',
    'FailedTask', 'DeadLetterQueue', 'HealthCheck', 'HealthCheckMonitor',
]
