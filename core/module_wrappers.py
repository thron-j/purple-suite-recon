#!/usr/bin/env python3
"""
module_wrappers.py - Wrapped Modules with Stealth and State Integration
========================================================================
Wraps existing modules to:
1. Automatically use stealth engine for all HTTP requests
2. Write results back to StateStore
3. Emit events for other modules to react to
"""

import functools
from typing import Dict, List, Optional, Any, Callable
from datetime import datetime

from .state import get_state_store, get_event_bus, EventType
from .stealth_integration import (
    get_stealth_engine, UnifiedStealthEngine, StealthConfig,
    stealthy_http_request, create_stealthy_socket
)
from .types import Host, Service, TargetProfile, Credential
from .adapters import DeepScannerAdapter
from .orchestrator import ModuleHooks


###############################################################################
# STEALTH INJECTION DECORATOR
###############################################################################

def with_stealth(profile: str = "normal"):
    """
    Decorator that injects stealth engine into a module function.
    The wrapped function receives 'stealth_engine' as a keyword argument.
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            engine = get_stealth_engine(profile)
            kwargs['stealth_engine'] = engine
            return func(*args, **kwargs)
        return wrapper
    return decorator


def with_state_hooks(module_name: str):
    """
    Decorator that provides StateStore hooks to a module function.
    The wrapped function receives 'hooks' as a keyword argument.
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            state = get_state_store()
            event_bus = get_event_bus()
            hooks = ModuleHooks(state, event_bus)
            kwargs['hooks'] = hooks
            kwargs['module_name'] = module_name
            return func(*args, **kwargs)
        return wrapper
    return decorator


def wrapped_module(module_name: str, stealth_profile: str = "normal"):
    """
    Combined decorator for full integration.
    Injects both stealth and state hooks.
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        @with_stealth(stealth_profile)
        @with_state_hooks(module_name)
        def wrapper(*args, **kwargs):
            return func(*args, **kwargs)
        return wrapper
    return decorator


###############################################################################
# WRAPPED SCANNER
###############################################################################

class WrappedDeepScanner:
    """
    Wrapped version of deep_scanner that:
    - Uses unified stealth engine
    - Writes results to StateStore
    - Emits events for other modules
    """

    def __init__(self, stealth_profile: str = "normal"):
        self.stealth = get_stealth_engine(stealth_profile)
        self.state = get_state_store()
        self.event_bus = get_event_bus()
        self.hooks = ModuleHooks(self.state, self.event_bus)

        # Try to import the actual scanner
        self._scanner = None
        try:
            from ..modules.deep_scanner import DeepScanner
            self._scanner = DeepScanner
        except ImportError:
            pass

    def scan(self, target: str, ports: str = "common", **options) -> Optional[Dict]:
        """
        Run a scan with stealth and state integration.
        """
        # Emit start event
        self.hooks.on_scan_started(target, "deep_scanner")

        if not self._scanner:
            # Fallback if scanner not available
            return self._mock_scan(target)

        try:
            # Configure scanner with stealth settings
            scanner = self._scanner(
                stealth_profile=self.stealth.config.profile
            )

            # Apply stealth delay before starting
            self.stealth.wait()

            # Run scan
            result = scanner.scan(target, ports=ports)

            if result:
                # Convert and store
                core_result = self.hooks.on_scan_completed(result, "deep_scanner")
                return core_result.to_dict() if hasattr(core_result, 'to_dict') else result

            return None

        except Exception as e:
            self.event_bus.emit(
                EventType.SCAN_FAILED,
                "deep_scanner",
                {"target": target, "error": str(e)}
            )
            return None

    def _mock_scan(self, target: str) -> Dict:
        """Mock scan for testing when actual scanner not available"""
        return {
            "target": target,
            "ip": target,
            "timestamp": datetime.now().isoformat(),
            "services": [],
            "os_fingerprint": {},
            "scan_time": 0.0
        }


###############################################################################
# WRAPPED ATTACK SURFACE ANALYZER
###############################################################################

class WrappedAttackSurfaceAnalyzer:
    """
    Wrapped attack_surface module with state integration.
    """

    def __init__(self):
        self.state = get_state_store()
        self.event_bus = get_event_bus()
        self.hooks = ModuleHooks(self.state, self.event_bus)

        self._analyzer = None
        try:
            from ..modules.attack_surface import AttackSurfaceAnalyzer
            self._analyzer = AttackSurfaceAnalyzer()
        except ImportError:
            pass

    def analyze_from_state(self) -> Dict:
        """Analyze all hosts in state store"""
        hosts = self.state.list_hosts()

        if not hosts:
            return {"error": "No hosts in state"}

        results = []
        for host in hosts:
            analysis = self.analyze_host(host)
            results.append(analysis)

        # Emit event
        self.event_bus.emit(
            EventType.ATTACK_SURFACE_UPDATED,
            "attack_surface",
            {"hosts_analyzed": len(hosts)}
        )

        return {
            "total_hosts": len(hosts),
            "analyses": results
        }

    def analyze_host(self, host: Host) -> Dict:
        """Analyze a single host"""
        from .adapters import AttackSurfaceAdapter

        # Convert to format expected by original analyzer
        scan_result = AttackSurfaceAdapter.host_to_host_profile(host)

        if self._analyzer:
            profile = self._analyzer.analyze_host(host.ip, scan_result)
            return profile if isinstance(profile, dict) else {}

        # Fallback analysis
        return {
            "ip": host.ip,
            "hostname": host.hostname,
            "total_risk": host.total_risk,
            "services": len(host.services)
        }


###############################################################################
# WRAPPED SUBDOMAIN SCANNER
###############################################################################

class WrappedSubdomainScanner:
    """
    Wrapped subdomain_takeover module with stealth and state.
    """

    def __init__(self, stealth_profile: str = "normal"):
        self.stealth = get_stealth_engine(stealth_profile)
        self.state = get_state_store()
        self.event_bus = get_event_bus()
        self.hooks = ModuleHooks(self.state, self.event_bus)

        self._scanner = None
        try:
            from ..modules.subdomain_takeover import SubdomainTakeover
            self._scanner = SubdomainTakeover()
        except ImportError:
            pass

    def scan(self, domain: str, **options) -> Dict:
        """Scan for subdomains with state integration"""
        target = self.state.get_or_create_target(domain=domain)

        if not self._scanner:
            return {"domain": domain, "subdomains": [], "takeover_candidates": []}

        # Apply stealth
        self.stealth.wait()

        try:
            result = self._scanner.scan(domain, **options)

            # Update state
            for subdomain in result.get("subdomains", []):
                self.hooks.on_subdomain_found(domain, subdomain)

            for candidate in result.get("takeover_candidates", []):
                self.hooks.on_subdomain_takeover_candidate(domain, candidate.get("subdomain", ""), candidate)

            return result

        except Exception as e:
            return {"error": str(e)}


###############################################################################
# WRAPPED API DISCOVERY
###############################################################################

class WrappedAPIDiscovery:
    """
    Wrapped api_discovery module with stealth and state.
    """

    def __init__(self, stealth_profile: str = "normal"):
        self.stealth = get_stealth_engine(stealth_profile)
        self.state = get_state_store()
        self.event_bus = get_event_bus()
        self.hooks = ModuleHooks(self.state, self.event_bus)

        self._scanner = None
        try:
            from ..modules.api_discovery import APIDiscovery
            self._scanner = APIDiscovery()
        except ImportError:
            pass

    def discover(self, domain: str, **options) -> Dict:
        """Discover APIs with state integration"""
        target = self.state.get_or_create_target(domain=domain)

        if not self._scanner:
            return {"domain": domain, "apis": []}

        # Use stealthy HTTP requests
        session = self.stealth.get_http_session()

        try:
            result = self._scanner.discover(domain, session=session, **options)

            # Update state
            for api in result.get("apis", []):
                self.hooks.on_api_discovered(domain, api)

            return result

        except Exception as e:
            return {"error": str(e)}


###############################################################################
# WRAPPED JS ANALYZER
###############################################################################

class WrappedJSAnalyzer:
    """
    Wrapped js_analyzer module with stealth and state.
    """

    def __init__(self, stealth_profile: str = "normal"):
        self.stealth = get_stealth_engine(stealth_profile)
        self.state = get_state_store()
        self.event_bus = get_event_bus()
        self.hooks = ModuleHooks(self.state, self.event_bus)

        self._analyzer = None
        try:
            from ..modules.js_analyzer import JSAnalyzer
            self._analyzer = JSAnalyzer()
        except ImportError:
            pass

    def analyze(self, url: str, domain: str = "", **options) -> Dict:
        """Analyze JavaScript with state integration"""
        if not domain:
            from urllib.parse import urlparse
            domain = urlparse(url).netloc

        target = self.state.get_or_create_target(domain=domain)

        if not self._analyzer:
            return {"url": url, "endpoints": [], "secrets": []}

        # Use stealthy request
        self.stealth.wait()
        session = self.stealth.get_http_session()

        try:
            result = self._analyzer.analyze(url, session=session, **options)

            # Update state
            for endpoint in result.get("endpoints", []):
                self.hooks.on_js_endpoint_found(domain, endpoint)

            for secret in result.get("secrets", []):
                self.hooks.on_js_secret_found(domain, secret)

            return result

        except Exception as e:
            return {"error": str(e)}


###############################################################################
# WRAPPED SSL ANALYZER
###############################################################################

class WrappedSSLAnalyzer:
    """
    Wrapped ssl_analyzer module with state integration.
    """

    def __init__(self, stealth_profile: str = "normal"):
        self.stealth = get_stealth_engine(stealth_profile)
        self.state = get_state_store()
        self.event_bus = get_event_bus()
        self.hooks = ModuleHooks(self.state, self.event_bus)

        self._analyzer = None
        try:
            from ..modules.ssl_analyzer import SSLAnalyzer
            self._analyzer = SSLAnalyzer()
        except ImportError:
            pass

    def analyze(self, host: str, port: int = 443, domain: str = "", **options) -> Dict:
        """Analyze SSL/TLS with state integration"""
        domain = domain or host
        target = self.state.get_or_create_target(domain=domain)

        if not self._analyzer:
            return {"host": host, "port": port, "issues": []}

        self.stealth.wait()

        try:
            result = self._analyzer.analyze(host, port, **options)

            # Update state
            for issue in result.get("issues", []):
                self.hooks.on_ssl_issue_found(domain, issue)

            if result.get("certificate"):
                target.certificates.append(result["certificate"])

            return result

        except Exception as e:
            return {"error": str(e)}


###############################################################################
# WRAPPED WAF DETECTOR
###############################################################################

class WrappedWAFDetector:
    """
    Wrapped waf_detector module with state integration.
    """

    def __init__(self, stealth_profile: str = "normal"):
        self.stealth = get_stealth_engine(stealth_profile)
        self.state = get_state_store()
        self.event_bus = get_event_bus()
        self.hooks = ModuleHooks(self.state, self.event_bus)

        self._detector = None
        try:
            from ..modules.waf_detector import WAFDetector
            self._detector = WAFDetector()
        except ImportError:
            pass

    def detect(self, url: str, domain: str = "", **options) -> Dict:
        """Detect WAF with state integration"""
        if not domain:
            from urllib.parse import urlparse
            domain = urlparse(url).netloc

        target = self.state.get_or_create_target(domain=domain)

        if not self._detector:
            return {"url": url, "waf_detected": False, "waf_type": ""}

        # Use stealthy request
        self.stealth.wait()
        session = self.stealth.get_http_session()

        try:
            result = self._detector.detect(url, session=session, **options)

            # Update state
            if result.get("waf_detected"):
                self.hooks.on_waf_detected(domain, result.get("waf_type", "unknown"))

            return result

        except Exception as e:
            return {"error": str(e)}


###############################################################################
# WRAPPED EXPLOIT FRAMEWORK
###############################################################################

class WrappedExploitFramework:
    """
    Wrapped exploit_framework with state integration.
    """

    def __init__(self):
        self.state = get_state_store()
        self.event_bus = get_event_bus()
        self.hooks = ModuleHooks(self.state, self.event_bus)

        self._framework = None
        try:
            from ..modules.exploit_framework import ExploitFramework
            self._framework = ExploitFramework(callback=self._log_callback)
        except ImportError:
            pass

    def _log_callback(self, message: str, level: str):
        """Handle framework logging"""
        event_type = EventType.INFO
        if level == "error":
            event_type = EventType.ERROR
        elif level == "warning":
            event_type = EventType.WARNING

        self.event_bus.emit(event_type, "exploit_framework", {"message": message})

    def search(self, query: str) -> List[Dict]:
        """Search for exploits"""
        if not self._framework:
            return []

        results = self._framework.search(query)
        return [{"id": m.id, "name": m.name, "cve": m.cve} for m in results]

    def check(self, exploit_id: str, target: str, port: int = None, options: Dict = None) -> Dict:
        """Check if target is vulnerable"""
        if not self._framework:
            return {"error": "Framework not available"}

        self._framework.use(exploit_id)
        self._framework.set_option("RHOSTS", target)
        if port:
            self._framework.set_option("RPORT", port)

        for key, value in (options or {}).items():
            self._framework.set_option(key, value)

        result = self._framework.check(target)

        # Emit event
        self.hooks.on_exploit_started(f"{target}:{port or 0}", exploit_id, options or {})

        return result

    def exploit(self, exploit_id: str, target: str, port: int = None, options: Dict = None) -> Dict:
        """Run exploit"""
        if not self._framework:
            return {"error": "Framework not available"}

        self._framework.use(exploit_id)
        self._framework.set_option("RHOSTS", target)
        if port:
            self._framework.set_option("RPORT", port)

        for key, value in (options or {}).items():
            self._framework.set_option(key, value)

        self.hooks.on_exploit_started(f"{target}:{port or 0}", exploit_id, options or {})

        result = self._framework.exploit(target)

        # Handle result
        if result.get("success"):
            self.hooks.on_exploit_success(f"{target}:{port or 0}", exploit_id, result)
        else:
            self.hooks.on_exploit_failed(f"{target}:{port or 0}", exploit_id, result.get("message", ""))

        return result


###############################################################################
# WRAPPED C2 MANAGER
###############################################################################

class WrappedC2Manager:
    """
    Wrapped c2_manager with state integration.
    """

    def __init__(self):
        self.state = get_state_store()
        self.event_bus = get_event_bus()
        self.hooks = ModuleHooks(self.state, self.event_bus)

        self._manager = None
        try:
            from ..modules.c2_manager import C2Manager
            self._manager = C2Manager()
        except ImportError:
            pass

    def register_agent(self, agent_info: Dict):
        """Register agent with state integration"""
        self.hooks.on_agent_registered(agent_info)

        if self._manager:
            return self._manager.register_agent(agent_info)

        return {"status": "registered", "agent_id": agent_info.get("agent_id")}

    def agent_checkin(self, agent_id: str):
        """Handle agent check-in with state update"""
        self.hooks.on_agent_checkin(agent_id)

        if self._manager:
            return self._manager.agent_checkin(agent_id)

        return {"status": "ok"}

    def get_pending_tasks(self, agent_id: str) -> List[Dict]:
        """Get pending tasks from state"""
        tasks = self.state.get_pending_tasks(agent_id)
        return [t.to_dict() for t in tasks]

    def submit_task_result(self, result: Dict):
        """Submit task result with state update"""
        self.hooks.on_task_result(result)

        if self._manager:
            return self._manager.submit_result(result)

        return {"status": "ok"}

    def create_task(self, agent_id: str, command: str, task_type: str = "shell") -> Dict:
        """Create task with state integration"""
        from .types import Task, TaskType

        task = Task(
            agent_id=agent_id,
            task_type=TaskType(task_type) if task_type in [t.value for t in TaskType] else TaskType.SHELL,
            command=command
        )

        self.state.add_task(task)

        return task.to_dict()


###############################################################################
# MODULE FACTORY
###############################################################################

class ModuleFactory:
    """
    Factory to get wrapped modules.
    All modules returned are pre-configured with stealth and state integration.
    """

    def __init__(self, stealth_profile: str = "normal"):
        self.stealth_profile = stealth_profile

    def get_scanner(self) -> WrappedDeepScanner:
        return WrappedDeepScanner(self.stealth_profile)

    def get_attack_surface(self) -> WrappedAttackSurfaceAnalyzer:
        return WrappedAttackSurfaceAnalyzer()

    def get_subdomain_scanner(self) -> WrappedSubdomainScanner:
        return WrappedSubdomainScanner(self.stealth_profile)

    def get_api_discovery(self) -> WrappedAPIDiscovery:
        return WrappedAPIDiscovery(self.stealth_profile)

    def get_js_analyzer(self) -> WrappedJSAnalyzer:
        return WrappedJSAnalyzer(self.stealth_profile)

    def get_ssl_analyzer(self) -> WrappedSSLAnalyzer:
        return WrappedSSLAnalyzer(self.stealth_profile)

    def get_waf_detector(self) -> WrappedWAFDetector:
        return WrappedWAFDetector(self.stealth_profile)

    def get_exploit_framework(self) -> WrappedExploitFramework:
        return WrappedExploitFramework()

    def get_c2_manager(self) -> WrappedC2Manager:
        return WrappedC2Manager()


# Global factory
def get_module_factory(stealth_profile: str = "normal") -> ModuleFactory:
    """Get the module factory"""
    return ModuleFactory(stealth_profile)
