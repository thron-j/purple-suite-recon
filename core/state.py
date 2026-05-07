#!/usr/bin/env python3
"""
state.py - Global State Store and Event Bus
============================================
Centralized state management for the entire Purple Suite.
All modules read/write through here for unified state.
"""

import json
import threading
import time
from datetime import datetime
from typing import Dict, List, Any, Optional, Callable, Set
from dataclasses import dataclass, field, asdict
from enum import Enum
from queue import Queue
from pathlib import Path

from .types import (
    Host, Service, ScanResult, AttackSurface, TargetProfile,
    Agent, Task, TaskResult, Session, Listener, Credential, CVE,
    AgentStatus, TaskStatus
)


###############################################################################
# EVENT SYSTEM
###############################################################################

class EventType(Enum):
    """Event types for the event bus"""
    # Scan events
    SCAN_STARTED = "scan_started"
    SCAN_COMPLETED = "scan_completed"
    SCAN_FAILED = "scan_failed"
    HOST_DISCOVERED = "host_discovered"
    SERVICE_DISCOVERED = "service_discovered"
    CVE_MATCHED = "cve_matched"

    # Attack surface events
    ATTACK_SURFACE_UPDATED = "attack_surface_updated"
    ATTACK_PATH_FOUND = "attack_path_found"
    HVT_IDENTIFIED = "hvt_identified"

    # Agent/C2 events
    AGENT_REGISTERED = "agent_registered"
    AGENT_CHECKIN = "agent_checkin"
    AGENT_LOST = "agent_lost"
    AGENT_DEAD = "agent_dead"
    TASK_CREATED = "task_created"
    TASK_SENT = "task_sent"
    TASK_COMPLETED = "task_completed"
    TASK_FAILED = "task_failed"

    # Session events
    SESSION_OPENED = "session_opened"
    SESSION_CLOSED = "session_closed"

    # Listener events
    LISTENER_STARTED = "listener_started"
    LISTENER_STOPPED = "listener_stopped"

    # Credential events
    CREDENTIAL_FOUND = "credential_found"

    # Exploit events
    EXPLOIT_STARTED = "exploit_started"
    EXPLOIT_SUCCESS = "exploit_success"
    EXPLOIT_FAILED = "exploit_failed"

    # General
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


@dataclass
class Event:
    """Event structure"""
    event_type: EventType
    source: str
    data: Dict[str, Any]
    timestamp: str = ""

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()

    def to_dict(self) -> Dict:
        return {
            "type": self.event_type.value,
            "source": self.source,
            "data": self.data,
            "timestamp": self.timestamp
        }


class EventBus:
    """
    Publish-Subscribe event bus for module communication.
    Thread-safe implementation.
    """

    def __init__(self):
        self._subscribers: Dict[EventType, List[Callable]] = {}
        self._all_subscribers: List[Callable] = []
        self._lock = threading.Lock()
        self._event_history: List[Event] = []
        self._max_history = 1000

    def subscribe(self, event_type: EventType, callback: Callable):
        """Subscribe to a specific event type"""
        with self._lock:
            if event_type not in self._subscribers:
                self._subscribers[event_type] = []
            self._subscribers[event_type].append(callback)

    def subscribe_all(self, callback: Callable):
        """Subscribe to all events"""
        with self._lock:
            self._all_subscribers.append(callback)

    def unsubscribe(self, event_type: EventType, callback: Callable):
        """Unsubscribe from event type"""
        with self._lock:
            if event_type in self._subscribers:
                self._subscribers[event_type] = [
                    cb for cb in self._subscribers[event_type] if cb != callback
                ]

    def publish(self, event: Event):
        """Publish an event to all subscribers"""
        with self._lock:
            # Store in history
            self._event_history.append(event)
            if len(self._event_history) > self._max_history:
                self._event_history = self._event_history[-self._max_history:]

            # Get subscribers
            specific = self._subscribers.get(event.event_type, []).copy()
            all_subs = self._all_subscribers.copy()

        # Call subscribers outside lock
        for callback in specific + all_subs:
            try:
                callback(event)
            except Exception as e:
                print(f"[EventBus] Error in subscriber: {e}")

    def emit(self, event_type: EventType, source: str, data: Dict = None):
        """Convenience method to emit an event"""
        event = Event(event_type=event_type, source=source, data=data or {})
        self.publish(event)

    def get_history(self, event_type: EventType = None, limit: int = 100) -> List[Event]:
        """Get event history, optionally filtered by type"""
        with self._lock:
            if event_type:
                events = [e for e in self._event_history if e.event_type == event_type]
            else:
                events = self._event_history.copy()
            return events[-limit:]


###############################################################################
# GLOBAL STATE STORE
###############################################################################

class StateStore:
    """
    Centralized state store for the entire suite.
    All modules should read/write through this store.
    """

    def __init__(self, event_bus: EventBus = None):
        self.event_bus = event_bus or EventBus()
        self._lock = threading.RLock()

        # Target profiles (unified recon data)
        self._targets: Dict[str, TargetProfile] = {}

        # Hosts discovered
        self._hosts: Dict[str, Host] = {}

        # Scan results
        self._scans: Dict[str, ScanResult] = {}

        # Attack surfaces
        self._attack_surfaces: Dict[str, AttackSurface] = {}

        # CVE database (cached matches)
        self._cve_matches: Dict[str, List[CVE]] = {}

        # Agents
        self._agents: Dict[str, Agent] = {}

        # Tasks
        self._tasks: Dict[str, Task] = {}

        # Sessions
        self._sessions: Dict[str, Session] = {}

        # Listeners
        self._listeners: Dict[str, Listener] = {}

        # Credentials
        self._credentials: Dict[str, Credential] = {}

        # Current context
        self._current_target: Optional[str] = None
        self._current_agent: Optional[str] = None

    # -------------------------------------------------------------------------
    # TARGET PROFILE OPERATIONS
    # -------------------------------------------------------------------------

    def get_or_create_target(self, domain: str = "", ip: str = "") -> TargetProfile:
        """Get existing target or create new one"""
        key = domain or ip
        with self._lock:
            if key not in self._targets:
                self._targets[key] = TargetProfile(domain=domain, ip=ip)
            return self._targets[key]

    def get_target(self, key: str) -> Optional[TargetProfile]:
        """Get target by domain or IP"""
        with self._lock:
            return self._targets.get(key)

    def list_targets(self) -> List[TargetProfile]:
        """List all targets"""
        with self._lock:
            return list(self._targets.values())

    def set_current_target(self, key: str):
        """Set current working target"""
        self._current_target = key

    def get_current_target(self) -> Optional[TargetProfile]:
        """Get current working target"""
        if self._current_target:
            return self.get_target(self._current_target)
        return None

    # -------------------------------------------------------------------------
    # HOST OPERATIONS
    # -------------------------------------------------------------------------

    def add_host(self, host: Host, target_key: str = None):
        """Add or update a host"""
        with self._lock:
            self._hosts[host.ip] = host

            # Also add to target profile if specified
            if target_key and target_key in self._targets:
                self._targets[target_key].add_host(host)

        self.event_bus.emit(EventType.HOST_DISCOVERED, "state_store", {"host": host.to_dict()})

    def get_host(self, ip: str) -> Optional[Host]:
        """Get host by IP"""
        with self._lock:
            return self._hosts.get(ip)

    def list_hosts(self) -> List[Host]:
        """List all hosts"""
        with self._lock:
            return list(self._hosts.values())

    def update_host_services(self, ip: str, services: List[Service]):
        """Update services for a host"""
        with self._lock:
            if ip in self._hosts:
                self._hosts[ip].services = services
                self._hosts[ip].calculate_risk()

    # -------------------------------------------------------------------------
    # SCAN OPERATIONS
    # -------------------------------------------------------------------------

    def add_scan_result(self, result: ScanResult):
        """Add scan result"""
        with self._lock:
            self._scans[result.id] = result

            # Auto-add host
            if result.host:
                self._hosts[result.host.ip] = result.host

        self.event_bus.emit(EventType.SCAN_COMPLETED, "state_store", {"scan_id": result.id})

    def get_scan_result(self, scan_id: str) -> Optional[ScanResult]:
        """Get scan result by ID"""
        with self._lock:
            return self._scans.get(scan_id)

    def list_scan_results(self) -> List[ScanResult]:
        """List all scan results"""
        with self._lock:
            return list(self._scans.values())

    # -------------------------------------------------------------------------
    # AGENT OPERATIONS
    # -------------------------------------------------------------------------

    def register_agent(self, agent: Agent):
        """Register a new agent"""
        with self._lock:
            self._agents[agent.id] = agent

        self.event_bus.emit(EventType.AGENT_REGISTERED, "state_store", {"agent": agent.to_dict()})

    def get_agent(self, agent_id: str) -> Optional[Agent]:
        """Get agent by ID"""
        with self._lock:
            return self._agents.get(agent_id)

    def list_agents(self, status: AgentStatus = None) -> List[Agent]:
        """List agents, optionally filtered by status"""
        with self._lock:
            if status:
                return [a for a in self._agents.values() if a.status == status]
            return list(self._agents.values())

    def update_agent_status(self, agent_id: str, status: AgentStatus):
        """Update agent status"""
        with self._lock:
            if agent_id in self._agents:
                old_status = self._agents[agent_id].status
                self._agents[agent_id].status = status
                self._agents[agent_id].last_seen = datetime.now().isoformat()

        if status == AgentStatus.DEAD:
            self.event_bus.emit(EventType.AGENT_DEAD, "state_store", {"agent_id": agent_id})
        elif status == AgentStatus.LOST:
            self.event_bus.emit(EventType.AGENT_LOST, "state_store", {"agent_id": agent_id})

    def update_agent_checkin(self, agent_id: str):
        """Update agent last seen time"""
        with self._lock:
            if agent_id in self._agents:
                self._agents[agent_id].last_seen = datetime.now().isoformat()

        self.event_bus.emit(EventType.AGENT_CHECKIN, "state_store", {"agent_id": agent_id})

    def set_current_agent(self, agent_id: str):
        """Set current working agent"""
        self._current_agent = agent_id

    def get_current_agent(self) -> Optional[Agent]:
        """Get current working agent"""
        if self._current_agent:
            return self.get_agent(self._current_agent)
        return None

    # -------------------------------------------------------------------------
    # TASK OPERATIONS
    # -------------------------------------------------------------------------

    def add_task(self, task: Task):
        """Add a new task"""
        with self._lock:
            self._tasks[task.id] = task

            # Add to agent's queue
            if task.agent_id in self._agents:
                self._agents[task.agent_id].task_queue.append(task.id)

        self.event_bus.emit(EventType.TASK_CREATED, "state_store", {"task": task.to_dict()})

    def get_task(self, task_id: str) -> Optional[Task]:
        """Get task by ID"""
        with self._lock:
            return self._tasks.get(task_id)

    def get_pending_tasks(self, agent_id: str) -> List[Task]:
        """Get pending tasks for an agent"""
        with self._lock:
            return [
                self._tasks[tid] for tid in self._agents.get(agent_id, Agent(id="")).task_queue
                if tid in self._tasks and self._tasks[tid].status == TaskStatus.QUEUED
            ]

    def update_task_status(self, task_id: str, status: TaskStatus):
        """Update task status"""
        with self._lock:
            if task_id in self._tasks:
                self._tasks[task_id].status = status
                if status == TaskStatus.COMPLETED:
                    self._tasks[task_id].completed_at = datetime.now().isoformat()

        if status == TaskStatus.COMPLETED:
            self.event_bus.emit(EventType.TASK_COMPLETED, "state_store", {"task_id": task_id})
        elif status == TaskStatus.FAILED:
            self.event_bus.emit(EventType.TASK_FAILED, "state_store", {"task_id": task_id})

    # -------------------------------------------------------------------------
    # SESSION OPERATIONS
    # -------------------------------------------------------------------------

    def add_session(self, session: Session):
        """Add a new session"""
        with self._lock:
            self._sessions[session.id] = session

        self.event_bus.emit(EventType.SESSION_OPENED, "state_store", {"session": session.to_dict()})

    def get_session(self, session_id: str) -> Optional[Session]:
        """Get session by ID"""
        with self._lock:
            return self._sessions.get(session_id)

    def list_sessions(self, active_only: bool = True) -> List[Session]:
        """List sessions"""
        with self._lock:
            if active_only:
                return [s for s in self._sessions.values() if s.status == "active"]
            return list(self._sessions.values())

    def close_session(self, session_id: str):
        """Close a session"""
        with self._lock:
            if session_id in self._sessions:
                self._sessions[session_id].status = "closed"

        self.event_bus.emit(EventType.SESSION_CLOSED, "state_store", {"session_id": session_id})

    # -------------------------------------------------------------------------
    # LISTENER OPERATIONS
    # -------------------------------------------------------------------------

    def add_listener(self, listener: Listener):
        """Add a listener"""
        with self._lock:
            self._listeners[listener.id] = listener

    def get_listener(self, listener_id: str) -> Optional[Listener]:
        """Get listener by ID"""
        with self._lock:
            return self._listeners.get(listener_id)

    def list_listeners(self) -> List[Listener]:
        """List all listeners"""
        with self._lock:
            return list(self._listeners.values())

    def update_listener_status(self, listener_id: str, status: str):
        """Update listener status"""
        with self._lock:
            if listener_id in self._listeners:
                self._listeners[listener_id].status = status

        if status == "running":
            self.event_bus.emit(EventType.LISTENER_STARTED, "state_store", {"listener_id": listener_id})
        else:
            self.event_bus.emit(EventType.LISTENER_STOPPED, "state_store", {"listener_id": listener_id})

    # -------------------------------------------------------------------------
    # CREDENTIAL OPERATIONS
    # -------------------------------------------------------------------------

    def add_credential(self, credential: Credential):
        """Add a credential"""
        with self._lock:
            self._credentials[credential.id] = credential

        self.event_bus.emit(EventType.CREDENTIAL_FOUND, "state_store", {"credential": credential.to_dict()})

    def list_credentials(self) -> List[Credential]:
        """List all credentials"""
        with self._lock:
            return list(self._credentials.values())

    def search_credentials(self, query: str) -> List[Credential]:
        """Search credentials"""
        query = query.lower()
        with self._lock:
            return [
                c for c in self._credentials.values()
                if query in c.username.lower() or query in c.domain.lower() or query in c.host.lower()
            ]

    # -------------------------------------------------------------------------
    # EXPORT / IMPORT
    # -------------------------------------------------------------------------

    def export_state(self, filepath: str = None) -> Dict:
        """Export entire state to dict/file"""
        with self._lock:
            state = {
                "timestamp": datetime.now().isoformat(),
                "targets": {k: v.to_dict() for k, v in self._targets.items()},
                "hosts": {k: v.to_dict() for k, v in self._hosts.items()},
                "scans": {k: v.to_dict() for k, v in self._scans.items()},
                "agents": {k: v.to_dict() for k, v in self._agents.items()},
                "tasks": {k: v.to_dict() for k, v in self._tasks.items()},
                "sessions": {k: v.to_dict() for k, v in self._sessions.items()},
                "listeners": {k: v.to_dict() for k, v in self._listeners.items()},
                "credentials": {k: v.to_dict() for k, v in self._credentials.items()},
                "current_target": self._current_target,
                "current_agent": self._current_agent
            }

        if filepath:
            Path(filepath).write_text(json.dumps(state, indent=2))

        return state

    def get_stats(self) -> Dict[str, Any]:
        """Get state statistics"""
        with self._lock:
            return {
                "targets": len(self._targets),
                "hosts": len(self._hosts),
                "scans": len(self._scans),
                "agents": {
                    "total": len(self._agents),
                    "active": len([a for a in self._agents.values() if a.status == AgentStatus.ACTIVE])
                },
                "tasks": {
                    "total": len(self._tasks),
                    "pending": len([t for t in self._tasks.values() if t.status == TaskStatus.QUEUED]),
                    "completed": len([t for t in self._tasks.values() if t.status == TaskStatus.COMPLETED])
                },
                "sessions": {
                    "total": len(self._sessions),
                    "active": len([s for s in self._sessions.values() if s.status == "active"])
                },
                "listeners": {
                    "total": len(self._listeners),
                    "running": len([l for l in self._listeners.values() if l.status == "running"])
                },
                "credentials": len(self._credentials)
            }


###############################################################################
# GLOBAL INSTANCE
###############################################################################

# Global singleton instances
_event_bus: Optional[EventBus] = None
_state_store: Optional[StateStore] = None


def get_event_bus() -> EventBus:
    """Get the global event bus instance"""
    global _event_bus
    if _event_bus is None:
        _event_bus = EventBus()
    return _event_bus


def get_state_store() -> StateStore:
    """Get the global state store instance"""
    global _state_store
    if _state_store is None:
        _state_store = StateStore(get_event_bus())
    return _state_store


def reset_global_state():
    """Reset global state (for testing)"""
    global _event_bus, _state_store
    _event_bus = None
    _state_store = None
