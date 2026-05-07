#!/usr/bin/env python3
"""
console_logger.py - Enhanced Console Output System
==================================================
Provides structured, verbose logging for kill chain operations with phase tracking,
progress indicators, and detailed extraction/exploitation status.
"""

from typing import Optional, List, Dict, Any
from datetime import datetime
from enum import Enum


class LogLevel(Enum):
    """Log severity levels"""
    DEBUG = "debug"
    INFO = "info"
    SUCCESS = "success"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"
    PHASE = "phase"
    STATUS = "status"
    EXTRACTION = "extraction"
    PERSISTENCE = "persistence"


class ConsoleLogger:
    """Enhanced console logging with formatting and phase tracking"""
    
    def __init__(self, console_widget=None):
        """
        Initialize console logger
        
        Args:
            console_widget: Optional Tkinter Text widget for output
        """
        self.console = console_widget
        self.phase_stack: List[str] = []
        self.extraction_methods: Dict[str, Dict[str, Any]] = {}
        self.persistence_methods: Dict[str, Dict[str, Any]] = {}
        
    def _get_prefix(self, level: LogLevel) -> str:
        """Get colored prefix for log level"""
        prefixes = {
            LogLevel.DEBUG: "[*]",
            LogLevel.INFO: "[*]",
            LogLevel.SUCCESS: "[+]",
            LogLevel.WARNING: "[!]",
            LogLevel.ERROR: "[-]",
            LogLevel.CRITICAL: "[!!!]",
            LogLevel.PHASE: "[PHASE]",
            LogLevel.STATUS: "[~]",
            LogLevel.EXTRACTION: "[EXTRACT]",
            LogLevel.PERSISTENCE: "[PERSIST]",
        }
        return prefixes.get(level, "[*]")
    
    def _get_timestamp(self) -> str:
        """Get current timestamp"""
        return datetime.now().strftime('%H:%M:%S')
    
    def _format_message(self, prefix: str, message: str, indent: int = 0) -> str:
        """Format a log message with prefix and indentation"""
        indent_str = "    " * indent
        return f"{indent_str}{prefix} {message}"
    
    def _write(self, message: str, tag: str = 'info'):
        """Write message to console widget or stdout"""
        timestamp = self._get_timestamp()
        full_msg = f"[{timestamp}] {message}\n"
        
        if self.console:
            self.console.insert('end', full_msg, tag)
            self.console.see('end')
        else:
            print(full_msg, end='')
    
    def log(self, message: str, level: LogLevel = LogLevel.INFO, indent: int = 0):
        """Log a message at the specified level"""
        prefix = self._get_prefix(level)
        formatted = self._format_message(prefix, message, indent)
        tag = level.value
        self._write(formatted, tag)
    
    def phase_start(self, phase_name: str, details: Optional[str] = None):
        """Mark the start of a new phase"""
        self.phase_stack.append(phase_name)
        self._write("=" * 65, "phase")
        msg = f"PHASE: {phase_name}"
        if details:
            msg += f" - {details}"
        self.log(msg, LogLevel.PHASE)
        self._write("=" * 65, "phase")
    
    def phase_end(self, summary: Optional[str] = None):
        """Mark the end of current phase"""
        if self.phase_stack:
            phase = self.phase_stack.pop()
            self.log(f"Phase Complete: {phase}", LogLevel.SUCCESS)
            if summary:
                self.log(summary, LogLevel.INFO, indent=1)
            self._write("-" * 65, "phase")
    
    def section(self, title: str, level: LogLevel = LogLevel.STATUS):
        """Start a new section with title"""
        self._write("", level)
        self.log(title, level)
        self._write("", level)
    
    def subsection(self, title: str):
        """Start a subsection with indented title"""
        self.log(title, LogLevel.STATUS, indent=1)
    
    # RECONNAISSANCE LOGGING
    def recon_discovery(self, host: str, service: str, version: str = None):
        """Log service discovery during reconnaissance"""
        msg = f"{host}: {service}"
        if version:
            msg += f" ({version})"
        self.log(msg, LogLevel.SUCCESS, indent=2)
    
    def recon_vulnerability(self, host: str, vuln_id: str, severity: str, score: float):
        """Log vulnerability discovery"""
        msg = f"{host}: {vuln_id} [{severity}] CVSS:{score:.1f}"
        level = LogLevel.ERROR if severity == "CRITICAL" else LogLevel.WARNING
        self.log(msg, level, indent=2)
    
    def recon_stats(self, hosts: int, services: int, vulns: int, exploits: int):
        """Log reconnaissance summary"""
        self.subsection("Reconnaissance Summary:")
        self.log(f"Hosts discovered: {hosts}", LogLevel.INFO, indent=2)
        self.log(f"Services identified: {services}", LogLevel.INFO, indent=2)
        self.log(f"Vulnerabilities found: {vulns}", LogLevel.WARNING, indent=2)
        self.log(f"Exploits available: {exploits}", LogLevel.SUCCESS, indent=2)
    
    # EXPLOITATION LOGGING
    def exploit_selection(self, target: str, exploits: List[Dict[str, Any]]):
        """Log exploit candidate selection"""
        self.subsection(f"High-value exploits for {target}:")
        for exp in exploits[:5]:
            priority = exp.get('priority', 0)
            exploit_id = exp.get('id', 'unknown')
            msg = f"→ {exploit_id} [priority: {priority:.2f}]"
            self.log(msg, LogLevel.INFO, indent=3)
    
    def exploit_attempt(self, exploit_id: str, target: str, port: int, attempt: int = 1):
        """Log exploit attempt"""
        msg = f"[Attempt {attempt}] Launching {exploit_id} against {target}:{port}"
        self.log(msg, LogLevel.WARNING, indent=1)
    
    def exploit_payload(self, payload_type: str, size: int = None):
        """Log payload delivery"""
        msg = f"Sending {payload_type} payload"
        if size:
            msg += f" ({size} bytes)"
        self.log(msg, LogLevel.INFO, indent=2)
    
    def exploit_success(self, exploit_id: str, session_id: str):
        """Log successful exploitation"""
        msg = f"SUCCESS! Exploit delivered, session: {session_id}"
        self.log(msg, LogLevel.SUCCESS, indent=2)
    
    def exploit_failure(self, exploit_id: str, reason: str):
        """Log exploit failure"""
        msg = f"FAILED: {exploit_id} - {reason}"
        self.log(msg, LogLevel.ERROR, indent=2)
    
    # ATTACK CHAIN LOGGING
    def attack_path(self, path_id: int, target: str, success_prob: float, num_steps: int):
        """Log potential attack path"""
        msg = f"[PATH {path_id}] → {target} (Success: {success_prob:.0%}, Steps: {num_steps})"
        self.log(msg, LogLevel.STATUS, indent=1)
    
    def attack_step(self, step_num: int, step_type: str, details: str):
        """Log attack chain step"""
        msg = f"└─ {step_type}: {details}"
        self.log(msg, LogLevel.INFO, indent=2)
    
    # CREDENTIAL EXTRACTION LOGGING
    def extraction_method_start(self, method_name: str, description: str = None, requires_admin: bool = False):
        """Log start of credential extraction method"""
        admin_note = " [REQUIRES ADMIN]" if requires_admin else ""
        msg = f"→ {method_name}{admin_note}"
        if description:
            msg += f": {description}"
        self.log(msg, LogLevel.EXTRACTION, indent=1)
        
        self.extraction_methods[method_name] = {
            'started_at': datetime.now(),
            'status': 'running',
            'results': [],
        }
    
    def extraction_method_result(self, method_name: str, credential_type: str, count: int, sample: str = None):
        """Log extraction method results"""
        msg = f"   ✓ Found {count} {credential_type}"
        if sample:
            msg += f" (e.g., {sample})"
        self.log(msg, LogLevel.SUCCESS, indent=2)
        
        if method_name in self.extraction_methods:
            self.extraction_methods[method_name]['results'].append({
                'type': credential_type,
                'count': count,
                'sample': sample
            })
    
    def extraction_method_failure(self, method_name: str, reason: str):
        """Log extraction method failure"""
        msg = f"   ✗ {reason}"
        self.log(msg, LogLevel.WARNING, indent=2)
        
        if method_name in self.extraction_methods:
            self.extraction_methods[method_name]['status'] = 'failed'
            self.extraction_methods[method_name]['error'] = reason
    
    def extraction_method_skipped(self, method_name: str, reason: str):
        """Log skipped extraction method"""
        msg = f"   ⊘ Skipped: {reason}"
        self.log(msg, LogLevel.DEBUG, indent=2)
        
        if method_name in self.extraction_methods:
            self.extraction_methods[method_name]['status'] = 'skipped'
    
    def extraction_summary(self, total_creds: int, by_type: Dict[str, int]):
        """Log credential extraction summary"""
        self.subsection("Credential Extraction Summary:")
        self.log(f"Total credentials extracted: {total_creds}", LogLevel.SUCCESS, indent=2)
        for cred_type, count in by_type.items():
            self.log(f"  • {cred_type}: {count}", LogLevel.INFO, indent=3)
    
    # HASH DUMP LOGGING
    def hashdump_target(self, target: str, platform: str, is_admin: bool):
        """Log hash dump target"""
        admin_status = "ADMIN" if is_admin else "USER"
        msg = f"Target: {target} ({platform}/{admin_status})"
        self.log(msg, LogLevel.WARNING, indent=1)
    
    def hashdump_method_start(self, method: str, registry_path: str = None):
        """Log start of hash dump method"""
        msg = f"→ {method}"
        if registry_path:
            msg += f": {registry_path}"
        self.log(msg, LogLevel.EXTRACTION, indent=1)
    
    def hashdump_hash_found(self, username: str, hash_type: str, hash_preview: str = None):
        """Log found hash"""
        msg = f"   ✓ {username} ({hash_type})"
        if hash_preview:
            msg += f": {hash_preview}..."
        self.log(msg, LogLevel.SUCCESS, indent=2)
    
    def hashdump_summary(self, total_hashes: int, by_type: Dict[str, int]):
        """Log hash dump summary"""
        self.subsection("Hash Dump Summary:")
        self.log(f"Total hashes dumped: {total_hashes}", LogLevel.SUCCESS, indent=2)
        for hash_type, count in by_type.items():
            self.log(f"  • {hash_type}: {count}", LogLevel.INFO, indent=3)
    
    # PERSISTENCE LOGGING
    def persistence_method_start(self, method: str, description: str = None):
        """Log persistence method attempt"""
        msg = f"→ {method}"
        if description:
            msg += f": {description}"
        self.log(msg, LogLevel.PERSISTENCE, indent=1)
        
        self.persistence_methods[method] = {
            'started_at': datetime.now(),
            'status': 'deploying',
        }
    
    def persistence_method_success(self, method: str, location: str = None):
        """Log successful persistence deployment"""
        msg = f"   ✓ Deployed successfully"
        if location:
            msg += f" → {location}"
        self.log(msg, LogLevel.SUCCESS, indent=2)
        
        if method in self.persistence_methods:
            self.persistence_methods[method]['status'] = 'active'
            self.persistence_methods[method]['location'] = location
    
    def persistence_method_failure(self, method: str, reason: str):
        """Log persistence deployment failure"""
        msg = f"   ✗ Failed: {reason}"
        self.log(msg, LogLevel.ERROR, indent=2)
        
        if method in self.persistence_methods:
            self.persistence_methods[method]['status'] = 'failed'
            self.persistence_methods[method]['error'] = reason
    
    def persistence_summary(self, deployed: int, failed: int):
        """Log persistence summary"""
        self.subsection("Persistence Summary:")
        self.log(f"Successfully deployed: {deployed} methods", LogLevel.SUCCESS, indent=2)
        if failed > 0:
            self.log(f"Failed deployments: {failed}", LogLevel.ERROR, indent=2)
    
    # LATERAL MOVEMENT LOGGING
    def lateral_movement_opportunity(self, from_host: str, to_host: str, method: str, confidence: float):
        """Log lateral movement opportunity"""
        msg = f"{from_host} → {to_host} via {method} ({confidence:.0%} confidence)"
        self.log(msg, LogLevel.STATUS, indent=1)
    
    def lateral_movement_attempt(self, from_host: str, to_host: str, credentials: str):
        """Log lateral movement attempt"""
        msg = f"Attempting lateral move: {from_host} → {to_host} ({credentials})"
        self.log(msg, LogLevel.WARNING, indent=1)
    
    def lateral_movement_success(self, from_host: str, to_host: str, session_id: str):
        """Log successful lateral movement"""
        msg = f"SUCCESS: Laterally moved to {to_host}, session: {session_id}"
        self.log(msg, LogLevel.SUCCESS, indent=2)
    
    # NEXT STEPS LOGGING
    def next_steps(self, commands: List[Dict[str, str]]):
        """Log available next steps/commands"""
        self._write("", "info")
        self.section("Next Steps:")
        for cmd in commands:
            syntax = cmd.get('syntax', '')
            description = cmd.get('description', '')
            self.log(f"{syntax:<30} {description}", LogLevel.INFO, indent=1)
    
    # DIVIDERS
    def divider(self, char: str = "=", length: int = 65, title: str = None):
        """Log a divider line"""
        if title:
            self._write(f"{char * ((length - len(title) - 2) // 2)} {title} {char * ((length - len(title) - 2) // 2)}", "phase")
        else:
            self._write(char * length, "phase")
    
    def error_box(self, error_msg: str, title: str = "ERROR"):
        """Log an error in a box"""
        self._write("", "error")
        self.divider(char="!", title=title)
        self.log(error_msg, LogLevel.ERROR)
        self.divider(char="!")
        self._write("", "error")
    
    def success_box(self, success_msg: str, title: str = "SUCCESS"):
        """Log a success message in a box"""
        self._write("", "success")
        self.divider(char="=", title=title)
        self.log(success_msg, LogLevel.SUCCESS)
        self.divider(char="=")
        self._write("", "success")
