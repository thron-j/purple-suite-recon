#!/usr/bin/env python3
"""
cvss_intel.py - CVSS Intelligence & Sigma→CVE→Exploit Mapping
================================================================
Complete CVE intelligence database with:
- CVSS 3.1 scoring for prioritization
- Sigma rule → CVE correlation
- CVE → Exploit module mapping
- Automatic exploit chain recommendation
- EPSS (Exploit Prediction Scoring System) integration

This brings Purple Suite into the SIEM world with signature-based attack mapping.
"""

import re
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class CVSSSeverity(Enum):
    """CVSS Severity levels"""
    CRITICAL = "CRITICAL"  # 9.0-10.0
    HIGH = "HIGH"          # 7.0-8.9
    MEDIUM = "MEDIUM"      # 4.0-6.9
    LOW = "LOW"            # 0.1-3.9
    NONE = "NONE"          # 0.0


@dataclass
class CVSSVector:
    """CVSS 3.1 Vector breakdown"""
    # Attack Vector
    av: str = "N"  # N=Network, A=Adjacent, L=Local, P=Physical

    # Attack Complexity
    ac: str = "L"  # L=Low, H=High

    # Privileges Required
    pr: str = "N"  # N=None, L=Low, H=High

    # User Interaction
    ui: str = "N"  # N=None, R=Required

    # Scope
    s: str = "U"   # U=Unchanged, C=Changed

    # Confidentiality Impact
    c: str = "H"   # N=None, L=Low, H=High

    # Integrity Impact
    i: str = "H"   # N=None, L=Low, H=High

    # Availability Impact
    a: str = "H"   # N=None, L=Low, H=High

    def to_string(self) -> str:
        """Convert to CVSS vector string"""
        return f"CVSS:3.1/AV:{self.av}/AC:{self.ac}/PR:{self.pr}/UI:{self.ui}/S:{self.s}/C:{self.c}/I:{self.i}/A:{self.a}"


@dataclass
class CVEEntry:
    """Complete CVE entry with intelligence"""
    cve_id: str
    description: str
    cvss_score: float
    cvss_vector: CVSSVector
    severity: CVSSSeverity

    # EPSS - Exploit Prediction Scoring System
    epss_score: float = 0.0  # 0-1, probability of exploitation
    epss_percentile: float = 0.0

    # Affected products
    products: List[str] = field(default_factory=list)
    versions: Dict[str, str] = field(default_factory=dict)  # product -> version_constraint

    # Exploitation info
    exploited_in_wild: bool = False
    exploit_available: bool = False
    exploit_maturity: str = "unproven"  # unproven, poc, functional, high

    # Related
    cwe_ids: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    exploit_modules: List[str] = field(default_factory=list)
    sigma_rules: List[str] = field(default_factory=list)

    # Dates
    published: str = ""
    last_modified: str = ""


@dataclass
class SigmaRule:
    """Sigma detection rule"""
    rule_id: str
    title: str
    description: str
    status: str = "experimental"  # experimental, testing, stable
    level: str = "medium"  # informational, low, medium, high, critical
    logsource: Dict[str, str] = field(default_factory=dict)
    detection: Dict = field(default_factory=dict)
    cve_ids: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)


@dataclass
class ExploitModule:
    """Exploit module reference"""
    module_id: str
    name: str
    description: str
    cve_ids: List[str] = field(default_factory=list)
    reliability: str = "average"  # low, average, good, excellent
    platform: str = "multi"
    arch: str = "any"
    privileged: bool = False
    disclosure_date: str = ""
    targets: List[Dict] = field(default_factory=list)
    payloads: List[str] = field(default_factory=list)


# ============================================================================
# CVE DATABASE - High-Value Vulnerabilities with Full Intelligence
# ============================================================================

CVE_DATABASE: Dict[str, CVEEntry] = {
    # -------------------------------------------------------------------------
    # CRITICAL - Remote Code Execution (RCE)
    # -------------------------------------------------------------------------
    'CVE-2017-0144': CVEEntry(
        cve_id='CVE-2017-0144',
        description='Windows SMB Remote Code Execution (EternalBlue)',
        cvss_score=9.8,
        cvss_vector=CVSSVector(av='N', ac='L', pr='N', ui='N', s='U', c='H', i='H', a='H'),
        severity=CVSSSeverity.CRITICAL,
        epss_score=0.975,
        epss_percentile=99.9,
        products=['windows_7', 'windows_server_2008', 'windows_server_2012', 'windows_10'],
        versions={'smb': '<= 1.0'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='high',
        cwe_ids=['CWE-119', 'CWE-120'],
        mitre_techniques=['T1210', 'T1021.002'],
        exploit_modules=['exploit/windows/smb/ms17_010_eternalblue', 'exploit/windows/smb/ms17_010_psexec'],
        sigma_rules=['win_exploit_eternalblue', 'win_smb_ms17_010'],
        published='2017-03-14'
    ),
    'CVE-2021-44228': CVEEntry(
        cve_id='CVE-2021-44228',
        description='Apache Log4j2 Remote Code Execution (Log4Shell)',
        cvss_score=10.0,
        cvss_vector=CVSSVector(av='N', ac='L', pr='N', ui='N', s='C', c='H', i='H', a='H'),
        severity=CVSSSeverity.CRITICAL,
        epss_score=0.976,
        epss_percentile=99.9,
        products=['log4j', 'apache', 'java_application'],
        versions={'log4j': '2.0-beta9 - 2.14.1'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='high',
        cwe_ids=['CWE-502', 'CWE-400', 'CWE-917'],
        mitre_techniques=['T1190', 'T1059'],
        exploit_modules=['exploit/multi/http/log4shell_header_injection'],
        sigma_rules=['log4shell_exploitation', 'java_jndi_injection'],
        published='2021-12-09'
    ),
    'CVE-2019-0708': CVEEntry(
        cve_id='CVE-2019-0708',
        description='Windows Remote Desktop Services RCE (BlueKeep)',
        cvss_score=9.8,
        cvss_vector=CVSSVector(av='N', ac='L', pr='N', ui='N', s='U', c='H', i='H', a='H'),
        severity=CVSSSeverity.CRITICAL,
        epss_score=0.974,
        epss_percentile=99.8,
        products=['windows_7', 'windows_server_2008'],
        versions={'rdp': '<= 3389'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='high',
        cwe_ids=['CWE-416'],
        mitre_techniques=['T1210', 'T1021.001'],
        exploit_modules=['exploit/windows/rdp/cve_2019_0708_bluekeep_rce'],
        sigma_rules=['win_exploit_bluekeep', 'win_rdp_bluekeep'],
        published='2019-05-14'
    ),
    'CVE-2020-1472': CVEEntry(
        cve_id='CVE-2020-1472',
        description='Netlogon Elevation of Privilege (Zerologon)',
        cvss_score=10.0,
        cvss_vector=CVSSVector(av='N', ac='L', pr='N', ui='N', s='C', c='H', i='H', a='H'),
        severity=CVSSSeverity.CRITICAL,
        epss_score=0.972,
        epss_percentile=99.7,
        products=['windows_server'],
        versions={'netlogon': 'all'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='high',
        cwe_ids=['CWE-330'],
        mitre_techniques=['T1068', 'T1078'],
        exploit_modules=['exploit/windows/dcerpc/zerologon'],
        sigma_rules=['win_zerologon_exploitation', 'win_dc_zerologon'],
        published='2020-08-11'
    ),
    'CVE-2021-26855': CVEEntry(
        cve_id='CVE-2021-26855',
        description='Microsoft Exchange Server SSRF (ProxyLogon)',
        cvss_score=9.8,
        cvss_vector=CVSSVector(av='N', ac='L', pr='N', ui='N', s='U', c='H', i='H', a='H'),
        severity=CVSSSeverity.CRITICAL,
        epss_score=0.973,
        epss_percentile=99.8,
        products=['exchange_2013', 'exchange_2016', 'exchange_2019'],
        versions={'exchange': '< CU23'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='high',
        cwe_ids=['CWE-918'],
        mitre_techniques=['T1190', 'T1505.003'],
        exploit_modules=['exploit/windows/http/exchange_proxylogon_rce'],
        sigma_rules=['exchange_proxylogon', 'webshell_exchange'],
        published='2021-03-02'
    ),
    'CVE-2021-34473': CVEEntry(
        cve_id='CVE-2021-34473',
        description='Microsoft Exchange Server RCE (ProxyShell)',
        cvss_score=9.8,
        cvss_vector=CVSSVector(av='N', ac='L', pr='N', ui='N', s='U', c='H', i='H', a='H'),
        severity=CVSSSeverity.CRITICAL,
        epss_score=0.974,
        epss_percentile=99.8,
        products=['exchange_2013', 'exchange_2016', 'exchange_2019'],
        versions={'exchange': '< July 2021 update'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='high',
        cwe_ids=['CWE-918', 'CWE-287'],
        mitre_techniques=['T1190'],
        exploit_modules=['exploit/windows/http/exchange_proxyshell_rce'],
        sigma_rules=['exchange_proxyshell', 'webshell_exchange'],
        published='2021-07-13'
    ),
    'CVE-2023-22515': CVEEntry(
        cve_id='CVE-2023-22515',
        description='Atlassian Confluence Authentication Bypass',
        cvss_score=10.0,
        cvss_vector=CVSSVector(av='N', ac='L', pr='N', ui='N', s='C', c='H', i='H', a='H'),
        severity=CVSSSeverity.CRITICAL,
        epss_score=0.95,
        epss_percentile=99.5,
        products=['confluence_data_center', 'confluence_server'],
        versions={'confluence': '8.0.0 - 8.5.1'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='high',
        cwe_ids=['CWE-287'],
        mitre_techniques=['T1190', 'T1078'],
        exploit_modules=['exploit/multi/http/confluence_auth_bypass_rce'],
        sigma_rules=['confluence_auth_bypass'],
        published='2023-10-04'
    ),
    'CVE-2024-3094': CVEEntry(
        cve_id='CVE-2024-3094',
        description='XZ Utils Backdoor (Supply Chain)',
        cvss_score=10.0,
        cvss_vector=CVSSVector(av='N', ac='L', pr='N', ui='N', s='C', c='H', i='H', a='H'),
        severity=CVSSSeverity.CRITICAL,
        epss_score=0.90,
        epss_percentile=99.0,
        products=['xz', 'liblzma'],
        versions={'xz': '5.6.0 - 5.6.1'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='functional',
        cwe_ids=['CWE-506'],
        mitre_techniques=['T1195.002'],
        exploit_modules=[],
        sigma_rules=['linux_xz_backdoor'],
        published='2024-03-29'
    ),
    'CVE-2024-1709': CVEEntry(
        cve_id='CVE-2024-1709',
        description='ConnectWise ScreenConnect Authentication Bypass',
        cvss_score=10.0,
        cvss_vector=CVSSVector(av='N', ac='L', pr='N', ui='N', s='C', c='H', i='H', a='H'),
        severity=CVSSSeverity.CRITICAL,
        epss_score=0.96,
        epss_percentile=99.6,
        products=['screenconnect'],
        versions={'screenconnect': '< 23.9.8'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='high',
        cwe_ids=['CWE-288'],
        mitre_techniques=['T1190'],
        exploit_modules=['exploit/multi/http/screenconnect_auth_bypass'],
        sigma_rules=['screenconnect_auth_bypass'],
        published='2024-02-19'
    ),

    # -------------------------------------------------------------------------
    # HIGH - Privilege Escalation & Lateral Movement
    # -------------------------------------------------------------------------
    'CVE-2021-1675': CVEEntry(
        cve_id='CVE-2021-1675',
        description='Windows Print Spooler RCE (PrintNightmare)',
        cvss_score=8.8,
        cvss_vector=CVSSVector(av='N', ac='L', pr='L', ui='N', s='U', c='H', i='H', a='H'),
        severity=CVSSSeverity.HIGH,
        epss_score=0.95,
        epss_percentile=99.4,
        products=['windows'],
        versions={'print_spooler': 'all'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='high',
        cwe_ids=['CWE-269'],
        mitre_techniques=['T1068'],
        exploit_modules=['exploit/windows/dcerpc/cve_2021_1675_printnightmare'],
        sigma_rules=['win_printnightmare', 'win_spoolsv_exploit'],
        published='2021-06-08'
    ),
    'CVE-2022-26134': CVEEntry(
        cve_id='CVE-2022-26134',
        description='Atlassian Confluence OGNL Injection RCE',
        cvss_score=9.8,
        cvss_vector=CVSSVector(av='N', ac='L', pr='N', ui='N', s='U', c='H', i='H', a='H'),
        severity=CVSSSeverity.CRITICAL,
        epss_score=0.974,
        epss_percentile=99.8,
        products=['confluence_data_center', 'confluence_server'],
        versions={'confluence': '< 7.4.17'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='high',
        cwe_ids=['CWE-917'],
        mitre_techniques=['T1190', 'T1059'],
        exploit_modules=['exploit/multi/http/confluence_ognl_injection'],
        sigma_rules=['confluence_ognl_injection'],
        published='2022-06-02'
    ),
    'CVE-2022-22965': CVEEntry(
        cve_id='CVE-2022-22965',
        description='Spring Framework RCE (Spring4Shell)',
        cvss_score=9.8,
        cvss_vector=CVSSVector(av='N', ac='L', pr='N', ui='N', s='U', c='H', i='H', a='H'),
        severity=CVSSSeverity.CRITICAL,
        epss_score=0.97,
        epss_percentile=99.6,
        products=['spring_framework'],
        versions={'spring': '< 5.3.18'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='functional',
        cwe_ids=['CWE-94'],
        mitre_techniques=['T1190', 'T1059'],
        exploit_modules=['exploit/multi/http/spring4shell'],
        sigma_rules=['spring4shell_exploitation'],
        published='2022-03-31'
    ),
    'CVE-2023-0669': CVEEntry(
        cve_id='CVE-2023-0669',
        description='Fortra GoAnywhere MFT RCE',
        cvss_score=7.2,
        cvss_vector=CVSSVector(av='N', ac='L', pr='H', ui='N', s='U', c='H', i='H', a='H'),
        severity=CVSSSeverity.HIGH,
        epss_score=0.96,
        epss_percentile=99.5,
        products=['goanywhere_mft'],
        versions={'goanywhere': '< 7.1.2'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='high',
        cwe_ids=['CWE-502'],
        mitre_techniques=['T1190'],
        exploit_modules=['exploit/multi/http/goanywhere_mft_rce'],
        sigma_rules=['goanywhere_rce'],
        published='2023-02-01'
    ),
    'CVE-2023-27350': CVEEntry(
        cve_id='CVE-2023-27350',
        description='PaperCut MF/NG Authentication Bypass RCE',
        cvss_score=9.8,
        cvss_vector=CVSSVector(av='N', ac='L', pr='N', ui='N', s='U', c='H', i='H', a='H'),
        severity=CVSSSeverity.CRITICAL,
        epss_score=0.97,
        epss_percentile=99.7,
        products=['papercut_mf', 'papercut_ng'],
        versions={'papercut': '< 22.1.3'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='high',
        cwe_ids=['CWE-287'],
        mitre_techniques=['T1190'],
        exploit_modules=['exploit/multi/http/papercut_mf_rce'],
        sigma_rules=['papercut_auth_bypass'],
        published='2023-03-08'
    ),

    # -------------------------------------------------------------------------
    # Additional High-Value CVEs
    # -------------------------------------------------------------------------
    'CVE-2023-46805': CVEEntry(
        cve_id='CVE-2023-46805',
        description='Ivanti Connect Secure Authentication Bypass',
        cvss_score=8.2,
        cvss_vector=CVSSVector(av='N', ac='L', pr='N', ui='N', s='U', c='H', i='L', a='N'),
        severity=CVSSSeverity.HIGH,
        epss_score=0.95,
        epss_percentile=99.4,
        products=['ivanti_connect_secure', 'ivanti_policy_secure'],
        versions={'ivanti': '9.x, 22.x'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='high',
        cwe_ids=['CWE-287'],
        mitre_techniques=['T1190'],
        exploit_modules=['exploit/multi/http/ivanti_connect_secure_rce'],
        sigma_rules=['ivanti_auth_bypass'],
        published='2024-01-10'
    ),
    'CVE-2024-21887': CVEEntry(
        cve_id='CVE-2024-21887',
        description='Ivanti Connect Secure Command Injection',
        cvss_score=9.1,
        cvss_vector=CVSSVector(av='N', ac='L', pr='H', ui='N', s='C', c='H', i='H', a='H'),
        severity=CVSSSeverity.CRITICAL,
        epss_score=0.96,
        epss_percentile=99.5,
        products=['ivanti_connect_secure'],
        versions={'ivanti': '9.x, 22.x'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='high',
        cwe_ids=['CWE-77'],
        mitre_techniques=['T1190', 'T1059'],
        exploit_modules=['exploit/multi/http/ivanti_connect_secure_rce_cve_2024_21887'],
        sigma_rules=['ivanti_command_injection'],
        published='2024-01-10'
    ),
    'CVE-2024-0012': CVEEntry(
        cve_id='CVE-2024-0012',
        description='Palo Alto Networks PAN-OS Authentication Bypass',
        cvss_score=9.8,
        cvss_vector=CVSSVector(av='N', ac='L', pr='N', ui='N', s='U', c='H', i='H', a='H'),
        severity=CVSSSeverity.CRITICAL,
        epss_score=0.95,
        epss_percentile=99.4,
        products=['pan_os'],
        versions={'pan_os': '< 11.1.2-h3'},
        exploited_in_wild=True,
        exploit_available=True,
        exploit_maturity='functional',
        cwe_ids=['CWE-287'],
        mitre_techniques=['T1190'],
        exploit_modules=['exploit/multi/http/panos_auth_bypass'],
        sigma_rules=['panos_auth_bypass'],
        published='2024-11-18'
    ),
}


# ============================================================================
# SIGMA RULE DATABASE
# ============================================================================

SIGMA_RULES: Dict[str, SigmaRule] = {
    'win_exploit_eternalblue': SigmaRule(
        rule_id='5c5aa6b3-5c5d-4e1e-8b9c-5d5e5f6a6b7c',
        title='EternalBlue Exploitation Attempt',
        description='Detects exploitation of MS17-010 (EternalBlue)',
        status='stable',
        level='critical',
        logsource={'product': 'windows', 'service': 'security'},
        detection={'EventID': [4625, 4648], 'TargetPort': 445},
        cve_ids=['CVE-2017-0144'],
        mitre_techniques=['T1210', 'T1021.002'],
        tags=['attack.lateral_movement', 'attack.execution']
    ),
    'log4shell_exploitation': SigmaRule(
        rule_id='6d6bb6c4-6d6e-5f2f-9c0d-6e6f6g7b7c8d',
        title='Log4Shell JNDI Injection Attempt',
        description='Detects Log4j2 JNDI injection attempts',
        status='stable',
        level='critical',
        logsource={'product': 'webserver'},
        detection={'keywords': ['${jndi:ldap://', '${jndi:rmi://', '${jndi:dns://']},
        cve_ids=['CVE-2021-44228'],
        mitre_techniques=['T1190', 'T1059'],
        tags=['attack.initial_access', 'attack.execution']
    ),
    'win_zerologon_exploitation': SigmaRule(
        rule_id='7e7cc7d5-7e7f-6g3g-0d1e-7f7g7h8c8d9e',
        title='Zerologon Exploitation Attempt',
        description='Detects Netlogon exploitation attempts',
        status='stable',
        level='critical',
        logsource={'product': 'windows', 'service': 'security'},
        detection={'EventID': 4742, 'PasswordLastSet': 'null'},
        cve_ids=['CVE-2020-1472'],
        mitre_techniques=['T1068'],
        tags=['attack.privilege_escalation']
    ),
    'win_printnightmare': SigmaRule(
        rule_id='8f8dd8e6-8f8g-7h4h-1e2f-8g8h8i9d9e0f',
        title='PrintNightmare Exploitation',
        description='Detects Print Spooler exploitation',
        status='stable',
        level='high',
        logsource={'product': 'windows', 'service': 'system'},
        detection={'EventID': 7031, 'param1': 'Spooler'},
        cve_ids=['CVE-2021-1675'],
        mitre_techniques=['T1068'],
        tags=['attack.privilege_escalation']
    ),
    'exchange_proxylogon': SigmaRule(
        rule_id='9g9ee9f7-9g9h-8i5i-2f3g-9h9i9j0e0f1g',
        title='ProxyLogon Exploitation Attempt',
        description='Detects Exchange Server SSRF exploitation',
        status='stable',
        level='critical',
        logsource={'product': 'exchange'},
        detection={'uri': ['/ecp/DDI/DDIService.svc', '/autodiscover/autodiscover.json']},
        cve_ids=['CVE-2021-26855'],
        mitre_techniques=['T1190'],
        tags=['attack.initial_access']
    ),
}


# ============================================================================
# EXPLOIT MODULE DATABASE
# ============================================================================

EXPLOIT_MODULES: Dict[str, ExploitModule] = {
    'exploit/windows/smb/ms17_010_eternalblue': ExploitModule(
        module_id='exploit/windows/smb/ms17_010_eternalblue',
        name='EternalBlue SMB Remote Windows Kernel Pool Corruption',
        description='Exploits buffer overflow in SMBv1 to gain SYSTEM',
        cve_ids=['CVE-2017-0144'],
        reliability='excellent',
        platform='windows',
        privileged=True,
        disclosure_date='2017-03-14',
        targets=[
            {'id': 0, 'name': 'Windows 7'},
            {'id': 1, 'name': 'Windows Server 2008 R2'},
            {'id': 2, 'name': 'Windows 8.1'},
        ],
        payloads=['windows/x64/meterpreter/reverse_tcp', 'windows/x64/shell_reverse_tcp']
    ),
    'exploit/multi/http/log4shell_header_injection': ExploitModule(
        module_id='exploit/multi/http/log4shell_header_injection',
        name='Log4j JNDI Injection via HTTP Headers',
        description='Exploits Log4j2 JNDI lookup vulnerability',
        cve_ids=['CVE-2021-44228'],
        reliability='excellent',
        platform='multi',
        privileged=False,
        disclosure_date='2021-12-09',
        payloads=['java/meterpreter/reverse_tcp', 'cmd/unix/reverse_bash']
    ),
    'exploit/windows/rdp/cve_2019_0708_bluekeep_rce': ExploitModule(
        module_id='exploit/windows/rdp/cve_2019_0708_bluekeep_rce',
        name='BlueKeep RDP RCE',
        description='Exploits CVE-2019-0708 for pre-auth RCE',
        cve_ids=['CVE-2019-0708'],
        reliability='good',
        platform='windows',
        privileged=True,
        disclosure_date='2019-05-14',
        payloads=['windows/x64/meterpreter/reverse_tcp']
    ),
    'exploit/windows/dcerpc/zerologon': ExploitModule(
        module_id='exploit/windows/dcerpc/zerologon',
        name='Zerologon Netlogon Privilege Escalation',
        description='Exploits CVE-2020-1472 to reset DC password',
        cve_ids=['CVE-2020-1472'],
        reliability='excellent',
        platform='windows',
        privileged=True,
        disclosure_date='2020-09-11',
        payloads=[]  # No payload needed - resets password
    ),
}


class CVSSCalculator:
    """CVSS 3.1 Score Calculator"""

    # CVSS 3.1 Weights
    WEIGHTS = {
        'AV': {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.2},
        'AC': {'L': 0.77, 'H': 0.44},
        'PR': {
            'U': {'N': 0.85, 'L': 0.62, 'H': 0.27},
            'C': {'N': 0.85, 'L': 0.68, 'H': 0.5}
        },
        'UI': {'N': 0.85, 'R': 0.62},
        'C': {'N': 0, 'L': 0.22, 'H': 0.56},
        'I': {'N': 0, 'L': 0.22, 'H': 0.56},
        'A': {'N': 0, 'L': 0.22, 'H': 0.56}
    }

    @staticmethod
    def calculate(vector: CVSSVector) -> float:
        """Calculate CVSS 3.1 base score"""
        w = CVSSCalculator.WEIGHTS

        # Impact sub-score
        isc_base = 1 - ((1 - w['C'][vector.c]) * (1 - w['I'][vector.i]) * (1 - w['A'][vector.a]))

        if vector.s == 'U':
            impact = 6.42 * isc_base
        else:
            impact = 7.52 * (isc_base - 0.029) - 3.25 * pow(isc_base - 0.02, 15)

        # Exploitability sub-score
        pr_weight = w['PR']['C' if vector.s == 'C' else 'U'][vector.pr]
        exploitability = 8.22 * w['AV'][vector.av] * w['AC'][vector.ac] * pr_weight * w['UI'][vector.ui]

        # Base score
        if impact <= 0:
            return 0.0

        if vector.s == 'U':
            score = min(impact + exploitability, 10)
        else:
            score = min(1.08 * (impact + exploitability), 10)

        return round(score, 1)

    @staticmethod
    def get_severity(score: float) -> CVSSSeverity:
        """Get severity level from score"""
        if score >= 9.0:
            return CVSSSeverity.CRITICAL
        elif score >= 7.0:
            return CVSSSeverity.HIGH
        elif score >= 4.0:
            return CVSSSeverity.MEDIUM
        elif score > 0:
            return CVSSSeverity.LOW
        return CVSSSeverity.NONE


class CVSSIntelligence:
    """
    CVSS Intelligence Engine

    Provides:
    - CVE lookup and prioritization
    - Sigma → CVE → Exploit mapping
    - CVSS-based exploit chain recommendation
    - EPSS integration for real-world exploitability
    """

    def __init__(self):
        self.cves = CVE_DATABASE
        self.sigma_rules = SIGMA_RULES
        self.exploits = EXPLOIT_MODULES
        self.calculator = CVSSCalculator()

    def lookup_cve(self, cve_id: str) -> Optional[CVEEntry]:
        """Lookup CVE by ID"""
        return self.cves.get(cve_id.upper())

    def search_cves(self, product: str = None, min_cvss: float = 0.0,
                    exploited_only: bool = False) -> List[CVEEntry]:
        """Search CVEs by criteria"""
        results = []

        for cve in self.cves.values():
            if min_cvss > 0 and cve.cvss_score < min_cvss:
                continue
            if exploited_only and not cve.exploited_in_wild:
                continue
            if product:
                if not any(product.lower() in p.lower() for p in cve.products):
                    continue
            results.append(cve)

        # Sort by CVSS score descending
        results.sort(key=lambda x: (x.cvss_score, x.epss_score), reverse=True)
        return results

    def get_exploits_for_cve(self, cve_id: str) -> List[ExploitModule]:
        """Get exploit modules for a CVE"""
        cve = self.lookup_cve(cve_id)
        if not cve:
            return []

        return [
            self.exploits[mod_id]
            for mod_id in cve.exploit_modules
            if mod_id in self.exploits
        ]

    def get_sigma_rules_for_cve(self, cve_id: str) -> List[SigmaRule]:
        """Get Sigma detection rules for a CVE"""
        cve = self.lookup_cve(cve_id)
        if not cve:
            return []

        return [
            self.sigma_rules[rule_id]
            for rule_id in cve.sigma_rules
            if rule_id in self.sigma_rules
        ]

    def map_service_to_cves(self, service: str, version: str = None) -> List[CVEEntry]:
        """Map service/version to applicable CVEs"""
        service_lower = service.lower()
        results = []

        for cve in self.cves.values():
            for product in cve.products:
                if service_lower in product.lower():
                    # TODO: Version matching logic
                    results.append(cve)
                    break

        results.sort(key=lambda x: x.cvss_score, reverse=True)
        return results

    def prioritize_by_cvss(self, cve_ids: List[str]) -> List[Tuple[str, float, CVSSSeverity]]:
        """Prioritize CVE list by CVSS score"""
        prioritized = []

        for cve_id in cve_ids:
            cve = self.lookup_cve(cve_id)
            if cve:
                prioritized.append((cve.cve_id, cve.cvss_score, cve.severity))

        prioritized.sort(key=lambda x: x[1], reverse=True)
        return prioritized

    def prioritize_by_epss(self, cve_ids: List[str]) -> List[Tuple[str, float, float]]:
        """Prioritize by EPSS (real-world exploitability)"""
        prioritized = []

        for cve_id in cve_ids:
            cve = self.lookup_cve(cve_id)
            if cve:
                prioritized.append((cve.cve_id, cve.epss_score, cve.epss_percentile))

        prioritized.sort(key=lambda x: x[1], reverse=True)
        return prioritized

    def recommend_exploit_chain(self, target_services: List[Dict]) -> List[Dict]:
        """
        Recommend optimal exploit chain based on discovered services

        Returns ranked list of exploitation paths
        """
        chains = []

        for service_info in target_services:
            service = service_info.get('service', '')
            version = service_info.get('version', '')
            port = service_info.get('port', 0)

            cves = self.map_service_to_cves(service, version)

            for cve in cves[:3]:  # Top 3 CVEs per service
                exploits = self.get_exploits_for_cve(cve.cve_id)

                for exploit in exploits:
                    chains.append({
                        'service': service,
                        'port': port,
                        'version': version,
                        'cve': cve.cve_id,
                        'cvss': cve.cvss_score,
                        'severity': cve.severity.value,
                        'epss': cve.epss_score,
                        'exploit': exploit.module_id,
                        'reliability': exploit.reliability,
                        'exploited_in_wild': cve.exploited_in_wild,
                        'mitre_techniques': cve.mitre_techniques,
                        'priority_score': self._calculate_priority(cve, exploit)
                    })

        # Sort by priority score
        chains.sort(key=lambda x: x['priority_score'], reverse=True)
        return chains

    def _calculate_priority(self, cve: CVEEntry, exploit: ExploitModule) -> float:
        """Calculate exploitation priority score"""
        score = 0.0

        # CVSS contributes 40%
        score += (cve.cvss_score / 10) * 0.4

        # EPSS contributes 30%
        score += cve.epss_score * 0.3

        # Exploit reliability contributes 20%
        reliability_scores = {'excellent': 1.0, 'good': 0.8, 'average': 0.6, 'low': 0.3}
        score += reliability_scores.get(exploit.reliability, 0.5) * 0.2

        # In-the-wild exploitation contributes 10%
        if cve.exploited_in_wild:
            score += 0.1

        return round(score, 3)

    def generate_attack_surface_report(self, services: List[Dict]) -> Dict:
        """Generate attack surface report with CVSS prioritization"""
        chains = self.recommend_exploit_chain(services)

        # Group by severity
        by_severity = {sev.value: [] for sev in CVSSSeverity}
        for chain in chains:
            by_severity[chain['severity']].append(chain)

        return {
            'total_vulns': len(chains),
            'critical': len(by_severity['CRITICAL']),
            'high': len(by_severity['HIGH']),
            'medium': len(by_severity['MEDIUM']),
            'low': len(by_severity['LOW']),
            'top_chains': chains[:10],
            'by_severity': by_severity,
            'mitre_coverage': self._get_mitre_coverage(chains),
        }

    def _get_mitre_coverage(self, chains: List[Dict]) -> Dict[str, int]:
        """Get MITRE ATT&CK technique coverage"""
        coverage = {}
        for chain in chains:
            for tech in chain.get('mitre_techniques', []):
                coverage[tech] = coverage.get(tech, 0) + 1
        return coverage


def get_cve_intel(cve_id: str) -> Optional[CVEEntry]:
    """Quick CVE lookup"""
    intel = CVSSIntelligence()
    return intel.lookup_cve(cve_id)


def prioritize_vulnerabilities(cve_ids: List[str]) -> List[Tuple[str, float, CVSSSeverity]]:
    """Prioritize vulnerabilities by CVSS"""
    intel = CVSSIntelligence()
    return intel.prioritize_by_cvss(cve_ids)


def map_to_exploits(cve_id: str) -> List[ExploitModule]:
    """Map CVE to available exploits"""
    intel = CVSSIntelligence()
    return intel.get_exploits_for_cve(cve_id)


if __name__ == "__main__":
    print("=" * 60)
    print("CVSS Intelligence - Sigma → CVE → Exploit Mapping")
    print("=" * 60)

    intel = CVSSIntelligence()

    # Demo CVE lookup
    print("\n[*] Top Critical CVEs:")
    critical = intel.search_cves(min_cvss=9.0, exploited_only=True)
    for cve in critical[:5]:
        print(f"    {cve.cve_id}: {cve.cvss_score} ({cve.severity.value})")
        print(f"        EPSS: {cve.epss_score:.1%} - {cve.description[:50]}...")
        if cve.exploit_modules:
            print(f"        Exploits: {', '.join(cve.exploit_modules[:2])}")

    # Demo service mapping
    print("\n[*] Mapping SMB service to CVEs:")
    smb_cves = intel.map_service_to_cves('smb')
    for cve in smb_cves[:3]:
        print(f"    {cve.cve_id}: {cve.cvss_score}")

    # Demo exploit chain
    print("\n[*] Exploit Chain Recommendation:")
    services = [
        {'service': 'smb', 'port': 445, 'version': '1.0'},
        {'service': 'rdp', 'port': 3389, 'version': ''},
        {'service': 'http', 'port': 80, 'version': 'Apache/2.4.49'}
    ]
    chains = intel.recommend_exploit_chain(services)
    for chain in chains[:3]:
        print(f"    [{chain['priority_score']:.3f}] {chain['cve']} -> {chain['exploit']}")
