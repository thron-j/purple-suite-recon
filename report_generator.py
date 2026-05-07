#!/usr/bin/env python3
"""
Purple Suite - World-Class Report Generator

Two Report Layers:
- Executive: 2-3 pages, impact, business risk, top 5 issues, attack story
- Technical: Full host list, CVEs, evidence, fixes, standards mapping (CIS, NIST, ISO)

One-Click Export:
- HTML (styled, print-ready)
- PDF (via HTML)
- JSON/CSV (SIEM import)

Story Mode:
- Timeline view of attack chain
- Time-ordered from first packet to final objective
"""

import json
import csv
import io
import base64
import os
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field, asdict
import html

try:
    from advanced_export import AdvancedExporter
except ImportError:
    AdvancedExporter = None


# ═══════════════════════════════════════════════════════════════════════════════
# STANDARDS MAPPING (CIS, NIST, ISO 27001)
# ═══════════════════════════════════════════════════════════════════════════════

STANDARDS_MAPPING = {
    # CVE/Vulnerability Type -> Standards Controls
    'unpatched_software': {
        'CIS': ['CIS Control 7: Continuous Vulnerability Management'],
        'NIST': ['SI-2: Flaw Remediation', 'CM-3: Configuration Change Control'],
        'ISO27001': ['A.12.6.1: Management of technical vulnerabilities'],
    },
    'weak_authentication': {
        'CIS': ['CIS Control 5: Account Management', 'CIS Control 6: Access Control Management'],
        'NIST': ['IA-5: Authenticator Management', 'AC-2: Account Management'],
        'ISO27001': ['A.9.2.1: User registration and de-registration', 'A.9.4.3: Password management system'],
    },
    'misconfiguration': {
        'CIS': ['CIS Control 4: Secure Configuration'],
        'NIST': ['CM-6: Configuration Settings', 'CM-2: Baseline Configuration'],
        'ISO27001': ['A.12.1.1: Documented operating procedures'],
    },
    'exposed_service': {
        'CIS': ['CIS Control 12: Network Infrastructure Management'],
        'NIST': ['SC-7: Boundary Protection', 'AC-17: Remote Access'],
        'ISO27001': ['A.13.1.1: Network controls'],
    },
    'credential_exposure': {
        'CIS': ['CIS Control 16: Application Software Security'],
        'NIST': ['IA-5: Authenticator Management'],
        'ISO27001': ['A.9.4.3: Password management system'],
    },
    'missing_encryption': {
        'CIS': ['CIS Control 3: Data Protection'],
        'NIST': ['SC-8: Transmission Confidentiality', 'SC-28: Protection of Information at Rest'],
        'ISO27001': ['A.10.1.1: Policy on the use of cryptographic controls'],
    },
    'lateral_movement_risk': {
        'CIS': ['CIS Control 13: Network Monitoring and Defense'],
        'NIST': ['SI-4: Information System Monitoring', 'AC-4: Information Flow Enforcement'],
        'ISO27001': ['A.13.1.3: Segregation in networks'],
    },
}

SEVERITY_COLORS = {
    'CRITICAL': '#dc2626',
    'HIGH': '#ea580c',
    'MEDIUM': '#ca8a04',
    'LOW': '#16a34a',
    'INFO': '#2563eb',
}

RISK_LABELS = {
    9: ('CRITICAL', 'Immediate action required'),
    7: ('HIGH', 'Address within 24-48 hours'),
    5: ('MEDIUM', 'Address within 1-2 weeks'),
    3: ('LOW', 'Address within 30 days'),
    0: ('INFO', 'Informational finding'),
}


@dataclass
class AttackEvent:
    """Single event in the attack timeline"""
    timestamp: str
    phase: str  # recon, initial_access, execution, lateral, persistence, exfil
    action: str
    target: str
    result: str
    technique: str = ""  # MITRE ATT&CK
    evidence: str = ""
    risk_delta: float = 0.0  # Risk score change


@dataclass
class Finding:
    """Security finding for report"""
    id: str
    title: str
    severity: str
    cvss: float
    description: str
    affected_hosts: List[str]
    evidence: str
    remediation: str
    standards: Dict[str, List[str]] = field(default_factory=dict)
    cve_ids: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)


class ReportGenerator:
    """
    World-Class Report Generator

    Produces board-ready executive reports and detailed technical reports.
    """

    def __init__(self, scan_data: Dict, orchestrator_state: Any = None):
        self.scan_data = scan_data
        self.state = orchestrator_state
        self.timeline: List[AttackEvent] = []
        self.findings: List[Finding] = []
        self.generated_at = datetime.now()
        self.report_id = f"PS-{self.generated_at.strftime('%Y%m%d-%H%M%S')}"

        # Extract data from orchestrator state if available
        if orchestrator_state:
            self._extract_orchestrator_data()

    def _extract_orchestrator_data(self):
        """Extract comprehensive data from orchestrator state"""
        if not self.state:
            return

        # Extract hosts
        hosts = []
        services = []
        vulns = []
        exploits = []
        credentials = []
        attack_paths = []

        for ip, profile in getattr(self.state, 'hosts', {}).items():
            # Host info
            host_data = {
                'ip': ip,
                'hostname': getattr(profile, 'hostname', '') or '-',
                'os': getattr(profile, 'os_fingerprint', '') or 'Unknown',
                'risk_score': getattr(profile, 'risk_score', 0),
                'compromised': getattr(profile, 'compromised', False),
            }
            hosts.append(host_data)

            # Services
            for svc in getattr(profile, 'services', []):
                if not isinstance(svc, dict):
                    continue
                svc_data = {
                    'host': ip,
                    'port': svc.get('port', 0),
                    'protocol': svc.get('protocol', 'tcp'),
                    'service': svc.get('service', 'unknown'),
                    'version': svc.get('version', '-'),
                    'banner': svc.get('banner', ''),
                }
                services.append(svc_data)

            # CVEs/Vulns
            for cve in getattr(profile, 'cves', []):
                if not isinstance(cve, dict):
                    # Handle string CVE IDs
                    if isinstance(cve, str):
                        vulns.append({
                            'id': cve, 'cve': cve, 'host': ip,
                            'severity': 'MEDIUM', 'cvss': 5.0,
                            'title': cve, 'service': '', 'exploit_available': False
                        })
                    continue
                vuln_data = {
                    'id': cve.get('cve_id', cve.get('id', '')),
                    'cve': cve.get('cve_id', cve.get('id', '')),
                    'host': ip,
                    'severity': cve.get('severity', 'MEDIUM'),
                    'cvss': cve.get('cvss', 5.0),
                    'title': cve.get('description', cve.get('cve_id', ''))[:100],
                    'service': cve.get('service', ''),
                    'exploit_available': cve.get('exploit_available', False),
                }
                vulns.append(vuln_data)

            # Exploits
            for exp in getattr(profile, 'exploits', []):
                if not isinstance(exp, dict):
                    continue
                exp_data = {
                    'id': exp.get('id', exp.get('module', 'Unknown')),
                    'name': exp.get('name', exp.get('id', 'Unknown')),
                    'host': ip,
                    'service': exp.get('service', ''),
                    'port': exp.get('port', 0),
                    'reliability': exp.get('reliability', 'normal'),
                    'cve': exp.get('cve', ''),
                }
                exploits.append(exp_data)

            # Credentials
            for cred in getattr(profile, 'credentials', []):
                if not isinstance(cred, dict):
                    continue
                cred_data = {
                    'host': ip,
                    'service': cred.get('service', ''),
                    'port': cred.get('port', 0),
                    'username': cred.get('username', ''),
                    'credential_type': cred.get('credential_type', 'password'),
                    'access_level': cred.get('access_level', 'unknown'),
                    'verified': cred.get('verified', False),
                }
                credentials.append(cred_data)

        # Attack paths
        for path in getattr(self.state, 'attack_paths', []):
            path_data = {
                'id': getattr(path, 'path_id', str(path)) if hasattr(path, 'path_id') else str(path),
                'target': getattr(path, 'target_host', 'Unknown'),
                'probability': getattr(path, 'success_probability', 0),
                'description': getattr(path, 'description', ''),
                'steps': getattr(path, 'steps', []),
            }
            attack_paths.append(path_data)

        # Merge with existing scan_data
        self.scan_data.setdefault('hosts', []).extend(hosts)
        self.scan_data.setdefault('services', []).extend(services)
        self.scan_data.setdefault('vulns', []).extend(vulns)
        self.scan_data.setdefault('exploits', []).extend(exploits)
        self.scan_data.setdefault('credentials', []).extend(credentials)
        self.scan_data.setdefault('paths', []).extend(attack_paths)

    def add_event(self, event: AttackEvent):
        """Add event to attack timeline"""
        self.timeline.append(event)

    def add_finding(self, finding: Finding):
        """Add finding to report"""
        self.findings.append(finding)

    def generate_findings_from_scan(self):
        """Auto-generate findings from scan data"""
        finding_id = 1

        # Process vulnerabilities
        vulns = self.scan_data.get('vulns', [])
        hosts = self.scan_data.get('hosts', [])
        exploits = self.scan_data.get('exploits', [])

        # Group CVEs by severity
        cve_groups = {}
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            cve_id = vuln.get('id', vuln.get('cve', ''))
            severity = vuln.get('severity', 'MEDIUM')
            host = vuln.get('host', 'Unknown')

            key = cve_id
            if key not in cve_groups:
                cve_groups[key] = {
                    'cve': cve_id,
                    'severity': severity,
                    'cvss': vuln.get('cvss', 5.0),
                    'title': vuln.get('title', cve_id),
                    'hosts': [],
                    'service': vuln.get('service', ''),
                }
            cve_groups[key]['hosts'].append(host)

        # Create findings from CVE groups
        for cve_id, data in cve_groups.items():
            finding = Finding(
                id=f"VULN-{finding_id:03d}",
                title=f"{data['cve']}: {data['title'][:50]}",
                severity=data['severity'],
                cvss=data['cvss'],
                description=f"Vulnerability {data['cve']} detected on {len(data['hosts'])} host(s).",
                affected_hosts=list(set(data['hosts'])),
                evidence=f"Detected via service fingerprinting on {data['service']}",
                remediation=self._get_remediation(data['cve'], data['service']),
                standards=STANDARDS_MAPPING.get('unpatched_software', {}),
                cve_ids=[data['cve']],
            )
            self.findings.append(finding)
            finding_id += 1

        # Create findings from exploits
        for exp in exploits:
            if not isinstance(exp, dict):
                continue
            finding = Finding(
                id=f"EXPLOIT-{finding_id:03d}",
                title=f"Exploitable: {exp.get('name', exp.get('id', 'Unknown'))}",
                severity='CRITICAL' if exp.get('reliability') == 'excellent' else 'HIGH',
                cvss=9.0 if exp.get('reliability') == 'excellent' else 7.5,
                description=f"Active exploit available for this vulnerability.",
                affected_hosts=[exp.get('host', 'Unknown')],
                evidence=f"Exploit module: {exp.get('id', 'Unknown')}",
                remediation="Apply vendor patches immediately. Consider network segmentation.",
                standards=STANDARDS_MAPPING.get('unpatched_software', {}),
                cve_ids=[exp.get('cve', '')] if exp.get('cve') else [],
            )
            self.findings.append(finding)
            finding_id += 1

        # Sort by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
        self.findings.sort(key=lambda f: (severity_order.get(f.severity, 5), -f.cvss))

    def _get_remediation(self, cve: str, service: str) -> str:
        """Get remediation advice for CVE"""
        remediations = {
            'CVE-2017-0144': 'Apply MS17-010 patch. Disable SMBv1. Enable network segmentation.',
            'CVE-2021-44228': 'Upgrade Log4j to 2.17.1+. Remove JndiLookup class. Use WAF rules.',
            'CVE-2019-0708': 'Apply KB4499164/KB4499175. Disable RDP if not needed. Enable NLA.',
            'CVE-2020-1472': 'Apply August 2020 security update. Enforce secure RPC.',
            'CVE-2021-34473': 'Apply Exchange CU + security update. Implement EEMS.',
        }
        return remediations.get(cve, f'Apply latest security patches for {service}. Review vendor advisories.')

    # ═══════════════════════════════════════════════════════════════════════════
    # EXECUTIVE REPORT (2-3 pages, CISO-ready)
    # ═══════════════════════════════════════════════════════════════════════════

    def generate_executive_html(self) -> str:
        """Generate executive summary HTML report (board-ready)"""
        if not self.findings:
            self.generate_findings_from_scan()

        # Calculate statistics
        total_hosts = len(self.scan_data.get('hosts', []))
        total_vulns = len(self.findings)
        critical_count = len([f for f in self.findings if f.severity == 'CRITICAL'])
        high_count = len([f for f in self.findings if f.severity == 'HIGH'])

        # Risk score
        max_cvss = max([f.cvss for f in self.findings], default=0)
        risk_level, risk_desc = self._get_risk_label(max_cvss)

        # Top 5 findings
        top_findings = self.findings[:5]

        # Attack story
        attack_story = self._generate_attack_story()

        html_content = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Assessment - Executive Summary</title>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');

        * {{ margin: 0; padding: 0; box-sizing: border-box; }}

        body {{
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            background: #0f172a;
            color: #e2e8f0;
            line-height: 1.6;
        }}

        .container {{
            max-width: 900px;
            margin: 0 auto;
            padding: 60px 40px;
        }}

        /* Header */
        .header {{
            text-align: center;
            padding-bottom: 40px;
            border-bottom: 1px solid #334155;
            margin-bottom: 40px;
        }}

        .logo {{
            font-size: 2.5em;
            font-weight: 700;
            background: linear-gradient(135deg, #8b5cf6, #ec4899);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 10px;
        }}

        .report-title {{
            font-size: 1.8em;
            font-weight: 300;
            color: #94a3b8;
        }}

        .report-meta {{
            margin-top: 20px;
            color: #64748b;
            font-size: 0.9em;
        }}

        /* Risk Banner */
        .risk-banner {{
            background: linear-gradient(135deg, {SEVERITY_COLORS.get(risk_level, '#333')}22, {SEVERITY_COLORS.get(risk_level, '#333')}11);
            border: 1px solid {SEVERITY_COLORS.get(risk_level, '#333')};
            border-radius: 16px;
            padding: 30px;
            text-align: center;
            margin-bottom: 40px;
        }}

        .risk-label {{
            font-size: 0.9em;
            text-transform: uppercase;
            letter-spacing: 2px;
            color: #94a3b8;
            margin-bottom: 10px;
        }}

        .risk-level {{
            font-size: 3em;
            font-weight: 700;
            color: {SEVERITY_COLORS.get(risk_level, '#fff')};
        }}

        .risk-desc {{
            color: #94a3b8;
            margin-top: 10px;
        }}

        /* Stats Grid */
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 20px;
            margin-bottom: 40px;
        }}

        .stat-card {{
            background: #1e293b;
            border-radius: 12px;
            padding: 25px;
            text-align: center;
        }}

        .stat-value {{
            font-size: 2.5em;
            font-weight: 700;
            color: #f8fafc;
        }}

        .stat-label {{
            color: #94a3b8;
            font-size: 0.85em;
            margin-top: 5px;
        }}

        .stat-critical .stat-value {{ color: #dc2626; }}
        .stat-high .stat-value {{ color: #ea580c; }}

        /* Section */
        .section {{
            margin-bottom: 40px;
        }}

        .section-title {{
            font-size: 1.3em;
            font-weight: 600;
            color: #f8fafc;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 2px solid #8b5cf6;
        }}

        /* Top Findings */
        .finding-card {{
            background: #1e293b;
            border-radius: 12px;
            padding: 20px;
            margin-bottom: 15px;
            border-left: 4px solid #666;
        }}

        .finding-critical {{ border-left-color: #dc2626; }}
        .finding-high {{ border-left-color: #ea580c; }}
        .finding-medium {{ border-left-color: #ca8a04; }}

        .finding-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }}

        .finding-title {{
            font-weight: 600;
            color: #f8fafc;
        }}

        .finding-severity {{
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 0.75em;
            font-weight: 600;
            text-transform: uppercase;
        }}

        .severity-critical {{ background: #dc262622; color: #dc2626; }}
        .severity-high {{ background: #ea580c22; color: #ea580c; }}
        .severity-medium {{ background: #ca8a0422; color: #ca8a04; }}

        .finding-hosts {{
            color: #94a3b8;
            font-size: 0.9em;
        }}

        /* Attack Story */
        .attack-story {{
            background: #1e293b;
            border-radius: 12px;
            padding: 25px;
        }}

        .attack-story p {{
            color: #cbd5e1;
            margin-bottom: 15px;
        }}

        .attack-path {{
            background: #0f172a;
            border-radius: 8px;
            padding: 15px;
            font-family: 'Fira Code', monospace;
            font-size: 0.9em;
            color: #22c55e;
        }}

        /* Footer */
        .footer {{
            text-align: center;
            padding-top: 40px;
            border-top: 1px solid #334155;
            color: #64748b;
            font-size: 0.85em;
        }}

        @media print {{
            body {{ background: white; color: #1e293b; }}
            .container {{ padding: 20px; }}
            .stat-card, .finding-card, .attack-story {{ background: #f1f5f9; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <header class="header">
            <div class="logo">PURPLE SUITE</div>
            <div class="report-title">Security Assessment - Executive Summary</div>
            <div class="report-meta">
                Report ID: {self.report_id} | Generated: {self.generated_at.strftime('%B %d, %Y at %H:%M')}
            </div>
        </header>

        <div class="risk-banner">
            <div class="risk-label">Overall Risk Level</div>
            <div class="risk-level">{risk_level}</div>
            <div class="risk-desc">{risk_desc}</div>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-value">{total_hosts}</div>
                <div class="stat-label">Hosts Assessed</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{total_vulns}</div>
                <div class="stat-label">Total Findings</div>
            </div>
            <div class="stat-card stat-critical">
                <div class="stat-value">{critical_count}</div>
                <div class="stat-label">Critical Issues</div>
            </div>
            <div class="stat-card stat-high">
                <div class="stat-value">{high_count}</div>
                <div class="stat-label">High Issues</div>
            </div>
        </div>

        <div class="section">
            <h2 class="section-title">Top 5 Critical Findings</h2>
            {self._render_top_findings_html(top_findings)}
        </div>

        <div class="section">
            <h2 class="section-title">Attack Narrative</h2>
            <div class="attack-story">
                {attack_story}
            </div>
        </div>

        <div class="section">
            <h2 class="section-title">Recommended Actions</h2>
            <div class="attack-story">
                <p><strong>Immediate (24-48 hours):</strong></p>
                <ul style="margin-left: 20px; color: #cbd5e1;">
                    {self._get_immediate_actions()}
                </ul>
                <p style="margin-top: 15px;"><strong>Short-term (1-2 weeks):</strong></p>
                <ul style="margin-left: 20px; color: #cbd5e1;">
                    <li>Apply all critical and high-severity patches</li>
                    <li>Review and harden network segmentation</li>
                    <li>Implement enhanced monitoring for affected systems</li>
                </ul>
            </div>
        </div>

        <footer class="footer">
            <p>Generated by Purple Suite Security Assessment Platform</p>
            <p>CONFIDENTIAL - For authorized recipients only</p>
        </footer>
    </div>
</body>
</html>'''

        return html_content

    def _render_top_findings_html(self, findings: List[Finding]) -> str:
        """Render top findings as HTML"""
        html_parts = []
        for f in findings:
            sev_class = f.severity.lower()
            html_parts.append(f'''
            <div class="finding-card finding-{sev_class}">
                <div class="finding-header">
                    <span class="finding-title">{html.escape(f.title)}</span>
                    <span class="finding-severity severity-{sev_class}">{f.severity}</span>
                </div>
                <div class="finding-hosts">Affects {len(f.affected_hosts)} host(s) | CVSS: {f.cvss}</div>
            </div>''')
        return '\n'.join(html_parts) if html_parts else '<p>No critical findings detected.</p>'

    def _generate_attack_story(self) -> str:
        """Generate narrative attack story"""
        hosts = self.scan_data.get('hosts', [])
        exploits = self.scan_data.get('exploits', [])
        paths = self.scan_data.get('paths', [])

        story_parts = []

        if hosts:
            story_parts.append(f"<p>The assessment identified <strong>{len(hosts)} hosts</strong> within the target scope.</p>")

        critical_vulns = [f for f in self.findings if f.severity == 'CRITICAL']
        if critical_vulns:
            story_parts.append(f"<p>Analysis revealed <strong>{len(critical_vulns)} critical vulnerabilities</strong> that could enable unauthorized access to core systems.</p>")

        if exploits:
            story_parts.append(f"<p><strong>{len(exploits)} active exploit modules</strong> were matched to discovered vulnerabilities, indicating immediate exploitation risk.</p>")

        if paths:
            best_path = paths[0] if paths else None
            if best_path:
                path_desc = best_path.get('description', 'External → Internal Systems')
                prob = best_path.get('probability', 0) * 100
                story_parts.append(f'''<p>The most viable attack path identified:</p>
                <div class="attack-path">{html.escape(path_desc)}</div>
                <p style="margin-top: 10px;">Estimated success probability: <strong>{prob:.0f}%</strong></p>''')

        if not story_parts:
            story_parts.append("<p>No significant attack paths were identified during this assessment.</p>")

        return '\n'.join(story_parts)

    def _get_immediate_actions(self) -> str:
        """Get immediate action items"""
        actions = []
        critical = [f for f in self.findings if f.severity == 'CRITICAL'][:3]

        for f in critical:
            actions.append(f"<li>Address {html.escape(f.title)}</li>")

        if not actions:
            actions.append("<li>Review and validate all scan findings</li>")
            actions.append("<li>Verify network segmentation controls</li>")

        return '\n'.join(actions)

    def _get_risk_label(self, score: float) -> tuple:
        """Get risk label from score"""
        for threshold, (label, desc) in sorted(RISK_LABELS.items(), reverse=True):
            if score >= threshold:
                return label, desc
        return 'INFO', 'Informational'

    # ═══════════════════════════════════════════════════════════════════════════
    # TECHNICAL REPORT (Full details)
    # ═══════════════════════════════════════════════════════════════════════════

    def generate_technical_html(self) -> str:
        """Generate full technical report HTML"""
        if not self.findings:
            self.generate_findings_from_scan()

        hosts = self.scan_data.get('hosts', [])
        services = self.scan_data.get('services', [])

        html_content = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Assessment - Technical Report</title>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=Fira+Code&display=swap');

        * {{ margin: 0; padding: 0; box-sizing: border-box; }}

        body {{
            font-family: 'Inter', -apple-system, sans-serif;
            background: #0f172a;
            color: #e2e8f0;
            line-height: 1.6;
            font-size: 14px;
        }}

        .container {{ max-width: 1100px; margin: 0 auto; padding: 40px; }}

        .header {{
            text-align: center;
            padding-bottom: 30px;
            border-bottom: 1px solid #334155;
            margin-bottom: 30px;
        }}

        .logo {{
            font-size: 2em;
            font-weight: 700;
            background: linear-gradient(135deg, #8b5cf6, #ec4899);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }}

        h1, h2, h3 {{ color: #f8fafc; margin-bottom: 15px; }}
        h2 {{ font-size: 1.4em; border-bottom: 2px solid #8b5cf6; padding-bottom: 8px; margin-top: 30px; }}
        h3 {{ font-size: 1.1em; color: #cbd5e1; }}

        .toc {{
            background: #1e293b;
            border-radius: 12px;
            padding: 25px;
            margin-bottom: 30px;
        }}

        .toc a {{
            color: #8b5cf6;
            text-decoration: none;
        }}

        .toc ul {{ list-style: none; }}
        .toc li {{ padding: 5px 0; }}

        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 15px 0;
            background: #1e293b;
            border-radius: 8px;
            overflow: hidden;
        }}

        th, td {{
            padding: 12px 15px;
            text-align: left;
            border-bottom: 1px solid #334155;
        }}

        th {{
            background: #334155;
            font-weight: 600;
            color: #f8fafc;
        }}

        .severity-badge {{
            display: inline-block;
            padding: 3px 10px;
            border-radius: 12px;
            font-size: 0.8em;
            font-weight: 600;
        }}

        .sev-critical {{ background: #dc262633; color: #f87171; }}
        .sev-high {{ background: #ea580c33; color: #fb923c; }}
        .sev-medium {{ background: #ca8a0433; color: #facc15; }}
        .sev-low {{ background: #16a34a33; color: #4ade80; }}

        .finding-detail {{
            background: #1e293b;
            border-radius: 12px;
            padding: 25px;
            margin: 20px 0;
            border-left: 4px solid #8b5cf6;
        }}

        .finding-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 15px;
        }}

        .finding-id {{
            font-family: 'Fira Code', monospace;
            color: #8b5cf6;
            font-size: 0.9em;
        }}

        .finding-body p {{ margin: 10px 0; color: #cbd5e1; }}

        .evidence-box {{
            background: #0f172a;
            border-radius: 8px;
            padding: 15px;
            font-family: 'Fira Code', monospace;
            font-size: 0.85em;
            color: #94a3b8;
            margin: 10px 0;
            overflow-x: auto;
        }}

        .remediation {{
            background: #16a34a22;
            border-left: 3px solid #16a34a;
            padding: 15px;
            border-radius: 0 8px 8px 0;
            margin: 10px 0;
        }}

        .standards {{
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
            margin-top: 10px;
        }}

        .standard-tag {{
            background: #334155;
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 0.8em;
            color: #94a3b8;
        }}

        .timeline {{
            position: relative;
            padding-left: 30px;
        }}

        .timeline::before {{
            content: '';
            position: absolute;
            left: 10px;
            top: 0;
            bottom: 0;
            width: 2px;
            background: #334155;
        }}

        .timeline-event {{
            position: relative;
            padding: 15px;
            margin-bottom: 15px;
            background: #1e293b;
            border-radius: 8px;
        }}

        .timeline-event::before {{
            content: '';
            position: absolute;
            left: -24px;
            top: 20px;
            width: 10px;
            height: 10px;
            border-radius: 50%;
            background: #8b5cf6;
        }}

        .timeline-time {{
            font-size: 0.85em;
            color: #64748b;
        }}

        @media print {{
            body {{ background: white; color: #1e293b; font-size: 11px; }}
            .container {{ padding: 10px; }}
            table, .finding-detail, .toc {{ background: #f8fafc; }}
            th {{ background: #e2e8f0; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <header class="header">
            <div class="logo">PURPLE SUITE</div>
            <h1>Technical Security Assessment Report</h1>
            <p style="color: #94a3b8;">Report ID: {self.report_id} | {self.generated_at.strftime('%B %d, %Y')}</p>
        </header>

        <nav class="toc">
            <h3>Table of Contents</h3>
            <ul>
                <li><a href="#summary">1. Executive Summary</a></li>
                <li><a href="#hosts">2. Host Inventory</a></li>
                <li><a href="#services">3. Services & Ports</a></li>
                <li><a href="#credentials">4. Discovered Credentials</a></li>
                <li><a href="#findings">5. Detailed Findings</a></li>
                <li><a href="#paths">6. Attack Paths</a></li>
                <li><a href="#timeline">7. Attack Timeline</a></li>
                <li><a href="#standards">8. Standards Mapping</a></li>
                <li><a href="#appendix">9. Appendix</a></li>
            </ul>
        </nav>

        <section id="summary">
            <h2>1. Executive Summary</h2>
            <table>
                <tr><th>Metric</th><th>Value</th></tr>
                <tr><td>Total Hosts Assessed</td><td>{len(hosts)}</td></tr>
                <tr><td>Total Services Discovered</td><td>{len(services)}</td></tr>
                <tr><td>Credentials Discovered</td><td>{len(self.scan_data.get('credentials', []))}</td></tr>
                <tr><td>Attack Paths Identified</td><td>{len(self.scan_data.get('paths', []))}</td></tr>
                <tr><td>Total Findings</td><td>{len(self.findings)}</td></tr>
                <tr><td>Critical Findings</td><td>{len([f for f in self.findings if f.severity == 'CRITICAL'])}</td></tr>
                <tr><td>High Findings</td><td>{len([f for f in self.findings if f.severity == 'HIGH'])}</td></tr>
            </table>
        </section>

        <section id="hosts">
            <h2>2. Host Inventory</h2>
            {self._render_host_table(hosts)}
        </section>

        <section id="services">
            <h2>3. Services & Ports</h2>
            {self._render_services_table(services)}
        </section>

        <section id="credentials">
            <h2>4. Discovered Credentials</h2>
            {self._render_credentials_table()}
        </section>

        <section id="findings">
            <h2>5. Detailed Findings</h2>
            {self._render_detailed_findings()}
        </section>

        <section id="paths">
            <h2>6. Attack Paths</h2>
            {self._render_attack_paths()}
        </section>

        <section id="timeline">
            <h2>7. Attack Timeline (Story Mode)</h2>
            {self._render_timeline()}
        </section>

        <section id="standards">
            <h2>8. Standards Mapping</h2>
            {self._render_standards_mapping()}
        </section>

        <section id="appendix">
            <h2>9. Appendix</h2>
            <h3>6.1 Methodology</h3>
            <p style="color: #cbd5e1;">This assessment was conducted using Purple Suite automated security testing platform. The methodology includes network discovery, service enumeration, vulnerability scanning, CVE matching, and exploit verification.</p>

            <h3 style="margin-top: 20px;">6.2 Tool Versions</h3>
            <table>
                <tr><th>Component</th><th>Version</th></tr>
                <tr><td>Purple Suite</td><td>4.0.0</td></tr>
                <tr><td>CVE Intelligence</td><td>2024.12</td></tr>
                <tr><td>Exploit Database</td><td>2024.12</td></tr>
            </table>
        </section>

        <footer style="text-align: center; padding-top: 30px; border-top: 1px solid #334155; color: #64748b; margin-top: 40px;">
            <p>CONFIDENTIAL - Purple Suite Security Assessment</p>
        </footer>
    </div>
</body>
</html>'''

        return html_content

    def _render_host_table(self, hosts: List) -> str:
        """Render host inventory table"""
        if not hosts:
            return '<p style="color: #94a3b8;">No hosts discovered.</p>'

        rows = []
        for h in hosts:
            ip = h.get('ip', 'Unknown')
            hostname = h.get('hostname', '-')
            os_info = h.get('os', '-')
            risk = h.get('risk_score', 0)
            rows.append(f'<tr><td>{html.escape(str(ip))}</td><td>{html.escape(str(hostname))}</td><td>{html.escape(str(os_info))}</td><td>{risk:.1f}</td></tr>')

        return f'''<table>
            <tr><th>IP Address</th><th>Hostname</th><th>OS</th><th>Risk Score</th></tr>
            {''.join(rows)}
        </table>'''

    def _render_services_table(self, services: List) -> str:
        """Render services table"""
        if not services:
            return '<p style="color: #94a3b8;">No services discovered.</p>'

        rows = []
        for svc in services:
            host = svc.get('host', '-')
            port = svc.get('port', 0)
            proto = svc.get('protocol', 'tcp')
            name = svc.get('service', 'unknown')
            version = svc.get('version', '-')
            banner = svc.get('banner', '')[:50]
            rows.append(f'''<tr>
                <td>{html.escape(str(host))}</td>
                <td>{port}/{proto}</td>
                <td>{html.escape(str(name))}</td>
                <td>{html.escape(str(version))}</td>
                <td style="font-size: 0.85em; color: #94a3b8;">{html.escape(banner)}</td>
            </tr>''')

        return f'''<table>
            <tr><th>Host</th><th>Port</th><th>Service</th><th>Version</th><th>Banner</th></tr>
            {''.join(rows)}
        </table>'''

    def _render_credentials_table(self) -> str:
        """Render discovered credentials table"""
        creds = self.scan_data.get('credentials', [])
        if not creds:
            return '<p style="color: #94a3b8;">No credentials discovered during this assessment.</p>'

        rows = []
        for cred in creds:
            host = cred.get('host', '-')
            service = cred.get('service', '-')
            port = cred.get('port', '-')
            username = cred.get('username', 'N/A')
            cred_type = cred.get('credential_type', 'password')
            access = cred.get('access_level', 'unknown')
            verified = cred.get('verified', False)

            # Color coding based on type
            if verified:
                row_style = 'background: #16a34a22;'
                status = '<span style="color: #22c55e; font-weight: bold;">VERIFIED</span>'
            elif cred_type == 'anonymous':
                row_style = 'background: #f59e0b22;'
                status = '<span style="color: #f59e0b;">ANONYMOUS</span>'
            else:
                row_style = ''
                status = '<span style="color: #94a3b8;">Potential</span>'

            rows.append(f'''<tr style="{row_style}">
                <td>{html.escape(str(host))}</td>
                <td>{html.escape(str(service))}:{port}</td>
                <td>{html.escape(str(username))}</td>
                <td>{html.escape(str(cred_type))}</td>
                <td>{html.escape(str(access))}</td>
                <td>{status}</td>
            </tr>''')

        return f'''
        <div style="background: #dc262622; border-left: 4px solid #dc2626; padding: 15px; border-radius: 0 8px 8px 0; margin-bottom: 20px;">
            <strong style="color: #f87171;">SECURITY ALERT:</strong>
            <span style="color: #cbd5e1;">{len(creds)} credential(s) discovered. Verified credentials indicate active access vectors.</span>
        </div>
        <table>
            <tr><th>Host</th><th>Service</th><th>Username</th><th>Type</th><th>Access Level</th><th>Status</th></tr>
            {''.join(rows)}
        </table>'''

    def _render_attack_paths(self) -> str:
        """Render attack paths section"""
        paths = self.scan_data.get('paths', [])
        if not paths:
            return '<p style="color: #94a3b8;">No attack paths identified during this assessment.</p>'

        html_parts = []
        for i, path in enumerate(paths[:10], 1):
            path_id = path.get('id', f'PATH-{i}')
            target = path.get('target', 'Unknown')
            prob = path.get('probability', 0) * 100
            description = path.get('description', 'No description available')
            steps = path.get('steps', [])

            # Probability color coding
            if prob >= 70:
                prob_color = '#ef4444'
                prob_label = 'HIGH'
            elif prob >= 40:
                prob_color = '#f59e0b'
                prob_label = 'MEDIUM'
            else:
                prob_color = '#22c55e'
                prob_label = 'LOW'

            steps_html = ''
            if steps:
                steps_items = ''.join([f'<li style="color: #cbd5e1; margin: 5px 0;">{html.escape(str(s))}</li>' for s in steps[:5]])
                steps_html = f'<ol style="margin-left: 20px; margin-top: 10px;">{steps_items}</ol>'

            html_parts.append(f'''
            <div class="finding-detail" style="border-left-color: {prob_color};">
                <div class="finding-header">
                    <div>
                        <span class="finding-id">{path_id}</span>
                        <h3 style="margin-top: 5px;">Attack Path to {html.escape(str(target))}</h3>
                    </div>
                    <span class="severity-badge" style="background: {prob_color}33; color: {prob_color};">
                        {prob_label} | {prob:.0f}% Success
                    </span>
                </div>
                <div class="finding-body">
                    <p>{html.escape(str(description))}</p>
                    {steps_html if steps_html else '<p style="color: #64748b;">No detailed steps available.</p>'}
                </div>
            </div>''')

        return '\n'.join(html_parts)

    def _render_detailed_findings(self) -> str:
        """Render detailed findings section"""
        html_parts = []

        for f in self.findings:
            sev_class = f'sev-{f.severity.lower()}'
            standards_html = ''.join([f'<span class="standard-tag">{s}</span>' for s in f.standards.get('CIS', [])[:2]])

            html_parts.append(f'''
            <div class="finding-detail">
                <div class="finding-header">
                    <div>
                        <span class="finding-id">{f.id}</span>
                        <h3 style="margin-top: 5px;">{html.escape(f.title)}</h3>
                    </div>
                    <span class="severity-badge {sev_class}">{f.severity} | CVSS {f.cvss}</span>
                </div>
                <div class="finding-body">
                    <p><strong>Description:</strong> {html.escape(f.description)}</p>
                    <p><strong>Affected Hosts:</strong> {', '.join(f.affected_hosts[:5])}{'...' if len(f.affected_hosts) > 5 else ''}</p>
                    <div class="evidence-box">{html.escape(f.evidence)}</div>
                    <div class="remediation">
                        <strong>Remediation:</strong> {html.escape(f.remediation)}
                    </div>
                    <div class="standards">{standards_html}</div>
                </div>
            </div>''')

        return '\n'.join(html_parts) if html_parts else '<p>No findings to report.</p>'

    def _render_timeline(self) -> str:
        """Render attack timeline (Story Mode)"""
        if not self.timeline:
            # Generate timeline from scan data
            self._generate_timeline_from_scan()

        if not self.timeline:
            return '<p style="color: #94a3b8;">No attack timeline events recorded.</p>'

        events_html = []
        for event in self.timeline:
            events_html.append(f'''
            <div class="timeline-event">
                <div class="timeline-time">{event.timestamp} | {event.phase.upper()}</div>
                <h4 style="margin: 5px 0;">{html.escape(event.action)}</h4>
                <p style="color: #94a3b8;">Target: {html.escape(event.target)}</p>
                <p style="color: #94a3b8;">Result: {html.escape(event.result)}</p>
                {f'<p style="color: #8b5cf6;">Technique: {event.technique}</p>' if event.technique else ''}
            </div>''')

        return f'<div class="timeline">{"".join(events_html)}</div>'

    def _generate_timeline_from_scan(self):
        """Generate timeline events from scan data"""
        base_time = self.generated_at

        # Recon phase
        hosts = self.scan_data.get('hosts', [])
        if hosts:
            self.timeline.append(AttackEvent(
                timestamp=base_time.strftime('%H:%M:%S'),
                phase='recon',
                action='Network Discovery',
                target='Target scope',
                result=f'Discovered {len(hosts)} live hosts',
                technique='T1046',
            ))

        # Service discovery
        services = self.scan_data.get('services', [])
        if services:
            self.timeline.append(AttackEvent(
                timestamp=(base_time).strftime('%H:%M:%S'),
                phase='recon',
                action='Service Enumeration',
                target='All hosts',
                result=f'Identified {len(services)} services',
                technique='T1046',
            ))

        # Vulnerability discovery
        vulns = self.scan_data.get('vulns', [])
        if vulns:
            critical = [v for v in vulns if v.get('severity') == 'CRITICAL']
            self.timeline.append(AttackEvent(
                timestamp=base_time.strftime('%H:%M:%S'),
                phase='initial_access',
                action='Vulnerability Analysis',
                target='All services',
                result=f'Found {len(vulns)} vulnerabilities ({len(critical)} critical)',
                technique='T1190',
            ))

        # Exploit matching
        exploits = self.scan_data.get('exploits', [])
        if exploits:
            self.timeline.append(AttackEvent(
                timestamp=base_time.strftime('%H:%M:%S'),
                phase='initial_access',
                action='Exploit Matching',
                target='Vulnerable services',
                result=f'Matched {len(exploits)} exploit modules',
                technique='T1190',
            ))

        # Credential discovery
        creds = self.scan_data.get('credentials', [])
        if creds:
            verified = [c for c in creds if c.get('verified')]
            self.timeline.append(AttackEvent(
                timestamp=base_time.strftime('%H:%M:%S'),
                phase='initial_access',
                action='Credential Discovery',
                target='Authentication services',
                result=f'Discovered {len(creds)} credentials ({len(verified)} verified)',
                technique='T1110',
            ))

        # Attack paths
        paths = self.scan_data.get('paths', [])
        if paths:
            self.timeline.append(AttackEvent(
                timestamp=base_time.strftime('%H:%M:%S'),
                phase='lateral',
                action='Attack Path Discovery',
                target='Network topology',
                result=f'Identified {len(paths)} potential attack paths',
                technique='T1021',
            ))

    def _render_standards_mapping(self) -> str:
        """Render standards mapping table"""
        # Collect all standards from findings
        all_standards = {'CIS': set(), 'NIST': set(), 'ISO27001': set()}

        for f in self.findings:
            for framework, controls in f.standards.items():
                all_standards[framework].update(controls)

        rows = []
        for framework, controls in all_standards.items():
            for control in sorted(controls):
                rows.append(f'<tr><td>{framework}</td><td>{html.escape(control)}</td></tr>')

        if not rows:
            return '<p style="color: #94a3b8;">No standards mappings available.</p>'

        return f'''<table>
            <tr><th>Framework</th><th>Control</th></tr>
            {''.join(rows)}
        </table>'''

    # ═══════════════════════════════════════════════════════════════════════════
    # EXPORT FUNCTIONS
    # ═══════════════════════════════════════════════════════════════════════════

    def export_html(self, report_type: str = 'executive') -> str:
        """Export HTML report"""
        if report_type == 'executive':
            return self.generate_executive_html()
        return self.generate_technical_html()

    def export_json(self) -> str:
        """Export JSON for SIEM import"""
        if not self.findings:
            self.generate_findings_from_scan()

        credentials = self.scan_data.get('credentials', [])
        attack_paths = self.scan_data.get('paths', [])

        # Count verified credentials safely
        verified_count = 0
        for c in credentials:
            if isinstance(c, dict) and c.get('verified'):
                verified_count += 1

        export_data = {
            'report_id': self.report_id,
            'generated_at': self.generated_at.isoformat(),
            'summary': {
                'total_hosts': len(self.scan_data.get('hosts', [])),
                'total_services': len(self.scan_data.get('services', [])),
                'total_credentials': len(credentials),
                'verified_credentials': verified_count,
                'attack_paths': len(attack_paths),
                'total_findings': len(self.findings),
                'critical': len([f for f in self.findings if f.severity == 'CRITICAL']),
                'high': len([f for f in self.findings if f.severity == 'HIGH']),
                'medium': len([f for f in self.findings if f.severity == 'MEDIUM']),
                'low': len([f for f in self.findings if f.severity == 'LOW']),
            },
            'findings': [asdict(f) for f in self.findings],
            'hosts': self.scan_data.get('hosts', []),
            'services': self.scan_data.get('services', []),
            'credentials': credentials,
            'attack_paths': attack_paths,
            'exploits': self.scan_data.get('exploits', []),
            'timeline': [asdict(e) for e in self.timeline],
        }

        return json.dumps(export_data, indent=2, default=str)

    def export_csv(self) -> str:
        """Export CSV for spreadsheet/SIEM import"""
        if not self.findings:
            self.generate_findings_from_scan()

        output = io.StringIO()
        writer = csv.writer(output)

        # Header
        writer.writerow([
            'Finding ID', 'Title', 'Severity', 'CVSS', 'Affected Hosts',
            'CVE IDs', 'Remediation', 'CIS Controls', 'NIST Controls'
        ])

        # Data rows
        for f in self.findings:
            writer.writerow([
                f.id,
                f.title,
                f.severity,
                f.cvss,
                '; '.join(f.affected_hosts[:10]),
                '; '.join(f.cve_ids),
                f.remediation,
                '; '.join(f.standards.get('CIS', [])),
                '; '.join(f.standards.get('NIST', [])),
            ])

        return output.getvalue()

    def save_reports(self, output_dir: str = '.'):
        """Save all report formats to files"""
        os.makedirs(output_dir, exist_ok=True)

        base_name = f"purple_suite_{self.report_id}"

        # Save HTML reports
        with open(os.path.join(output_dir, f"{base_name}_executive.html"), 'w', encoding='utf-8') as f:
            f.write(self.export_html('executive'))

        with open(os.path.join(output_dir, f"{base_name}_technical.html"), 'w', encoding='utf-8') as f:
            f.write(self.export_html('technical'))

        # Save JSON
        with open(os.path.join(output_dir, f"{base_name}.json"), 'w', encoding='utf-8') as f:
            f.write(self.export_json())

        # Save CSV
        with open(os.path.join(output_dir, f"{base_name}.csv"), 'w', encoding='utf-8', newline='') as f:
            f.write(self.export_csv())

        result = {
            'executive_html': f"{base_name}_executive.html",
            'technical_html': f"{base_name}_technical.html",
            'json': f"{base_name}.json",
            'csv': f"{base_name}.csv",
        }

        if AdvancedExporter:
            result.update(self.save_advanced_reports(output_dir))

        return result

    def save_advanced_reports(self, output_dir: str = '.') -> Dict[str, str]:
        """Save advanced export formats using AdvancedExporter"""
        if not AdvancedExporter:
            return {}

        os.makedirs(output_dir, exist_ok=True)
        base_name = f"purple_suite_{self.report_id}"

        export_data = {
            'report_id': self.report_id,
            'generated_at': self.generated_at.isoformat(),
            'summary': {
                'total_hosts': len(self.scan_data.get('hosts', [])),
                'total_services': len(self.scan_data.get('services', [])),
                'total_findings': len(self.findings),
                'critical': len([f for f in self.findings if f.severity == 'CRITICAL']),
                'high': len([f for f in self.findings if f.severity == 'HIGH']),
                'medium': len([f for f in self.findings if f.severity == 'MEDIUM']),
                'low': len([f for f in self.findings if f.severity == 'LOW']),
            },
            'findings': [asdict(f) for f in self.findings],
            'hosts': self.scan_data.get('hosts', []),
            'services': self.scan_data.get('services', []),
            'credentials': self.scan_data.get('credentials', []),
            'attack_paths': self.scan_data.get('paths', []),
            'exploits': self.scan_data.get('exploits', []),
            'timeline': [asdict(e) for e in self.timeline],
        }

        exporter = AdvancedExporter(export_data, self.report_id, self.generated_at)
        result = {}
        errors = []

        try:
            pdf_data = exporter.export_pdf('executive')
            if pdf_data:
                pdf_path = os.path.join(output_dir, f"{base_name}_executive.pdf")
                with open(pdf_path, 'wb') as f:
                    f.write(pdf_data)
                result['pdf_executive'] = f"{base_name}_executive.pdf"
            else:
                errors.append("PDF: reportlab not installed (pip install reportlab)")
        except Exception as e:
            errors.append(f"PDF: {str(e)}")

        try:
            xml_data = exporter.export_xml()
            xml_path = os.path.join(output_dir, f"{base_name}.xml")
            with open(xml_path, 'w', encoding='utf-8') as f:
                f.write(xml_data)
            result['xml'] = f"{base_name}.xml"
        except Exception as e:
            errors.append(f"XML: {str(e)}")

        try:
            sarif_data = exporter.export_sarif()
            sarif_path = os.path.join(output_dir, f"{base_name}.sarif")
            with open(sarif_path, 'w', encoding='utf-8') as f:
                f.write(sarif_data)
            result['sarif'] = f"{base_name}.sarif"
        except Exception as e:
            errors.append(f"SARIF: {str(e)}")

        try:
            md_data = exporter.export_markdown()
            md_path = os.path.join(output_dir, f"{base_name}.md")
            with open(md_path, 'w', encoding='utf-8') as f:
                f.write(md_data)
            result['markdown'] = f"{base_name}.md"
        except Exception as e:
            errors.append(f"Markdown: {str(e)}")

        try:
            xlsx_data = exporter.export_xlsx()
            if xlsx_data:
                xlsx_path = os.path.join(output_dir, f"{base_name}.xlsx")
                with open(xlsx_path, 'wb') as f:
                    f.write(xlsx_data)
                result['xlsx'] = f"{base_name}.xlsx"
            else:
                errors.append("XLSX: openpyxl not installed (pip install openpyxl)")
        except Exception as e:
            errors.append(f"XLSX: {str(e)}")

        try:
            bundle_path = exporter.export_bundle(output_dir, include_pdf=True)
            result['bundle'] = os.path.basename(bundle_path)
        except Exception as e:
            errors.append(f"Bundle: {str(e)}")

        if errors:
            result['_errors'] = errors

        return result

    def export_filtered(self, format: str, severity_filter: Optional[List[str]] = None,
                       host_filter: Optional[List[str]] = None) -> str:
        """Export report with filtering by severity or hosts"""
        if not AdvancedExporter:
            return ''

        export_data = {
            'report_id': self.report_id,
            'generated_at': self.generated_at.isoformat(),
            'findings': [asdict(f) for f in self.findings],
            'hosts': self.scan_data.get('hosts', []),
            'services': self.scan_data.get('services', []),
        }

        exporter = AdvancedExporter(export_data, self.report_id, self.generated_at)
        return exporter.export_filtered(format, severity_filter, host_filter)


# Convenience function
def generate_report(scan_data: Dict, output_dir: str = '.', orchestrator_state: Any = None) -> Dict:
    """
    One-click report generation.

    Returns dict with paths to generated files.
    """
    generator = ReportGenerator(scan_data, orchestrator_state)
    return generator.save_reports(output_dir)
