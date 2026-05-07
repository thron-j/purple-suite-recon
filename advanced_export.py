#!/usr/bin/env python3
"""
Advanced Export Module for Purple Suite

Supports multiple export formats:
- PDF: Professional multi-page reports with formatting
- XLSX: Excel with multiple sheets, styling, and charts
- XML: Structured data for SIEM/compliance systems
- SARIF: Security Analysis Results Interface Format (IDE integration)
- Markdown: Readable documentation format
- ZIP Bundle: All formats packaged together
- Custom Templates: User-defined report layouts
"""

import json
import csv
import io
import os
import zipfile
from datetime import datetime
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import asdict
import xml.etree.ElementTree as ET
import xml.dom.minidom as minidom


class AdvancedExporter:
    """Enhanced export capabilities for Purple Suite reports"""

    def __init__(self, report_data: Dict, report_id: str, generated_at: datetime):
        self.report_data = report_data
        self.report_id = report_id
        self.generated_at = generated_at
        self.findings = report_data.get('findings', [])
        self.hosts = report_data.get('hosts', [])
        self.services = report_data.get('services', [])

    # ═══════════════════════════════════════════════════════════════════════════
    # PDF EXPORT
    # ═══════════════════════════════════════════════════════════════════════════

    def export_pdf(self, report_type: str = 'executive') -> bytes:
        """
        Export to PDF with professional formatting.
        Requires reportlab library.
        """
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import letter, A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import inch
            from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak, Image
            from reportlab.lib.enums import TA_CENTER, TA_LEFT
        except ImportError:
            return None

        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter, topMargin=0.5*inch, bottomMargin=0.5*inch)
        story = []
        styles = getSampleStyleSheet()

        custom_title = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=28,
            textColor=colors.HexColor('#7c3aed'),
            spaceAfter=12,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        )

        custom_heading = ParagraphStyle(
            'CustomHeading',
            parent=styles['Heading2'],
            fontSize=14,
            textColor=colors.HexColor('#334155'),
            spaceAfter=10,
            spaceBefore=10,
            fontName='Helvetica-Bold'
        )

        story.append(Paragraph("PURPLE SUITE", custom_title))
        story.append(Paragraph(f"Security Assessment Report", styles['Heading2']))
        story.append(Paragraph(f"Report ID: {self.report_id} | Generated: {self.generated_at.strftime('%B %d, %Y')}", styles['Normal']))
        story.append(Spacer(1, 0.3*inch))

        if report_type == 'executive':
            self._build_executive_pdf(story, styles, custom_heading)
        else:
            self._build_technical_pdf(story, styles, custom_heading)

        doc.build(story)
        return buffer.getvalue()

    def _build_executive_pdf(self, story, styles, heading_style):
        """Build executive summary PDF section"""
        from reportlab.lib import colors
        from reportlab.lib.units import inch
        from reportlab.platypus import Table, TableStyle, Paragraph, Spacer
        from reportlab.lib.enums import TA_CENTER, TA_LEFT

        story.append(Paragraph("Executive Summary", heading_style))
        story.append(Spacer(1, 0.2*inch))

        critical = len([f for f in self.findings if isinstance(f, dict) and f.get('severity') == 'CRITICAL'])
        high = len([f for f in self.findings if isinstance(f, dict) and f.get('severity') == 'HIGH'])
        total = len(self.findings)

        summary_data = [
            ['Total Hosts', 'Total Findings', 'Critical', 'High'],
            [str(len(self.hosts)), str(total), str(critical), str(high)]
        ]

        summary_table = Table(summary_data, colWidths=[1.5*inch, 1.5*inch, 1.5*inch, 1.5*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#7c3aed')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 11),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey),
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 0.3*inch))

        story.append(Paragraph("Top Findings", heading_style))
        for i, finding in enumerate(self.findings[:5], 1):
            if isinstance(finding, dict):
                title = finding.get('title', 'N/A')
                severity = finding.get('severity', 'N/A')
                cvss = finding.get('cvss', 0)
                story.append(Paragraph(f"<b>{i}. {title}</b> [{severity}] CVSS: {cvss}", styles['Normal']))
                story.append(Spacer(1, 0.1*inch))

    def _build_technical_pdf(self, story, styles, heading_style):
        """Build technical report PDF section"""
        from reportlab.lib import colors
        from reportlab.lib.units import inch
        from reportlab.platypus import Table, TableStyle, Paragraph, Spacer

        story.append(Paragraph("Technical Report", heading_style))
        story.append(Spacer(1, 0.2*inch))

        story.append(Paragraph("Hosts Assessed", heading_style))
        for host in self.hosts[:10]:
            host_info = f"{host.get('ip', 'N/A')} - {host.get('hostname', 'N/A')} ({host.get('os', 'Unknown')})"
            story.append(Paragraph(host_info, styles['Normal']))
        story.append(Spacer(1, 0.2*inch))

        story.append(Paragraph("All Findings", heading_style))
        for finding in self.findings:
            if isinstance(finding, dict):
                title = finding.get('title', 'N/A')
                severity = finding.get('severity', 'N/A')
                description = finding.get('description', 'N/A')[:100]
                story.append(Paragraph(f"<b>{title}</b> [{severity}]", styles['Normal']))
                story.append(Paragraph(description, styles['Normal']))
                story.append(Spacer(1, 0.1*inch))

    # ═══════════════════════════════════════════════════════════════════════════
    # EXCEL EXPORT
    # ═══════════════════════════════════════════════════════════════════════════

    def export_xlsx(self) -> bytes:
        """
        Export to XLSX with multiple sheets and professional formatting.
        Requires openpyxl library.
        """
        try:
            from openpyxl import Workbook
            from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
            from openpyxl.utils import get_column_letter
        except ImportError:
            return None

        wb = Workbook()
        wb.remove(wb.active)

        self._create_summary_sheet(wb)
        self._create_findings_sheet(wb)
        self._create_hosts_sheet(wb)
        self._create_services_sheet(wb)
        self._create_remediation_sheet(wb)

        buffer = io.BytesIO()
        wb.save(buffer)
        return buffer.getvalue()

    def _create_summary_sheet(self, wb):
        """Create summary sheet in XLSX"""
        try:
            from openpyxl.styles import Font, PatternFill, Alignment
        except ImportError:
            return

        ws = wb.create_sheet("Summary", 0)
        
        header_fill = PatternFill(start_color="7c3aed", end_color="7c3aed", fill_type="solid")
        header_font = Font(bold=True, color="FFFFFF", size=12)

        ws['A1'] = "Purple Suite Assessment Report"
        ws['A1'].font = Font(bold=True, size=14, color="7c3aed")

        ws['A3'] = "Report ID:"
        ws['B3'] = self.report_id
        ws['A4'] = "Generated:"
        ws['B4'] = self.generated_at.strftime('%B %d, %Y %H:%M')

        ws['A6'] = "Assessment Summary"
        ws['A6'].font = Font(bold=True, size=11)

        summary_labels = ['Total Hosts', 'Total Services', 'Total Findings', 'Critical', 'High', 'Medium', 'Low']
        summary_values = [
            len(self.hosts),
            len(self.services),
            len(self.findings),
            len([f for f in self.findings if isinstance(f, dict) and f.get('severity') == 'CRITICAL']),
            len([f for f in self.findings if isinstance(f, dict) and f.get('severity') == 'HIGH']),
            len([f for f in self.findings if isinstance(f, dict) and f.get('severity') == 'MEDIUM']),
            len([f for f in self.findings if isinstance(f, dict) and f.get('severity') == 'LOW']),
        ]

        for i, (label, value) in enumerate(zip(summary_labels, summary_values), 7):
            ws[f'A{i}'] = label
            ws[f'B{i}'] = value
            ws[f'A{i}'].font = Font(bold=True)

        ws.column_dimensions['A'].width = 25
        ws.column_dimensions['B'].width = 20

    def _create_findings_sheet(self, wb):
        """Create findings sheet in XLSX"""
        try:
            from openpyxl.styles import Font, PatternFill, Alignment
        except ImportError:
            return

        ws = wb.create_sheet("Findings")

        headers = ['ID', 'Title', 'Severity', 'CVSS', 'Affected Hosts', 'CVE IDs', 'Remediation']
        header_fill = PatternFill(start_color="7c3aed", end_color="7c3aed", fill_type="solid")
        header_font = Font(bold=True, color="FFFFFF")

        for col, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col)
            cell.value = header
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal="center")

        for row, finding in enumerate(self.findings, 2):
            if isinstance(finding, dict):
                ws.cell(row=row, column=1).value = finding.get('id', '')
                ws.cell(row=row, column=2).value = finding.get('title', '')
                ws.cell(row=row, column=3).value = finding.get('severity', '')
                ws.cell(row=row, column=4).value = finding.get('cvss', 0)
                
                hosts = finding.get('affected_hosts', [])
                ws.cell(row=row, column=5).value = '; '.join(hosts[:5]) if hosts else ''
                
                cves = finding.get('cve_ids', [])
                ws.cell(row=row, column=6).value = '; '.join(cves) if cves else ''
                
                ws.cell(row=row, column=7).value = finding.get('remediation', '')

        for col in range(1, len(headers) + 1):
            ws.column_dimensions[chr(64 + col)].width = 20

    def _create_hosts_sheet(self, wb):
        """Create hosts sheet in XLSX"""
        try:
            from openpyxl.styles import Font, PatternFill, Alignment
        except ImportError:
            return

        ws = wb.create_sheet("Hosts")

        headers = ['IP Address', 'Hostname', 'OS', 'Risk Score', 'Compromised']
        header_fill = PatternFill(start_color="7c3aed", end_color="7c3aed", fill_type="solid")
        header_font = Font(bold=True, color="FFFFFF")

        for col, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col)
            cell.value = header
            cell.fill = header_fill
            cell.font = header_font

        for row, host in enumerate(self.hosts, 2):
            if isinstance(host, dict):
                ws.cell(row=row, column=1).value = host.get('ip', '')
                ws.cell(row=row, column=2).value = host.get('hostname', '')
                ws.cell(row=row, column=3).value = host.get('os', '')
                ws.cell(row=row, column=4).value = host.get('risk_score', 0)
                ws.cell(row=row, column=5).value = 'Yes' if host.get('compromised') else 'No'

        for col in range(1, len(headers) + 1):
            ws.column_dimensions[chr(64 + col)].width = 18

    def _create_services_sheet(self, wb):
        """Create services sheet in XLSX"""
        try:
            from openpyxl.styles import Font, PatternFill
        except ImportError:
            return

        ws = wb.create_sheet("Services")

        headers = ['Host', 'Port', 'Protocol', 'Service', 'Version', 'Banner']
        header_fill = PatternFill(start_color="7c3aed", end_color="7c3aed", fill_type="solid")
        header_font = Font(bold=True, color="FFFFFF")

        for col, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col)
            cell.value = header
            cell.fill = header_fill
            cell.font = header_font

        for row, svc in enumerate(self.services, 2):
            if isinstance(svc, dict):
                ws.cell(row=row, column=1).value = svc.get('host', '')
                ws.cell(row=row, column=2).value = svc.get('port', '')
                ws.cell(row=row, column=3).value = svc.get('protocol', '')
                ws.cell(row=row, column=4).value = svc.get('service', '')
                ws.cell(row=row, column=5).value = svc.get('version', '')
                ws.cell(row=row, column=6).value = svc.get('banner', '')[:50]

        for col in range(1, len(headers) + 1):
            ws.column_dimensions[chr(64 + col)].width = 15

    def _create_remediation_sheet(self, wb):
        """Create remediation action plan sheet in XLSX"""
        try:
            from openpyxl.styles import Font, PatternFill
        except ImportError:
            return

        ws = wb.create_sheet("Remediation")

        headers = ['Priority', 'Finding', 'Timeline', 'Recommended Action', 'Owner']
        header_fill = PatternFill(start_color="7c3aed", end_color="7c3aed", fill_type="solid")
        header_font = Font(bold=True, color="FFFFFF")

        for col, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col)
            cell.value = header
            cell.fill = header_fill
            cell.font = header_font

        priority_map = {'CRITICAL': '1 - Immediate', 'HIGH': '2 - 24-48 hours', 'MEDIUM': '3 - 1-2 weeks', 'LOW': '4 - 30 days'}
        timeline_map = {'CRITICAL': '24-48 hours', 'HIGH': '3-5 days', 'MEDIUM': '1-2 weeks', 'LOW': '30 days'}

        row = 2
        for finding in self.findings:
            if isinstance(finding, dict) and finding.get('severity') in priority_map:
                ws.cell(row=row, column=1).value = priority_map.get(finding.get('severity'), '')
                ws.cell(row=row, column=2).value = finding.get('title', '')
                ws.cell(row=row, column=3).value = timeline_map.get(finding.get('severity'), '')
                ws.cell(row=row, column=4).value = finding.get('remediation', '')
                ws.cell(row=row, column=5).value = 'Security Team'
                row += 1

        for col in range(1, len(headers) + 1):
            ws.column_dimensions[chr(64 + col)].width = 20

    # ═══════════════════════════════════════════════════════════════════════════
    # XML EXPORT
    # ═══════════════════════════════════════════════════════════════════════════

    def export_xml(self) -> str:
        """Export to XML format for SIEM/compliance systems"""
        root = ET.Element('SecurityAssessmentReport')
        root.set('reportId', self.report_id)
        root.set('generated', self.generated_at.isoformat())

        metadata = ET.SubElement(root, 'Metadata')
        ET.SubElement(metadata, 'ReportID').text = self.report_id
        ET.SubElement(metadata, 'GeneratedAt').text = self.generated_at.isoformat()
        ET.SubElement(metadata, 'TotalHosts').text = str(len(self.hosts))
        ET.SubElement(metadata, 'TotalFindings').text = str(len(self.findings))

        findings_elem = ET.SubElement(root, 'Findings')
        for finding in self.findings:
            if isinstance(finding, dict):
                finding_elem = ET.SubElement(findings_elem, 'Finding')
                ET.SubElement(finding_elem, 'ID').text = str(finding.get('id', ''))
                ET.SubElement(finding_elem, 'Title').text = str(finding.get('title', ''))
                ET.SubElement(finding_elem, 'Severity').text = str(finding.get('severity', ''))
                ET.SubElement(finding_elem, 'CVSS').text = str(finding.get('cvss', 0))
                ET.SubElement(finding_elem, 'Description').text = str(finding.get('description', ''))
                ET.SubElement(finding_elem, 'Remediation').text = str(finding.get('remediation', ''))

                hosts_elem = ET.SubElement(finding_elem, 'AffectedHosts')
                for host in finding.get('affected_hosts', []):
                    ET.SubElement(hosts_elem, 'Host').text = str(host)

        hosts_elem = ET.SubElement(root, 'Hosts')
        for host in self.hosts:
            if isinstance(host, dict):
                host_elem = ET.SubElement(hosts_elem, 'Host')
                ET.SubElement(host_elem, 'IP').text = str(host.get('ip', ''))
                ET.SubElement(host_elem, 'Hostname').text = str(host.get('hostname', ''))
                ET.SubElement(host_elem, 'OS').text = str(host.get('os', ''))
                ET.SubElement(host_elem, 'RiskScore').text = str(host.get('risk_score', 0))

        xml_str = minidom.parseString(ET.tostring(root)).toprettyxml(indent="  ")
        return xml_str.split('\n', 1)[1]

    # ═══════════════════════════════════════════════════════════════════════════
    # SARIF EXPORT (Security Analysis Results Interface Format)
    # ═══════════════════════════════════════════════════════════════════════════

    def export_sarif(self) -> str:
        """Export to SARIF format for IDE integration and compliance"""
        sarif_report = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Purple Suite",
                            "version": "4.1",
                            "informationUri": "https://purple.suite/",
                            "rules": self._generate_sarif_rules()
                        }
                    },
                    "results": self._generate_sarif_results()
                }
            ]
        }
        return json.dumps(sarif_report, indent=2)

    def _generate_sarif_rules(self) -> List[Dict]:
        """Generate SARIF rule definitions"""
        rules = []
        for finding in self.findings:
            if isinstance(finding, dict):
                rule_id = finding.get('id', 'FINDING-000')
                rules.append({
                    "id": rule_id,
                    "name": finding.get('title', ''),
                    "shortDescription": {
                        "text": finding.get('description', '')[:100]
                    },
                    "fullDescription": {
                        "text": finding.get('description', '')
                    },
                    "properties": {
                        "cvss": finding.get('cvss', 0),
                        "cve": finding.get('cve_ids', [])
                    }
                })
        return rules

    def _generate_sarif_results(self) -> List[Dict]:
        """Generate SARIF results"""
        results = []
        severity_map = {
            'CRITICAL': 'error',
            'HIGH': 'error',
            'MEDIUM': 'warning',
            'LOW': 'note',
            'INFO': 'note'
        }

        for finding in self.findings:
            if isinstance(finding, dict):
                result = {
                    "ruleId": finding.get('id', ''),
                    "level": severity_map.get(finding.get('severity', 'MEDIUM'), 'warning'),
                    "message": {
                        "text": finding.get('title', '')
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "address": {
                                    "relativeUrl": host
                                }
                            }
                        } for host in finding.get('affected_hosts', [])[:3]
                    ]
                }
                results.append(result)
        return results

    # ═══════════════════════════════════════════════════════════════════════════
    # MARKDOWN EXPORT
    # ═══════════════════════════════════════════════════════════════════════════

    def export_markdown(self) -> str:
        """Export to Markdown format for documentation and Git integration"""
        lines = []

        lines.append(f"# Purple Suite Security Assessment Report\n")
        lines.append(f"**Report ID:** {self.report_id}")
        lines.append(f"**Generated:** {self.generated_at.strftime('%B %d, %Y at %H:%M')}\n")

        lines.append("## Executive Summary\n")
        lines.append(f"- **Total Hosts:** {len(self.hosts)}")
        lines.append(f"- **Total Findings:** {len(self.findings)}")
        lines.append(f"- **Critical Issues:** {len([f for f in self.findings if isinstance(f, dict) and f.get('severity') == 'CRITICAL'])}")
        lines.append(f"- **High Issues:** {len([f for f in self.findings if isinstance(f, dict) and f.get('severity') == 'HIGH'])}\n")

        lines.append("## Findings by Severity\n")
        severity_groups = {}
        for finding in self.findings:
            if isinstance(finding, dict):
                sev = finding.get('severity', 'UNKNOWN')
                if sev not in severity_groups:
                    severity_groups[sev] = []
                severity_groups[sev].append(finding)

        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
            if severity in severity_groups:
                lines.append(f"### {severity}\n")
                for finding in severity_groups[severity]:
                    lines.append(f"#### {finding.get('title', '')}")
                    lines.append(f"- **CVSS:** {finding.get('cvss', 0)}")
                    lines.append(f"- **Description:** {finding.get('description', '')}")
                    lines.append(f"- **Affected Hosts:** {', '.join(finding.get('affected_hosts', []))}")
                    lines.append(f"- **Remediation:** {finding.get('remediation', '')}\n")

        lines.append("## Hosts Assessed\n")
        lines.append("| IP | Hostname | OS | Risk Score |")
        lines.append("|-------|----------|-----|------------|")
        for host in self.hosts:
            if isinstance(host, dict):
                lines.append(f"| {host.get('ip', '')} | {host.get('hostname', '')} | {host.get('os', '')} | {host.get('risk_score', 0)} |")

        return '\n'.join(lines)

    # ═══════════════════════════════════════════════════════════════════════════
    # BUNDLE EXPORT (ZIP)
    # ═══════════════════════════════════════════════════════════════════════════

    def export_bundle(self, output_path: str, include_pdf: bool = True) -> str:
        """Export all formats bundled in ZIP"""
        zip_path = f"{output_path}/purple_suite_{self.report_id}_bundle.zip"

        with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zf:
            json_data = json.dumps(self.report_data, indent=2, default=str)
            zf.writestr(f"report_{self.report_id}.json", json_data)

            csv_data = self._export_findings_csv()
            zf.writestr(f"report_{self.report_id}_findings.csv", csv_data)

            xml_data = self.export_xml()
            zf.writestr(f"report_{self.report_id}.xml", xml_data)

            sarif_data = self.export_sarif()
            zf.writestr(f"report_{self.report_id}.sarif", sarif_data)

            md_data = self.export_markdown()
            zf.writestr(f"report_{self.report_id}.md", md_data)

            xlsx_data = self.export_xlsx()
            if xlsx_data:
                zf.writestr(f"report_{self.report_id}.xlsx", xlsx_data)

            if include_pdf:
                pdf_data = self.export_pdf()
                if pdf_data:
                    zf.writestr(f"report_{self.report_id}_executive.pdf", pdf_data)

            manifest = self._create_manifest()
            zf.writestr("MANIFEST.txt", manifest)

        return zip_path

    def _create_manifest(self) -> str:
        """Create manifest file for bundle"""
        lines = []
        lines.append("Purple Suite Report Bundle Manifest")
        lines.append(f"Report ID: {self.report_id}")
        lines.append(f"Generated: {self.generated_at.isoformat()}")
        lines.append("")
        lines.append("Included Files:")
        lines.append(f"- report_{self.report_id}.json (Complete data in JSON)")
        lines.append(f"- report_{self.report_id}_findings.csv (Findings in CSV)")
        lines.append(f"- report_{self.report_id}.xml (Structured XML for SIEM)")
        lines.append(f"- report_{self.report_id}.sarif (IDE-compatible SARIF)")
        lines.append(f"- report_{self.report_id}.md (Markdown documentation)")
        lines.append(f"- report_{self.report_id}.xlsx (Excel workbook)")
        lines.append(f"- report_{self.report_id}_executive.pdf (PDF executive summary)")
        return '\n'.join(lines)

    def _export_findings_csv(self) -> str:
        """Export findings to CSV"""
        output = io.StringIO()
        writer = csv.writer(output)

        writer.writerow(['ID', 'Title', 'Severity', 'CVSS', 'Affected Hosts', 'CVE IDs', 'Remediation'])

        for finding in self.findings:
            if isinstance(finding, dict):
                writer.writerow([
                    finding.get('id', ''),
                    finding.get('title', ''),
                    finding.get('severity', ''),
                    finding.get('cvss', 0),
                    '; '.join(finding.get('affected_hosts', [])[:5]),
                    '; '.join(finding.get('cve_ids', [])),
                    finding.get('remediation', '')
                ])

        return output.getvalue()

    # ═══════════════════════════════════════════════════════════════════════════
    # FILTERED EXPORT
    # ═══════════════════════════════════════════════════════════════════════════

    def export_filtered(self, format: str, severity_filter: Optional[List[str]] = None,
                       host_filter: Optional[List[str]] = None) -> str:
        """Export with filtering by severity or hosts"""
        filtered_data = self.report_data.copy()

        if severity_filter:
            filtered_findings = [f for f in self.findings 
                               if isinstance(f, dict) and f.get('severity') in severity_filter]
            filtered_data['findings'] = filtered_findings
        
        if host_filter:
            filtered_hosts = [h for h in self.hosts 
                            if isinstance(h, dict) and h.get('ip') in host_filter]
            filtered_data['hosts'] = filtered_hosts

        exporter = AdvancedExporter(filtered_data, self.report_id, self.generated_at)

        if format.lower() == 'json':
            return json.dumps(filtered_data, indent=2, default=str)
        elif format.lower() == 'csv':
            return exporter._export_findings_csv()
        elif format.lower() == 'xml':
            return exporter.export_xml()
        elif format.lower() == 'markdown':
            return exporter.export_markdown()
        elif format.lower() == 'sarif':
            return exporter.export_sarif()
        else:
            return ''
