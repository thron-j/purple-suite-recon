# Purple Suite v5.0 - Advanced Export Features

## Overview

Purple Suite v5.0 supports 10+ professional export formats for comprehensive reporting. Enhanced with robust error handling, type safety, and detailed error feedback in the GUI.

**v5.0 Improvements:**
- Enhanced error tracking with detailed messages
- Type-safe data extraction from orchestrator
- GUI displays export errors instead of silent failures
- isinstance checks prevent crashes on mixed data types

## Export Format Categories

### 1. Standard Formats (HTML, JSON, CSV)

**Formats:**
- **HTML** - Beautiful, styled reports viewable in any browser
  - Executive Summary - Board-ready, 2-3 pages with key metrics
  - Technical Report - Comprehensive findings with all details
- **JSON** - Complete data export for SIEM systems and integrations
- **CSV** - Findings in spreadsheet format for Excel/Google Sheets

**Use Cases:**
- Quick review in web browser
- SIEM import and automation
- Spreadsheet analysis and sharing

---

### 2. Advanced Formats (PDF, XLSX, XML, SARIF, Markdown)

#### PDF Export
- **Professional formatting** with Purple Suite branding
- **Print-ready** - optimal for printing or archiving
- **Executive Summary** - condensed findings for presentations
- Generated using reportlab with styled tables and sections

**Use:** Board presentations, executive briefings, compliance archives

#### XLSX Export (Excel Workbook)
- **Multi-sheet workbook** with professional styling:
  - Summary sheet - Key metrics and statistics
  - Findings sheet - All security findings with severity
  - Hosts sheet - Network inventory
  - Services sheet - Discovered services and versions
  - Remediation sheet - Action plan with timelines
- **Color-coded** findings by severity
- **Sortable/filterable** data for analysis

**Use:** Detailed analysis, spreadsheet workflows, management dashboards

#### XML Export
- **Structured format** for enterprise compliance systems
- **SIEM integration** - compatible with SIEM ingestion
- **Standards-compliant** - valid XML for parsing
- Full hierarchical data structure

**Use:** Compliance systems, SIEM import, enterprise automation

#### SARIF Export (Security Analysis Results Interface Format)
- **IDE-compatible** format for developer integration
- **Security tool standard** - same format as VS Code, SonarQube, etc.
- **Tool-independent** results interface
- Perfect for **CI/CD pipelines** and automated security scanning

**Use:** Developer tools, CI/CD integration, automated security workflows

#### Markdown Export
- **Readable documentation** format
- **Git-friendly** - can be committed to repositories
- **Wiki-compatible** - for internal documentation
- Organized by severity level

**Use:** Documentation, version control integration, internal wikis

---

### 3. Bundle Export (ZIP)

**Complete Package:**
- All formats in a single ZIP file:
  - HTML (Executive + Technical)
  - JSON, CSV, XML
  - PDF, XLSX
  - SARIF, Markdown
- **MANIFEST.txt** - File listing and details
- **Single download** - all data at once

**Use:** Comprehensive delivery to stakeholders, backup archives

---

## GUI Usage

### Quick Export (2 clicks)

1. **Click Export Button** in Purple Suite GUI
2. **Choose Format Type:**
   - **YES** = Advanced Formats (PDF, XLSX, XML, SARIF, Markdown, ZIP Bundle)
   - **NO** = Standard Formats (HTML, JSON, CSV)
3. **Select Output Directory**
4. **Reports are generated** - progress shown in console

### What You Get

#### Advanced Format Export Console Output:
```
═══════════════════════════════════════════════════════════
            ADVANCED REPORT GENERATION (Multi-Format)       
═══════════════════════════════════════════════════════════

[*] Generating reports in: /path/to/reports
[*] Report ID: PS-20250102-143022

[*] Standard Formats:
    [+] Executive Summary (HTML)...
    [+] Technical Report (HTML)...
    [+] JSON Export (SIEM)...
    [+] CSV Export (Spreadsheet)...

[*] Advanced Formats:
    [+] PDF Report (Professional)...
    [+] Excel Workbook (Multi-sheet)...
    [+] XML Export (Compliance)...
    [+] SARIF Format (IDE Integration)...
    [+] Markdown Export (Documentation)...
    [+] ZIP Bundle (All Formats)...

[+] Reports generated successfully!

    Report ID: PS-20250102-143022
    
    Generated Files:
    • Executive Report (HTML)
    • Technical Report (HTML)
    • JSON (SIEM)
    • CSV (Spreadsheet)
    • PDF Executive
    • Excel (XLSX)
    • XML (Compliance)
    • SARIF (IDE)
    • Markdown (Docs)
    • ZIP Bundle

[*] Output: /path/to/reports
```

---

## Format Details

### Executive Summary HTML
- Board-ready presentation (2-3 pages)
- Key metrics dashboard
- Top 5 critical findings
- Attack narrative
- Risk assessment
- Immediate actions recommended
- Professional styling with Purple Suite branding

### Technical Report HTML
- Comprehensive findings list
- All hosts assessed
- Full service enumeration
- Complete vulnerability details
- Evidence and remediation steps
- Standards mapping (CIS, NIST, ISO 27001)

### Findings Sheet (CSV/XLSX)
Columns include:
- Finding ID
- Title
- Severity (CRITICAL, HIGH, MEDIUM, LOW)
- CVSS Score
- Affected Hosts
- CVE IDs
- Recommended Remediation
- CIS Controls
- NIST Controls
- ISO 27001 References

### Hosts Sheet (XLSX)
- IP Address
- Hostname
- Operating System
- Risk Score
- Compromised Status

### Services Sheet (XLSX)
- Host IP
- Port Number
- Protocol (TCP/UDP)
- Service Name
- Version
- Banner Information

### Remediation Sheet (XLSX)
- Priority Level
- Finding Title
- Timeline to Fix
- Recommended Action
- Suggested Owner

### JSON Structure
```json
{
  "report_id": "PS-20250102-143022",
  "generated_at": "2025-01-02T14:30:22",
  "summary": {
    "total_hosts": 15,
    "total_services": 47,
    "total_credentials": 8,
    "verified_credentials": 5,
    "attack_paths": 3,
    "total_findings": 12,
    "critical": 2,
    "high": 4,
    "medium": 4,
    "low": 2
  },
  "findings": [...],
  "hosts": [...],
  "services": [...],
  "credentials": [...],
  "attack_paths": [...],
  "exploits": [...],
  "timeline": [...]
}
```

### SARIF Structure
- Compatible with VS Code, SonarQube, Security Advisories
- Includes rule definitions and security analysis results
- Severity levels mapped to SARIF levels (error, warning, note)
- Locations include affected hosts
- Properties include CVSS scores and CVE references

---

## Advanced Features

### Filtered Export (Programmatic)

Export with custom filters:

```python
from report_generator import ReportGenerator

generator = ReportGenerator(scan_data)

# Export only CRITICAL findings
critical_only = generator.export_filtered(
    'json',
    severity_filter=['CRITICAL']
)

# Export specific hosts
host_subset = generator.export_filtered(
    'csv',
    host_filter=['192.168.1.10', '192.168.1.20']
)
```

### Programmatic Report Generation

```python
from report_generator import ReportGenerator
from advanced_export import AdvancedExporter

# Create generator
generator = ReportGenerator(scan_data, orchestrator_state)
generator.generate_findings_from_scan()

# Save all formats
files = generator.save_reports(output_dir='/path/to/reports')
# Returns: {
#   'executive_html': 'file.html',
#   'technical_html': 'file.html', 
#   'json': 'file.json',
#   'csv': 'file.csv',
#   'pdf_executive': 'file.pdf',
#   'xlsx': 'file.xlsx',
#   'xml': 'file.xml',
#   'sarif': 'file.sarif',
#   'markdown': 'file.md',
#   'bundle': 'file.zip'
# }
```

---

## File Naming Convention

All exports follow the pattern:
```
purple_suite_{REPORT_ID}_{FORMAT}.{EXT}

Example:
purple_suite_PS-20250102-143022_executive.html
purple_suite_PS-20250102-143022_technical.html
purple_suite_PS-20250102-143022.json
purple_suite_PS-20250102-143022.csv
purple_suite_PS-20250102-143022_executive.pdf
purple_suite_PS-20250102-143022.xlsx
purple_suite_PS-20250102-143022.xml
purple_suite_PS-20250102-143022.sarif
purple_suite_PS-20250102-143022.md
purple_suite_PS-20250102-143022_bundle.zip
```

---

## Dependencies

### Optional Dependencies

Advanced export features work with optional libraries:

- **reportlab** - PDF generation (optional)
  ```bash
  pip install reportlab
  ```

- **openpyxl** - Excel XLSX generation (optional)
  ```bash
  pip install openpyxl
  ```

If optional dependencies are not installed, the export methods gracefully degrade to return `None`, allowing other formats to be generated.

---

## Best Practices

### For Executive Reports
- Use **PDF** for printing and presentations
- Use **HTML** for quick browser viewing
- Use **XLSX** for stakeholder analysis

### For Technical Analysis
- Use **JSON** for programmatic analysis
- Use **CSV** for spreadsheet workflows
- Use **XML** for SIEM integration

### For Developer Integration
- Use **SARIF** for CI/CD pipelines
- Use **Markdown** for Git repositories
- Use **JSON** for API integrations

### For Compliance
- Use **XML** for compliance systems
- Use **PDF** for audit trails
- Use **XLSX** for evidence tracking

### For Archival
- Use **ZIP Bundle** for complete backup
- Use **PDF** for long-term storage
- Use **Markdown** for version control

---

## Integration Examples

### SIEM Integration (JSON/XML)
```python
# Export for SIEM import
json_report = generator.export_json()
xml_report = generator.export_xml()

# Send to SIEM
import requests
requests.post('https://siem.example.com/api/ingest', json=json.loads(json_report))
```

### CI/CD Pipeline (SARIF)
```python
# Generate SARIF for CI/CD
sarif_report = generator.export_sarif()

# Parse in pipeline
import json
results = json.loads(sarif_report)
for run in results['runs']:
    for result in run['results']:
        print(f"Severity: {result['level']}, Issue: {result['message']['text']}")
```

### Documentation (Markdown)
```bash
# Generate markdown and commit
md_report = generator.export_markdown()
# Commit to Git for team review
git add report.md
git commit -m "Security assessment report"
```

---

## Troubleshooting

### PDF Not Generating
- **Cause:** reportlab not installed
- **Solution:** `pip install reportlab`
- **Fallback:** Other formats will still generate

### Excel Not Generating
- **Cause:** openpyxl not installed
- **Solution:** `pip install openpyxl`
- **Fallback:** Use CSV format instead

### Large Reports
- **Issue:** Memory usage with very large scans
- **Solution:** Use filtered exports to reduce data volume
- **Alternative:** Use ZIP bundle to compress all data

### Export Errors (v5.0 Enhancement)
- **New:** Errors are now tracked and displayed in GUI
- **Error dialog:** Shows which format(s) failed and why
- **Logging:** All export errors logged to console
- **Type safety:** isinstance checks prevent crashes on unexpected data

### Mixed Data Type Errors (v5.0 Fix)
- **Issue:** `'list' object has no attribute 'get'`
- **Cause:** Orchestrator returns mixed types (objects, dicts, lists)
- **Solution:** v5.0 adds isinstance checks throughout:
  ```python
  for item in data:
      if not isinstance(item, dict):
          continue
      # Safe to use item.get() now
  ```

---

## Summary

Purple Suite v5.0 advanced export features provide:

✓ **10+ export formats** for different use cases
✓ **Professional PDF** generation with styling
✓ **Multi-sheet Excel** workbooks with analysis
✓ **SIEM-compatible** XML and JSON formats
✓ **IDE-integrated** SARIF format for developers
✓ **Documentation-ready** Markdown format
✓ **Complete bundles** in ZIP archives
✓ **Flexible filtering** for custom exports
✓ **One-click GUI** export with progress tracking
✓ **Programmatic API** for automation
✓ **Error tracking** with GUI feedback (v5.0)
✓ **Type-safe** data extraction (v5.0)

All formats support the same comprehensive data:
- Detailed findings with CVSS scores
- Host inventory and service enumeration
- Credential discoveries
- Attack paths and exploitation chains
- Compliance standards mapping
- Timeline and forensic data

---

**Purple Suite v5.0 - Enterprise Export with Enhanced Error Handling** 📊
