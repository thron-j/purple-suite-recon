# Purple Suite — Reconnaissance Edition

A surface-mapping and attack-surface reconnaissance toolkit. This is the **public reconnaissance subset** of a larger purple-team framework.

> **The full red-team capability** (active exploit modules, command-and-control, post-exploitation, lateral movement) is **not included in this repository** and is available **upon request** for vetted engagements only — authorized penetration tests, security research, CTFs, and educational contexts.

## What's in this repo

The recon and orchestration layer:

- `main.py` / `orchestrator.py` — engagement orchestration
- `purple_suite_gui.py` — operator UI
- `report_generator.py` / `advanced_export.py` — engagement reporting (Markdown + HTML + JSON)
- `console_logger.py` — structured op logging
- `core/` — shared engagement state, target tracking, evidence handling
- `modules/` — passive recon modules (subdomain enum, header inspection, OSINT, surface mapping)
- `docs/` — methodology references

## What's intentionally excluded

The following are **withheld** from this public release:

- Active exploitation modules (CVE-specific payloads, weaponized exploits)
- Command-and-control (`c2_*`)
- Post-exploitation tooling (credential access, lateral movement, persistence)
- Active attack frameworks
- Loot/exfil tooling

These exist in a private fork. **If you have a legitimate use case** — authorized red-team engagement, CTF, academic research, defensive validation — reach out via GitHub and I'll discuss access after vetting.

## Why split it this way

Two reasons:

1. **Recon is the 80%.** Most engagement value is mapping what's exposed, not popping shells. Every blue-team and bug-bounty engagement needs solid reconnaissance.
2. **Public exploit code is reckless.** Pushing weaponized modules to GitHub puts them in the hands of every script kiddie with `git clone`. Vetted-on-request is the responsible posture.

## Getting started

```bash
git clone https://github.com/<username>/purple-suite-recon.git
cd purple-suite-recon
pip install -r requirements.txt
python main.py
```

GUI: `python purple_suite_gui.py`.

## Passive Intel Integrations

Purple Suite can enrich authorized targets with passive third-party intelligence
without touching exploit modules:

- Shodan: exposed services, ports, known vuln metadata
- AlienVault OTX: pulses, tags, reputation context
- VirusTotal: domain/IP/URL reputation and analysis stats
- GitHub code search: public code references to the target
- SecurityTrails, URLScan, AbuseIPDB, GreyNoise, Censys when keys are present

Keys are loaded from environment variables first, then from
`PURPLE_SUITE_SECRETS_FILE`, `API_KEYS_BACKUP_FILE`, or `E:\api_keys_backup.txt`.
The app reports only whether a key is configured and where it came from; it does
not print or persist secret values.

Supported environment names include `SHODAN_API_KEY`, `OTX_API_KEY`,
`ALIENVAULT_OTX_API_KEY`, `VIRUSTOTAL_API_KEY`, `GITHUB_TOKEN`,
`SECURITYTRAILS_API_KEY`, `URLSCAN_API_KEY`, `ABUSEIPDB_API_KEY`,
`GREYNOISE_API_KEY`, `CENSYS_API_ID`, and `CENSYS_API_SECRET`.

Standalone passive check:

```bash
python modules/threat_intel.py example.com
```

## Status

Active development. Recon modules are stable; the orchestrator is iterating.

## Authorized use only

This software is for **authorized security testing only**. Running it against systems you don't own or don't have written permission to test is illegal in most jurisdictions. The author accepts no responsibility for misuse.
