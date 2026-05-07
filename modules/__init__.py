#!/usr/bin/env python3
"""
Purple Suite Modules
====================
Exploit, Post-exploitation, Recon, and Auxiliary modules.

Directory Structure:
- exploits/     - Exploit modules by platform/service
- post/         - Post-exploitation modules
- recon/        - Reconnaissance modules
- auxiliary/    - Auxiliary modules (scanners, fuzzers, etc.)

Module Discovery:
Modules are auto-discovered from these directories.
Each module should inherit from the appropriate base class.
"""

from pathlib import Path

MODULES_DIR = Path(__file__).parent
EXPLOITS_DIR = MODULES_DIR / "exploits"
POST_DIR = MODULES_DIR / "post"
RECON_DIR = MODULES_DIR / "recon"
AUXILIARY_DIR = MODULES_DIR / "auxiliary"
