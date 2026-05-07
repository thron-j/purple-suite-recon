#!/usr/bin/env python3
import ast
import sys
import os

base_path = r'e:\Blue_suite\purple_surface_attack_scan'
files = [
    'console_logger.py',
    'purple_suite_gui.py',
    'core/advanced_postex.py',
    'modules/exploit_framework.py',
    'modules/exploit_implementations.py',
]

for fname in files:
    fpath = os.path.join(base_path, fname)
    try:
        with open(fpath, 'r', encoding='utf-8', errors='ignore') as f:
            code = f.read()
        ast.parse(code)
        print(f"OK: {fname}")
    except SyntaxError as e:
        print(f"SYNTAX ERROR in {fname} at line {e.lineno}: {e.msg}")
        sys.exit(1)
    except Exception as e:
        print(f"ERROR in {fname}: {e}")
        sys.exit(1)

print("\nAll files syntax OK!")
