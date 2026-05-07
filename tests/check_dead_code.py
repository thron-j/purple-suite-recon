#!/usr/bin/env python3
"""Check for dead code and incomplete implementations"""

import os
import re

print('[*] Checking for dead code and incomplete implementations...')

issues = []

for root, dirs, files in os.walk('.'):
    if '__pycache__' in root:
        continue
    for file in files:
        if file.endswith('.py'):
            filepath = os.path.join(root, file)
            try:
                with open(filepath, encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    lines = content.split('\n')
                
                for i, line in enumerate(lines, 1):
                    if 'NotImplementedError' in line:
                        issues.append((filepath, i, 'NotImplementedError raised'))
                    elif re.match(r'\s*\.\.\.\s*$', line):
                        issues.append((filepath, i, 'Ellipsis placeholder'))
                    elif re.match(r'\s*pass\s*$', line):
                        if i > 0 and ('def ' in lines[i-2] or 'except' in lines[i-2]):
                            issues.append((filepath, i, 'Empty function/except block'))
            except Exception as e:
                pass

if issues:
    print(f'[!] Found {len(issues)} potential issues:')
    for fp, line, msg in issues[:15]:
        print(f'    {fp}:{line} - {msg}')
else:
    print('[OK] No obvious dead code found')

print('\n[*] Checking for unused imports...')
unused = 0
for root, dirs, files in os.walk('.'):
    if '__pycache__' in root:
        continue
    for file in files:
        if file.endswith('.py') and file not in ['test_imports.py', 'check_dead_code.py', 'audit_report.py']:
            filepath = os.path.join(root, file)
            try:
                with open(filepath, encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                
                if 'import' in content and len(content) < 5000:
                    imports = re.findall(r'(?:from|import)\s+([\w\.]+)', content)
                    for imp in imports:
                        if imp not in content[content.find('import'):]:
                            unused += 1
            except:
                pass

print(f'[*] Analysis complete')
