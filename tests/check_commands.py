#!/usr/bin/env python3
"""Check command handlers in GUI"""

with open('purple_suite_gui.py', encoding='utf-8', errors='ignore') as f:
    lines = f.readlines()

print("[*] Searching for command handlers...")

commands = ['extract', 'hashdump', 'persist', 'exploit', 'scan']
for cmd in commands:
    count = 0
    line_nums = []
    for i, line in enumerate(lines, 1):
        if f"'{cmd}'" in line and 'in' in line or f'"{cmd}"' in line:
            count += 1
            line_nums.append(i)
    
    if count > 0:
        print(f"[+] Found '{cmd}' referenced {count} times (first at line {line_nums[0]})")
    else:
        print(f"[-] '{cmd}' not found")

print("\n[*] Searching for console log calls...")
log_calls = ['phase_start', 'extraction_method', 'persist', 'exploit_attempt', 'exploit_success']
for call in log_calls:
    found = False
    for i, line in enumerate(lines, 1):
        if f'console_logger.{call}' in line:
            print(f"[+] console_logger.{call} found at line {i}")
            found = True
            break
    if not found:
        print(f"[-] console_logger.{call} not found")
