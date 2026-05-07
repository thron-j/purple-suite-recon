#!/usr/bin/env python3
"""Check GUI console logger integration"""

with open('purple_suite_gui.py', encoding='utf-8', errors='ignore') as f:
    lines = f.readlines()

print("[*] Checking console_logger usage in purple_suite_gui.py...")

console_logger_init = None
console_logger_usage = []

for i, line in enumerate(lines, 1):
    if 'ConsoleLogger(' in line:
        if not console_logger_init:
            console_logger_init = (i, line.strip())
        console_logger_usage.append((i, line.strip()))
    elif 'self.console_logger' in line:
        console_logger_usage.append((i, line.strip()))

if console_logger_init:
    print(f"[+] ConsoleLogger instantiation found at line {console_logger_init[0]}")
    print(f"    {console_logger_init[1][:80]}...")
else:
    print("[-] ConsoleLogger instantiation NOT found")

if console_logger_usage:
    print(f"[+] Found {len(console_logger_usage)} console_logger usages")
    for line_num, line_text in console_logger_usage[:5]:
        print(f"    Line {line_num}: {line_text[:70]}...")
else:
    print("[-] No console_logger usages found")

print("\n[*] Checking for extract/hashdump/persist command handlers...")
handlers = ['def cmd_extract', 'def cmd_hashdump', 'def cmd_persist']
for handler in handlers:
    found = False
    for i, line in enumerate(lines, 1):
        if handler in line:
            print(f"[+] {handler} found at line {i}")
            found = True
            break
    if not found:
        print(f"[-] {handler} NOT found")
