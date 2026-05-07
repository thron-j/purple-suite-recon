#!/usr/bin/env python3
"""Test critical imports"""
import sys
import os

sys.path.insert(0, 'modules')

print("[*] Testing console_logger...")
try:
    from console_logger import ConsoleLogger, LogLevel
    print("[+] console_logger OK")
except Exception as e:
    print(f"[-] console_logger FAILED: {e}")

print("[*] Testing exploit_implementations...")
try:
    from exploit_implementations import attach_exploit_functions, EXPLOIT_REGISTRY
    print("[+] exploit_implementations OK")
except Exception as e:
    print(f"[-] exploit_implementations FAILED: {e}")

print("[*] Testing exploit_framework...")
try:
    from exploit_framework import ExploitExecutor, ExploitModule, EXPLOIT_DATABASE
    print("[+] exploit_framework OK")
except Exception as e:
    print(f"[-] exploit_framework FAILED: {e}")

print("[*] Testing advanced_postex...")
try:
    sys.path.insert(0, 'core')
    from advanced_postex import AdvancedPostEx, CredentialType
    print("[+] advanced_postex OK")
except Exception as e:
    print(f"[-] advanced_postex FAILED: {e}")

print("\n[*] All critical imports tested")
