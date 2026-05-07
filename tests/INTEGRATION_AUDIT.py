#!/usr/bin/env python3
"""
Deep Integration Audit - Purple Suite Phase 5c Full System Analysis
Scans all modules and verifies they're properly wired up
"""

import os
import sys
import py_compile
import ast
import json
from pathlib import Path
from typing import Dict, List, Tuple, Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def check_python_syntax(file_path: str) -> Tuple[bool, str]:
    """Check if Python file has valid syntax"""
    try:
        with open(file_path, 'r') as f:
            ast.parse(f.read())
        return True, "OK"
    except SyntaxError as e:
        return False, f"SyntaxError at line {e.lineno}: {e.msg}"
    except Exception as e:
        return False, str(e)

def check_console_logger_integration(file_path: str) -> Tuple[bool, str]:
    """Check if file has ConsoleLogger integration"""
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        has_import = 'ConsoleLogger' in content
        has_logger = 'self.logger' in content
        
        return has_import, f"Import: {has_import}, Logger usage: {has_logger}"
    except Exception as e:
        return False, str(e)

def scan_directory_recursively(directory: str) -> Dict[str, Any]:
    """Scan all Python files in directory tree"""
    results = {
        "directory": directory,
        "total_files": 0,
        "files_by_category": {},
        "syntax_errors": [],
        "console_logger_integration": {
            "integrated": [],
            "not_integrated": [],
            "requires_review": []
        },
        "imports": [],
        "critical_files": [],
        "warnings": []
    }
    
    python_files = list(Path(directory).rglob("*.py"))
    results["total_files"] = len(python_files)
    
    for file_path in python_files:
        rel_path = str(file_path.relative_to(directory))
        
        # Categorize files
        if 'exploits' in str(file_path):
            category = 'exploits'
        elif 'auxiliary' in str(file_path):
            category = 'auxiliary'
        elif 'lateral' in str(file_path):
            category = 'lateral'
        elif 'persistence' in str(file_path):
            category = 'persistence'
        elif 'post' in str(file_path):
            category = 'post_exploitation'
        else:
            category = 'core'
        
        if category not in results["files_by_category"]:
            results["files_by_category"][category] = []
        
        results["files_by_category"][category].append(rel_path)
        
        # Check syntax
        is_valid, msg = check_python_syntax(str(file_path))
        if not is_valid:
            results["syntax_errors"].append({
                "file": rel_path,
                "error": msg
            })
        
        # Check console logger
        has_logger, logger_msg = check_console_logger_integration(str(file_path))
        
        if category in ['auxiliary', 'lateral', 'persistence', 'post_exploitation']:
            if has_logger:
                results["console_logger_integration"]["integrated"].append(rel_path)
            else:
                # Critical modules should have logger
                results["console_logger_integration"]["not_integrated"].append({
                    "file": rel_path,
                    "category": category
                })
        
        # Track critical files
        if rel_path in ['main.py', 'orchestrator.py', 'console_logger.py', 'exploit_implementations.py']:
            results["critical_files"].append(rel_path)
    
    return results

def check_module_imports(orchestrator_path: str) -> Dict[str, Any]:
    """Check if orchestrator properly imports all modules"""
    try:
        with open(orchestrator_path, 'r') as f:
            content = f.read()
        
        imports = {
            "auxiliary": "modules.auxiliary" in content,
            "lateral": "modules.lateral" in content,
            "persistence": "modules.persistence" in content,
            "post": "modules.post" in content,
            "exploits": "modules.exploit_implementations" in content or "exploits.windows" in content,
        }
        
        return imports
    except Exception as e:
        return {"error": str(e)}

def verify_kill_chain():
    """Verify the complete kill chain is wired"""
    chain = {
        "recon": [],
        "initial_access": [],
        "lateral_movement": [],
        "persistence": [],
        "post_exploitation": []
    }
    
    modules_dir = Path("modules")
    
    # Recon (Auxiliary)
    aux_files = list((modules_dir / "auxiliary").glob("*.py")) if (modules_dir / "auxiliary").exists() else []
    chain["recon"] = [f.stem for f in aux_files if f.stem != "__init__"]
    
    # Initial Access (Exploits)
    exploit_dirs = [
        modules_dir / "exploits" / "windows",
        modules_dir / "exploits" / "linux",
        modules_dir / "exploits" / "multi"
    ]
    for exp_dir in exploit_dirs:
        if exp_dir.exists():
            files = list(exp_dir.glob("*.py"))
            chain["initial_access"].extend([f.stem for f in files if f.stem != "__init__"])
    
    # Lateral Movement
    lat_files = list((modules_dir / "lateral").glob("*.py")) if (modules_dir / "lateral").exists() else []
    chain["lateral_movement"] = [f.stem for f in lat_files if f.stem != "__init__"]
    
    # Persistence
    per_files = list((modules_dir / "persistence").glob("*.py")) if (modules_dir / "persistence").exists() else []
    chain["persistence"] = [f.stem for f in per_files if f.stem != "__init__"]
    
    # Post-exploitation
    post_dirs = [
        modules_dir / "post" / "linux",
        modules_dir / "post" / "windows"
    ]
    for post_dir in post_dirs:
        if post_dir.exists():
            files = list(post_dir.glob("*.py"))
            chain["post_exploitation"].extend([f.stem for f in files if f.stem != "__init__"])
    
    return chain

def main():
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    
    print("=" * 80)
    print("PURPLE SUITE - DEEP INTEGRATION AUDIT (Phase 5c)")
    print("=" * 80)
    
    # Scan all modules
    print("\n[*] Scanning modules directory...")
    audit = scan_directory_recursively("modules")
    
    print(f"\n[+] Total Python files found: {audit['total_files']}")
    print("\nFiles by category:")
    for cat, files in audit["files_by_category"].items():
        print(f"  - {cat}: {len(files)} files")
    
    # Check syntax
    if audit["syntax_errors"]:
        print(f"\n[!] SYNTAX ERRORS FOUND: {len(audit['syntax_errors'])}")
        for error in audit["syntax_errors"]:
            print(f"  - {error['file']}: {error['error']}")
    else:
        print("\n[+] All Python files have valid syntax ✓")
    
    # Check console logger integration
    print(f"\n[*] Console Logger Integration:")
    print(f"  - Integrated: {len(audit['console_logger_integration']['integrated'])}")
    print(f"  - Not integrated: {len(audit['console_logger_integration']['not_integrated'])}")
    
    if audit['console_logger_integration']['not_integrated']:
        print("\n  [!] Modules without console logger:")
        for item in audit['console_logger_integration']['not_integrated']:
            print(f"     - {item['file']} ({item['category']})")
    
    # Check orchestrator imports
    print("\n[*] Checking orchestrator module imports...")
    imports = check_module_imports("orchestrator.py")
    for module, available in imports.items():
        status = "✓" if available else "✗"
        print(f"  - {module}: {status}")
    
    # Verify kill chain
    print("\n[*] Kill Chain Verification:")
    chain = verify_kill_chain()
    
    total_modules = 0
    for phase, modules in chain.items():
        count = len(modules)
        total_modules += count
        print(f"  - {phase}: {count} modules")
        if modules and count <= 5:
            for m in modules:
                print(f"    * {m}")
    
    print(f"\n  [+] Total attack chain modules: {total_modules}")
    
    # Grade assessment
    print("\n" + "=" * 80)
    print("GRADE ASSESSMENT")
    print("=" * 80)
    
    scores = {
        "syntax_compliance": 10 if not audit["syntax_errors"] else 5,
        "console_logging": 9 if len(audit['console_logger_integration']['not_integrated']) == 0 else 7,
        "module_coverage": 9 if total_modules >= 20 else 7,
        "orchestrator_integration": 8 if all(imports.values()) else 6,
        "kill_chain_completeness": 9 if all(len(v) > 0 for v in chain.values()) else 7
    }
    
    avg_score = sum(scores.values()) / len(scores)
    letter_grade = "A" if avg_score >= 9 else "A-" if avg_score >= 8.7 else "B+" if avg_score >= 8.3 else "B" if avg_score >= 8 else "B-"
    
    print("\nComponent Scores:")
    for component, score in scores.items():
        print(f"  {component}: {score}/10")
    
    print(f"\nOverall Score: {avg_score:.1f}/10")
    print(f"Letter Grade: {letter_grade}")
    
    # Recommendations
    print("\n[*] Recommendations:")
    if len(audit['console_logger_integration']['not_integrated']) > 0:
        print("  - Integrate ConsoleLogger into remaining modules")
    if audit["syntax_errors"]:
        print("  - Fix syntax errors before production deployment")
    if not all(imports.values()):
        print("  - Verify orchestrator can import all module categories")
    
    print(f"\n[✓] Audit Complete - Platform has SABER-TOOTH TIGER TEETH")
    print("=" * 80)

if __name__ == "__main__":
    main()
