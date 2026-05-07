@echo off
title Purple Suite v5.0 - Unified Security Testing Platform
color 0D
mode con: cols=90 lines=50

echo.
echo  ╔════════════════════════════════════════════════════════════════════════════════════╗
echo  ║                                                                                    ║
echo  ║    ██████╗ ██╗   ██╗██████╗ ██████╗ ██╗     ███████╗    ███████╗██╗   ██╗██╗████████╗███████╗
echo  ║    ██╔══██╗██║   ██║██╔══██╗██╔══██╗██║     ██╔════╝    ██╔════╝██║   ██║██║╚══██╔══╝██╔════╝
echo  ║    ██████╔╝██║   ██║██████╔╝██████╔╝██║     █████╗      ███████╗██║   ██║██║   ██║   █████╗
echo  ║    ██╔═══╝ ██║   ██║██╔══██╗██╔═══╝ ██║     ██╔══╝      ╚════██║██║   ██║██║   ██║   ██╔══╝
echo  ║    ██║     ╚██████╔╝██║  ██║██║     ███████╗███████╗    ███████║╚██████╔╝██║   ██║   ███████╗
echo  ║    ╚═╝      ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚══════╝╚══════╝    ╚══════╝ ╚═════╝ ╚═╝   ╚═╝   ╚══════╝
echo  ║                                                                                    ║
echo  ║                v5.0 - UNIFIED SECURITY TESTING PLATFORM                           ║
echo  ║                  Core Integration System + Attack Automation                       ║
echo  ║                                                                                    ║
echo  ╚════════════════════════════════════════════════════════════════════════════════════╝
echo.

cd /d "%~dp0"

echo  [1/3] Checking Python...
python --version 2>nul
if errorlevel 1 (
    python3 --version 2>nul
    if errorlevel 1 (
        echo.
        echo  [!] Python not found. Install from: https://www.python.org/downloads/
        pause
        exit /b 1
    )
)

echo.
echo  [2/3] Installing dependencies...
pip install -r requirements.txt --quiet 2>nul
if errorlevel 1 ( pip3 install -r requirements.txt --quiet 2>nul )

echo.
echo  [3/3] Initializing Purple Suite Core...
echo.
echo  ══════════════════════════════════════════════════════════════════════════════════════
echo.
echo   ┌─────────────────────────────────────────────────────────────────────────────────┐
echo   │                           60-SECOND QUICK START                                 │
echo   └─────────────────────────────────────────────────────────────────────────────────┘
echo.
echo      STEP 1: Enter target IP in the TARGET field
echo      STEP 2: Select stealth mode (paranoid/sneaky/normal)
echo      STEP 3: Click MASTER PENTEST or use console commands
echo.
echo   ┌─────────────────────────────────────────────────────────────────────────────────┐
echo   │                          NEW v5.0 COMMANDS                                       │
echo   └─────────────────────────────────────────────────────────────────────────────────┘
echo.
echo      $ autoattack 192.168.1.1    Full automated attack pipeline
echo      $ plan 192.168.1.1          Show attack recommendations
echo      $ modules smb               Search exploit modules
echo      $ graph                     Show attack paths
echo.
echo   ┌─────────────────────────────────────────────────────────────────────────────────┐
echo   │                            CLASSIC COMMANDS                                      │
echo   └─────────────────────────────────────────────────────────────────────────────────┘
echo.
echo      $ attack 192.168.1.1        Full attack chain
echo      $ pwn 192.168.1.1           Quick scan + exploit
echo      $ scan quick                Port scan
echo      $ help                      Show all commands
echo.
echo   ┌─────────────────────────────────────────────────────────────────────────────────┐
echo   │                            LAUNCH MODES                                          │
echo   └─────────────────────────────────────────────────────────────────────────────────┘
echo.
echo      python main.py              GUI (default)
echo      python main.py --console    Console mode
echo      python main.py --headless   Automation mode
echo.
echo  ══════════════════════════════════════════════════════════════════════════════════════
echo.

REM Try main.py first (new unified entry point)
python main.py 2>nul
if errorlevel 1 (
    python3 main.py 2>nul
)

REM Fallback to direct GUI launch
if errorlevel 1 (
    echo  [!] Trying direct GUI launch...
    python purple_suite_gui.py 2>nul
    if errorlevel 1 ( python3 purple_suite_gui.py 2>nul )
)

if errorlevel 1 (
    echo.
    echo  ╔═════════════════════════════════════════════════════════════════════╗
    echo  ║                     FAILED TO START                                 ║
    echo  ╚═════════════════════════════════════════════════════════════════════╝
    echo.
    echo  Try these fixes:
    echo  1. Install Python 3.8+ from python.org
    echo  2. Run: pip install -r requirements.txt
    echo  3. Run: python main.py
    echo.
    pause
)
