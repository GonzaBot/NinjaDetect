@echo off
:: NinjaDetect — Windows setup
setlocal enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"
set "VENV_DIR=%SCRIPT_DIR%venv"

echo.
echo   +======================================+
echo   ^|   NinjaDetect - Windows Setup        ^|
echo   ^|   Stealth Scanner Detection          ^|
echo   +======================================+
echo.

where python >nul 2>&1
if errorlevel 1 (
    echo [!] Python not found. Download from https://python.org
    pause & exit /b 1
)

if not exist "%VENV_DIR%" (
    echo [*] Creating virtual environment...
    python -m venv "%VENV_DIR%"
    if errorlevel 1 ( echo [!] venv failed. & pause & exit /b 1 )
    echo [*] Installing dependencies (rich, requests, pyyaml, flask)...
    "%VENV_DIR%\Scripts\pip" install --quiet --upgrade pip
    "%VENV_DIR%\Scripts\pip" install rich requests pyyaml flask
    if errorlevel 1 ( echo [!] pip failed. & pause & exit /b 1 )
    echo [OK] Dependencies installed.

    set /p SCAPY="[?] Install scapy for PCAP support? (y/n): "
    if /i "!SCAPY!"=="y" (
        "%VENV_DIR%\Scripts\pip" install scapy
        echo [OK] scapy installed.
    )
) else (
    echo [OK] Virtual environment already exists.
)

if not exist "%SCRIPT_DIR%reports" mkdir "%SCRIPT_DIR%reports"

echo.
echo   Setup complete!
echo.
echo   To launch the web dashboard, just double-click:
echo       start.bat
echo.
echo   Or manually:
echo       venv\Scripts\python ninjadetect_web.py
echo.

pause