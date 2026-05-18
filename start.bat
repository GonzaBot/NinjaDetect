@echo off
:: NinjaDetect — One-click launcher
:: Double-click this file to launch the web dashboard.
:: It auto-opens your browser at http://127.0.0.1:5000

cd /d "%~dp0"

if not exist "venv\Scripts\python.exe" (
    echo.
    echo   [!] First-time setup needed.
    echo   Running setup.bat...
    echo.
    call setup.bat
)

if not exist "venv\Scripts\python.exe" (
    echo [!] Setup failed. Please run setup.bat manually.
    pause
    exit /b 1
)

echo.
echo   Starting NinjaDetect Dashboard...
echo   Your browser will open automatically.
echo   Close this window or press Ctrl+C to stop.
echo.

venv\Scripts\python NinjadetectWeb.py

pause