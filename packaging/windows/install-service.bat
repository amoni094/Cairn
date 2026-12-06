@echo off
echo Installing Cairn as a Windows service...
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo ERROR: Run as Administrator
    pause
    exit /b 1
)
if not exist "%~dp0cairn-service.exe" (
    echo ERROR: cairn-service.exe not found in %~dp0
    echo Download a release package from https://github.com/privacymesh/privacy-mesh-kmp/releases
    pause
    exit /b 1
)
cairn-service.exe install
cairn-service.exe start
echo Done. Cairn service started.
pause
