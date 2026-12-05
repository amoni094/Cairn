@echo off
echo Installing PrivacyMesh as a Windows service...
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo ERROR: Run as Administrator
    pause
    exit /b 1
)
if not exist "%~dp0privacymesh-service.exe" (
    echo ERROR: privacymesh-service.exe not found in %~dp0
    echo Download a release package from https://github.com/privacymesh/privacy-mesh-kmp/releases
    pause
    exit /b 1
)
privacymesh-service.exe install
privacymesh-service.exe start
echo Done. PrivacyMesh service started.
pause
