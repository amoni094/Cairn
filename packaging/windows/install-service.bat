@echo off
echo Installing PrivacyMesh as a Windows service...
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo ERROR: Run as Administrator
    pause
    exit /b 1
)
privacymesh-service.exe install
privacymesh-service.exe start
echo Done. PrivacyMesh service started.
pause
