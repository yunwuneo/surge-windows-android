@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Verify-Fix.ps1" %*
set "verify_exit=%errorlevel%"
echo.
echo Local log: "%LOCALAPPDATA%\SurgeVmwareSmoke\verify-fix.log"
echo Shared logs, if the results folder is available: \\vmware-host\Shared Folders\SurgeSmokeResults
pause
exit /b %verify_exit%
