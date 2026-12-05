@echo off
setlocal
if /i "%~1"=="-LaunchOnly" goto run
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Invoke-Smoke.ps1" -LaunchOnly
if errorlevel 1 goto done
:run
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Invoke-Smoke.ps1" %*
:done
set "smoke_exit=%errorlevel%"
if "%smoke_exit%" neq "0" pause
exit /b %smoke_exit%
