@echo off
rem ============================================================
rem  clean-for-send.bat - Web Crypto cleanup for sending/sharing
rem  Double-click to run. Internally calls clean-for-send.ps1
rem  Removes build artifacts/deps/IDE files/test leftovers and
rem  resets demo data; source code is kept.
rem  Optional:  clean-for-send.bat yes   (skip interactive confirm)
rem ============================================================
cd /d "%~dp0"
if /I "%~1"=="yes" (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0clean-for-send.ps1" -YesAll
) else (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0clean-for-send.ps1"
)
echo.
pause
