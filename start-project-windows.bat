@echo off
rem ============================================================
rem  start-project-windows.bat - Windows one-click start (quick start)
rem  Usage (default is RELEASE, benchmark results are comparable):
rem    start-project-windows.bat            release mode (default)
rem    start-project-windows.bat debug      debug mode
rem  Backend: cargo run --release (auto full build if target missing)
rem  Frontend: npm start (auto npm install if node_modules missing)
rem ============================================================
powershell -ExecutionPolicy Bypass -File "%~dp0start-project-windows.ps1" %1
pause
