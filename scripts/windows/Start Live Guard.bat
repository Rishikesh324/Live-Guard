@echo off
setlocal
cd /d "%~dp0..\.." || exit /b 1
set "py=python"
if exist ".venv\Scripts\python.exe" set "py=.venv\Scripts\python.exe"
"%py%" -B live_guard.py
pause
