@echo off
setlocal
cd /d "%~dp0..\.." || exit /b 1
python vscode\verify.py
pause
