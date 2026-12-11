@echo off
setlocal
cd /d "%~dp0"
python vscode\verify.py
pause
