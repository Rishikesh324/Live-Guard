@echo off
setlocal
cd /d "%~dp0..\.." || exit /b 1
set "LIVE_GUARD_MARKETPLACE=1"
python vscode\build.py
if errorlevel 1 (
  echo Build failed. Correct the error before uploading.
) else (
  echo Upload LiveGuard-Marketplace.vsix from this folder using your publisher dashboard.
)
pause
