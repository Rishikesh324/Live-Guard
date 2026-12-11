@echo off
setlocal
set "cli=%LOCALAPPDATA%\Programs\Microsoft VS Code\bin\code.cmd"
if not exist "%cli%" set "cli=%ProgramFiles%\Microsoft VS Code\bin\code.cmd"
if not exist "%cli%" set "cli=code.cmd"
call "%cli%" --install-extension "%~dp0LiveGuard.vsix"
if errorlevel 1 (
  echo In VS Code, open Extensions, click the three dots, choose Install from VSIX and select LiveGuard.vsix.
) else (
  echo Open a Python file in VS Code and select the Live Guard shield.
)
pause
