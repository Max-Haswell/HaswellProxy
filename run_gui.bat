@echo off
setlocal
title HaswellProxy (python mode)
cd /d "%~dp0"
where pythonw >nul 2>&1
if errorlevel 1 (
  echo Python not found. Install from python.org (Add to PATH).
  pause
  exit /b 1
)
start "" pythonw "src\gui\haswell_gui.py"
