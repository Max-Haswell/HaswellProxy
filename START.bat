@echo off
setlocal
title HaswellProxy
cd /d "%~dp0"
if exist "HaswellProxy.exe" (
  start "" "HaswellProxy.exe"
  exit /b 0
)
echo HaswellProxy.exe not found. Trying python...
where pythonw >nul 2>&1 && (
  start "" pythonw "src\gui\haswell_gui.py"
  exit /b 0
)
echo Neither exe nor Python found. See KAK-ZAPUSTIT.txt
pause
