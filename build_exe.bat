@echo off
setlocal
title HaswellProxy - build exe
cd /d "%~dp0"

echo.
echo  =====================================================
echo          HaswellProxy - building HaswellProxy.exe
echo  =====================================================
echo.

rem ---- 1. Python ----
where python >nul 2>&1
if errorlevel 1 (
  echo  [ERROR] Python not found.
  echo  Download it from https://www.python.org/downloads/windows/
  echo  During install, check "Add python.exe to PATH".
  echo.
  pause
  exit /b 1
)

rem ---- 2. Files present? ----
if not exist "src\haswell_engine.py" (
  echo  [ERROR] haswell_engine.py not found next to this script.
  pause
  exit /b 1
)
if not exist "src\share_card.py" (
  echo  [ERROR] share_card.py not found. Unpack the whole archive.
  pause
  exit /b 1
)
if not exist "src\portforward.py" (
  echo  [ERROR] portforward.py not found. Unpack the whole archive.
  pause
  exit /b 1
)
if not exist "src\gui\haswell_gui.py" (
  echo  [ERROR] gui\haswell_gui.py not found. Unpack the whole archive.
  pause
  exit /b 1
)

rem ---- 3. PyInstaller ----
echo  [1/3] Checking PyInstaller...
python -c "import PyInstaller" >nul 2>&1
if errorlevel 1 (
  echo  [1/3] Installing PyInstaller, one time...
  python -m pip install --upgrade pip
  python -m pip install pyinstaller
  if errorlevel 1 (
    echo  [ERROR] Could not install PyInstaller. Check internet / antivirus.
    pause
    exit /b 1
  )
)
echo  [1/3] PyInstaller OK.

rem ---- 4. Collect add-data ----
set "ADDDATA=--add-data src\haswell_engine.py;."
set "ADDDATA=%ADDDATA% --add-data src\dns_servers.py;."
set "ADDDATA=%ADDDATA% --add-data src\amnezia_finder.py;."
set "ADDDATA=%ADDDATA% --add-data src\relay_proxy.py;."
set "ADDDATA=%ADDDATA% --add-data src\geoip.py;."
set "ADDDATA=%ADDDATA% --add-data src\share_card.py;."
set "ADDDATA=%ADDDATA% --add-data src\portforward.py;."
set "ADDDATA=%ADDDATA% --add-data src\amnezia_lookup.py;."
set "ADDDATA=%ADDDATA% --add-data src\groups.json;."
set "ADDDATA=%ADDDATA% --add-data src\icon.png;."
set "ADDDATA=%ADDDATA% --add-data VERSION;."

set "ICONOPT="
if exist "src\icon.ico" set "ICONOPT=--icon src\icon.ico"

echo  [2/3] Building, this may take 1-3 minutes...
python -m PyInstaller --noconfirm --clean --onefile --windowed --name HaswellProxy %ICONOPT% %ADDDATA% "src\gui\haswell_gui.py"

if errorlevel 1 (
  echo.
  echo  [ERROR] Build failed. Copy the text above - we will figure it out.
  pause
  exit /b 1
)

rem ---- 5. Done ----
if exist "dist\HaswellProxy.exe" (
  move /y "dist\HaswellProxy.exe" "HaswellProxy.exe" >nul
  echo.
  echo  =====================================================
  echo    DONE! HaswellProxy.exe is next to this script.
  echo    Double click it. It is standalone.
  echo  =====================================================
  echo.
  choice /c YN /m "  Open the folder now"
  if errorlevel 2 goto done
  explorer .
) else (
  echo  [ERROR] dist\HaswellProxy.exe not created. See log above.
  pause
)

:done
echo.
pause
endlocal
