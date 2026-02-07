@echo off
setlocal enabledelayedexpansion

REM === Go to script directory ===
cd /d "%~dp0"

REM === Pick python launcher ===
where py >nul 2>nul
if %errorlevel%==0 (
  set PY=py
) else (
  set PY=python
)

REM === Create venv if missing ===
if not exist "venv\Scripts\python.exe" (
  echo [INFO] Creating virtual environment...
  %PY% -m venv venv
  if %errorlevel% neq 0 (
    echo [ERROR] Failed to create venv.
    pause
    exit /b 1
  )
)

REM === Upgrade pip ===
echo [INFO] Upgrading pip...
venv\Scripts\python.exe -m pip install --upgrade pip

REM === Install requirements ===
if exist "requirements.txt" (
  echo [INFO] Installing requirements...
  venv\Scripts\python.exe -m pip install -r requirements.txt
) else (
  echo [WARN] requirements.txt not found. Installing minimal deps...
  venv\Scripts\python.exe -m pip install networkx matplotlib qiskit qiskit-aer qiskit-optimization qiskit-algorithms scipy
)

REM === Run app ===
echo [INFO] Running GUI...
venv\Scripts\python.exe outage_mesh_sim.py

REM === Keep window open if crash ===
if %errorlevel% neq 0 (
  echo [ERROR] App exited with code %errorlevel%.
  pause
)

endlocal
