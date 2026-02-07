@echo off
setlocal

cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (
  set PY=py
) else (
  set PY=python
)

if not exist "venv\Scripts\python.exe" (
  echo [INFO] Creating venv...
  %PY% -m venv venv
)

echo [INFO] Upgrading pip...
venv\Scripts\python.exe -m pip install --upgrade pip

echo [INFO] Installing requirements...
if exist "requirements.txt" (
  venv\Scripts\python.exe -m pip install -r requirements.txt
) else (
  venv\Scripts\python.exe -m pip install networkx matplotlib qiskit qiskit-aer qiskit-optimization qiskit-algorithms scipy pyinstaller
)

echo [INFO] Installing PyInstaller...
venv\Scripts\python.exe -m pip install pyinstaller

echo [INFO] Building EXE using spec...
venv\Scripts\python.exe -m PyInstaller --clean --noconfirm MeshOutageSim.spec

echo [DONE] dist\MeshOutageSim.exe
pause
endlocal