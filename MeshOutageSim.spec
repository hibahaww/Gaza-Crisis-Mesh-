# Build:
#   pyinstaller --clean MeshOutageSim.spec
#
# Output:
#   dist/MeshOutageSim.exe
#
# Notes:
# - This spec aggressively collects Qiskit submodules/data/libs to reduce hidden import issues.
# - EXE size will be large (Qiskit + Aer).
# - If build is too big/slow, we can narrow hiddenimports later.

# -*- mode: python ; coding: utf-8 -*-

import os
from PyInstaller.utils.hooks import collect_submodules, collect_data_files, collect_dynamic_libs

block_cipher = None

hiddenimports = []
datas = []
binaries = []

pkgs = [
    "qiskit",
    "qiskit_aer",
    "qiskit_optimization",
    "qiskit_algorithms",
    "numpy",
    "scipy",
    "sympy",
    "rustworkx",
]

for p in pkgs:
    try:
        hiddenimports += collect_submodules(p)
    except Exception:
        pass
    try:
        datas += collect_data_files(p)
    except Exception:
        pass
    try:
        binaries += collect_dynamic_libs(p)
    except Exception:
        pass

# matplotlib data (usually handled by hooks; kept here for safety)
try:
    datas += collect_data_files("matplotlib")
except Exception:
    pass

a = Analysis(
    ["outage_mesh_sim.py"],
    pathex=[os.path.abspath(".")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="MeshOutageSim",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,  # windowed
    disable_windowed_traceback=False,
)
