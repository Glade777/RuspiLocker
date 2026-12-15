# -*- mode: python ; coding: utf-8 -*-

import importlib.util
from PyInstaller.utils.hooks import collect_dynamic_libs, collect_submodules

core_spec = importlib.util.find_spec("locker_app._core")
if core_spec is None or core_spec.origin is None:
    raise RuntimeError("Compiled Rust module 'locker_app._core' not found in Python environment")

hidden_imports = [
    "locker_app._core",
    *collect_submodules("locker_app"),
    *collect_submodules("keyring.backends"),
]

binaries = [
    *collect_dynamic_libs("locker_app"),
    (core_spec.origin, "locker_app"),
]

a = Analysis(
    ["python/locker_app/main.py"],
    pathex=[],
    binaries=binaries,
    datas=[],
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="PassLocker",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
