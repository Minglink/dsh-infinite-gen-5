"""Detect-It-Easy (DIE)-inspired compiler, runtime, linker, and protector fingerprinter.

Zero-dependency pure-Python analyzer over sampled image buffers & section names,
with optional `diec` CLI enrichment when installed on PATH.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from typing import Any


SCHEMA = 'ig5.compilerFingerprints.v1'

# Ordered signature rules (category, name, evidence marker bytes / regex)
DIE_SIGNATURES: tuple[tuple[str, str, bytes | None, re.Pattern | None], ...] = (
    ('language', 'Go', None, re.compile(rb'go1\.\d+(?:\.\d+)?')),
    ('language', 'Go (pclntab)', b'\xf1\xff\xff\xff\x00\x00', None),
    ('language', 'Go (buildid)', b'Go build ID: "', None),
    ('language', 'Rust', None, re.compile(rb'rustc/[0-9]+\.[0-9]+\.[0-9]+|rust_begin_unwind|core::panicking')),
    ('language', 'Nim', b'NimMain', None),
    ('language', 'Zig', b'__zig_probe_stack', None),
    ('language', 'Delphi / Borland', b'Borland', None),
    ('language', 'FreePascal (FPC)', b'FPC ', None),
    ('language', 'Visual Basic 6', b'MSVBVM60.DLL', None),
    ('compiler', 'MSVC (VC++ Runtime)', None, re.compile(rb'VCRUNTIME140|MSVCP140|MSVCR120|Rich', re.IGNORECASE)),
    ('compiler', 'GCC / MinGW', None, re.compile(rb'GCC: \([^\)]{2,80}\)|__mingw_')),
    ('compiler', 'Clang / LLVM', None, re.compile(rb'clang version [0-9]+\.[0-9]+')),
    ('runtime', '.NET CLR Managed', b'BSJB', None),
    ('runtime', '.NET Single-File Bundle', bytes.fromhex('8b1202b96a612038727b930214d7a0d213f5b9e6efae3318ee3b2dce24b36aae'), None),
    ('runtime', 'PyInstaller Bundle', b'MEI\x0c\x0b\x0a\x0b\x0e', None),
    ('runtime', 'Nuitka Compiled Python', b'__nuitka_', None),
    ('runtime', 'Electron / Chromium ASAR', None, re.compile(rb'electron\.asar|ELECTRON_RUN_AS_NODE')),
    ('runtime', 'Flutter / Dart AOT', b'_kDartVmSnapshotInstructions', None),
    ('runtime', 'React Native Hermes Bytecode', b'\xc6\x1f\xbc\x03\xc1\x03\x19\x1f', None),
    ('runtime', 'WebAssembly (WASM)', b'\x00asm\x01\x00\x00\x00', None),
    ('protector', 'UPX', b'UPX!', None),
    ('protector', 'VMProtect', None, re.compile(rb'\.vmp[012]\x00')),
    ('protector', 'Themida / WinLicense', None, re.compile(rb'\.themida\x00|WinLicense')),
    ('protector', 'Enigma Protector', b'.enigma1', None),
    ('protector', 'ConfuserEx (.NET)', b'ConfuserEx', None),
    ('protector', 'PyArmor', b'pyarmor_runtime', None),
    ('installer', 'NSIS Installer', b'Nullsoft Install System', None),
    ('installer', 'Inno Setup', b'Inno Setup Setup Data', None),
)


def fingerprint_buffers(segments: list[tuple[str, bytes]], section_names: list[str] | None = None) -> dict[str, Any]:
    """Identify languages, compilers, runtimes, and packers from sampled bytes + section names."""
    hits: dict[tuple[str, str], dict[str, Any]] = {}
    sec_lower = {str(s).lower() for s in (section_names or [])}

    if '.gopclntab' in sec_lower:
        hits[('language', 'Go (pclntab)')] = {'category': 'language', 'name': 'Go', 'evidence': 'section:.gopclntab'}
    if any(s.startswith('.vmp') for s in sec_lower):
        hits[('protector', 'VMProtect')] = {'category': 'protector', 'name': 'VMProtect', 'evidence': 'section:.vmp*'}
    if 'upx0' in sec_lower or 'upx1' in sec_lower:
        hits[('protector', 'UPX')] = {'category': 'protector', 'name': 'UPX', 'evidence': 'section:UPX0/1'}

    for seg_name, data in segments:
        if not data:
            continue
        view = data[:524288]
        for category, name, lit, rx in DIE_SIGNATURES:
            key = (category, name)
            if key in hits:
                continue
            if lit is not None:
                pos = view.find(lit)
                if pos >= 0:
                    hits[key] = {'category': category, 'name': name, 'segment': seg_name, 'offset': pos, 'evidence': 'literal-signature'}
            elif rx is not None:
                m = rx.search(view)
                if m:
                    matched_txt = m.group().decode('latin1', errors='replace')[:80]
                    hits[key] = {'category': category, 'name': name, 'segment': seg_name, 'offset': m.start(), 'evidence': matched_txt}

    ordered = sorted(hits.values(), key=lambda x: (x['category'], x['name']))
    return {
        'schema': SCHEMA,
        'engine': 'ig5-die-builtin-v1',
        'count': len(ordered),
        'detections': ordered,
        'languages': sorted({h['name'] for h in ordered if h['category'] == 'language'}),
        'compilers': sorted({h['name'] for h in ordered if h['category'] == 'compiler'}),
        'runtimes': sorted({h['name'] for h in ordered if h['category'] == 'runtime'}),
        'protectors': sorted({h['name'] for h in ordered if h['category'] == 'protector'}),
    }


def probe_external_diec(target_path: str, timeout: int = 20) -> dict[str, Any] | None:
    """Optionally enrich with Detect-It-Easy CLI (`diec --json`) when installed."""
    diec = shutil.which('diec')
    if not diec:
        return None
    try:
        run = subprocess.run([diec, '--json', target_path], capture_output=True, text=True, timeout=timeout)
        if run.returncode == 0 and run.stdout.strip():
            return {'engine': 'detect-it-easy-cli', 'raw': json.loads(run.stdout)}
    except Exception:
        return None
    return None
