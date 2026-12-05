"""BYO L3 Hypervisor (HyperDbg Intel VT-x / EPT) stealth debugging adapter.

Designed for isolated, authorized research VMs facing kernel-level anti-debug,
direct syscalls, DR0-DR7 scans, code-page CRC checks, and RDTSC timing checks
(e.g., VMP 3.8+/3.9.5+, Safengine/Shielden).

Safety invariants:
- Never ships or auto-loads GPL-3.0 HyperDbg drivers into the IG5 distribution.
- Never modifies host OS security settings (TestSigning / HVCI / Secure Boot).
- Strictly validates user-supplied HyperDbg CLI binary via optional SHA-256 pinning.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import subprocess


def resolve_hyperdbg_cli(cfg=None):
    cfg = cfg or {}
    candidates = [
        cfg.get('hyperdbgCli'),
        os.environ.get('IG5_HYPERDBG_CLI'),
        str(Path(__file__).resolve().parents[2] / 'runtimes/hyperdbg/hyperdbg-cli.exe'),
    ]
    for c in candidates:
        if not c:
            continue
        p = Path(c).expanduser().resolve()
        if p.is_file():
            return p
    return None


def probe_hyperdbg(cfg=None, expected_sha256=None):
    cli = resolve_hyperdbg_cli(cfg)
    sha = None
    size = 0
    sha_ok = None
    if cli is not None:
        raw = cli.read_bytes()
        size = len(raw)
        sha = hashlib.sha256(raw).hexdigest()
        if expected_sha256:
            sha_ok = sha == str(expected_sha256).lower()
    ready = bool(cli is not None and (sha_ok is not False))
    return {
        'schema': 'ig5-hyperdbg-readiness-v1',
        'layer': 'L3-hypervisor-byo',
        'license': 'GPL-3.0 (external BYO HyperDbg/HyperDbg; never bundled)',
        'ready': ready,
        'cliAvailable': cli is not None,
        'cliPath': str(cli) if cli else None,
        'cliBytes': size,
        'cliSha256': sha,
        'sha256Verified': sha_ok,
        'driverLoadedByIG5': False,
        'hostSecurityModified': False,
        'capabilities': [
            'ept_hidden_exec_hook',
            'ept_hidden_rw_monitor',
            'vtx_syscall_intercept',
            'vtx_rdtsc_intercept',
            'invisible_mem_dump',
        ],
        'nextAction': (
            'Ready inside authorized VT-x guest VM: connect with build_hyperdbg_command().'
            if ready else
            'Install official HyperDbg/HyperDbg in an isolated authorized VT-x guest VM and set IG5_HYPERDBG_CLI.'
        ),
    }


def build_hyperdbg_command(op, params):
    """Build a strictly typed, injection-safe HyperDbg CLI command for L3 stealth ops."""
    params = params or {}
    if op == 'ept_hook':
        ea = int(str(params['ea']), 0)
        mode = str(params.get('mode', 'execute')).lower()
        pid = params.get('pid')
        pid_part = f' pid {int(pid)}' if pid is not None else ''
        if mode == 'execute':
            # !epthook2 uses EPT split-page hidden exec hook (no 0xCC visible on read -> immune to CRC checks)
            return f'!epthook2 {hex(ea)}{pid_part}'
        if mode in ('read', 'write', 'readwrite'):
            flag = {'read': 'r', 'write': 'w', 'readwrite': 'rw'}[mode]
            size = int(params.get('size', 8))
            if not 1 <= size <= 4096:
                raise ValueError('EPT monitor size must be 1..4096')
            return f'!monitor {flag} {hex(ea)} {hex(ea + size)}{pid_part}'
        raise ValueError(f'Unsupported EPT hook mode: {mode}')
    if op == 'syscall_trace':
        pid = params.get('pid')
        pid_part = f' pid {int(pid)}' if pid is not None else ''
        return f'!syscall{pid_part}'
    if op == 'rdtsc_intercept':
        pid = params.get('pid')
        pid_part = f' pid {int(pid)}' if pid is not None else ''
        return f'!tsc{pid_part}'
    if op == 'dump_mem':
        ea = int(str(params['ea']), 0)
        size = int(params.get('size', 4096))
        if not 1 <= size <= 64 * 1024 * 1024:
            raise ValueError('HyperDbg dump_mem size must be 1..67108864')
        out_path = str(params.get('out_path') or '').strip()
        if not out_path or re.search(r'[\r\n";|&<>]', out_path):
            raise ValueError('Invalid out_path for HyperDbg dump_mem')
        return f'.dump {hex(ea)} {hex(ea + size)} path {out_path}'
    raise ValueError(f'Unsupported HyperDbg op: {op}')
