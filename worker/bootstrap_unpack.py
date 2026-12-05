#!/usr/bin/env python3
"""Isolated Unicorn bootstrap-unpack dirty-write extractor over PE/ELF64 images.

Reuses IG5's bounded `kernel_image.BinaryImage` + `memory_image.MemoryImage` +
`cpu_emulator.emulate_image(trace_writes=True)` so strict page permissions and
`zeroFilledBytes` / `writesTruncated` accounting are preserved (never RWX or
silent zero-fill of unmapped gaps).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

WORKER_DIR = Path(__file__).resolve().parent
if str(WORKER_DIR) not in sys.path:
    sys.path.insert(0, str(WORKER_DIR))

from cpu_emulator import emulate_image  # noqa: E402
from kernel_image import BinaryImage  # noqa: E402
from memory_image import MemoryImage, MemoryRegion, PERM_READ, PERM_WRITE, PERM_EXEC  # noqa: E402


def _make_prefix_reader(data: bytes):
    def read(offset: int, size: int):
        if offset < 0 or offset + size > len(data):
            return None
        return data[offset:offset + size]

    return read


def _zero_fill_reader(_offset: int, _size: int):
    return None


def run_bootstrap_unpack(req: dict) -> dict:
    target = req.get('target')
    ea = req.get('ea')
    if not target or not ea:
        raise ValueError('bootstrap_unpack requires target and ea')

    img = BinaryImage.from_file(target)
    arch_norm = str(img.architecture or '').lower()
    if arch_norm in ('arm64', 'aarch64') and img.bits == 64:
        emu_arch, bits = 'arm64', 64
    elif arch_norm in ('x86_64', 'x64', 'amd64', 'x86') and img.bits in (32, 64):
        emu_arch, bits = 'x86', img.bits
    else:
        raise ValueError(f'Unsupported bootstrap_unpack architecture: {img.architecture}/{img.bits}')

    mem_regions = []
    for region in img.regions:
        if region.size <= 0:
            continue
        perms = region.permissions & (PERM_READ | PERM_WRITE | PERM_EXEC)
        init_len = min(len(region.data), region.size)
        if init_len > 0:
            mem_regions.append(MemoryRegion(
                base=region.start,
                size=init_len,
                read=_make_prefix_reader(region.data[:init_len]),
                name=region.name,
                zero_fill=False,
                permissions=perms,
            ))
        if region.size > init_len:
            mem_regions.append(MemoryRegion(
                base=region.start + init_len,
                size=region.size - init_len,
                read=_zero_fill_reader,
                name=f'{region.name}.bss',
                zero_fill=True,
                permissions=perms,
            ))

    entry = int(ea, 0) if isinstance(ea, str) else int(ea)
    mem_img = MemoryImage(emu_arch, bits, entry, mem_regions, source='ig5-kernel-image')
    params = {
        'abi': req.get('abi'),
        'args': req.get('args') or [],
        'registers': req.get('registers') or {},
        'memory': req.get('memory') or [],
        'capture': req.get('capture') or [],
        'max_instructions': req.get('max_instructions') or 100000,
        'timeout_ms': req.get('timeout_ms') or 5000,
        'trace_writes': True,
        'windows_env': bool(req.get('windows_env', False)),
        'allow_smc': bool(req.get('allow_smc', False)),
    }
    res = emulate_image(mem_img, params)
    writes = res.get('writes') or []
    writes_truncated = bool(res.get('writesTruncated', False))
    zero_filled = int(res.get('zeroFilledBytes', 0))
    complete_eligible = bool(res.get('ok') is True and not writes_truncated and zero_filled == 0)

    overlays = [
        {
            'baseVa': w['ea'],
            'bytes': w['size'],
            'beforeHex': w['before'],
            'hex': w['after'],
            'immutable': bool(req.get('mark_immutable', True)),
            'sourceKind': 'unicorn-bootstrap-unpack',
        }
        for w in writes
    ]
    return {
        **res,
        'schema': 'ig5-bootstrap-unpack-v1',
        'mode': 'bootstrap_unpack',
        'targetSha256': img.sha256,
        'format': img.format,
        'overlays': overlays,
        'dirtyRangeCount': len(overlays),
        'dirtyBytesTotal': sum(o['bytes'] for o in overlays),
        'completeStaticOverlayEligible': complete_eligible,
        'overlayEligibilityReason': (
            'ok-and-untruncated-and-zero-gaps'
            if complete_eligible
            else 'ineligible-due-to-fault-truncation-or-zero-filled-bytes'
        ),
        'idb_modified': False,
        'wholeBinaryVerified': False,
    }


def main() -> int:
    req = json.loads(sys.stdin.read())
    res = run_bootstrap_unpack(req)
    sys.stdout.write(json.dumps(res, ensure_ascii=True) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
