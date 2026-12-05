#!/usr/bin/env python3
"""Read-only IG5 adapter for BYO external xdec binaries (AArch64 ELF64 / Mach-O64).

Supports:
1) Single-shot request mode (--once) for `ig5_ir level=xdec` and `level=trace_xdec`.
2) Persistent JSON-RPC stdio worker mode (--serve) for first-class read-only `engine=xdec`.

Security & truthfulness invariants:
- Never modifies target binaries or databases; rejects all write RPC methods.
- Rejects Windows PE binaries explicitly (xdec only supports AArch64 ELF64 / Mach-O64).
- Computes authoritative `imageBase`, `segments`, and `entry` directly from ELF64
  (via worker/kernel_image.py) or thin 64-bit little-endian Mach-O headers so IG5
  `mapped()` / RVA conversion always has verified layout metadata.
- Defaults `allow_unresolved` to False; forwards only manifest-verified plugin DLLs.
- Explicitly discloses `coverage: "defined-symbols-and-objc-only"` and iOS Mach-O
  `entryRegAssumptions`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKER_DIR = ROOT / 'worker'
if str(WORKER_DIR) not in sys.path:
    sys.path.insert(0, str(WORKER_DIR))

READ_ONLY_ACTIONS = frozenset({
    'info', 'sections', 'functions', 'funcs', 'decompile', 'xrefs',
    'strings', 'objc', 'callers', 'callees', 'data', 'bytes', 'search', 'listing',
})
WRITE_METHODS = frozenset({
    'rename', 'patch_bytes', 'comment', 'analyze', 'set_type', 'undo',
    'run_idapython', 'struct_define', 'struct_apply', 'switch_repair',
})
MAX_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_TIMEOUT_SEC = 50


def detect_binary_format(path: str) -> str:
    with open(path, 'rb') as fh:
        magic = fh.read(8)
    if len(magic) < 4:
        return 'unknown'
    if magic[:2] == b'MZ':
        return 'pe'
    if magic[:4] == b'\x7fELF':
        return 'elf64' if len(magic) >= 5 and magic[4] == 2 else 'elf32'
    if magic[:4] == b'\xcf\xfa\xed\xfe':
        return 'macho64'
    if magic[:4] in (b'\xce\xfa\xed\xfe', b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca'):
        return 'macho_unsupported'
    return 'unknown'


def parse_macho64_layout(path: str) -> dict:
    """Bounded thin 64-bit little-endian Mach-O header/segment parser."""
    with open(path, 'rb') as fh:
        data = fh.read(min(os.path.getsize(path), 64 * 1024 * 1024))
    if len(data) < 32:
        raise ValueError('Truncated Mach-O64 header')
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _reserved = struct.unpack_from('<IIIIIIII', data, 0)
    if magic != 0xFEEDFACF:
        raise ValueError('Expected thin 64-bit little-endian Mach-O (0xfeedfacf)')
    if cputype != 0x0100000C:
        raise ValueError(f'xdec requires AArch64 Mach-O (cputype 0x0100000c), got {hex(cputype)}')
    if ncmds > 4096 or 32 + sizeofcmds > len(data):
        raise ValueError('Mach-O load commands exceed bounds')

    segments = []
    sections = []
    image_base = None
    entry_offset = None
    has_objc = False
    offset = 32
    for _ in range(ncmds):
        if offset + 8 > 32 + sizeofcmds:
            break
        cmd, cmdsize = struct.unpack_from('<II', data, offset)
        if cmdsize < 8 or offset + cmdsize > 32 + sizeofcmds:
            raise ValueError('Invalid Mach-O load command size')
        if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            segname = data[offset + 8:offset + 24].split(b'\x00', 1)[0].decode('ascii', 'replace')
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from('<QQQQIIII', data, offset + 24)
            if segname == '__TEXT' and image_base is None:
                image_base = vmaddr
            if vmsize > 0 and segname != '__PAGEZERO':
                perm = (1 if (initprot & 1) else 0) | (2 if (initprot & 2) else 0) | (4 if (initprot & 4) else 0)
                segments.append({
                    'name': segname,
                    'start': hex(vmaddr),
                    'end': hex(vmaddr + vmsize),
                    'size': vmsize,
                    'fileOffset': fileoff,
                    'fileSize': filesize,
                    'permissions': perm,
                    'permissionNames': ''.join(c for b, c in ((1, 'R'), (2, 'W'), (4, 'X')) if perm & b),
                })
            sec_off = offset + 72
            for _s in range(min(nsects, 1024)):
                if sec_off + 80 > offset + cmdsize:
                    break
                sectname = data[sec_off:sec_off + 16].split(b'\x00', 1)[0].decode('ascii', 'replace')
                s_segname = data[sec_off + 16:sec_off + 32].split(b'\x00', 1)[0].decode('ascii', 'replace')
                s_addr, s_size, s_off = struct.unpack_from('<QQI', data, sec_off + 32)
                if sectname.startswith('__objc_'):
                    has_objc = True
                sections.append({
                    'name': f'{s_segname},{sectname}',
                    'start': hex(s_addr),
                    'end': hex(s_addr + s_size),
                    'size': s_size,
                    'fileOffset': s_off,
                })
                sec_off += 80
        elif cmd == 0x80000028 and cmdsize >= 24:  # LC_MAIN
            entry_offset = struct.unpack_from('<Q', data, offset + 8)[0]
        offset += cmdsize

    if image_base is None and segments:
        image_base = int(segments[0]['start'], 16)
    entry = hex((image_base or 0) + entry_offset) if entry_offset is not None else None
    return {
        'format': 'macho64',
        'arch': 'arm64',
        'bits': 64,
        'endian': 'little',
        'imageBase': hex(image_base) if image_base is not None else '0x0',
        'entry': entry,
        'segments': segments,
        'sections': sections,
        'hasObjcMetadata': has_objc,
        'sha256': hashlib.sha256(data).hexdigest(),
    }


def parse_elf64_layout(path: str) -> dict:
    from kernel_image import BinaryImage  # local IG5 bounded loader
    img = BinaryImage.from_file(path)
    if img.format not in ('ELF', 'ELF64') or img.bits != 64 or str(img.architecture).lower() not in ('arm64', 'aarch64'):
        raise ValueError(f'xdec requires ELF64 AArch64, got {img.format}/{img.architecture}/{img.bits}')
    desc = img.describe()
    segments = [r.describe() for r in img.regions]
    return {
        'format': 'elf64',
        'arch': 'arm64',
        'bits': 64,
        'endian': desc.get('endian', 'little'),
        'imageBase': desc.get('imageBase', segments[0]['start'] if segments else '0x0'),
        'entry': desc.get('entry'),
        'segments': segments,
        'sections': segments,
        'hasObjcMetadata': False,
        'sha256': desc.get('sha256'),
    }


def inspect_target_layout(path: str) -> dict:
    fmt = detect_binary_format(path)
    if fmt == 'pe':
        raise ValueError('XDEC_UNSUPPORTED_FORMAT: xdec does not support Windows PE32/PE32+ binaries (AArch64 ELF64 / Mach-O64 only)')
    if fmt == 'elf64':
        return parse_elf64_layout(path)
    if fmt == 'macho64':
        return parse_macho64_layout(path)
    raise ValueError(f'XDEC_UNSUPPORTED_FORMAT: unsupported binary format "{fmt}" for xdec backend')


def run_xdec_cli(xdec_exe: str, cli_args: list[str], timeout_sec: int = 30) -> dict:
    if xdec_exe == '@ig5-builtin-sleigh':
        here = os.path.dirname(os.path.abspath(__file__))
        if here not in sys.path:
            sys.path.insert(0, here)
        from builtin_arm64 import run_builtin_xdec_cli
        return run_builtin_xdec_cli(cli_args, os.environ.get('XDEC_SPEC', ''))
    timeout = max(1, min(int(timeout_sec), MAX_TIMEOUT_SEC))
    proc = subprocess.run(
        [xdec_exe, *cli_args],
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    stdout = proc.stdout[:MAX_OUTPUT_BYTES].decode('utf-8', 'replace')
    stderr = proc.stderr[:65536].decode('utf-8', 'replace')
    truncated = len(proc.stdout) > MAX_OUTPUT_BYTES
    return {
        'exitCode': proc.returncode,
        'stdout': stdout,
        'stderr': stderr,
        'truncated': truncated,
    }


def build_entry_reg_assumptions(layout: dict, companion_dyld_loaded: bool) -> dict | None:
    if layout['format'] != 'macho64':
        return None
    return {
        'disclosed': True,
        'platform': 'ios-or-macos-macho64',
        'companionDyldLoaded': bool(companion_dyld_loaded),
        'note': (
            'xdec TargetProfile may infer loader entry-register anchors (x21/x22/x28) '
            'for iOS Mach-O binaries; isolated staging prevents unsolicited sibling dyld side-reads.'
        ),
    }


def parse_functions_text(text: str, limit: int = 500) -> list[dict]:
    rows = []
    for line in text.splitlines():
        m = re.search(r'(0x[0-9a-fA-F]+)\s+([^\s]+)', line.strip())
        if m:
            rows.append({'ea': hex(int(m.group(1), 16)), 'name': m.group(2), 'is_lib': False})
            if len(rows) >= limit:
                break
    return rows


def execute_request(
    xdec_exe: str,
    target_path: str,
    req: dict,
    verified_plugins: dict[str, str],
    companion_dyld_loaded: bool = False,
) -> dict:
    action = str(req.get('action') or 'info').lower()
    if action in WRITE_METHODS:
        raise PermissionError(f'XDEC_READ_ONLY_ENGINE: write action "{action}" is forbidden on read-only xdec engine')

    if action == 'trace_xdec':
        ea = req.get('ea')
        engine_dir = req.get('tracedb_dir')
        if not ea or not engine_dir:
            raise ValueError('trace_xdec requires ea and tracedb_dir')
        layout = inspect_target_layout(target_path)
        cli = ['decompile', target_path, str(ea), '--engine', str(engine_dir)]
        if req.get('allow_unresolved') is True:
            cli.append('--allow-unresolved')
        for pname in req.get('plugins') or []:
            if pname not in verified_plugins:
                raise ValueError(f'XDEC_UNVERIFIED_PLUGIN: plugin "{pname}" is not in manifest whitelist')
            cli.extend(['--plugin', verified_plugins[pname]])
        raw = run_xdec_cli(xdec_exe, cli, int(req.get('timeout') or 30))
        if raw['exitCode'] != 0:
            raise RuntimeError(f'xdec trace_xdec exited {raw["exitCode"]}: {raw["stderr"].strip()}')
        return {
            'ok': True,
            'schema': 'ig5-xdec-trace-decompile-v1',
            'engine': 'xdec',
            'action': 'trace_xdec',
            'ea': str(ea),
            'code': raw['stdout'],
            'stderr': raw['stderr'],
            'truncated': raw['truncated'],
            'status': 'partial',
            'partial': True,
            'unseenPathsExcluded': True,
            'allowUnresolved': req.get('allow_unresolved') is True,
            'layout': {'format': layout['format'], 'arch': layout['arch'], 'imageBase': layout['imageBase']},
            'entryRegAssumptions': build_entry_reg_assumptions(layout, companion_dyld_loaded),
            'nativeTargetExecuted': False,
            'databaseModified': False,
            'wholeBinaryVerified': False,
        }

    if action not in READ_ONLY_ACTIONS:
        raise ValueError(f'Unsupported xdec read-only action: {action}')

    layout = inspect_target_layout(target_path)
    entry_assumptions = build_entry_reg_assumptions(layout, companion_dyld_loaded)
    timeout = int(req.get('timeout') or 30)

    if action in ('info', 'sections'):
        cli = ['sections' if action == 'sections' else 'info', target_path]
        raw = run_xdec_cli(xdec_exe, cli, timeout)
        return {
            'ok': raw['exitCode'] == 0,
            'schema': 'ig5-xdec-result-v1',
            'engine': 'xdec',
            'action': action,
            'format': layout['format'],
            'arch': layout['arch'],
            'bits': layout['bits'],
            'imageBase': layout['imageBase'],
            'entry': layout['entry'],
            'segments': layout['segments'],
            'sections': layout['sections'],
            'hasObjcMetadata': layout['hasObjcMetadata'],
            'sha256': layout['sha256'],
            'rawOutput': raw['stdout'],
            'stderr': raw['stderr'],
            'truncated': raw['truncated'],
            'entryRegAssumptions': entry_assumptions,
            'readOnly': True,
            'databaseModified': False,
            'nativeTargetExecuted': False,
        }

    if action == 'decompile':
        ea = req.get('ea')
        sym = req.get('name')
        if not ea and not sym:
            raise ValueError('xdec decompile requires ea or name')
        cli = ['decompile', target_path]
        if ea:
            cli.append(str(ea))
        else:
            cli.extend(['-s', str(sym)])
        lang = req.get('lang')
        if lang in ('c', 'objc'):
            cli.extend(['--lang', lang])
        allow_unresolved = bool(req.get('allow_unresolved', False))
        if allow_unresolved:
            cli.append('--allow-unresolved')
        for pname in req.get('plugins') or []:
            if pname not in verified_plugins:
                raise ValueError(f'XDEC_UNVERIFIED_PLUGIN: plugin "{pname}" is not in manifest whitelist')
            cli.extend(['--plugin', verified_plugins[pname]])
        raw = run_xdec_cli(xdec_exe, cli, timeout)
        if raw['exitCode'] != 0:
            raise RuntimeError(f'xdec decompile exited {raw["exitCode"]}: {raw["stderr"].strip()}')
        return {
            'ok': True,
            'schema': 'ig5-xdec-result-v1',
            'engine': 'xdec',
            'action': 'decompile',
            'ea': str(ea) if ea else None,
            'name': str(sym) if sym else None,
            'code': raw['stdout'],
            'stderr': raw['stderr'],
            'truncated': raw['truncated'],
            'allowUnresolved': allow_unresolved,
            'pluginsApplied': list(req.get('plugins') or []),
            'entryRegAssumptions': entry_assumptions,
            'readOnly': True,
            'databaseModified': False,
            'nativeTargetExecuted': False,
            'wholeBinaryVerified': False,
        }

    if action in ('functions', 'funcs'):
        raw = run_xdec_cli(xdec_exe, ['functions', target_path], timeout)
        if raw['exitCode'] != 0:
            raise RuntimeError(f'xdec functions exited {raw["exitCode"]}: {raw["stderr"].strip()}')
        limit = max(1, min(int(req.get('limit') or 500), 2000))
        funcs = parse_functions_text(raw['stdout'], limit)
        return {
            'ok': True,
            'schema': 'ig5-xdec-result-v1',
            'engine': 'xdec',
            'action': 'functions',
            'funcs': funcs,
            'total': len(funcs),
            'coverage': 'defined-symbols-and-objc-only',
            'coverageNote': 'Stripped ELF64 .so non-exported functions are not enumerated by xdec functions.',
            'rawOutput': raw['stdout'],
            'truncated': raw['truncated'],
            'entryRegAssumptions': entry_assumptions,
            'readOnly': True,
            'databaseModified': False,
            'nativeTargetExecuted': False,
        }

    if action in ('xrefs', 'callers', 'callees'):
        ea = req.get('ea')
        if not ea:
            raise ValueError(f'xdec {action} requires ea')
        raw = run_xdec_cli(xdec_exe, [action, target_path, str(ea)], timeout)
        if raw['exitCode'] != 0:
            raise RuntimeError(f'xdec {action} exited {raw["exitCode"]}: {raw["stderr"].strip()}')
        return {
            'ok': True,
            'schema': 'ig5-xdec-result-v1',
            'engine': 'xdec',
            'action': action,
            'ea': str(ea),
            'rawOutput': raw['stdout'],
            'truncated': raw['truncated'],
            'entryRegAssumptions': entry_assumptions,
            'readOnly': True,
            'databaseModified': False,
            'nativeTargetExecuted': False,
        }

    if action in ('strings', 'objc'):
        raw = run_xdec_cli(xdec_exe, [action, target_path], timeout)
        if raw['exitCode'] != 0:
            raise RuntimeError(f'xdec {action} exited {raw["exitCode"]}: {raw["stderr"].strip()}')
        return {
            'ok': True,
            'schema': 'ig5-xdec-result-v1',
            'engine': 'xdec',
            'action': action,
            'rawOutput': raw['stdout'],
            'truncated': raw['truncated'],
            'entryRegAssumptions': entry_assumptions,
            'readOnly': True,
            'databaseModified': False,
            'nativeTargetExecuted': False,
        }

    if action == 'bytes':
        ea = req.get('ea')
        size = max(1, min(int(req.get('size') or 64), 65536))
        if not ea:
            raise ValueError('xdec bytes requires ea')
        raw = run_xdec_cli(xdec_exe, ['read', target_path, str(ea), str(size)], timeout)
        if raw['exitCode'] != 0:
            raise RuntimeError(f'xdec read exited {raw["exitCode"]}: {raw["stderr"].strip()}')
        return {
            'ok': True,
            'schema': 'ig5-xdec-result-v1',
            'engine': 'xdec',
            'action': 'bytes',
            'ea': str(ea),
            'size': size,
            'rawOutput': raw['stdout'],
            'readOnly': True,
            'databaseModified': False,
            'nativeTargetExecuted': False,
        }

    if action == 'listing':
        kind = str(req.get('kind') or 'segments')
        return {
            'ok': True,
            'schema': 'ig5-xdec-result-v1',
            'engine': 'xdec',
            'action': 'listing',
            'kind': kind,
            'items': layout['segments'] if kind == 'segments' else layout['sections'],
            'total': len(layout['segments'] if kind == 'segments' else layout['sections']),
            'readOnly': True,
            'databaseModified': False,
            'nativeTargetExecuted': False,
        }

    raise ValueError(f'Unhandled xdec action: {action}')


def serve_stdio(xdec_exe: str, verified_plugins: dict[str, str]) -> int:
    """Persistent JSON-RPC line daemon for first-class read-only `engine=xdec` (M5)."""
    opened_target = None
    opened_layout = None
    companion_loaded = False

    def emit(obj: dict):
        sys.stdout.write(json.dumps(obj, ensure_ascii=True) + '\n')
        sys.stdout.flush()

    emit({
        'ig5': 'ready',
        'engine': 'xdec',
        'readOnly': True,
        'capabilities': sorted(READ_ONLY_ACTIONS | {'open', 'close', 'ping', 'doctor'}),
    })
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        req_id = None
        try:
            msg = json.loads(line)
            req_id = msg.get('id')
            method = str(msg.get('method') or '')
            params = msg.get('params') or {}
            if method in WRITE_METHODS:
                raise PermissionError(f'XDEC_READ_ONLY_ENGINE: "{method}" is forbidden on read-only xdec engine')
            if method in ('ping', 'doctor'):
                emit({'id': req_id, 'ok': True, 'result': {'ok': True, 'engine': 'xdec', 'readOnly': True, 'executable': xdec_exe}})
                continue
            if method == 'open':
                path_arg = params.get('path') or params.get('target')
                if not path_arg:
                    raise ValueError('open requires target path')
                opened_layout = inspect_target_layout(path_arg)
                opened_target = path_arg
                companion_loaded = bool(params.get('companionDyldLoaded', False))
                emit({
                    'id': req_id,
                    'ok': True,
                    'result': {
                        'ok': True,
                        'engine': 'xdec',
                        'readOnly': True,
                        'dbRevision': 0,
                        'bits': opened_layout['bits'],
                        'arch': opened_layout['arch'],
                        'format': opened_layout['format'],
                        'imageBase': opened_layout['imageBase'],
                        'entry': opened_layout['entry'],
                        'segments': opened_layout['segments'],
                        'n_funcs': 0,
                        'partial': False,
                        'entryRegAssumptions': build_entry_reg_assumptions(opened_layout, companion_loaded),
                    },
                })
                continue
            if method == 'close':
                opened_target = None
                opened_layout = None
                emit({'id': req_id, 'ok': True, 'result': {'ok': True, 'closed': True}})
                break
            if not opened_target:
                raise RuntimeError('No target opened in xdec session')
            res = execute_request(
                xdec_exe,
                opened_target,
                {'action': method, **params},
                verified_plugins,
                companion_dyld_loaded=companion_loaded,
            )
            emit({'id': req_id, 'ok': True, 'result': res})
        except Exception as exc:  # noqa: BLE001
            emit({'id': req_id, 'ok': False, 'error': str(exc)})
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description='IG5 read-only xdec adapter')
    parser.add_argument('--xdec-exe', required=True)
    parser.add_argument('--plugins-json', default='{}')
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--serve', action='store_true')
    parser.add_argument('--target')
    parser.add_argument('--companion-dyld-loaded', action='store_true')
    parser.add_argument('--request-json')
    args = parser.parse_args()

    verified_plugins = json.loads(args.plugins_json)
    if not isinstance(verified_plugins, dict):
        raise ValueError('plugins-json must be a JSON object')

    if args.serve:
        return serve_stdio(args.xdec_exe, verified_plugins)

    if not args.once or not args.target:
        parser.error('--once requires --target (or pass --serve)')
    req = json.loads(args.request_json) if args.request_json else json.loads(sys.stdin.read())
    result = execute_request(
        args.xdec_exe,
        args.target,
        req,
        verified_plugins,
        companion_dyld_loaded=args.companion_dyld_loaded,
    )
    sys.stdout.write(json.dumps(result, ensure_ascii=True) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
