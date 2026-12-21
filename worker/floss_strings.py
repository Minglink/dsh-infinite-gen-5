"""Mandiant `FLOSS`-inspired static stack-string, tight-string, and XOR/ADD string extractor.

Zero-dependency pure-Python extractor designed to recover strings invisible to plain
`strings` scans during `ig5_scan`:
1. x86 / x64 stack-string construction sequences (`mov byte/dword/qword ptr [rbp/rsp +/- disp], imm`).
2. Single-byte XOR (0x01..0xFF) and ADD/SUB obfuscated strings anchored on high-signal keywords
   or long printable runs in code/data segments.
3. Tight inline byte-decode loop patterns (`xor/add/sub byte ptr [reg], imm8`).
"""
from __future__ import annotations

import re
import struct
from typing import Any


SCHEMA = 'ig5.flossStrings.v1'

_PRINTABLE_BYTES = frozenset(range(0x20, 0x7F))
_ANCHOR_KEYWORDS = (
    b'http://', b'https://', b'kernel32', b'ntdll', b'advapi32', b'ws2_32',
    b'cmd.exe', b'powershell', b'LoadLibrary', b'GetProcAddress', b'VirtualAlloc',
    b'VirtualProtect', b'CreateProcess', b'Software\\', b'CurrentVersion\\Run',
    b'Mozilla/', b'Content-Type', b'Authorization', b'BEGIN ', b'password',
    b'secret', b'license', b'token', b'flag{', b'IG5_',
)


def _is_printable_ascii(buf: bytes) -> bool:
    return bool(buf) and all(b in _PRINTABLE_BYTES for b in buf)


def extract_stack_strings(code: bytes, base_ea: int = 0, *, min_len: int = 4, max_results: int = 64) -> list[dict[str, Any]]:
    """Scan x86/x64 machine code for contiguous immediate writes to `[rbp/rsp +/- disp]`."""
    writes: list[tuple[int, int, str, bytes]] = []  # (code_off, stack_disp, base_reg, imm_bytes)
    n = len(code)
    i = 0
    while i < n - 3:
        b0 = code[i]
        # 1) C6 45 <disp8> <imm8>  -> mov byte ptr [rbp/ebp + disp8], imm8
        if b0 == 0xC6 and i + 3 < n and code[i + 1] == 0x45:
            disp = struct.unpack_from('<b', code, i + 2)[0]
            writes.append((i, disp, 'rbp', code[i + 3:i + 4]))
            i += 4
            continue
        # 2) C6 85 <disp32> <imm8> -> mov byte ptr [rbp/ebp + disp32], imm8
        if b0 == 0xC6 and i + 6 < n and code[i + 1] == 0x85:
            disp = struct.unpack_from('<i', code, i + 2)[0]
            writes.append((i, disp, 'rbp', code[i + 6:i + 7]))
            i += 7
            continue
        # 3) C6 44 24 <disp8> <imm8> -> mov byte ptr [rsp/esp + disp8], imm8
        if b0 == 0xC6 and i + 4 < n and code[i + 1] == 0x44 and code[i + 2] == 0x24:
            disp = struct.unpack_from('<b', code, i + 3)[0]
            writes.append((i, disp, 'rsp', code[i + 4:i + 5]))
            i += 5
            continue
        # 4) C7 45 <disp8> <imm32> -> mov dword ptr [rbp/ebp + disp8], imm32
        if b0 == 0xC7 and i + 6 < n and code[i + 1] == 0x45:
            disp = struct.unpack_from('<b', code, i + 2)[0]
            writes.append((i, disp, 'rbp', code[i + 3:i + 7]))
            i += 7
            continue
        # 5) C7 85 <disp32> <imm32> -> mov dword ptr [rbp/ebp + disp32], imm32
        if b0 == 0xC7 and i + 9 < n and code[i + 1] == 0x85:
            disp = struct.unpack_from('<i', code, i + 2)[0]
            writes.append((i, disp, 'rbp', code[i + 6:i + 10]))
            i += 10
            continue
        # 6) C7 44 24 <disp8> <imm32> -> mov dword ptr [rsp/esp + disp8], imm32
        if b0 == 0xC7 and i + 7 < n and code[i + 1] == 0x44 and code[i + 2] == 0x24:
            disp = struct.unpack_from('<b', code, i + 3)[0]
            writes.append((i, disp, 'rsp', code[i + 4:i + 8]))
            i += 8
            continue
        # 7) 48 B8 <imm64> + 48 89 45 <disp8>  -> movabs rax, imm64; mov [rbp+disp8], rax
        if b0 == 0x48 and i + 13 < n and code[i + 1] == 0xB8 and code[i + 10:i + 13] == b'\x48\x89\x45':
            disp = struct.unpack_from('<b', code, i + 13)[0]
            writes.append((i, disp, 'rbp', code[i + 2:i + 10]))
            i += 14
            continue
        # 8) 48 B8 <imm64> + 48 89 44 24 <disp8> -> movabs rax, imm64; mov [rsp+disp8], rax
        if b0 == 0x48 and i + 14 < n and code[i + 1] == 0xB8 and code[i + 10:i + 14] == b'\x48\x89\x44\x24':
            disp = struct.unpack_from('<b', code, i + 14)[0]
            writes.append((i, disp, 'rsp', code[i + 2:i + 10]))
            i += 15
            continue
        i += 1

    if not writes:
        return []

    # Cluster nearby writes (within 64 code bytes) targeting the same stack base register
    clusters: list[list[tuple[int, int, str, bytes]]] = []
    current = [writes[0]]
    for item in writes[1:]:
        prev = current[-1]
        if item[2] == prev[2] and (item[0] - prev[0]) <= 64:
            current.append(item)
        else:
            clusters.append(current)
            current = [item]
    clusters.append(current)

    found: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for cluster in clusters:
        byte_map: dict[int, int] = {}
        start_code_off = cluster[0][0]
        base_reg = cluster[0][2]
        for _, disp, _, raw in cluster:
            for k, val in enumerate(raw):
                byte_map[disp + k] = val
        if not byte_map:
            continue
        offsets = sorted(byte_map.keys())
        # Split into contiguous stack offset runs
        run_start = offsets[0]
        run_bytes = bytearray([byte_map[run_start]])
        runs = []
        for off in offsets[1:]:
            if off == run_start + len(run_bytes):
                run_bytes.append(byte_map[off])
            else:
                runs.append((run_start, bytes(run_bytes)))
                run_start = off
                run_bytes = bytearray([byte_map[off]])
        runs.append((run_start, bytes(run_bytes)))

        for s_off, raw in runs:
            trimmed = raw.rstrip(b'\x00')
            if len(trimmed) < min_len:
                continue
            text = None
            encoding = 'ascii'
            if _is_printable_ascii(trimmed):
                text = trimmed.decode('ascii')
            elif len(trimmed) >= min_len * 2 and len(trimmed) % 2 == 0 and all(trimmed[j] in _PRINTABLE_BYTES and trimmed[j + 1] == 0 for j in range(0, len(trimmed), 2)):
                text = trimmed.decode('utf-16le')
                encoding = 'utf-16le'
            if text and len(text) >= min_len and len(set(text)) >= 3:
                key = (text, base_ea + start_code_off)
                if key not in seen:
                    seen.add(key)
                    found.append({
                        'text': text,
                        'kind': 'stack-string',
                        'encoding': encoding,
                        'ea': hex(base_ea + start_code_off),
                        'stackBase': base_reg,
                        'stackOffset': s_off,
                        'size': len(trimmed),
                    })
                    if len(found) >= max_results:
                        return found
    return found


def extract_xor_strings(data: bytes, base_ea: int = 0, *, min_len: int = 6, max_results: int = 48) -> list[dict[str, Any]]:
    """Find single-byte XOR (0x01..0xFF) encoded strings anchored on high-value keywords."""
    if not data or len(data) < min_len:
        return []
    scan_buf = data[:262144]  # bounded per-segment sweep (<= 256 KiB)
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    ascii_run_re = re.compile(rb'[\x20-\x7e]{%d,160}' % min_len)

    # Precompute 1-byte XORed anchors for fast byte-search across all 255 keys
    for key in range(1, 256):
        hit_positions: list[int] = []
        for kw in _ANCHOR_KEYWORDS:
            xkw = bytes(b ^ key for b in kw)
            pos = scan_buf.find(xkw)
            while pos >= 0:
                hit_positions.append(pos)
                if len(hit_positions) >= 8:
                    break
                pos = scan_buf.find(xkw, pos + 1)
            if len(hit_positions) >= 8:
                break
        if not hit_positions:
            continue
        for pos in hit_positions:
            win_start = max(0, pos - 48)
            win_end = min(len(scan_buf), pos + 160)
            decoded = bytes(b ^ key for b in scan_buf[win_start:win_end])
            for m in ascii_run_re.finditer(decoded):
                text = m.group().decode('ascii').strip()
                if len(text) < min_len or len(set(text)) < 4:
                    continue
                low = text.lower().encode('ascii', errors='ignore')
                if not any(kw.lower() in low for kw in _ANCHOR_KEYWORDS):
                    continue
                ea = base_ea + win_start + m.start()
                dedup = (text, key)
                if dedup not in seen:
                    seen.add(dedup)
                    found.append({
                        'text': text,
                        'kind': 'xor-encoded-string',
                        'encoding': 'ascii',
                        'xorKey': hex(key),
                        'ea': hex(ea),
                        'size': len(text),
                    })
                    if len(found) >= max_results:
                        return found
    return found


def detect_tight_decode_loops(code: bytes, base_ea: int = 0, *, max_results: int = 16) -> list[dict[str, Any]]:
    """Locate compact x86/x64 inline byte XOR/ADD/SUB loop idioms (FLOSS tightstring candidates)."""
    patterns = (
        ('xor-byte-mem-imm8', re.compile(rb'\x80[\x30-\x37\x70-\x77][\x00-\xff]{1,3}[^\x00]{0,12}[\x75\xe2]')),
        ('add-byte-mem-imm8', re.compile(rb'\x80[\x00-\x07\x40-\x47][\x00-\xff]{1,3}[^\x00]{0,12}[\x75\xe2]')),
        ('sub-byte-mem-imm8', re.compile(rb'\x80[\x28-\x2f\x68-\x6f][\x00-\xff]{1,3}[^\x00]{0,12}[\x75\xe2]')),
    )
    hits: list[dict[str, Any]] = []
    scan_buf = code[:262144]
    for kind, regex in patterns:
        for m in regex.finditer(scan_buf):
            hits.append({'kind': kind, 'ea': hex(base_ea + m.start()), 'bytes': m.group().hex()})
            if len(hits) >= max_results:
                return hits
    return hits


def scan_floss_strings(segments: list[tuple[str, int, bytes]], *, max_total: int = 96) -> dict[str, Any]:
    """Run stack-string, XOR-string, and tight-loop extraction across sampled segments."""
    stack_hits: list[dict[str, Any]] = []
    xor_hits: list[dict[str, Any]] = []
    tight_loops: list[dict[str, Any]] = []
    for seg_name, base_ea, data in segments:
        if not data:
            continue
        if len(stack_hits) < max_total:
            for item in extract_stack_strings(data, base_ea, max_results=max_total - len(stack_hits)):
                item['segment'] = seg_name
                stack_hits.append(item)
        if len(xor_hits) < max_total:
            for item in extract_xor_strings(data, base_ea, max_results=max_total - len(xor_hits)):
                item['segment'] = seg_name
                xor_hits.append(item)
        if len(tight_loops) < 16:
            for item in detect_tight_decode_loops(data, base_ea, max_results=16 - len(tight_loops)):
                item['segment'] = seg_name
                tight_loops.append(item)
    return {
        'schema': SCHEMA,
        'engine': 'ig5-floss-builtin-v1',
        'stackStrings': stack_hits,
        'xorStrings': xor_hits,
        'tightLoops': tight_loops,
        'totalRecovered': len(stack_hits) + len(xor_hits),
        'evidenceLevel': 'E0-static-obfuscated-string-recovery',
    }
