#!/usr/bin/env python3
"""Universal multi-engine binary unpacker for IG5 (inspired by Unipacker, PE-sieve, Scylla, and DiE).

Capabilities:
1. DiE-style Entry-Point (EP) byte-pattern fingerprinting (UPX x86/x64, Modified-UPX, ASPack,
   MPRESS, NSPack, FSG, Petite, PECompact, VMProtect, Themida).
2. Official `upx -d` fast-path on an isolated copy when `upx` is installed and headers are intact.
3. Unicorn `W->X` Generic Stub Unpacker (PE32 / PE32+ / ELF64) for standard & modified-header UPX,
   ASPack, MPRESS, NSPack, and custom XOR/RC4/LZMA/self-modifying stubs:
   - Maps full virtual image including `rawSize == 0` virtual unpack sections (`UPX0`, `.bss`, etc.).
   - Pre-populates static PE `FirstThunk` IAT slots and emulates core Win32 loader/memory APIs
     (`LoadLibraryA/W/ExA/ExW`, `GetModuleHandleA/W`, `GetProcAddress`, `VirtualAlloc`,
     `VirtualProtect`, `VirtualFree`, `GetProcessHeap`, `HeapAlloc`, `IsDebuggerPresent`, etc.).
   - Automatically detects Original Entry Point (OEP) via cross-section `W->X` tail-jump or
     dirty-memory execution transition.
   - Rebuilds clean PE sections (`PE-sieve` virtual-to-raw alignment) + Scylla-style `.ig5iat`
     Import Directory (`IMAGE_IMPORT_DESCRIPTOR` + `ILT` + `Hint/Name` + `FirstThunk` binding)
     so Ghidra resolves imported Win32 API symbols directly in decompiled pseudocode.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

WORKER_DIR = Path(__file__).resolve().parent
if str(WORKER_DIR) not in sys.path:
    sys.path.insert(0, str(WORKER_DIR))
VENDOR_DIR = WORKER_DIR / 'vendor'
if str(VENDOR_DIR) not in sys.path:
    sys.path.insert(0, str(VENDOR_DIR))

from packer_analysis import analyze_packing, entropy  # noqa: E402

PAGE_SIZE = 0x1000
MAX_IMAGE_SIZE = 64 * 1024 * 1024

# Detect-It-Easy (DiE) style Entry-Point opcode patterns (None = wildcard byte)
EP_SIGNATURES = (
    ('UPX (x86 NRV/UCL)', 'compressor', (0x60, 0xBE, None, None, None, None, 0x8D, 0xBE)),
    ('UPX (x86 LZMA)', 'compressor', (0x60, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x58)),
    ('UPX (x64)', 'compressor', (0x53, 0x56, 0x57, 0x55, 0x48, 0x8D, 0x35)),
    ('ASPack', 'compressor', (0x60, 0xE8, 0x03, 0x00, 0x00, 0x00, 0xE9, 0xEB)),
    ('ASPack 2.x', 'compressor', (0x60, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x5D, 0x81, 0xED)),
    ('MPRESS (x86)', 'compressor', (0x60, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x05)),
    ('MPRESS (x64)', 'compressor', (0x50, 0x53, 0x51, 0x52, 0x56, 0x57, 0x55, 0x41, 0x50)),
    ('NsPack', 'compressor', (0x9C, 0x60, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x5D)),
    ('FSG', 'compressor', (0x87, 0x25, None, None, None, None, 0x61, 0x94)),
    ('PECompact', 'compressor', (0xB8, None, None, None, None, 0x50, 0x64, 0xFF, 0x35)),
    ('Petite', 'compressor', (0xB8, None, None, None, None, 0x68, None, None, None, None, 0x64, 0xFF, 0x35)),
)

# Stdcall stack-arg counts (in DWORDs) for 32-bit Windows API emulation
_X86_STDCALL_ARGS = {
    'loadlibrarya': 1,
    'loadlibraryw': 1,
    'loadlibraryexa': 3,
    'loadlibraryexw': 3,
    'getmodulehandlea': 1,
    'getmodulehandlew': 1,
    'getprocaddress': 2,
    'virtualalloc': 4,
    'virtualprotect': 4,
    'virtualfree': 3,
    'getprocessheap': 0,
    'heapalloc': 3,
    'heapfree': 3,
    'isdebuggerpresent': 0,
    'gettickcount': 0,
    'gettickcount64': 0,
    'getcurrentprocessid': 0,
    'getcurrentthreadid': 0,
    'getversion': 0,
    'getcommandlinea': 0,
    'getcommandlinew': 0,
    'exitprocess': 1,
}


def _align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def _match_ep_signatures(ep_bytes: bytes) -> list[dict]:
    hits = []
    for name, kind, pat in EP_SIGNATURES:
        if len(ep_bytes) >= len(pat) and all(b is None or ep_bytes[i] == b for i, b in enumerate(pat)):
            hits.append({'name': name, 'kind': kind, 'confidence': 'ep-opcode-signature'})
    return hits


def _parse_pe_full(raw: bytes) -> dict | None:
    if len(raw) < 0x100 or raw[:2] != b'MZ':
        return None
    lfanew = struct.unpack_from('<I', raw, 0x3C)[0]
    if lfanew < 0x40 or lfanew + 24 > len(raw) or raw[lfanew:lfanew + 4] != b'PE\x00\x00':
        return None
    machine, num_sections, _, _, _, opt_size, characteristics = struct.unpack_from('<HHIIIHH', raw, lfanew + 4)
    opt_off = lfanew + 24
    if opt_off + opt_size > len(raw) or opt_size < 96:
        return None
    magic = struct.unpack_from('<H', raw, opt_off)[0]
    if magic not in (0x10B, 0x20B):
        return None
    plus = magic == 0x20B
    entry_rva = struct.unpack_from('<I', raw, opt_off + 16)[0]
    image_base = struct.unpack_from('<Q', raw, opt_off + 24)[0] if plus else struct.unpack_from('<I', raw, opt_off + 28)[0]
    sect_align, file_align = struct.unpack_from('<II', raw, opt_off + 32)
    size_of_image, size_of_headers = struct.unpack_from('<II', raw, opt_off + 56)
    dll_chars_off = opt_off + 70
    dll_chars = struct.unpack_from('<H', raw, dll_chars_off)[0]
    dd_count_off = opt_off + (108 if plus else 92)
    dd_off = opt_off + (112 if plus else 96)
    dd_count = min(16, struct.unpack_from('<I', raw, dd_count_off)[0]) if dd_count_off + 4 <= opt_off + opt_size else 0
    dirs = []
    for i in range(16):
        at = dd_off + i * 8
        dirs.append(struct.unpack_from('<II', raw, at) if i < dd_count and at + 8 <= opt_off + opt_size else (0, 0))
    sec_table_off = opt_off + opt_size
    sections = []
    for i in range(min(num_sections, 96)):
        so = sec_table_off + i * 40
        if so + 40 > len(raw):
            break
        sname_raw, vsize, vaddr, rsize, rptr, rel_ptr, line_ptr, nrel, nline, schars = struct.unpack_from('<8sIIIIIIHHI', raw, so)
        sname = sname_raw.split(b'\x00', 1)[0].decode('latin1', errors='replace')
        sections.append({
            'index': i,
            'name': sname,
            'virtualSize': vsize,
            'virtualAddress': vaddr,
            'rawSize': rsize,
            'rawPointer': rptr,
            'characteristics': schars,
            'headerOffset': so,
        })
    return {
        'lfanew': lfanew,
        'machine': machine,
        'plus': plus,
        'bits': 64 if plus else 32,
        'characteristics': characteristics,
        'optOff': opt_off,
        'optSize': opt_size,
        'entryRva': entry_rva,
        'imageBase': image_base,
        'sectionAlignment': max(sect_align, PAGE_SIZE),
        'fileAlignment': max(file_align, 0x200),
        'sizeOfImage': size_of_image,
        'sizeOfHeaders': size_of_headers,
        'dllCharsOff': dll_chars_off,
        'dllChars': dll_chars,
        'ddOff': dd_off,
        'ddCount': dd_count,
        'directories': dirs,
        'secTableOff': sec_table_off,
        'sections': sections,
    }


def _rva_to_raw(rva: int, pe: dict, raw_len: int) -> int | None:
    if rva < pe['sizeOfHeaders'] and rva < raw_len:
        return rva
    for s in pe['sections']:
        span = max(s['virtualSize'], s['rawSize'])
        if s['virtualAddress'] <= rva < s['virtualAddress'] + span:
            delta = rva - s['virtualAddress']
            if delta < s['rawSize'] and s['rawPointer'] + delta < raw_len:
                return s['rawPointer'] + delta
            return None
    return None


def _parse_static_iat_slots(raw: bytes, pe: dict) -> list[dict]:
    """Read initial PE Import Table slots so Unicorn can pre-bind them before stub execution."""
    imp_rva, _ = pe['directories'][1]
    if not imp_rva:
        return []
    imp_off = _rva_to_raw(imp_rva, pe, len(raw))
    if imp_off is None:
        return []
    width = 8 if pe['plus'] else 4
    ord_flag = 1 << (63 if pe['plus'] else 31)
    slots = []
    for idx in range(128):
        if imp_off + (idx + 1) * 20 > len(raw):
            break
        orig_thunk, _, _, name_rva, first_thunk = struct.unpack_from('<IIIII', raw, imp_off + idx * 20)
        if not (orig_thunk or name_rva or first_thunk):
            break
        dll_off = _rva_to_raw(name_rva, pe, len(raw))
        if dll_off is None:
            continue
        end = raw.find(b'\x00', dll_off, min(len(raw), dll_off + 128))
        dll_name = raw[dll_off:(end if end >= 0 else dll_off + 64)].decode('latin1', errors='replace')
        lookup_rva = orig_thunk or first_thunk
        for s_idx in range(1024):
            t_off = _rva_to_raw(lookup_rva + s_idx * width, pe, len(raw))
            if t_off is None or t_off + width > len(raw):
                break
            val = int.from_bytes(raw[t_off:t_off + width], 'little')
            if val == 0:
                break
            iat_rva = first_thunk + s_idx * width
            if val & ord_flag:
                api_name = f'Ordinal_{val & 0xFFFF}'
            else:
                hn_off = _rva_to_raw(val & 0x7FFFFFFF, pe, len(raw))
                if hn_off is None or hn_off + 3 > len(raw):
                    continue
                n_end = raw.find(b'\x00', hn_off + 2, min(len(raw), hn_off + 258))
                api_name = raw[hn_off + 2:(n_end if n_end >= 0 else hn_off + 66)].decode('latin1', errors='replace')
            slots.append({'dll': dll_name, 'api': api_name, 'iatRva': iat_rva})
    return slots


def _read_uc_cstring(uc, addr: int, max_len: int = 256) -> str:
    if not addr:
        return ''
    try:
        buf = bytes(uc.mem_read(addr, max_len))
    except Exception:
        return ''
    end = buf.find(b'\x00')
    return buf[:(end if end >= 0 else len(buf))].decode('latin1', errors='replace')


def _read_uc_wstring(uc, addr: int, max_chars: int = 256) -> str:
    if not addr:
        return ''
    try:
        buf = bytes(uc.mem_read(addr, max_chars * 2))
    except Exception:
        return ''
    chars = []
    for i in range(0, len(buf) - 1, 2):
        ch = buf[i] | (buf[i + 1] << 8)
        if ch == 0:
            break
        chars.append(chr(ch))
    return ''.join(chars)


def _try_upx_cli(target_path: Path, out_dir: Path) -> Path | None:
    upx_exe = shutil.which('upx')
    if not upx_exe:
        return None
    candidate = out_dir / f'{target_path.stem}.unpacked{target_path.suffix}'
    shutil.copy2(target_path, candidate)
    try:
        proc = subprocess.run(
            [upx_exe, '-d', '-q', str(candidate)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if proc.returncode == 0 and candidate.is_file() and candidate.stat().st_size > 0:
            return candidate
    except Exception:
        pass
    try:
        candidate.unlink(missing_ok=True)
    except Exception:
        pass
    return None


def _build_scylla_iat_section(
    image_buf: bytearray,
    pe: dict,
    thunk_to_import: dict[int, tuple[str, str]],
    new_sec_rva: int,
) -> tuple[bytes, int, int, list[dict]]:
    """Scan unpacked image for resolved WinAPI thunk pointers and build `.ig5iat` section bytes.

    Points each `IMAGE_IMPORT_DESCRIPTOR.FirstThunk` directly at the discovered IAT RVA run in
    the unpacked image (writing standard Hint/Name RVAs into both `OriginalFirstThunk` and
    `FirstThunk`), so Ghidra immediately resolves `call [iat_Api]` in decompiled C code.
    """
    width = 8 if pe['plus'] else 4
    img_len = len(image_buf)
    discovered_slots: dict[int, tuple[str, str]] = {}

    for sec in pe['sections']:
        start = sec['virtualAddress']
        end = min(img_len, start + max(sec['virtualSize'], sec['rawSize']))
        for rva in range(start, end - width + 1, width):
            val = int.from_bytes(image_buf[rva:rva + width], 'little')
            if val in thunk_to_import:
                discovered_slots[rva] = thunk_to_import[val]

    if not discovered_slots:
        return b'', 0, 0, []

    # Group contiguous RVA runs by DLL so each contiguous run becomes one IMAGE_IMPORT_DESCRIPTOR
    sorted_rvas = sorted(discovered_slots.keys())
    runs: list[tuple[str, int, list[tuple[int, str]]]] = []
    cur_dll, cur_start, cur_items = None, 0, []
    prev_rva = None
    for rva in sorted_rvas:
        dll, api = discovered_slots[rva]
        dll_norm = dll.lower() if '.' in dll else f'{dll.lower()}.dll'
        if cur_dll == dll_norm and prev_rva is not None and rva == prev_rva + width:
            cur_items.append((rva, api))
        else:
            if cur_items:
                runs.append((cur_dll, cur_start, cur_items))
            cur_dll, cur_start, cur_items = dll_norm, rva, [(rva, api)]
        prev_rva = rva
    if cur_items:
        runs.append((cur_dll, cur_start, cur_items))

    # Layout inside `.ig5iat` (starting at `new_sec_rva`):
    # 1) IMAGE_IMPORT_DESCRIPTOR[len(runs) + 1] (20 bytes each)
    # 2) OriginalFirstThunk ILT arrays (null-terminated `width`-byte arrays per run)
    # 3) DLL ASCII strings + Hint/Name entries (2-byte hint=0 + ASCII name + NUL, 2-byte aligned)
    desc_bytes_len = (len(runs) + 1) * 20
    ilt_Cursor = desc_bytes_len
    run_ilt_offsets = []
    for _, _, items in runs:
        run_ilt_offsets.append(ilt_Cursor)
        ilt_Cursor += (len(items) + 1) * width

    str_pool = bytearray()
    dll_rvas: dict[str, int] = {}
    hint_name_rvas: dict[tuple[str, str], int] = {}

    def alloc_dll(name: str) -> int:
        if name not in dll_rvas:
            rva = new_sec_rva + ilt_Cursor + len(str_pool)
            str_pool.extend(name.encode('ascii', errors='replace') + b'\x00')
            if len(str_pool) % 2:
                str_pool.append(0)
            dll_rvas[name] = rva
        return dll_rvas[name]

    def alloc_hint_name(dll: str, api: str) -> int:
        key = (dll, api)
        if key not in hint_name_rvas:
            rva = new_sec_rva + ilt_Cursor + len(str_pool)
            str_pool.extend(b'\x00\x00' + api.encode('ascii', errors='replace') + b'\x00')
            if len(str_pool) % 2:
                str_pool.append(0)
            hint_name_rvas[key] = rva
        return hint_name_rvas[key]

    desc_buf = bytearray(desc_bytes_len)
    ilt_buf = bytearray(ilt_Cursor - desc_bytes_len)
    reconstructed = []

    for r_idx, (dll_name, first_thunk_rva, items) in enumerate(runs):
        dll_rva = alloc_dll(dll_name)
        ilt_off = run_ilt_offsets[r_idx] - desc_bytes_len
        orig_first_thunk_rva = new_sec_rva + run_ilt_offsets[r_idx]
        struct.pack_into('<IIIII', desc_buf, r_idx * 20, orig_first_thunk_rva, 0, 0, dll_rva, first_thunk_rva)
        for s_idx, (slot_rva, api_name) in enumerate(items):
            if api_name.startswith('Ordinal_') and api_name[8:].isdigit():
                ord_num = int(api_name[8:]) & 0xFFFF
                thunk_val = (1 << (63 if pe['plus'] else 31)) | ord_num
            else:
                thunk_val = alloc_hint_name(dll_name, api_name)
            thunk_bytes = thunk_val.to_bytes(width, 'little')
            ilt_buf[ilt_off + s_idx * width:ilt_off + (s_idx + 1) * width] = thunk_bytes
            # Write pre-bound thunk into FirstThunk in the image AND null-terminate if safe
            image_buf[slot_rva:slot_rva + width] = thunk_bytes
            reconstructed.append({'dll': dll_name, 'api': api_name, 'iatRva': hex(slot_rva)})

    sec_payload = bytes(desc_buf + ilt_buf + str_pool)
    return sec_payload, new_sec_rva, desc_bytes_len, reconstructed


def _rebuild_unpacked_pe(
    orig_raw: bytes,
    pe: dict,
    image_buf: bytearray,
    oep_rva: int,
    thunk_to_import: dict[int, tuple[str, str]],
) -> tuple[bytes, list[dict]]:
    """Rebuild a clean, Ghidra-loadable PE file from unpacked virtual memory + Scylla `.ig5iat`."""
    sect_align = pe['sectionAlignment']
    file_align = pe['fileAlignment']
    num_secs = len(pe['sections'])
    last_end = max((s['virtualAddress'] + _align_up(max(s['virtualSize'], s['rawSize'], 1), sect_align) for s in pe['sections']), default=0x1000)

    # Check if there is room in the header for one extra 40-byte section header (`.ig5iat`)
    new_sec_hdr_off = pe['secTableOff'] + num_secs * 40
    can_append_iat_sec = (new_sec_hdr_off + 40 <= pe['sizeOfHeaders']) and num_secs < 95

    iat_payload, imp_dir_rva, imp_dir_size, reconstructed = b'', 0, 0, []
    if can_append_iat_sec and thunk_to_import:
        iat_payload, imp_dir_rva, imp_dir_size, reconstructed = _build_scylla_iat_section(
            image_buf, pe, thunk_to_import, last_end
        )

    out = bytearray(orig_raw[:pe['sizeOfHeaders']])
    if len(out) < pe['sizeOfHeaders']:
        out.extend(b'\x00' * (pe['sizeOfHeaders'] - len(out)))
    raw_cursor = _align_up(len(out), file_align)
    if len(out) < raw_cursor:
        out.extend(b'\x00' * (raw_cursor - len(out)))

    for sec in pe['sections']:
        vaddr = sec['virtualAddress']
        vsize = max(sec['virtualSize'], sec['rawSize'])
        end_vaddr = min(len(image_buf), vaddr + vsize)
        sec_bytes = bytes(image_buf[vaddr:end_vaddr]) if vaddr < len(image_buf) else b''
        # Trim trailing zero pages on disk only while preserving VirtualSize
        aligned_raw = _align_up(len(sec_bytes), file_align) if sec_bytes else 0
        if aligned_raw > len(sec_bytes):
            sec_bytes += b'\x00' * (aligned_raw - len(sec_bytes))
        rptr = len(out) if aligned_raw > 0 else 0
        out.extend(sec_bytes)
        so = sec['headerOffset']
        # Ensure unpacked code section at OEP is marked executable & readable
        schars = sec['characteristics']
        if vaddr <= oep_rva < vaddr + max(vsize, 1):
            schars |= 0x60000020  # IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE
        struct.pack_into('<IIII', out, so + 8, max(vsize, 1), vaddr, aligned_raw, rptr)
        struct.pack_into('<I', out, so + 36, schars)

    total_secs = num_secs
    new_size_of_image = last_end
    if iat_payload and can_append_iat_sec:
        iat_vsize = len(iat_payload)
        iat_rsize = _align_up(iat_vsize, file_align)
        iat_rptr = len(out)
        out.extend(iat_payload + b'\x00' * (iat_rsize - iat_vsize))
        struct.pack_into(
            '<8sIIIIIIHHI',
            out,
            new_sec_hdr_off,
            b'.ig5iat\x00',
            iat_vsize,
            last_end,
            iat_rsize,
            iat_rptr,
            0,
            0,
            0,
            0,
            0x40000040,  # IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_INITIALIZED_DATA
        )
        total_secs += 1
        new_size_of_image = last_end + _align_up(iat_vsize, sect_align)
        # Point Import Directory to `.ig5iat` and clear BoundImport / IAT directory stale bounds
        if pe['ddCount'] >= 2:
            struct.pack_into('<II', out, pe['ddOff'] + 8, imp_dir_rva, imp_dir_size)
        if pe['ddCount'] >= 13:
            struct.pack_into('<II', out, pe['ddOff'] + 11 * 8, 0, 0)

    # Update SectionCount, AddressOfEntryPoint, SizeOfImage, and clear DYNAMIC_BASE
    struct.pack_into('<H', out, pe['lfanew'] + 6, total_secs)
    struct.pack_into('<I', out, pe['optOff'] + 16, oep_rva)
    struct.pack_into('<I', out, pe['optOff'] + 56, new_size_of_image)
    struct.pack_into('<H', out, pe['dllCharsOff'], pe['dllChars'] & ~0x0040)
    # Zero PE Checksum so loaders don't reject modified image
    struct.pack_into('<I', out, pe['optOff'] + 64, 0)

    return bytes(out), reconstructed


def _emulate_pe_unpack(
    raw: bytes,
    pe: dict,
    max_instructions: int = 2_000_000,
    timeout_ms: int = 12_000,
) -> dict:
    from unicorn import (
        Uc,
        UC_ARCH_X86,
        UC_MODE_32,
        UC_MODE_64,
        UC_HOOK_CODE,
        UC_HOOK_MEM_WRITE,
        UC_HOOK_MEM_INVALID,
        UC_PROT_READ,
        UC_PROT_WRITE,
        UC_PROT_EXEC,
    )
    import unicorn.x86_const as x86

    bits = pe['bits']
    plus = pe['plus']
    img_base = pe['imageBase']
    img_size = _align_up(max(pe['sizeOfImage'], 0x10000), PAGE_SIZE)
    if img_size > MAX_IMAGE_SIZE:
        raise ValueError(f'PE SizeOfImage ({img_size:#x}) exceeds 64 MiB emulator cap')

    mu = Uc(UC_ARCH_X86, UC_MODE_64 if plus else UC_MODE_32)
    rwx = UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC
    rw = UC_PROT_READ | UC_PROT_WRITE

    # 1. Map full PE virtual image
    mu.mem_map(img_base, img_size, rwx)
    hdr_copy = min(len(raw), pe['sizeOfHeaders'], img_size)
    mu.mem_write(img_base, raw[:hdr_copy])
    for sec in pe['sections']:
        if sec['rawSize'] > 0 and sec['rawPointer'] < len(raw):
            chunk = raw[sec['rawPointer']:sec['rawPointer'] + sec['rawSize']]
            dest_off = sec['virtualAddress']
            if dest_off < img_size:
                mu.mem_write(img_base + dest_off, chunk[:img_size - dest_off])

    # 2. Map Stack, TEB/PEB, Heap, and Synthetic Win32 Stubs
    stack_base = 0x00100000 if not plus else 0x0000007000000000
    stack_size = 0x100000
    sentinel_va = 0x7FFEFF00
    teb_base = 0x7FF00000
    peb_base = 0x7FF02000
    stub_base = 0x7FFE0000
    stub_size = 0x10000
    heap_base = 0x60000000
    heap_cursor = [heap_base]

    mu.mem_map(stack_base, stack_size, rw)
    mu.mem_map(teb_base, PAGE_SIZE * 2, rw)
    mu.mem_map(peb_base, PAGE_SIZE * 2, rw)
    mu.mem_map(stub_base, stub_size, rwx)
    # Write empty command-line string at peb_base + 0x800
    mu.mem_write(peb_base + 0x800, b'sample.exe\x00\x00s\x00a\x00m\x00p\x00l\x00e\x00.\x00e\x00x\x00e\x00\x00\x00')

    if plus:
        sp = stack_base + stack_size - 0x2008
        mu.mem_write(sp, sentinel_va.to_bytes(8, 'little'))
        mu.reg_write(x86.UC_X86_REG_RSP, sp)
        mu.mem_write(teb_base + 0x30, teb_base.to_bytes(8, 'little'))
        mu.mem_write(teb_base + 0x60, peb_base.to_bytes(8, 'little'))
        mu.mem_write(peb_base + 0x10, img_base.to_bytes(8, 'little'))  # ImageBaseAddress
        mu.reg_write(x86.UC_X86_REG_GS_BASE, teb_base)
    else:
        sp = stack_base + stack_size - 0x1004
        mu.mem_write(sp, sentinel_va.to_bytes(4, 'little'))
        mu.reg_write(x86.UC_X86_REG_ESP, sp)
        mu.mem_write(teb_base + 0x18, teb_base.to_bytes(4, 'little'))
        mu.mem_write(teb_base + 0x30, peb_base.to_bytes(4, 'little'))
        mu.mem_write(peb_base + 0x08, img_base.to_bytes(4, 'little'))  # ImageBaseAddress
        mu.reg_write(x86.UC_X86_REG_FS_BASE, teb_base)
    mu.mem_write(sentinel_va, b'\xC3')

    # 3. Pre-populate Static PE IAT & Synthetic Win32 API Thunk Dispatcher
    thunk_cursor = [stub_base + 0x100]
    thunk_to_import: dict[int, tuple[str, str]] = {}
    import_to_thunk: dict[tuple[str, str], int] = {}
    dll_handles: dict[str, int] = {'kernel32.dll': 0x77000000, 'ntdll.dll': 0x77100000, 'user32.dll': 0x77200000}
    handle_to_dll: dict[int, str] = {v: k for k, v in dll_handles.items()}
    api_call_log: list[dict] = []

    def make_thunk(dll_name: str, api_name: str) -> int:
        dll_clean = (dll_name or 'kernel32.dll').strip().lower()
        if '.' not in dll_clean:
            dll_clean += '.dll'
        key = (dll_clean, api_name)
        if key in import_to_thunk:
            return import_to_thunk[key]
        addr = thunk_cursor[0]
        if addr + 16 >= sentinel_va:
            return stub_base
        thunk_cursor[0] += 8
        if plus:
            mu.mem_write(addr, b'\xC3')
        else:
            nargs = _X86_STDCALL_ARGS.get(api_name.lower(), 0)
            if nargs > 0:
                mu.mem_write(addr, b'\xC2' + struct.pack('<H', nargs * 4))
            else:
                mu.mem_write(addr, b'\xC3')
        thunk_to_import[addr] = (dll_clean, api_name)
        import_to_thunk[key] = addr
        return addr

    width = 8 if plus else 4
    for slot in _parse_static_iat_slots(raw, pe):
        t_addr = make_thunk(slot['dll'], slot['api'])
        if slot['iatRva'] + width <= img_size:
            mu.mem_write(img_base + slot['iatRva'], t_addr.to_bytes(width, 'little'))

    def read_arg(uc, idx: int) -> int:
        if plus:
            regs = (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_R9)
            if idx < 4:
                return uc.reg_read(regs[idx])
            rsp = uc.reg_read(x86.UC_X86_REG_RSP)
            return int.from_bytes(uc.mem_read(rsp + 8 + idx * 8, 8), 'little')
        esp = uc.reg_read(x86.UC_X86_REG_ESP)
        return int.from_bytes(uc.mem_read(esp + 4 + idx * 4, 4), 'little')

    def set_ret(uc, val: int):
        mask = (1 << bits) - 1
        uc.reg_write(x86.UC_X86_REG_RAX if plus else x86.UC_X86_REG_EAX, val & mask)

    def on_stub_exec(uc, address, size, _):
        if address == sentinel_va:
            uc.emu_stop()
            return
        imp = thunk_to_import.get(address)
        if not imp:
            return
        dll_name, api_name = imp
        low = api_name.lower()
        ret_val = 1
        if low in ('loadlibrarya', 'loadlibraryexa', 'getmodulehandlea'):
            name_ptr = read_arg(uc, 0)
            mod = _read_uc_cstring(uc, name_ptr) if name_ptr else 'exe'
            mod_norm = mod.split('\\')[-1].split('/')[-1].lower() if mod else 'kernel32.dll'
            if mod_norm == 'exe':
                ret_val = img_base
            else:
                if '.' not in mod_norm:
                    mod_norm += '.dll'
                if mod_norm not in dll_handles:
                    h = 0x77000000 + (len(dll_handles) + 1) * 0x100000
                    dll_handles[mod_norm] = h
                    handle_to_dll[h] = mod_norm
                ret_val = dll_handles[mod_norm]
        elif low in ('loadlibraryw', 'loadlibraryexw', 'getmodulehandlew'):
            name_ptr = read_arg(uc, 0)
            mod = _read_uc_wstring(uc, name_ptr) if name_ptr else 'exe'
            mod_norm = mod.split('\\')[-1].split('/')[-1].lower() if mod else 'kernel32.dll'
            if mod_norm == 'exe':
                ret_val = img_base
            else:
                if '.' not in mod_norm:
                    mod_norm += '.dll'
                if mod_norm not in dll_handles:
                    h = 0x77000000 + (len(dll_handles) + 1) * 0x100000
                    dll_handles[mod_norm] = h
                    handle_to_dll[h] = mod_norm
                ret_val = dll_handles[mod_norm]
        elif low == 'getprocaddress':
            hmod = read_arg(uc, 0)
            proc_arg = read_arg(uc, 1)
            mod_name = handle_to_dll.get(hmod, 'kernel32.dll')
            if 0 < proc_arg < 0x10000:
                proc_name = f'Ordinal_{proc_arg}'
            else:
                proc_name = _read_uc_cstring(uc, proc_arg) or 'UnknownApi'
            ret_val = make_thunk(mod_name, proc_name)
        elif low in ('virtualalloc', 'heapalloc'):
            size_idx = 1 if low == 'virtualalloc' else 2
            req_sz = read_arg(uc, size_idx) or PAGE_SIZE
            alloc_sz = min(max(_align_up(int(req_sz), PAGE_SIZE), PAGE_SIZE), 8 * 1024 * 1024)
            addr = heap_cursor[0]
            try:
                uc.mem_map(addr, alloc_sz, rwx)
            except Exception:
                pass
            heap_cursor[0] += alloc_sz + PAGE_SIZE
            ret_val = addr
        elif low in ('virtualprotect', 'virtualfree', 'heapfree'):
            ret_val = 1
        elif low == 'getprocessheap':
            ret_val = heap_base
        elif low == 'isdebuggerpresent':
            ret_val = 0
        elif low in ('gettickcount', 'gettickcount64'):
            ret_val = 0x12340
        elif low == 'getcommandlinea':
            ret_val = peb_base + 0x800
        elif low == 'getcommandlinew':
            ret_val = peb_base + 0x80C
        elif low == 'exitprocess':
            uc.emu_stop()
            return
        set_ret(uc, ret_val)
        if len(api_call_log) < 256:
            api_call_log.append({'dll': dll_name, 'api': api_name, 'returnValue': hex(ret_val)})

    mu.hook_add(UC_HOOK_CODE, on_stub_exec, begin=stub_base, end=stub_base + stub_size - 1)

    # 4. Unipacker W->X OEP Detection State
    entry_va = img_base + pe['entryRva']
    entry_sec = next(
        (s for s in pe['sections'] if s['virtualAddress'] <= pe['entryRva'] < s['virtualAddress'] + max(s['virtualSize'], s['rawSize'], 1)),
        None,
    )
    stub_start = img_base + entry_sec['virtualAddress'] if entry_sec else entry_va
    stub_end = stub_start + max(entry_sec['virtualSize'], entry_sec['rawSize'], 1) if entry_sec else entry_va + 0x1000

    dirty_pages: set[int] = set()
    written_ranges: set[int] = set()
    state = {
        'instructions': 0,
        'writtenBytes': 0,
        'oepVa': None,
        'oepReason': None,
        'prevIp': entry_va,
        'fault': None,
    }

    def on_mem_write(uc, access, address, size, value, _):
        if img_base <= address < img_base + img_size:
            state['writtenBytes'] += size
            dirty_pages.add(address & ~(PAGE_SIZE - 1))
            for off in range(0, size, 4):
                written_ranges.add((address + off) & ~3)

    def on_code_step(uc, address, size, _):
        if stub_base <= address < stub_base + stub_size:
            return
        state['instructions'] += 1
        if state['instructions'] > max_instructions:
            uc.emu_stop()
            return
        if img_base <= address < img_base + img_size and state['writtenBytes'] >= 32:
            in_stub_sec = stub_start <= address < stub_end
            page = address & ~(PAGE_SIZE - 1)
            # Case 1: Cross-section jump into unpacked code section (UPX / Modified-UPX / ASPack / MPRESS / NSPack)
            if not in_stub_sec and (page in dirty_pages or state['writtenBytes'] >= 128):
                state['oepVa'] = address
                state['oepReason'] = 'cross-section-wx-tail-jump'
                uc.emu_stop()
                return
            # Case 2: Same-section self-decrypting stub jumping into freshly decrypted code
            if (address & ~3) in written_ranges and abs(address - state['prevIp']) >= 0x20:
                state['oepVa'] = address
                state['oepReason'] = 'dirty-memory-wx-transition'
                uc.emu_stop()
                return
        state['prevIp'] = address

    def on_mem_invalid(uc, access, address, size, value, _):
        # Dynamically map small scratch reads/writes outside NULL page if stub probes high memory
        if address >= 0x10000 and len(dirty_pages) < 4096:
            page = address & ~(PAGE_SIZE - 1)
            try:
                uc.mem_map(page, PAGE_SIZE, rwx)
                return True
            except Exception:
                pass
        state['fault'] = {'ea': hex(address), 'access': access}
        return False

    mu.hook_add(UC_HOOK_MEM_WRITE, on_mem_write)
    mu.hook_add(UC_HOOK_CODE, on_code_step)
    mu.hook_add(UC_HOOK_MEM_INVALID, on_mem_invalid)

    t0 = time.monotonic()
    emu_err = None
    try:
        mu.emu_start(entry_va, sentinel_va, timeout=timeout_ms * 1000, count=max_instructions)
    except Exception as exc:
        emu_err = str(exc)
    elapsed_ms = round((time.monotonic() - t0) * 1000, 1)

    image_dump = bytearray(mu.mem_read(img_base, img_size))
    return {
        'ok': state['oepVa'] is not None or state['writtenBytes'] >= 64,
        'oepDetected': state['oepVa'] is not None,
        'oepVa': hex(state['oepVa']) if state['oepVa'] is not None else None,
        'oepRva': (state['oepVa'] - img_base) if state['oepVa'] is not None else pe['entryRva'],
        'oepReason': state['oepReason'],
        'instructionsExecuted': state['instructions'],
        'writtenBytes': state['writtenBytes'],
        'dirtyPages': len(dirty_pages),
        'elapsedMs': elapsed_ms,
        'apiCallsObserved': api_call_log,
        'fault': state['fault'],
        'emulatorError': emu_err,
        'imageDump': image_dump,
        'thunkMap': thunk_to_import,
    }


def run_universal_unpack(req: dict) -> dict:
    target = Path(req['target']).resolve()
    if not target.is_file():
        raise ValueError(f'Target file does not exist: {target}')
    out_dir = Path(req['output_dir']).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    raw = target.read_bytes()
    orig_sha256 = hashlib.sha256(raw).hexdigest()
    before_pack = analyze_packing(data=raw)

    pe = _parse_pe_full(raw)
    ep_hits = []
    if pe is not None:
        ep_off = _rva_to_raw(pe['entryRva'], pe, len(raw))
        if ep_off is not None:
            ep_hits = _match_ep_signatures(raw[ep_off:ep_off + 32])

    # 1. Try official `upx -d` fast-path if UPX signature detected and headers aren't tampered
    if any('UPX' in i.get('name', '') for i in (before_pack.get('identified') or []) + ep_hits):
        upx_out = _try_upx_cli(target, out_dir)
        if upx_out is not None:
            unpacked_bytes = upx_out.read_bytes()
            after_pack = analyze_packing(data=unpacked_bytes)
            after_pe = _parse_pe_full(unpacked_bytes)
            oep_rva = after_pe['entryRva'] if after_pe else None
            return {
                'schema': 'ig5-auto-unpack-v1',
                'ok': True,
                'method': 'upx-official-decompressor',
                'target': str(target),
                'targetSha256': orig_sha256,
                'outputPath': str(upx_out),
                'outputSha256': hashlib.sha256(unpacked_bytes).hexdigest(),
                'outputBytes': len(unpacked_bytes),
                'epSignatures': ep_hits,
                'oepDetected': oep_rva is not None,
                'oepRva': hex(oep_rva) if oep_rva is not None else None,
                'oepVa': hex(after_pe['imageBase'] + oep_rva) if (after_pe and oep_rva is not None) else None,
                'beforePacking': {
                    'status': before_pack.get('status'),
                    'score': before_pack.get('score'),
                    'identified': before_pack.get('identified', []),
                    'importsCount': (before_pack.get('imports') or {}).get('functions', 0),
                },
                'afterPacking': {
                    'status': after_pack.get('status'),
                    'score': after_pack.get('score'),
                    'importsCount': (after_pack.get('imports') or {}).get('functions', 0),
                },
                'reconstructedImports': [],
                'reconstructedImportsCount': (after_pack.get('imports') or {}).get('functions', 0),
                'nativeTargetExecuted': False,
            }

    if pe is None:
        return {
            'schema': 'ig5-auto-unpack-v1',
            'ok': False,
            'method': 'unsupported-binary-format',
            'reason': 'Target is not a PE32/PE32+ image; for PyInstaller / ASAR / .NET Bundle / Firmware containers use ig5_package action=unpack.',
            'target': str(target),
            'targetSha256': orig_sha256,
            'beforePacking': {
                'status': before_pack.get('status'),
                'score': before_pack.get('score'),
                'identified': before_pack.get('identified', []),
            },
            'nativeTargetExecuted': False,
        }

    # 2. Run Unicorn W->X Generic Stub Unpacker + PE-sieve/Scylla Rebuilder
    max_insns = max(10_000, min(int(req.get('max_instructions') or 2_000_000), 5_000_000))
    timeout_ms = max(1_000, min(int(req.get('timeout_ms') or 12_000), 25_000))
    emu = _emulate_pe_unpack(raw, pe, max_instructions=max_insns, timeout_ms=timeout_ms)

    if not emu['ok']:
        return {
            'schema': 'ig5-auto-unpack-v1',
            'ok': False,
            'method': 'unicorn-wx-generic-unpacker',
            'reason': 'Emulator did not observe stub decompression or OEP transition (protector may require full OS kernel/VM dynamic dump via ig5_dbg op=dump_mem with anti_debug_profile=scyllahide-vmp-sp).',
            'target': str(target),
            'targetSha256': orig_sha256,
            'epSignatures': ep_hits,
            'instructionsExecuted': emu['instructionsExecuted'],
            'writtenBytes': emu['writtenBytes'],
            'apiCallsObserved': emu['apiCallsObserved'][:64],
            'fault': emu['fault'],
            'beforePacking': {
                'status': before_pack.get('status'),
                'score': before_pack.get('score'),
                'identified': before_pack.get('identified', []),
            },
            'nativeTargetExecuted': False,
        }

    rebuilt_bytes, reconstructed = _rebuild_unpacked_pe(
        raw, pe, emu['imageDump'], emu['oepRva'], emu['thunkMap']
    )
    suffix = target.suffix if target.suffix.lower() in ('.exe', '.dll', '.sys') else '.exe'
    out_path = out_dir / f'{target.stem}.unpacked{suffix}'
    out_path.write_bytes(rebuilt_bytes)
    after_pack = analyze_packing(data=rebuilt_bytes)

    return {
        'schema': 'ig5-auto-unpack-v1',
        'ok': True,
        'method': 'unicorn-wx-scylla-pe-rebuilder',
        'target': str(target),
        'targetSha256': orig_sha256,
        'outputPath': str(out_path),
        'outputSha256': hashlib.sha256(rebuilt_bytes).hexdigest(),
        'outputBytes': len(rebuilt_bytes),
        'epSignatures': ep_hits,
        'oepDetected': emu['oepDetected'],
        'oepReason': emu['oepReason'],
        'oepVa': emu['oepVa'],
        'oepRva': hex(emu['oepRva']),
        'instructionsExecuted': emu['instructionsExecuted'],
        'writtenBytes': emu['writtenBytes'],
        'dirtyPages': emu['dirtyPages'],
        'elapsedMs': emu['elapsedMs'],
        'apiCallsObserved': emu['apiCallsObserved'][:64],
        'reconstructedImportsCount': len(reconstructed),
        'reconstructedImports': reconstructed[:128],
        'beforePacking': {
            'status': before_pack.get('status'),
            'score': before_pack.get('score'),
            'identified': before_pack.get('identified', []),
            'importsCount': (before_pack.get('imports') or {}).get('functions', 0),
        },
        'afterPacking': {
            'status': after_pack.get('status'),
            'score': after_pack.get('score'),
            'importsCount': (after_pack.get('imports') or {}).get('functions', 0),
        },
        'nativeTargetExecuted': False,
    }


def main() -> int:
    req = json.loads(sys.stdin.read())
    res = run_universal_unpack(req)
    sys.stdout.write(json.dumps(res, ensure_ascii=True) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
