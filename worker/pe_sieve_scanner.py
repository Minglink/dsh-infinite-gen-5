#!/usr/bin/env python3
"""IG5 PE-sieve-style Memory Implant / Hollowing / Inline-Hook Scanner (read-only).

Inspects a live Windows process (via ctypes Win32 VirtualQueryEx + ReadProcessMemory
+ EnumProcessModulesEx) OR an offline memory region buffer for:
- Unbacked executable / RWX private memory pages (shellcode / reflective loaders)
- Floating PE headers (`MZ` + valid `PE\0\0`) inside unbacked memory
- Inline hooks / `.text` code divergence compared against on-disk PE sections
- Optional clean PE dump reconstruction to a user-specified output directory.

Strictly read-only against the target process (PROCESS_QUERY_INFORMATION | PROCESS_VM_READ).
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import hashlib
import json
import math
import os
import struct
import sys
from pathlib import Path

SCHEMA = 'ig5.pe-sieve.v1'

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
MEM_IMAGE = 0x1000000

PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01
EXEC_PROTS = (PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY)


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 3)


def _has_valid_pe_header(buf: bytes, off: int = 0) -> dict | None:
    if off + 0x40 > len(buf) or buf[off:off + 2] != b'MZ':
        return None
    lfanew = struct.unpack_from('<I', buf, off + 0x3C)[0]
    if lfanew < 0x40 or lfanew > 0x1000 or off + lfanew + 26 > len(buf):
        return None
    if buf[off + lfanew:off + lfanew + 4] != b'PE\x00\x00':
        return None
    machine, sections = struct.unpack_from('<HH', buf, off + lfanew + 4)
    magic = struct.unpack_from('<H', buf, off + lfanew + 24)[0]
    if magic not in (0x10B, 0x20B):
        return None
    return {
        'offset': off,
        'bits': 64 if magic == 0x20B else 32,
        'machine': hex(machine),
        'sections': sections,
    }


def _extract_pe_text_section(path: str) -> tuple[int, bytes] | None:
    try:
        with open(path, 'rb') as fh:
            raw = fh.read(2 * 1024 * 1024)
    except OSError:
        return None
    if len(raw) < 0x100 or raw[:2] != b'MZ':
        return None
    lfanew = struct.unpack_from('<I', raw, 0x3C)[0]
    if lfanew + 24 > len(raw) or raw[lfanew:lfanew + 4] != b'PE\x00\x00':
        return None
    num_sec = struct.unpack_from('<H', raw, lfanew + 6)[0]
    opt_size = struct.unpack_from('<H', raw, lfanew + 20)[0]
    sec_off = lfanew + 24 + opt_size
    for i in range(min(num_sec, 64)):
        so = sec_off + i * 40
        if so + 40 > len(raw):
            break
        name = raw[so:so + 8].rstrip(b'\x00').decode('latin1', 'replace')
        vsize, vrva, rsize, rptr = struct.unpack_from('<IIII', raw, so + 8)
        chars = struct.unpack_from('<I', raw, so + 36)[0]
        if (name == '.text' or (chars & 0x20000000)) and rsize > 0 and rptr < len(raw):
            return vrva, raw[rptr:min(rptr + min(rsize, vsize or rsize, 16384), len(raw))]
    return None


def _detect_inline_hooks(mem_code: bytes, disk_code: bytes, base_va: int) -> list[dict]:
    n = min(len(mem_code), len(disk_code))
    if n < 16:
        return []
    hooks = []
    i = 0
    while i < n and len(hooks) < 32:
        if mem_code[i] != disk_code[i]:
            # Distinguish classic trampoline hooks (E9 rel32, FF 25 jmp [rip+...], 48 B8 ... FF E0)
            b0 = mem_code[i]
            b1 = mem_code[i + 1] if i + 1 < n else 0
            kind = None
            if b0 == 0xE9:
                kind = 'jmp_rel32_trampoline'
            elif b0 == 0xFF and b1 == 0x25:
                kind = 'jmp_indirect_trampoline'
            elif b0 == 0x68 and i + 5 < n and mem_code[i + 5] == 0xC3:
                kind = 'push_ret_trampoline'
            elif b0 == 0x48 and b1 == 0xB8 and i + 11 < n and mem_code[i + 10:i + 12] == b'\xFF\xE0':
                kind = 'mov_rax_jmp_rax_trampoline'
            if kind:
                hooks.append({
                    'va': hex(base_va + i),
                    'offset': i,
                    'kind': kind,
                    'memHex': mem_code[i:i + 12].hex(),
                    'diskHex': disk_code[i:i + 12].hex(),
                })
                i += 12
                continue
        i += 1
    return hooks


def scan_offline_buffer(buf: bytes, base_va: int = 0) -> dict:
    pe_hits = []
    pos = 0
    while len(pe_hits) < 16:
        idx = buf.find(b'MZ', pos)
        if idx < 0:
            break
        info = _has_valid_pe_header(buf, idx)
        if info:
            info['va'] = hex(base_va + idx)
            pe_hits.append(info)
        pos = idx + 2
    return {
        'ok': True,
        'schema': SCHEMA,
        'mode': 'offline_buffer',
        'size': len(buf),
        'entropy': _shannon_entropy(buf),
        'implantedPEs': pe_hits,
    }


def scan_live_windows_process(pid: int, dump_dir: str | None = None, max_regions: int = 4096) -> dict:
    if sys.platform != 'win32':
        return {'ok': False, 'schema': SCHEMA, 'error': 'Live PE-sieve Windows scan requires Windows host'}

    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    psapi = ctypes.WinDLL('psapi', use_last_error=True)

    is64_py = ctypes.sizeof(ctypes.c_void_p) == 8

    class MBI64(ctypes.Structure):
        _fields_ = [
            ('BaseAddress', ctypes.c_uint64),
            ('AllocationBase', ctypes.c_uint64),
            ('AllocationProtect', wt.DWORD),
            ('__alignment1', wt.DWORD),
            ('RegionSize', ctypes.c_uint64),
            ('State', wt.DWORD),
            ('Protect', wt.DWORD),
            ('Type', wt.DWORD),
            ('__alignment2', wt.DWORD),
        ]

    class MBI32(ctypes.Structure):
        _fields_ = [
            ('BaseAddress', wt.DWORD),
            ('AllocationBase', wt.DWORD),
            ('AllocationProtect', wt.DWORD),
            ('RegionSize', wt.DWORD),
            ('State', wt.DWORD),
            ('Protect', wt.DWORD),
            ('Type', wt.DWORD),
        ]

    MBI = MBI64 if is64_py else MBI32
    kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    kernel32.OpenProcess.restype = wt.HANDLE
    kernel32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
    kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    kernel32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    kernel32.ReadProcessMemory.restype = wt.BOOL
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    kernel32.CloseHandle.restype = wt.BOOL

    psapi.EnumProcessModulesEx.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), wt.DWORD]
    psapi.EnumProcessModulesEx.restype = wt.BOOL
    psapi.GetModuleFileNameExW.argtypes = [wt.HANDLE, wt.HMODULE, wt.LPWSTR, wt.DWORD]
    psapi.GetModuleFileNameExW.restype = wt.DWORD

    hproc = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, int(pid))
    if not hproc:
        err = ctypes.get_last_error()
        return {'ok': False, 'schema': SCHEMA, 'pid': pid, 'error': f'OpenProcess(pid={pid}) failed with WinError {err}'}

    def read_mem(addr: int, size: int) -> bytes:
        buf = (ctypes.c_ubyte * size)()
        read_n = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(hproc, ctypes.c_void_p(addr), buf, size, ctypes.byref(read_n))
        if not ok or read_n.value == 0:
            return b''
        return bytes(buf[:read_n.value])

    try:
        # 1. Enumerate loaded modules
        mod_arr = (wt.HMODULE * 512)()
        needed = wt.DWORD(0)
        modules = []
        hooked_modules = []
        if psapi.EnumProcessModulesEx(hproc, mod_arr, ctypes.sizeof(mod_arr), ctypes.byref(needed), 0x03):
            count = min(needed.value // ctypes.sizeof(wt.HMODULE), 512)
            for i in range(count):
                base = int(mod_arr[i] or 0)
                if not base:
                    continue
                name_buf = ctypes.create_unicode_buffer(512)
                psapi.GetModuleFileNameExW(hproc, mod_arr[i], name_buf, 512)
                mpath = name_buf.value
                m_entry = {'base': hex(base), 'name': os.path.basename(mpath), 'path': mpath}
                modules.append(m_entry)

                # Compare `.text` against disk (first 25 modules to keep scan crisp)
                if i < 25 and mpath and os.path.isfile(mpath):
                    disk_text = _extract_pe_text_section(mpath)
                    if disk_text:
                        text_rva, disk_bytes = disk_text
                        mem_bytes = read_mem(base + text_rva, len(disk_bytes))
                        if len(mem_bytes) >= 64:
                            hooks = _detect_inline_hooks(mem_bytes, disk_bytes, base + text_rva)
                            if hooks:
                                hooked_modules.append({
                                    'module': os.path.basename(mpath),
                                    'base': hex(base),
                                    'textVa': hex(base + text_rva),
                                    'hooks': hooks,
                                })

        # 2. Walk virtual address space
        addr = 0
        mbi = MBI()
        scanned_regions = 0
        unbacked_exec = []
        rwx_regions = []
        implanted_pes = []
        dumped_files = []
        max_addr = (1 << 47) if is64_py else 0x7FFF0000

        while addr < max_addr and scanned_regions < max_regions:
            res = kernel32.VirtualQueryEx(hproc, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi))
            if res == 0:
                break
            scanned_regions += 1
            base = int(mbi.BaseAddress)
            rsize = int(mbi.RegionSize)
            if rsize == 0:
                break
            prot = int(mbi.Protect) & 0xFF
            is_readable = not (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))
            is_exec = prot in EXEC_PROTS
            is_rwx = prot == PAGE_EXECUTE_READWRITE

            if mbi.State == MEM_COMMIT and is_readable and is_exec:
                if is_rwx and len(rwx_regions) < 64:
                    rwx_regions.append({'base': hex(base), 'size': rsize, 'type': hex(mbi.Type), 'protect': hex(mbi.Protect)})
                if mbi.Type in (MEM_PRIVATE, MEM_MAPPED) and len(unbacked_exec) < 64:
                    sample = read_mem(base, min(rsize, 65536))
                    ent = _shannon_entropy(sample)
                    pe_info = _has_valid_pe_header(sample, 0)
                    rec = {
                        'base': hex(base),
                        'size': rsize,
                        'type': 'MEM_PRIVATE' if mbi.Type == MEM_PRIVATE else 'MEM_MAPPED',
                        'protect': hex(mbi.Protect),
                        'entropy': ent,
                        'hasPeHeader': pe_info is not None,
                        'previewHex': sample[:32].hex(),
                    }
                    unbacked_exec.append(rec)
                    if pe_info:
                        implanted = {'base': hex(base), 'size': rsize, **pe_info}
                        implanted_pes.append(implanted)
                        if dump_dir and len(dumped_files) < 8:
                            os.makedirs(dump_dir, exist_ok=True)
                            dump_bytes = read_mem(base, min(rsize, 4 * 1024 * 1024))
                            out_path = os.path.join(dump_dir, f'implanted_{pid}_{base:x}.bin')
                            with open(out_path, 'wb') as out_fh:
                                out_fh.write(dump_bytes)
                            dumped_files.append({'path': out_path, 'base': hex(base), 'size': len(dump_bytes), 'sha256': hashlib.sha256(dump_bytes).hexdigest()})

            next_addr = base + rsize
            if next_addr <= addr:
                break
            addr = next_addr

        return {
            'ok': True,
            'schema': SCHEMA,
            'mode': 'live_windows_process',
            'pid': int(pid),
            'regionsScanned': scanned_regions,
            'modulesCount': len(modules),
            'modulesSample': modules[:20],
            'unbackedExecRegions': unbacked_exec,
            'rwxRegions': rwx_regions,
            'implantedPEs': implanted_pes,
            'hookedModules': hooked_modules,
            'dumpedFiles': dumped_files,
            'summary': {
                'suspiciousCount': len(implanted_pes) + len(hooked_modules) + len(unbacked_exec),
                'implantedPECount': len(implanted_pes),
                'hookedModuleCount': len(hooked_modules),
                'unbackedExecCount': len(unbacked_exec),
                'rwxCount': len(rwx_regions),
            },
        }
    finally:
        kernel32.CloseHandle(hproc)


def main():
    raw_in = sys.stdin.read()
    req = json.loads(raw_in) if raw_in.strip() else {}
    try:
        if req.get('raw_hex'):
            res = scan_offline_buffer(bytes.fromhex(req['raw_hex']), int(req.get('base_va') or 0))
        else:
            pid = int(req.get('pid') or os.getpid())
            res = scan_live_windows_process(pid, dump_dir=req.get('dump_dir'), max_regions=int(req.get('max_regions') or 4096))
    except Exception as exc:
        res = {'ok': False, 'schema': SCHEMA, 'error': str(exc)}
    sys.stdout.write(json.dumps(res, ensure_ascii=False))


if __name__ == '__main__':
    main()
