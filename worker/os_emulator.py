#!/usr/bin/env python3
"""IG5 OS-Level Sandbox Emulator (Speakeasy / Qiling class, powered by bundled Unicorn 2.1.4).

Emulates:
- Windows PE32 / PE32+ binaries and raw x86/x64 shellcode with synthetic TEB, PEB,
  PEB_LDR_DATA (InLoadOrder/InMemoryOrder/InInitializationOrder lists), synthetic
  DLL PE headers + real Export Address Tables (so PEB-walking shellcode resolves
  API addresses naturally!), IAT thunk resolution, and 45+ Win32 API behavioral
  stubs (memory, dynamic loading, virtual FS, virtual registry, network, crypto,
  anti-debug bypass).
- Linux ELF64 (x86-64 and ARM64) user-mode binaries with real SYSCALL / SVC #0
  emulation (read, write -> stdout/stderr capture, open/openat, close, fstat,
  mmap, mprotect, brk, uname, getpid, exit/exit_group).

Never executes native target code on the host OS.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import struct
import sys
import time
from pathlib import Path

WORKER_DIR = Path(__file__).resolve().parent
VENDOR_DIR = WORKER_DIR / 'vendor'
for p in (str(WORKER_DIR), str(VENDOR_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import unicorn as uc  # noqa: E402
from unicorn import x86_const, arm64_const  # noqa: E402

SCHEMA = 'ig5.os-emulate.v1'
PAGE_SIZE = 0x1000


def _align_up(v: int, a: int = PAGE_SIZE) -> int:
    return (v + a - 1) & ~(a - 1)


def _align_down(v: int, a: int = PAGE_SIZE) -> int:
    return v & ~(a - 1)


def probe_external_emulators() -> dict:
    return {
        'unicorn': getattr(uc, '__version__', 'installed'),
        'speakeasy': importlib.util.find_spec('speakeasy') is not None,
        'qiling': importlib.util.find_spec('qiling') is not None,
    }


def _read_cstr(mu: uc.Uc, addr: int, max_len: int = 512) -> str:
    if not addr:
        return ''
    try:
        raw = bytes(mu.mem_read(addr, max_len))
    except Exception:
        try:
            out = bytearray()
            for i in range(max_len):
                b = bytes(mu.mem_read(addr + i, 1))
                if b == b'\x00':
                    break
                out.extend(b)
            return out.decode('utf-8', 'replace')
        except Exception:
            return ''
    nul = raw.find(b'\x00')
    if nul >= 0:
        raw = raw[:nul]
    return raw.decode('utf-8', 'replace')


def _read_wstr(mu: uc.Uc, addr: int, max_chars: int = 256) -> str:
    if not addr:
        return ''
    try:
        raw = bytes(mu.mem_read(addr, max_chars * 2))
    except Exception:
        out = bytearray()
        for i in range(max_chars):
            try:
                pair = bytes(mu.mem_read(addr + i * 2, 2))
            except Exception:
                break
            if pair == b'\x00\x00':
                break
            out.extend(pair)
        return out.decode('utf-16le', 'replace')
    for i in range(0, len(raw) - 1, 2):
        if raw[i] == 0 and raw[i + 1] == 0:
            raw = raw[:i]
            break
    return raw.decode('utf-16le', 'replace')


# ---- Synthetic DLLs + Export Tables for PEB walking & IAT resolution ---------------------------------------------------

SYNTHETIC_DLLS = [
    ('kernel32.dll', [
        'LoadLibraryA', 'LoadLibraryW', 'LoadLibraryExA', 'LoadLibraryExW',
        'GetModuleHandleA', 'GetModuleHandleW', 'GetProcAddress',
        'VirtualAlloc', 'VirtualAllocEx', 'VirtualProtect', 'VirtualFree',
        'HeapCreate', 'HeapAlloc', 'HeapFree', 'GetProcessHeap',
        'LocalAlloc', 'GlobalAlloc', 'CreateFileA', 'CreateFileW',
        'WriteFile', 'ReadFile', 'CloseHandle', 'DeleteFileA', 'DeleteFileW',
        'GetTempPathA', 'GetTempPathW', 'GetModuleFileNameA', 'GetModuleFileNameW',
        'IsDebuggerPresent', 'CheckRemoteDebuggerPresent',
        'GetCurrentProcess', 'GetCurrentProcessId', 'GetCurrentThreadId',
        'GetTickCount', 'GetTickCount64', 'Sleep', 'ExitProcess', 'TerminateProcess',
        'CreateProcessA', 'CreateProcessW', 'WinExec', 'CreateThread',
        'CreateRemoteThread', 'WriteProcessMemory', 'OpenProcess',
        'OutputDebugStringA', 'OutputDebugStringW', 'lstrlenA', 'lstrcpyA',
        'GetLastError', 'SetLastError', 'GetCommandLineA', 'GetCommandLineW',
        'GetStdHandle', 'GetEnvironmentVariableA',
    ]),
    ('ntdll.dll', [
        'NtAllocateVirtualMemory', 'NtProtectVirtualMemory', 'NtWriteVirtualMemory',
        'NtQueryInformationProcess', 'NtDelayExecution', 'RtlAllocateHeap',
        'RtlMoveMemory', 'RtlZeroMemory', 'LdrLoadDll', 'LdrGetProcedureAddress',
    ]),
    ('user32.dll', [
        'MessageBoxA', 'MessageBoxW', 'FindWindowA', 'GetForegroundWindow',
        'ShowWindow', 'wsprintfA',
    ]),
    ('advapi32.dll', [
        'RegOpenKeyExA', 'RegOpenKeyExW', 'RegCreateKeyExA', 'RegCreateKeyExW',
        'RegSetValueExA', 'RegSetValueExW', 'RegQueryValueExA', 'RegQueryValueExW',
        'RegCloseKey', 'CryptAcquireContextA', 'CryptAcquireContextW',
        'CryptCreateHash', 'CryptHashData', 'CryptDeriveKey', 'CryptEncrypt',
        'CryptDecrypt', 'CryptReleaseContext', 'OpenSCManagerA', 'CreateServiceA',
    ]),
    ('ws2_32.dll', [
        'WSAStartup', 'WSASocketA', 'socket', 'connect', 'send', 'recv',
        'closesocket', 'inet_addr', 'htons', 'gethostbyname', 'WSACleanup',
    ]),
    ('wininet.dll', [
        'InternetOpenA', 'InternetOpenW', 'InternetConnectA', 'InternetConnectW',
        'InternetOpenUrlA', 'InternetOpenUrlW', 'HttpOpenRequestA', 'HttpSendRequestA',
        'InternetReadFile', 'InternetCloseHandle',
    ]),
    ('urlmon.dll', ['URLDownloadToFileA', 'URLDownloadToFileW']),
    ('bcrypt.dll', ['BCryptOpenAlgorithmProvider', 'BCryptEncrypt', 'BCryptDecrypt', 'BCryptGenRandom']),
    ('msvcrt.dll', ['malloc', 'calloc', 'free', 'memcpy', 'memset', 'strlen', 'strcmp', 'printf', 'puts', 'exit']),
    ('shell32.dll', ['ShellExecuteA', 'ShellExecuteW']),
]


def _build_synthetic_dll_image(bits: int, dll_name: str, exports: list[str], stub_rva_base: int) -> tuple[bytes, dict[str, int]]:
    """Build a minimal valid PE32/PE32+ image with a genuine Export Directory and RET stubs."""
    is64 = bits == 64
    dos_hdr = bytearray(0x80)
    dos_hdr[0:2] = b'MZ'
    struct.pack_into('<I', dos_hdr, 0x3C, 0x80)

    opt_size = 0xF0 if is64 else 0xE0
    export_rva = 0x200
    # Layout inside single 0x4000 image:
    # 0x000..0x1FF: DOS + NT headers
    # 0x200..0x1FFF: Export Directory + Eat + NamePtrs + Ordinals + Names
    # 0x2000..0x3FFF: Stubs (16 bytes per export: NOP + RET)
    names_sorted = sorted(exports, key=lambda s: s.encode('ascii'))
    n = len(names_sorted)
    eat_rva = export_rva + 40
    npt_rva = eat_rva + n * 4
    ord_rva = npt_rva + n * 4
    str_cursor = ord_rva + n * 2
    dll_name_rva = str_cursor
    dll_name_bytes = dll_name.encode('ascii') + b'\x00'
    str_cursor += len(dll_name_bytes)

    func_rvas = []
    name_rvas = []
    str_blob = bytearray(dll_name_bytes)
    export_rva_map = {}
    for idx, fn in enumerate(names_sorted):
        fn_rva = stub_rva_base + idx * 16
        func_rvas.append(fn_rva)
        export_rva_map[fn] = fn_rva
        name_rvas.append(str_cursor)
        fb = fn.encode('ascii') + b'\x00'
        str_blob.extend(fb)
        str_cursor += len(fb)

    img_size = _align_up(max(0x4000, stub_rva_base + n * 16 + 0x100))
    img = bytearray(img_size)
    img[0:0x80] = dos_hdr

    # PE signature + COFF header
    off = 0x80
    img[off:off + 4] = b'PE\x00\x00'
    machine = 0x8664 if is64 else 0x14C
    struct.pack_into('<HHIIIHH', img, off + 4, machine, 1, 0, 0, 0, opt_size, 0x2102)
    opt_off = off + 24
    if is64:
        struct.pack_into('<H', img, opt_off, 0x20B)
        struct.pack_into('<I', img, opt_off + 56, img_size)
        struct.pack_into('<I', img, opt_off + 60, 0x200)
        struct.pack_into('<I', img, opt_off + 108, 16)
        # DataDirectory[0] = Export Table at opt_off + 112
        struct.pack_into('<II', img, opt_off + 112, export_rva, str_cursor - export_rva)
    else:
        struct.pack_into('<H', img, opt_off, 0x10B)
        struct.pack_into('<I', img, opt_off + 56, img_size)
        struct.pack_into('<I', img, opt_off + 60, 0x200)
        struct.pack_into('<I', img, opt_off + 92, 16)
        # DataDirectory[0] = Export Table at opt_off + 96
        struct.pack_into('<II', img, opt_off + 96, export_rva, str_cursor - export_rva)

    # IMAGE_EXPORT_DIRECTORY (40 bytes)
    struct.pack_into(
        '<IIHHIIIIIII', img, export_rva,
        0, 0, 0, 0, dll_name_rva, 1, n, n, eat_rva, npt_rva, ord_rva,
    )
    for i, fr in enumerate(func_rvas):
        struct.pack_into('<I', img, eat_rva + i * 4, fr)
    for i, nr in enumerate(name_rvas):
        struct.pack_into('<I', img, npt_rva + i * 4, nr)
    for i in range(n):
        struct.pack_into('<H', img, ord_rva + i * 2, i)
    img[dll_name_rva:dll_name_rva + len(str_blob)] = str_blob

    # Stubs: 0x90 (NOP), 0xC3 (RET)
    for idx in range(n):
        s_off = stub_rva_base + idx * 16
        img[s_off] = 0x90
        img[s_off + 1] = 0xC3
    return bytes(img), export_rva_map


class WindowsOSEmulator:
    def __init__(self, bits: int = 64):
        self.bits = bits
        self.is64 = bits == 64
        self.ptr_size = 8 if self.is64 else 4
        self.mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64 if self.is64 else uc.UC_MODE_32)
        self.api_stubs: dict[int, tuple[str, str]] = {}
        self.dll_bases: dict[str, int] = {}
        self.dll_exports: dict[str, dict[str, int]] = {}
        self.api_log: list[dict] = []
        self.virtual_files: dict[str, bytearray] = {}
        self.handles: dict[int, dict] = {}
        self.next_handle = 0x400
        self.virtual_registry: dict[str, dict] = {}
        self.allocated_regions: list[dict] = []
        self.dropped_buffers: list[dict] = []
        self.stdout_buf = bytearray()
        self.heap_cursor = 0x00000000_20000000 if self.is64 else 0x20000000
        self.exit_requested = False
        self.exit_code = 0
        self.last_error = 0
        self.insn_count = 0
        self.stop_reason = 'completed'
        self.stack_base = 0x00000000_00F00000 if self.is64 else 0x00F00000
        self.stack_size = 0x100000
        self.sentinel_ret = 0x00000000_7FFFFFF0 if self.is64 else 0x7FFFF000
        self._mapped_ranges: list[tuple[int, int]] = []

    def _map_safe(self, addr: int, size: int, perms: int = uc.UC_PROT_ALL):
        start = _align_down(addr)
        end = _align_up(addr + max(size, 1))
        # Map page-by-page only unmapped pages to avoid overlap errors
        p = start
        while p < end:
            if not any(s <= p < e for s, e in self._mapped_ranges):
                self.mu.mem_map(p, PAGE_SIZE, perms)
                self._mapped_ranges.append((p, p + PAGE_SIZE))
            p += PAGE_SIZE

    def _alloc_region(self, size: int, label: str = 'heap', preferred: int = 0) -> int:
        sz = _align_up(max(size, PAGE_SIZE))
        base = _align_down(preferred) if preferred and preferred >= 0x10000 else self.heap_cursor
        while any(not (base + sz <= s or base >= e) for s, e in self._mapped_ranges):
            base += PAGE_SIZE
        self._map_safe(base, sz, uc.UC_PROT_ALL)
        if base >= self.heap_cursor:
            self.heap_cursor = base + sz + PAGE_SIZE
        self.allocated_regions.append({'base': hex(base), 'size': sz, 'label': label})
        return base

    def _write_ptr(self, addr: int, val: int):
        fmt = '<Q' if self.is64 else '<I'
        self.mu.mem_write(addr, struct.pack(fmt, val & ((1 << self.bits) - 1)))

    def _read_ptr(self, addr: int) -> int:
        fmt = '<Q' if self.is64 else '<I'
        return struct.unpack(fmt, bytes(self.mu.mem_read(addr, self.ptr_size)))[0]

    def _get_arg(self, idx: int) -> int:
        if self.is64:
            regs = [x86_const.UC_X86_REG_RCX, x86_const.UC_X86_REG_RDX, x86_const.UC_X86_REG_R8, x86_const.UC_X86_REG_R9]
            if idx < 4:
                return self.mu.reg_read(regs[idx])
            rsp = self.mu.reg_read(x86_const.UC_X86_REG_RSP)
            return self._read_ptr(rsp + 8 + idx * 8)
        esp = self.mu.reg_read(x86_const.UC_X86_REG_ESP)
        return self._read_ptr(esp + 4 + idx * 4)

    def _set_ret(self, val: int):
        if self.is64:
            self.mu.reg_write(x86_const.UC_X86_REG_RAX, val & 0xFFFFFFFFFFFFFFFF)
        else:
            self.mu.reg_write(x86_const.UC_X86_REG_EAX, val & 0xFFFFFFFF)

    def _setup_environment(self, image_base: int, image_name: str):
        # Stack + sentinel return page
        self._map_safe(self.stack_base, self.stack_size, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        self._map_safe(_align_down(self.sentinel_ret), PAGE_SIZE, uc.UC_PROT_ALL)
        self.mu.mem_write(self.sentinel_ret, b'\x90\x90\x90\x90')

        # Map synthetic DLLs starting at 0x70000000 (x86) or 0x7FFE00000000 -> keep 32-bit friendly 0x71000000
        dll_cursor = 0x71000000
        ldr_modules = [(image_name, image_base, 0x10000)]
        for dll_name, exports in SYNTHETIC_DLLS:
            img_bytes, rva_map = _build_synthetic_dll_image(self.bits, dll_name, exports, 0x2000)
            base = dll_cursor
            self._map_safe(base, len(img_bytes), uc.UC_PROT_ALL)
            self.mu.mem_write(base, img_bytes)
            self.dll_bases[dll_name.lower()] = base
            exp_va_map = {}
            for fn, rva in rva_map.items():
                va = base + rva
                self.api_stubs[va] = (dll_name, fn)
                exp_va_map[fn.lower()] = va
                exp_va_map[fn] = va
            self.dll_exports[dll_name.lower()] = exp_va_map
            ldr_modules.append((dll_name, base, len(img_bytes)))
            dll_cursor += _align_up(len(img_bytes) + 0x10000)

        # Build TEB / PEB / PEB_LDR_DATA / LDR_DATA_TABLE_ENTRY
        sys_base = 0x70000000
        self._map_safe(sys_base, 0x20000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        teb_addr = sys_base + 0x1000
        peb_addr = sys_base + 0x3000
        ldr_addr = sys_base + 0x4000
        entries_base = sys_base + 0x5000
        str_cursor = sys_base + 0xA000

        # TEB fields
        if self.is64:
            self._write_ptr(teb_addr + 0x08, self.stack_base + self.stack_size)
            self._write_ptr(teb_addr + 0x10, self.stack_base)
            self._write_ptr(teb_addr + 0x30, teb_addr)      # NtTIB.Self
            self._write_ptr(teb_addr + 0x60, peb_addr)      # ProcessEnvironmentBlock
            self._write_ptr(peb_addr + 0x10, image_base)    # ImageBaseAddress
            self._write_ptr(peb_addr + 0x18, ldr_addr)      # PEB.Ldr
            self._write_ptr(peb_addr + 0x30, 0x10000000)    # ProcessHeap
            self.mu.mem_write(peb_addr + 0x02, b'\x00')     # BeingDebugged = 0
            # PEB_LDR_DATA LIST_ENTRY heads at +0x10 (InLoadOrder), +0x20 (InMemoryOrder), +0x30 (InInitOrder)
            load_head = ldr_addr + 0x10
            mem_head = ldr_addr + 0x20
            init_head = ldr_addr + 0x30
            entry_stride = 0xC0
            off_inload, off_inmem, off_ininit = 0x00, 0x10, 0x20
            off_dllbase, off_entry, off_sizeofimg = 0x30, 0x38, 0x40
            off_fullname, off_basename = 0x48, 0x58
        else:
            self._write_ptr(teb_addr + 0x04, self.stack_base + self.stack_size)
            self._write_ptr(teb_addr + 0x08, self.stack_base)
            self._write_ptr(teb_addr + 0x18, teb_addr)      # NtTIB.Self
            self._write_ptr(teb_addr + 0x30, peb_addr)      # ProcessEnvironmentBlock
            self._write_ptr(peb_addr + 0x08, image_base)
            self._write_ptr(peb_addr + 0x0C, ldr_addr)
            self._write_ptr(peb_addr + 0x18, 0x10000000)
            self.mu.mem_write(peb_addr + 0x02, b'\x00')
            load_head = ldr_addr + 0x0C
            mem_head = ldr_addr + 0x14
            init_head = ldr_addr + 0x1C
            entry_stride = 0x80
            off_inload, off_inmem, off_ininit = 0x00, 0x08, 0x10
            off_dllbase, off_entry, off_sizeofimg = 0x18, 0x1C, 0x20
            off_fullname, off_basename = 0x24, 0x2C

        entry_addrs = [entries_base + i * entry_stride for i in range(len(ldr_modules))]
        for i, (mname, mbase, msize) in enumerate(ldr_modules):
            ea = entry_addrs[i]
            full_str = f'C:\\Windows\\System32\\{mname}'
            full_u16 = full_str.encode('utf-16le') + b'\x00\x00'
            base_u16 = mname.encode('utf-16le') + b'\x00\x00'
            full_ptr = str_cursor
            self.mu.mem_write(full_ptr, full_u16)
            str_cursor += _align_up(len(full_u16), 8)
            base_ptr = str_cursor
            self.mu.mem_write(base_ptr, base_u16)
            str_cursor += _align_up(len(base_u16), 8)

            self._write_ptr(ea + off_dllbase, mbase)
            self._write_ptr(ea + off_entry, mbase)
            struct.pack_into('<I', bytearray(4), 0, msize)
            self.mu.mem_write(ea + off_sizeofimg, struct.pack('<I', msize))
            # UNICODE_STRING: Length(u16), MaxLength(u16), [pad4 on x64], Buffer(ptr)
            for u_off, u_bytes, u_ptr in ((off_fullname, full_u16, full_ptr), (off_basename, base_u16, base_ptr)):
                self.mu.mem_write(ea + u_off, struct.pack('<HH', len(u_bytes) - 2, len(u_bytes)))
                self._write_ptr(ea + u_off + (8 if self.is64 else 4), u_ptr)

        def _link_list(head_addr: int, field_off: int):
            nodes = [head_addr] + [ea + field_off for ea in entry_addrs]
            for idx, node in enumerate(nodes):
                nxt = nodes[(idx + 1) % len(nodes)]
                prv = nodes[(idx - 1) % len(nodes)]
                self._write_ptr(node, nxt)
                self._write_ptr(node + self.ptr_size, prv)

        _link_list(load_head, off_inload)
        _link_list(mem_head, off_inmem)
        _link_list(init_head, off_ininit)

        # Set GS_BASE (x64) or FS_BASE (x86) to TEB
        if self.is64:
            self.mu.reg_write(x86_const.UC_X86_REG_GS_BASE, teb_addr)
        else:
            self.mu.reg_write(x86_const.UC_X86_REG_FS_BASE, teb_addr)

    def _resolve_export(self, mod_base: int, proc_name: str) -> int:
        for dname, base in self.dll_bases.items():
            if base == mod_base or mod_base == 0:
                ex = self.dll_exports[dname].get(proc_name) or self.dll_exports[dname].get(proc_name.lower())
                if ex:
                    return ex
        # Dynamically mint a stub for unknown APIs so emulation continues cleanly!
        for dname, base in self.dll_bases.items():
            if base == mod_base:
                new_va = base + 0x3F00 + (len(self.api_stubs) % 16) * 8
                self._map_safe(_align_down(new_va), PAGE_SIZE, uc.UC_PROT_ALL)
                self.mu.mem_write(new_va, b'\x90\xC3')
                self.api_stubs[new_va] = (dname, proc_name)
                self.dll_exports[dname][proc_name.lower()] = new_va
                return new_va
        return 0

    def _handle_api(self, dll: str, fn: str, caller_ret: int):
        a0, a1, a2, a3 = self._get_arg(0), self._get_arg(1), self._get_arg(2), self._get_arg(3)
        entry = {'dll': dll, 'api': fn, 'caller': hex(caller_ret), 'args': {}, 'retval': '0x0'}
        ret = 0

        if fn in ('LoadLibraryA', 'LoadLibraryExA', 'GetModuleHandleA'):
            name = _read_cstr(self.mu, a0)
            entry['args'] = {'name': name}
            key = name.lower()
            if key and not key.endswith('.dll'):
                key += '.dll'
            if not key:
                ret = 0x140000000 if self.is64 else 0x400000
            else:
                ret = self.dll_bases.get(key) or self.dll_bases.get('kernel32.dll', 0x71000000)
        elif fn in ('LoadLibraryW', 'LoadLibraryExW', 'GetModuleHandleW'):
            name = _read_wstr(self.mu, a0)
            entry['args'] = {'name': name}
            key = name.lower()
            if key and not key.endswith('.dll'):
                key += '.dll'
            ret = self.dll_bases.get(key) or self.dll_bases.get('kernel32.dll', 0x71000000)
        elif fn == 'GetProcAddress':
            proc = _read_cstr(self.mu, a1) if a1 > 0xFFFF else f'ord_{a1}'
            entry['args'] = {'hModule': hex(a0), 'procName': proc}
            ret = self._resolve_export(a0, proc)
        elif fn in ('VirtualAlloc', 'LocalAlloc', 'GlobalAlloc'):
            sz = a1 if fn == 'VirtualAlloc' else a1
            pref = a0 if fn == 'VirtualAlloc' else 0
            ret = self._alloc_region(max(sz, 0x1000), label=fn, preferred=pref)
            entry['args'] = {'address': hex(a0), 'size': sz}
        elif fn in ('VirtualAllocEx',):
            ret = self._alloc_region(max(a2, 0x1000), label=fn, preferred=a1)
            entry['args'] = {'hProcess': hex(a0), 'size': a2}
        elif fn in ('HeapAlloc', 'RtlAllocateHeap', 'malloc', 'calloc'):
            sz = a2 if fn in ('HeapAlloc', 'RtlAllocateHeap') else (a0 * a1 if fn == 'calloc' else a0)
            ret = self._alloc_region(max(sz, 0x100), label=fn)
            entry['args'] = {'size': sz}
        elif fn in ('VirtualProtect', 'NtProtectVirtualMemory'):
            entry['args'] = {'addr': hex(a0), 'size': a1, 'newProtect': hex(a2)}
            if a3:
                try:
                    self.mu.mem_write(a3, struct.pack('<I', 0x04))
                except Exception:
                    pass
            ret = 1 if fn == 'VirtualProtect' else 0
        elif fn in ('VirtualFree', 'HeapFree', 'free', 'CloseHandle', 'RegCloseKey', 'InternetCloseHandle', 'closesocket'):
            entry['args'] = {'handle': hex(a0)}
            ret = 1
        elif fn == 'GetProcessHeap':
            ret = 0x10000000
        elif fn in ('CreateFileA', 'CreateFileW'):
            fname = _read_wstr(self.mu, a0) if fn.endswith('W') else _read_cstr(self.mu, a0)
            h = self.next_handle
            self.next_handle += 4
            self.handles[h] = {'kind': 'file', 'path': fname, 'pos': 0}
            self.virtual_files.setdefault(fname, bytearray())
            entry['args'] = {'path': fname, 'access': hex(a1)}
            ret = h
        elif fn == 'WriteFile':
            h_info = self.handles.get(a0)
            data = b''
            if a1 and a2 and a2 <= 1024 * 1024:
                try:
                    data = bytes(self.mu.mem_read(a1, a2))
                except Exception:
                    data = b''
            if h_info and h_info['kind'] == 'file':
                self.virtual_files.setdefault(h_info['path'], bytearray()).extend(data)
            else:
                self.stdout_buf.extend(data)
            if a3:
                try:
                    self.mu.mem_write(a3, struct.pack('<I', len(data)))
                except Exception:
                    pass
            entry['args'] = {'handle': hex(a0), 'bytes': len(data), 'preview': data[:64].decode('utf-8', 'replace')}
            ret = 1
        elif fn in ('RegOpenKeyExA', 'RegOpenKeyExW', 'RegCreateKeyExA', 'RegCreateKeyExW'):
            subkey = _read_wstr(self.mu, a1) if fn.endswith('W') else _read_cstr(self.mu, a1)
            h = self.next_handle
            self.next_handle += 4
            self.handles[h] = {'kind': 'reg', 'key': subkey}
            self.virtual_registry.setdefault(subkey, {})
            phk = self._get_arg(4 if 'Open' in fn else 7)
            if phk:
                try:
                    self._write_ptr(phk, h)
                except Exception:
                    pass
            entry['args'] = {'root': hex(a0), 'subkey': subkey}
            ret = 0
        elif fn in ('RegSetValueExA', 'RegSetValueExW'):
            vname = _read_wstr(self.mu, a1) if fn.endswith('W') else _read_cstr(self.mu, a1)
            dp, cb = self._get_arg(4), self._get_arg(5)
            val_bytes = b''
            if dp and cb and cb <= 65536:
                try:
                    val_bytes = bytes(self.mu.mem_read(dp, cb))
                except Exception:
                    pass
            reg_key = self.handles.get(a0, {}).get('key', hex(a0))
            self.virtual_registry.setdefault(reg_key, {})[vname] = val_bytes.decode('utf-8', 'replace')
            entry['args'] = {'key': reg_key, 'valueName': vname, 'size': cb}
            ret = 0
        elif fn in ('CreateProcessA', 'CreateProcessW', 'WinExec', 'ShellExecuteA', 'ShellExecuteW'):
            cmd = _read_wstr(self.mu, a1 if 'CreateProcess' in fn else a0) if fn.endswith('W') else _read_cstr(self.mu, a1 if 'CreateProcess' in fn else a0)
            entry['args'] = {'command': cmd}
            ret = 33 if fn == 'WinExec' else 1
        elif fn in ('InternetOpenA', 'InternetOpenW', 'InternetOpenUrlA', 'InternetOpenUrlW', 'URLDownloadToFileA', 'URLDownloadToFileW'):
            s1 = _read_wstr(self.mu, a1 if 'Url' in fn or 'Download' in fn else a0) if fn.endswith('W') else _read_cstr(self.mu, a1 if 'Url' in fn or 'Download' in fn else a0)
            entry['args'] = {'target': s1}
            ret = self.next_handle if 'Internet' in fn else 0
            self.next_handle += 4
        elif fn in ('MessageBoxA', 'MessageBoxW'):
            text = _read_wstr(self.mu, a1) if fn.endswith('W') else _read_cstr(self.mu, a1)
            caption = _read_wstr(self.mu, a2) if fn.endswith('W') else _read_cstr(self.mu, a2)
            entry['args'] = {'text': text, 'caption': caption}
            ret = 1
        elif fn in ('OutputDebugStringA', 'OutputDebugStringW', 'puts', 'printf'):
            text = _read_wstr(self.mu, a0) if fn.endswith('W') else _read_cstr(self.mu, a0)
            entry['args'] = {'text': text}
            self.stdout_buf.extend((text + ('\n' if fn == 'puts' else '')).encode('utf-8', 'replace'))
            ret = len(text)
        elif fn == 'IsDebuggerPresent':
            ret = 0
        elif fn == 'CheckRemoteDebuggerPresent':
            if a1:
                try:
                    self.mu.mem_write(a1, struct.pack('<I', 0))
                except Exception:
                    pass
            ret = 1
        elif fn in ('GetCurrentProcess',):
            ret = 0xFFFFFFFFFFFFFFFF if self.is64 else 0xFFFFFFFF
        elif fn in ('GetCurrentProcessId', 'GetCurrentThreadId'):
            ret = 0x1337
        elif fn in ('GetTickCount', 'GetTickCount64'):
            ret = 123456 + self.insn_count
        elif fn == 'Sleep':
            entry['args'] = {'ms': a0}
            ret = 0
        elif fn in ('ExitProcess', 'TerminateProcess', 'exit'):
            entry['args'] = {'exitCode': a0}
            self.exit_requested = True
            self.exit_code = a0 & 0xFFFFFFFF
            self.stop_reason = f'api:{fn}'
            ret = 0
        elif fn == 'lstrlenA' or fn == 'strlen':
            s = _read_cstr(self.mu, a0, 4096)
            entry['args'] = {'str': s[:128]}
            ret = len(s)
        elif fn == 'WriteProcessMemory':
            data = b''
            if a2 and a3 and a3 <= 1024 * 1024:
                try:
                    data = bytes(self.mu.mem_read(a2, a3))
                except Exception:
                    pass
            self.dropped_buffers.append({'api': fn, 'dest': hex(a1), 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
            entry['args'] = {'hProcess': hex(a0), 'base': hex(a1), 'size': a3}
            ret = 1
        elif fn in ('WSAStartup', 'WSACleanup', 'connect'):
            entry['args'] = {'a0': hex(a0), 'a1': hex(a1)}
            ret = 0
        elif fn in ('socket', 'WSASocketA'):
            ret = self.next_handle
            self.next_handle += 4
        elif fn in ('send',):
            data = b''
            if a1 and a2 and a2 <= 65536:
                try:
                    data = bytes(self.mu.mem_read(a1, a2))
                except Exception:
                    pass
            entry['args'] = {'sock': hex(a0), 'len': a2, 'preview': data[:64].decode('utf-8', 'replace')}
            ret = a2
        else:
            entry['args'] = {'a0': hex(a0), 'a1': hex(a1)}
            ret = 1

        entry['retval'] = hex(ret)
        if len(self.api_log) < 512:
            self.api_log.append(entry)
        self._set_ret(ret)
        if self.exit_requested:
            self.mu.emu_stop()

    def load_pe(self, raw: bytes) -> tuple[int, int]:
        lfanew = struct.unpack_from('<I', raw, 0x3C)[0]
        if raw[lfanew:lfanew + 4] != b'PE\x00\x00':
            raise ValueError('Not a valid PE file')
        num_sec = struct.unpack_from('<H', raw, lfanew + 6)[0]
        opt_size = struct.unpack_from('<H', raw, lfanew + 20)[0]
        opt_off = lfanew + 24
        magic = struct.unpack_from('<H', raw, opt_off)[0]
        is64 = magic == 0x20B
        entry_rva = struct.unpack_from('<I', raw, opt_off + 16)[0]
        image_base = struct.unpack_from('<Q', raw, opt_off + 24)[0] if is64 else struct.unpack_from('<I', raw, opt_off + 28)[0]
        size_of_image = struct.unpack_from('<I', raw, opt_off + 56)[0]
        size_of_headers = struct.unpack_from('<I', raw, opt_off + 60)[0]

        self._map_safe(image_base, _align_up(size_of_image), uc.UC_PROT_ALL)
        self.mu.mem_write(image_base, raw[:min(size_of_headers, len(raw))])
        sec_off = opt_off + opt_size
        for i in range(num_sec):
            so = sec_off + i * 40
            if so + 40 > len(raw):
                break
            vsize, vrva, rsize, rptr = struct.unpack_from('<IIII', raw, so + 8)
            if rsize > 0 and rptr < len(raw):
                chunk = raw[rptr:min(rptr + rsize, len(raw))]
                self._map_safe(image_base + vrva, max(vsize, len(chunk)), uc.UC_PROT_ALL)
                self.mu.mem_write(image_base + vrva, chunk)

        self._setup_environment(image_base, 'sample.exe')

        # Resolve PE Import Table directly into IAT slots!
        dd_off = opt_off + (112 if is64 else 96)
        imp_rva, imp_size = struct.unpack_from('<II', raw, dd_off + 8)
        if imp_rva and imp_size:
            desc_va = image_base + imp_rva
            for i in range(256):
                try:
                    desc = bytes(self.mu.mem_read(desc_va + i * 20, 20))
                except Exception:
                    break
                orig_first, _ts, _fwd, name_rva, first_thunk = struct.unpack('<IIIII', desc)
                if orig_first == 0 and name_rva == 0 and first_thunk == 0:
                    break
                dll_name = _read_cstr(self.mu, image_base + name_rva, 128).lower()
                mod_base = self.dll_bases.get(dll_name)
                if not mod_base:
                    mod_base = self.dll_bases['kernel32.dll']
                ilt_va = image_base + (orig_first or first_thunk)
                iat_va = image_base + first_thunk
                for j in range(1024):
                    try:
                        val = self._read_ptr(ilt_va + j * self.ptr_size)
                    except Exception:
                        break
                    if val == 0:
                        break
                    ord_flag = (1 << 63) if is64 else (1 << 31)
                    if val & ord_flag:
                        fn_name = f'ord_{val & 0xFFFF}'
                    else:
                        fn_name = _read_cstr(self.mu, image_base + (val & 0x7FFFFFFF) + 2, 128)
                    stub_va = self._resolve_export(mod_base, fn_name)
                    if stub_va:
                        self._write_ptr(iat_va + j * self.ptr_size, stub_va)

        return image_base, image_base + entry_rva

    def load_shellcode(self, raw: bytes, base: int = 0x10000000) -> tuple[int, int]:
        self._map_safe(base, _align_up(max(len(raw), PAGE_SIZE)), uc.UC_PROT_ALL)
        self.mu.mem_write(base, raw)
        self._setup_environment(base, 'shellcode.bin')
        return base, base

    def run(self, entry_va: int, max_instructions: int = 50000, timeout_ms: int = 5000) -> dict:
        sp = self.stack_base + self.stack_size - 0x2000
        self._write_ptr(sp, self.sentinel_ret)
        if self.is64:
            self.mu.reg_write(x86_const.UC_X86_REG_RSP, sp)
            self.mu.reg_write(x86_const.UC_X86_REG_RBP, sp + 0x100)
        else:
            self.mu.reg_write(x86_const.UC_X86_REG_ESP, sp)
            self.mu.reg_write(x86_const.UC_X86_REG_EBP, sp + 0x100)

        def on_code(mu, address, size, _ud):
            self.insn_count += 1
            if address == self.sentinel_ret:
                self.stop_reason = 'returned_to_sentinel'
                mu.emu_stop()
                return
            stub = self.api_stubs.get(address)
            if stub is not None:
                dll, fn = stub
                cur_sp = mu.reg_read(x86_const.UC_X86_REG_RSP if self.is64 else x86_const.UC_X86_REG_ESP)
                caller = self._read_ptr(cur_sp)
                self._handle_api(dll, fn, caller)

        self.mu.hook_add(uc.UC_HOOK_CODE, on_code)
        t0 = time.monotonic()
        try:
            self.mu.emu_start(entry_va, self.sentinel_ret, timeout=timeout_ms * 1000, count=max_instructions)
        except uc.UcError as err:
            if not self.exit_requested and self.stop_reason == 'completed':
                self.stop_reason = f'uc_error:{err}'
        elapsed_ms = int((time.monotonic() - t0) * 1000)

        if self.is64:
            final_regs = {
                'rax': hex(self.mu.reg_read(x86_const.UC_X86_REG_RAX)),
                'rbx': hex(self.mu.reg_read(x86_const.UC_X86_REG_RBX)),
                'rcx': hex(self.mu.reg_read(x86_const.UC_X86_REG_RCX)),
                'rdx': hex(self.mu.reg_read(x86_const.UC_X86_REG_RDX)),
                'rsp': hex(self.mu.reg_read(x86_const.UC_X86_REG_RSP)),
                'rip': hex(self.mu.reg_read(x86_const.UC_X86_REG_RIP)),
            }
        else:
            final_regs = {
                'eax': hex(self.mu.reg_read(x86_const.UC_X86_REG_EAX)),
                'ebx': hex(self.mu.reg_read(x86_const.UC_X86_REG_EBX)),
                'ecx': hex(self.mu.reg_read(x86_const.UC_X86_REG_ECX)),
                'edx': hex(self.mu.reg_read(x86_const.UC_X86_REG_EDX)),
                'esp': hex(self.mu.reg_read(x86_const.UC_X86_REG_ESP)),
                'eip': hex(self.mu.reg_read(x86_const.UC_X86_REG_EIP)),
            }

        return {
            'ok': True,
            'schema': SCHEMA,
            'os': 'windows',
            'arch': 'x86_64' if self.is64 else 'x86',
            'bits': self.bits,
            'entryEa': hex(entry_va),
            'stopReason': self.stop_reason,
            'exitCode': self.exit_code,
            'instructionsExecuted': self.insn_count,
            'elapsedMs': elapsed_ms,
            'apiLog': self.api_log,
            'syscalls': [],
            'stdout': self.stdout_buf.decode('utf-8', 'replace'),
            'stderr': '',
            'virtualFiles': [
                {'path': p, 'size': len(b), 'preview': b[:128].decode('utf-8', 'replace'), 'sha256': hashlib.sha256(b).hexdigest()}
                for p, b in self.virtual_files.items()
            ],
            'virtualRegistry': self.virtual_registry,
            'allocatedRegions': self.allocated_regions[:64],
            'droppedBuffers': self.dropped_buffers[:32],
            'finalRegs': final_regs,
            'externalEmulators': probe_external_emulators(),
        }


class LinuxELF64Emulator:
    """Linux ELF64 x86-64 & ARM64 user-mode syscall emulator."""

    def __init__(self, arch: str = 'x86_64'):
        self.arch = arch
        if arch == 'arm64':
            self.mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        else:
            self.mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        self.syscalls: list[dict] = []
        self.stdout_buf = bytearray()
        self.stderr_buf = bytearray()
        self.virtual_files: dict[str, bytearray] = {}
        self.fds: dict[int, dict] = {0: {'kind': 'stdin'}, 1: {'kind': 'stdout'}, 2: {'kind': 'stderr'}}
        self.next_fd = 3
        self.brk_cur = 0x00000000_02000000
        self.mmap_cur = 0x00000000_30000000
        self.stack_base = 0x00007FFF_FFF00000
        self.stack_size = 0x100000
        self.exit_code = 0
        self.exit_requested = False
        self.stop_reason = 'completed'
        self.insn_count = 0
        self._mapped: list[tuple[int, int]] = []

    def _map_safe(self, addr: int, size: int, perms: int = uc.UC_PROT_ALL):
        start = _align_down(addr)
        end = _align_up(addr + max(size, 1))
        p = start
        while p < end:
            if not any(s <= p < e for s, e in self._mapped):
                self.mu.mem_map(p, PAGE_SIZE, perms)
                self._mapped.append((p, p + PAGE_SIZE))
            p += PAGE_SIZE

    def _handle_syscall(self, num: int, args: list[int]) -> int:
        # Map x86-64 & ARM64 Linux syscall numbers to canonical names
        if self.arch == 'x86_64':
            names = {0: 'read', 1: 'write', 2: 'open', 3: 'close', 5: 'fstat', 9: 'mmap', 10: 'mprotect', 11: 'munmap', 12: 'brk', 39: 'getpid', 60: 'exit', 63: 'uname', 231: 'exit_group', 257: 'openat'}
        else:
            names = {56: 'openat', 57: 'close', 63: 'read', 64: 'write', 80: 'fstat', 93: 'exit', 94: 'exit_group', 160: 'uname', 172: 'getpid', 214: 'brk', 222: 'mmap', 226: 'mprotect'}
        sname = names.get(num, f'sys_{num}')
        rec = {'nr': num, 'name': sname, 'args': [hex(a) for a in args[:4]], 'ret': 0}
        ret = 0

        if sname == 'write':
            fd, buf, count = args[0], args[1], min(args[2], 1024 * 1024)
            try:
                data = bytes(self.mu.mem_read(buf, count))
            except Exception:
                data = b''
            if fd == 1:
                self.stdout_buf.extend(data)
            elif fd == 2:
                self.stderr_buf.extend(data)
            elif fd in self.fds and 'path' in self.fds[fd]:
                self.virtual_files.setdefault(self.fds[fd]['path'], bytearray()).extend(data)
            rec['preview'] = data[:80].decode('utf-8', 'replace')
            ret = len(data)
        elif sname == 'read':
            ret = 0
        elif sname in ('open', 'openat'):
            path_ptr = args[0] if sname == 'open' else args[1]
            fname = _read_cstr(self.mu, path_ptr, 256)
            fd = self.next_fd
            self.next_fd += 1
            self.fds[fd] = {'kind': 'file', 'path': fname}
            self.virtual_files.setdefault(fname, bytearray())
            rec['path'] = fname
            ret = fd
        elif sname == 'close':
            self.fds.pop(args[0], None)
            ret = 0
        elif sname == 'brk':
            req_brk = args[0]
            if req_brk > self.brk_cur:
                self._map_safe(self.brk_cur, req_brk - self.brk_cur, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
                self.brk_cur = _align_up(req_brk)
            ret = self.brk_cur
        elif sname == 'mmap':
            length = max(args[1], PAGE_SIZE)
            base = self.mmap_cur
            self._map_safe(base, length, uc.UC_PROT_ALL)
            self.mmap_cur += _align_up(length) + PAGE_SIZE
            ret = base
        elif sname == 'mprotect':
            ret = 0
        elif sname == 'getpid':
            ret = 1337
        elif sname in ('exit', 'exit_group'):
            self.exit_code = args[0] & 0xFF
            self.exit_requested = True
            self.stop_reason = f'syscall:{sname}'
            ret = 0
        else:
            ret = 0

        rec['ret'] = ret
        if len(self.syscalls) < 512:
            self.syscalls.append(rec)
        return ret

    def load_elf64(self, raw: bytes) -> int:
        if raw[:4] != b'\x7fELF' or raw[4] != 2:
            raise ValueError('Not an ELF64 binary')
        e_type, e_machine = struct.unpack_from('<HH', raw, 16)
        e_entry, e_phoff = struct.unpack_from('<QQ', raw, 24)
        e_phentsize, e_phnum = struct.unpack_from('<HH', raw, 54)
        pie_base = 0x00000000_00400000 if e_type == 3 else 0

        for i in range(e_phnum):
            po = e_phoff + i * e_phentsize
            p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = struct.unpack_from('<IIQQQQQQ', raw, po)
            if p_type == 1 and p_memsz > 0:
                va = pie_base + p_vaddr
                self._map_safe(va, p_memsz, uc.UC_PROT_ALL)
                if p_filesz > 0:
                    self.mu.mem_write(va, raw[p_offset:p_offset + p_filesz])

        self._map_safe(self.stack_base, self.stack_size, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        self._map_safe(self.brk_cur, 0x10000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        return pie_base + e_entry

    def run(self, entry_va: int, max_instructions: int = 50000, timeout_ms: int = 5000) -> dict:
        sp = self.stack_base + self.stack_size - 0x1000
        # Minimal Linux initial stack: argc=1, argv[0]="sample", NULL, envp=NULL
        str_va = sp + 0x100
        self.mu.mem_write(str_va, b'sample\x00')
        self.mu.mem_write(sp, struct.pack('<QQQQ', 1, str_va, 0, 0))

        def on_code(_mu, _addr, _size, _ud):
            self.insn_count += 1

        self.mu.hook_add(uc.UC_HOOK_CODE, on_code)

        if self.arch == 'x86_64':
            self.mu.reg_write(x86_const.UC_X86_REG_RSP, sp)

            def on_syscall(mu, _ud):
                nr = mu.reg_read(x86_const.UC_X86_REG_RAX)
                args = [
                    mu.reg_read(x86_const.UC_X86_REG_RDI),
                    mu.reg_read(x86_const.UC_X86_REG_RSI),
                    mu.reg_read(x86_const.UC_X86_REG_RDX),
                    mu.reg_read(x86_const.UC_X86_REG_R10),
                    mu.reg_read(x86_const.UC_X86_REG_R8),
                    mu.reg_read(x86_const.UC_X86_REG_R9),
                ]
                ret = self._handle_syscall(nr, args)
                mu.reg_write(x86_const.UC_X86_REG_RAX, ret & 0xFFFFFFFFFFFFFFFF)
                if self.exit_requested:
                    mu.emu_stop()

            self.mu.hook_add(uc.UC_HOOK_INSN, on_syscall, None, 1, 0, x86_const.UC_X86_INS_SYSCALL)
        else:
            self.mu.reg_write(arm64_const.UC_ARM64_REG_SP, sp)

            def on_intr(mu, intno, _ud):
                nr = mu.reg_read(arm64_const.UC_ARM64_REG_X8)
                args = [
                    mu.reg_read(arm64_const.UC_ARM64_REG_X0),
                    mu.reg_read(arm64_const.UC_ARM64_REG_X1),
                    mu.reg_read(arm64_const.UC_ARM64_REG_X2),
                    mu.reg_read(arm64_const.UC_ARM64_REG_X3),
                ]
                ret = self._handle_syscall(nr, args)
                mu.reg_write(arm64_const.UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)
                if self.exit_requested:
                    mu.emu_stop()

            self.mu.hook_add(uc.UC_HOOK_INTR, on_intr)

        t0 = time.monotonic()
        try:
            self.mu.emu_start(entry_va, 0, timeout=timeout_ms * 1000, count=max_instructions)
        except uc.UcError as err:
            if not self.exit_requested and self.stop_reason == 'completed':
                self.stop_reason = f'uc_error:{err}'
        elapsed_ms = int((time.monotonic() - t0) * 1000)

        final_regs = (
            {'rax': hex(self.mu.reg_read(x86_const.UC_X86_REG_RAX)), 'rip': hex(self.mu.reg_read(x86_const.UC_X86_REG_RIP))}
            if self.arch == 'x86_64'
            else {'x0': hex(self.mu.reg_read(arm64_const.UC_ARM64_REG_X0)), 'pc': hex(self.mu.reg_read(arm64_const.UC_ARM64_REG_PC))}
        )

        return {
            'ok': True,
            'schema': SCHEMA,
            'os': 'linux',
            'arch': self.arch,
            'bits': 64,
            'entryEa': hex(entry_va),
            'stopReason': self.stop_reason,
            'exitCode': self.exit_code,
            'instructionsExecuted': self.insn_count,
            'elapsedMs': elapsed_ms,
            'apiLog': [],
            'syscalls': self.syscalls,
            'stdout': self.stdout_buf.decode('utf-8', 'replace'),
            'stderr': self.stderr_buf.decode('utf-8', 'replace'),
            'virtualFiles': [{'path': p, 'size': len(b)} for p, b in self.virtual_files.items()],
            'virtualRegistry': {},
            'allocatedRegions': [],
            'droppedBuffers': [],
            'finalRegs': final_regs,
            'externalEmulators': probe_external_emulators(),
        }


def run_os_emulate(req: dict) -> dict:
    target = req.get('target')
    raw_hex = req.get('raw_hex')
    if raw_hex:
        raw = bytes.fromhex(raw_hex)
    elif target and os.path.isfile(target):
        with open(target, 'rb') as fh:
            raw = fh.read()
    else:
        raise ValueError('os_emulate requires an existing target file or raw_hex')

    max_insns = int(req.get('max_instructions') or 50000)
    timeout_ms = int(req.get('timeout_ms') or 5000)
    explicit_ea = req.get('ea')
    os_hint = str(req.get('os') or 'auto').lower()
    arch_hint = str(req.get('arch') or 'auto').lower()

    if raw[:2] == b'MZ' and len(raw) > 0x40:
        lfanew = struct.unpack_from('<I', raw, 0x3C)[0]
        if lfanew + 26 <= len(raw) and raw[lfanew:lfanew + 4] == b'PE\x00\x00':
            magic = struct.unpack_from('<H', raw, lfanew + 24)[0]
            bits = 64 if magic == 0x20B else 32
            emu = WindowsOSEmulator(bits=bits)
            _base, entry = emu.load_pe(raw)
            if explicit_ea:
                entry = int(explicit_ea, 0) if isinstance(explicit_ea, str) else int(explicit_ea)
            return emu.run(entry, max_instructions=max_insns, timeout_ms=timeout_ms)

    if raw[:4] == b'\x7fELF' and len(raw) > 0x40 and raw[4] == 2:
        e_machine = struct.unpack_from('<H', raw, 18)[0]
        arch = 'arm64' if e_machine == 0xB7 else 'x86_64'
        emu = LinuxELF64Emulator(arch=arch)
        entry = emu.load_elf64(raw)
        if explicit_ea:
            entry = int(explicit_ea, 0) if isinstance(explicit_ea, str) else int(explicit_ea)
        return emu.run(entry, max_instructions=max_insns, timeout_ms=timeout_ms)

    # Raw shellcode path
    bits = 32 if arch_hint in ('x86', '32', 'win32') else 64
    emu = WindowsOSEmulator(bits=bits)
    base, entry = emu.load_shellcode(raw)
    if explicit_ea:
        entry = int(explicit_ea, 0) if isinstance(explicit_ea, str) else int(explicit_ea)
    return emu.run(entry, max_instructions=max_insns, timeout_ms=timeout_ms)


def main():
    raw_in = sys.stdin.read()
    req = json.loads(raw_in) if raw_in.strip() else {}
    try:
        res = run_os_emulate(req)
    except Exception as exc:
        res = {'ok': False, 'schema': SCHEMA, 'error': str(exc)}
    sys.stdout.write(json.dumps(res, ensure_ascii=False))


if __name__ == '__main__':
    main()
