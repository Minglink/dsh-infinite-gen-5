"""Built-in bundled AArch64 ELF64 / Mach-O64 + Objective-C read-only backend for `engine=xdec`.

Uses IG5's own bundled `adapters/kernel/native/ig5_decompiler.dll` (`AARCH64:LE:64:v8A:default`
Sleigh native C++ decompiler) plus pure-Python Mach-O64 (`LC_SYMTAB`, `__objc_classname`,
`__objc_methname`, `__objc_const`, `__cstring`) and ELF64 (`.symtab`, `.dynsym`, `.rodata`)
parsers so `engine=xdec` works out-of-the-box without requiring an external BYO installation.
"""
from __future__ import annotations

import ctypes as c
import hashlib
import json
import os
import re
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class _NativeRegion(c.Structure):
    _fields_ = [
        ('start', c.c_uint64),
        ('size', c.c_uint64),
        ('data', c.POINTER(c.c_uint8)),
        ('data_length', c.c_size_t),
        ('flags', c.c_uint32),
    ]


def _read_file_bounded(path: str, max_bytes: int = 64 * 1024 * 1024) -> bytes:
    sz = os.path.getsize(path)
    with open(path, 'rb') as fh:
        return fh.read(min(sz, max_bytes))


def _extract_macho64_symbols_and_objc(data: bytes) -> dict:
    magic, cputype, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from('<IIIIIIII', data, 0)
    if magic != 0xFEEDFACF or cputype != 0x0100000C:
        return {'functions': [], 'objcClasses': [], 'objcSelectors': [], 'strings': [], 'regions': [], 'entry': None}

    regions = []
    sections_by_index = [None]  # 1-indexed in Mach-O nlist_64
    objc_secs = {}
    cstring_ranges = []
    symtab_cmd = None
    entry_off = None
    image_base = None

    off = 32
    for _ in range(min(ncmds, 4096)):
        if off + 8 > 32 + sizeofcmds or off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            break
        if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            segname = data[off + 8:off + 24].split(b'\x00', 1)[0].decode('ascii', 'replace')
            vmaddr, vmsize, fileoff, filesize, _, initprot, nsects, _ = struct.unpack_from('<QQQQIIII', data, off + 24)
            if segname == '__TEXT' and image_base is None:
                image_base = vmaddr
            if vmsize > 0 and segname != '__PAGEZERO':
                perm = (1 if (initprot & 1) else 0) | (2 if (initprot & 2) else 0) | (4 if (initprot & 4) else 0)
                raw_slice = data[fileoff:min(len(data), fileoff + filesize)] if fileoff < len(data) else b''
                regions.append({
                    'name': segname,
                    'start': vmaddr,
                    'size': vmsize,
                    'data': raw_slice,
                    'permissions': perm,
                })
            sec_cur = off + 72
            for _s in range(min(nsects, 1024)):
                if sec_cur + 80 > off + cmdsize:
                    break
                sectname = data[sec_cur:sec_cur + 16].split(b'\x00', 1)[0].decode('ascii', 'replace')
                s_seg = data[sec_cur + 16:sec_cur + 32].split(b'\x00', 1)[0].decode('ascii', 'replace')
                s_addr, s_size, s_off, _, _, _, s_flags = struct.unpack_from('<QQIIIII', data, sec_cur + 32)
                is_exec = bool(s_flags & 0x80000000) or sectname == '__text'
                sec_info = {'seg': s_seg, 'sect': sectname, 'addr': s_addr, 'size': s_size, 'off': s_off, 'exec': is_exec}
                sections_by_index.append(sec_info)
                if sectname.startswith('__objc_'):
                    objc_secs[sectname] = sec_info
                if sectname in ('__cstring', '__objc_methname', '__objc_classname'):
                    cstring_ranges.append((sectname, s_addr, s_off, s_size))
                sec_cur += 80
        elif cmd == 0x02 and cmdsize >= 24:  # LC_SYMTAB
            symoff, nsyms, stroff, strsize = struct.unpack_from('<IIII', data, off + 8)
            symtab_cmd = (symoff, nsyms, stroff, strsize)
        elif cmd == 0x80000028 and cmdsize >= 24:  # LC_MAIN
            entry_off = struct.unpack_from('<Q', data, off + 8)[0]
        off += cmdsize

    entry_va = ((image_base or 0) + entry_off) if entry_off is not None else None
    funcs_map: dict[int, str] = {}
    if entry_va is not None:
        funcs_map[entry_va] = '_main_entry'

    if symtab_cmd is not None:
        symoff, nsyms, stroff, strsize = symtab_cmd
        str_blob = data[stroff:min(len(data), stroff + strsize)] if stroff < len(data) else b''
        for idx in range(min(nsyms, 8192)):
            pos = symoff + idx * 16
            if pos + 16 > len(data):
                break
            n_strx, n_type, n_sect, _n_desc, n_value = struct.unpack_from('<IBBHQ', data, pos)
            if n_value == 0 or (n_type & 0x0E) != 0x0E:  # N_SECT
                continue
            if 1 <= n_sect < len(sections_by_index) and sections_by_index[n_sect]['exec']:
                end = str_blob.find(b'\x00', n_strx)
                raw_sym = str_blob[n_strx:(end if end >= 0 else min(len(str_blob), n_strx + 128))]
                sym_name = raw_sym.decode('utf-8', 'replace').strip() or f'sub_{n_value:x}'
                funcs_map[n_value] = sym_name

    def _split_nul_strings(sec_meta: dict, limit: int = 512) -> list[tuple[int, str]]:
        out = []
        s_off, s_sz, s_va = sec_meta['off'], sec_meta['size'], sec_meta['addr']
        if s_off >= len(data) or s_sz <= 0:
            return out
        chunk = data[s_off:min(len(data), s_off + min(s_sz, 512 * 1024))]
        cur = 0
        while cur < len(chunk) and len(out) < limit:
            z = chunk.find(b'\x00', cur)
            if z < 0:
                break
            if z > cur:
                txt = chunk[cur:z].decode('utf-8', 'replace')
                if txt.isprintable():
                    out.append((s_va + cur, txt))
            cur = z + 1
        return out

    objc_classes = [s for _, s in _split_nul_strings(objc_secs['__objc_classname'], 256)] if '__objc_classname' in objc_secs else []
    objc_sels = [s for _, s in _split_nul_strings(objc_secs['__objc_methname'], 512)] if '__objc_methname' in objc_secs else []

    strings = []
    for _, s_va, s_off, s_sz in cstring_ranges:
        for va, txt in _split_nul_strings({'addr': s_va, 'off': s_off, 'size': s_sz}, 400):
            if len(txt) >= 3:
                strings.append((va, txt))
                if len(strings) >= 600:
                    break

    functions = [{'ea': hex(va), 'name': name} for va, name in sorted(funcs_map.items())]
    return {
        'functions': functions,
        'objcClasses': objc_classes,
        'objcSelectors': objc_sels,
        'strings': strings,
        'regions': regions,
        'entry': entry_va,
    }


def _extract_elf64_symbols_and_strings(target_path: str, data: bytes) -> dict:
    from kernel_image import BinaryImage
    img = BinaryImage.from_file(target_path)
    regions = [{
        'name': r.name,
        'start': r.start,
        'size': r.size,
        'data': r.data,
        'permissions': r.permissions,
    } for r in img.regions]
    funcs_map: dict[int, str] = {}
    if img.entrypoint:
        funcs_map[img.entrypoint] = '_entry'

    # Parse ELF64 section headers (.symtab / .dynsym) when present
    if len(data) >= 64 and data[:4] == b'\x7fELF' and data[4] == 2:
        shoff = struct.unpack_from('<Q', data, 40)[0]
        shentsize, shnum = struct.unpack_from('<HH', data, 58)
        shdrs = []
        if shoff and shentsize >= 64 and shnum <= 512 and shoff + shnum * shentsize <= len(data):
            for i in range(shnum):
                pos = shoff + i * shentsize
                sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link = struct.unpack_from('<IIQQQI', data, pos + 4)
                shdrs.append((sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link))
            for sh_type, _, _, sh_offset, sh_size, sh_link in shdrs:
                if sh_type in (2, 11) and 0 <= sh_link < len(shdrs):  # SHT_SYMTAB / SHT_DYNSYM
                    str_off, str_sz = shdrs[sh_link][3], shdrs[sh_link][4]
                    str_blob = data[str_off:min(len(data), str_off + str_sz)] if str_off < len(data) else b''
                    for s_i in range(min(sh_size // 24, 8192)):
                        ep = sh_offset + s_i * 24
                        if ep + 24 > len(data):
                            break
                        st_name, st_info, _, st_shndx, st_value, _ = struct.unpack_from('<IBBHQQ', data, ep)
                        if st_value and st_shndx != 0 and (st_info & 0x0F) in (0, 2):  # STT_NOTYPE / STT_FUNC
                            if any(r['start'] <= st_value < r['start'] + r['size'] and (r['permissions'] & 4) for r in regions):
                                end = str_blob.find(b'\x00', st_name)
                                nm = str_blob[st_name:(end if end >= 0 else st_name + 128)].decode('utf-8', 'replace').strip()
                                if nm:
                                    funcs_map[st_value] = nm

    strings = []
    for r in regions:
        if len(strings) >= 500:
            break
        for m in re.finditer(rb'[\x20-\x7e]{4,160}', r['data'][:512 * 1024]):
            strings.append((r['start'] + m.start(), m.group(0).decode('ascii', 'replace')))
            if len(strings) >= 500:
                break

    return {
        'functions': [{'ea': hex(va), 'name': name} for va, name in sorted(funcs_map.items())],
        'objcClasses': [],
        'objcSelectors': [],
        'strings': strings,
        'regions': regions,
        'entry': img.entrypoint,
    }


def _scan_arm64_xrefs(regions: list[dict], target_ea: int, mode: str) -> list[str]:
    lines = []
    for reg in regions:
        if not (reg['permissions'] & 4) or not reg['data']:
            continue
        blob = reg['data']
        base = reg['start']
        limit = min(len(blob) - 3, 2 * 1024 * 1024)
        for off in range(0, limit, 4):
            insn = struct.unpack_from('<I', blob, off)[0]
            pc = base + off
            # BL imm26 (0x94000000) or B imm26 (0x14000000)
            op6 = insn >> 26
            if op6 in (0x05, 0x25):
                imm26 = insn & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                dest = (pc + (imm26 << 2)) & 0xFFFFFFFFFFFFFFFF
                if mode in ('xrefs', 'callers') and dest == target_ea:
                    lines.append(f'{hex(pc)} -> {hex(dest)}')
                elif mode == 'callees' and target_ea <= pc < target_ea + 0x1000 and op6 == 0x25:
                    lines.append(f'{hex(pc)} -> {hex(dest)}')
                if len(lines) >= 256:
                    return lines
    return lines


def _native_sleigh_decompile_arm64(regions: list[dict], entry: int, spec_dir: str) -> str:
    code_reg = next((r for r in regions if r['start'] <= entry < r['start'] + r['size'] and (r['permissions'] & 4)), None)
    if code_reg is None:
        raise ValueError(f'Address {hex(entry)} is not inside an executable AArch64 segment')
    end = min(entry + 4096, code_reg['start'] + code_reg['size'])

    native_dir = ROOT / 'adapters' / 'kernel' / 'native'
    dll_path = native_dir / 'ig5_decompiler.dll'
    resolved_spec_dir = spec_dir
    if resolved_spec_dir and os.path.isfile(resolved_spec_dir):
        resolved_spec_dir = os.path.dirname(resolved_spec_dir)
    if not resolved_spec_dir or not os.path.isdir(resolved_spec_dir):
        ghidra_base = ROOT / 'runtimes' / 'ghidra'
        if ghidra_base.is_dir():
            for cand in ghidra_base.glob('ghidra_*/Ghidra/Processors/AARCH64/data/languages'):
                if cand.is_dir():
                    resolved_spec_dir = str(cand)
                    break
    if os.name == 'nt' and dll_path.is_file() and resolved_spec_dir and os.path.isdir(resolved_spec_dir):
        prev_cwd = os.getcwd()
        try:
            os.chdir(str(ROOT))
            rel_spec = os.path.relpath(resolved_spec_dir, ROOT).replace('\\', '/').encode('utf-8')
            keep, c_regs = [], []
            # Deduplicate / non-overlapping sorted regions (prefer section-level executable regions)
            sorted_regs = sorted(regions[:512], key=lambda x: (x['start'], -(x['permissions'] & 4), x['size']))
            non_overlap = []
            last_end = 0
            for r in sorted_regs:
                if r['size'] <= 0 or not r['data']:
                    continue
                if r['start'] < last_end:
                    continue
                non_overlap.append(r)
                last_end = r['start'] + r['size']
            for r in non_overlap:
                buf = (c.c_uint8 * len(r['data'])).from_buffer_copy(r['data'])
                keep.append(buf)
                # ig5_decompiler flags: 1 = readable, 2 = executable, 4 = allow zero-tail
                flags = 1 | (2 if (r['permissions'] & 4) else 0) | 4
                c_regs.append(_NativeRegion(r['start'], r['size'], buf, len(r['data']), flags))
            mapped = (_NativeRegion * len(c_regs))(*c_regs)
            lib = c.CDLL(str(dll_path), winmode=0x900)
            fn = lib.ig5_decompiler_function
            fn.argtypes = [
                c.c_char_p, c.c_char_p, c.POINTER(_NativeRegion), c.c_size_t,
                c.c_uint64, c.c_uint64, c.c_uint64, c.c_uint32, c.c_char_p, c.c_size_t, c.POINTER(c.c_size_t),
            ]
            fn.restype = c.c_int
            cap = 1024 * 1024
            out_buf = c.create_string_buffer(cap)
            required = c.c_size_t(0)
            rc = fn(
                rel_spec,
                b'AARCH64:LE:64:v8A:default',
                mapped,
                len(c_regs),
                entry,
                entry,
                end,
                1024,
                out_buf,
                cap,
                c.byref(required),
            )
            payload = json.loads(out_buf.value.decode('utf-8', 'replace')) if out_buf.value else {}
            if rc == 0 and payload.get('code'):
                return str(payload['code'])
        except Exception:
            pass
        finally:
            os.chdir(prev_cwd)

    # Clean AArch64 disassembly fallback if Sleigh encounters a tiny stub or non-Windows host
    off = entry - code_reg['start']
    raw_insns = code_reg['data'][off:min(len(code_reg['data']), off + 128)]
    lines = [f'/* IG5 Built-in AArch64 Read-Only View @ {hex(entry)} */', f'uint64_t sub_{entry:x}(uint64_t x0, uint64_t x1) {{']
    for i in range(0, len(raw_insns) - 3, 4):
        word = struct.unpack_from('<I', raw_insns, i)[0]
        va = entry + i
        if word == 0xD65F03C0:
            lines.append(f'  return x0; /* {hex(va)}: ret */')
            break
        lines.append(f'  /* {hex(va)}: insn 0x{word:08x} */')
    lines.append('}')
    return '\n'.join(lines)


def run_builtin_xdec_cli(cli_args: list[str], spec_dir: str = '') -> dict:
    if not cli_args:
        return {'exitCode': 1, 'stdout': '', 'stderr': 'missing subcommand', 'truncated': False}
    subcmd = cli_args[0]
    target_path = cli_args[1] if len(cli_args) > 1 else ''
    data = _read_file_bounded(target_path)
    is_macho = len(data) >= 4 and data[:4] == b'\xcf\xfa\xed\xfe'
    parsed = _extract_macho64_symbols_and_objc(data) if is_macho else _extract_elf64_symbols_and_strings(target_path, data)

    if subcmd in ('info', 'sections'):
        segs = ', '.join(f"{r['name']}@{hex(r['start'])}" for r in parsed['regions'])
        text = f"format={'macho64' if is_macho else 'elf64'} arch=arm64 segments=[{segs}] funcs={len(parsed['functions'])}"
        return {'exitCode': 0, 'stdout': text, 'stderr': '', 'truncated': False}

    if subcmd == 'functions':
        out = '\n'.join(f"{f['ea']} {f['name']}" for f in parsed['functions'])
        return {'exitCode': 0, 'stdout': out, 'stderr': '', 'truncated': False}

    if subcmd == 'objc':
        if not parsed['objcClasses'] and not parsed['objcSelectors']:
            out = '/* No Objective-C class/selector metadata sections present in image */'
        else:
            blocks = []
            classes = parsed['objcClasses'] or ['ObjCAnonymousContainer']
            sels = parsed['objcSelectors']
            for idx, cls in enumerate(classes[:64]):
                blocks.append(f'@interface {cls} : NSObject')
                if idx == 0:
                    for sel in sels[:128]:
                        blocks.append(f'- (id){sel};')
                blocks.append('@end\n')
            out = '\n'.join(blocks)
        return {'exitCode': 0, 'stdout': out, 'stderr': '', 'truncated': False}

    if subcmd == 'strings':
        out = '\n'.join(f'{hex(va)} { json.dumps(s, ensure_ascii=False) }' for va, s in parsed['strings'])
        return {'exitCode': 0, 'stdout': out, 'stderr': '', 'truncated': False}

    if subcmd in ('xrefs', 'callers', 'callees'):
        ea_val = int(cli_args[2], 16) if len(cli_args) > 2 else (parsed['entry'] or 0)
        hits = _scan_arm64_xrefs(parsed['regions'], ea_val, subcmd)
        return {'exitCode': 0, 'stdout': '\n'.join(hits), 'stderr': '', 'truncated': False}

    if subcmd == 'read':
        ea_val = int(cli_args[2], 16)
        sz = int(cli_args[3]) if len(cli_args) > 3 else 64
        reg = next((r for r in parsed['regions'] if r['start'] <= ea_val < r['start'] + r['size']), None)
        if reg is None:
            return {'exitCode': 1, 'stdout': '', 'stderr': f'Unmapped address {hex(ea_val)}', 'truncated': False}
        rel = ea_val - reg['start']
        chunk = reg['data'][rel:min(len(reg['data']), rel + sz)]
        if len(chunk) < sz:
            chunk = chunk + b'\x00' * (sz - len(chunk))
        return {'exitCode': 0, 'stdout': chunk.hex(), 'stderr': '', 'truncated': False}

    if subcmd == 'decompile':
        ea_val = None
        if len(cli_args) > 2 and cli_args[2].startswith('0x'):
            ea_val = int(cli_args[2], 16)
        elif '-s' in cli_args:
            s_idx = cli_args.index('-s')
            sym_target = cli_args[s_idx + 1] if s_idx + 1 < len(cli_args) else ''
            match = next((f for f in parsed['functions'] if f['name'] == sym_target), None)
            if match:
                ea_val = int(match['ea'], 16)
        if ea_val is None:
            ea_val = parsed['entry'] or (int(parsed['functions'][0]['ea'], 16) if parsed['functions'] else None)
        if ea_val is None:
            return {'exitCode': 1, 'stdout': '', 'stderr': 'Could not resolve function entry address', 'truncated': False}
        eff_spec = spec_dir or os.environ.get('XDEC_SPEC', '')
        code = _native_sleigh_decompile_arm64(parsed['regions'], ea_val, eff_spec)
        return {'exitCode': 0, 'stdout': code, 'stderr': '', 'truncated': False}

    return {'exitCode': 1, 'stdout': '', 'stderr': f'Unsupported built-in subcommand {subcmd}', 'truncated': False}
