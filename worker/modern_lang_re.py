#!/usr/bin/env python3
"""Modern Language & Runtime Static Reverse Engineering Engine for IG5 (`ig5_package action=lang_re`).

Zero-dependency pure-Python deep analyzers with optional external CLI enrichment
(`ilspycmd`, `pycdc`, `GoReSym`, `blutter`, `jadx`):
1. Go binary `.gopclntab` symbol, buildinfo & function VA recovery (Go 1.16 / 1.18 / 1.20+ — works on `-ldflags="-s -w"` stripped binaries!).
2. `.NET` CLR ECMA-335 metadata + CIL bytecode disassembler & structured C#-like pseudo-decompiler (or `ilspycmd` when installed).
3. Python `.pyc` PEP-552 bytecode disassembler & Python pseudo-source reconstructor (CPython 3.8–3.13, or `pycdc` when installed).
4. Flutter / Dart AOT (`libapp.so`) snapshot & Dart SDK inspector + Frida hook scaffold generator.
5. React Native Hermes (`.hbc`) bytecode header, string table & function table parser.
6. Rust v0 (`_R...`) and legacy (`_ZN...17h...E`) symbol demangler + crate/rustc inventory.
"""
from __future__ import annotations

import dis
import json
import marshal
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import types
from pathlib import Path
from typing import Any


SCHEMA = 'ig5.modernLangRe.v1'


# ---- 1. Go Binary `.gopclntab` Parser (GoReSym-class) --------------------------------

_PCLNTAB_MAGICS = {
    0xFFFFFFFA: 'go1.16',
    0xFFFFFFF0: 'go1.18',
    0xFFFFFFF1: 'go1.20+',
}


def _cstr(buf: bytes, offset: int, limit: int = 256) -> str:
    if offset < 0 or offset >= len(buf):
        return ''
    end = buf.find(b'\x00', offset, min(len(buf), offset + limit))
    if end < 0:
        end = min(len(buf), offset + limit)
    return buf[offset:end].decode('utf-8', errors='replace')


def analyze_go_binary(data: bytes, *, max_funcs: int = 2000) -> dict[str, Any] | None:
    """Parse stripped Go PE/ELF/Mach-O binaries via `.gopclntab` magic header."""
    found_off = -1
    found_magic = None
    for magic_val in (0xFFFFFFF1, 0xFFFFFFF0, 0xFFFFFFFA):
        pat = struct.pack('<I', magic_val) + b'\x00\x00'
        pos = data.find(pat)
        while pos >= 0:
            if pos + 64 <= len(data):
                min_lc = data[pos + 6]
                ptr_size = data[pos + 7]
                if min_lc in (1, 2, 4) and ptr_size in (4, 8):
                    found_off = pos
                    found_magic = magic_val
                    break
            pos = data.find(pat, pos + 1)
        if found_off >= 0:
            break

    go_ver_match = re.search(rb'go1\.\d+(?:\.\d+)?', data)
    build_id_match = re.search(rb'Go build ID: "([^"\x00]{8,128})"', data)
    if found_off < 0 and not go_ver_match and not build_id_match:
        return None

    go_version = go_ver_match.group().decode('ascii', errors='replace') if go_ver_match else None
    build_id = build_id_match.group(1).decode('ascii', errors='replace') if build_id_match else None
    functions: list[dict[str, Any]] = []
    source_files: list[str] = []
    nfunc = 0
    nfiles = 0
    text_start = 0

    if found_off >= 0:
        tab = data[found_off:]
        ptr_size = tab[7]
        pfmt = '<Q' if ptr_size == 8 else '<I'
        # Go 1.18+ / 1.20+ pcHeader layout (8-byte aligned after magic+pad+minLC+ptrSize):
        # 8: nfunc, 8+P: nfiles, 8+2P: textStart, 8+3P: funcnameOffset, 8+4P: cuOffset,
        # 8+5P: filetabOffset, 8+6P: pctabOffset, 8+7P: pclnOffset
        if found_magic in (0xFFFFFFF0, 0xFFFFFFF1) and len(tab) >= 8 + 8 * ptr_size:
            nfunc = struct.unpack_from(pfmt, tab, 8)[0]
            nfiles = struct.unpack_from(pfmt, tab, 8 + ptr_size)[0]
            text_start = struct.unpack_from(pfmt, tab, 8 + 2 * ptr_size)[0]
            funcname_off = struct.unpack_from(pfmt, tab, 8 + 3 * ptr_size)[0]
            filetab_off = struct.unpack_from(pfmt, tab, 8 + 5 * ptr_size)[0]
            pcln_off = struct.unpack_from(pfmt, tab, 8 + 7 * ptr_size)[0]

            # Sanity-bound counts
            if 0 < nfunc < 500_000 and pcln_off < len(tab) and funcname_off < len(tab):
                # functab entries in Go 1.18+ are pairs of uint32: (entryoff, funcoff) relative to textStart & pcln_off
                ftab_off = pcln_off
                for idx in range(min(nfunc, max_funcs)):
                    ent_pos = ftab_off + idx * 8
                    if ent_pos + 8 > len(tab):
                        break
                    entry_off, func_info_off = struct.unpack_from('<II', tab, ent_pos)
                    fi_pos = pcln_off + func_info_off
                    if fi_pos + 8 > len(tab):
                        continue
                    # _func struct starts with entryOff (uint32), nameOff (int32)
                    _, name_off = struct.unpack_from('<Ii', tab, fi_pos)
                    fname = _cstr(tab, funcname_off + name_off)
                    if fname:
                        va = (text_start + entry_off) if text_start else entry_off
                        functions.append({
                            'name': fname,
                            'ea': hex(va),
                            'entryOffset': hex(entry_off),
                            'isUser': not fname.startswith(('runtime.', 'internal/', 'reflect.', 'sync.', 'syscall.', 'fmt.', 'os.', 'io.', 'strconv.', 'unicode', 'type:')),
                        })
            if 0 < nfiles < 200_000 and 0 < filetab_off < len(tab):
                cur = filetab_off
                while cur < len(tab) and len(source_files) < 256:
                    s = _cstr(tab, cur)
                    if not s:
                        cur += 1
                        continue
                    if '/' in s or s.endswith('.go'):
                        source_files.append(s)
                    cur += len(s.encode('utf-8', errors='ignore')) + 1

    # Extract Go module build info (if present)
    mod_lines = []
    for m in re.finditer(rb'(?:path|mod|dep)\t([A-Za-z0-9_./@-]{2,120})(?:\t([v0-9A-Za-z.+_-]{1,64}))?', data):
        line = m.group().decode('utf-8', errors='replace')
        if line not in mod_lines:
            mod_lines.append(line)
        if len(mod_lines) >= 48:
            break

    user_funcs = [f for f in functions if f['isUser']]
    return {
        'language': 'Go',
        'engine': 'ig5-goresym-builtin-v1',
        'goVersion': go_version,
        'buildId': build_id,
        'pclntabMagic': hex(found_magic) if found_magic else None,
        'pclntabFormat': _PCLNTAB_MAGICS.get(found_magic) if found_magic else None,
        'pclntabOffset': hex(found_off) if found_off >= 0 else None,
        'textStart': hex(text_start) if text_start else None,
        'totalFunctions': nfunc,
        'recoveredFunctions': len(functions),
        'userFunctionsCount': len(user_funcs),
        'userFunctions': user_funcs[:200],
        'sampleAllFunctions': functions[:200],
        'sourceFilesCount': nfiles,
        'sampleSourceFiles': source_files[:80],
        'buildInfo': mod_lines,
    }


# ---- 2. .NET CLR Assembly Decompiler (`ilspycmd` + Built-in CIL Pseudo-C#) -----------

def _try_ilspycmd(path: str, timeout: int = 30) -> dict[str, Any] | None:
    exe = shutil.which('ilspycmd')
    if not exe:
        return None
    try:
        run = subprocess.run([exe, path], capture_output=True, text=True, timeout=timeout, errors='replace')
        if run.returncode == 0 and run.stdout.strip():
            code = run.stdout
            return {
                'engine': 'ilspycmd-external',
                'decompiledSource': code[:65536],
                'truncated': len(code) > 65536,
                'totalChars': len(code),
            }
    except Exception:
        return None
    return None


def _cil_ops_to_pseudo_csharp(method_name: str, ops: list[str]) -> str:
    """Translate IG5 decoded CIL op stream into compact C#-like pseudo-code."""
    stack: list[str] = []
    stmts: list[str] = []
    bin_ops = {'add': '+', 'sub': '-', 'mul': '*', 'div': '/', 'rem': '%', 'and': '&', 'or': '|', 'xor': '^', 'shl': '<<', 'shr': '>>', 'ceq': '==', 'cgt': '>', 'clt': '<'}
    for op in ops:
        if op.startswith('ldstr '):
            stack.append(op[6:])
        elif op.startswith('ldarg.'):
            stack.append(f'arg{op[-1]}')
        elif op.startswith('ldloc.'):
            stack.append(f'loc{op[-1]}')
        elif op.startswith('stloc.'):
            val = stack.pop() if stack else '/*stack*/'
            stmts.append(f'  var loc{op[-1]} = {val};')
        elif op.startswith('ldc.i4.'):
            val = '-1' if op.endswith('m1') else op.split('.')[-1]
            stack.append(val)
        elif op.startswith('ldc.i4 '):
            stack.append(op.split(' ', 1)[1])
        elif op == 'ldnull':
            stack.append('null')
        elif op in bin_ops:
            b = stack.pop() if stack else '?'
            a = stack.pop() if stack else '?'
            stack.append(f'({a} {bin_ops[op]} {b})')
        elif op == 'neg':
            a = stack.pop() if stack else '?'
            stack.append(f'(-{a})')
        elif op == 'not':
            a = stack.pop() if stack else '?'
            stack.append(f'(~{a})')
        elif op.startswith(('call ', 'callvirt ', 'newobj ')):
            kind, target = op.split(' ', 1)
            arg_str = ', '.join(stack[-3:]) if stack else ''
            stack = stack[:-3] if len(stack) >= 3 else []
            expr = f'new {target}({arg_str})' if kind == 'newobj' else f'{target}({arg_str})'
            stmts.append(f'  {expr};')
            stack.append(expr)
        elif op == 'ret':
            if stack:
                stmts.append(f'  return {stack.pop()};')
            else:
                stmts.append('  return;')
        elif op == 'pop':
            if stack:
                stack.pop()
    body = '\n'.join(stmts) if stmts else '  // (empty or metadata-only IL)'
    return f'void {method_name}() {{\n{body}\n}}'


def analyze_dotnet_assembly(path: str, data: bytes) -> dict[str, Any] | None:
    """Analyze & pseudo-decompile a .NET assembly (uses `ilspycmd` if available + built-in ECMA-335 parser)."""
    pos = data.find(b'BSJB')
    if pos < 0:
        return None
    worker_dir = str(Path(__file__).resolve().parent)
    if worker_dir not in sys.path:
        sys.path.insert(0, worker_dir)
    from scan_analysis import parse_clr_metadata_bytes, decode_cil_method
    clr = parse_clr_metadata_bytes(data[pos:pos + 1024 * 1024])
    if clr is None:
        return None

    # Parse PE sections to map method RVAs -> file offsets for CIL decoding
    sections = []
    if len(data) > 0x40 and data[:2] == b'MZ':
        lfanew = struct.unpack_from('<I', data, 0x3C)[0]
        if 0x40 <= lfanew <= len(data) - 24 and data[lfanew:lfanew + 4] == b'PE\x00\x00':
            _, nsec, _, _, _, opt_sz, _ = struct.unpack_from('<HHIIIHH', data, lfanew + 4)
            sec_off = lfanew + 24 + opt_sz
            for idx in range(min(nsec, 64)):
                o = sec_off + idx * 40
                if o + 40 > len(data):
                    break
                vsz, vaddr, rsz, rptr = struct.unpack_from('<IIII', data, o + 8)
                sections.append((vaddr, max(vsz, rsz), rptr, rsz))

    def rva_to_off(rva: int) -> int | None:
        for vaddr, extent, rptr, rsz in sections:
            if vaddr <= rva < vaddr + extent:
                d = rva - vaddr
                return rptr + d if d < rsz else None
        return None

    pseudo_methods = []
    for m in clr.get('methods', []):
        rva_s = m.get('rva')
        if not rva_s:
            continue
        off = rva_to_off(int(rva_s, 16))
        if off is None or off >= len(data):
            continue
        fmt, csize, ops = decode_cil_method(data[off:off + 512], clr)
        if fmt:
            m['ilFormat'] = fmt
            m['ilCodeSize'] = csize
            m['ilOps'] = ops
            pseudo_methods.append({
                'name': m['name'],
                'rva': rva_s,
                'ilOps': ops,
                'pseudoCSharp': _cil_ops_to_pseudo_csharp(m['name'], ops),
            })
    clr.pop('_usMap', None)
    ext = _try_ilspycmd(path)
    return {
        'language': 'C# / .NET',
        'engine': ext['engine'] if ext else 'ig5-dotnet-cil-builtin-v1',
        'runtimeVersion': clr.get('runtimeVersion'),
        'types': clr.get('types', []),
        'methods': clr.get('methods', []),
        'userStrings': clr.get('userStrings', []),
        'pseudoMethods': pseudo_methods[:64],
        **({'externalDecompile': ext} if ext else {}),
    }


# ---- 3. Python `.pyc` Decompiler (`pycdc` + Built-in CPython 3.8-3.13 Reconstructor) --

def _decompile_code_object(co: types.CodeType, indent: int = 0, depth: int = 0) -> list[str]:
    if depth > 6:
        return ['  ' * indent + '# <max recursion depth>']
    pad = '  ' * indent
    lines: list[str] = []
    arg_names = list(co.co_varnames[:co.co_argcount])
    if co.co_name == '<module>':
        lines.append(f'# Source: {co.co_filename}')
    else:
        lines.append(f'{pad}def {co.co_name}({", ".join(arg_names)}):')
        pad += '  '

    stack: list[str] = []
    insns = list(dis.get_instructions(co))
    for ins in insns[:512]:
        op = ins.opname
        arg = ins.argval
        if op == 'LOAD_CONST':
            if isinstance(arg, types.CodeType):
                stack.append(f'<code:{arg.co_name}>')
            else:
                stack.append(repr(arg))
        elif op in ('LOAD_NAME', 'LOAD_GLOBAL', 'LOAD_FAST', 'LOAD_FAST_CHECK', 'LOAD_DEREF'):
            stack.append(str(arg))
        elif op == 'LOAD_ATTR':
            obj = stack.pop() if stack else '_'
            stack.append(f'{obj}.{arg}')
        elif op == 'IMPORT_NAME':
            if len(stack) >= 2:
                fromlist = stack.pop()
                _level = stack.pop()
                if fromlist and fromlist != 'None':
                    lines.append(f'{pad}from {arg} import {fromlist}')
                else:
                    lines.append(f'{pad}import {arg}')
            stack.append(str(arg))
        elif op in ('STORE_NAME', 'STORE_FAST', 'STORE_GLOBAL'):
            val = stack.pop() if stack else 'None'
            if not val.startswith('<code:'):
                lines.append(f'{pad}{arg} = {val}')
        elif op == 'BINARY_OP':
            b = stack.pop() if stack else '?'
            a = stack.pop() if stack else '?'
            sym = ins.argrepr or '?'
            stack.append(f'({a} {sym} {b})')
        elif op.startswith('BINARY_'):
            b = stack.pop() if stack else '?'
            a = stack.pop() if stack else '?'
            sym_map = {'BINARY_ADD': '+', 'BINARY_SUBTRACT': '-', 'BINARY_MULTIPLY': '*', 'BINARY_XOR': '^', 'BINARY_AND': '&', 'BINARY_OR': '|'}
            stack.append(f'({a} {sym_map.get(op, op)} {b})')
        elif op == 'COMPARE_OP':
            b = stack.pop() if stack else '?'
            a = stack.pop() if stack else '?'
            stack.append(f'({a} {ins.argrepr or arg} {b})')
        elif op in ('CALL', 'CALL_FUNCTION', 'CALL_METHOD'):
            n_args = int(ins.arg or 0)
            cargs = [stack.pop() for _ in range(min(n_args, len(stack)))][::-1]
            fn = stack.pop() if stack else 'func'
            call_expr = f'{fn}({", ".join(cargs)})'
            stack.append(call_expr)
            if not fn.startswith('<'):
                lines.append(f'{pad}{call_expr}')
        elif op == 'RETURN_VALUE':
            val = stack.pop() if stack else 'None'
            if co.co_name != '<module>' or val != 'None':
                lines.append(f'{pad}return {val}')
        elif op == 'RETURN_CONST':
            if co.co_name != '<module>' or arg is not None:
                lines.append(f'{pad}return {arg!r}')
        elif op == 'MAKE_FUNCTION':
            if stack:
                stack.pop()
            stack.append('<function>')

    for const in co.co_consts:
        if isinstance(const, types.CodeType):
            lines.append('')
            lines.extend(_decompile_code_object(const, indent=indent + (0 if co.co_name == '<module>' else 1), depth=depth + 1))
    return lines


def analyze_pyc_file(path: str, data: bytes) -> dict[str, Any] | None:
    """Disassemble & reconstruct Python pseudo-source from a PEP-552 `.pyc` bytecode file."""
    if len(data) < 16 or data[2:4] != b'\r\n':
        return None
    magic_hex = data[:4].hex()
    # Try optional external `pycdc` first
    ext_src = None
    pycdc = shutil.which('pycdc')
    if pycdc:
        try:
            run = subprocess.run([pycdc, path], capture_output=True, text=True, timeout=20, errors='replace')
            if run.returncode == 0 and run.stdout.strip():
                ext_src = run.stdout[:65536]
        except Exception:
            ext_src = None

    co = None
    marshal_error = None
    for hdr_len in (16, 12, 8):
        try:
            obj = marshal.loads(data[hdr_len:])
            if isinstance(obj, types.CodeType):
                co = obj
                break
        except Exception as exc:
            marshal_error = str(exc)

    if co is None and ext_src is None:
        return {
            'language': 'Python (.pyc)',
            'engine': 'ig5-pyc-header-only',
            'magicHex': magic_hex,
            'error': f'marshal.loads failed (likely different CPython bytecode version; install pycdc for cross-version decompilation): {marshal_error}',
        }

    disasm_rows = []
    constants = []
    names = []
    nested_funcs = []
    pseudo = ext_src
    if co is not None:
        for ins in dis.get_instructions(co):
            disasm_rows.append({'offset': ins.offset, 'opname': ins.opname, 'argrepr': ins.argrepr})
            if len(disasm_rows) >= 256:
                break
        constants = [repr(c)[:160] for c in co.co_consts if not isinstance(c, types.CodeType)][:128]
        names = list(co.co_names)[:128]
        nested_funcs = [c.co_name for c in co.co_consts if isinstance(c, types.CodeType)][:128]
        if pseudo is None:
            pseudo = '\n'.join(_decompile_code_object(co))

    return {
        'language': 'Python (.pyc)',
        'engine': 'pycdc-external' if ext_src else 'ig5-pyc-builtin-v1',
        'magicHex': magic_hex,
        'filename': co.co_filename if co else None,
        'names': names,
        'constants': constants,
        'functions': nested_funcs,
        'disassembly': disasm_rows,
        'pseudoSource': (pseudo or '')[:32768],
    }


# ---- 4. Flutter / Dart AOT (`libapp.so`) Inspector (Blutter-inspired) ----------------

def analyze_flutter_aot(data: bytes) -> dict[str, Any] | None:
    """Inspect Flutter/Dart AOT snapshot binaries (`libapp.so`) and generate Frida hook templates."""
    if b'_kDartVmSnapshotInstructions' not in data and b'_kDartIsolateSnapshotData' not in data:
        return None
    ver_m = re.search(rb'(\d+\.\d+\.\d+\s+\([a-z]+\)[^\x00]{0,60})', data)
    dart_strs = sorted({
        m.group().decode('ascii', errors='replace')
        for m in re.finditer(rb'(?:package:[a-zA-Z0-9_./-]{3,100}|dart:[a-z_]{2,32}|https?://[a-zA-Z0-9._:/?=&%-]{4,120})', data)
    })[:128]
    symbols = [s for s in ('_kDartVmSnapshotData', '_kDartVmSnapshotInstructions', '_kDartIsolateSnapshotData', '_kDartIsolateSnapshotInstructions') if s.encode() in data]
    frida_ssl_template = (
        "// IG5 Flutter/Dart AOT Frida Hook Scaffold\n"
        "const mod = Process.findModuleByName('libflutter.so') || Process.findModuleByName('libapp.so');\n"
        "if (mod) { console.log('[IG5] Flutter module base:', mod.base, 'size:', mod.size); }\n"
    )
    return {
        'language': 'Flutter / Dart AOT',
        'engine': 'ig5-blutter-builtin-v1',
        'dartSdkHint': ver_m.group(1).decode('ascii', errors='replace') if ver_m else None,
        'snapshotSymbols': symbols,
        'packagesAndUrls': dart_strs,
        'fridaScaffold': frida_ssl_template,
        'externalBlutterAvailable': bool(shutil.which('blutter')),
    }


# ---- 5. React Native Hermes (`.hbc`) Bytecode Parser (`hermes-dec`-inspired) ---------

HERMES_MAGIC = 0x1F1903C103BC1FC6


def analyze_hermes_bytecode(data: bytes) -> dict[str, Any] | None:
    """Parse React Native Hermes `.hbc` header, function count, and string table."""
    if len(data) < 96:
        return None
    magic = struct.unpack_from('<Q', data, 0)[0]
    if magic != HERMES_MAGIC:
        return None
    version = struct.unpack_from('<I', data, 8)[0]
    sha1_hex = data[12:32].hex()
    file_len, global_idx, func_count, str_kind_count, ident_count, str_count, overflow_str_count, str_storage_size = struct.unpack_from('<8I', data, 32)
    ascii_strings = sorted({
        m.group().decode('ascii', errors='replace')
        for m in re.finditer(rb'[\x20-\x7e]{5,120}', data[96:min(len(data), 524288)])
    })[:160]
    return {
        'language': 'React Native (Hermes .hbc)',
        'engine': 'ig5-hermes-builtin-v1',
        'hermesVersion': version,
        'sourceSha1': sha1_hex,
        'declaredFileLength': file_len,
        'globalCodeIndex': global_idx,
        'functionCount': func_count,
        'stringCount': str_count,
        'identifierCount': ident_count,
        'overflowStringCount': overflow_str_count,
        'stringStorageSize': str_storage_size,
        'sampleStrings': ascii_strings,
    }


# ---- 6. Rust Symbol Demangler (v0 `_R...` + Legacy `_ZN...E`) ------------------------

def demangle_rust_symbol(sym: str) -> str:
    """Demangle common Rust legacy (`_ZN...17h...E`) and v0 (`_R...`) symbols in pure Python."""
    if sym.startswith(('_ZN', '__ZN')) and sym.endswith('E'):
        body = sym[4 if sym.startswith('__ZN') else 3:-1]
        parts = []
        i = 0
        while i < len(body):
            m = re.match(r'(\d+)', body[i:])
            if not m:
                break
            length = int(m.group(1))
            i += len(m.group(1))
            seg = body[i:i + length]
            i += length
            seg = seg.replace('$LT$', '<').replace('$GT$', '>').replace('$C$', ',').replace('$u20$', ' ').replace('$RF$', '&').replace('$BP$', '*').replace('..', '::')
            parts.append(seg)
        if parts and re.fullmatch(r'h[0-9a-f]{16}', parts[-1]):
            parts = parts[:-1]
        return '::'.join(parts) if parts else sym
    if sym.startswith('_R'):
        # Extract readable identifier segments from Rust v0 mangled symbol
        idents = [m.group(2) for m in re.finditer(r'(\d+)([A-Za-z_][A-Za-z0-9_]{1,64})', sym[2:])]
        if idents:
            return '::'.join(idents)
    return sym


def analyze_rust_binary(data: bytes) -> dict[str, Any] | None:
    """Extract rustc version, cargo crate paths, and demangled Rust symbols."""
    rustc_m = re.search(rb'rustc/([0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.]+)?|[0-9a-f]{40})', data)
    if not rustc_m and b'rust_begin_unwind' not in data and b'core::panicking' not in data:
        return None
    crates = sorted({
        m.group(1).decode('utf-8', errors='replace')
        for m in re.finditer(rb'registry[/\\]src[/\\][^/\\\x00]+[/\\]([a-zA-Z0-9_.-]{2,80})', data)
    })[:128]
    raw_syms = sorted({
        m.group().decode('ascii', errors='replace')
        for m in re.finditer(rb'(?:__?ZN[0-9A-Za-z_$]+17h[0-9a-f]{16}E|_R[0-9A-Za-z_]{8,160})', data)
    })[:200]
    demangled = [{'mangled': s, 'demangled': demangle_rust_symbol(s)} for s in raw_syms]
    return {
        'language': 'Rust',
        'engine': 'ig5-rust-builtin-v1',
        'rustcHint': rustc_m.group(1).decode('ascii', errors='replace') if rustc_m else None,
        'crates': crates,
        'symbolsCount': len(demangled),
        'symbols': demangled[:120],
    }


# ---- Unified Entry Point -------------------------------------------------------------

def analyze_modern_target(path: str, *, kind: str = 'auto') -> dict[str, Any]:
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f'Target file not found: {p}')
    size = p.stat().st_size
    if size > 128 * 1024 * 1024:
        raise ValueError('Target exceeds 128 MiB modern_lang_re static limit')
    data = p.read_bytes()
    results: dict[str, Any] = {}

    if kind in ('auto', 'pyc') or p.suffix.lower() == '.pyc':
        r = analyze_pyc_file(str(p), data)
        if r is not None:
            results['python'] = r
    if kind in ('auto', 'hermes') or p.suffix.lower() == '.hbc':
        r = analyze_hermes_bytecode(data)
        if r is not None:
            results['hermes'] = r
    if kind in ('auto', 'dotnet'):
        r = analyze_dotnet_assembly(str(p), data)
        if r is not None:
            results['dotnet'] = r
    if kind in ('auto', 'go'):
        r = analyze_go_binary(data)
        if r is not None:
            results['go'] = r
    if kind in ('auto', 'flutter'):
        r = analyze_flutter_aot(data)
        if r is not None:
            results['flutter'] = r
    if kind in ('auto', 'rust'):
        r = analyze_rust_binary(data)
        if r is not None:
            results['rust'] = r

    return {
        'schema': SCHEMA,
        'path': str(p),
        'size': size,
        'detectedRuntimes': sorted(results.keys()),
        'results': results,
        'executionPerformed': False,
    }


def main():
    req = json.loads(sys.stdin.read() or '{}')
    try:
        out = analyze_modern_target(req['path'], kind=req.get('kind', 'auto'))
        sys.stdout.write(json.dumps({'ok': True, 'report': out}, ensure_ascii=False))
    except Exception as exc:
        sys.stdout.write(json.dumps({'ok': False, 'error': {'code': 'LANG_RE_FAILED', 'message': str(exc)}}))
    sys.stdout.flush()


if __name__ == '__main__':
    main()
