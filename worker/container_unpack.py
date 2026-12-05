"""Static zero-execution container & bundle extractors for `ig5_package action=unpack`:
1. PyInstaller CArchive (`MEI\\x0c\\x0b\\x0a\\x0b\\x0e`) + PYZ + PEP-552 `.pyc` magic header restoration
2. Electron `.asar` Chromium Pickle archives
3. `.NET` 5/6/7/8 Single-File AppHost Bundles (`BundleHeader` 32-byte SHA-256 marker + Deflate)
"""
from __future__ import annotations

import json
import os
import struct
import zlib

from firmware_io import FirmwareError, safe_relative, sha256_bytes, unique_path

PYINSTALLER_MAGIC = b'MEI\x0c\x0b\x0a\x0b\x0e'

# Official .NET Single-File Host 32-byte bundle marker (dotnet/runtime BundleHeaderPlaceholder)
DOTNET_BUNDLE_MARKER = bytes((
    0x8B, 0x12, 0x02, 0xB9, 0x6A, 0x61, 0x20, 0x38,
    0x72, 0x7B, 0x93, 0x02, 0x14, 0xD7, 0xA0, 0xD2,
    0x13, 0xF5, 0xB9, 0xE6, 0xEF, 0xAE, 0x33, 0x18,
    0xEE, 0x3B, 0x2D, 0xCE, 0x24, 0xB3, 0x6A, 0xAE,
))

# Python version -> CPython `.pyc` 4-byte magic number for PEP-552 header reconstruction
PYC_MAGICS = {
    (3, 8): b'\x55\x0d\x0d\x0a',
    (3, 9): b'\x61\x0d\x0d\x0a',
    (3, 10): b'\x6f\x0d\x0d\x0a',
    (3, 11): b'\xa7\x0d\x0d\x0a',
    (3, 12): b'\xcb\x0d\x0d\x0a',
    (3, 13): b'\xf3\x0d\x0d\x0a',
}


def _pyc_header(pyver: int, pyz_magic: bytes | None = None) -> bytes:
    if pyz_magic and len(pyz_magic) == 4:
        magic = pyz_magic
    else:
        maj = pyver // 100 if pyver >= 100 else pyver // 10
        minor = pyver % 100 if pyver >= 100 else pyver % 10
        magic = PYC_MAGICS.get((maj, minor), PYC_MAGICS[(3, 11)])
    # PEP 552: 4B magic + 4B bitfield(0) + 4B timestamp(0) + 4B source_size(0) = 16 bytes
    return magic + b'\x00' * 12


def _bounded_zlib_decompress(raw: bytes, max_bytes: int, wbits: int = zlib.MAX_WBITS) -> bytes:
    dobj = zlib.decompressobj(wbits)
    out = dobj.decompress(raw, max_bytes + 1)
    if len(out) > max_bytes or dobj.unconsumed_tail:
        raise ValueError(f'decompressed output exceeds limit ({max_bytes} bytes)')
    out += dobj.flush()
    if len(out) > max_bytes:
        raise ValueError(f'decompressed output exceeds limit ({max_bytes} bytes)')
    return out


def _emit_file(ctx, root: str | None, taken: set, rel_name: str, data: bytes, label: str, listing: list) -> None:
    rel, _ = safe_relative(rel_name)
    if not rel:
        return
    if len(listing) < 200:
        listing.append({'path': rel, 'size': len(data), 'type': 'file'})
    if root is not None and getattr(ctx, 'out_root', None):
        target, _ = unique_path(root, rel, taken)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        ctx.budget.take_file(len(data))
        with open(target, 'wb') as fh:
            fh.write(data)
        ctx.written.append({
            'path': os.path.relpath(target, ctx.out_root).replace('\\', '/'),
            'size': len(data),
            'sha256': sha256_bytes(data),
            'origin': label,
        })


# ---- 1. Electron ASAR ------------------------------------------------------------------------------------------------

def try_scan_asar(src, ctx, extract_dir: str | None) -> dict | None:
    if src.size < 24:
        return None
    hdr = src.read(0, 16)
    if len(hdr) < 16:
        return None
    p1_size, hdr_total, hdr_payload, json_len = struct.unpack('<IIII', hdr)
    if p1_size != 4 or json_len < 10 or json_len > 16 * 1024 * 1024:
        return None
    data_base = 8 + hdr_total
    if data_base > src.size or 16 + json_len > data_base + 8:
        return None
    raw_json = src.read(16, json_len)
    try:
        tree = json.loads(raw_json.rstrip(b'\x00').decode('utf-8'))
    except Exception:
        return None
    if not isinstance(tree, dict) or not isinstance(tree.get('files'), dict):
        return None

    taken, listing, counts = set(), [], {'files': 0, 'bytes': 0}

    def walk_asar(node: dict, prefix: str):
        for name, meta in (node.get('files') or {}).items():
            if not isinstance(meta, dict):
                continue
            cur = f'{prefix}/{name}' if prefix else name
            if isinstance(meta.get('files'), dict):
                walk_asar(meta, cur)
                continue
            if meta.get('unpacked') is True:
                continue
            try:
                off = int(meta.get('offset', 0))
                sz = int(meta.get('size', 0))
            except (TypeError, ValueError):
                continue
            if sz < 0 or sz > ctx.budget.limits['max_file_bytes'] or data_base + off + sz > src.size:
                ctx.skipped.append({'path': f'asar:{cur}', 'reason': 'OUT_OF_RANGE'})
                continue
            counts['files'] += 1
            counts['bytes'] += sz
            blob = src.read(data_base + off, sz)
            _emit_file(ctx, extract_dir, taken, cur, blob, f'asar:{cur}', listing)

    walk_asar(tree, '')
    ctx.budget.take_component()
    return {
        'id': ctx.budget.components,
        'format': 'electron-asar',
        'name': 'Electron ASAR archive',
        'category': 'archive',
        'offset': 0,
        'size': src.size,
        'sizeKnown': True,
        'truncated': False,
        'capabilities': ['extract'],
        'meta': {'headerBytes': json_len, 'dataBase': data_base},
        'filesystem': {
            'files': counts['files'],
            'directories': 0,
            'symlinks': 0,
            'devices': 0,
            'other': 0,
            'totalFileBytes': counts['bytes'],
            'listing': listing,
            'listingTruncated': counts['files'] > len(listing),
            'interesting': {},
            'executables': [],
            'unreadable': 0,
        },
        'notes': ['Electron ASAR Chromium Pickle archive unpacked statically without code execution.'],
        'children': [],
    }


# ---- 2. PyInstaller CArchive (`MEI`) ---------------------------------------------------------------------------------

def try_scan_pyinstaller(src, ctx, extract_dir: str | None) -> dict | None:
    tail_len = min(src.size, 65536 + 88)
    tail = src.read(src.size - tail_len, tail_len)
    cookie_pos = tail.rfind(PYINSTALLER_MAGIC)
    if cookie_pos < 0:
        return None
    abs_cookie = src.size - tail_len + cookie_pos
    rem = src.read(abs_cookie, min(96, src.size - abs_cookie))
    # PyInstaller 2.1+ cookie: 8s magic, i pkg_len, i toc_off, i toc_len, i pyver, 64s pylib_name (88 bytes)
    # PyInstaller 2.0 cookie:  8s magic, i pkg_len, i toc_off, i toc_len, i pyver (24 bytes)
    if len(rem) >= 88 and b'python' in rem[24:88].lower():
        _, pkg_len, toc_off, toc_len, pyver, pylib_raw = struct.unpack('!8siiii64s', rem[:88])
        cookie_size = 88
        pylib = pylib_raw.split(b'\x00', 1)[0].decode('ascii', errors='replace')
    elif len(rem) >= 24:
        _, pkg_len, toc_off, toc_len, pyver = struct.unpack('!8siiii', rem[:24])
        cookie_size = 24
        pylib = ''
    else:
        return None

    overlay_start = abs_cookie + cookie_size - pkg_len
    if overlay_start < 0 or toc_off < 0 or toc_len <= 0 or toc_len > 16 * 1024 * 1024:
        return None
    abs_toc = overlay_start + toc_off
    if abs_toc + toc_len > src.size:
        return None

    toc_buf = src.read(abs_toc, toc_len)
    taken, listing = set(), []
    counts = {'files': 0, 'bytes': 0, 'scripts': []}
    cursor = 0
    while cursor + 18 <= len(toc_buf) and counts['files'] < ctx.budget.limits['max_files']:
        entry_size = struct.unpack_from('!i', toc_buf, cursor)[0]
        if entry_size < 18 or cursor + entry_size > len(toc_buf):
            break
        e_pos, d_len, u_len, c_flag, type_code = struct.unpack_from('!iiiBc', toc_buf, cursor + 4)
        raw_name = toc_buf[cursor + 18:cursor + entry_size].split(b'\x00', 1)[0]
        name = raw_name.decode('utf-8', errors='replace').strip() or f'entry_{counts["files"]}'
        cursor += entry_size

        blob_off = overlay_start + e_pos
        if d_len < 0 or blob_off < 0 or blob_off + d_len > src.size or u_len > ctx.budget.limits['max_file_bytes']:
            ctx.skipped.append({'path': f'pyinstaller:{name}', 'reason': 'OUT_OF_RANGE'})
            continue
        raw_item = src.read(blob_off, d_len)
        if c_flag == 1:
            try:
                data = _bounded_zlib_decompress(raw_item, ctx.budget.limits['max_file_bytes'])
            except Exception as err:
                ctx.skipped.append({'path': f'pyinstaller:{name}', 'reason': f'ZLIB: {err}'})
                continue
        else:
            data = raw_item

        out_name = name
        if type_code == b's':
            # Entry-point Python script bytecode -> restore 16-byte PEP-552 .pyc header!
            if not out_name.endswith('.pyc'):
                out_name += '.pyc'
            if data[:4] not in PYC_MAGICS.values():
                data = _pyc_header(pyver) + data
            counts['scripts'].append(out_name)
        elif type_code in (b'm', b'M') and not out_name.endswith('.pyc'):
            out_name += '.pyc'

        counts['files'] += 1
        counts['bytes'] += len(data)
        _emit_file(ctx, extract_dir, taken, out_name, data, f'pyinstaller:{out_name}', listing)

    if counts['files'] == 0:
        return None
    ctx.budget.take_component()
    return {
        'id': ctx.budget.components,
        'format': 'pyinstaller-carchive',
        'name': 'PyInstaller CArchive',
        'category': 'archive',
        'offset': overlay_start,
        'size': pkg_len,
        'sizeKnown': True,
        'truncated': False,
        'capabilities': ['extract'],
        'meta': {'pythonVersion': pyver, 'pythonLib': pylib, 'entryScripts': counts['scripts']},
        'filesystem': {
            'files': counts['files'],
            'directories': 0,
            'symlinks': 0,
            'devices': 0,
            'other': 0,
            'totalFileBytes': counts['bytes'],
            'listing': listing,
            'listingTruncated': counts['files'] > len(listing),
            'interesting': {'entry-scripts': counts['scripts'][:25]} if counts['scripts'] else {},
            'executables': [],
            'unreadable': 0,
        },
        'notes': [f'PyInstaller CArchive unpacked statically (Python {pyver}, PEP-552 .pyc headers restored on entry scripts).'],
        'children': [],
    }


# ---- 3. .NET Single-File Bundle --------------------------------------------------------------------------------------

def try_scan_dotnet_bundle(src, ctx, extract_dir: str | None) -> dict | None:
    scan_len = min(src.size, 16 * 1024 * 1024)
    # AppHost stub sits near the start of the PE; scan first 4 MiB + last 1 MiB
    head = src.read(0, min(src.size, 4 * 1024 * 1024))
    pos = head.find(DOTNET_BUNDLE_MARKER)
    marker_off = pos if pos >= 8 else -1
    if marker_off < 0 and src.size > 4 * 1024 * 1024:
        tail_start = max(0, src.size - 1024 * 1024)
        tail = src.read(tail_start, src.size - tail_start)
        tpos = tail.find(DOTNET_BUNDLE_MARKER)
        if tpos >= 8:
            marker_off = tail_start + tpos
    if marker_off < 8:
        return None

    header_offset = struct.unpack('<q', src.read(marker_off - 8, 8))[0]
    if header_offset <= 0 or header_offset + 16 > src.size:
        return None

    hdr_buf = src.read(header_offset, min(4096, src.size - header_offset))
    major, minor, num_files = struct.unpack_from('<IIi', hdr_buf, 0)
    if major < 1 or major > 8 or num_files <= 0 or num_files > 4096:
        return None
    cur = 12
    # Read 7-bit encoded bundle_id string
    str_len, shift = 0, 0
    while cur < len(hdr_buf) and shift < 28:
        b = hdr_buf[cur]
        cur += 1
        str_len |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    bundle_id = hdr_buf[cur:cur + str_len].decode('utf-8', errors='replace')
    cur += str_len
    if major >= 2:
        # depsOffset(8) + depsSize(8) + runtimeconfigOffset(8) + runtimeconfigSize(8) + flags(8) = 40 bytes
        cur += 40

    manifest_buf = src.read(header_offset + cur, min(512 * 1024, src.size - (header_offset + cur)))
    mcur = 0
    taken, listing = set(), []
    counts = {'files': 0, 'bytes': 0}

    for _ in range(num_files):
        entry_hdr_len = 25 if major >= 6 else 17
        if mcur + entry_hdr_len > len(manifest_buf):
            break
        if major >= 6:
            f_off, f_sz, c_sz, f_type = struct.unpack_from('<qqqB', manifest_buf, mcur)
        else:
            f_off, f_sz, f_type = struct.unpack_from('<qqB', manifest_buf, mcur)
            c_sz = 0
        mcur += entry_hdr_len
        plen, pshift = 0, 0
        while mcur < len(manifest_buf) and pshift < 28:
            b = manifest_buf[mcur]
            mcur += 1
            plen |= (b & 0x7F) << pshift
            if (b & 0x80) == 0:
                break
            pshift += 7
        rel_path = manifest_buf[mcur:mcur + plen].decode('utf-8', errors='replace')
        mcur += plen
        raw_sz = c_sz if c_sz > 0 else f_sz
        if f_off < 0 or raw_sz < 0 or f_off + raw_sz > src.size or f_sz > ctx.budget.limits['max_file_bytes']:
            ctx.skipped.append({'path': f'dotnet-bundle:{rel_path}', 'reason': 'OUT_OF_RANGE'})
            continue
        blob = src.read(f_off, raw_sz)
        if c_sz > 0:
            try:
                blob = _bounded_zlib_decompress(blob, ctx.budget.limits['max_file_bytes'], -zlib.MAX_WBITS)
            except Exception as err:
                ctx.skipped.append({'path': f'dotnet-bundle:{rel_path}', 'reason': f'DEFLATE: {err}'})
                continue
        counts['files'] += 1
        counts['bytes'] += len(blob)
        _emit_file(ctx, extract_dir, taken, rel_path, blob, f'dotnet-bundle:{rel_path}', listing)

    if counts['files'] == 0:
        return None
    ctx.budget.take_component()
    return {
        'id': ctx.budget.components,
        'format': 'dotnet-singlefile-bundle',
        'name': '.NET Single-File Bundle',
        'category': 'archive',
        'offset': header_offset,
        'size': src.size - header_offset,
        'sizeKnown': True,
        'truncated': False,
        'capabilities': ['extract'],
        'meta': {'bundleVersion': f'{major}.{minor}', 'bundleId': bundle_id, 'declaredFiles': num_files},
        'filesystem': {
            'files': counts['files'],
            'directories': 0,
            'symlinks': 0,
            'devices': 0,
            'other': 0,
            'totalFileBytes': counts['bytes'],
            'listing': listing,
            'listingTruncated': counts['files'] > len(listing),
            'interesting': {},
            'executables': [],
            'unreadable': 0,
        },
        'notes': [f'.NET Single-File Bundle v{major}.{minor} ({bundle_id}) unpacked statically without execution.'],
        'children': [],
    }


def scan_app_containers(src, ctx, extract_dir: str | None) -> list[dict]:
    found = []
    for probe in (try_scan_asar, try_scan_pyinstaller, try_scan_dotnet_bundle):
        try:
            comp = probe(src, ctx, extract_dir)
            if comp is not None:
                found.append(comp)
        except FirmwareError:
            raise
        except Exception:
            continue
    return found
