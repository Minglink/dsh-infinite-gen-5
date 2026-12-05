"""High-speed compact binary trace recorder (.ig5trace) for x64dbg.

Bypasses per-step Triton instantiation so packed / VMP / SP targets can record
up to 50,000 steps into a compact binary stream (52 bytes/frame) with optional
main-module filtering (skipping system DLL internals).
"""
from __future__ import annotations

import hashlib
import struct
import time
import uuid
from pathlib import Path

MAGIC = b'IG5TRC01'
HEADER_FMT = '<8sIIQQ'   # magic(8), version(4), bits(4), mainBase(8), mainSize(8) = 32 bytes
FRAME_FMT = '<QQQQQQ'    # rip, rsp, rax, rcx, rdx, rflags = 48 bytes
MAX_FAST_STEPS = 50_000


def write_fast_trace(path, frames, *, bits=64, main_base=0, main_size=0):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    buf = bytearray()
    buf.extend(struct.pack(HEADER_FMT, MAGIC, 1, int(bits), int(main_base), int(main_size)))
    for fr in frames:
        buf.extend(struct.pack(
            FRAME_FMT,
            int(fr['rip']) & 0xFFFFFFFFFFFFFFFF,
            int(fr['rsp']) & 0xFFFFFFFFFFFFFFFF,
            int(fr['rax']) & 0xFFFFFFFFFFFFFFFF,
            int(fr['rcx']) & 0xFFFFFFFFFFFFFFFF,
            int(fr['rdx']) & 0xFFFFFFFFFFFFFFFF,
            int(fr['rflags']) & 0xFFFFFFFFFFFFFFFF,
        ))
    raw = bytes(buf)
    p.write_bytes(raw)
    return {'path': str(p), 'bytes': len(raw), 'frameCount': len(frames), 'sha256': hashlib.sha256(raw).hexdigest()}


def read_fast_trace(path, *, limit=None):
    raw = Path(path).read_bytes()
    hdr_size = struct.calcsize(HEADER_FMT)
    frm_size = struct.calcsize(FRAME_FMT)
    if len(raw) < hdr_size or raw[:8] != MAGIC:
        raise ValueError('Invalid .ig5trace header')
    _, version, bits, main_base, main_size = struct.unpack_from(HEADER_FMT, raw, 0)
    payload_len = len(raw) - hdr_size
    if payload_len % frm_size != 0:
        raise ValueError('Truncated .ig5trace frame payload')
    total = payload_len // frm_size
    count = min(total, int(limit)) if limit is not None else total
    frames = []
    for i in range(count):
        rip, rsp, rax, rcx, rdx, rflags = struct.unpack_from(FRAME_FMT, raw, hdr_size + i * frm_size)
        frames.append({
            'rip': hex(rip), 'rsp': hex(rsp), 'rax': hex(rax),
            'rcx': hex(rcx), 'rdx': hex(rdx), 'rflags': hex(rflags),
        })
    return {
        'version': version, 'bits': bits, 'mainBase': hex(main_base), 'mainSize': main_size,
        'totalFrames': total, 'returnedFrames': len(frames), 'frames': frames,
    }


def record_fast(adapter, params):
    """Record compact binary trace frames without per-step Triton overhead."""
    max_steps = int(params.get('count') or params.get('max_steps') or 2000)
    if not 1 <= max_steps <= MAX_FAST_STEPS:
        raise ValueError(f'fast_trace max_steps must be 1..{MAX_FAST_STEPS}')
    skip_external = bool(params.get('skip_system_dlls', True))
    until_ea = int(str(params['until']), 0) if params.get('until') else None
    bits = adapter.target['bits']
    main_base = adapter.evaluate('mod.main()')
    main_size = adapter.evaluate(f'mod.size({hex(main_base)})')
    main_end = main_base + main_size
    ip_name = 'rip' if bits == 64 else 'eip'
    sp_name = 'rsp' if bits == 64 else 'esp'
    ax_name = 'rax' if bits == 64 else 'eax'
    cx_name = 'rcx' if bits == 64 else 'ecx'
    dx_name = 'rdx' if bits == 64 else 'edx'

    frames = []
    skipped_external = 0
    started = time.monotonic()
    deadline = started + float(params.get('timeout', 40))
    stop_reason = 'max-steps'

    for _ in range(max_steps):
        adapter.check()
        if time.monotonic() >= deadline:
            stop_reason = 'timeout'
            break
        dump = adapter.call('get_regs').context.model_dump()
        rip = int(dump.get(ip_name, 0))
        in_main = main_base <= rip < main_end
        if in_main or not skip_external:
            frames.append({
                'rip': rip,
                'rsp': int(dump.get(sp_name, 0)),
                'rax': int(dump.get(ax_name, 0)),
                'rcx': int(dump.get(cx_name, 0)),
                'rdx': int(dump.get(dx_name, 0)),
                'rflags': int(dump.get('eflags', 0)),
            })
        else:
            skipped_external += 1
        if until_ea is not None and rip == until_ea:
            stop_reason = 'reached-until'
            break
        mark = adapter.event_seq
        if not adapter.call('cmd_sync', 'sti'):
            stop_reason = 'step-rejected'
            break
        res = adapter.wait_state(mark, 'suspended')
        if res.get('state') != 'suspended':
            stop_reason = f'state-{res.get("state")}'
            break

    trace_dir = adapter.state_root / 'traces'
    out_file = trace_dir / f'fast-{uuid.uuid4().hex}.ig5trace'
    written = write_fast_trace(out_file, frames, bits=bits, main_base=main_base, main_size=main_size)
    return {
        'ok': True,
        'op': 'trace',
        'fastTrace': True,
        'stopReason': stop_reason,
        'recordedFrames': len(frames),
        'skippedExternalSteps': skipped_external,
        'elapsedMs': int((time.monotonic() - started) * 1000),
        'traceFile': written,
        **adapter.state(),
    }
