#!/usr/bin/env python3
"""Exporter converting validated IG5 AArch64 Stalker traces into xdec tracedb v6 layout.

Strict invariants:
- ONLY accepts AArch64 (`arm64` / `aarch64`) traces. Explicitly rejects x86/x86-64/x64dbg
  recordings (`TRACEDB_UNSUPPORTED_ARCH`).
- Requires `targetSha256`, `moduleBase`, at least one `callgraph` invocation entry
  (`TRACEDB_MISSING_CALLGRAPH`), and bounded trace/flow rows.
- Emits deterministic tracedb v6 directory layout:
    manifest.json
    thr_00000001/seg_00000001/trace.row
    thr_00000001/seg_00000001/callgraph.row
    thr_00000001/seg_00000001/flow.row
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path

SHA256_RE = re.compile(r'^[a-f0-9]{64}$')
MAX_TRACE_ROWS = 200000
MAX_FLOW_ROWS = 200000
MAX_CALLGRAPH_ROWS = 16384


def _parse_int(val, label: str) -> int:
    if isinstance(val, bool):
        raise ValueError(f'{label} must be an integer or hex string')
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        return int(val, 0)
    raise ValueError(f'{label} must be an integer or hex string')


def export_tracedb_v6(trace_doc: dict, output_dir: str) -> dict:
    if not isinstance(trace_doc, dict):
        raise ValueError('trace_doc must be a JSON object')
    arch = str(trace_doc.get('arch') or '').lower()
    if arch not in ('arm64', 'aarch64'):
        raise ValueError(
            f'TRACEDB_UNSUPPORTED_ARCH: xdec --engine tracedb only supports AArch64 traces, got "{arch}"'
        )
    target_sha = str(trace_doc.get('targetSha256') or '')
    if not SHA256_RE.match(target_sha):
        raise ValueError('TRACEDB_INVALID_TARGET_SHA: valid 64-hex targetSha256 is required')

    module_base = _parse_int(trace_doc.get('moduleBase'), 'moduleBase')
    module_name = str(trace_doc.get('moduleName') or 'target.so')
    thread_id = _parse_int(trace_doc.get('threadId', 1), 'threadId')

    callgraph = trace_doc.get('callgraph')
    if not isinstance(callgraph, list) or not callgraph:
        raise ValueError('TRACEDB_MISSING_CALLGRAPH: tracedb v6 requires at least one callgraph invocation')
    if len(callgraph) > MAX_CALLGRAPH_ROWS:
        raise ValueError(f'callgraph exceeds {MAX_CALLGRAPH_ROWS} rows')

    events = trace_doc.get('events') or []
    flows = trace_doc.get('flows') or []
    if not isinstance(events, list) or not events:
        raise ValueError('TRACEDB_EMPTY_TRACE: at least one AArch64 instruction event is required')
    if len(events) > MAX_TRACE_ROWS:
        raise ValueError(f'trace events exceed {MAX_TRACE_ROWS} limit')
    if not isinstance(flows, list) or len(flows) > MAX_FLOW_ROWS:
        raise ValueError(f'flow rows exceed {MAX_FLOW_ROWS} limit')

    out_root = Path(output_dir).resolve()
    seg_dir = out_root / 'thr_00000001' / 'seg_00000001'
    seg_dir.mkdir(parents=True, exist_ok=True)

    trace_lines = []
    for idx, ev in enumerate(events):
        pc = _parse_int(ev['pc'] if isinstance(ev, dict) else ev, f'events[{idx}].pc')
        offset = pc - module_base if pc >= module_base else pc
        if offset < 0:
            raise ValueError(f'events[{idx}] pc {hex(pc)} below moduleBase {hex(module_base)}')
        trace_lines.append(json.dumps({
            'seq': idx,
            'tid': thread_id,
            'pc_offset': hex(offset),
            'pc_runtime': hex(module_base + offset),
        }))

    callgraph_lines = []
    for idx, cg in enumerate(callgraph):
        if not isinstance(cg, dict) or 'callee' not in cg:
            raise ValueError(f'TRACEDB_INVALID_CALLGRAPH: callgraph[{idx}] requires callee')
        callee_rt = _parse_int(cg['callee'], f'callgraph[{idx}].callee')
        callsite_rt = _parse_int(cg.get('callsite', callee_rt), f'callgraph[{idx}].callsite')
        callgraph_lines.append(json.dumps({
            'seq': idx,
            'tid': thread_id,
            'callsite': hex(callsite_rt),
            'callee': hex(callee_rt),
            'enterSeq': int(cg.get('enterSeq', 0)),
            'leaveSeq': int(cg.get('leaveSeq', len(events) - 1)),
        }))

    flow_lines = []
    if flows:
        for idx, fl in enumerate(flows):
            src = _parse_int(fl['from'], f'flows[{idx}].from')
            dst = _parse_int(fl['to'], f'flows[{idx}].to')
            kind = str(fl.get('kind') or 'branch')
            flow_lines.append(json.dumps({
                'seq': idx,
                'tid': thread_id,
                'from_offset': hex(src - module_base if src >= module_base else src),
                'to_offset': hex(dst - module_base if dst >= module_base else dst),
                'kind': kind,
            }))
    else:
        # Derive conservative sequential flow edges from ordered trace offsets
        for idx in range(len(events) - 1):
            a = _parse_int(events[idx]['pc'] if isinstance(events[idx], dict) else events[idx], 'pc')
            b = _parse_int(events[idx + 1]['pc'] if isinstance(events[idx + 1], dict) else events[idx + 1], 'pc')
            flow_lines.append(json.dumps({
                'seq': idx,
                'tid': thread_id,
                'from_offset': hex(a - module_base if a >= module_base else a),
                'to_offset': hex(b - module_base if b >= module_base else b),
                'kind': 'observed-step',
            }))

    trace_path = seg_dir / 'trace.row'
    cg_path = seg_dir / 'callgraph.row'
    flow_path = seg_dir / 'flow.row'
    trace_path.write_text('\n'.join(trace_lines) + '\n', encoding='utf-8')
    cg_path.write_text('\n'.join(callgraph_lines) + '\n', encoding='utf-8')
    flow_path.write_text('\n'.join(flow_lines) + '\n', encoding='utf-8')

    file_hashes = {}
    for p in (trace_path, cg_path, flow_path):
        rel = p.relative_to(out_root).as_posix()
        raw = p.read_bytes()
        file_hashes[rel] = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

    manifest = {
        'schema': 'ig5-tracedb-v6',
        'version': 6,
        'arch': 'aarch64',
        'moduleName': module_name,
        'targetSha256': target_sha,
        'moduleBase': hex(module_base),
        'threadId': thread_id,
        'counts': {
            'traceRows': len(trace_lines),
            'callgraphRows': len(callgraph_lines),
            'flowRows': len(flow_lines),
        },
        'files': file_hashes,
        'partial': True,
        'unseenPathsExcluded': True,
    }
    manifest_bytes = (json.dumps(manifest, indent=2) + '\n').encode('utf-8')
    manifest_path = out_root / 'manifest.json'
    manifest_path.write_bytes(manifest_bytes)

    return {
        'ok': True,
        'schema': 'ig5-tracedb-export-v1',
        'tracedbVersion': 6,
        'tracedbDir': str(out_root),
        'manifestSha256': hashlib.sha256(manifest_bytes).hexdigest(),
        'targetSha256': target_sha,
        'moduleBase': hex(module_base),
        'counts': manifest['counts'],
        'partial': True,
        'unseenPathsExcluded': True,
        'nativeTargetExecuted': False,
    }


def main() -> int:
    req = json.loads(sys.stdin.read())
    res = export_tracedb_v6(req['trace'], req['outputDir'])
    sys.stdout.write(json.dumps(res, ensure_ascii=True) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
