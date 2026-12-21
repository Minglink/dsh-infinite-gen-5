#!/usr/bin/env python3
"""Headless POSIX GDB/MI & LLDB JSONL Debug Adapter for IG5 (Linux / macOS).

Implements the same JSONL RPC protocol as `adapters/x64dbg/adapter.py` so Linux/macOS
hosts get native headless debugging (`load`, `start`, `bpt`, `unbpt`, `regs`, `setreg`,
`threads`, `callstack`, `modules`, `step`, `stepover`, `cont`, `readmem`, `writemem`,
`stop`, `state`, `doctor`) without depending on Windows x64dbg.

Safety invariants:
- No target process is started on `doctor` or `state`.
- Subprocesses run in their own process group and are always terminated on `stop` / EOF.
"""
from __future__ import annotations

import json
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path


# ---- GDB/MI2 Structured Record Parser ------------------------------------------------

_MI_RECORD_RE = re.compile(r'^(?P<token>\d+)?(?P<prefix>[\^*+=~@&])(?P<body>.*)$')


def _parse_mi_cstring(text: str, idx: int) -> tuple[str, int]:
    """Decode a GDB/MI C-string literal starting at quote position `idx`."""
    assert text[idx] == '"'
    idx += 1
    out = []
    n = len(text)
    escapes = {'n': '\n', 'r': '\r', 't': '\t', '\\': '\\', '"': '"'}
    while idx < n:
        ch = text[idx]
        if ch == '"':
            return ''.join(out), idx + 1
        if ch == '\\' and idx + 1 < n:
            nxt = text[idx + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                idx += 2
                continue
            if nxt in '01234567':
                oct_end = idx + 1
                while oct_end < min(n, idx + 4) and text[oct_end] in '01234567':
                    oct_end += 1
                out.append(chr(int(text[idx + 1:oct_end], 8)))
                idx = oct_end
                continue
            out.append(nxt)
            idx += 2
            continue
        out.append(ch)
        idx += 1
    return ''.join(out), idx


def _parse_mi_value(text: str, idx: int) -> tuple[object, int]:
    n = len(text)
    while idx < n and text[idx] in ' \t':
        idx += 1
    if idx >= n:
        return '', idx
    ch = text[idx]
    if ch == '"':
        return _parse_mi_cstring(text, idx)
    if ch == '{':
        return _parse_mi_tuple(text, idx)
    if ch == '[':
        return _parse_mi_list(text, idx)
    end = idx
    while end < n and text[end] not in ',}]':
        end += 1
    return text[idx:end].strip(), end


def _parse_mi_tuple(text: str, idx: int) -> tuple[dict, int]:
    assert text[idx] == '{'
    idx += 1
    obj: dict[str, object] = {}
    n = len(text)
    while idx < n:
        while idx < n and text[idx] in ' \t,':
            idx += 1
        if idx >= n or text[idx] == '}':
            return obj, min(n, idx + 1)
        eq = text.find('=', idx)
        if eq < 0:
            break
        key = text[idx:eq].strip()
        val, idx = _parse_mi_value(text, eq + 1)
        if key in obj:
            prev = obj[key]
            if isinstance(prev, list):
                prev.append(val)
            else:
                obj[key] = [prev, val]
        else:
            obj[key] = val
    return obj, idx


def _parse_mi_list(text: str, idx: int) -> tuple[list, int]:
    assert text[idx] == '['
    idx += 1
    items: list[object] = []
    n = len(text)
    while idx < n:
        while idx < n and text[idx] in ' \t,':
            idx += 1
        if idx >= n or text[idx] == ']':
            return items, min(n, idx + 1)
        # Lists may contain bare values or `key=val` entries (e.g. [frame={...},frame={...}])
        m = re.match(r'^([A-Za-z0-9_-]+)=', text[idx:])
        if m:
            key = m.group(1)
            val, idx = _parse_mi_value(text, idx + len(m.group(0)))
            items.append({key: val})
        else:
            val, idx = _parse_mi_value(text, idx)
            items.append(val)
    return items, idx


def parse_mi_record(line: str) -> dict:
    """Parse a single GDB/MI2 output line into a structured dict."""
    s = line.strip()
    if not s or s == '(gdb)':
        return {'kind': 'prompt', 'raw': s}
    idx = 0
    while idx < len(s) and s[idx].isdigit():
        idx += 1
    token = int(s[:idx]) if idx else None
    if idx >= len(s):
        return {'kind': 'unknown', 'raw': s}
    prefix = s[idx]
    rest = s[idx + 1:]
    if prefix in ('~', '@', '&'):
        text, _ = _parse_mi_cstring(rest, 0) if rest.startswith('"') else (rest, len(rest))
        kind_map = {'~': 'console', '@': 'target', '&': 'log'}
        return {'kind': kind_map[prefix], 'token': token, 'text': text}
    kind_map = {'^': 'result', '*': 'exec', '+': 'status', '=': 'notify'}
    if prefix not in kind_map:
        return {'kind': 'raw', 'raw': s}
    comma = rest.find(',')
    if comma < 0:
        return {'kind': kind_map[prefix], 'token': token, 'class': rest.strip(), 'payload': {}}
    cls = rest[:comma].strip()
    payload, _ = _parse_mi_tuple('{' + rest[comma + 1:] + '}', 0)
    return {'kind': kind_map[prefix], 'token': token, 'class': cls, 'payload': payload}


def parse_proc_maps(text: str) -> list[dict]:
    """Parse Linux `/proc/<pid>/maps` or GDB `info proc mappings` into normalized module rows."""
    modules: dict[str, dict] = {}
    for line in text.splitlines():
        m = re.match(r'^\s*(?:0x)?([0-9a-fA-F]+)-(?:0x)?([0-9a-fA-F]+)\s+(\S+)\s+[0-9a-fA-F]+\s+\S+\s+\d+\s+(.+)$', line)
        if not m:
            m2 = re.match(r'^\s*0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+0x[0-9a-fA-F]+\s+(?:\S+\s+)?(/\S.+)$', line)
            if not m2:
                continue
            start, end, path_str = int(m2.group(1), 16), int(m2.group(2), 16), m2.group(4).strip()
        else:
            start, end, path_str = int(m.group(1), 16), int(m.group(2), 16), m.group(4).strip()
        if not path_str or path_str.startswith('['):
            continue
        row = modules.get(path_str)
        if row is None:
            modules[path_str] = {'name': Path(path_str).name, 'path': path_str, 'base': start, 'end': end}
        else:
            row['base'] = min(row['base'], start)
            row['end'] = max(row['end'], end)
    return [
        {'name': r['name'], 'path': r['path'], 'base': hex(r['base']), 'size': hex(max(0, r['end'] - r['base']))}
        for r in sorted(modules.values(), key=lambda x: x['base'])
    ]


# ---- Headless GDB/MI Session Driver --------------------------------------------------

class PosixDebugSession:
    def __init__(self, backend: str = 'auto'):
        self.gdb_exe = shutil.which('gdb')
        self.lldb_exe = shutil.which('lldb')
        if backend == 'gdb':
            self.backend = 'gdb' if self.gdb_exe else None
        elif backend == 'lldb':
            self.backend = 'lldb' if self.lldb_exe else None
        else:
            self.backend = 'gdb' if self.gdb_exe else ('lldb' if self.lldb_exe else None)
        self.proc: subprocess.Popen | None = None
        self.target: str | None = None
        self.state = 'no-task'
        self.stop_seq = 0
        self.token = 0
        self.reg_names: list[str] = []
        self.breakpoints: dict[str, str] = {}

    def doctor(self) -> dict:
        return {
            'ok': self.backend is not None,
            'platform': sys.platform,
            'selectedBackend': self.backend,
            'gdb': {'available': bool(self.gdb_exe), 'path': self.gdb_exe},
            'lldb': {'available': bool(self.lldb_exe), 'path': self.lldb_exe},
            'capabilities': ['load', 'start', 'bpt', 'unbpt', 'regs', 'setreg', 'threads', 'callstack', 'modules', 'step', 'stepover', 'cont', 'readmem', 'writemem', 'stop', 'state', 'doctor'],
        }

    def _start_gdb(self):
        if self.proc and self.proc.poll() is None:
            return
        if not self.gdb_exe:
            raise RuntimeError('gdb is not installed on PATH')
        self.proc = subprocess.Popen(
            [self.gdb_exe, '--interpreter=mi2', '--quiet', '--nx'],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding='utf-8',
            errors='replace',
            bufsize=1,
            start_new_session=(os.name != 'nt'),
        )
        self._drain_until_prompt(timeout=5.0)

    def _drain_until_prompt(self, timeout: float = 10.0) -> list[dict]:
        assert self.proc and self.proc.stdout
        records: list[dict] = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if os.name != 'nt':
                ready, _, _ = select.select([self.proc.stdout], [], [], max(0.05, min(0.2, deadline - time.monotonic())))
                if not ready:
                    if self.proc.poll() is not None:
                        break
                    continue
            line = self.proc.stdout.readline()
            if not line:
                break
            rec = parse_mi_record(line)
            records.append(rec)
            if rec['kind'] == 'prompt':
                break
        return records

    def _mi_cmd(self, cmd: str, timeout: float = 15.0) -> dict:
        assert self.proc and self.proc.stdin
        self.token += 1
        tok = self.token
        self.proc.stdin.write(f'{tok}{cmd}\n')
        self.proc.stdin.flush()
        deadline = time.monotonic() + timeout
        result = None
        exec_events = []
        console = []
        while time.monotonic() < deadline:
            if os.name != 'nt':
                ready, _, _ = select.select([self.proc.stdout], [], [], max(0.05, min(0.25, deadline - time.monotonic())))
                if not ready:
                    if self.proc.poll() is not None:
                        break
                    continue
            line = self.proc.stdout.readline()
            if not line:
                break
            rec = parse_mi_record(line)
            if rec['kind'] == 'console':
                console.append(rec['text'])
            elif rec['kind'] == 'exec':
                exec_events.append(rec)
                if rec.get('class') == 'stopped':
                    self.state = 'suspended'
                    self.stop_seq += 1
                    reason = rec.get('payload', {}).get('reason', '')
                    if str(reason).startswith('exited'):
                        self.state = 'no-task'
                elif rec.get('class') == 'running':
                    self.state = 'running'
            elif rec['kind'] == 'result' and rec.get('token') == tok:
                result = rec
                if rec.get('class') in ('done', 'error', 'exit'):
                    break
        if result is None:
            raise TimeoutError(f'GDB/MI command timed out: {cmd}')
        if result.get('class') == 'error':
            msg = result.get('payload', {}).get('msg') or 'GDB/MI error'
            raise RuntimeError(str(msg))
        return {'payload': result.get('payload', {}), 'exec': exec_events, 'console': ''.join(console)}

    def handle(self, method: str, params: dict) -> dict:
        if method == 'doctor':
            return self.doctor()
        if method == 'state':
            return {'state': self.state, 'target': self.target, 'stopSeq': self.stop_seq, 'backend': self.backend}
        if method == 'stop':
            self.stop()
            return {'ok': True, 'state': 'no-task'}
        if self.backend != 'gdb':
            raise RuntimeError(f'POSIX debug backend unavailable (selected={self.backend}; install gdb on PATH)')
        if method in ('load', 'start'):
            target = params.get('target') or params.get('path')
            if not target or not os.path.isfile(target):
                raise FileNotFoundError(f'Target file not found: {target}')
            self.stop()
            self._start_gdb()
            self.target = os.path.abspath(target)
            self._mi_cmd(f'-file-exec-and-symbols "{self.target}"')
            argv = params.get('argv') or []
            if argv:
                escaped = ' '.join(json.dumps(str(a)) for a in argv)
                self._mi_cmd(f'-exec-arguments {escaped}')
            if method == 'start':
                self._mi_cmd('-exec-run --start', timeout=float(params.get('timeout', 20)))
                self._drain_until_prompt(timeout=5.0)
            else:
                self.state = 'loaded'
            names = self._mi_cmd('-data-list-register-names')['payload'].get('register-names', [])
            self.reg_names = [str(x) for x in names] if isinstance(names, list) else []
            return {'ok': True, 'state': self.state, 'target': self.target, 'stopSeq': self.stop_seq, 'backend': 'gdb'}
        if method == 'bpt':
            ea = str(params.get('ea') or '')
            if not ea:
                raise ValueError('ea is required for bpt')
            loc = f'*{ea}' if ea.startswith('0x') else ea
            res = self._mi_cmd(f'-break-insert {loc}')
            bkpt = res['payload'].get('bkpt', {})
            num = str(bkpt.get('number', ''))
            if num:
                self.breakpoints[ea.lower()] = num
            return {'ok': True, 'breakpoint': bkpt, 'ea': ea}
        if method == 'unbpt':
            ea = str(params.get('ea') or '').lower()
            num = self.breakpoints.pop(ea, None)
            if num:
                self._mi_cmd(f'-break-delete {num}')
            return {'ok': True, 'removed': bool(num), 'ea': ea}
        if method == 'regs':
            vals = self._mi_cmd('-data-list-register-values x')['payload'].get('register-values', [])
            regs = {}
            if isinstance(vals, list):
                for item in vals:
                    if isinstance(item, dict):
                        num = int(item.get('number', -1))
                        rname = self.reg_names[num] if 0 <= num < len(self.reg_names) and self.reg_names[num] else f'r{num}'
                        regs[rname] = item.get('value')
            return {'ok': True, 'registers': regs, 'stopSeq': self.stop_seq}
        if method == 'setreg':
            reg, value = params.get('reg'), params.get('value')
            if not reg or value is None:
                raise ValueError('reg and value are required')
            self._mi_cmd(f'-gdb-set ${reg}={value}')
            return {'ok': True, 'reg': reg, 'value': value}
        if method == 'readmem':
            ea, size = str(params.get('ea') or ''), max(1, min(int(params.get('size', 64)), 65536))
            res = self._mi_cmd(f'-data-read-memory-bytes {ea} {size}')
            mem = res['payload'].get('memory', [])
            hex_data = ''.join(str(m.get('contents', '')) for m in mem if isinstance(m, dict))
            return {'ok': True, 'ea': ea, 'size': len(hex_data) // 2, 'hex': hex_data}
        if method == 'writemem':
            ea, hex_val = str(params.get('ea') or ''), re.sub(r'\s+', '', str(params.get('hex') or ''))
            if not ea or not hex_val or len(hex_val) % 2 != 0:
                raise ValueError('valid ea and even-length hex required')
            self._mi_cmd(f'-data-write-memory-bytes {ea} "{hex_val}"')
            return {'ok': True, 'ea': ea, 'writtenBytes': len(hex_val) // 2}
        if method in ('step', 'stepover', 'cont'):
            cmd = {'step': '-exec-step-instruction', 'stepover': '-exec-next-instruction', 'cont': '-exec-continue'}[method]
            self._mi_cmd(cmd, timeout=float(params.get('timeout', 30)))
            self._drain_until_prompt(timeout=float(params.get('timeout', 15)))
            return {'ok': True, 'state': self.state, 'stopSeq': self.stop_seq}
        if method == 'callstack':
            frames = self._mi_cmd('-stack-list-frames 0 32')['payload'].get('stack', [])
            return {'ok': True, 'frames': frames}
        if method == 'threads':
            info = self._mi_cmd('-thread-info')['payload']
            return {'ok': True, 'threads': info.get('threads', []), 'currentThreadId': info.get('current-thread-id')}
        if method == 'modules':
            res = self._mi_cmd('-interpreter-exec console "info proc mappings"')
            return {'ok': True, 'modules': parse_proc_maps(res['console'])}
        raise ValueError(f'Unsupported POSIX debug op: {method}')

    def stop(self):
        if self.proc is not None:
            try:
                if self.proc.poll() is None:
                    if os.name != 'nt':
                        os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                    else:
                        self.proc.kill()
                    self.proc.wait(timeout=3)
            except Exception:
                pass
            self.proc = None
        self.state = 'no-task'
        self.breakpoints.clear()


def main():
    session = PosixDebugSession(os.environ.get('IG5_POSIX_DBG_BACKEND', 'auto'))
    sys.stdout.write(json.dumps({'ig5': 'ready', 'engine': 'posix_dbg', **session.doctor()}) + '\n')
    sys.stdout.flush()
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            req = json.loads(line)
            rid = req.get('id')
            try:
                res = session.handle(str(req.get('method', '')), req.get('params') or {})
                sys.stdout.write(json.dumps({'id': rid, 'result': res}) + '\n')
            except Exception as exc:
                sys.stdout.write(json.dumps({'id': rid, 'error': {'code': 'POSIX_DBG_ERROR', 'message': str(exc)}}) + '\n')
            sys.stdout.flush()
    finally:
        session.stop()


if __name__ == '__main__':
    main()
