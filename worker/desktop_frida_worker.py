#!/usr/bin/env python3
"""IG5 Desktop Frida Live Instrumentation Worker (Windows / Linux / macOS).

Provides real dynamic instrumentation using the `frida` Python bindings:
- `probe`: verify Frida version & local device readiness
- `api_monitor`: spawn target (or attach to pid), hook key Win32/POSIX APIs,
  stream structured API call events, detach and terminate any IG5-spawned PID cleanly
- `function_hook`: hook explicit `module!export` or `module+rva` entries
- `memory_sieve`: run in-process Frida `Process.enumerateRanges` to detect RWX /
  private executable regions and floating `MZ`/`PE` headers.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time

SCHEMA = 'ig5.desktop-frida.v1'


def _import_frida():
    try:
        import frida  # type: ignore
        return frida, None
    except Exception as exc:
        return None, str(exc)


def _api_monitor_js(api_names: list[str], max_events: int) -> str:
    apis_json = json.dumps(api_names)
    return f"""
'use strict';
const API_LIST = {apis_json};
const MAX_EVENTS = {int(max_events)};
let sent = 0;
const hooked = [];
const missed = [];
const agentTid = Process.getCurrentThreadId();
const inHook = new Set();
const PREFERRED_MODS = ['kernel32.dll', 'kernelbase.dll', 'ntdll.dll', 'advapi32.dll', 'ws2_32.dll', 'wininet.dll', 'bcrypt.dll', 'user32.dll', 'libc.so.6', 'libSystem.B.dylib'];

function safeStr(ptr, wide) {{
  try {{
    if (!ptr || ptr.isNull()) return null;
    return wide ? ptr.readUtf16String(128) : ptr.readUtf8String(128);
  }} catch (_e) {{
    return ptr.toString();
  }}
}}

function resolveExport(spec) {{
  if (spec.indexOf('!') > 0) {{
    const parts = spec.split('!');
    const mod = Process.findModuleByName(parts[0]);
    if (mod) return mod.findExportByName(parts[1]);
    return null;
  }}
  for (const mname of PREFERRED_MODS) {{
    const mod = Process.findModuleByName(mname);
    if (mod) {{
      try {{
        const addr = mod.findExportByName(spec);
        if (addr) return addr;
      }} catch (_e) {{}}
    }}
  }}
  if (typeof Module !== 'undefined' && typeof Module.findExportByName === 'function') {{
    return Module.findExportByName(null, spec);
  }}
  if (typeof Module !== 'undefined' && typeof Module.findGlobalExportByName === 'function') {{
    return Module.findGlobalExportByName(spec);
  }}
  return null;
}}

for (const name of API_LIST) {{
  try {{
    const addr = resolveExport(name);
    if (!addr) {{
      missed.push(name);
      continue;
    }}
    hooked.push({{ name, address: addr.toString() }});
    const isWide = /W$/.test(name);
    Interceptor.attach(addr, {{
      onEnter(args) {{
        const tid = this.threadId;
        if (tid === agentTid || inHook.has(tid) || sent >= MAX_EVENTS) return;
        inHook.add(tid);
        try {{
          sent++;
          let arg0 = args[0] ? args[0].toString() : '0x0';
          let arg1 = args[1] ? args[1].toString() : '0x0';
          let preview = null;
          if (/^(LoadLibrary|GetModuleHandle|CreateFile|DeleteFile|OutputDebugString|open|fopen)/i.test(name)) {{
            preview = safeStr(args[0], isWide);
          }} else if (/^(GetProcAddress|RegOpenKey|RegCreateKey)/i.test(name)) {{
            preview = safeStr(args[1], isWide);
          }}
          send({{
            kind: 'api_hit',
            api: name,
            tid,
            arg0,
            arg1,
            preview,
          }});
        }} finally {{
          inHook.delete(tid);
        }}
      }}
    }});
  }} catch (err) {{
    missed.push(name + ':' + err.message);
  }}
}}
send({{ kind: 'ready', hooked, missed, pid: Process.id, arch: Process.arch, platform: Process.platform }});
"""


def _memory_sieve_js() -> str:
    return """
'use strict';
const mods = Process.enumerateModules().map(m => ({ name: m.name, base: m.base.toString(), end: m.base.add(m.size).toString(), size: m.size }));
const rwx = [];
const unbackedExec = [];
const floatingPEs = [];

function inModule(addr) {
  for (const m of Process.enumerateModules()) {
    if (addr.compare(m.base) >= 0 && addr.compare(m.base.add(m.size)) < 0) return m.name;
  }
  return null;
}

for (const r of Process.enumerateRanges('--x')) {
  const isRwx = r.protection.indexOf('w') >= 0;
  const owner = inModule(r.base);
  if (isRwx && rwx.length < 64) {
    rwx.push({ base: r.base.toString(), size: r.size, protection: r.protection, owner });
  }
  if (!owner && unbackedExec.length < 64) {
    let hasMz = false;
    let preview = '';
    try {
      const bytes = new Uint8Array(r.base.readByteArray(Math.min(r.size, 64)));
      hasMz = bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a;
      preview = Array.from(bytes.slice(0, 16)).map(b => b.toString(16).padStart(2, '0')).join('');
    } catch (_e) {}
    const entry = { base: r.base.toString(), size: r.size, protection: r.protection, hasMz, previewHex: preview };
    unbackedExec.push(entry);
    if (hasMz) floatingPEs.push(entry);
  }
}
send({ kind: 'sieve_result', pid: Process.id, arch: Process.arch, modulesCount: mods.length, rwx, unbackedExec, floatingPEs });
"""


def run_desktop_frida(req: dict) -> dict:
    op = str(req.get('op') or 'probe').lower()
    frida, err = _import_frida()
    if frida is None:
        return {
            'ok': False,
            'schema': SCHEMA,
            'op': op,
            'available': False,
            'error': f'frida Python package not importable: {err}',
            'python': sys.executable,
        }

    if op == 'probe':
        dev = frida.get_local_device()
        procs = dev.enumerate_processes()
        return {
            'ok': True,
            'schema': SCHEMA,
            'op': 'probe',
            'available': True,
            'fridaVersion': getattr(frida, '__version__', 'unknown'),
            'device': {'id': dev.id, 'name': dev.name, 'type': dev.type},
            'processCount': len(procs),
            'python': sys.executable,
        }

    target = req.get('target')
    pid = req.get('pid')
    argv = req.get('args') or []
    timeout_ms = max(200, min(int(req.get('timeout_ms') or 3000), 15000))
    max_events = max(1, min(int(req.get('max_events') or 256), 2048))
    default_apis = (
        ['LoadLibraryA', 'LoadLibraryW', 'LoadLibraryExW', 'GetProcAddress', 'VirtualProtect', 'CreateFileW', 'WriteFile', 'WSASend', 'BCryptEncrypt']
        if sys.platform == 'win32'
        else ['open', 'openat', 'read', 'write', 'connect', 'dlopen', 'mprotect']
    )
    api_names = req.get('api_names') or default_apis

    dev = frida.get_local_device()
    spawned_pid = None
    session = None
    script = None
    events: list[dict] = []
    ready_info: dict = {}
    sieve_info: dict = {}
    script_errors: list[str] = []
    detached_flag = {'value': False}
    done_evt = threading.Event()

    try:
        if pid is not None:
            attach_pid = int(pid)
        elif target:
            spawn_spec = [str(target)] + [str(a) for a in argv]
            try:
                spawned_pid = dev.spawn(spawn_spec, stdio='pipe')
            except Exception:
                spawned_pid = dev.spawn(spawn_spec)
            attach_pid = spawned_pid
        else:
            raise ValueError('desktop_frida requires either target (to spawn) or pid (to attach)')

        session = dev.attach(attach_pid)

        def on_detached(reason, _crash=None):
            detached_flag['value'] = True
            done_evt.set()

        session.on('detached', on_detached)
        source = _memory_sieve_js() if op in ('sieve', 'memory_sieve') else _api_monitor_js(api_names, max_events)
        script = session.create_script(source)

        def on_message(msg, _data):
            if msg.get('type') == 'send':
                payload = msg.get('payload') or {}
                kind = payload.get('kind')
                if kind == 'ready':
                    ready_info.update(payload)
                elif kind == 'sieve_result':
                    sieve_info.update(payload)
                    done_evt.set()
                elif kind == 'api_hit':
                    if len(events) < max_events:
                        events.append(payload)
                    if len(events) >= max_events:
                        done_evt.set()
            elif msg.get('type') == 'error':
                script_errors.append(str(msg.get('description') or msg))

        script.on('message', on_message)
        script.load()

        if spawned_pid is not None:
            dev.resume(spawned_pid)

        deadline = time.monotonic() + (timeout_ms / 1000.0)
        while not done_evt.is_set() and time.monotonic() < deadline:
            time.sleep(0.05)

        return {
            'ok': True,
            'schema': SCHEMA,
            'op': op,
            'fridaVersion': getattr(frida, '__version__', 'unknown'),
            'pid': attach_pid,
            'spawned': spawned_pid is not None,
            'hookedApis': ready_info.get('hooked', []),
            'missedApis': ready_info.get('missed', []),
            'events': events,
            'eventCount': len(events),
            **({'sieve': sieve_info} if sieve_info else {}),
            'errors': script_errors,
            'python': sys.executable,
        }
    finally:
        if not detached_flag['value']:
            try:
                if script is not None:
                    script.unload()
            except Exception:
                pass
            try:
                if session is not None:
                    session.detach()
            except Exception:
                pass
        if spawned_pid is not None and not detached_flag['value']:
            try:
                dev.kill(spawned_pid)
            except Exception:
                pass


def main():
    raw_in = sys.stdin.read()
    req = json.loads(raw_in) if raw_in.strip() else {}
    try:
        res = run_desktop_frida(req)
    except Exception as exc:
        res = {'ok': False, 'schema': SCHEMA, 'error': str(exc)}
    sys.stdout.write(json.dumps(res, ensure_ascii=False))
    sys.stdout.flush()
    os._exit(0)


if __name__ == '__main__':
    main()
