// OS-level Unicorn sandbox emulator bridge (Windows PE/shellcode PEB+LDR+Win32 APIs, Linux ELF64 syscalls).
// Layer: engines (must NOT import from research layer).

import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { workerEnvironment } from './worker_transport.js';

const PLUGIN_ROOT = fs.realpathSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..'));

function resolvePython(cfg) {
  if (cfg?.ghidra?.pythonExe && fs.existsSync(cfg.ghidra.pythonExe)) return cfg.ghidra.pythonExe;
  const bundled = path.join(PLUGIN_ROOT, 'runtimes', 'ghidra', 'python', 'python.exe');
  if (fs.existsSync(bundled)) return bundled;
  return process.platform === 'win32' ? 'python' : 'python3';
}

export async function runOsEmulate(cfg, args, signal, { spawnProcess = spawn, pythonExe = null } = {}) {
  if (signal?.aborted) {
    throw Object.assign(new Error('os_emulate cancelled'), { code: 'ABORT_ERR' });
  }
  const target = typeof args?.target === 'string' ? path.resolve(args.target) : '';
  if (!target && !args?.raw_hex) {
    throw Object.assign(new Error('os_emulate requires target path or raw_hex'), { code: 'INVALID_ARGUMENT' });
  }
  const timeoutMs = Math.max(200, Math.min(Number(args?.timeout_ms || 5000), 20000));
  const script = path.join(PLUGIN_ROOT, 'worker', 'os_emulator.py');
  const env = { ...workerEnvironment(process.env, cfg?.workerEnvPassthrough || []), PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8' };

  return await new Promise((resolve, reject) => {
    let settled = false;
    let stdout = '';
    let stderr = '';
    const child = spawnProcess(pythonExe || resolvePython(cfg), ['-I', '-B', script], {
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
      env,
    });
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      if (err) reject(err);
      else resolve(val);
    };
    const kill = () => {
      try {
        if (process.platform === 'win32' && child.pid) spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
        else child.kill('SIGKILL');
      } catch {}
    };
    const onAbort = () => { kill(); finish(Object.assign(new Error('os_emulate cancelled'), { code: 'ABORT_ERR' })); };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => {
      kill();
      finish(Object.assign(new Error(`os_emulate timed out after ${timeoutMs}ms`), { code: 'TIMEOUT' }));
    }, timeoutMs + 5000);

    child.stdout?.on('data', d => { stdout += d.toString('utf8'); });
    child.stderr?.on('data', d => { stderr = (stderr + d.toString('utf8')).slice(-32768); });
    child.once('error', err => finish(err));
    child.once('close', code => {
      if (code !== 0 && !stdout.trim()) {
        finish(Object.assign(new Error(stderr.trim() || `os_emulator exited ${code}`), { code: 'OS_EMULATE_FAILED' }));
        return;
      }
      try {
        const parsed = JSON.parse(stdout);
        if (parsed.ok === false) {
          finish(Object.assign(new Error(parsed.error || 'os_emulate failed'), { code: 'OS_EMULATE_FAILED' }));
        } else {
          finish(null, parsed);
        }
      } catch (e) {
        finish(Object.assign(new Error(`Invalid os_emulate JSON: ${e.message}`), { code: 'OS_EMULATE_INVALID' }));
      }
    });
    child.stdin?.end(JSON.stringify({
      target: target || undefined,
      raw_hex: args?.raw_hex,
      ea: args?.ea,
      arch: args?.arch,
      os: args?.os,
      max_instructions: args?.max_instructions || 50000,
      timeout_ms: timeoutMs,
    }));
  });
}
