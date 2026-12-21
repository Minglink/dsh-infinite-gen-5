// Desktop Frida live instrumentation & PE-sieve memory scanner bridge.
// Layer: engines (must NOT import from research layer).

import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { workerEnvironment } from './worker_transport.js';

const PLUGIN_ROOT = fs.realpathSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..'));

let cachedFridaPython;

function resolveBundledPython(cfg) {
  if (cfg?.ghidra?.pythonExe && fs.existsSync(cfg.ghidra.pythonExe)) return cfg.ghidra.pythonExe;
  const bundled = path.join(PLUGIN_ROOT, 'runtimes', 'ghidra', 'python', 'python.exe');
  if (fs.existsSync(bundled)) return bundled;
  return process.platform === 'win32' ? 'python' : 'python3';
}

export function resolveFridaPython(cfg) {
  if (cfg?.fridaPythonExe && fs.existsSync(cfg.fridaPythonExe)) return cfg.fridaPythonExe;
  if (cachedFridaPython !== undefined) return cachedFridaPython;
  const candidates = [];
  if (process.env.IG5_FRIDA_PYTHON) candidates.push(process.env.IG5_FRIDA_PYTHON);
  candidates.push(process.platform === 'win32' ? 'python' : 'python3');
  if (process.platform !== 'win32') candidates.push('python');
  const bundled = resolveBundledPython(cfg);
  if (!candidates.includes(bundled)) candidates.push(bundled);

  for (const py of candidates) {
    try {
      const probe = spawnSync(py, ['-c', 'import frida; print(frida.__version__)'], {
        encoding: 'utf8',
        timeout: 4000,
        windowsHide: true,
      });
      if (probe.status === 0 && (probe.stdout || '').trim()) {
        cachedFridaPython = py;
        return py;
      }
    } catch {}
  }
  cachedFridaPython = candidates[0];
  return cachedFridaPython;
}

function runJsonWorker(pythonExe, scriptPath, payload, timeoutMs, cfg, signal, { isolated = true } = {}) {
  if (signal?.aborted) {
    return Promise.reject(Object.assign(new Error('Operation cancelled'), { code: 'ABORT_ERR' }));
  }
  const env = isolated
    ? { ...workerEnvironment(process.env, cfg?.workerEnvPassthrough || []), PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8' }
    : { ...process.env, PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8' };
  const pyArgs = isolated ? ['-I', '-B', scriptPath] : ['-B', scriptPath];

  return new Promise((resolve, reject) => {
    let settled = false;
    let stdout = '';
    let stderr = '';
    const child = spawn(pythonExe, pyArgs, {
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
    const onAbort = () => { kill(); finish(Object.assign(new Error('Operation cancelled'), { code: 'ABORT_ERR' })); };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => {
      kill();
      finish(Object.assign(new Error(`Worker timed out after ${timeoutMs}ms`), { code: 'TIMEOUT' }));
    }, timeoutMs + 5000);

    child.stdout?.on('data', d => { stdout += d.toString('utf8'); });
    child.stderr?.on('data', d => { stderr = (stderr + d.toString('utf8')).slice(-32768); });
    child.once('error', err => finish(err));
    child.once('close', code => {
      if (code !== 0 && !stdout.trim()) {
        finish(Object.assign(new Error(stderr.trim() || `Worker exited ${code}`), { code: 'WORKER_FAILED' }));
        return;
      }
      try {
        finish(null, JSON.parse(stdout));
      } catch (e) {
        finish(Object.assign(new Error(`Invalid worker JSON: ${e.message}`), { code: 'WORKER_INVALID_JSON' }));
      }
    });
    child.stdin?.end(JSON.stringify(payload));
  });
}

export async function runPeSieveScan(cfg, args, signal) {
  const script = path.join(PLUGIN_ROOT, 'worker', 'pe_sieve_scanner.py');
  const pid = Number.isInteger(args?.pid) ? args.pid : (Number.isInteger(args?.thread_id) ? args.thread_id : (/^\d+$/.test(String(args?.target || '')) ? Number(args.target) : process.pid));
  const payload = {
    pid,
    dump_dir: args?.path || undefined,
    raw_hex: args?.hex || undefined,
  };
  return runJsonWorker(resolveBundledPython(cfg), script, payload, Math.max(2000, Number(args?.timeout || 15) * 1000), cfg, signal, { isolated: true });
}

export async function runDesktopFrida(cfg, args, signal) {
  const script = path.join(PLUGIN_ROOT, 'worker', 'desktop_frida_worker.py');
  const rawOp = String(args?.op || 'state').toLowerCase();
  const fridaOp = rawOp === 'state' ? 'probe'
    : rawOp === 'sieve' ? 'memory_sieve'
    : 'api_monitor';
  const targetStr = String(args?.target || '');
  const isPid = /^\d+$/.test(targetStr);
  const payload = {
    op: fridaOp,
    ...(isPid ? { pid: Number(targetStr) } : (targetStr && fridaOp !== 'probe' ? { target: path.resolve(targetStr) } : {})),
    args: Array.isArray(args?.args) ? args.args : [],
    api_names: Array.isArray(args?.api_names) ? args.api_names : undefined,
    timeout_ms: Math.max(500, Math.min(Number(args?.timeout || 3) * 1000, 15000)),
    max_events: Number(args?.max_api_calls || 128),
  };
  return runJsonWorker(resolveFridaPython(cfg), script, payload, payload.timeout_ms + 5000, cfg, signal, { isolated: false });
}
