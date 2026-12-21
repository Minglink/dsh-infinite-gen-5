// Unified Triton + SiMBA MBA + Mergen deobfuscation pipeline runner.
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

export async function runDeobfPipeline(cfg, args, signal, { spawnProcess = spawn, pythonExe = null } = {}) {
  if (signal?.aborted) {
    throw Object.assign(new Error('deobf_pipeline cancelled'), { code: 'ABORT_ERR' });
  }
  const timeoutMs = Math.max(1000, Math.min(Number(args?.timeout || 15) * 1000, 45000));
  const script = path.join(PLUGIN_ROOT, 'worker', 'deobf_pipeline.py');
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
    const onAbort = () => {
      try { child.kill('SIGKILL'); } catch {}
      finish(Object.assign(new Error('deobf_pipeline cancelled'), { code: 'ABORT_ERR' }));
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
      finish(Object.assign(new Error(`deobf_pipeline timed out after ${timeoutMs}ms`), { code: 'TIMEOUT' }));
    }, timeoutMs + 5000);

    child.stdout?.on('data', d => { stdout += d.toString('utf8'); });
    child.stderr?.on('data', d => { stderr = (stderr + d.toString('utf8')).slice(-32768); });
    child.once('error', err => finish(err));
    child.once('close', code => {
      if (code !== 0 && !stdout.trim()) {
        finish(Object.assign(new Error(stderr.trim() || `deobf_pipeline exited ${code}`), { code: 'DEOBF_PIPELINE_FAILED' }));
        return;
      }
      try { finish(null, JSON.parse(stdout)); }
      catch (e) { finish(Object.assign(new Error(`Invalid deobf_pipeline JSON: ${e.message}`), { code: 'DEOBF_PIPELINE_INVALID' })); }
    });
    child.stdin?.end(JSON.stringify(args || {}));
  });
}
