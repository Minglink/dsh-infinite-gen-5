// Decompile-Compile-Verify semantic equivalence bridge (Unicorn-backed).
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

export async function runEquivVerify(cfg, args, signal, { spawnProcess = spawn, pythonExe = null } = {}) {
  if (signal?.aborted) {
    throw Object.assign(new Error('verify_equiv cancelled'), { code: 'ABORT_ERR' });
  }
  const v = args?.verify && typeof args.verify === 'object' ? args.verify : {};
  const payload = {
    target: typeof args?.target === 'string' && args.target ? path.resolve(args.target) : undefined,
    ea: args?.ea || v.ea,
    abi: args?.abi || v.abi,
    code_hex: v.code_hex,
    arch: v.arch,
    bits: v.bits,
    ret_bits: v.ret_bits,
    arg_bits: v.arg_bits,
    arg_count: v.arg_count,
    arg_names: v.arg_names,
    candidate: v.candidate,
    vectors: v.vectors,
    random_count: v.random_count,
    max_instructions: args?.max_instructions || v.max_instructions || 50000,
  };
  if (!payload.candidate) {
    throw Object.assign(new Error('verify_equiv requires verify.candidate'), { code: 'INVALID_ARGUMENT' });
  }
  const timeoutMs = Math.max(1000, Math.min(Number(args?.timeout_ms || 10000), 25000));
  const script = path.join(PLUGIN_ROOT, 'worker', 'equiv_verifier.py');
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
      finish(Object.assign(new Error('verify_equiv cancelled'), { code: 'ABORT_ERR' }));
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
      finish(Object.assign(new Error(`verify_equiv timed out after ${timeoutMs}ms`), { code: 'TIMEOUT' }));
    }, timeoutMs + 5000);

    child.stdout?.on('data', d => { stdout += d.toString('utf8'); });
    child.stderr?.on('data', d => { stderr = (stderr + d.toString('utf8')).slice(-32768); });
    child.once('error', err => finish(err));
    child.once('close', code => {
      if (code !== 0 && !stdout.trim()) {
        finish(Object.assign(new Error(stderr.trim() || `equiv_verifier exited ${code}`), { code: 'EQUIV_VERIFY_FAILED' }));
        return;
      }
      try {
        const parsed = JSON.parse(stdout);
        if (parsed.ok === false) finish(Object.assign(new Error(parsed.error || 'verify_equiv failed'), { code: 'EQUIV_VERIFY_FAILED' }));
        else finish(null, parsed);
      } catch (e) {
        finish(Object.assign(new Error(`Invalid equiv_verifier JSON: ${e.message}`), { code: 'EQUIV_VERIFY_INVALID' }));
      }
    });
    child.stdin?.end(JSON.stringify(payload));
  });
}
