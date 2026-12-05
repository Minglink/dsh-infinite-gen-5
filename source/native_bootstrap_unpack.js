// Approval-gated Unicorn `bootstrap_unpack` dirty-write extractor runner.
// Layer: engines (must NOT import from research layer).

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { AnalysisArtifacts } from './analysis_artifacts.js';
import { workerEnvironment } from './worker_transport.js';

const PLUGIN_ROOT = fs.realpathSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..'));

function fail(code, message) {
  throw Object.assign(new Error(message), { code, retryable: false });
}

function resolvePython(cfg) {
  if (cfg?.ghidra?.pythonExe && fs.existsSync(cfg.ghidra.pythonExe)) return cfg.ghidra.pythonExe;
  const bundled = path.join(PLUGIN_ROOT, 'runtimes', 'ghidra', 'python', 'python.exe');
  if (fs.existsSync(bundled)) return bundled;
  return process.platform === 'win32' ? 'python' : 'python3';
}

/**
 * Runs Unicorn `bootstrap_unpack` on a local PE/ELF64 binary via `worker/bootstrap_unpack.py`,
 * persists dirty write ranges into immutable `AnalysisArtifacts` (`overlay_ref`), and enforces
 * `completeStaticOverlayEligible = (ok && !writesTruncated && zeroFilledBytes === 0)`.
 * Caller MUST pass through the existing `ig5_emulate` approval gate.
 */
export async function runBootstrapUnpack(cfg, artifacts, args, signal, { spawnProcess = spawn, pythonExe = null } = {}) {
  if (signal?.aborted) fail('ABORT_ERR', 'bootstrap_unpack cancelled');
  if (!args || typeof args.target !== 'string' || !path.isAbsolute(args.target) || args.target.includes('\0')) {
    fail('INVALID_ARGUMENT', 'bootstrap_unpack requires an absolute target path');
  }
  if (typeof args.ea !== 'string' || !/^0x[0-9a-fA-F]{1,16}$/.test(args.ea)) {
    fail('INVALID_ARGUMENT', 'bootstrap_unpack requires a hexadecimal entry ea');
  }
  const timeoutMs = Math.max(100, Math.min(Number(args.timeout_ms || 5000), 10000));
  const script = path.join(PLUGIN_ROOT, 'worker', 'bootstrap_unpack.py');
  const env = { ...workerEnvironment(process.env, cfg?.workerEnvPassthrough || []), PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8' };

  const rawResult = await new Promise((resolve, reject) => {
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
    const onAbort = () => {
      kill();
      finish(Object.assign(new Error('bootstrap_unpack cancelled'), { code: 'ABORT_ERR' }));
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => {
      kill();
      finish(Object.assign(new Error(`bootstrap_unpack timed out after ${timeoutMs}ms`), { code: 'TIMEOUT' }));
    }, timeoutMs + 5000);

    child.stdout?.on('data', (d) => { stdout += d.toString('utf8'); });
    child.stderr?.on('data', (d) => { stderr = (stderr + d.toString('utf8')).slice(-65536); });
    child.once('error', (err) => finish(err));
    child.once('close', (code) => {
      if (code !== 0) {
        finish(Object.assign(new Error(stderr.trim() || `bootstrap_unpack exited ${code}`), { code: 'BOOTSTRAP_UNPACK_FAILED' }));
        return;
      }
      try { finish(null, JSON.parse(stdout)); }
      catch (e) { finish(Object.assign(new Error(`Invalid bootstrap_unpack JSON: ${e.message}`), { code: 'BOOTSTRAP_UNPACK_INVALID' })); }
    });
    child.stdin?.end(JSON.stringify({
      target: args.target,
      ea: args.ea,
      abi: args.abi,
      args: args.args || [],
      registers: args.registers || {},
      memory: args.memory || [],
      capture: args.capture || [],
      max_instructions: args.max_instructions || 100000,
      timeout_ms: timeoutMs,
      mark_immutable: args.mark_immutable !== false,
    }));
  });

  const store = artifacts || new AnalysisArtifacts(path.join(cfg?.artifactDir || os.tmpdir(), 'bootstrap-overlays'));
  const completeStaticOverlayEligible = rawResult.ok === true
    && rawResult.writesTruncated === false
    && Number(rawResult.zeroFilledBytes || 0) === 0;

  const overlayRecord = {
    schema: 'ig5-bootstrap-overlay-v1',
    target: args.target,
    targetSha256: rawResult.targetSha256,
    entryEa: rawResult.ea,
    arch: rawResult.arch,
    bits: rawResult.bits,
    ok: rawResult.ok,
    reason: rawResult.reason,
    writesTruncated: rawResult.writesTruncated === true,
    zeroFilledBytes: Number(rawResult.zeroFilledBytes || 0),
    completeStaticOverlayEligible,
    overlays: rawResult.overlays || [],
    nativeTargetExecuted: false,
    emulatedCpuOnly: true,
    idb_modified: false,
    wholeBinaryVerified: false,
  };
  const saved = store.save({ kind: 'bootstrap-overlay', action: 'bootstrap_unpack', result: overlayRecord }, { maxBytes: 4 * 1024 * 1024 });
  const recordSha256 = store.metadata(saved.id).result.recordSha256;

  return {
    ...rawResult,
    completeStaticOverlayEligible,
    overlay_ref: { id: saved.id, sha256: recordSha256 },
    idb_modified: false,
  };
}

/**
 * Runs IG5's universal multi-engine unpacker (`worker/universal_unpacker.py`):
 * - Official `upx -d` fast-path on isolated copy when available & unmodified
 * - Unicorn `W->X` generic stub emulator + OEP auto-detector + Scylla `.ig5iat` PE rebuilder
 */
export async function runAutoUnpack(cfg, artifacts, args, signal, { spawnProcess = spawn, pythonExe = null } = {}) {
  if (signal?.aborted) fail('ABORT_ERR', 'auto_unpack cancelled');
  if (!args || typeof args.target !== 'string' || !path.isAbsolute(args.target) || args.target.includes('\0')) {
    fail('INVALID_ARGUMENT', 'auto_unpack requires an absolute target path');
  }
  const timeoutMs = Math.max(1000, Math.min(Number(args.timeout_ms || 12000), 25000));
  const outDir = path.join(cfg?.artifactDir || os.tmpdir(), 'unpacked', randomUUID());
  fs.mkdirSync(outDir, { recursive: true });
  const script = path.join(PLUGIN_ROOT, 'worker', 'universal_unpacker.py');
  const env = { ...workerEnvironment(process.env, cfg?.workerEnvPassthrough || []), PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8' };

  const rawResult = await new Promise((resolve, reject) => {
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
    const onAbort = () => {
      kill();
      finish(Object.assign(new Error('auto_unpack cancelled'), { code: 'ABORT_ERR' }));
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => {
      kill();
      finish(Object.assign(new Error(`auto_unpack timed out after ${timeoutMs}ms`), { code: 'TIMEOUT' }));
    }, timeoutMs + 8000);

    child.stdout?.on('data', (d) => { stdout += d.toString('utf8'); });
    child.stderr?.on('data', (d) => { stderr = (stderr + d.toString('utf8')).slice(-65536); });
    child.once('error', (err) => finish(err));
    child.once('close', (code) => {
      if (code !== 0) {
        finish(Object.assign(new Error(stderr.trim() || `auto_unpack exited ${code}`), { code: 'AUTO_UNPACK_FAILED' }));
        return;
      }
      try { finish(null, JSON.parse(stdout)); }
      catch (e) { finish(Object.assign(new Error(`Invalid auto_unpack JSON: ${e.message}`), { code: 'AUTO_UNPACK_INVALID' })); }
    });
    child.stdin?.end(JSON.stringify({
      target: args.target,
      output_dir: outDir,
      max_instructions: args.max_instructions || 2000000,
      timeout_ms: timeoutMs,
    }));
  });

  if (artifacts && typeof artifacts.save === 'function') {
    try {
      const saved = artifacts.save({
        kind: 'auto-unpack',
        action: 'auto_unpack',
        association: { target: path.resolve(args.target) },
        result: rawResult,
      });
      rawResult.report_id = saved.id;
    } catch { /* best-effort persistence */ }
  }
  return rawResult;
}
