// Two-slot isolated process runner for `ig5-vm-ir-v1` devirtualization & differential execution.
// Layer: engines (must NOT import from research layer).

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { AnalysisArtifacts } from './analysis_artifacts.js';
import { workerEnvironment } from './worker_transport.js';
import { validateVmIrDocument } from './vm_ir_builder.js';
import { validateXdecManifest } from '../engine_runtime.js';

const PLUGIN_ROOT = fs.realpathSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..'));

function fail(code, message) {
  throw Object.assign(new Error(message), { code, retryable: false });
}

function killTree(child) {
  if (!child?.pid) return;
  try {
    if (process.platform === 'win32') {
      spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
    } else {
      child.kill('SIGKILL');
    }
  } catch {}
}

export class LiftXdecJobs {
  constructor(cfg = {}, { spawnProcess = spawn, pythonExe = null, policyRoot = undefined } = {}) {
    this.cfg = cfg;
    this.spawnProcess = spawnProcess;
    this.pythonExe = pythonExe;
    this.policyRoot = policyRoot;
    this.active = new Set();
    this.closed = false;
    this.artifacts = new AnalysisArtifacts(path.join(cfg.artifactDir || cfg.projectRoot || os.tmpdir(), 'xdec-devirt'));
  }

  resolveVerifiedPyxdec(explicitPyxdecDir, backend) {
    if (explicitPyxdecDir) return { pyxdecDir: explicitPyxdecDir, verifiedRuntime: null };
    if (backend === 'cleanroom') return { pyxdecDir: null, verifiedRuntime: null };
    const xdecRoot = this.cfg?.xdecRoot || process.env.IG5_XDEC_ROOT || null;
    if (!xdecRoot) return { pyxdecDir: null, verifiedRuntime: null };
    const verified = validateXdecManifest(xdecRoot, { policyRoot: this.policyRoot });
    if (!verified.pyxdecDir && backend === 'pyxdec') {
      fail('PYXDEC_UNAVAILABLE', 'Verified BYO xdec manifest does not declare a "pyxdec" module path');
    }
    return { pyxdecDir: verified.pyxdecDir, verifiedRuntime: verified };
  }

  resolvePython() {
    if (this.pythonExe) return this.pythonExe;
    if (this.cfg?.ghidra?.pythonExe && fs.existsSync(this.cfg.ghidra.pythonExe)) return this.cfg.ghidra.pythonExe;
    const bundled = path.join(PLUGIN_ROOT, 'runtimes', 'ghidra', 'python', 'python.exe');
    if (fs.existsSync(bundled)) return bundled;
    return process.platform === 'win32' ? 'python' : 'python3';
  }

  async runDevirt({ vmIr, vectors = [], backend = 'auto', pyxdecDir = null, timeoutSec = 30 }, signal) {
    if (this.closed || signal?.aborted) fail('ABORT_ERR', 'VM devirt job cancelled');
    if (this.active.size >= 2) fail('DEVIRT_BUSY', 'Maximum two concurrent VM devirt jobs reached');
    if (!['auto', 'pyxdec', 'cleanroom'].includes(backend)) fail('INVALID_ARGUMENT', 'backend must be auto, pyxdec, or cleanroom');
    if (!Array.isArray(vectors) || vectors.length > 64) fail('INVALID_ARGUMENT', 'vectors must contain 0..64 entries');
    if (!Number.isSafeInteger(timeoutSec) || timeoutSec < 1 || timeoutSec > 50) fail('INVALID_ARGUMENT', 'timeoutSec must be 1..50');

    const checked = validateVmIrDocument(vmIr);
    const { pyxdecDir: resolvedPyxdecDir, verifiedRuntime } = this.resolveVerifiedPyxdec(pyxdecDir, backend);
    const workerScript = path.join(PLUGIN_ROOT, 'worker', 'xdec_devirt_worker.py');
    const argv = ['-I', '-B', workerScript, ...(resolvedPyxdecDir ? ['--pyxdec-dir', resolvedPyxdecDir] : [])];
    const env = { ...workerEnvironment(process.env, this.cfg?.workerEnvPassthrough || []), PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8' };
    if (verifiedRuntime?.specFile || verifiedRuntime?.specDir) env.XDEC_SPEC = verifiedRuntime.specFile || verifiedRuntime.specDir;
    if (verifiedRuntime?.typesDirRelocatable && verifiedRuntime?.typesDir) env.XDEC_TYPES_DIR = verifiedRuntime.typesDir;

    const slot = { id: randomUUID(), child: null };
    this.active.add(slot);
    try {
      const workerOutput = await new Promise((resolve, reject) => {
        let settled = false;
        let stdout = '';
        let stderr = '';
        const child = this.spawnProcess(this.resolvePython(), argv, {
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
          env,
        });
        slot.child = child;
        const finish = (err, val) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (signal) signal.removeEventListener('abort', onAbort);
          if (err) reject(err);
          else resolve(val);
        };
        const onAbort = () => {
          killTree(child);
          finish(Object.assign(new Error('VM devirt job cancelled'), { code: 'ABORT_ERR', cleanupConfirmed: true }));
        };
        if (signal) {
          if (signal.aborted) {
            onAbort();
            return;
          }
          signal.addEventListener('abort', onAbort, { once: true });
        }
        const timer = setTimeout(() => {
          killTree(child);
          finish(Object.assign(new Error(`VM devirt worker timed out after ${timeoutSec}s`), { code: 'TIMEOUT', cleanupConfirmed: true }));
        }, timeoutSec * 1000 + 2000);

        child.stdout?.on('data', (chunk) => {
          stdout += chunk.toString('utf8');
          if (Buffer.byteLength(stdout) > 4 * 1024 * 1024) {
            killTree(child);
            finish(Object.assign(new Error('VM devirt output exceeded 4 MiB bound'), { code: 'DEVIRT_OUTPUT_LIMIT' }));
          }
        });
        child.stderr?.on('data', (chunk) => {
          stderr = (stderr + chunk.toString('utf8')).slice(-65536);
        });
        child.once('error', (err) => finish(err));
        child.once('close', (code) => {
          if (code !== 0) {
            finish(Object.assign(new Error(stderr.trim() || `VM devirt worker exited ${code}`), { code: 'DEVIRT_WORKER_FAILED' }));
            return;
          }
          try {
            finish(null, JSON.parse(stdout));
          } catch (parseErr) {
            finish(Object.assign(new Error(`Invalid JSON from VM devirt worker: ${parseErr.message}`), { code: 'DEVIRT_INVALID_OUTPUT' }));
          }
        });
        child.stdin?.end(JSON.stringify({ action: 'devirt_vm_ir', vmIr: checked.doc, vectors, backend }));
      });

      const reportPayload = {
        ...workerOutput,
        vmIrDigest: checked.digest,
        arch: checked.doc.arch,
        entryFunction: checked.doc.entryFunction,
        nativeTargetExecuted: false,
        universalProof: false,
        wholeBinaryVerified: false,
        businessAccepted: false,
      };
      const saved = this.artifacts.save({
        kind: 'vm-devirt',
        action: 'devirt',
        result: { vmIr: checked.doc, vectors, report: reportPayload },
      }, { maxBytes: 4 * 1024 * 1024 });
      const reportSha256 = this.artifacts.metadata(saved.id).result.recordSha256;

      return {
        ...reportPayload,
        reportRef: { id: saved.id, sha256: reportSha256 },
        cleanupConfirmed: true,
      };
    } finally {
      this.active.delete(slot);
    }
  }

  async dispose() {
    this.closed = true;
    for (const slot of this.active) killTree(slot.child);
    this.active.clear();
  }
}
