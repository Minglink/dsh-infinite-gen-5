// BYO xdec manifest verification, 4551 policy guard, minimal environment builder,
// and isolated target staging (anti-dyld side-read).
// Layer: engines (must NOT import from research layer).

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  XDEC_BRIDGE_VERSION,
  XDEC_MANIFEST_SCHEMA,
  XDEC_BRIDGE_LIMITS,
  checkRuntimePolicy4551,
  validateXdecManifest,
} from '../engine_runtime.js';
import { hashBytes, readStableFile } from './analysis_artifacts.js';
import { workerEnvironment } from './worker_transport.js';

export {
  XDEC_BRIDGE_VERSION,
  XDEC_MANIFEST_SCHEMA,
  XDEC_BRIDGE_LIMITS,
  checkRuntimePolicy4551,
  validateXdecManifest,
};

const PLUGIN_ROOT = fs.realpathSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..'));
const XDEC_READ_ONLY_ACTIONS = new Set([
  'info', 'sections', 'functions', 'funcs', 'decompile', 'xrefs', 'strings', 'objc', 'callers', 'callees', 'bytes', 'listing',
]);
const HEX_EA_RE = /^0x[0-9a-fA-F]{1,16}$/;
const SHA256_RE = /^[a-f0-9]{64}$/;

function fail(code, message, extra = {}) {
  throw Object.assign(new Error(message), { code, retryable: false, ...extra });
}

/**
 * Builds minimal sanitized child environment for xdec processes.
 * Reuses IG5 workerEnvironment() allowlist to strip host API keys, then injects
 * verified `XDEC_SPEC` (and `XDEC_TYPES_DIR` when relocatable).
 */
export function buildXdecEnvironment(verifiedRuntime, sourceEnv = process.env, extraPassthrough = []) {
  if (!verifiedRuntime || verifiedRuntime.schema !== 'ig5-xdec-verified-runtime-v1') {
    fail('XDEC_RUNTIME_UNVERIFIED', 'Verified xdec runtime descriptor is required');
  }
  const env = workerEnvironment(sourceEnv, extraPassthrough);
  env.PYTHONUTF8 = '1';
  env.PYTHONIOENCODING = 'utf-8';
  env.XDEC_SPEC = verifiedRuntime.specFile || verifiedRuntime.specDir;
  if (verifiedRuntime.typesDirRelocatable) {
    env.XDEC_TYPES_DIR = verifiedRuntime.typesDir;
  }
  return env;
}

/**
 * Stages a target binary into a fresh empty directory to prevent xdec's Mach-O loader
 * from silently side-reading a sibling `dyld`/`dyld.bin` from the original folder.
 */
export function stageIsolatedTarget(targetPath, expectedSha256, stagingParent, options = {}) {
  if (typeof targetPath !== 'string' || !targetPath.trim() || targetPath.includes('\0')) {
    fail('INVALID_TARGET', 'Target binary path is required');
  }
  if (!SHA256_RE.test(String(expectedSha256 || ''))) {
    fail('INVALID_TARGET_SHA256', 'Expected 64-char lowercase SHA-256 is required');
  }
  const resolvedTarget = path.resolve(targetPath);
  const tStat = fs.lstatSync(resolvedTarget);
  if (tStat.isSymbolicLink() || !tStat.isFile()) {
    fail('XDEC_SYMLINK_REJECTED', 'Target binary must be a regular non-symlink file');
  }
  const maxBytes = options.maxTargetBytes ?? XDEC_BRIDGE_LIMITS.maxTargetBytes;
  const targetData = readStableFile(resolvedTarget, maxBytes).data;
  const actualSha = hashBytes(targetData);
  if (actualSha !== expectedSha256) {
    fail('TARGET_SHA256_MISMATCH', `Target SHA-256 mismatch: expected ${expectedSha256}, got ${actualSha}`);
  }

  const parentReal = fs.realpathSync(path.resolve(stagingParent));
  const stageDir = fs.mkdtempSync(path.join(parentReal, 'xdec-stage-'));
  const stagedTargetPath = path.join(stageDir, 'target.bin');
  fs.writeFileSync(stagedTargetPath, targetData, { flag: 'wx' });

  let companionDyldLoaded = false;
  let companionDyldSha256 = null;
  if (options.companionDyld !== undefined && options.companionDyld !== null) {
    const comp = options.companionDyld;
    if (!comp || typeof comp.path !== 'string' || !SHA256_RE.test(String(comp.sha256 || ''))) {
      fs.rmSync(stageDir, { recursive: true, force: true });
      fail('INVALID_COMPANION_DYLD', 'companionDyld requires explicit path and 64-char sha256');
    }
    const compPath = path.resolve(comp.path);
    const cStat = fs.lstatSync(compPath);
    if (cStat.isSymbolicLink() || !cStat.isFile()) {
      fs.rmSync(stageDir, { recursive: true, force: true });
      fail('XDEC_SYMLINK_REJECTED', 'companionDyld must be a regular non-symlink file');
    }
    const compData = readStableFile(compPath, maxBytes).data;
    const compSha = hashBytes(compData);
    if (compSha !== comp.sha256) {
      fs.rmSync(stageDir, { recursive: true, force: true });
      fail('COMPANION_DYLD_SHA256_MISMATCH', 'companionDyld SHA-256 mismatch');
    }
    fs.writeFileSync(path.join(stageDir, 'dyld'), compData, { flag: 'wx' });
    companionDyldLoaded = true;
    companionDyldSha256 = compSha;
  }

  return {
    schema: 'ig5-xdec-isolated-stage-v1',
    stageDir,
    stagedTargetPath,
    targetSha256: actualSha,
    targetBytes: targetData.length,
    companionDyldLoaded,
    companionDyldSha256,
    entryRegAssumptionsDisclosed: true,
    cleanup() {
      if (path.dirname(stageDir) === parentReal && fs.existsSync(stageDir)) {
        fs.rmSync(stageDir, { recursive: true, force: true });
      }
    },
  };
}

export function validateXdecRequest(args) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) {
    fail('INVALID_ARGUMENT', 'xdec request must be an object');
  }
  if (!['xdec', 'trace_xdec'].includes(args.level)) {
    fail('INVALID_ARGUMENT', 'XdecJobs handles only level=xdec or level=trace_xdec');
  }
  if (typeof args.target !== 'string' || !path.isAbsolute(args.target) || args.target.includes('\0')) {
    fail('INVALID_TARGET', 'level=xdec requires an absolute local target path');
  }
  const isTrace = args.level === 'trace_xdec';
  const action = isTrace ? 'trace_xdec' : String(args.action || (args.ea || args.name ? 'decompile' : 'info')).toLowerCase();
  if (!isTrace && !XDEC_READ_ONLY_ACTIONS.has(action)) {
    fail('XDEC_READ_ONLY_ENGINE', `Unsupported or forbidden xdec action: ${action}`);
  }
  if (args.ea !== undefined && (typeof args.ea !== 'string' || !HEX_EA_RE.test(args.ea))) {
    fail('INVALID_ARGUMENT', 'ea must be a hexadecimal address (0x...)');
  }
  if (isTrace && (!args.ea || typeof args.tracedb_dir !== 'string' || !path.isAbsolute(args.tracedb_dir))) {
    fail('INVALID_ARGUMENT', 'level=trace_xdec requires ea and an absolute tracedb_dir');
  }
  const allowUnresolved = args.allow_unresolved === true;
  if (args.allow_unresolved !== undefined && typeof args.allow_unresolved !== 'boolean') {
    fail('INVALID_ARGUMENT', 'allow_unresolved must be a boolean');
  }
  const plugins = args.plugins ?? [];
  if (!Array.isArray(plugins) || plugins.length > 8 || plugins.some((p) => typeof p !== 'string' || !/^[a-zA-Z0-9_-]{1,64}$/.test(p))) {
    fail('INVALID_ARGUMENT', 'plugins must be an array of up to 8 plugin names');
  }
  const timeoutSec = args.timeout ?? 30;
  if (!Number.isSafeInteger(timeoutSec) || timeoutSec < 1 || timeoutSec > 50) {
    fail('INVALID_ARGUMENT', 'xdec timeout must be an integer in 1..50 seconds');
  }
  if (args.lang !== undefined && !['c', 'objc'].includes(args.lang)) {
    fail('INVALID_ARGUMENT', 'lang must be c or objc');
  }
  return {
    level: args.level,
    action,
    target: args.target,
    ea: args.ea,
    name: args.name,
    lang: args.lang,
    limit: args.limit,
    allow_unresolved: allowUnresolved,
    plugins,
    companion_dyld: args.companion_dyld ?? null,
    tracedb_dir: args.tracedb_dir,
    timeout: timeoutSec,
  };
}

function killProcessTree(child) {
  if (!child?.pid) return;
  try {
    if (process.platform === 'win32') {
      spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
    } else {
      child.kill('SIGKILL');
    }
  } catch {}
}

/**
 * Bounded two-slot read-only BYO xdec job runner for `ig5_ir level=xdec` and `level=trace_xdec`.
 * Always verifies manifest SHA-256, stages target into a fresh empty folder, strips host secrets,
 * and kills the owned process tree on cancellation or timeout.
 */
export class XdecJobs {
  constructor(cfg = {}, { spawnProcess = spawn, runtimeOverride = null, pythonExe = null, policyRoot = undefined } = {}) {
    this.cfg = cfg;
    this.spawnProcess = spawnProcess;
    this.runtimeOverride = runtimeOverride;
    this.pythonExe = pythonExe;
    this.policyRoot = policyRoot;
    this.active = new Set();
    this.closed = false;
  }

  resolvePython() {
    if (this.pythonExe) return this.pythonExe;
    if (this.cfg?.ghidra?.pythonExe && fs.existsSync(this.cfg.ghidra.pythonExe)) return this.cfg.ghidra.pythonExe;
    const bundled = path.join(PLUGIN_ROOT, 'runtimes', 'ghidra', 'python', 'python.exe');
    if (fs.existsSync(bundled)) return bundled;
    return process.platform === 'win32' ? 'python' : 'python3';
  }

  resolveRuntime() {
    if (this.runtimeOverride) return this.runtimeOverride;
    const xdecRoot = this.cfg?.xdecRoot || process.env.IG5_XDEC_ROOT;
    if (!xdecRoot) {
      const ghidraHome = this.cfg?.ghidra?.ghidraHome || path.join(PLUGIN_ROOT, 'runtimes', 'ghidra', 'ghidra_12.1.4_PUBLIC');
      const specDir = path.join(ghidraHome, 'Ghidra', 'Processors', 'AARCH64', 'data', 'languages');
      if (fs.existsSync(specDir)) {
        return {
          schema: 'ig5-xdec-verified-runtime-v1',
          bridgeVersion: XDEC_BRIDGE_VERSION,
          root: PLUGIN_ROOT,
          manifestSha256: 'bundled-ig5-sleigh-arm64',
          executablePath: '@ig5-builtin-sleigh',
          specDir,
          specFile: null,
          typesDir: null,
          typesDirRelocatable: false,
          plugins: {},
          distributionMode: 'bundled-sleigh-arm64',
        };
      }
      fail('XDEC_ROOT_UNCONFIGURED', 'Configure cfg.xdecRoot or IG5_XDEC_ROOT pointing to a verified BYO xdec root with manifest.json');
    }
    return validateXdecManifest(xdecRoot, { policyRoot: this.policyRoot });
  }

  async run(rawArgs, signal) {
    if (this.closed || signal?.aborted) {
      fail('ABORT_ERR', 'xdec operation cancelled');
    }
    if (this.active.size >= 2) {
      fail('XDEC_BUSY', 'Maximum two concurrent xdec analysis jobs reached');
    }
    const req = validateXdecRequest(rawArgs);
    const runtime = this.resolveRuntime();
    const pluginMap = {};
    for (const pName of req.plugins) {
      if (!runtime.plugins?.[pName]?.path) {
        fail('XDEC_UNVERIFIED_PLUGIN', `Requested xdec plugin "${pName}" is not verified in manifest.json`);
      }
      pluginMap[pName] = runtime.plugins[pName].path;
    }

    const targetBytes = readStableFile(req.target, XDEC_BRIDGE_LIMITS.maxTargetBytes).data;
    const targetSha256 = hashBytes(targetBytes);
    const stagingParent = path.join(this.cfg?.artifactDir || os.tmpdir(), 'xdec-staging');
    fs.mkdirSync(stagingParent, { recursive: true });
    const stage = stageIsolatedTarget(req.target, targetSha256, stagingParent, {
      companionDyld: req.companion_dyld,
    });

    const env = buildXdecEnvironment(runtime, process.env, this.cfg?.workerEnvPassthrough || []);
    const adapterScript = path.join(PLUGIN_ROOT, 'adapters', 'xdec', 'adapter.py');
    const argv = [
      '-I', '-B', adapterScript,
      '--once',
      '--xdec-exe', runtime.executablePath,
      '--plugins-json', JSON.stringify(pluginMap),
      '--target', stage.stagedTargetPath,
      ...(stage.companionDyldLoaded ? ['--companion-dyld-loaded'] : []),
    ];

    const slot = { id: randomUUID(), child: null };
    this.active.add(slot);
    try {
      const output = await new Promise((resolve, reject) => {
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
          killProcessTree(child);
          finish(Object.assign(new Error('xdec operation cancelled'), { code: 'ABORT_ERR', cleanupConfirmed: true }));
        };
        if (signal) {
          if (signal.aborted) {
            onAbort();
            return;
          }
          signal.addEventListener('abort', onAbort, { once: true });
        }
        const timer = setTimeout(() => {
          killProcessTree(child);
          finish(Object.assign(new Error(`xdec adapter timed out after ${req.timeout}s`), { code: 'TIMEOUT', cleanupConfirmed: true }));
        }, req.timeout * 1000 + 2000);

        child.stdout?.on('data', (chunk) => {
          stdout += chunk.toString('utf8');
          if (Buffer.byteLength(stdout) > 5 * 1024 * 1024) {
            killProcessTree(child);
            finish(Object.assign(new Error('xdec output exceeded 5 MiB bound'), { code: 'XDEC_OUTPUT_LIMIT' }));
          }
        });
        child.stderr?.on('data', (chunk) => {
          stderr = (stderr + chunk.toString('utf8')).slice(-65536);
        });
        child.once('error', (err) => finish(err));
        child.once('close', (code) => {
          if (code !== 0) {
            finish(Object.assign(new Error(stderr.trim() || `xdec adapter exited ${code}`), { code: 'XDEC_ADAPTER_FAILED' }));
            return;
          }
          try {
            finish(null, JSON.parse(stdout));
          } catch (parseErr) {
            finish(Object.assign(new Error(`Invalid JSON from xdec adapter: ${parseErr.message}`), { code: 'XDEC_INVALID_OUTPUT' }));
          }
        });
        child.stdin?.end(JSON.stringify(req));
      });
      return {
        ...output,
        targetSha256,
        runtimeManifestSha256: runtime.manifestSha256,
        distributionMode: runtime.distributionMode,
        stagedIsolated: true,
        companionDyldLoaded: stage.companionDyldLoaded,
      };
    } finally {
      this.active.delete(slot);
      stage.cleanup();
    }
  }

  async dispose() {
    this.closed = true;
    for (const slot of this.active) killProcessTree(slot.child);
    this.active.clear();
  }
}
