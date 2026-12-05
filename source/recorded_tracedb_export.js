// Recorded AArch64 trace -> xdec tracedb v6 exporter (engines layer).
// Rejects x86/x86-64 traces and missing callgraphs fail-closed.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const PLUGIN_ROOT = fs.realpathSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..'));
const SHA256_RE = /^[a-f0-9]{64}$/;

function fail(code, message) {
  throw Object.assign(new Error(message), { code, retryable: false });
}

function resolvePython(cfg) {
  if (cfg?.ghidra?.pythonExe && fs.existsSync(cfg.ghidra.pythonExe)) return cfg.ghidra.pythonExe;
  const bundled = path.join(PLUGIN_ROOT, 'runtimes', 'ghidra', 'python', 'python.exe');
  if (fs.existsSync(bundled)) return bundled;
  return process.platform === 'win32' ? 'python' : 'python3';
}

export function validateAArch64TraceForTracedb(traceDoc) {
  if (!traceDoc || typeof traceDoc !== 'object' || Array.isArray(traceDoc)) {
    fail('INVALID_TRACE', 'Trace object is required');
  }
  const arch = String(traceDoc.arch || '').toLowerCase();
  if (!['arm64', 'aarch64'].includes(arch)) {
    fail('TRACEDB_UNSUPPORTED_ARCH', `xdec --engine tracedb only accepts AArch64 traces; rejected arch "${arch || 'unknown'}"`);
  }
  if (!SHA256_RE.test(String(traceDoc.targetSha256 || ''))) {
    fail('TRACEDB_INVALID_TARGET_SHA', 'Valid 64-char lowercase targetSha256 is required');
  }
  if (traceDoc.moduleBase === undefined || traceDoc.moduleBase === null) {
    fail('TRACEDB_MISSING_MODULE_BASE', 'moduleBase is required for ASLR rebase anchoring');
  }
  if (!Array.isArray(traceDoc.callgraph) || !traceDoc.callgraph.length) {
    fail('TRACEDB_MISSING_CALLGRAPH', 'tracedb v6 requires at least one callgraph invocation entry');
  }
  if (!Array.isArray(traceDoc.events) || !traceDoc.events.length) {
    fail('TRACEDB_EMPTY_TRACE', 'At least one AArch64 trace event is required');
  }
  return traceDoc;
}

/**
 * Exports a validated AArch64 Stalker/recorded trace into a fresh tracedb v6 directory
 * (`manifest.json` + `thr_00000001/seg_00000001/{trace,callgraph,flow}.row`).
 */
export function exportRecordedTraceToTracedbV6(traceDoc, outputParent, cfg = {}) {
  validateAArch64TraceForTracedb(traceDoc);
  const parent = path.resolve(outputParent || path.join(cfg?.artifactDir || os.tmpdir(), 'tracedb-v6'));
  fs.mkdirSync(parent, { recursive: true });
  const outputDir = path.join(parent, 'tracedb-' + randomUUID());
  const script = path.join(PLUGIN_ROOT, 'worker', 'tracedb_bridge.py');
  const run = spawnSync(resolvePython(cfg), ['-I', '-B', script], {
    input: JSON.stringify({ trace: traceDoc, outputDir }),
    encoding: 'utf8',
    timeout: 30000,
    maxBuffer: 8 * 1024 * 1024,
    windowsHide: true,
  });
  if (run.status !== 0) {
    const errText = (run.stderr || run.stdout || '').trim();
    const code = /TRACEDB_[A-Z_]+/.exec(errText)?.[0] || 'TRACEDB_EXPORT_FAILED';
    fail(code, errText || `tracedb_bridge exited ${run.status}`);
  }
  return JSON.parse(run.stdout);
}
