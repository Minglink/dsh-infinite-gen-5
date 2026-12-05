#!/usr/bin/env node
// Fast multi-threaded SHA-256 manifest verifier for IG5 portable & runtime packages.
// Replaces single-threaded PowerShell Get-FileHash loops (GitHub Issue #37: 2h -> seconds).

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { fileURLToPath } from 'node:url';

if (!isMainThread) {
  const { rootDir, entries } = workerData;
  const mismatches = [];
  for (const item of entries) {
    const rel = String(item.path || '').replace(/\\/g, '/');
    const full = path.resolve(rootDir, rel);
    try {
      const stat = fs.statSync(full);
      if (item.size !== undefined && Number(item.size) !== stat.size) {
        mismatches.push({ path: rel, reason: 'size', expected: Number(item.size), actual: stat.size });
        continue;
      }
      const hash = createHash('sha256');
      const fd = fs.openSync(full, 'r');
      const buf = Buffer.allocUnsafe(256 * 1024);
      try {
        let bytesRead = 0;
        while ((bytesRead = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
          hash.update(bytesRead === buf.length ? buf : buf.subarray(0, bytesRead));
        }
      } finally {
        fs.closeSync(fd);
      }
      const actualSha = hash.digest('hex');
      if (item.sha256 && actualSha.toLowerCase() !== String(item.sha256).toLowerCase()) {
        mismatches.push({ path: rel, reason: 'sha256', expected: String(item.sha256).toLowerCase(), actual: actualSha });
      }
    } catch (err) {
      mismatches.push({ path: rel, reason: 'missing_or_unreadable', error: err.code || err.message });
    }
  }
  parentPort.postMessage({ checked: entries.length, mismatches });
  process.exit(0);
}

export async function verifyManifestFast(manifestFile, baseDir = path.dirname(manifestFile), concurrency = Math.min(8, Math.max(2, os.cpus().length))) {
  const startedAt = Date.now();
  const raw = JSON.parse(fs.readFileSync(manifestFile, 'utf8'));
  const files = Array.isArray(raw.files) ? raw.files : [];
  if (!files.length) {
    return { ok: true, checked: 0, mismatches: [], durationMs: Date.now() - startedAt };
  }
  const workerCount = Math.min(concurrency, files.length);
  const buckets = Array.from({ length: workerCount }, () => []);
  files.forEach((entry, idx) => buckets[idx % workerCount].push(entry));

  const selfPath = fileURLToPath(import.meta.url);
  const results = await Promise.all(buckets.map(entries => new Promise((resolve, reject) => {
    const worker = new Worker(selfPath, { workerData: { rootDir: path.resolve(baseDir), entries } });
    worker.once('message', resolve);
    worker.once('error', reject);
    worker.once('exit', code => {
      if (code !== 0) reject(new Error(`Hash worker exited with code ${code}`));
    });
  })));

  const mismatches = results.flatMap(r => r.mismatches);
  const checked = results.reduce((sum, r) => sum + r.checked, 0);
  return {
    ok: mismatches.length === 0,
    checked,
    mismatches,
    durationMs: Date.now() - startedAt,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const manifestArg = process.argv[2];
  const rootArg = process.argv[3];
  if (!manifestArg) {
    console.error('Usage: node scripts/fast_hash_verify.mjs <manifest.json> [baseDir]');
    process.exit(2);
  }
  const manifestFile = path.resolve(manifestArg);
  const baseDir = rootArg ? path.resolve(rootArg) : path.dirname(manifestFile);
  const report = await verifyManifestFast(manifestFile, baseDir);
  console.log(JSON.stringify(report, null, 2));
  process.exit(report.ok ? 0 : 1);
}
