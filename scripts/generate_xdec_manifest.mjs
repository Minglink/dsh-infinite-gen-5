#!/usr/bin/env node
// Generate and self-verify an IG5 BYO xdec manifest.json for a user's external xdec directory.
// Usage:
//   node scripts/generate_xdec_manifest.mjs --root <byo-xdec-dir> [--compiled-types-dir <abs-path>] [--relocatable] [--pyxdec <rel-path>] [--out <manifest.json>]

import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  XDEC_BRIDGE_LIMITS,
  XDEC_MANIFEST_SCHEMA,
  validateXdecManifest,
} from '../engine_runtime.js';

function sha256(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function toPosixRel(rootDir, fullPath) {
  return path.relative(rootDir, fullPath).split(path.sep).join('/');
}

function walkRegularFiles(rootDir, currentDir = rootDir, acc = []) {
  for (const name of fs.readdirSync(currentDir).sort()) {
    const full = path.join(currentDir, name);
    const stat = fs.lstatSync(full);
    if (stat.isSymbolicLink()) {
      throw new Error(`Symbolic link rejected in BYO xdec root: ${full}`);
    }
    if (stat.isDirectory()) {
      walkRegularFiles(rootDir, full, acc);
    } else if (stat.isFile()) {
      const rel = toPosixRel(rootDir, full);
      if (rel === 'manifest.json') continue;
      acc.push({ rel, full, bytes: stat.size });
    }
  }
  return acc;
}

export function generateXdecManifest(xdecRoot, options = {}) {
  if (typeof xdecRoot !== 'string' || !xdecRoot.trim()) {
    throw new Error('--root <byo-xdec-dir> is required');
  }
  const requested = path.resolve(xdecRoot);
  const rootStat = fs.lstatSync(requested);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new Error(`BYO xdec root must be a real non-symlink directory: ${requested}`);
  }
  const rootReal = fs.realpathSync(requested);
  const discovered = walkRegularFiles(rootReal);
  if (!discovered.length || discovered.length > XDEC_BRIDGE_LIMITS.maxFiles) {
    throw new Error(`BYO xdec root must contain 1..${XDEC_BRIDGE_LIMITS.maxFiles} files, found ${discovered.length}`);
  }

  const relSet = new Set(discovered.map((f) => f.rel));
  const executable = options.executable
    || (relSet.has('bin/xdec.exe') ? 'bin/xdec.exe'
      : relSet.has('bin/xdec') ? 'bin/xdec'
        : discovered.find((f) => /(^|\/)xdec(\.exe)?$/i.test(f.rel))?.rel);
  if (!executable || !relSet.has(executable)) {
    throw new Error('Could not locate xdec executable (expected bin/xdec.exe or pass --executable <rel-path>)');
  }

  const specDir = options.specDir || 'specs';
  const typesDir = options.typesDir || 'types';
  if (!fs.existsSync(path.join(rootReal, specDir)) || !fs.statSync(path.join(rootReal, specDir)).isDirectory()) {
    throw new Error(`specDir directory not found: ${specDir}`);
  }
  if (!fs.existsSync(path.join(rootReal, typesDir)) || !fs.statSync(path.join(rootReal, typesDir)).isDirectory()) {
    throw new Error(`typesDir directory not found: ${typesDir}`);
  }

  const typesDirRelocatable = options.relocatable === true;
  const compiledTypesDir = typesDirRelocatable
    ? undefined
    : path.resolve(options.compiledTypesDir || path.join(rootReal, typesDir));

  const plugins = {};
  for (const row of discovered) {
    if (row.rel === executable) continue;
    if (/^bin\/[^/]+\.(dll|so|dylib)$/i.test(row.rel) && !/^bin\/pyxdec/i.test(row.rel)) {
      const name = path.basename(row.rel).replace(/\.(dll|so|dylib)$/i, '');
      plugins[name] = row.rel;
    }
  }

  const pyxdec = options.pyxdec
    || discovered.find((f) => /(^|\/)(?:py)?xdec[^/]*\.(pyd|so)$/i.test(f.rel))?.rel
    || null;

  const files = discovered.map((row) => {
    if (row.bytes > XDEC_BRIDGE_LIMITS.maxSingleFileBytes) {
      throw new Error(`File exceeds maxSingleFileBytes (${XDEC_BRIDGE_LIMITS.maxSingleFileBytes}): ${row.rel}`);
    }
    const data = fs.readFileSync(row.full);
    return { path: row.rel, bytes: data.length, sha256: sha256(data) };
  });

  const manifest = {
    schema: XDEC_MANIFEST_SCHEMA,
    version: '1',
    executable,
    specDir,
    typesDir,
    typesDirRelocatable,
    ...(typesDirRelocatable ? {} : { compiledTypesDir }),
    plugins,
    ...(pyxdec ? { pyxdec } : {}),
    files,
  };

  const outPath = options.outPath ? path.resolve(options.outPath) : path.join(rootReal, 'manifest.json');
  fs.writeFileSync(outPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  let verified = null;
  if (path.resolve(outPath).toLowerCase() === path.resolve(rootReal, 'manifest.json').toLowerCase()) {
    verified = validateXdecManifest(rootReal, { policyRoot: options.policyRoot });
  }
  return { outPath, manifest, verified };
}

function parseCliArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--help' || a === '-h') opts.help = true;
    else if (a === '--relocatable') opts.relocatable = true;
    else if (a === '--root') opts.root = argv[++i];
    else if (a === '--executable') opts.executable = argv[++i];
    else if (a === '--spec-dir') opts.specDir = argv[++i];
    else if (a === '--types-dir') opts.typesDir = argv[++i];
    else if (a === '--compiled-types-dir') opts.compiledTypesDir = argv[++i];
    else if (a === '--pyxdec') opts.pyxdec = argv[++i];
    else if (a === '--out') opts.outPath = argv[++i];
    else throw new Error(`Unknown option: ${a}`);
  }
  return opts;
}

const isDirectRun = process.argv[1]
  && path.resolve(process.argv[1]).toLowerCase() === path.resolve(fileURLToPath(import.meta.url)).toLowerCase();

if (isDirectRun) {
  try {
    const opts = parseCliArgs(process.argv.slice(2));
    if (opts.help || !opts.root) {
      console.log('Usage: node scripts/generate_xdec_manifest.mjs --root <byo-xdec-dir> [--compiled-types-dir <abs-path>] [--relocatable] [--executable <rel>] [--pyxdec <rel>] [--out <path>]');
      process.exit(opts.help ? 0 : 2);
    }
    const { outPath, manifest, verified } = generateXdecManifest(opts.root, opts);
    console.log(JSON.stringify({
      ok: true,
      outPath,
      executable: manifest.executable,
      plugins: Object.keys(manifest.plugins),
      pyxdec: manifest.pyxdec || null,
      fileCount: manifest.files.length,
      verified: Boolean(verified),
      manifestSha256: verified?.manifestSha256 || null,
    }, null, 2));
  } catch (error) {
    console.error(`ERROR: ${error.message}`);
    process.exit(1);
  }
}
