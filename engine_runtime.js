import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { hostPlatform, runtimePlatform } from './source/host_platform.js';

export const XDEC_BRIDGE_VERSION = '20261121-xdec-bridge-m0-1';
export const XDEC_MANIFEST_SCHEMA = 'ig5-xdec-byo-manifest-v1';
export const XDEC_BRIDGE_LIMITS = Object.freeze({
  maxManifestBytes: 4 * 1024 * 1024,
  maxFiles: 2048,
  maxSingleFileBytes: 128 * 1024 * 1024,
  maxTargetBytes: 64 * 1024 * 1024,
});
const XDEC_SHA256_RE = /^[a-f0-9]{64}$/;
const xdecSha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
function xdecFail(code, message, extra = {}) {
  throw Object.assign(new Error(message), { code, retryable: false, ...extra });
}
function sameFileIdentity(a, b) {
  return ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'].every((key) => a[key] === b[key]);
}
function readStableRegularFile(filename, maximum) {
  const resolved = path.resolve(filename);
  const before = fs.lstatSync(resolved, { bigint: true });
  if (before.isSymbolicLink() || !before.isFile()) xdecFail('XDEC_SYMLINK_REJECTED', `Expected a regular non-symlink file: ${resolved}`);
  if (before.size > BigInt(maximum)) xdecFail('XDEC_MANIFEST_INVALID', `File exceeds ${maximum} byte limit: ${resolved}`);
  const fd = fs.openSync(resolved, 'r');
  try {
    if (!sameFileIdentity(before, fs.fstatSync(fd, { bigint: true }))) xdecFail('XDEC_PIN_MISMATCH', 'File changed before read');
    const data = Buffer.alloc(Number(before.size));
    let offset = 0;
    while (offset < data.length) {
      const count = fs.readSync(fd, data, offset, data.length - offset, null);
      if (!count) xdecFail('XDEC_PIN_MISMATCH', 'File truncated during read');
      offset += count;
    }
    const after = fs.lstatSync(resolved, { bigint: true });
    if (!sameFileIdentity(before, fs.fstatSync(fd, { bigint: true })) || !sameFileIdentity(before, after)) {
      xdecFail('XDEC_PIN_MISMATCH', 'File changed while reading');
    }
    return data;
  } finally {
    fs.closeSync(fd);
  }
}
function validateXdecRelativePath(relPath) {
  if (typeof relPath !== 'string' || !relPath.length || relPath.length > 512 || relPath.includes('\0')) {
    xdecFail('XDEC_MANIFEST_INVALID', 'Manifest file path must be a non-empty bounded relative string');
  }
  if (path.isAbsolute(relPath) || /^[a-zA-Z]:/.test(relPath) || relPath.startsWith('\\') || relPath.startsWith('/')) {
    xdecFail('XDEC_PATH_TRAVERSAL', `Manifest path must be relative: ${relPath}`, { entryPath: relPath });
  }
  const segments = relPath.split(/[\\/]+/);
  if (segments.some((seg) => !seg || seg === '.' || seg === '..')) {
    xdecFail('XDEC_PATH_TRAVERSAL', `Manifest path contains forbidden traversal segment: ${relPath}`, { entryPath: relPath });
  }
  return segments.join('/');
}
function assertXdecNoSymlinkChain(rootReal, relNormalized) {
  let current = rootReal;
  for (const part of relNormalized.split('/')) {
    current = path.join(current, part);
    let stat;
    try {
      stat = fs.lstatSync(current);
    } catch (error) {
      xdecFail('XDEC_DIST_INCOMPLETE', `Required xdec file or directory missing: ${relNormalized}`, { missingPath: relNormalized, causeCode: error.code });
    }
    if (stat.isSymbolicLink()) {
      xdecFail('XDEC_SYMLINK_REJECTED', `Symbolic link rejected inside xdec root: ${relNormalized}`, { entryPath: relNormalized });
    }
  }
  const resolved = fs.realpathSync(current);
  const rel = path.relative(rootReal, resolved);
  if (rel && (rel.startsWith('..' + path.sep) || rel === '..' || path.isAbsolute(rel))) {
    xdecFail('XDEC_PATH_TRAVERSAL', `Resolved path escapes xdec root: ${relNormalized}`, { entryPath: relNormalized });
  }
  return resolved;
}

export function checkRuntimePolicy4551(componentPath, {
  policyRoot = path.join(process.env.IG5_HOME || path.join(os.homedir(), '.dsh', 'ig5'), 'runtime-policy-blocks'),
  platform = process.platform,
} = {}) {
  if (!componentPath || platform !== 'win32') return { state: 'no-known-block' };
  const key = path.win32.resolve(componentPath).toLowerCase();
  try {
    const stat = fs.lstatSync(policyRoot);
    if (stat.isSymbolicLink() || !stat.isDirectory()) return { state: 'unknown' };
    const recordFile = path.join(policyRoot, xdecSha256(key) + '.json');
    let raw;
    try {
      raw = readStableRegularFile(recordFile, 8192);
    } catch (error) {
      if (error.code === 'ENOENT') return { state: 'no-known-block' };
      throw error;
    }
    const value = JSON.parse(raw.toString('utf8'));
    const expectedKeys = ['automaticRetryAllowed', 'component', 'evidence', 'recordedAt', 'schema', 'source', 'winError'].join(',');
    if (value.schema !== 'ig5-runtime-policy-block-v1'
      || value.component !== key
      || value.winError !== 4551
      || value.automaticRetryAllowed !== false
      || Object.keys(value).sort().join(',') !== expectedKeys) {
      return { state: 'unknown' };
    }
    return {
      state: 'blocked',
      winError: 4551,
      component: key,
      recordSha256: xdecSha256(raw),
      automaticRetryAllowed: false,
    };
  } catch (error) {
    return { state: error.code === 'ENOENT' ? 'no-known-block' : 'unknown' };
  }
}

export function validateXdecManifest(xdecRoot, options = {}) {
  if (typeof xdecRoot !== 'string' || !xdecRoot.trim() || xdecRoot.includes('\0')) {
    xdecFail('XDEC_ROOT_INVALID', 'Explicit local xdec root directory is required');
  }
  const requested = path.resolve(xdecRoot);
  let rootStat;
  try {
    rootStat = fs.lstatSync(requested);
  } catch {
    xdecFail('XDEC_ROOT_UNAVAILABLE', `xdec root directory does not exist: ${requested}`);
  }
  if (rootStat.isSymbolicLink()) xdecFail('XDEC_SYMLINK_REJECTED', `xdec root must not be a symbolic link: ${requested}`);
  if (!rootStat.isDirectory()) xdecFail('XDEC_ROOT_INVALID', `xdec root is not a directory: ${requested}`);
  const rootReal = fs.realpathSync(requested);
  if (path.resolve(rootReal).toLowerCase() !== path.resolve(requested).toLowerCase()) {
    xdecFail('XDEC_SYMLINK_REJECTED', `xdec root contains symbolic link ancestor: ${requested}`);
  }

  const manifestFile = assertXdecNoSymlinkChain(rootReal, 'manifest.json');
  const manifestBytes = readStableRegularFile(manifestFile, XDEC_BRIDGE_LIMITS.maxManifestBytes);
  const manifestSha256 = xdecSha256(manifestBytes);
  let manifest;
  try {
    manifest = JSON.parse(manifestBytes.toString('utf8'));
  } catch (error) {
    xdecFail('XDEC_MANIFEST_INVALID', `Failed to parse xdec manifest.json: ${error.message}`);
  }
  if (!manifest || typeof manifest !== 'object' || manifest.schema !== XDEC_MANIFEST_SCHEMA) {
    xdecFail('XDEC_MANIFEST_INVALID', `manifest.json must declare schema "${XDEC_MANIFEST_SCHEMA}"`);
  }
  if (!Array.isArray(manifest.files) || !manifest.files.length || manifest.files.length > XDEC_BRIDGE_LIMITS.maxFiles) {
    xdecFail('XDEC_MANIFEST_INVALID', `manifest.json must list 1..${XDEC_BRIDGE_LIMITS.maxFiles} files`);
  }

  const execRel = validateXdecRelativePath(manifest.executable);
  const specRel = validateXdecRelativePath(manifest.specDir);
  const typesRel = validateXdecRelativePath(manifest.typesDir);
  const specDirReal = assertXdecNoSymlinkChain(rootReal, specRel);
  if (!fs.statSync(specDirReal).isDirectory()) xdecFail('XDEC_DIST_INCOMPLETE', `specDir is not a directory: ${specRel}`);
  const defaultSpecFileRel = `${specRel}/arm64.xspec`;
  const specFileRel = manifest.specFile !== undefined && manifest.specFile !== null
    ? validateXdecRelativePath(manifest.specFile)
    : (fs.existsSync(path.join(specDirReal, 'arm64.xspec')) ? defaultSpecFileRel : null);
  const specFileReal = specFileRel ? assertXdecNoSymlinkChain(rootReal, specFileRel) : null;
  if (specFileReal && !fs.statSync(specFileReal).isFile()) xdecFail('XDEC_DIST_INCOMPLETE', `specFile is not a regular file: ${specFileRel}`);
  const typesDirReal = assertXdecNoSymlinkChain(rootReal, typesRel);
  if (!fs.statSync(typesDirReal).isDirectory()) xdecFail('XDEC_DIST_INCOMPLETE', `typesDir is not a directory: ${typesRel}`);

  const relocatable = manifest.typesDirRelocatable === true;
  if (!relocatable) {
    const compiledTypes = manifest.compiledTypesDir;
    if (typeof compiledTypes !== 'string' || !path.isAbsolute(compiledTypes) || compiledTypes.includes('\0')) {
      xdecFail('XDEC_TYPES_DIR_UNRELOCATABLE', 'Non-relocatable xdec build must declare an existing absolute compiledTypesDir in manifest.json');
    }
    let compiledStat;
    try { compiledStat = fs.statSync(compiledTypes); } catch { compiledStat = null; }
    if (!compiledStat || !compiledStat.isDirectory()) {
      xdecFail('XDEC_TYPES_DIR_UNRELOCATABLE', `Hardcoded XDEC_TYPES_DIR is unreachable on this host: ${compiledTypes}`, { compiledTypesDir: compiledTypes });
    }
  }

  const verifiedFiles = new Map();
  for (const row of manifest.files) {
    if (!row || typeof row !== 'object') xdecFail('XDEC_MANIFEST_INVALID', 'Invalid manifest file entry');
    const rel = validateXdecRelativePath(row.path);
    if (verifiedFiles.has(rel)) xdecFail('XDEC_MANIFEST_INVALID', `Duplicate manifest entry: ${rel}`);
    if (!XDEC_SHA256_RE.test(String(row.sha256 || ''))) xdecFail('XDEC_MANIFEST_INVALID', `Invalid sha256 in manifest for ${rel}`);
    if (!Number.isSafeInteger(row.bytes) || row.bytes < 0 || row.bytes > XDEC_BRIDGE_LIMITS.maxSingleFileBytes) {
      xdecFail('XDEC_MANIFEST_INVALID', `Invalid byte length in manifest for ${rel}`);
    }
    const resolved = assertXdecNoSymlinkChain(rootReal, rel);
    const stat = fs.statSync(resolved);
    if (!stat.isFile()) xdecFail('XDEC_DIST_INCOMPLETE', `Manifest entry is not a regular file: ${rel}`);
    const data = readStableRegularFile(resolved, XDEC_BRIDGE_LIMITS.maxSingleFileBytes);
    if (data.length !== row.bytes) {
      xdecFail('XDEC_PIN_MISMATCH', `File size mismatch for ${rel}: expected ${row.bytes}, got ${data.length}`, {
        file: rel, expectedBytes: row.bytes, actualBytes: data.length,
      });
    }
    const actualSha = xdecSha256(data);
    if (actualSha !== row.sha256) {
      xdecFail('XDEC_PIN_MISMATCH', `SHA-256 mismatch for ${rel}: expected ${row.sha256}, got ${actualSha}`, {
        file: rel, expectedSha256: row.sha256, actualSha256: actualSha,
      });
    }
    verifiedFiles.set(rel, { path: resolved, bytes: data.length, sha256: actualSha });
  }

  if (!verifiedFiles.has(execRel)) xdecFail('XDEC_DIST_INCOMPLETE', `Executable "${execRel}" must be verified in manifest.files`);
  const executablePath = verifiedFiles.get(execRel).path;

  const plugins = {};
  if (manifest.plugins !== undefined) {
    if (!manifest.plugins || typeof manifest.plugins !== 'object' || Array.isArray(manifest.plugins)) {
      xdecFail('XDEC_MANIFEST_INVALID', 'manifest.plugins must be an object mapping plugin names to relative paths');
    }
    for (const [name, pRelRaw] of Object.entries(manifest.plugins)) {
      const pRel = validateXdecRelativePath(pRelRaw);
      if (!verifiedFiles.has(pRel)) xdecFail('XDEC_DIST_INCOMPLETE', `Plugin "${name}" (${pRel}) must be verified in manifest.files`);
      plugins[name] = verifiedFiles.get(pRel);
    }
  }

  let pyxdecEntry = null;
  if (manifest.pyxdec !== undefined && manifest.pyxdec !== null) {
    const pyxRel = validateXdecRelativePath(manifest.pyxdec);
    if (!verifiedFiles.has(pyxRel)) xdecFail('XDEC_DIST_INCOMPLETE', `pyxdec module "${pyxRel}" must be verified in manifest.files`);
    pyxdecEntry = verifiedFiles.get(pyxRel);
  }

  const policyOpts = { policyRoot: options.policyRoot, platform: options.platform };
  const policyTargets = [executablePath, ...Object.values(plugins).map((p) => p.path)];
  if (pyxdecEntry) policyTargets.push(pyxdecEntry.path);
  for (const binPath of policyTargets) {
    const policy = checkRuntimePolicy4551(binPath, policyOpts);
    if (policy.state === 'blocked') {
      xdecFail('RUNTIME_POLICY_BLOCKED_4551', `Windows policy 4551 previously blocked ${binPath}; refusing to retry or relocate`, {
        winError: 4551, component: policy.component, recordSha256: policy.recordSha256, automaticRetryAllowed: false,
      });
    }
  }

  return {
    schema: 'ig5-xdec-verified-runtime-v1',
    bridgeVersion: XDEC_BRIDGE_VERSION,
    root: rootReal,
    manifestSha256,
    executablePath,
    executableSha256: verifiedFiles.get(execRel).sha256,
    specDir: specDirReal,
    specFile: specFileReal,
    typesDir: typesDirReal,
    typesDirRelocatable: relocatable,
    compiledTypesDir: relocatable ? null : manifest.compiledTypesDir,
    plugins,
    pyxdecAvailable: Boolean(pyxdecEntry),
    pyxdecPath: pyxdecEntry ? pyxdecEntry.path : null,
    pyxdecSha256: pyxdecEntry ? pyxdecEntry.sha256 : null,
    pyxdecDir: pyxdecEntry ? path.dirname(pyxdecEntry.path) : null,
    verifiedFileCount: verifiedFiles.size,
    distributionMode: 'byo-external-only',
    bundledInPortable: false,
  };
}

const names = new Set(['reverse', 'ghidra', 'x64dbg', 'xdec']);
export function engineId(value) {
  const id = String(value || '').toLowerCase();
  if (!names.has(id)) throw new Error(`Unknown IG5 engine: ${value}`);
  return id;
}

// DSH loads profile dependencies through directory junctions. Resolve the
// loaded package itself, including hosts using --preserve-symlinks; never guess
// another .dsh/plugins copy whose code and runtime may belong to another build.
const PLUGIN_ROOT = fs.realpathSync(path.dirname(fileURLToPath(import.meta.url)));
const BUNDLED_RUNTIME_ROOT = path.join(PLUGIN_ROOT, 'runtimes');
const pathKeys = ['pythonExe', 'ghidraHome', 'javaHome', 'headlessExe', 'headless32Exe', 'x64dbgExe', 'x32dbgExe',
  'pythonLibrary', 'pythonStdlib', 'pythonModules', 'jpypeLibrary'];
const inside = (root, value) => { const relative = path.relative(root, value); return !path.isAbsolute(relative) && relative !== '..' && !relative.startsWith('..' + path.sep); };
const relativePath = value => typeof value === 'string' && value.length > 0 && !/[\0:]/.test(value) && !path.isAbsolute(value) && !path.win32.isAbsolute(value);

function readText(file, limit = 1048576) {
  if (fs.statSync(file).size > limit) throw new Error('Runtime metadata is too large: ' + file);
  return fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '');
}

function peArchitecture(file, expected) {
  const descriptor = fs.openSync(file, 'r');
  try {
    const dos = Buffer.alloc(64), pe = Buffer.alloc(26);
    if (fs.readSync(descriptor, dos, 0, dos.length, 0) !== dos.length || dos.toString('ascii', 0, 2) !== 'MZ') throw new Error('invalid DOS header');
    const offset = dos.readUInt32LE(0x3c);
    if (offset < 64 || offset > 16777216 || offset + pe.length > fs.fstatSync(descriptor).size
        || fs.readSync(descriptor, pe, 0, pe.length, offset) !== pe.length || pe.readUInt32LE(0) !== 0x4550) throw new Error('invalid PE header');
    const machine = pe.readUInt16LE(4), magic = pe.readUInt16LE(24);
    if (machine !== (expected === 64 ? 0x8664 : 0x14c) || magic !== (expected === 64 ? 0x20b : 0x10b)) throw new Error(`expected Windows x${expected} PE`);
  } finally { fs.closeSync(descriptor); }
}

function elfArchitecture(file, expected = 183) {
  const descriptor = fs.openSync(file, 'r');
  try {
    const header = Buffer.alloc(64);
    if (fs.readSync(descriptor, header, 0, 64, 0) !== 64 || header.readUInt32BE(0) !== 0x7f454c46
        || header[4] !== 2 || header[5] !== 1 || header[6] !== 1 || header.readUInt16LE(18) !== expected
        || ![2, 3].includes(header.readUInt16LE(16)) || header.readUInt32LE(20) !== 1
        || header.readUInt16LE(52) !== 64) throw new Error('expected Linux ELF64 little-endian executable/shared object for this host architecture');
  } finally { fs.closeSync(descriptor); }
}

function machArchitecture(file) {
  const descriptor = fs.openSync(file, 'r');
  try {
    const header = Buffer.alloc(32);
    // Deliberately reject FAT/universal binaries: the pack must contain a native
    // arm64 slice, without depending on Rosetta or selecting a different slice.
    if (fs.readSync(descriptor, header, 0, header.length, 0) !== header.length
        || header.readUInt32LE(0) !== 0xfeedfacf || header.readUInt32LE(4) !== 0x0100000c
        || ![2, 6, 8].includes(header.readUInt32LE(12))) {
      throw new Error('expected thin macOS Mach-O 64-bit arm64 executable/dylib/bundle');
    }
  } finally { fs.closeSync(descriptor); }
}

/** Validate structure and small native headers. Full SHA-256 verification belongs to packaging/install. */
export function readRuntime(root, engine, override, options = {}) {
  const host = options.host || hostPlatform();
  const windows = host.id === 'win32-x64';
  const mac = host.id === 'darwin-arm64';
  const validation = windows ? 'structure-and-pe-headers' : mac ? 'structure-and-mach-o-headers' : 'structure-and-elf-headers';
  const nativeArchitecture = windows ? peArchitecture : mac ? machArchitecture
    : (value, bits) => elfArchitecture(value, host.arch === 'x64' ? 62 : 183);
  const pathKey = value => windows ? value.replaceAll('\\', '/').toLowerCase() : value.replaceAll('\\', '/');
  const source = options.source || (override ? 'override' : 'config');
  const location = path.resolve(override || path.join(root, engine, 'runtime.json'));
  let file = location;
  try { if (fs.statSync(location).isDirectory()) file = path.join(location, 'runtime.json'); } catch {}
  const base = path.dirname(file), errors = [];
  let raw = {}, inventory, physicalBase;
  const failure = () => ({ ...raw, engine, source, platform: raw.platform || host.id, manifest: file, root: base, available: false,
    validation, integrityVerified: false, validationErrors: errors,
    reason: errors.slice(0, 8).join('; ') });
  if (!host.supported || engine === 'x64dbg' && !windows) {
    errors.push(!host.supported ? host.reason : 'x64dbg requires a Windows x64 host; no macOS/Linux/Android/iOS native runtime is supported');
    return failure();
  }
  try {
    if (!fs.statSync(file).isFile()) throw new Error('Runtime manifest is not a file');
    physicalBase = fs.realpathSync(base);
    if (!inside(physicalBase, fs.realpathSync(file))) throw new Error('Runtime manifest escapes its pack directory');
    raw = JSON.parse(readText(file));
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('Runtime manifest must be an object');
    if (raw.engine && String(raw.engine).toLowerCase() !== engine) throw new Error('Runtime manifest engine does not match ' + engine);
    if (raw.schemaVersion !== undefined && raw.schemaVersion !== 1) throw new Error('Unsupported runtime manifest schema');
    if (!['ghidra', 'x64dbg'].includes(engine)) throw new Error('Unsupported standalone runtime engine');
    runtimePlatform(raw, host);
    if (source === 'bundled') {
      const bundleRoot = path.resolve(options.bundleRoot || root), physicalBundle = fs.realpathSync(bundleRoot);
      if (!inside(fs.realpathSync(PLUGIN_ROOT), physicalBundle) || !inside(physicalBundle, physicalBase)) throw new Error('Bundled runtime directory escapes the plugin');
      const bundleFile = path.join(bundleRoot, 'manifest.json');
      if (!inside(physicalBundle, fs.realpathSync(bundleFile))) throw new Error('Bundle inventory escapes the runtime directory');
      const bundle = JSON.parse(readText(bundleFile, 67108864));
      if (bundle.schemaVersion !== 1 || bundle.platform !== host.id || typeof bundle.pluginVersion !== 'string'
          || !Array.isArray(bundle.engines) || !(windows ? ['ghidra', 'x64dbg'] : ['ghidra']).every(id => bundle.engines.includes(id))
          || !Array.isArray(bundle.files) || !bundle.files.length) throw new Error('Invalid bundled runtime inventory');
      inventory = { root: bundleRoot, files: new Map() };
      for (const entry of bundle.files) {
        if (!relativePath(entry.path) || !inside(bundleRoot, path.resolve(bundleRoot, entry.path)) || !Number.isSafeInteger(entry.bytes)
            || entry.bytes < 0 || !/^[0-9a-f]{64}$/i.test(entry.sha256 || '') || inventory.files.has(pathKey(entry.path))) throw new Error('Invalid file entry in bundled runtime inventory');
        inventory.files.set(pathKey(entry.path), entry.bytes);
      }
    }
  } catch (error) {
    if (error.code === 'ENOENT' && !fs.existsSync(file)) {
      if (source === 'bundled') errors.push(windows
        ? `Bundled ${engine === 'ghidra' ? 'Ghidra' : 'x64dbg'} runtime.json is missing from the loaded plugin. Complete install.ps1 from the verified full distribution, then restart DSH; a source-only npm copy cannot run this engine.`
        : `Missing matching ${host.id} runtime pack: the loaded plugin has no matching runtime.json. Install a validated pack for this host or configure an explicit matching runtime.`);
      else errors.push(`Configured ${engine === 'ghidra' ? 'Ghidra' : 'x64dbg'} runtime.json is missing. Check ${engine}Runtime and runtimeRoot configuration, or the matching IG5 environment override.`);
    } else errors.push('Runtime metadata unavailable: ' + error.message);
    return failure();
  }

  const resolved = { ...raw, engine, source, platform: raw.platform || 'win32-x64', manifest: file, root: base };
  for (const key of pathKeys) {
    if (!raw[key]) continue;
    const value = relativePath(raw[key]) ? path.resolve(base, raw[key]) : null;
    if (!value || !inside(base, value)) { errors.push(`Manifest ${key} must be a contained relative path`); continue; }
    resolved[key] = value;
  }
  const component = (value, label, kind = 'file', bits = null) => {
    try {
      if (!value || !path.isAbsolute(value) || !inside(base, value)) throw new Error('missing or unsafe path');
      const stat = fs.statSync(value);
      if (kind === 'directory' ? !stat.isDirectory() : !stat.isFile() || !stat.size) throw new Error('required ' + kind + ' is missing or empty');
      if (!inside(physicalBase, fs.realpathSync(value))) throw new Error('path escapes the runtime pack through a link');
      if (inventory && kind !== 'directory') {
        const expected = inventory.files.get(pathKey(path.relative(inventory.root, value)));
        if (expected === undefined || expected !== stat.size) throw new Error('file is missing from inventory or has a different byte size');
      }
      if (kind === 'executable') fs.accessSync(value, fs.constants.X_OK);
      if (bits) nativeArchitecture(value, bits);
      return value;
    } catch (error) { errors.push(label + ': ' + error.message); return null; }
  };
  const under = (home, suffix, label, kind = 'file', bits = null) => component(home && path.join(home, suffix), label, kind, bits);
  component(file, 'runtime.json');
  const python = component(resolved.pythonExe, 'pythonExe', windows ? 'file' : 'executable', 64);
  const pythonHome = python && (windows ? path.dirname(python) : path.dirname(path.dirname(python)));
  if (windows) {
    for (const name of ['python312.dll', 'vcruntime140.dll', 'vcruntime140_1.dll']) under(pythonHome, name, 'Python ' + name, 'file', 64);
    under(pythonHome, 'python312.zip', 'Python standard library');
    const pth = under(pythonHome, 'python312._pth', 'Python isolated search path');
    if (pth) {
      try {
        const entries = readText(pth, 65536).split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith('#') && line !== 'import site');
        if (!entries.includes('python312.zip') || !entries.includes('.')) throw new Error('missing bundled Python paths');
        for (const entry of entries.filter(line => line !== '.')) {
          const item = relativePath(entry) ? path.resolve(pythonHome, entry) : null;
          if (!item || !inside(base, item) || !inside(physicalBase, fs.realpathSync(item))) throw new Error('Python search path escapes the runtime pack');
        }
        if (engine === 'ghidra' && !entries.includes('pylib')) throw new Error('isolated PyGhidra dependencies are missing');
      } catch (error) { errors.push('Python isolated search path: ' + error.message); }
    }
  } else {
    if (raw.pythonVersion !== '3.12') errors.push(`${mac ? 'macOS' : 'Linux'} pack must declare the supported Python ABI pythonVersion=3.12`);
    if (mac && !/^libpython3\.12\.dylib$/.test(path.basename(resolved.pythonLibrary || ''))) errors.push('macOS Python shared library must be libpython3.12.dylib');
    component(resolved.pythonLibrary, 'Python shared library', 'file', 64);
    const stdlib = component(resolved.pythonStdlib, 'Python standard library', 'directory');
    for (const name of ['os.py', 'site.py', 'encodings/__init__.py']) under(stdlib, name, 'Python standard library ' + name);
    component(resolved.pythonModules, 'Python site packages', 'directory');
    const jpypeName = mac ? '_jpype.cpython-312-darwin.so'
      : host.arch === 'x64' ? '_jpype.cpython-312-x86_64-linux-gnu.so' : '_jpype.cpython-312-aarch64-linux-gnu.so';
    if (path.basename(resolved.jpypeLibrary || '') !== jpypeName
        || !resolved.pythonModules || path.dirname(resolved.jpypeLibrary || '') !== resolved.pythonModules) {
      errors.push(`${mac ? 'macOS' : 'Linux'} JPype library must be ${jpypeName} in Python 3.12 site-packages`);
    }
    component(resolved.jpypeLibrary, 'JPype native extension', 'file', 64);
  }
  if (engine === 'ghidra') {
    const ghidra = component(resolved.ghidraHome, 'ghidraHome', 'directory');
    const java = component(resolved.javaHome, 'javaHome', 'directory');
    const properties = under(ghidra, 'Ghidra/application.properties', 'Ghidra application properties');
    const release = under(java, 'release', 'JDK release');
    if (properties && release) {
      try {
        const app = readText(properties), jdk = readText(release, 65536);
        const minimum = Number(app.match(/^application\.java\.min=(\d+)/m)?.[1]);
        const major = Number(jdk.match(/^JAVA_VERSION="(\d+)/m)?.[1]);
        const actualVersion = app.match(/^application\.version=(.+)$/m)?.[1].trim();
        if (!minimum || !major || major < minimum
            || !(windows || host.arch === 'x64' ? /^OS_ARCH="(?:x86_64|amd64)"/m : /^OS_ARCH="(?:aarch64|arm64)"/m).test(jdk)
            || mac && !/^OS_NAME="(?:Darwin|Mac OS X)"/m.test(jdk)) throw new Error('JDK architecture/version is incompatible with Ghidra');
        if (raw.version && raw.version !== actualVersion) throw new Error('Ghidra application version does not match its manifest');
      } catch (error) { errors.push('Ghidra/JDK metadata: ' + error.message); }
    }
    under(java, windows ? 'bin/java.exe' : 'bin/java', 'JDK java', windows ? 'file' : 'executable', 64);
    under(java, windows ? 'bin/server/jvm.dll' : mac ? 'lib/server/libjvm.dylib' : 'lib/server/libjvm.so', 'JDK JVM', 'file', 64);
    if (windows) for (const name of ['vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll']) under(java, 'bin/' + name, 'JDK C++ runtime ' + name, 'file', 64);
    if (!windows) {
      const jliSuffix = mac ? 'lib/libjli.dylib' : 'lib/jli/libjli.so';
      // JDK 25 on Linux no longer ships libjli; only require it when the JDK provides it.
      if (mac || (java && fs.existsSync(path.join(java, jliSuffix)))) under(java, jliSuffix, 'JDK launcher library', 'file', 64);
      under(java, 'lib/modules', 'JDK runtime modules');
    }
    if (java && fs.existsSync(path.join(java, 'lib', 'modules'))) under(java, 'lib/modules', 'JDK runtime modules');
    else under(java, 'jmods/java.base.jmod', 'JDK base module');
    under(java, 'legal', 'JDK licenses', 'directory');
    for (const [suffix, label] of [
      ['Ghidra/Framework/Utility/lib/Utility.jar', 'Ghidra Utility.jar'],
      ['Ghidra/Features/Base/lib/Base.jar', 'Ghidra Base.jar'],
      ['Ghidra/Features/PyGhidra/lib/PyGhidra.jar', 'Ghidra PyGhidra.jar'],
      ['Ghidra/Processors/x86/data/languages/x86-64.sla', 'Ghidra x86 language'],
      ['LICENSE', 'Ghidra license'], ['bom.json', 'Ghidra component inventory'],
    ]) under(ghidra, suffix, label);
    under(ghidra, 'licenses', 'Ghidra third-party licenses', 'directory');
    const nativeOsDir = windows ? 'win_x86_64' : mac ? 'mac_arm_64' : (host.arch === 'x64' ? 'linux_x86_64' : 'linux_arm_64');
    under(ghidra, windows ? 'Ghidra/Features/Decompiler/os/win_x86_64/decompile.exe'
      : `Ghidra/Features/Decompiler/os/${nativeOsDir}/decompile`, 'Ghidra native decompiler', windows ? 'file' : 'executable', 64);
    if (mac || host.id === 'linux-x64') under(ghidra, `Ghidra/Features/Decompiler/os/${nativeOsDir}/sleigh`, 'Ghidra native sleigh', 'executable', 64);
    for (const name of ['pyghidra/__init__.py', 'pyghidra/launcher.py', 'jpype/__init__.py', 'packaging/__init__.py', 'org.jpype.jar']) under(windows ? pythonHome && path.join(pythonHome, 'pylib') : resolved.pythonModules, name, 'Python dependency ' + name);
    if (windows) under(pythonHome, 'pylib/_jpype.cp312-win_amd64.pyd', 'JPype native extension', 'file', 64);
    if (source === 'bundled' && windows) {
      const proof = raw.jpypeBootstrap;
      if (proof?.patch !== 'ig5-jpype-context-v1' || proof.version !== '1.5.2'
          || proof.property !== 'ig5.jpype.native_filename' || proof.nativeFilename !== '_jpype.cp312-win_amd64.pyd'
          || proof.sourceRoot !== 'licenses/ig5-jpype-bootstrap'
          || !['upstreamSourceSha256', 'upstreamJarSha256', 'patchedJarSha256', 'patchedSourceSha256', 'patchSha256']
            .every(key => /^[0-9a-f]{64}$/i.test(proof[key] || ''))) errors.push('Bundled JPype Unicode bootstrap provenance is missing or incompatible');
      for (const name of ['LICENSE', 'UPSTREAM-NOTICE', 'NOTICE.txt', 'README.md', 'JPypeContext.java',
        'unicode-bootstrap.patch', 'upstream-JPypeContext.java', 'provenance.json']) {
        under(base, 'licenses/ig5-jpype-bootstrap/' + name, 'JPype bootstrap ' + name);
      }
    }
  } else {
    if (raw.bridge !== 'ig5-native') errors.push('x64dbg requires the bundled ig5-native bridge');
    if (!['headless', 'gui-hidden'].includes(raw.mode || 'headless')) errors.push('Unsupported x64dbg mode');
    for (const bits of [64, 32]) {
      component(resolved[bits === 64 ? 'x64dbgExe' : 'x32dbgExe'], `x${bits} debugger`, 'file', bits);
      component(resolved[bits === 64 ? 'headlessExe' : 'headless32Exe'], `x${bits} headless debugger`, 'file', bits);
      const directory = path.join(base, 'snapshot', 'release', 'x' + bits);
      under(directory, `plugins/ig5-bridge.dp${bits}`, `x${bits} native bridge`, 'file', bits);
      for (const name of [`x${bits}dbg.dll`, `x${bits}bridge.dll`, `x${bits}_dbg.dll`, `x${bits}_bridge.dll`,
        'jansson.dll', 'TitanEngine.dll', 'Scylla.dll', 'Qt5Core.dll', 'Qt5Gui.dll', 'Qt5Widgets.dll', 'msvcp140.dll', 'vcruntime140.dll']) under(directory, name, `x${bits} ${name}`, 'file', bits);
      if (bits === 64) under(directory, 'vcruntime140_1.dll', 'x64 vcruntime140_1.dll', 'file', 64);
    }
    under(base, 'licenses', 'x64dbg licenses', 'directory');
  }
  under(pythonHome, 'LICENSE.txt', 'Python license');
  return { ...resolved, available: errors.length === 0, portable: errors.length === 0,
    validation, integrityVerified: false, validationErrors: errors,
    ...(errors.length ? { reason: errors.slice(0, 8).join('; ') } : {}) };
}

export function runtimeConfiguration(cfg = {}, options = {}) {
  const reverseProvider = cfg.reverseProvider === undefined ? 'bundled' : cfg.reverseProvider;
  if (reverseProvider !== 'bundled' && reverseProvider !== 'commercial') throw new Error('reverseProvider must be bundled or commercial');
  const host = options.host || hostPlatform();
  const defaultRuntimeRoot = host.id === 'win32-x64' ? BUNDLED_RUNTIME_ROOT : path.join(BUNDLED_RUNTIME_ROOT, host.id);
  const home = path.resolve(cfg.home || process.env.IG5_HOME || path.join(os.homedir(), '.dsh', 'ig5'));
  const runtimeRoot = path.resolve(cfg.runtimeRoot || process.env.IG5_RUNTIME_ROOT || defaultRuntimeRoot);
  const rootSource = cfg.runtimeRoot ? 'config' : process.env.IG5_RUNTIME_ROOT ? 'environment' : 'bundled';
  const select = engine => {
    const value = cfg[engine + 'Runtime'] || process.env['IG5_' + engine.toUpperCase() + '_RUNTIME'];
    const source = cfg[engine + 'Runtime'] ? 'config' : value ? 'environment' : rootSource;
    return readRuntime(runtimeRoot, engine, value, { source, bundleRoot: runtimeRoot, host });
  };
  // Stock Ghidra rejects project paths containing a leading-dot segment (e.g. ~/.dsh).
  // Keep the default database location outside the hidden IG5 config directory.
  const defaultProjectRoot = host.id === 'darwin-arm64'
    ? path.join(os.homedir(), 'Library', 'Application Support', 'DeepSeek Harness', 'IG5', 'projects')
    : path.join(home, 'projects');
  const visibleProjectRoot = host.platform === 'linux'
    && defaultProjectRoot.split(path.sep).some(segment => segment.startsWith('.'))
    ? path.join(os.homedir(), 'IG5Projects') : defaultProjectRoot;
  const ghidraPack = select('ghidra');
  const x64dbgPack = select('x64dbg');
  const xdecRoot = cfg.xdecRoot || process.env.IG5_XDEC_ROOT || null;
  let xdecPack;
  if (!xdecRoot) {
    const builtinSpecDir = ghidraPack?.ghidraHome
      ? path.join(ghidraPack.ghidraHome, 'Ghidra', 'Processors', 'AARCH64', 'data', 'languages')
      : null;
    const builtinDecompilerDll = path.join(PLUGIN_ROOT, 'adapters', 'kernel', 'native', 'ig5_decompiler.dll');
    const hasBuiltinSleigh = Boolean(
      ghidraPack?.available
      && builtinSpecDir && fs.existsSync(builtinSpecDir)
      && (host.id !== 'win32-x64' || fs.existsSync(builtinDecompilerDll)),
    );
    xdecPack = hasBuiltinSleigh ? {
      engine: 'xdec',
      source: 'bundled',
      distributionMode: 'bundled-sleigh-arm64',
      platform: host.id,
      available: true,
      portable: true,
      readOnly: true,
      executablePath: '@ig5-builtin-sleigh',
      specDir: builtinSpecDir,
      pythonExe: ghidraPack.pythonExe,
      plugins: {},
      reason: '内置五代 Sleigh AArch64 / Mach-O64 / Objective-C 只读引擎已就绪（亦可通过 IG5_XDEC_ROOT 挂载外部扩展）。',
    } : {
      engine: 'xdec',
      source: 'byo-external',
      platform: host.id,
      available: false,
      portable: false,
      readOnly: true,
      reason: 'Optional BYO xdec root not configured (set IG5_XDEC_ROOT or cfg.xdecRoot)',
    };
  } else {
    try {
      const verified = validateXdecManifest(xdecRoot, { policyRoot: path.join(home, 'runtime-policy-blocks') });
      xdecPack = {
        ...verified,
        engine: 'xdec',
        source: cfg.xdecRoot ? 'config' : 'environment',
        platform: host.id,
        available: true,
        portable: false,
        readOnly: true,
        manifest: path.join(verified.root, 'manifest.json'),
        pythonExe: cfg.xdecPythonExe || ghidraPack.pythonExe,
      };
    } catch (error) {
      xdecPack = {
        engine: 'xdec',
        source: cfg.xdecRoot ? 'config' : 'environment',
        platform: host.id,
        root: path.resolve(String(xdecRoot)),
        available: false,
        portable: false,
        readOnly: true,
        code: error.code || 'XDEC_UNAVAILABLE',
        reason: error.message,
      };
    }
  }
  return { host, home, runtimeRoot, reverseProvider, projectRoot: path.resolve(cfg.projectRoot || visibleProjectRoot),
    ghidra: ghidraPack, x64dbg: x64dbgPack, xdec: xdecPack };
}

export function terminateTree(proc, options = {}) {
  if (!proc?.pid || proc.exitCode !== null || proc.signalCode) return;
  const platform = options.platform || process.platform;
  // Only the process created by this instance and its children are terminated.
  if (platform === 'win32') {
    const killer = (options.spawnProcess || spawn)('taskkill.exe', ['/PID', String(proc.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
    killer.on('error', () => { try { proc.kill(); } catch {} });
  } else {
    if (proc.__ig5ProcessGroup) {
      try { (options.kill || process.kill)(-proc.pid, 'SIGKILL'); return; }
      catch (error) { if (error.code === 'ESRCH') return; }
    }
    try { proc.kill('SIGKILL'); } catch {}
  }
}
