import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import {
  XDEC_MANIFEST_SCHEMA,
  validateXdecManifest,
  buildXdecEnvironment,
  stageIsolatedTarget,
} from '../source/native_xdec_bridge.js';
import { LiftXdecJobs } from '../source/lift_xdec_jobs.js';
import { generateXdecManifest } from './generate_xdec_manifest.mjs';

const sha = (buf) => createHash('sha256').update(buf).digest('hex');

function createFakeXdecRoot(baseDir, overrides = {}) {
  const root = path.join(baseDir, 'xdec-byo');
  fs.mkdirSync(path.join(root, 'bin'), { recursive: true });
  fs.mkdirSync(path.join(root, 'specs', 'arm64'), { recursive: true });
  fs.mkdirSync(path.join(root, 'types', 'presets'), { recursive: true });

  const files = {
    'bin/xdec.exe': Buffer.from('MZ-fake-xdec-exe-for-manifest-test'),
    'bin/ollvm_deobf.dll': Buffer.from('MZ-fake-ollvm-plugin'),
    'specs/arm64.xspec': Buffer.from('spec arm64 {}'),
    'types/presets/android-ndk.hdecl': Buffer.from('typedef unsigned long size_t;'),
  };
  const manifestFiles = [];
  for (const [rel, data] of Object.entries(files)) {
    const full = path.join(root, ...rel.split('/'));
    fs.writeFileSync(full, data);
    manifestFiles.push({ path: rel, bytes: data.length, sha256: sha(data) });
  }
  const manifest = {
    schema: XDEC_MANIFEST_SCHEMA,
    version: '1',
    executable: 'bin/xdec.exe',
    specDir: 'specs',
    typesDir: 'types',
    typesDirRelocatable: false,
    compiledTypesDir: path.join(root, 'types'),
    plugins: { ollvm_deobf: 'bin/ollvm_deobf.dll' },
    files: manifestFiles,
    ...overrides,
  };
  fs.writeFileSync(path.join(root, 'manifest.json'), JSON.stringify(manifest, null, 2));
  return { root, files, manifest };
}

test('validateXdecManifest verifies intact BYO distribution and builds sanitized env', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-xdec-m0-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const { root } = createFakeXdecRoot(dir);
  const policyDir = path.join(dir, 'empty-policy');
  fs.mkdirSync(policyDir);
  const verified = validateXdecManifest(root, { policyRoot: policyDir });
  assert.equal(verified.schema, 'ig5-xdec-verified-runtime-v1');
  assert.equal(verified.verifiedFileCount, 4);
  assert.equal(verified.distributionMode, 'byo-external-only');
  assert.equal(verified.bundledInPortable, false);
  assert(verified.plugins.ollvm_deobf.path.endsWith('ollvm_deobf.dll'));

  const env = buildXdecEnvironment(verified, {
    PATH: 'C:\\Windows\\System32',
    OPENAI_API_KEY: 'sk-secret-must-strip',
    DEEPSEEK_API_KEY: 'ds-secret-must-strip',
    IG5_HOME: dir,
  });
  assert.equal(env.XDEC_SPEC, verified.specFile || verified.specDir);
  assert(verified.specFile.endsWith('arm64.xspec'));
  assert.equal(env.OPENAI_API_KEY, undefined);
  assert.equal(env.DEEPSEEK_API_KEY, undefined);
  assert.equal(env.IG5_HOME, dir);
  assert.equal(env.XDEC_TYPES_DIR, undefined, 'Non-relocatable build must not advertise XDEC_TYPES_DIR');

  // Relocatable build exposes XDEC_TYPES_DIR
  const reloc = createFakeXdecRoot(path.join(dir, 'reloc'), { typesDirRelocatable: true, compiledTypesDir: undefined });
  const verifiedReloc = validateXdecManifest(reloc.root, { policyRoot: policyDir });
  const relocEnv = buildXdecEnvironment(verifiedReloc, {});
  assert.equal(relocEnv.XDEC_TYPES_DIR, verifiedReloc.typesDir);
});

test('validateXdecManifest fails closed on tamper, missing file, traversal, unreachable XDEC_TYPES_DIR, and 4551 block', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-xdec-neg-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const policyDir = path.join(dir, 'policy');
  fs.mkdirSync(policyDir);

  // 1. Unreachable hardcoded XDEC_TYPES_DIR
  const badTypes = createFakeXdecRoot(path.join(dir, 't1'), { compiledTypesDir: path.join(dir, 'does-not-exist-types') });
  assert.throws(() => validateXdecManifest(badTypes.root, { policyRoot: policyDir }), { code: 'XDEC_TYPES_DIR_UNRELOCATABLE' });

  // 2. SHA-256 tamper
  const tampered = createFakeXdecRoot(path.join(dir, 't2'));
  fs.writeFileSync(path.join(tampered.root, 'bin', 'ollvm_deobf.dll'), Buffer.from('MZ-fake-ollvm-TAMPER'));
  assert.throws(() => validateXdecManifest(tampered.root, { policyRoot: policyDir }), { code: 'XDEC_PIN_MISMATCH' });

  // 3. Missing file
  const missing = createFakeXdecRoot(path.join(dir, 't3'));
  fs.unlinkSync(path.join(missing.root, 'bin', 'ollvm_deobf.dll'));
  assert.throws(() => validateXdecManifest(missing.root, { policyRoot: policyDir }), { code: 'XDEC_DIST_INCOMPLETE' });

  // 4. Path traversal
  const trav = createFakeXdecRoot(path.join(dir, 't4'), {
    files: [{ path: '../outside.bin', bytes: 4, sha256: 'a'.repeat(64) }],
  });
  assert.throws(() => validateXdecManifest(trav.root, { policyRoot: policyDir }), { code: 'XDEC_PATH_TRAVERSAL' });

  // 5. Windows 4551 policy block refuses to launch or retry
  const blocked = createFakeXdecRoot(path.join(dir, 't5'));
  const execReal = fs.realpathSync(path.join(blocked.root, 'bin', 'xdec.exe'));
  const compKey = path.win32.resolve(execReal).toLowerCase();
  const blockRecord = {
    schema: 'ig5-runtime-policy-block-v1',
    component: compKey,
    winError: 4551,
    recordedAt: '2026-11-21T00:00:00Z',
    source: 'observed-launch-error',
    evidence: null,
    automaticRetryAllowed: false,
  };
  fs.writeFileSync(path.join(policyDir, sha(compKey) + '.json'), JSON.stringify(blockRecord));
  assert.throws(
    () => validateXdecManifest(blocked.root, { policyRoot: policyDir, platform: 'win32' }),
    { code: 'RUNTIME_POLICY_BLOCKED_4551' },
  );
});

test('stageIsolatedTarget prevents sibling dyld side-read and verifies explicit companionDyld hashes', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-xdec-stage-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const sampleDir = path.join(dir, 'sample-folder');
  const stageParent = path.join(dir, 'staging');
  fs.mkdirSync(sampleDir);
  fs.mkdirSync(stageParent);

  const binBytes = Buffer.from('macho-or-elf-payload-bytes');
  const siblingDyld = Buffer.from('unsolicited-sibling-dyld');
  const binPath = path.join(sampleDir, 'app.bin');
  fs.writeFileSync(binPath, binBytes);
  fs.writeFileSync(path.join(sampleDir, 'dyld'), siblingDyld);

  // Without explicit companionDyld, staging directory must NOT contain sibling dyld
  const staged = stageIsolatedTarget(binPath, sha(binBytes), stageParent);
  try {
    assert.equal(staged.companionDyldLoaded, false);
    assert.deepEqual(fs.readdirSync(staged.stageDir), ['target.bin']);
    assert.equal(fs.existsSync(path.join(staged.stageDir, 'dyld')), false);
  } finally {
    staged.cleanup();
  }
  assert.equal(fs.existsSync(staged.stageDir), false, 'cleanup must remove isolated stage dir');

  // Hash mismatch fails closed
  assert.throws(() => stageIsolatedTarget(binPath, '0'.repeat(64), stageParent), { code: 'TARGET_SHA256_MISMATCH' });

  // Explicit hash-bound companionDyld is verified and staged
  const withComp = stageIsolatedTarget(binPath, sha(binBytes), stageParent, {
    companionDyld: { path: path.join(sampleDir, 'dyld'), sha256: sha(siblingDyld) },
  });
  try {
    assert.equal(withComp.companionDyldLoaded, true);
    assert.equal(withComp.companionDyldSha256, sha(siblingDyld));
    assert.deepEqual(fs.readdirSync(withComp.stageDir).sort(), ['dyld', 'target.bin']);
  } finally {
    withComp.cleanup();
  }

  // Corrupted companionDyld rejects and leaves no stage directory behind
  assert.throws(() => stageIsolatedTarget(binPath, sha(binBytes), stageParent, {
    companionDyld: { path: path.join(sampleDir, 'dyld'), sha256: 'f'.repeat(64) },
  }), { code: 'COMPANION_DYLD_SHA256_MISMATCH' });
  assert.equal(fs.readdirSync(stageParent).length, 0);
});

test('generateXdecManifest + validateXdecManifest pyxdec verification, 4551 guard, and LiftXdecJobs auto-wiring', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-xdec-gen-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const root = path.join(dir, 'byo-xdec');
  const policyDir = path.join(dir, 'policy');
  fs.mkdirSync(path.join(root, 'bin'), { recursive: true });
  fs.mkdirSync(path.join(root, 'python'), { recursive: true });
  fs.mkdirSync(path.join(root, 'specs', 'arm64'), { recursive: true });
  fs.mkdirSync(path.join(root, 'types'), { recursive: true });
  fs.mkdirSync(policyDir);

  fs.writeFileSync(path.join(root, 'bin', 'xdec.exe'), Buffer.from('MZ-fake-xdec-exe'));
  fs.writeFileSync(path.join(root, 'bin', 'ollvm_deobf.dll'), Buffer.from('MZ-fake-ollvm'));
  fs.writeFileSync(path.join(root, 'python', 'pyxdec.cp312-win_amd64.pyd'), Buffer.from('MZ-fake-pyxdec'));
  fs.writeFileSync(path.join(root, 'specs', 'arm64', 'arm64.xspec'), Buffer.from('spec arm64 {}'));
  fs.writeFileSync(path.join(root, 'types', 'android.hdecl'), Buffer.from('typedef int s32;'));

  const generated = generateXdecManifest(root, { policyRoot: policyDir });
  assert.equal(generated.verified.schema, 'ig5-xdec-verified-runtime-v1');
  assert.equal(generated.manifest.executable, 'bin/xdec.exe');
  assert.equal(generated.manifest.pyxdec, 'python/pyxdec.cp312-win_amd64.pyd');
  assert.equal(generated.manifest.plugins.ollvm_deobf, 'bin/ollvm_deobf.dll');
  assert.equal(generated.verified.pyxdecAvailable, true);
  assert.equal(generated.verified.pyxdecDir, fs.realpathSync(path.join(root, 'python')));

  // LiftXdecJobs auto-resolves verified pyxdecDir from cfg.xdecRoot
  const jobs = new LiftXdecJobs({ xdecRoot: root }, { policyRoot: policyDir });
  const resolved = jobs.resolveVerifiedPyxdec(null, 'auto');
  assert.equal(resolved.pyxdecDir, fs.realpathSync(path.join(root, 'python')));
  assert.equal(jobs.resolveVerifiedPyxdec(null, 'cleanroom').pyxdecDir, null);

  // Windows 4551 policy block on pyxdec.pyd must fail closed
  const pyxReal = fs.realpathSync(path.join(root, 'python', 'pyxdec.cp312-win_amd64.pyd'));
  const compKey = path.win32.resolve(pyxReal).toLowerCase();
  fs.writeFileSync(path.join(policyDir, `${sha(compKey)}.json`), JSON.stringify({
    schema: 'ig5-runtime-policy-block-v1',
    component: compKey,
    winError: 4551,
    recordedAt: '2026-11-22T00:00:00Z',
    source: 'observed-launch-error',
    evidence: null,
    automaticRetryAllowed: false,
  }));
  assert.throws(
    () => validateXdecManifest(root, { policyRoot: policyDir, platform: 'win32' }),
    { code: 'RUNTIME_POLICY_BLOCKED_4551' },
  );
});
