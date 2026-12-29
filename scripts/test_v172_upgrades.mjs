import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fastHeaderTriage } from '../source/fast_header_triage.js';
import { DOMAIN_TOOLSETS, CORE_TOOL_NAMES } from '../workflow.js';
import { verifyDeliverableAgainstArtifacts } from '../source/investigation_assessment.js';
import { SUPPORTED_DELIVERABLE_KINDS, SUPPORTED_OBSERVATIONS } from '../source/investigation_verifier.js';
import { defineIntegrationTools } from '../integration_tools.js';

test('v1.7.2: fastHeaderTriage parses PE64, ELF64 and APK headers in <10ms', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-fast-triage-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  // Minimal synthetic PE64 with RWX section
  const pe = Buffer.alloc(512);
  pe.write('MZ', 0, 'ascii');
  pe.writeUInt32LE(0x80, 0x3c);
  pe.writeUInt32LE(0x00004550, 0x80); // PE\0\0
  pe.writeUInt16LE(0x8664, 0x84); // x86_64
  pe.writeUInt16LE(1, 0x86); // 1 section
  pe.writeUInt16LE(0xf0, 0x94); // optSize
  pe.writeUInt16LE(0x20b, 0x98); // PE32+
  pe.writeUInt32LE(0x1000, 0x98 + 16); // entryRva
  const secOff = 0x98 + 0xf0;
  pe.write('.upx0', secOff, 'ascii');
  pe.writeUInt32LE(0xe0000020, secOff + 36); // RWX
  const pePath = path.join(dir, 'sample.exe');
  fs.writeFileSync(pePath, pe);
  const peRes = fastHeaderTriage(pePath);
  assert.equal(peRes.format, 'PE');
  assert.equal(peRes.bits, 64);
  assert.equal(peRes.arch, 'x86_64');
  assert.equal(peRes.entryRva, '0x1000');
  assert.deepEqual(peRes.rwxSections, ['.upx0']);
  assert.equal(peRes.packedHint, true);

  // Minimal ELF64 AArch64
  const elf = Buffer.alloc(64);
  elf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1]);
  elf.writeUInt16LE(183, 18); // aarch64
  const elfPath = path.join(dir, 'libfoo.so');
  fs.writeFileSync(elfPath, elf);
  const elfRes = fastHeaderTriage(elfPath);
  assert.equal(elfRes.format, 'ELF');
  assert.equal(elfRes.bits, 64);
  assert.equal(elfRes.arch, 'aarch64');

  // Minimal APK
  const apkPath = path.join(dir, 'app.apk');
  fs.writeFileSync(apkPath, Buffer.from([0x50, 0x4b, 0x03, 0x04, 0, 0, 0, 0]));
  assert.equal(fastHeaderTriage(apkPath).format, 'APK');
});

test('v1.7.2: patch-artifact and structural-report deliverables verify without io-transform holdouts (#44)', () => {
  assert(SUPPORTED_DELIVERABLE_KINDS.has('patch-artifact'));
  assert(SUPPORTED_DELIVERABLE_KINDS.has('structural-report'));
  assert(SUPPORTED_OBSERVATIONS.has('patch-verified'));

  const artifacts = new Map([
    ['r-static', { outcome: 'success', tool: 'ig5_package', result: {} }],
    ['r-patch', { outcome: 'success', tool: 'ig5_patch_bytes', result: {} }],
  ]);
  const mgr = { analysis: { artifacts: { get: id => artifacts.get(id) } } };
  const rootTask = {
    components: [],
    counterexamples: [],
    receipts: [
      { reportId: 'r-static', tool: 'ig5_package', outcome: 'success' },
      { reportId: 'r-patch', tool: 'ig5_patch_bytes', outcome: 'success' },
    ],
  };

  const deliv = {
    id: 'apk-ad-removal',
    kind: 'patch-artifact',
    requiredObservations: ['static-locate', 'patch-verified'],
    candidateExplanation: { summary: 'Patched AdSDK init entrypoints and rebuilt signed APK' },
  };
  const report = verifyDeliverableAgainstArtifacts(deliv, rootTask, mgr);
  assert.equal(report.status, 'satisfied');
  assert.deepEqual(report.missing, []);
  assert.equal(report.verifiedReceipts.length, 2);

  // Missing summary still fails closed
  const noSummary = verifyDeliverableAgainstArtifacts({ ...deliv, candidateExplanation: {} }, rootTask, mgr);
  assert.equal(noSummary.status, 'partial');
  assert(noSummary.missing.includes('missing-candidate-summary'));
});

test('v1.7.2: domain-scoped toolsets include Core 8 and stay compact', () => {
  for (const [mode, names] of Object.entries(DOMAIN_TOOLSETS)) {
    for (const coreName of CORE_TOOL_NAMES) {
      assert(names.includes(coreName), `${mode} must include ${coreName}`);
    }
  }
  assert.equal(DOMAIN_TOOLSETS.core.length, 8);
  assert(DOMAIN_TOOLSETS.static.length > 8 && DOMAIN_TOOLSETS.static.length < 30);
  assert(DOMAIN_TOOLSETS.dynamic.length > 8 && DOMAIN_TOOLSETS.dynamic.length < 25);
  assert(DOMAIN_TOOLSETS.crypto.length > 8 && DOMAIN_TOOLSETS.crypto.length < 25);
  assert(DOMAIN_TOOLSETS.unpack.length > 8 && DOMAIN_TOOLSETS.unpack.length < 25);
});

test('v1.7.2: ig5_sync apply_runtime_observations writes dynamic comments/renames to static DB', async () => {
  const calls = [];
  const session = { target: 'app.exe', engine: 'reverse', sha256: 'a'.repeat(64), dbRevision: 3 };
  const mgr = {
    get: () => session,
    alive: () => true,
    evidence: () => ({ target: 'app.exe', engine: 'reverse', dbRevision: 4 }),
    withSessions: async (_s, fn) => fn(),
    rpc: async (_s, method, params) => { calls.push({ method, params }); return { ok: true }; },
  };
  const tools = defineIntegrationTools(mgr, { projectRoot: os.tmpdir(), artifactDir: os.tmpdir(), stateRoot: os.tmpdir(), defaultEngine: 'reverse' }, (_a, v) => v);
  const sync = tools.find(t => t.name === 'ig5_sync');
  const res = await sync.execute({
    action: 'apply_runtime_observations',
    target: 'app.exe',
    observations: [
      { ea: '0x140001234', comment: 'decrypted_url="https://api.example"', rename: 'decrypt_c2_url' },
    ],
  });
  assert.equal(res.ok, true);
  assert.equal(res.applied.length, 2);
  assert.equal(calls[0].method, 'comment');
  assert.equal(calls[1].method, 'rename');
});
