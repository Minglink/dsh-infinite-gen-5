import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { buildVmIrDocument, interpretVmIr, validateVmIrDocument } from '../source/vm_ir_builder.js';
import { LiftXdecJobs } from '../source/lift_xdec_jobs.js';
import { verifyVmIrReport } from '../source/verifiers/vm_ir_verify.js';
import { observedCodeVersion } from '../source/code_epoch_map.js';
import { AnalysisArtifacts } from '../source/analysis_artifacts.js';
import { AnalysisJobs } from '../source/analysis_jobs.js';
import { defineIntegrationTools } from '../integration_tools.js';
import { runRecoveryProfile } from '../source/vm_recovery_profile.js';

function makeLocalObservedVersion(targetSha256) {
  return observedCodeVersion(
    targetSha256,
    { groupIndex: 0, pauseSequence: { before: 1, after: 2 } },
    { sourceLine: 1, pc: '0x1000', bytes: '9090', beforeStateAvailable: true },
    { locationFingerprint: 'loc-1', reportId: '11111111-1111-4111-8111-111111111111', reportSha256: 'a'.repeat(64) },
    { runId: 'run-1', threadId: 'tid-1', runtimeBase: '0x10000', sha256: 'b'.repeat(64) },
  );
}

function buildMultiFuncBranchMemoryVmIr() {
  const targetSha = createHash('sha256').update('owned-branch-vm-ir-fixture').digest('hex');
  const obsVer = makeLocalObservedVersion(targetSha);
  // Multi-function custom64 VM:
  //   helper_mix(r0): returns (r0 ^ 0x55) + 7
  //   entry(r0): if (r0 & 1) == 0 -> tmp = helper_mix(r0), else -> tmp = r0 + 0x10
  //              stores 8-byte tmp to [0x3000], reads immutable constant 0x100 from [0x2000], returns tmp + 0x100
  const immBytes = Buffer.alloc(8);
  immBytes.writeBigUInt64LE(0x100n, 0);
  return buildVmIrDocument({
    arch: 'custom64',
    registerFile: [
      { name: 'v0', bits: 64, regClass: 'general' },
      { name: 'v1', bits: 64, regClass: 'general' },
      { name: 'vsp', bits: 64, regClass: 'stack' },
    ],
    abiSpec: { intArgRegs: ['v0', 'v1'], intRetRegs: ['v0'], stackPointer: 'vsp' },
    memoryRegions: [
      { name: 'const_pool', kind: 'ImmutableData', baseVa: '0x2000', size: 0x100 },
      { name: 'output_ram', kind: 'ExternalMemory', baseVa: '0x3000', size: 0x100 },
      { name: 'vm_stack', kind: 'PrivateStack', baseReg: 'vsp', size: 0x4000 },
    ],
    layeredOverlays: [
      { baseVa: '0x2000', hex: immBytes.toString('hex'), immutable: true, sourceKind: 'runtime-observation', observedCodeVersion: obsVer },
      { baseVa: '0x3000', hex: '00'.repeat(8), immutable: false, sourceKind: 'runtime-observation', observedCodeVersion: obsVer },
    ],
    entryFunction: 'vm_entry',
    functions: [
      {
        name: 'helper_mix',
        entryVa: '0x10002000',
        entryBlock: 0,
        blocks: [
          {
            id: 0, va: '0x10002000',
            ops: [
              { op: 'read_reg', dst: 'a', reg: 'v0', bits: 64 },
              { op: 'xor', dst: 'x', lhs: 'a', rhs: '0x55', bits: 64 },
              { op: 'add', dst: 'r', lhs: 'x', rhs: '0x7', bits: 64 },
              { op: 'ret', src: 'r', bits: 64 },
            ],
          },
        ],
      },
      {
        name: 'vm_entry',
        entryVa: '0x10001000',
        entryBlock: 0,
        blocks: [
          {
            id: 0, va: '0x10001000',
            ops: [
              { op: 'read_reg', dst: 'in0', reg: 'v0', bits: 64 },
              { op: 'and', dst: 'bit0', lhs: 'in0', rhs: '0x1', bits: 64 },
              { op: 'eq', dst: 'is_even', lhs: 'bit0', rhs: '0x0', bits: 1 },
              { op: 'cond_branch', cond: 'is_even', trueTarget: 1, falseTarget: 2 },
            ],
          },
          {
            id: 1, va: '0x10001020',
            ops: [
              { op: 'call', dst: 'res_even', target: 'helper_mix', args: ['in0'], bits: 64 },
              { op: 'write_reg', reg: 'v1', src: 'res_even', bits: 64 },
              { op: 'branch', target: 3 },
            ],
          },
          {
            id: 2, va: '0x10001040',
            ops: [
              { op: 'add', dst: 'res_odd', lhs: 'in0', rhs: '0x10', bits: 64 },
              { op: 'write_reg', reg: 'v1', src: 'res_odd', bits: 64 },
              { op: 'branch', target: 3 },
            ],
          },
          {
            id: 3, va: '0x10001060',
            ops: [
              { op: 'read_reg', dst: 'final_val', reg: 'v1', bits: 64 },
              { op: 'store', addr: '0x3000', value: 'final_val', bits: 64 },
              { op: 'load', dst: 'bias', addr: '0x2000', bits: 64 },
              { op: 'add', dst: 'ret_val', lhs: 'final_val', rhs: 'bias', bits: 64 },
              { op: 'ret', src: 'ret_val', bits: 64 },
            ],
          },
        ],
      },
    ],
  });
}

test('M3: ig5_ir level=devirt + ig5_recovery vm_ir_verify end-to-end with return + full memory slice verification', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-m3-devirt-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const vmIr = buildMultiFuncBranchMemoryVmIr();
  const vectors = [
    { args: ['0x0'], outputSlices: [{ va: '0x3000', bytes: 8 }] },
    { args: ['0x1'], outputSlices: [{ va: '0x3000', bytes: 8 }] },
    { args: ['0x2a'], outputSlices: [{ va: '0x3000', bytes: 8 }] },
  ];

  const cfg = { projectRoot: path.join(dir, 'projects'), artifactDir: path.join(dir, 'artifacts') };
  const xdecDevirt = new LiftXdecJobs(cfg);
  const analysisJobs = new AnalysisJobs();
  const analysisArtifacts = new AnalysisArtifacts(path.join(dir, 'analysis'));
  t.after(async () => {
    await xdecDevirt.dispose();
    await analysisJobs.dispose();
    await analysisArtifacts.dispose();
  });

  const mgr = { xdecDevirt, analysis: { jobs: analysisJobs, artifacts: analysisArtifacts }, checkCancelled() {} };
  const irTool = defineIntegrationTools(mgr, cfg).find((item) => item.name === 'ig5_ir');

  const devirtRes = await irTool.execute({
    level: 'devirt',
    target: 'virtual://owned-branch-vm',
    vm_ir: vmIr,
    vectors,
    devirt_backend: 'cleanroom',
  });
  assert.equal(devirtRes.ok, true);
  assert.equal(devirtRes.schema, 'ig5-vm-devirt-result-v1');
  assert.equal(devirtRes.vectorsChecked, 3);
  assert.equal(devirtRes.allVectorsBitExact, true);
  assert.equal(devirtRes.universalProof, false);
  assert.equal(devirtRes.businessAccepted, false);
  assert(devirtRes.cSources.vm_entry.includes('helper_mix'));
  // Input 0 (even): (0^0x55)+7 = 0x5c, + 0x100 = 0x15c; memory[0x3000] = 5c00000000000000
  assert.equal(devirtRes.vectorResults[0].returnValue, '0x15c');
  assert.equal(devirtRes.vectorResults[0].memoryOutputs[0].hex, '5c00000000000000');
  // Input 1 (odd): 1+0x10 = 0x11, + 0x100 = 0x111; memory[0x3000] = 1100000000000000
  assert.equal(devirtRes.vectorResults[1].returnValue, '0x111');
  assert.equal(devirtRes.vectorResults[1].memoryOutputs[0].hex, '1100000000000000');

  // Independent verification via ig5_recovery vm_ir_verify (uses settled AnalysisJobs worker)
  const verified = await runRecoveryProfile(mgr, { recovery: { vm_ir_verify: { report_ref: devirtRes.reportRef } } }, cfg);
  assert.equal(verified.recovery.schema, 'ig5-vm-ir-verification-v1');
  assert.equal(verified.recovery.matched, true);
  assert.equal(verified.recovery.status, 'verified-bounded-vectors');
  assert.equal(verified.recovery.verifiedCount, 3);
  assert.equal(verified.recovery.universalProof, false);
  assert.equal(verified.recovery.wholeBinaryVerified, false);
  assert.equal(verified.recovery.businessAccepted, false);

  // 1-bit divergence in memory output slice must fail verification immediately
  const tamperedReport = structuredClone(devirtRes);
  tamperedReport.vectorResults[0].memoryOutputs[0].hex = '5d00000000000000'; // 1-bit flip
  const failed = verifyVmIrReport({ vmIr, vectors, workerReport: tamperedReport });
  assert.equal(failed.matched, false);
  assert.equal(failed.status, 'failed');
  assert.equal(failed.discrepancyCount, 1);
  assert.equal(failed.discrepancies[0].memoryMatched, false);
});

test('M3: unmapped memory read fails closed (no silent zero-fill) and forged observedCodeVersion rejects', () => {
  const vmIr = buildMultiFuncBranchMemoryVmIr();
  // Request output slice at unmapped 0x9000 -> must throw VM_IR_UNMAPPED_READ
  assert.throws(
    () => interpretVmIr(vmIr, { args: ['0x0'], outputSlices: [{ va: '0x9000', bytes: 8 }] }),
    { code: 'VM_IR_UNMAPPED_READ' },
  );

  // Tamper observedCodeVersion to claim cross-observation global validity -> must reject
  const badIr = structuredClone(vmIr);
  badIr.layeredOverlays[0].observedCodeVersion.validBetweenObservations = true;
  assert.throws(() => validateVmIrDocument(badIr), { code: 'CODE_VERSION_MISMATCH' });
});
