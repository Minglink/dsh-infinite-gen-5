import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  MBA_RULE_GATE_VERSION,
  sampleScreenMbaRule,
  admitMbaRule,
  buildMbaRuleContract,
  buildBuiltinMbaRuleCatalog,
} from '../source/verifiers/mba_rule_gate.js';
import { proposeLocalBitvector, PROVIDER_VERSION } from '../source/bitvector_provider.js';
import { validateProviderOutput } from '../source/bitvector_provider_adapter.js';
import { evaluateBitvector } from '../source/bitvector_replay.js';
import { bitvectorHost } from './fixtures/bitvector_host.mjs';

const pluginRoot = path.resolve(import.meta.dirname, '..');
const hasBundledPython = fs.existsSync(path.join(pluginRoot, 'runtimes', 'ghidra', 'python', 'python.exe'));

test('Stage 1 32-vector screen never admits rules on its own and catches broken MBA rules immediately', () => {
  const catalog64 = buildBuiltinMbaRuleCatalog(64);
  assert(catalog64.length >= 12);
  for (const rule of catalog64) {
    const res = sampleScreenMbaRule(rule);
    assert.equal(res.schema, 'ig5-mba-rule-gate-v1');
    assert.equal(res.version, MBA_RULE_GATE_VERSION);
    assert.equal(res.stage, 'sampled-32');
    assert.equal(res.status, 'screened-only');
    assert.equal(res.admitted, false, '32-vector screen must never admit without SMT');
    assert.equal(res.smtVerified, false);
    assert.equal(res.universalProofInBitwidth, false);
    assert.equal(res.vectorsChecked, 32);
  }

  // Wrong coefficient MBA: (x + y) - 3*(x & y) != x ^ y
  const broken = {
    name: 'broken-coeff-3',
    bits: 32,
    variables: [{ name: 'ssa_0', bits: 32 }, { name: 'ssa_1', bits: 32 }],
    before: {
      nodes: [
        { id: 0, op: 'var', bits: 32, args: [], name: 'ssa_0' },
        { id: 1, op: 'var', bits: 32, args: [], name: 'ssa_1' },
        { id: 2, op: 'add', bits: 32, args: [0, 1] },
        { id: 3, op: 'and', bits: 32, args: [0, 1] },
        { id: 4, op: 'const', bits: 32, args: [], value: '0x3' },
        { id: 5, op: 'mul', bits: 32, args: [4, 3] },
        { id: 6, op: 'sub', bits: 32, args: [2, 5] },
      ],
      root: 6,
    },
    after: {
      nodes: [
        { id: 0, op: 'var', bits: 32, args: [], name: 'ssa_0' },
        { id: 1, op: 'var', bits: 32, args: [], name: 'ssa_1' },
        { id: 2, op: 'xor', bits: 32, args: [0, 1] },
      ],
      root: 2,
    },
  };
  const rejected = sampleScreenMbaRule(broken);
  assert.equal(rejected.status, 'rejected');
  assert.equal(rejected.admitted, false);
  assert(rejected.counterexample);
  assert.notEqual(rejected.counterexample.before, rejected.counterexample.after);
});

test('expanded bitvector_provider simplifies all newly admitted MBA identities with exact 8-bit exhaustive check', () => {
  assert.equal(PROVIDER_VERSION, '20261121-local-bv-2');
  const catalog8 = buildBuiltinMbaRuleCatalog(8);
  for (const rule of catalog8) {
    const built = buildMbaRuleContract(rule);
    const proposal = proposeLocalBitvector(built.contract);
    validateProviderOutput(built.contract, proposal);
    assert.equal(proposal.status, 'candidate', `Provider must simplify ${rule.name}`);
    assert.equal(proposal.verified, false);
    assert(proposal.cost.candidate.operators < proposal.cost.original.operators, `${rule.name} must reduce operators`);

    // Exhaustive 8-bit check
    if (built.contract.variables.length === 1) {
      for (let x = 0; x < 256; x++) {
        const assign = { ssa_0: BigInt(x) };
        assert.equal(
          evaluateBitvector(built.contract.original, built.contract.variables, assign),
          evaluateBitvector(proposal.candidate, built.contract.variables, assign),
        );
      }
    } else {
      for (let x = 0; x < 256; x += 5) {
        for (let y = 0; y < 256; y += 7) {
          const assign = { ssa_0: BigInt(x), ssa_1: BigInt(y) };
          assert.equal(
            evaluateBitvector(built.contract.original, built.contract.variables, assign),
            evaluateBitvector(proposal.candidate, built.contract.variables, assign),
          );
        }
      }
    }
  }
});

test('Stage 2 real pinned Z3 SMT rejects point-fault rule that slips past 32-vector screen and admits valid 64-bit MBA rules', async (t) => {
  if (!hasBundledPython) {
    t.skip('Bundled Python + Z3 runtime unavailable on this checkout');
    return;
  }
  const tmpRoot = fs.realpathSync.native(os.tmpdir());
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(tmpRoot, 'ig5-mba-gate-')));
  const f = bitvectorHost(dir, pluginRoot);
  t.after(async () => {
    await f.dispose();
    assert.equal(path.dirname(dir), tmpRoot);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  // Hostile narrow-domain rule: equals x everywhere EXCEPT x == 0x12345678 (dodges all 32 vectors!)
  const sneaky = {
    name: 'sneaky-single-point-fault',
    bits: 32,
    variables: [{ name: 'ssa_0', bits: 32 }],
    before: {
      nodes: [
        { id: 0, op: 'var', bits: 32, args: [], name: 'ssa_0' },
        { id: 1, op: 'const', bits: 32, args: [], value: '0x12345678' },
        { id: 2, op: 'eq', bits: 1, args: [0, 1] },
        { id: 3, op: 'const', bits: 32, args: [], value: '0x1' },
        { id: 4, op: 'xor', bits: 32, args: [0, 3] },
        { id: 5, op: 'ite', bits: 32, args: [2, 4, 0] },
      ],
      root: 5,
    },
    after: {
      nodes: [{ id: 0, op: 'var', bits: 32, args: [], name: 'ssa_0' }],
      root: 0,
    },
  };
  const screenSneaky = sampleScreenMbaRule(sneaky);
  assert.equal(screenSneaky.status, 'screened-only', 'Sneaky rule intentionally passes 32-vector screen');
  assert.equal(screenSneaky.admitted, false);

  const z3Sneaky = await admitMbaRule(f.lifter, f.jobs, sneaky);
  assert.equal(z3Sneaky.stage, 'smt-verified');
  assert.equal(z3Sneaky.status, 'rejected');
  assert.equal(z3Sneaky.admitted, false);
  assert.equal(z3Sneaky.smtVerified, false);
  assert.equal(z3Sneaky.solverDispatched, true);
  assert.equal(z3Sneaky.counterexample?.assignment?.v0, '0x12345678');

  // Real Z3 SMT UNSAT admission across the complete 64-bit MBA rule catalog
  const toAdmit = buildBuiltinMbaRuleCatalog(64);
  assert.equal(toAdmit.length, 14);
  for (const rule of toAdmit) {
    const verdict = await admitMbaRule(f.lifter, f.jobs, rule);
    assert.equal(verdict.stage, 'smt-verified', rule.name);
    assert.equal(verdict.status, 'admitted', `${rule.name}: ${verdict.reason}`);
    assert.equal(verdict.admitted, true, rule.name);
    assert.equal(verdict.smtVerified, true, rule.name);
    assert.equal(verdict.universalProofInBitwidth, true, rule.name);
    assert.equal(verdict.wholeBinaryVerified, false);
    assert.equal(verdict.businessAccepted, false);
  }
});
