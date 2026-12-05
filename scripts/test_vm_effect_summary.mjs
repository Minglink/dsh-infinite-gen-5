import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  EFFECT_SUMMARY_VERSION,
  decomposeIndexedSlot,
  summarizeExprRoot,
  summarizeCaseEffects,
  summarizeSwitchCases,
} from '../source/vm_effect_summary.js';

const pluginRoot = path.resolve(import.meta.dirname, '..');
const bundledPython = path.join(pluginRoot, 'runtimes', 'ghidra', 'python', 'python.exe');

const reg = (id, offset = '0x0', size = 8) => ({ id, size, space: 'register', offset, kind: 'register' });
const uniq = (id, size = 8) => ({ id, size, space: 'unique', offset: '0x' + (id * 8).toString(16), kind: 'unique' });
const cnst = (value, size = 8) => ({ size, space: 'const', kind: 'constant', value: '0x' + BigInt(value).toString(16), valueComplete: true });
const op = (mnemonic, output, ...inputs) => ({
  mnemonic, output, inputs, totalInputs: inputs.length,
  inputsTruncated: false, outputOmitted: false, ea: '0x140001000',
});

function buildVmSwitchGraph() {
  // Base VM context in reg(1), slot index in reg(2)
  // Block 0 (dispatcher): BRANCHIND
  // Block 1 (case 0, 0x140001100): loads ctx[idx*8 + 0x1000000000000018], adds 5, stores to ctx[idx*8 + 0x20], jumps to merge B3
  // Block 2 (case 1, 0x140001200): CALL helper, writes register reg(20), CBRANCH -> B3 or B4
  // Block 3 (shared merge, 0x140001300): RETURN
  // Block 4 (case 1 exclusive tail, 0x140001400): STORE to base - 0x10, RETURN
  const vctx = reg(1, '0x10', 8);
  const vidx = reg(2, '0x18', 8);
  const scaled = uniq(10, 8);
  const addr1 = uniq(11, 8);
  const addr1Off = uniq(12, 8);
  const loaded = uniq(13, 8);
  const added = uniq(14, 8);
  const addr2 = uniq(15, 8);
  const callRet = reg(20, '0x0', 8);
  const cmpRes = uniq(21, 1);
  const subAddr = uniq(22, 8);

  const b0 = {
    id: 0, start: '0x140001000', end: '0x140001010', preds: [], succs: [1, 2],
    instructions: [op('BRANCHIND', null, vidx)].map((o, i) => ({ ...o, index: i })),
  };
  const b1 = {
    id: 1, start: '0x140001100', end: '0x140001140', preds: [0], succs: [3],
    instructions: [
      op('INT_LEFT', scaled, vidx, cnst(3, 8)),
      op('INT_ADD', addr1, vctx, scaled),
      op('INT_ADD', addr1Off, addr1, cnst(0x1000000000000018n, 8)),
      op('LOAD', loaded, cnst(0, 8), addr1Off),
      op('INT_ADD', added, loaded, cnst(5, 8)),
      op('INT_ADD', addr2, addr1, cnst(0x20, 8)),
      op('STORE', null, cnst(0, 8), addr2, added),
    ].map((o, i) => ({ ...o, index: i, ea: '0x' + (0x140001100 + i * 4).toString(16) })),
  };
  const b2 = {
    id: 2, start: '0x140001200', end: '0x140001230', preds: [0], succs: [3, 4], trueSuccessor: 3, falseSuccessor: 4,
    instructions: [
      op('CALL', callRet, cnst(0x140009000, 8), vctx),
      op('INT_EQUAL', cmpRes, callRet, cnst(0, 8)),
      op('CBRANCH', null, cnst(0x140001300, 8), cmpRes),
    ].map((o, i) => ({ ...o, index: i, ea: '0x' + (0x140001200 + i * 4).toString(16) })),
  };
  const b3 = {
    id: 3, start: '0x140001300', end: '0x140001310', preds: [1, 2], succs: [],
    instructions: [op('RETURN', null, cnst(0, 8), callRet)].map((o, i) => ({ ...o, index: i, ea: '0x140001300' })),
  };
  const b4 = {
    id: 4, start: '0x140001400', end: '0x140001420', preds: [2], succs: [],
    instructions: [
      op('INT_SUB', subAddr, vctx, cnst(0x10, 8)),
      op('STORE', null, cnst(0, 8), subAddr, cnst(0x99, 8)),
      op('RETURN', null, cnst(0, 8)),
    ].map((o, i) => ({ ...o, index: i, ea: '0x' + (0x140001400 + i * 4).toString(16) })),
  };
  return { representation: 'Ghidra p-code', entryBlock: 0, blocks: [b0, b1, b2, b3, b4] };
}

test('decomposeIndexedSlot resolves base + index*scale + exact 64-bit BigInt hex offset and negative offsets', () => {
  const g = buildVmSwitchGraph();
  const s1 = summarizeCaseEffects(g, [1]);
  assert.equal(s1.schema, 'ig5-case-effect-summary-v1');
  assert.equal(s1.version, EFFECT_SUMMARY_VERSION);
  assert.equal(s1.wholeFunctionRecovered, false);
  assert.equal(s1.handlerSemanticsProved, false);
  assert.equal(s1.loads.length, 1);
  assert.equal(s1.stores.length, 1);

  const loadSlot = s1.loads[0].slot;
  assert.equal(loadSlot.valid, true);
  assert.equal(loadSlot.isIndexed, true);
  assert.equal(loadSlot.base.id, 1);
  assert.equal(loadSlot.index.id, 2);
  assert.equal(loadSlot.scale, 8);
  assert.equal(loadSlot.offset, '0x1000000000000018', '64-bit offset must not lose precision via JS Number');

  const store = s1.stores[0];
  assert.equal(store.slot.base.id, 1);
  assert.equal(store.slot.index.id, 2);
  assert.equal(store.slot.scale, 8);
  assert.equal(store.slot.offset, '0x20');
  assert.equal(store.valueSummary.coreOpcode, 'INT_ADD');
  assert.equal(store.valueSummary.operands[0].fromOpcode, 'LOAD');
  assert.equal(store.valueSummary.operands[0].loadSlot.offset, '0x1000000000000018');

  const s4 = summarizeCaseEffects(g, [4]);
  assert.equal(s4.stores[0].slot.base.id, 1);
  assert.equal(s4.stores[0].slot.offset, '-0x10');
  assert.equal(s4.returns.length, 1);

  // Direct API check on empty/null
  assert.equal(decomposeIndexedSlot(new Map(), null).valid, false);
  assert.equal(summarizeExprRoot(new Map(), null).coreOpcode, 'UNKNOWN');
});

test('summarizeSwitchCases partitions exclusive per-case slices and excludes shared post-switch merge tail', () => {
  const g = buildVmSwitchGraph();
  const sw = {
    ea: '0x140001000',
    cases: [
      { target: '0x140001100', values: [0], labelKnown: true },
      { target: '0x140001200', values: [1], labelKnown: true },
    ],
  };
  const res = summarizeSwitchCases(g, sw);
  assert.equal(res.schema, 'ig5-switch-effect-summary-v1');
  assert.equal(res.dispatchBlock, 0);
  assert.equal(res.resolvedEntryCases, 2);
  assert.deepEqual(res.caseSummaries[0].effects.blocks, [1]);
  assert.deepEqual(res.caseSummaries[0].sharedMergeExcluded, [3]);
  assert.deepEqual(res.caseSummaries[1].effects.blocks, [2, 4]);
  assert.deepEqual(res.caseSummaries[1].sharedMergeExcluded, [3]);
  assert.equal(res.caseSummaries[1].effects.calls.length, 1);
  assert.equal(res.caseSummaries[1].effects.registerWrites.length, 1);
  assert.equal(res.caseSummaries[1].effects.condBranches.length, 1);
  assert.equal(res.caseSummaries[1].effects.stores.length, 1);
});

test('JS vm_effect_summary and Python switch_analysis.summarize_case_effects_pcode produce identical summaries', (t) => {
  const pyExe = fs.existsSync(bundledPython) ? bundledPython : 'python';
  const g = buildVmSwitchGraph();
  const jsSummary = summarizeCaseEffects(g, [0, 1, 2, 3, 4]);
  const script = [
    'import json, sys',
    `sys.path.insert(0, ${JSON.stringify(path.join(pluginRoot, 'adapters', 'ghidra'))})`,
    'from switch_analysis import summarize_case_effects_pcode',
    'g = json.loads(sys.stdin.read())',
    'print(json.dumps(summarize_case_effects_pcode(g, [0, 1, 2, 3, 4])))',
  ].join('\n');
  const run = spawnSync(pyExe, ['-I', '-B', '-c', script], { input: JSON.stringify(g), encoding: 'utf8', windowsHide: true });
  if (run.error?.code === 'ENOENT') {
    t.skip('No Python executable available');
    return;
  }
  assert.equal(run.status, 0, run.stderr);
  const pySummary = JSON.parse(run.stdout);

  assert.deepEqual(pySummary.counts, jsSummary.counts);
  assert.deepEqual(pySummary.stores, jsSummary.stores);
  assert.deepEqual(pySummary.loads, jsSummary.loads);
  assert.deepEqual(pySummary.registerWrites, jsSummary.registerWrites);
  assert.deepEqual(pySummary.calls, jsSummary.calls);
  assert.deepEqual(pySummary.condBranches, jsSummary.condBranches);
  assert.deepEqual(pySummary.returns, jsSummary.returns);
  assert.deepEqual(pySummary.indirectBranches, jsSummary.indirectBranches);
});
