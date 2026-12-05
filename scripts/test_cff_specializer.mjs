import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { specializeCffGraph, CFF_SPECIALIZER_VERSION } from '../source/cff_specializer.js';
import { captureCffStateSource, admitCffStateSource } from '../source/cff_state_workflow.js';
import { AnalysisJobs } from '../source/analysis_jobs.js';
import { bitvectorHost } from './fixtures/bitvector_host.mjs';
import { stateGraph, capturedStateReport, ssa, constant } from './fixtures/cff_state_cases.mjs';

const pluginRoot = path.resolve(import.meta.dirname, '..');
const ref = { id: '22222222-2222-4222-8222-222222222222', sha256: 'b'.repeat(64) };

test('specializer folds flattened dispatcher edges, preserves side effects, and stays read-only', () => {
  const g = stateGraph();
  const before = structuredClone(g);
  const res = specializeCffGraph(g, ref);

  assert.deepEqual(g, before);
  assert.equal(res.schema, 'ig5-cff-specialized-model-v1');
  assert.equal(res.version, CFF_SPECIALIZER_VERSION);
  assert.equal(res.residualCfg.complete, true);
  assert.equal(res.rewritten, false);
  assert.equal(res.databaseModified, false);
  assert.equal(res.wholeFunctionRecovered, false);
  assert.equal(res.cffProved, false);
  assert.equal(res.retainedEffects.stateWritesRemoved, 0);

  // Entry(0) -> B1[state=1] -> folded to B2 (STORE preserved) -> B1[state=2] -> B4 -> B3 -> B1[state=3] -> B4 -> B5 (RETURN)
  assert(res.residualCfg.foldedBranches >= 4, 'Dispatcher branches must fold along concrete state chain');
  const visitedSources = res.residualCfg.nodes.map((n) => n.sourceBlock);
  assert(visitedSources.includes(2) && visitedSources.includes(3) && visitedSources.includes(5));
  assert(res.residualCfg.nodes.some((n) => n.sourceBlock === 5 && n.isExit === true));
  assert(res.residualCfg.nodes.some((n) => n.sourceBlock === 2 && n.retainedEffects.some((e) => e.opcode === 'STORE')));
  assert(res.unknownExits.some((e) => e.kind === 'retained-effect' && e.opcode === 'STORE'));
});

test('specializer reconnects repeating (block, StateKey) cycle as explicit back-edge', () => {
  // Cyclic state machine: B0(state=1) -> B1(state==1 ? B2 : B3), B2 sets state=2 -> B1, B3 sets state=1 -> B1.
  const op = (mnemonic, output, ...inputs) => ({
    mnemonic, output, inputs, totalInputs: inputs.length,
    inputsTruncated: false, outputOmitted: false, ea: '0x1000', text: mnemonic, sequence: { time: 0, order: 0 },
  });
  const blk = (id, ops, preds, succs, t = null, f = null) => ({
    id, start: '0x' + (0x1000 + id * 16).toString(16), end: '0x' + (0x100f + id * 16).toString(16),
    endInclusive: true, instructions: ops.map((o, i) => ({ ...o, index: i })),
    preds, succs, totalPreds: preds.length, totalSuccs: succs.length,
    omittedPreds: [], omittedSuccs: [], uninspectedPreds: 0, uninspectedSuccs: 0,
    truncated: false, edgesTruncated: false, trueSuccessor: t, falseSuccessor: f,
  });
  const st = ssa(1), cond = ssa(2), c1 = ssa(3), c2 = ssa(4), c3 = ssa(5);
  const blocks = [
    blk(0, [op('COPY', c1, constant(1))], [], [1]),
    blk(1, [op('MULTIEQUAL', st, c1, c2, c3), op('INT_EQUAL', cond, st, constant(1)), op('CBRANCH', null, constant(0x1020, 8), cond)], [0, 2, 3], [2, 3], 2, 3),
    blk(2, [op('COPY', c2, constant(2))], [1], [1]),
    blk(3, [op('COPY', c3, constant(1))], [1], [1]),
  ];
  const g = {
    representation: 'Ghidra p-code',
    entryBlock: 0,
    blocks,
    edges: blocks.flatMap((b) => b.succs.map((to) => ({ from: b.id, to }))),
    total_blocks: blocks.length,
    scopeComplete: true,
    partial: false,
    truncated: false,
  };
  const res = specializeCffGraph(g, ref);
  assert.equal(res.residualCfg.complete, true);
  assert.equal(res.residualCfg.backEdges.length, 1);
  assert.equal(res.residualCfg.backEdges[0].sourceFrom, 3);
  assert.equal(res.residualCfg.backEdges[0].sourceTo, 1);
  assert(res.residualCfg.edges.some((e) => e.kind === 'back-edge' && e.reconnected === true));
});

test('unknown CALL output and maxNodes budget fail closed with explicit unknownExits', () => {
  const withCall = specializeCffGraph(stateGraph({ unknown: true }), ref);
  assert(withCall.unknownExits.some((e) => e.opcode === 'CALL'));
  assert(withCall.unknownExits.some((e) => e.kind === 'unknown-condition'));

  const capped = specializeCffGraph(stateGraph({ loop: true }), ref, { maxNodes: 8 });
  assert.equal(capped.budget.nodeLimitHit, true);
  assert.equal(capped.residualCfg.complete, false);
  assert(capped.unknownExits.some((e) => e.kind === 'node-budget-exhausted'));
  assert(capped.residualCfg.nodes.length <= 8);
});

test('malformed SSA, duplicate definitions, and invalid budgets reject', () => {
  const dup = stateGraph({ loop: true });
  dup.blocks[1].instructions[1].output = ssa(1);
  assert.throws(() => specializeCffGraph(dup, ref), { code: 'UNSUPPORTED_CFF_STATE' });
  assert.throws(() => specializeCffGraph(stateGraph(), ref, { maxNodes: 1025 }), { code: 'INVALID_ARGUMENT' });
  assert.throws(() => specializeCffGraph(stateGraph(), ref, { maxSteps: 0 }), { code: 'INVALID_ARGUMENT' });
});

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-cff-spec-'));
  const f = bitvectorHost(dir, pluginRoot);
  f.session = f.mgr.get();
  f.session.target = f.context.target;
  f.mgr.sessions = new Map([[f.context.target, f.session]]);
  t.after(async () => {
    await f.dispose();
    assert.equal(path.dirname(dir), fs.realpathSync(os.tmpdir()));
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return f;
}

function capture(f, options = {}) {
  const args = { action: 'deobfuscate', task_id: f.task.taskId };
  const before = admitCffStateSource(f.mgr, f.cfg, f.session, args, f.execution);
  const r = capturedStateReport(f, pluginRoot, options);
  return captureCffStateSource(f.mgr, f.cfg, f.session, args, r, f.execution, before);
}

test('ig5_workspace cff-specialize end-to-end, cff-read history, stale invalidation, and tamper rejection', async (t) => {
  const f = fixture(t);
  const saved = capture(f);

  const result = await f.call({ action: 'cff-specialize', source_ref: saved.sourceRef });
  assert.equal(result.schema, 'ig5-cff-specialize-report-v1');
  assert.equal(result.rewritten, false);
  assert.equal(result.wholeFunctionRecovered, false);
  assert.equal(result.summary.residualComplete, true);
  assert(result.summary.foldedBranches >= 4);
  assert.equal(result.summary.cleanupConfirmed, true);
  assert.equal(f.jobs.active, null);

  const history = await f.call({ action: 'cff-read', report_ref: result.reportRef });
  assert.equal(history.schema, 'ig5-cff-specialize-history-v1');
  assert.equal(history.validity, 'current');

  // Caller field injection must fail before worker dispatch
  for (const extra of [{ graph: {} }, { maxNodes: 9999 }, { verified: true }]) {
    await assert.rejects(f.call({ action: 'cff-specialize', source_ref: saved.sourceRef, ...extra }), { code: 'INVALID_ARGUMENT' });
  }

  // Cancellation fails closed
  const abort = new AbortController();
  abort.abort();
  f.execution.signal = abort.signal;
  await assert.rejects(f.call({ action: 'cff-specialize', source_ref: saved.sourceRef }), { code: 'ABORT_ERR' });
  f.execution.signal = undefined;

  // Contract revision change invalidates historical report to stale
  const task = f.notes.get(f.context, f.task.taskId);
  const st = f.research.get(task, f.context);
  f.research.mutate(task, f.context, {
    operation: 'set-contract',
    expected_task_revision: task.taskRevision,
    expected_research_revision: st.researchRevision,
    scope_digest: st.scopeDigest,
    value: { ...f.declared, question: 'updated contract' },
  }, 'owner');
  const staleRead = await f.call({ action: 'cff-read', report_ref: result.reportRef });
  assert.equal(staleRead.validity, 'stale');
});

test('actual specialize worker timeout confirms cleanup and releases pool slot', async () => {
  const jobs = new AnalysisJobs({ timeoutMs: 1 });
  try {
    await assert.rejects(jobs.runSettled('cff-specialize-replay', { report: stateGraph({ loop: true }), sourceRef: ref }), { code: 'TIMEOUT' });
    assert.equal(jobs.active, null);
    assert.equal(jobs.queue.length, 0);
  } finally {
    await jobs.dispose();
  }
});
