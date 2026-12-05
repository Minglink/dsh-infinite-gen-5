// Automatic VMP/SP fast-trace (.ig5trace) Handler Slicer & `ig5-vm-ir-v1` Lifter.
// Bridges the gap between high-speed binary trace recording (`adapters/x64dbg/fast_trace.py`)
// and IG5's validated VM IR engine (`source/vm_ir_builder.js`).
// Layer: analysis.

import fs from 'node:fs';
import { VM_IR_SCHEMA, VM_IR_VERSION, validateVmIrDocument } from './vm_ir_builder.js';

const TRACE_MAGIC = Buffer.from('IG5TRC01', 'ascii');
const HEADER_BYTES = 32;
const FRAME_BYTES = 48;

/** Parse a compact binary `.ig5trace` file written by `adapters/x64dbg/fast_trace.py`. */
export function parseFastTraceBuffer(buf, { maxFrames = 50_000 } = {}) {
  if (!Buffer.isBuffer(buf) || buf.length < HEADER_BYTES || !buf.subarray(0, 8).equals(TRACE_MAGIC)) {
    throw Object.assign(new Error('Invalid .ig5trace binary header'), { code: 'INVALID_FAST_TRACE' });
  }
  const version = buf.readUInt32LE(8);
  const bits = buf.readUInt32LE(12);
  const mainBase = buf.readBigUInt64LE(16);
  const mainSize = buf.readBigUInt64LE(24);
  const payloadBytes = buf.length - HEADER_BYTES;
  if (payloadBytes % FRAME_BYTES !== 0) {
    throw Object.assign(new Error('Truncated .ig5trace frame payload'), { code: 'INVALID_FAST_TRACE' });
  }
  const totalFrames = payloadBytes / FRAME_BYTES;
  const count = Math.min(totalFrames, maxFrames);
  const frames = [];
  for (let i = 0; i < count; i += 1) {
    const off = HEADER_BYTES + i * FRAME_BYTES;
    frames.push({
      rip: buf.readBigUInt64LE(off),
      rsp: buf.readBigUInt64LE(off + 8),
      rax: buf.readBigUInt64LE(off + 16),
      rcx: buf.readBigUInt64LE(off + 24),
      rdx: buf.readBigUInt64LE(off + 32),
      rflags: buf.readBigUInt64LE(off + 40),
    });
  }
  return { version, bits, mainBase, mainSize, totalFrames, frames };
}

export function parseFastTraceFile(filePath, opts = {}) {
  return parseFastTraceBuffer(fs.readFileSync(filePath), opts);
}

/**
 * Identify high-frequency VM dispatcher RIPs and slice a native trace into
 * bounded handler executions with observed register/stack deltas.
 */
export function sliceVmHandlersFromFrames(frames, { minDispatcherHits = 3, maxSlices = 256 } = {}) {
  if (!Array.isArray(frames) || frames.length < 2) {
    return { dispatcherRip: null, dispatcherHits: 0, slices: [], uniqueHandlers: [] };
  }
  const ripCounts = new Map();
  for (const fr of frames) {
    const k = fr.rip;
    ripCounts.set(k, (ripCounts.get(k) || 0) + 1);
  }
  // Pick the most frequent RIP that appears at least `minDispatcherHits` times as candidate dispatcher
  let dispatcherRip = null;
  let dispatcherHits = 0;
  for (const [rip, hits] of ripCounts.entries()) {
    if (hits >= minDispatcherHits && hits > dispatcherHits) {
      dispatcherRip = rip;
      dispatcherHits = hits;
    }
  }
  if (dispatcherRip === null) {
    return { dispatcherRip: null, dispatcherHits: 0, slices: [], uniqueHandlers: [] };
  }

  const boundaries = [];
  for (let i = 0; i < frames.length; i += 1) {
    if (frames[i].rip === dispatcherRip) boundaries.push(i);
  }

  const slices = [];
  const handlerSummary = new Map();
  for (let b = 0; b + 1 < boundaries.length && slices.length < maxSlices; b += 1) {
    const startIdx = boundaries[b];
    const endIdx = boundaries[b + 1];
    if (endIdx <= startIdx + 1) continue;
    const entryFrame = frames[startIdx + 1];
    const exitFrame = frames[endIdx];
    const handlerRip = entryFrame.rip;
    const raxDelta = BigInt.asIntN(64, exitFrame.rax - entryFrame.rax);
    const rspDelta = BigInt.asIntN(64, exitFrame.rsp - entryFrame.rsp);
    const raxXor = exitFrame.rax ^ entryFrame.rax;
    const slice = {
      index: slices.length,
      startIdx,
      endIdx,
      steps: endIdx - startIdx,
      handlerRip: '0x' + handlerRip.toString(16),
      raxBefore: '0x' + entryFrame.rax.toString(16),
      raxAfter: '0x' + exitFrame.rax.toString(16),
      raxDelta: raxDelta.toString(),
      raxXor: '0x' + raxXor.toString(16),
      rspDelta: rspDelta.toString(),
    };
    slices.push(slice);
    const hKey = slice.handlerRip;
    const agg = handlerSummary.get(hKey) || { handlerRip: hKey, count: 0, raxDeltas: new Set(), raxXors: new Set(), rspDeltas: new Set() };
    agg.count += 1;
    agg.raxDeltas.add(raxDelta);
    agg.raxXors.add(raxXor);
    agg.rspDeltas.add(rspDelta);
    handlerSummary.set(hKey, agg);
  }

  const uniqueHandlers = [...handlerSummary.values()].map((h) => {
    let inferredOp = 'opaque';
    let inferredImm = null;
    if (h.raxDeltas.size === 1) {
      const d = [...h.raxDeltas][0];
      if (d === 0n) {
        inferredOp = 'nop';
      } else {
        inferredOp = 'add_imm';
        inferredImm = d;
      }
    } else if (h.raxXors.size === 1) {
      inferredOp = 'xor_imm';
      inferredImm = [...h.raxXors][0];
    }
    return {
      handlerRip: h.handlerRip,
      count: h.count,
      inferredOp,
      inferredImm: inferredImm !== null ? '0x' + BigInt.asUintN(64, inferredImm).toString(16) : null,
      constantRspDelta: h.rspDeltas.size === 1 ? [...h.rspDeltas][0].toString() : null,
    };
  });

  return {
    dispatcherRip: '0x' + dispatcherRip.toString(16),
    dispatcherHits,
    slices,
    uniqueHandlers,
  };
}

/**
 * Automatically lift sliced VM handler observations into a validated `ig5-vm-ir-v1` document
 * executable by `interpretVmIrFunction()` in `source/vm_ir_builder.js`.
 */
export function liftSlicedHandlersToVmIr(sliced, { bits = 64, functionName = 'lifted_vm_entry' } = {}) {
  const arch = bits === 32 ? 'custom32' : 'custom64';
  const width = bits === 32 ? 32 : 64;
  const handlerMap = new Map((sliced.uniqueHandlers || []).map((h) => [h.handlerRip, h]));
  const ops = [{ op: 'read_reg', dst: 'v_cur_0', reg: 'v_acc', bits: width }];
  let cur = 'v_cur_0';
  let seq = 1;
  let liftedCount = 0;
  let opaqueCount = 0;

  for (const sl of sliced.slices || []) {
    const info = handlerMap.get(sl.handlerRip);
    if (!info || info.inferredOp === 'nop') continue;
    if (info.inferredOp === 'add_imm' && info.inferredImm) {
      const nextId = `v_cur_${seq}`;
      ops.push({ op: 'add', dst: nextId, lhs: cur, rhs: info.inferredImm, bits: width });
      cur = nextId;
      seq += 1;
      liftedCount += 1;
    } else if (info.inferredOp === 'xor_imm' && info.inferredImm) {
      const nextId = `v_cur_${seq}`;
      ops.push({ op: 'xor', dst: nextId, lhs: cur, rhs: info.inferredImm, bits: width });
      cur = nextId;
      seq += 1;
      liftedCount += 1;
    } else {
      opaqueCount += 1;
    }
  }
  ops.push({ op: 'write_reg', reg: 'v_acc', src: cur, bits: width });
  ops.push({ op: 'ret', src: cur, bits: width });

  const entryVa = sliced.dispatcherRip || '0x1000';
  const doc = {
    schema: VM_IR_SCHEMA,
    version: VM_IR_VERSION,
    arch,
    registerFile: [
      { name: 'v_acc', bits: width, regClass: 'general' },
      { name: 'v_sp', bits: width, regClass: 'stack' },
    ],
    abiSpec: { intArgRegs: ['v_acc'], intRetRegs: ['v_acc'], stackPointer: 'v_sp' },
    memoryRegions: [],
    layeredOverlays: [],
    entryFunction: functionName,
    functions: [
      {
        name: functionName,
        entryVa,
        entryBlock: 0,
        blocks: [{ id: 0, va: entryVa, ops }],
      },
    ],
  };
  const validated = validateVmIrDocument(doc);
  return {
    ok: true,
    schema: 'ig5-vm-trace-lift-v1',
    dispatcherRip: sliced.dispatcherRip,
    totalSlices: (sliced.slices || []).length,
    liftedHandlerOps: liftedCount,
    opaqueHandlerSlices: opaqueCount,
    partial: opaqueCount > 0,
    wholeVmRecovered: false,
    irDigest: validated.digest,
    vmIrDocument: doc,
  };
}
