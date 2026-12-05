import { planningDigest } from './planning_identity.js';

export const EFFECT_SUMMARY_VERSION = '20261121-effect-summary-1';
export const EFFECT_SUMMARY_LIMITS = Object.freeze({
  maxBlocks: 128,
  maxOps: 2048,
  maxDepth: 16,
  maxItemsPerCategory: 256,
});

const fail = (message, code = 'UNSUPPORTED_EFFECT_SUMMARY') => {
  throw Object.assign(new Error(message), { code });
};
const int = (n, max) => Number.isSafeInteger(n) && !Object.is(n, -0) && n >= 0 && n <= max;
const widthOf = (n) => (n && int(n.size, 8) && n.size > 0 ? n.size * 8 : null);
const keyOf = (n) => (n && n.kind !== 'constant' && int(n.id, 0x7fffffff) && widthOf(n) && typeof n.space === 'string'
  ? `${n.id}:${n.space}:${n.size}`
  : null);

function constantBigInt(n) {
  const w = widthOf(n);
  if (!w || n?.kind !== 'constant' || n.valueComplete === false || n.offsetOnly) return null;
  if (typeof n.value !== 'string' || !/^0x[0-9a-f]{1,16}$/i.test(n.value)) return null;
  const v = BigInt(n.value);
  return v >= 0n && v < (1n << BigInt(w)) ? v : null;
}

function signedBigInt(v, bits) {
  return BigInt.asIntN(bits, v);
}

function formatSignedHex(v) {
  return v < 0n ? '-0x' + (-v).toString(16) : '0x' + v.toString(16);
}

function compactNode(n) {
  if (!n || typeof n !== 'object') return null;
  const base = {
    kind: n.kind ?? null,
    space: n.space ?? null,
    size: n.size ?? null,
    widthBits: widthOf(n),
  };
  if (n.kind === 'constant') {
    const c = constantBigInt(n);
    return { ...base, value: c !== null ? '0x' + c.toString(16) : (n.value ?? null) };
  }
  return { ...base, id: n.id ?? null, offset: n.offset ?? null };
}

function normalizeAddrText(ea) {
  if (typeof ea !== 'string') return null;
  const trimmed = ea.trim().toLowerCase();
  if (!/^0x[0-9a-f]+$/.test(trimmed)) return trimmed;
  return '0x' + BigInt(trimmed).toString(16);
}

function buildDefIndex(graph) {
  if (!graph || graph.representation !== 'Ghidra p-code'
    || !Array.isArray(graph.blocks) || graph.blocks.length > EFFECT_SUMMARY_LIMITS.maxBlocks) {
    fail('Bounded Ghidra p-code graph required (at most 128 blocks)');
  }
  const blocks = new Map();
  const defs = new Map();
  let totalOps = 0;
  for (const block of graph.blocks) {
    if (!block || !int(block.id, 65535) || blocks.has(block.id) || !Array.isArray(block.instructions)) {
      fail('Invalid block in p-code graph');
    }
    blocks.set(block.id, block);
    for (const op of block.instructions) {
      if (++totalOps > EFFECT_SUMMARY_LIMITS.maxOps) fail('Graph exceeds 2048 operations');
      const outKey = keyOf(op?.output);
      if (outKey) {
        if (defs.has(outKey)) fail('Duplicate SSA definition in p-code graph');
        defs.set(outKey, { blockId: block.id, op });
      }
    }
  }
  return { blocks, defs };
}

function unwrapCopyAndCast(defs, node, maxDepth = 12) {
  let cur = node;
  let signExtended = false;
  let zeroExtended = false;
  let truncatedSlice = false;
  let truncated = false;
  const seen = new Set();

  for (let depth = 0; depth < maxDepth; depth++) {
    const k = keyOf(cur);
    if (!k || seen.has(k)) break;
    seen.add(k);
    const entry = defs.get(k);
    const op = entry?.op;
    if (!op || op.inputsTruncated || op.outputOmitted) break;
    const args = op.inputs || [];
    if (op.mnemonic === 'COPY' && args.length === 1 && widthOf(args[0]) === widthOf(cur)) {
      cur = args[0];
      continue;
    }
    if (op.mnemonic === 'INT_ZEXT' && args.length === 1 && widthOf(args[0])) {
      zeroExtended = true;
      cur = args[0];
      continue;
    }
    if (op.mnemonic === 'INT_SEXT' && args.length === 1 && widthOf(args[0])) {
      signExtended = true;
      cur = args[0];
      continue;
    }
    if (op.mnemonic === 'SUBPIECE' && args.length === 2 && constantBigInt(args[1]) === 0n && widthOf(args[0])) {
      truncatedSlice = true;
      cur = args[0];
      continue;
    }
    return { node: cur, signExtended, zeroExtended, truncatedSlice, truncated };
  }
  if (keyOf(cur) && defs.has(keyOf(cur))) truncated = true;
  return { node: cur, signExtended, zeroExtended, truncatedSlice, truncated };
}

function matchScaledIndex(defs, node, maxDepth) {
  const unwrapped = unwrapCopyAndCast(defs, node, maxDepth);
  const cur = unwrapped.node;
  const k = keyOf(cur);
  const op = k ? defs.get(k)?.op : null;
  if (!op || op.inputsTruncated || op.outputOmitted) {
    return { index: cur, scale: 1n, isScaled: false };
  }
  const args = op.inputs || [];
  if (op.mnemonic === 'INT_MULT' && args.length === 2) {
    const c0 = constantBigInt(args[0]);
    const c1 = constantBigInt(args[1]);
    if (c0 !== null && c0 > 0n && c0 <= 65536n && c1 === null) {
      return { index: unwrapCopyAndCast(defs, args[1], maxDepth).node, scale: c0, isScaled: true };
    }
    if (c1 !== null && c1 > 0n && c1 <= 65536n && c0 === null) {
      return { index: unwrapCopyAndCast(defs, args[0], maxDepth).node, scale: c1, isScaled: true };
    }
  }
  if (op.mnemonic === 'INT_LEFT' && args.length === 2) {
    const shift = constantBigInt(args[1]);
    if (shift !== null && shift >= 0n && shift <= 16n) {
      return { index: unwrapCopyAndCast(defs, args[0], maxDepth).node, scale: 1n << shift, isScaled: true };
    }
  }
  return { index: cur, scale: 1n, isScaled: false };
}

/**
 * Decomposes a Ghidra p-code address expression into `base + index * scale + offset`.
 * Uses exact BigInt arithmetic for all 64-bit offsets (serialized as hex strings).
 */
export function decomposeIndexedSlot(defs, addressNode, options = {}) {
  const maxDepth = Math.min(options?.maxDepth ?? EFFECT_SUMMARY_LIMITS.maxDepth, EFFECT_SUMMARY_LIMITS.maxDepth);
  if (!addressNode || typeof addressNode !== 'object') {
    return { valid: false, rawAddress: null, base: null, index: null, scale: 1, offset: '0x0', isIndexed: false, truncated: false };
  }

  let offset = 0n;
  let truncated = false;
  const terms = [];
  const stack = [{ node: addressNode, sign: 1n, depth: 0 }];
  const expanded = new Set();

  while (stack.length) {
    const { node, sign, depth } = stack.pop();
    if (!node) continue;
    const c = constantBigInt(node);
    if (c !== null) {
      const w = widthOf(node) || 64;
      offset += sign * signedBigInt(c, w);
      continue;
    }
    const unwrapped = unwrapCopyAndCast(defs, node, Math.max(1, maxDepth - depth));
    if (unwrapped.truncated) truncated = true;
    const cur = unwrapped.node;
    const cAfter = constantBigInt(cur);
    if (cAfter !== null) {
      const w = widthOf(cur) || 64;
      offset += sign * signedBigInt(cAfter, w);
      continue;
    }
    const k = keyOf(cur);
    const op = k ? defs.get(k)?.op : null;
    if (depth < maxDepth && k && op && !expanded.has(k) && !op.inputsTruncated && !op.outputOmitted) {
      const args = op.inputs || [];
      if (op.mnemonic === 'INT_ADD' && args.length === 2) {
        expanded.add(k);
        stack.push({ node: args[1], sign, depth: depth + 1 });
        stack.push({ node: args[0], sign, depth: depth + 1 });
        continue;
      }
      if (op.mnemonic === 'INT_SUB' && args.length === 2) {
        expanded.add(k);
        stack.push({ node: args[1], sign: -sign, depth: depth + 1 });
        stack.push({ node: args[0], sign, depth: depth + 1 });
        continue;
      }
      if (op.mnemonic === 'PTRADD' && args.length === 3) {
        const elemSize = constantBigInt(args[2]);
        if (elemSize !== null && elemSize > 0n && elemSize <= 65536n) {
          expanded.add(k);
          terms.push({ node: unwrapCopyAndCast(defs, args[1], maxDepth).node, sign, scale: elemSize, scaled: true });
          stack.push({ node: args[0], sign, depth: depth + 1 });
          continue;
        }
      }
      if (op.mnemonic === 'PTRSUB' && args.length === 2) {
        expanded.add(k);
        stack.push({ node: args[1], sign, depth: depth + 1 });
        stack.push({ node: args[0], sign, depth: depth + 1 });
        continue;
      }
    } else if (depth >= maxDepth && op && ['INT_ADD', 'INT_SUB', 'PTRADD', 'PTRSUB'].includes(op.mnemonic)) {
      truncated = true;
    }
    const scaled = matchScaledIndex(defs, cur, maxDepth);
    terms.push({ node: scaled.index, sign, scale: scaled.scale, scaled: scaled.isScaled });
  }

  let baseTerm = null;
  let indexTerm = null;
  if (terms.length === 0) {
    return {
      valid: true,
      rawAddress: compactNode(addressNode),
      base: { kind: 'constant', space: 'const', size: addressNode.size ?? 8, widthBits: widthOf(addressNode) ?? 64, value: formatSignedHex(offset) },
      index: null,
      scale: 1,
      offset: '0x0',
      isIndexed: false,
      truncated,
    };
  }
  if (terms.length === 1) {
    baseTerm = terms[0];
  } else {
    const scaledIdx = terms.findIndex((t) => t.scaled);
    if (scaledIdx >= 0) {
      indexTerm = terms[scaledIdx];
      baseTerm = terms.find((_, i) => i !== scaledIdx) || null;
    } else {
      const regIdx = terms.findIndex((t) => t.node?.kind === 'register' || t.node?.kind === 'stack');
      baseTerm = regIdx >= 0 ? terms[regIdx] : terms[0];
      indexTerm = terms.find((t) => t !== baseTerm) || null;
    }
  }

  const effectiveScale = indexTerm ? Number(indexTerm.sign * indexTerm.scale) : 1;
  return {
    valid: !!baseTerm,
    rawAddress: compactNode(addressNode),
    base: baseTerm ? compactNode(baseTerm.node) : null,
    index: indexTerm ? compactNode(indexTerm.node) : null,
    scale: Number.isSafeInteger(effectiveScale) ? effectiveScale : String(indexTerm.sign * indexTerm.scale),
    offset: formatSignedHex(offset),
    isIndexed: !!indexTerm,
    extraTerms: Math.max(0, terms.length - (indexTerm ? 2 : 1)),
    truncated,
  };
}

/**
 * Summarizes the unwrapped root shape of an SSA value, linking direct LOAD operands
 * back to their decomposed `IndexedSlotRef`.
 */
export function summarizeExprRoot(defs, node, options = {}) {
  const maxDepth = Math.min(options?.maxDepth ?? 12, EFFECT_SUMMARY_LIMITS.maxDepth);
  if (!node || typeof node !== 'object') {
    return { raw: null, coreOpcode: 'UNKNOWN', resultBits: null, operands: [], loadSlot: null };
  }
  const unwrapped = unwrapCopyAndCast(defs, node, maxDepth);
  const cur = unwrapped.node;
  const k = keyOf(cur);
  const op = k ? defs.get(k)?.op : null;

  if (!op) {
    return {
      raw: compactNode(node),
      coreNode: compactNode(cur),
      coreOpcode: cur.kind === 'constant' ? 'CONST' : 'LEAF',
      resultBits: widthOf(node),
      signExtended: unwrapped.signExtended,
      zeroExtended: unwrapped.zeroExtended,
      truncatedSlice: unwrapped.truncatedSlice,
      operands: [],
      loadSlot: null,
    };
  }

  let loadSlot = null;
  if (op.mnemonic === 'LOAD' && (op.inputs?.length ?? 0) >= 2) {
    loadSlot = decomposeIndexedSlot(defs, op.inputs[1], { maxDepth });
  }

  const operands = (op.inputs || []).slice(0, 4).map((arg) => {
    const argUnwrapped = unwrapCopyAndCast(defs, arg, 6).node;
    const ak = keyOf(argUnwrapped);
    const aop = ak ? defs.get(ak)?.op : null;
    const argLoad = aop?.mnemonic === 'LOAD' && (aop.inputs?.length ?? 0) >= 2
      ? decomposeIndexedSlot(defs, aop.inputs[1], { maxDepth })
      : null;
    return { node: compactNode(argUnwrapped), fromOpcode: aop?.mnemonic ?? null, loadSlot: argLoad };
  });

  return {
    raw: compactNode(node),
    coreNode: compactNode(cur),
    coreOpcode: op.mnemonic,
    resultBits: widthOf(node),
    signExtended: unwrapped.signExtended,
    zeroExtended: unwrapped.zeroExtended,
    truncatedSlice: unwrapped.truncatedSlice,
    operands,
    loadSlot,
  };
}

/**
 * Summarizes stores, loads, register writes, calls, conditional branches, returns,
 * and indirect branches across a slice of Ghidra p-code SSA basic blocks.
 * Target- and protector-agnostic; never rewrites or executes code.
 */
export function summarizeCaseEffects(graph, blockIds, options = {}) {
  const { blocks, defs } = buildDefIndex(graph);
  const maxDepth = Math.min(options?.maxDepth ?? EFFECT_SUMMARY_LIMITS.maxDepth, EFFECT_SUMMARY_LIMITS.maxDepth);
  const maxItems = Math.min(options?.maxItems ?? EFFECT_SUMMARY_LIMITS.maxItemsPerCategory, EFFECT_SUMMARY_LIMITS.maxItemsPerCategory);

  const selectedIds = Array.isArray(blockIds) ? [...new Set(blockIds)] : [...blocks.keys()];
  const missingBlocks = selectedIds.filter((id) => !blocks.has(id));
  const presentIds = selectedIds.filter((id) => blocks.has(id));

  const stores = [];
  const loads = [];
  const registerWrites = [];
  const calls = [];
  const condBranches = [];
  const returns = [];
  const indirectBranches = [];
  let truncated = false;

  const pushBounded = (arr, item) => {
    if (arr.length < maxItems) arr.push(item);
    else truncated = true;
  };

  for (const id of presentIds) {
    const block = blocks.get(id);
    for (const op of block.instructions) {
      const code = op.mnemonic;
      const args = op.inputs || [];
      if (code === 'STORE' && args.length >= 3) {
        pushBounded(stores, {
          block: id,
          instruction: op.index,
          ea: op.ea ?? null,
          widthBits: widthOf(args[2]),
          slot: decomposeIndexedSlot(defs, args[1], { maxDepth }),
          valueSummary: summarizeExprRoot(defs, args[2], { maxDepth }),
        });
      } else if (code === 'LOAD' && args.length >= 2) {
        pushBounded(loads, {
          block: id,
          instruction: op.index,
          ea: op.ea ?? null,
          widthBits: widthOf(op.output),
          output: compactNode(op.output),
          slot: decomposeIndexedSlot(defs, args[1], { maxDepth }),
        });
      } else if (code === 'CALL' || code === 'CALLIND') {
        pushBounded(calls, {
          block: id,
          instruction: op.index,
          ea: op.ea ?? null,
          opcode: code,
          target: args[0] ? summarizeExprRoot(defs, args[0], { maxDepth }) : null,
          argCount: Math.max(0, args.length - 1),
          output: compactNode(op.output),
        });
      } else if (code === 'CBRANCH' && args.length >= 2) {
        pushBounded(condBranches, {
          block: id,
          instruction: op.index,
          ea: op.ea ?? null,
          trueSuccessor: block.trueSuccessor ?? null,
          falseSuccessor: block.falseSuccessor ?? null,
          condition: summarizeExprRoot(defs, args[1], { maxDepth }),
        });
      } else if (code === 'RETURN') {
        pushBounded(returns, {
          block: id,
          instruction: op.index,
          ea: op.ea ?? null,
          returnValues: args.slice(1, 4).map((a) => summarizeExprRoot(defs, a, { maxDepth })),
        });
      } else if (code === 'BRANCHIND') {
        pushBounded(indirectBranches, {
          block: id,
          instruction: op.index,
          ea: op.ea ?? null,
          target: args[0] ? summarizeExprRoot(defs, args[0], { maxDepth }) : null,
        });
      }
      if (op.output?.kind === 'register' && code !== 'MULTIEQUAL') {
        pushBounded(registerWrites, {
          block: id,
          instruction: op.index,
          ea: op.ea ?? null,
          opcode: code,
          output: compactNode(op.output),
          valueSummary: summarizeExprRoot(defs, op.output, { maxDepth }),
        });
      }
    }
  }

  return {
    schema: 'ig5-case-effect-summary-v1',
    version: EFFECT_SUMMARY_VERSION,
    blocks: presentIds,
    missingBlocks,
    stores,
    loads,
    registerWrites,
    calls,
    condBranches,
    returns,
    indirectBranches,
    counts: {
      blocks: presentIds.length,
      stores: stores.length,
      loads: loads.length,
      registerWrites: registerWrites.length,
      calls: calls.length,
      condBranches: condBranches.length,
      returns: returns.length,
      indirectBranches: indirectBranches.length,
    },
    truncated,
    summaryDigest: planningDigest({ presentIds, stores, loads, registerWrites, calls, condBranches, returns, indirectBranches }),
    wholeFunctionRecovered: false,
    handlerSemanticsProved: false,
    nativeTargetExecuted: false,
    databaseModified: false,
  };
}

/**
 * Aligns a Ghidra `read_switches` switch record with a HighFunction p-code graph and
 * extracts an exclusive per-case reachable slice (stopping at shared merge/dispatcher blocks).
 */
export function summarizeSwitchCases(graph, switchRecord, options = {}) {
  const { blocks } = buildDefIndex(graph);
  if (!switchRecord || !Array.isArray(switchRecord.cases)) {
    fail('Valid switchRecord with cases[] is required');
  }
  const byStart = new Map();
  for (const b of blocks.values()) {
    const norm = normalizeAddrText(b.start);
    if (norm) byStart.set(norm, b.id);
  }
  const dispatchBlockId = normalizeAddrText(switchRecord.ea) ? (byStart.get(normalizeAddrText(switchRecord.ea)) ?? null) : null;
  const maxSliceBlocks = Math.min(options?.maxSliceBlocks ?? 16, 64);

  const entryIds = [];
  const caseEntries = switchRecord.cases.map((c) => {
    const targetNorm = normalizeAddrText(c.target);
    const entryBlock = targetNorm ? (byStart.get(targetNorm) ?? null) : null;
    if (entryBlock !== null) entryIds.push(entryBlock);
    return { target: c.target, values: Array.isArray(c.values) ? c.values : [], labelKnown: c.labelKnown === true, entryBlock };
  });
  const entrySet = new Set(entryIds);

  // Count how many distinct cases can reach each block to exclude shared post-switch merge tails.
  const reachCount = new Map();
  const rawSlices = caseEntries.map((entry) => {
    if (entry.entryBlock === null) return [];
    const visited = new Set([entry.entryBlock]);
    const queue = [entry.entryBlock];
    while (queue.length && visited.size < maxSliceBlocks) {
      const cur = queue.shift();
      for (const nxt of blocks.get(cur)?.succs || []) {
        if (!blocks.has(nxt) || nxt === dispatchBlockId || entrySet.has(nxt) || visited.has(nxt)) continue;
        visited.add(nxt);
        queue.push(nxt);
        if (visited.size >= maxSliceBlocks) break;
      }
    }
    const list = [...visited];
    for (const bid of list) reachCount.set(bid, (reachCount.get(bid) || 0) + 1);
    return list;
  });

  const caseSummaries = caseEntries.map((entry, idx) => {
    const raw = rawSlices[idx];
    const exclusive = raw.filter((bid) => bid === entry.entryBlock || reachCount.get(bid) === 1);
    const sharedExcluded = raw.filter((bid) => !exclusive.includes(bid));
    return {
      target: entry.target,
      values: entry.values,
      labelKnown: entry.labelKnown,
      entryBlock: entry.entryBlock,
      sharedMergeExcluded: sharedExcluded,
      effects: entry.entryBlock !== null ? summarizeCaseEffects(graph, exclusive, options) : null,
    };
  });

  return {
    schema: 'ig5-switch-effect-summary-v1',
    version: EFFECT_SUMMARY_VERSION,
    switchEa: switchRecord.ea ?? null,
    dispatchBlock: dispatchBlockId,
    totalCases: caseEntries.length,
    resolvedEntryCases: caseEntries.filter((c) => c.entryBlock !== null).length,
    caseSummaries,
    wholeFunctionRecovered: false,
    handlerSemanticsProved: false,
    nativeTargetExecuted: false,
    databaseModified: false,
  };
}
