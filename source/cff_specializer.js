import { planningDigest } from './planning_identity.js';

export const CFF_SPECIALIZER_VERSION = '20261121-cff-specializer-1';
export const CFF_SPECIALIZER_LIMITS = Object.freeze({
  maxSourceBlocks: 128,
  maxSourceEdges: 512,
  maxSourceOps: 2048,
  defaultMaxNodes: 256,
  maxNodes: 1024,
  defaultMaxSteps: 100000,
  maxSteps: 100000,
  maxTrackedStateKeys: 16,
});

const BOTTOM = Symbol('bottom');
const TOP = Symbol('unknown');
const known = (x) => typeof x === 'bigint';
const effects = new Set(['LOAD', 'STORE', 'CALL', 'CALLIND', 'CALLOTHER', 'INDIRECT', 'BRANCHIND', 'RETURN']);
const fail = (message, code = 'UNSUPPORTED_CFF_STATE') => {
  throw Object.assign(new Error(message), { code });
};
const int = (n, max) => Number.isSafeInteger(n) && !Object.is(n, -0) && n >= 0 && n <= max;
const width = (n) => (n && int(n.size, 8) && n.size > 0 ? n.size * 8 : null);
const keyOf = (n) => (n && n.kind !== 'constant' && int(n.id, 0x7fffffff) && width(n) && typeof n.space === 'string'
  ? `${n.id}:${n.space}:${n.size}`
  : null);
const literal = (n) => (n?.kind === 'constant' && width(n) && n.valueComplete !== false && !n.offsetOnly
  && typeof n.value === 'string' && /^0x[0-9a-f]{1,16}$/.test(n.value)
  && BigInt(n.value) < (1n << BigInt(width(n)))
  ? BigInt(n.value)
  : TOP);
const meet = (a, b) => (a === BOTTOM ? b : b === BOTTOM ? a : a === b ? a : TOP);
const signed = (v, b) => BigInt.asIntN(b, v);

function serializeState(stateMap) {
  if (!stateMap.size) return '';
  return [...stateMap.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${k}=0x${v.toString(16)}`)
    .join(',');
}

function stateSummaryEntries(stateMap, nodeRows) {
  return [...stateMap.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => ({
      ssa: nodeRows.get(k)?.id ?? null,
      space: nodeRows.get(k)?.space ?? null,
      width: width(nodeRows.get(k)),
      value: '0x' + v.toString(16),
    }));
}

/**
 * Context-sensitive bounded `(block, StateKey)` partial evaluator over a validated
 * native HighFunction SSA graph. Read-only: never rewrites bytes, p-code or DB,
 * preserves all side effects, and seals unknown conditions/branches explicitly.
 */
export function specializeCffGraph(report, sourceRef, options = {}) {
  const maxNodes = options?.maxNodes ?? CFF_SPECIALIZER_LIMITS.defaultMaxNodes;
  const maxSteps = options?.maxSteps ?? CFF_SPECIALIZER_LIMITS.defaultMaxSteps;
  if (!int(maxNodes, CFF_SPECIALIZER_LIMITS.maxNodes) || maxNodes < 1) {
    fail('maxNodes must be an integer in 1..1024', 'INVALID_ARGUMENT');
  }
  if (!int(maxSteps, CFF_SPECIALIZER_LIMITS.maxSteps) || maxSteps < 1) {
    fail('maxSteps must be an integer in 1..100000', 'INVALID_ARGUMENT');
  }
  if (!report || report.representation !== 'Ghidra p-code'
    || !Array.isArray(report.blocks) || !Array.isArray(report.edges)
    || report.blocks.length > CFF_SPECIALIZER_LIMITS.maxSourceBlocks
    || report.edges.length > CFF_SPECIALIZER_LIMITS.maxSourceEdges) {
    fail('Bounded native HighFunction graph required (128 blocks/512 edges)');
  }

  const blocks = new Map();
  const defs = new Map();
  const identities = new Map();
  const locations = new Map();
  const nodeRows = new Map();
  let operations = 0;
  let steps = 0;
  let exhausted = false;

  const tick = () => {
    if (steps >= maxSteps) {
      exhausted = true;
      return false;
    }
    steps++;
    return true;
  };
  const admissionTick = () => {
    if (!tick()) fail('CFF specialization work budget exhausted; original retained', 'CFF_STATE_LIMIT');
  };

  for (const block of report.blocks) {
    if (!int(block.id, 65535) || blocks.has(block.id)
      || !Array.isArray(block.instructions) || !Array.isArray(block.preds) || !Array.isArray(block.succs)) {
      fail('Invalid native block identity');
    }
    if (block.preds.some((n) => !int(n, 65535)) || block.succs.some((n) => !int(n, 65535))
      || new Set(block.preds).size !== block.preds.length || new Set(block.succs).size !== block.succs.length) {
      fail('Invalid ordered adjacency');
    }
    blocks.set(block.id, block);
    let ordinary = false;
    for (let i = 0; i < block.instructions.length; i++) {
      admissionTick();
      if (++operations > CFF_SPECIALIZER_LIMITS.maxSourceOps) fail('At most 2048 source operations');
      const op = block.instructions[i];
      if (!op || op.index !== i || typeof op.mnemonic !== 'string'
        || !Array.isArray(op.inputs) || op.inputs.length > 128
        || (!op.inputsTruncated && op.totalInputs !== op.inputs.length)) {
        fail('Invalid native operation');
      }
      if (op.mnemonic === 'MULTIEQUAL') {
        if (ordinary) fail('Phi must precede ordinary operations');
        if (op.inputs.length !== block.preds.length) fail('Phi inputs must match the exact native predecessor order');
      } else {
        ordinary = true;
      }
      for (const n of [...op.inputs, op.output]) {
        if (!n) continue;
        admissionTick();
        if (!width(n) || !['constant', 'register', 'unique', 'memory', 'stack'].includes(n.kind)
          || typeof n.space !== 'string' || n.space.length > 128) {
          fail('Unsupported native operand width/kind');
        }
        if (n.kind === 'constant') {
          if (!known(literal(n))) fail('Incomplete constant');
          continue;
        }
        const k = keyOf(n);
        if (!k) fail('Stable SSA identity required');
        const idDigest = planningDigest({ id: n.id, space: n.space, size: n.size, offset: n.offset, kind: n.kind });
        if (identities.has(n.id) && identities.get(n.id) !== idDigest) fail('SSA identity has conflicting type/address');
        identities.set(n.id, idDigest);
        nodeRows.set(k, n);
      }
      const outKey = keyOf(op.output);
      if (op.output && !outKey) fail('Operation output must have a unique SSA identity');
      if (op.mnemonic === 'MULTIEQUAL' && !outKey) fail('Phi output required');
      if (outKey) {
        if (defs.has(outKey)) fail('Duplicate SSA definition');
        defs.set(outKey, op);
        locations.set(outKey, { block: block.id, index: i });
      }
    }
  }
  if (!blocks.has(report.entryBlock)) fail('Native entry block missing');

  const edgeKeys = new Set();
  let graphComplete = report.scopeComplete === true && report.partial === false
    && report.truncated === false && report.total_blocks === blocks.size;
  for (const e of report.edges) {
    if (!e || !int(e.from, 65535) || !int(e.to, 65535) || edgeKeys.has(`${e.from}:${e.to}`)) {
      fail('Invalid or duplicate native edge');
    }
    edgeKeys.add(`${e.from}:${e.to}`);
    if (!blocks.has(e.from) || !blocks.has(e.to)) graphComplete = false;
  }
  for (const b of blocks.values()) {
    if (b.truncated || b.edgesTruncated || b.omittedPreds?.length || b.omittedSuccs?.length
      || b.uninspectedPreds || b.uninspectedSuccs
      || b.totalPreds !== b.preds.length || b.totalSuccs !== b.succs.length) {
      graphComplete = false;
    }
    for (const n of b.preds) if (!edgeKeys.has(`${n}:${b.id}`) || !blocks.get(n)?.succs.includes(b.id)) fail('Native predecessor disagreement');
    for (const n of b.succs) if (!edgeKeys.has(`${b.id}:${n}`) || !blocks.get(n)?.preds.includes(b.id)) fail('Native successor disagreement');
    if (b.instructions.some((op) => op.inputsTruncated || op.outputOmitted)) graphComplete = false;
  }
  if ([...edgeKeys].some((e) => {
    const [a, b] = e.split(':').map(Number);
    return !blocks.get(a)?.succs.includes(b) || !blocks.get(b)?.preds.includes(a);
  })) {
    fail('Native edge/adjacency disagreement');
  }

  // Dominance verification before any propagation or specialization.
  const reachable = new Set([report.entryBlock]);
  const bfsQueue = [report.entryBlock];
  for (let i = 0; i < bfsQueue.length; i++) {
    for (const n of blocks.get(bfsQueue[i]).succs) {
      if (blocks.has(n) && !reachable.has(n)) {
        reachable.add(n);
        bfsQueue.push(n);
      }
    }
  }
  const dom = new Map([...reachable].map((id) => [id, id === report.entryBlock ? new Set([id]) : new Set(reachable)]));
  let changed = true;
  for (let round = 0; changed && round < 128; round++) {
    changed = false;
    for (const id of reachable) {
      admissionTick();
      if (id === report.entryBlock) continue;
      const preds = blocks.get(id).preds.filter((p) => reachable.has(p));
      let next = preds.length ? new Set(dom.get(preds[0])) : new Set();
      for (const p of preds.slice(1)) {
        next = new Set([...next].filter((n) => {
          admissionTick();
          return dom.get(p).has(n);
        }));
      }
      next.add(id);
      if (next.size !== dom.get(id).size || [...next].some((n) => !dom.get(id).has(n))) {
        dom.set(id, next);
        changed = true;
      }
    }
  }
  if (changed) fail('Dominance did not converge');
  const crossBlockUsed = new Set();
  for (const b of blocks.values()) {
    if (!reachable.has(b.id)) continue;
    for (const op of b.instructions) {
      op.inputs.forEach((n, i) => {
        admissionTick();
        const k = keyOf(n);
        const loc = locations.get(k);
        if (!loc) return;
        const useBlock = op.mnemonic === 'MULTIEQUAL' ? b.preds[i] : b.id;
        if (!reachable.has(useBlock)) return;
        if (!dom.get(useBlock)?.has(loc.block) || (op.mnemonic !== 'MULTIEQUAL' && loc.block === b.id && loc.index >= op.index)) {
          fail('SSA use is not dominated by its definition');
        }
        if (op.mnemonic === 'MULTIEQUAL' || loc.block !== b.id) crossBlockUsed.add(k);
      });
    }
  }

  // Conservative SCCP pass establishes globally invariant SSA constants.
  const globalValues = new Map();
  const liveEdges = new Set();
  const liveBlocks = new Set([report.entryBlock]);

  const readVal = (n, env) => {
    if (n?.kind === 'constant') return literal(n);
    const k = keyOf(n);
    if (!k) return TOP;
    if (env?.has(k)) return env.get(k);
    return globalValues.get(k) ?? (defs.has(k) ? BOTTOM : TOP);
  };

  function evaluateOp(op, env) {
    if (!tick() || !width(op.output) || effects.has(op.mnemonic) || op.inputsTruncated || op.outputOmitted) return TOP;
    const args = op.inputs;
    const ws = args.map(width);
    const bits = width(op.output);
    const code = op.mnemonic;
    const v = args.map((n) => readVal(n, env));
    const mask = (1n << BigInt(bits)) - 1n;
    const same = args.length === 2 && keyOf(args[0]) && keyOf(args[0]) === keyOf(args[1])
      && ['register', 'unique'].includes(args[0].kind);
    if (same && ws[0] === bits && ['INT_XOR', 'INT_SUB'].includes(code)) return 0n;
    if (v.some((x) => x === TOP)) return TOP;
    if (v.some((x) => x === BOTTOM)) return BOTTOM;
    const x = v[0];
    const y = v[1];
    let answer;
    if (code === 'COPY' && args.length === 1 && ws[0] === bits) answer = x;
    else if (['INT_ZEXT', 'INT_SEXT'].includes(code) && args.length === 1 && ws[0] < bits) answer = code === 'INT_SEXT' ? signed(x, ws[0]) : x;
    else if (code === 'SUBPIECE' && args.length === 2 && y * 8n + BigInt(bits) <= BigInt(ws[0])) answer = x >> (y * 8n);
    else if (code === 'PIECE' && args.length === 2 && ws[0] + ws[1] === bits) answer = (x << BigInt(ws[1])) | y;
    else if (['INT_NEGATE', 'INT_2COMP'].includes(code) && args.length === 1 && ws[0] === bits) answer = code === 'INT_NEGATE' ? ~x : -x;
    else if (['BOOL_NEGATE', 'BOOL_AND', 'BOOL_OR', 'BOOL_XOR'].includes(code) && bits === 8 && ws.every((w) => w === 8) && args.length === (code === 'BOOL_NEGATE' ? 1 : 2)) {
      answer = BigInt(code === 'BOOL_NEGATE' ? x === 0n : code === 'BOOL_AND' ? (x !== 0n && y !== 0n) : code === 'BOOL_OR' ? (x !== 0n || y !== 0n) : ((x !== 0n) !== (y !== 0n)));
    } else if (args.length === 2 && ws[0] === ws[1] && ['INT_EQUAL', 'INT_NOTEQUAL', 'INT_LESS', 'INT_LESSEQUAL', 'INT_SLESS', 'INT_SLESSEQUAL'].includes(code) && bits === 8) {
      answer = BigInt(code === 'INT_EQUAL' ? x === y : code === 'INT_NOTEQUAL' ? x !== y : code === 'INT_LESS' ? x < y : code === 'INT_LESSEQUAL' ? x <= y : code === 'INT_SLESS' ? signed(x, ws[0]) < signed(y, ws[1]) : signed(x, ws[0]) <= signed(y, ws[1]));
    } else if (args.length === 2 && ws[0] === bits && ['INT_LEFT', 'INT_RIGHT', 'INT_SRIGHT'].includes(code) && y < BigInt(bits)) {
      answer = code === 'INT_LEFT' ? x << y : code === 'INT_RIGHT' ? x >> y : signed(x, bits) >> y;
    } else if (args.length === 2 && ws.every((w) => w === bits)) {
      if (code === 'INT_ADD') answer = x + y;
      else if (code === 'INT_SUB') answer = x - y;
      else if (code === 'INT_MULT') answer = x * y;
      else if (code === 'INT_AND') answer = x & y;
      else if (code === 'INT_OR') answer = x | y;
      else if (code === 'INT_XOR') answer = x ^ y;
    }
    return answer === undefined ? TOP : answer & mask;
  }

  function evalPhiGlobal(b, op) {
    let answer = BOTTOM;
    if (op.inputsTruncated) return TOP;
    for (let i = 0; i < b.preds.length; i++) {
      if (liveEdges.has(`${b.preds[i]}:${b.id}`)) {
        if (width(op.inputs[i]) !== width(op.output)) return TOP;
        answer = meet(answer, readVal(op.inputs[i], null));
      }
    }
    return answer;
  }

  function evalSuccessors(b, env) {
    const end = b.instructions.at(-1);
    if (end?.mnemonic !== 'CBRANCH') return { next: b.succs, decision: null };
    if (end.inputs.length !== 2 || end.inputsTruncated || b.succs.length !== 2
      || !b.succs.includes(b.trueSuccessor) || !b.succs.includes(b.falseSuccessor)
      || b.trueSuccessor === b.falseSuccessor) {
      return { next: b.succs, decision: null };
    }
    const value = readVal(end.inputs[1], env);
    if (value === BOTTOM) return { next: [], decision: null };
    if (!known(value)) return { next: b.succs, decision: null };
    const destination = value !== 0n ? b.trueSuccessor : b.falseSuccessor;
    return {
      next: [destination],
      decision: { block: b.id, instruction: end.index, condition: '0x' + value.toString(16), destination },
    };
  }

  changed = true;
  while (changed && !exhausted) {
    changed = false;
    for (const b of blocks.values()) {
      if (!liveBlocks.has(b.id)) continue;
      for (const op of b.instructions) {
        const k = keyOf(op.output);
        if (!k) continue;
        const next = meet(globalValues.get(k) ?? BOTTOM, op.mnemonic === 'MULTIEQUAL' ? evalPhiGlobal(b, op) : evaluateOp(op, null));
        if (next !== globalValues.get(k)) {
          globalValues.set(k, next);
          changed = true;
        }
        if (exhausted) break;
      }
      for (const n of evalSuccessors(b, null).next) {
        if (blocks.has(n) && !liveEdges.has(`${b.id}:${n}`)) {
          liveEdges.add(`${b.id}:${n}`);
          liveBlocks.add(n);
          changed = true;
        }
      }
    }
    if (!changed) {
      for (const [k] of defs) {
        if (liveBlocks.has(locations.get(k).block) && (globalValues.get(k) ?? BOTTOM) === BOTTOM) {
          globalValues.set(k, TOP);
          changed = true;
        }
      }
    }
    if (!tick()) break;
  }

  // Context-sensitive worklist specialization keyed by (srcBlockId, stateKey).
  const nodes = [];
  const edges = [];
  const backEdges = [];
  const unknownExits = [];
  const nodeByKey = new Map();
  const parentChain = new Map();
  const edgeSeen = new Set();
  const unknownSeen = new Set();
  let foldedBranches = 0;
  let nodeLimitHit = false;
  let stateKeyTruncated = false;

  const pushUnknown = (item) => {
    const sig = planningDigest(item);
    if (unknownSeen.has(sig) || unknownExits.length >= 256) return;
    unknownSeen.add(sig);
    unknownExits.push(item);
  };

  const isAncestor = (candidateId, nodeId) => {
    let cur = nodeId;
    const seen = new Set();
    while (cur !== undefined && !seen.has(cur)) {
      if (cur === candidateId) return true;
      seen.add(cur);
      cur = parentChain.get(cur);
    }
    return false;
  };

  function getOrCreateNode(srcBlockId, stateMap, parentNodeId) {
    const stateKey = serializeState(stateMap);
    const fullKey = `${srcBlockId}|${stateKey}`;
    if (nodeByKey.has(fullKey)) {
      return { id: nodeByKey.get(fullKey), created: false, fullKey };
    }
    if (nodes.length >= maxNodes) {
      nodeLimitHit = true;
      pushUnknown({ kind: 'node-budget-exhausted', block: srcBlockId, maxNodes, status: 'unknown' });
      return null;
    }
    const id = nodes.length;
    const block = blocks.get(srcBlockId);
    const record = {
      id,
      sourceBlock: srcBlockId,
      start: block.start ?? null,
      stateKey,
      stateBindings: stateSummaryEntries(stateMap, nodeRows),
      retainedEffects: [],
      isExit: false,
      foldedBranch: null,
    };
    nodes.push(record);
    nodeByKey.set(fullKey, id);
    if (parentNodeId !== undefined) parentChain.set(id, parentNodeId);
    return { id, created: true, fullKey };
  }

  const worklist = [];
  const entryCreated = getOrCreateNode(report.entryBlock, new Map(), undefined);
  if (entryCreated) worklist.push({ nodeId: entryCreated.id, srcBlockId: report.entryBlock, stateMap: new Map() });

  let head = 0;
  while (head < worklist.length && !exhausted) {
    if (!tick()) break;
    const item = worklist[head++];
    const block = blocks.get(item.srcBlockId);
    const nodeRecord = nodes[item.nodeId];

    // Build path-local SSA environment seeded by incoming specialized state + global invariants.
    const env = new Map();
    for (const [k, v] of globalValues) {
      if (known(v)) env.set(k, v);
    }
    for (const [k, v] of item.stateMap) {
      env.set(k, v);
    }

    for (const op of block.instructions) {
      if (!tick()) break;
      const outKey = keyOf(op.output);
      if (op.mnemonic === 'MULTIEQUAL') {
        if (outKey && !item.stateMap.has(outKey)) {
          const g = globalValues.get(outKey);
          env.set(outKey, known(g) ? g : TOP);
        }
        continue;
      }
      if (effects.has(op.mnemonic)) {
        if (outKey) env.set(outKey, TOP);
        nodeRecord.retainedEffects.push({ instruction: op.index, opcode: op.mnemonic, ea: op.ea ?? null });
        if (op.mnemonic === 'BRANCHIND') {
          pushUnknown({ kind: 'unresolved-indirect-branch', block: block.id, node: item.nodeId, instruction: op.index, opcode: 'BRANCHIND', status: 'unknown' });
        } else if (op.mnemonic !== 'RETURN') {
          pushUnknown({ kind: 'retained-effect', block: block.id, instruction: op.index, opcode: op.mnemonic, status: 'unknown' });
        }
        continue;
      }
      if (!outKey) continue;
      const val = evaluateOp(op, env);
      env.set(outKey, known(val) ? val : TOP);
    }
    if (exhausted) break;

    const lastOp = block.instructions.at(-1);
    if (lastOp?.mnemonic === 'RETURN' || !block.succs.length) {
      nodeRecord.isExit = true;
      continue;
    }

    const succ = evalSuccessors(block, env);
    const folded = !!succ.decision;
    if (folded) {
      foldedBranches++;
      nodeRecord.foldedBranch = succ.decision;
    } else if (lastOp?.mnemonic === 'CBRANCH') {
      pushUnknown({ kind: 'unknown-condition', block: block.id, node: item.nodeId, instruction: lastOp.index, status: 'unknown' });
    }

    for (const targetBlockId of succ.next) {
      if (!blocks.has(targetBlockId)) {
        pushUnknown({ kind: 'missing-target-block', block: block.id, targetBlock: targetBlockId, status: 'unknown' });
        continue;
      }
      const targetBlock = blocks.get(targetBlockId);
      const predIdx = targetBlock.preds.indexOf(block.id);
      const nextState = new Map();

      // Propagate known incoming values across block boundary:
      // 1) Carry cross-block used bindings whose defining block strictly dominates targetBlock;
      for (const [k, v] of env) {
        if (!known(v) || known(globalValues.get(k)) || !crossBlockUsed.has(k)) continue;
        const loc = locations.get(k);
        if (loc && loc.block !== targetBlockId && dom.get(targetBlockId)?.has(loc.block)) {
          nextState.set(k, v);
        }
      }
      // 2) Bind targetBlock's MULTIEQUAL (Phi) outputs along exact edge predIdx.
      if (predIdx >= 0) {
        for (const op of targetBlock.instructions) {
          if (op.mnemonic !== 'MULTIEQUAL') break;
          const outKey = keyOf(op.output);
          if (!outKey || op.inputsTruncated) continue;
          const incomingNode = op.inputs[predIdx];
          if (!incomingNode || width(incomingNode) !== width(op.output)) {
            nextState.delete(outKey);
            continue;
          }
          const incomingVal = readVal(incomingNode, env);
          if (known(incomingVal)) {
            nextState.set(outKey, incomingVal);
          } else {
            nextState.delete(outKey);
          }
        }
      }

      if (nextState.size > CFF_SPECIALIZER_LIMITS.maxTrackedStateKeys) {
        stateKeyTruncated = true;
        const trimmed = [...nextState.entries()]
          .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
          .slice(0, CFF_SPECIALIZER_LIMITS.maxTrackedStateKeys);
        nextState.clear();
        for (const [k, v] of trimmed) nextState.set(k, v);
        pushUnknown({ kind: 'state-key-truncated', block: targetBlockId, maxTrackedStateKeys: CFF_SPECIALIZER_LIMITS.maxTrackedStateKeys, status: 'unknown' });
      }

      const targetCreated = getOrCreateNode(targetBlockId, nextState, item.nodeId);
      if (!targetCreated) continue;

      const edgeSig = `${item.nodeId}:${targetCreated.id}`;
      if (!edgeSeen.has(edgeSig)) {
        edgeSeen.add(edgeSig);
        const reconnected = !targetCreated.created;
        const loopBack = reconnected && isAncestor(targetCreated.id, item.nodeId);
        const edgeRecord = {
          from: item.nodeId,
          to: targetCreated.id,
          sourceFrom: block.id,
          sourceTo: targetBlockId,
          folded,
          reconnected,
          kind: loopBack ? 'back-edge' : reconnected ? 'merge-edge' : 'tree-edge',
        };
        edges.push(edgeRecord);
        if (loopBack) backEdges.push({ from: item.nodeId, to: targetCreated.id, sourceFrom: block.id, sourceTo: targetBlockId, stateKey: nodes[targetCreated.id].stateKey });
      }

      if (targetCreated.created) {
        worklist.push({ nodeId: targetCreated.id, srcBlockId: targetBlockId, stateMap: nextState });
      }
    }
  }

  if (!graphComplete) pushUnknown({ kind: 'partial-native-graph', status: 'unknown' });
  if (exhausted) pushUnknown({ kind: 'work-budget-exhausted', status: 'unknown' });

  const residualComplete = graphComplete && !exhausted && !nodeLimitHit && !stateKeyTruncated;

  return {
    schema: 'ig5-cff-specialized-model-v1',
    version: CFF_SPECIALIZER_VERSION,
    sourceRef,
    originalGraph: {
      entryBlock: report.entryBlock,
      blocks: report.blocks,
      edges: report.edges,
      total_blocks: report.total_blocks,
    },
    originalGraphDigest: planningDigest(report.blocks),
    providerGraphComplete: graphComplete,
    residualCfg: {
      entryNode: entryCreated ? entryCreated.id : null,
      complete: residualComplete,
      nodes,
      edges,
      backEdges,
      foldedBranches,
      specializedBlockCount: nodes.length,
      sourceBlockCount: report.blocks.length,
      stateKeyTruncated,
    },
    unknownExits,
    budget: {
      steps,
      maxSteps,
      nodes: nodes.length,
      maxNodes,
      exhausted,
      nodeLimitHit,
    },
    retainedEffects: {
      allOriginalBlocksPreserved: true,
      allSideEffectsPreserved: true,
      stateWritesRemoved: 0,
      storesCallsVolatileExceptions: 'retained-with-unknown-semantics',
    },
    rewritten: false,
    idb_modified: false,
    databaseModified: false,
    wholeFunctionRecovered: false,
    cffProved: false,
    nativeTargetExecuted: false,
    businessAccepted: false,
    assistEnabled: false,
  };
}
