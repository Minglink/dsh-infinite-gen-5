// Deterministic, bounded function matching. Scores are evidence, not proof of equivalence.
const synthetic = /^(?:sub_|loc_|nullsub_|j_|FUN_)[0-9a-f_]+$/i;
const overlap = (left = [], right = []) => {
  const a = new Set(left), b = new Set(right);
  if (!a.size && !b.size) return 1;
  let shared = 0;
  for (const item of a) if (b.has(item)) shared++;
  return shared / (a.size + b.size - shared || 1);
};
const histogram = (a = {}, b = {}) => {
  let shared = 0, total = 0;
  for (const key of new Set([...Object.keys(a), ...Object.keys(b)])) {
    shared += Math.min(a[key] || 0, b[key] || 0);
    total += Math.max(a[key] || 0, b[key] || 0);
  }
  return total ? shared / total : 1;
};
const ratio = (a, b) => Math.min(a || 1, b || 1) / Math.max(a || 1, b || 1);
const prepare = (fn) => ({ ...fn, _constants: new Set(fn.constants || []), _strings: new Set(fn.strings || []),
  _topology: new Set(fn.topology || []), _mnemonics: fn.mnemonics || {} });
const preparedOverlap = (a, b) => {
  if (!a.size && !b.size) return 1;
  let shared = 0;
  for (const value of a) if (b.has(value)) shared++;
  return shared / (a.size + b.size - shared || 1);
};
const preparedSimilarity = (left, right) => {
  if (left.semantic_hash && left.semantic_hash === right.semantic_hash) return 1;
  return Math.min(0.999, 0.26 * histogram(left._mnemonics, right._mnemonics)
    + 0.22 * preparedOverlap(left._topology, right._topology)
    + 0.17 * preparedOverlap(left._constants, right._constants)
    + 0.08 * preparedOverlap(left._strings, right._strings)
    + 0.08 * ratio(left.call_degree + 1, right.call_degree + 1)
    + 0.09 * ratio(left.instructions, right.instructions)
    + (!synthetic.test(left.name) && left.name === right.name ? 0.1 : 0));
};

export function functionSimilarity(left, right) {
  if (left.semantic_hash && left.semantic_hash === right.semantic_hash) return 1;
  const named = !synthetic.test(left.name) && left.name === right.name;
  return Math.min(0.999, 0.26 * histogram(left.mnemonics, right.mnemonics)
    + 0.22 * overlap(left.topology, right.topology)
    + 0.17 * overlap(left.constants, right.constants)
    + 0.08 * overlap(left.strings, right.strings)
    + 0.08 * ratio(left.call_degree + 1, right.call_degree + 1)
    + 0.09 * ratio(left.instructions, right.instructions) + (named ? 0.1 : 0));
}

function changedBlocks(left, right) {
  const unmatched = [...(right.blocks || [])];
  const removed = [];
  for (const block of left.blocks || []) {
    const index = unmatched.findIndex((candidate) => candidate.hash === block.hash);
    if (index >= 0) unmatched.splice(index, 1);
    else removed.push(block);
  }
  return { old: removed.map(({ start, end, insns }) => ({ start, end, insns })),
    new: unmatched.map(({ start, end, insns }) => ({ start, end, insns })) };
}

const SECURITY_KEYWORDS = /(memcpy|strcpy|sprintf|strncpy|memmove|bounds|check|valid|verify|auth|crypt|aes|sha|hmac|len|size|overflow|alloc|free|sanitize|parse)/i;

function buildPatchSummary(a, b, matches, changes, usedA, usedB) {
  const securitySignals = [];
  for (const ch of changes.slice(0, 128)) {
    const reasons = [];
    if (SECURITY_KEYWORDS.test(ch.old.name) || SECURITY_KEYWORDS.test(ch.new.name)) reasons.push('security-named-function');
    if ((ch.evidence?.constantsAdded?.length || 0) > 0 || (ch.evidence?.constantsRemoved?.length || 0) > 0) reasons.push('constants-modified');
    if ((ch.changedBlocks?.new?.length || 0) > (ch.changedBlocks?.old?.length || 0)) reasons.push('added-basic-blocks-possible-check');
    if (reasons.length) {
      securitySignals.push({ oldName: ch.old.name, newName: ch.new.name, oldEa: ch.old.ea, newEa: ch.new.ea, score: ch.score, reasons });
    }
  }
  const addedCount = b.length - usedB.size;
  const removedCount = a.length - usedA.size;
  const topLines = changes.slice(0, 10).map(
    (c) => `- \`${c.old.name}\` (${c.old.ea} -> ${c.new.ea}, sim=${c.score}, +blocks=${c.changedBlocks?.new?.length || 0}/-blocks=${c.changedBlocks?.old?.length || 0})`
  );
  const markdown = [
    `### IG5 Patch Diff Summary`,
    `- Functions compared: ${a.length} -> ${b.length}`,
    `- Matched: ${matches.length} (unchanged: ${matches.length - changes.length}, modified: ${changes.length})`,
    `- Added: ${addedCount}, Removed: ${removedCount}`,
    `- Security-relevant candidate changes: ${securitySignals.length}`,
    ...(topLines.length ? ['', '#### Top Modified Functions', ...topLines] : []),
  ].join('\n');
  return {
    added: addedCount,
    removed: removedCount,
    modified: changes.length,
    unchanged: matches.length - changes.length,
    securitySignals: securitySignals.slice(0, 32),
    markdown,
  };
}

function signatureBuckets(fn) {
  const keys = [];
  if (fn.name && !synthetic.test(fn.name)) keys.push('name:' + fn.name);
  const band = Math.floor(Math.log2(Math.max(1, fn.instructions || 1)));
  const topMnem = Object.entries(fn.mnemonics || {}).sort((x, y) => y[1] - x[1]).slice(0, 3).map(([k]) => k).join(',');
  keys.push(`sig:${band}:${Math.min(fn.call_degree || 0, 8)}:${topMnem}`);
  keys.push(`band:${band}:${Math.min(fn.call_degree || 0, 8)}`);
  for (const c of (fn.constants || []).slice(0, 4)) keys.push('c:' + c);
  for (const s of (fn.strings || []).slice(0, 3)) keys.push('s:' + s);
  return keys;
}

export function compareSemantics(left, right, options = {}) {
  const threshold = Number(options.threshold ?? 0.62);
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) throw new Error('threshold must be between 0 and 1');
  const limit = Math.max(1, Math.min(Number(options.limit) || 100, 1000));
  const a = (left.functions || []).map(prepare), b = (right.functions || []).map(prepare);
  if (a.length > 20000 || b.length > 20000) throw new Error('semantic snapshot exceeds 20000 functions');
  const edges = [], usedA = new Set(), usedB = new Set(), exact = [];
  const byHash = new Map();
  for (let j = 0; j < b.length; j++) if (b[j].semantic_hash) {
    const group = byHash.get(b[j].semantic_hash) || []; group.push(j); byHash.set(b[j].semantic_hash, group);
  }
  const leftHashes = new Map();
  for (const fn of a) if (fn.semantic_hash) leftHashes.set(fn.semantic_hash, (leftHashes.get(fn.semantic_hash) || 0) + 1);
  // Match identical groups without a per-row candidate cap. Repeated helpers must
  // remain ambiguous, but cannot silently disappear after the third candidate.
  for (let i = 0; i < a.length; i++) {
    const group = byHash.get(a[i].semantic_hash);
    if (!group?.length) continue;
    const ambiguous = leftHashes.get(a[i].semantic_hash) > 1 || group.length > 1;
    const j = group.shift(); usedA.add(i); usedB.add(j); exact.push({ i, j, score: 1, margin: ambiguous ? 0 : 1 });
  }
  const largeMode = a.length > 2000 || b.length > 2000;
  let rightBuckets = null;
  if (largeMode) {
    rightBuckets = new Map();
    for (let j = 0; j < b.length; j++) {
      if (usedB.has(j)) continue;
      for (const bk of signatureBuckets(b[j])) {
        let arr = rightBuckets.get(bk);
        if (!arr) { arr = []; rightBuckets.set(bk, arr); }
        if (arr.length < 128) arr.push(j);
      }
    }
  }
  let candidatePruned = 0;
  for (let i = 0; i < a.length; i++) {
    if (usedA.has(i)) continue;
    const candidates = [];
    if (largeMode) {
      const pool = new Set();
      for (const bk of signatureBuckets(a[i])) {
        const arr = rightBuckets.get(bk);
        if (arr) for (const j of arr) if (!usedB.has(j)) pool.add(j);
      }
      for (const j of pool) {
        if (ratio(a[i].instructions, b[j].instructions) < 0.2 && a[i].name !== b[j].name) continue;
        const score = preparedSimilarity(a[i], b[j]);
        if (score >= threshold) candidates.push({ i, j, score });
      }
    } else {
      for (let j = 0; j < b.length; j++) {
        if (usedB.has(j)) continue;
        if (ratio(a[i].instructions, b[j].instructions) < 0.2 && a[i].name !== b[j].name) continue;
        const score = preparedSimilarity(a[i], b[j]);
        if (score >= threshold) candidates.push({ i, j, score });
      }
    }
    candidates.sort((x, y) => y.score - x.score || x.j - y.j);
    candidatePruned += Math.max(0, candidates.length - 32);
    for (const edge of candidates.slice(0, 32)) {
      edge.margin = edge.score - (candidates.find((item) => item.j !== edge.j)?.score ?? 0);
      edges.push(edge);
    }
  }
  edges.sort((x, y) => y.score - x.score || y.margin - x.margin || x.i - y.i || x.j - y.j);
  const chosen = [...exact];
  for (const edge of edges) {
    if (usedA.has(edge.i) || usedB.has(edge.j)) continue;
    usedA.add(edge.i); usedB.add(edge.j);
    chosen.push(edge);
  }
  // Backfill rows whose early candidates were consumed by other functions.
  if (!largeMode) {
    for (let i = 0; i < a.length; i++) {
      if (usedA.has(i)) continue;
      let best, second = 0;
      for (let j = 0; j < b.length; j++) {
        if (usedB.has(j) || ratio(a[i].instructions, b[j].instructions) < 0.2 && a[i].name !== b[j].name) continue;
        const score = preparedSimilarity(a[i], b[j]);
        if (score < threshold) continue;
        if (!best || score > best.score) { second = best?.score || 0; best = { i, j, score }; } else second = Math.max(second, score);
      }
      if (best) { best.margin = candidatePruned ? 0 : best.score - second; usedA.add(i); usedB.add(best.j); chosen.push(best); }
    }
  }
  const matches = [];
  for (const edge of chosen) {
    const old = a[edge.i], next = b[edge.j];
    const changed = old.semantic_hash !== next.semantic_hash;
    matches.push({ old: { ea: old.ea, name: old.name }, new: { ea: next.ea, name: next.name },
      score: Number(edge.score.toFixed(4)), ambiguous: edge.margin < 0.05,
      changed, bytesChanged: old.bytes_hash !== next.bytes_hash,
      evidence: { cfg: Number(overlap(old.topology, next.topology).toFixed(4)),
        mnemonics: Number(histogram(old.mnemonics, next.mnemonics).toFixed(4)),
        constantsAdded: (next.constants || []).filter((item) => !(old.constants || []).includes(item)),
        constantsRemoved: (old.constants || []).filter((item) => !(next.constants || []).includes(item)) },
      ...(changed ? { changedBlocks: changedBlocks(old, next) } : {}) });
  }
  const changes = matches.filter((item) => item.changed).sort((x, y) => Number(x.ambiguous) - Number(y.ambiguous) || y.score - x.score);
  const patchSummary = buildPatchSummary(a, b, matches, changes, usedA, usedB);
  return { algorithm: largeMode ? 'signature-bucketed BSim/Ghidriff matching (normalized instructions, CFG, constants, call degree)' : 'normalized instructions, CFG neighborhood labels, constants and call degree',
    summary: { leftCompared: a.length, rightCompared: b.length, matched: matches.length,
      changed: changes.length, unchanged: matches.length - changes.length,
      unmatchedLeft: a.length - usedA.size, unmatchedRight: b.length - usedB.size,
      incomplete: !!left.truncated || !!right.truncated || candidatePruned > 0, candidatePruned, largeBinaryIndexed: largeMode },
    patchSummary,
    changes: changes.slice(0, limit), matches: matches.slice(0, limit),
    unmatchedLeft: a.filter((_, index) => !usedA.has(index)).slice(0, limit).map(({ ea, name }) => ({ ea, name })),
    unmatchedRight: b.filter((_, index) => !usedB.has(index)).slice(0, limit).map(({ ea, name }) => ({ ea, name })),
    note: 'Heuristic matches and changed blocks are patch-analysis candidates; they do not establish a vulnerability or semantic equivalence.' };
}
