import { BV_VERSION, truePremise, validateBVContract, validateBitvectorAST } from '../bitvector_contract.js';
import { evaluateBitvector } from '../bitvector_replay.js';
import { runBitvectorSolver } from '../bitvector_solver.js';
import { planningDigest } from '../planning_identity.js';

export const MBA_RULE_GATE_VERSION = '20261121-mba-rule-gate-1';
export const MBA_SAMPLE_ROUNDS = 32;

const MASK64 = (1n << 64n) - 1n;
const DEFAULT_GPR_NAMES = Object.freeze(['rcx', 'rdx', 'r8', 'r9', 'r10', 'r11']);
const fail = (message, code = 'INVALID_MBA_RULE') => {
  throw Object.assign(new Error(message), { code });
};

function splitmix64(state) {
  const next = (state + 0x9e3779b97f4a7c15n) & MASK64;
  let z = next;
  z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK64;
  z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK64;
  return { state: next, value: (z ^ (z >> 31n)) & MASK64 };
}

function boundaryVector(bits, index) {
  const width = BigInt(bits);
  const mask = (1n << width) - 1n;
  const half = bits > 1 ? 1n << (width - 1n) : 1n;
  const table = [
    0n,
    1n & mask,
    2n & mask,
    3n & mask,
    (half - 1n) & mask,
    half & mask,
    (mask > 0n ? mask - 1n : 0n) & mask,
    mask,
  ];
  return table[index % table.length];
}

function normalizeVariables(rawVariables) {
  if (!Array.isArray(rawVariables) || !rawVariables.length || rawVariables.length > 6) {
    fail('Rule must declare 1..6 typed bitvector variables');
  }
  return rawVariables.map((item, idx) => {
    if (!item || typeof item !== 'object') fail('Invalid rule variable entry');
    const name = item.name;
    const match = /^ssa_([0-9]+)$/.exec(String(name || ''));
    if (!match) fail('Rule variable name must match ssa_<index>');
    const sourceNode = item.sourceNode ?? Number(match[1]);
    const sourceName = item.sourceName ?? DEFAULT_GPR_NAMES[idx % DEFAULT_GPR_NAMES.length];
    return { name, bits: item.bits, sourceNode, sourceName };
  });
}

/**
 * Normalize and strictly validate an MBA rule into an `ig5-bitvector-contract-v1`
 * plus its candidate `after` AST.
 */
export function buildMbaRuleContract(rule) {
  if (!rule || typeof rule !== 'object' || typeof rule.name !== 'string' || !rule.name.length || rule.name.length > 64) {
    fail('MBA rule requires a valid name (1..64 chars)');
  }
  if (!Number.isSafeInteger(rule.bits) || rule.bits < 1 || rule.bits > 64) {
    fail('MBA rule bits must be an integer in 1..64');
  }
  const variables = normalizeVariables(rule.variables);
  const premise = rule.premise ?? truePremise();
  const originalChecked = validateBitvectorAST(rule.before, variables);
  const candidateChecked = validateBitvectorAST(rule.after, variables);
  const premiseChecked = validateBitvectorAST(premise, variables);
  if (originalChecked.bits !== rule.bits || candidateChecked.bits !== rule.bits) {
    fail('MBA rule before/after root width must match rule.bits');
  }
  const contract = validateBVContract({
    schema: 'ig5-bitvector-contract-v1',
    version: BV_VERSION,
    variables,
    original: originalChecked.ast,
    originalDigest: originalChecked.digest,
    premise: premiseChecked.ast,
    premiseDigest: premiseChecked.digest,
  });
  return {
    name: rule.name,
    bits: rule.bits,
    contract,
    candidate: candidateChecked.ast,
    candidateDigest: candidateChecked.digest,
  };
}

/**
 * Stage 1: Deterministic 32-vector fast screen (8 boundary + 24 SplitMix64).
 * Never admits a rule on its own (`admitted` is always `false`).
 */
export function sampleScreenMbaRule(rule) {
  const built = buildMbaRuleContract(rule);
  const { contract, candidate } = built;
  let prng = 0x517cc1b727220a95n;
  let satisfiedRounds = 0;

  for (let round = 0; round < MBA_SAMPLE_ROUNDS; round++) {
    const assignment = {};
    const hexAssignment = {};
    for (let i = 0; i < contract.variables.length; i++) {
      const v = contract.variables[i];
      const mask = (1n << BigInt(v.bits)) - 1n;
      let raw;
      if (round < 8) {
        raw = boundaryVector(v.bits, round + i);
      } else {
        const step = splitmix64(prng);
        prng = step.state;
        raw = step.value & mask;
      }
      assignment[v.name] = raw;
      hexAssignment[v.name] = '0x' + raw.toString(16);
    }
    const premiseVal = evaluateBitvector(contract.premise, contract.variables, assignment);
    if (premiseVal !== 1n) continue;
    satisfiedRounds++;
    const beforeVal = evaluateBitvector(contract.original, contract.variables, assignment);
    const afterVal = evaluateBitvector(candidate, contract.variables, assignment);
    if (beforeVal !== afterVal) {
      return {
        schema: 'ig5-mba-rule-gate-v1',
        version: MBA_RULE_GATE_VERSION,
        ruleName: built.name,
        bits: built.bits,
        originalDigest: contract.originalDigest,
        candidateDigest: built.candidateDigest,
        stage: 'sampled-32',
        status: 'rejected',
        admitted: false,
        smtVerified: false,
        universalProofInBitwidth: false,
        vectorsChecked: round + 1,
        satisfiedRounds,
        counterexample: {
          round,
          assignment: hexAssignment,
          before: '0x' + beforeVal.toString(16),
          after: '0x' + afterVal.toString(16),
        },
        nativeTargetExecuted: false,
        databaseModified: false,
        wholeBinaryVerified: false,
        businessAccepted: false,
      };
    }
  }

  return {
    schema: 'ig5-mba-rule-gate-v1',
    version: MBA_RULE_GATE_VERSION,
    ruleName: built.name,
    bits: built.bits,
    originalDigest: contract.originalDigest,
    candidateDigest: built.candidateDigest,
    stage: 'sampled-32',
    status: satisfiedRounds > 0 ? 'screened-only' : 'premise-unhit-in-sample',
    admitted: false,
    smtVerified: false,
    universalProofInBitwidth: false,
    vectorsChecked: MBA_SAMPLE_ROUNDS,
    satisfiedRounds,
    counterexample: null,
    nativeTargetExecuted: false,
    databaseModified: false,
    wholeBinaryVerified: false,
    businessAccepted: false,
  };
}

/**
 * Two-stage offline MBA rule admission gate:
 *   Stage 1: 32-vector fast screen (`sampled-32`)
 *   Stage 2: Existing pinned Z3 SMT UNSAT check + independent BigInt replay (`smt-verified`)
 */
export async function admitMbaRule(jobs, dataJobs, rule, signal) {
  const built = buildMbaRuleContract(rule);
  const screen = sampleScreenMbaRule(rule);
  if (screen.status === 'rejected') {
    return {
      ...screen,
      solverDispatched: false,
      reason: 'rejected-by-32-vector-screen',
    };
  }
  const solved = await runBitvectorSolver(jobs, dataJobs, built.contract, built.candidate, signal);
  const passed = solved.replay.status === 'pass'
    && solved.replay.equivalentInIR === true
    && solved.assessment.premiseStatus === 'sat'
    && solved.assessment.differenceStatus === 'unsat';
  const rejected = solved.replay.status === 'fail' && solved.replay.counterexampleValid === true;
  return {
    schema: 'ig5-mba-rule-gate-v1',
    version: MBA_RULE_GATE_VERSION,
    ruleName: built.name,
    bits: built.bits,
    originalDigest: built.contract.originalDigest,
    candidateDigest: built.candidateDigest,
    stage: 'smt-verified',
    status: passed ? 'admitted' : rejected ? 'rejected' : solved.replay.status,
    admitted: passed,
    smtVerified: passed,
    universalProofInBitwidth: passed,
    solverDispatched: true,
    vectorsChecked: screen.vectorsChecked,
    satisfiedRounds: screen.satisfiedRounds,
    solverVersion: solved.assessment.solverVersion,
    solverManifestPin: solved.assessment.solverManifestPin,
    verifierRulesDigest: solved.verifier.rulesDigest,
    replayStatus: solved.replay.status,
    reason: solved.replay.reason,
    counterexample: solved.replay.counterexample,
    cleanup: solved.cleanup,
    receiptDigest: planningDigest({
      ruleName: built.name,
      bits: built.bits,
      originalDigest: built.contract.originalDigest,
      candidateDigest: built.candidateDigest,
      premiseStatus: solved.assessment.premiseStatus,
      differenceStatus: solved.assessment.differenceStatus,
      replayStatus: solved.replay.status,
    }),
    nativeTargetExecuted: false,
    databaseModified: false,
    wholeBinaryVerified: false,
    businessAccepted: false,
  };
}

/**
 * Helper for building standard binary-input MBA rule definitions across widths.
 */
export function buildBuiltinMbaRuleCatalog(bits = 64) {
  const mask = (1n << BigInt(bits)) - 1n;
  const two = bits >= 2 ? '0x2' : null;
  const xVar = { id: 0, op: 'var', bits, args: [], name: 'ssa_0' };
  const yVar = { id: 1, op: 'var', bits, args: [], name: 'ssa_1' };
  const xyVars = [{ name: 'ssa_0', bits }, { name: 'ssa_1', bits }];
  const xOnlyVars = [{ name: 'ssa_0', bits }];

  const rules = [
    {
      name: 'mba-or-and-sum',
      bits,
      variables: xyVars,
      before: {
        nodes: [xVar, yVar, { id: 2, op: 'or', bits, args: [0, 1] }, { id: 3, op: 'and', bits, args: [0, 1] }, { id: 4, op: 'add', bits, args: [2, 3] }],
        root: 4,
      },
      after: { nodes: [xVar, yVar, { id: 2, op: 'add', bits, args: [0, 1] }], root: 2 },
    },
    {
      name: 'mba-or-minus-and',
      bits,
      variables: xyVars,
      before: {
        nodes: [xVar, yVar, { id: 2, op: 'or', bits, args: [0, 1] }, { id: 3, op: 'and', bits, args: [0, 1] }, { id: 4, op: 'sub', bits, args: [2, 3] }],
        root: 4,
      },
      after: { nodes: [xVar, yVar, { id: 2, op: 'xor', bits, args: [0, 1] }], root: 2 },
    },
    {
      name: 'mba-xor-plus-and',
      bits,
      variables: xyVars,
      before: {
        nodes: [xVar, yVar, { id: 2, op: 'xor', bits, args: [0, 1] }, { id: 3, op: 'and', bits, args: [0, 1] }, { id: 4, op: 'add', bits, args: [2, 3] }],
        root: 4,
      },
      after: { nodes: [xVar, yVar, { id: 2, op: 'or', bits, args: [0, 1] }], root: 2 },
    },
    {
      name: 'mba-sum-minus-or',
      bits,
      variables: xyVars,
      before: {
        nodes: [xVar, yVar, { id: 2, op: 'add', bits, args: [0, 1] }, { id: 3, op: 'or', bits, args: [0, 1] }, { id: 4, op: 'sub', bits, args: [2, 3] }],
        root: 4,
      },
      after: { nodes: [xVar, yVar, { id: 2, op: 'and', bits, args: [0, 1] }], root: 2 },
    },
    {
      name: 'mba-or-minus-xor',
      bits,
      variables: xyVars,
      before: {
        nodes: [xVar, yVar, { id: 2, op: 'or', bits, args: [0, 1] }, { id: 3, op: 'xor', bits, args: [0, 1] }, { id: 4, op: 'sub', bits, args: [2, 3] }],
        root: 4,
      },
      after: { nodes: [xVar, yVar, { id: 2, op: 'and', bits, args: [0, 1] }], root: 2 },
    },
    {
      name: 'mba-de-morgan-and',
      bits,
      variables: xyVars,
      before: {
        nodes: [
          xVar, yVar,
          { id: 2, op: 'not', bits, args: [0] },
          { id: 3, op: 'not', bits, args: [1] },
          { id: 4, op: 'or', bits, args: [2, 3] },
          { id: 5, op: 'not', bits, args: [4] },
        ],
        root: 5,
      },
      after: { nodes: [xVar, yVar, { id: 2, op: 'and', bits, args: [0, 1] }], root: 2 },
    },
    {
      name: 'mba-de-morgan-or',
      bits,
      variables: xyVars,
      before: {
        nodes: [
          xVar, yVar,
          { id: 2, op: 'not', bits, args: [0] },
          { id: 3, op: 'not', bits, args: [1] },
          { id: 4, op: 'and', bits, args: [2, 3] },
          { id: 5, op: 'not', bits, args: [4] },
        ],
        root: 5,
      },
      after: { nodes: [xVar, yVar, { id: 2, op: 'or', bits, args: [0, 1] }], root: 2 },
    },
    {
      name: 'mba-not-plus-one',
      bits,
      variables: xOnlyVars,
      before: {
        nodes: [xVar, { id: 1, op: 'not', bits, args: [0] }, { id: 2, op: 'const', bits, args: [], value: '0x1' }, { id: 3, op: 'add', bits, args: [1, 2] }],
        root: 3,
      },
      after: { nodes: [xVar, { id: 1, op: 'neg', bits, args: [0] }], root: 1 },
    },
    {
      name: 'mba-neg-minus-one',
      bits,
      variables: xOnlyVars,
      before: {
        nodes: [xVar, { id: 1, op: 'neg', bits, args: [0] }, { id: 2, op: 'const', bits, args: [], value: '0x1' }, { id: 3, op: 'sub', bits, args: [1, 2] }],
        root: 3,
      },
      after: { nodes: [xVar, { id: 1, op: 'not', bits, args: [0] }], root: 1 },
    },
    {
      name: 'mba-disjoint-sum-shl',
      bits,
      variables: xyVars,
      before: {
        nodes: [
          xVar, yVar,
          { id: 2, op: 'xor', bits, args: [0, 1] },
          { id: 3, op: 'and', bits, args: [0, 1] },
          { id: 4, op: 'const', bits, args: [], value: '0x1' },
          { id: 5, op: 'shl', bits, args: [3, 4] },
          { id: 6, op: 'add', bits, args: [2, 5] },
        ],
        root: 6,
      },
      after: { nodes: [xVar, yVar, { id: 2, op: 'add', bits, args: [0, 1] }], root: 2 },
    },
    {
      name: 'mba-sum-minus-double-and-shl',
      bits,
      variables: xyVars,
      before: {
        nodes: [
          xVar, yVar,
          { id: 2, op: 'add', bits, args: [0, 1] },
          { id: 3, op: 'and', bits, args: [0, 1] },
          { id: 4, op: 'const', bits, args: [], value: '0x1' },
          { id: 5, op: 'shl', bits, args: [3, 4] },
          { id: 6, op: 'sub', bits, args: [2, 5] },
        ],
        root: 6,
      },
      after: { nodes: [xVar, yVar, { id: 2, op: 'xor', bits, args: [0, 1] }], root: 2 },
    },
    {
      name: 'mba-double-or-minus-xor-shl',
      bits,
      variables: xyVars,
      before: {
        nodes: [
          xVar, yVar,
          { id: 2, op: 'or', bits, args: [0, 1] },
          { id: 3, op: 'const', bits, args: [], value: '0x1' },
          { id: 4, op: 'shl', bits, args: [2, 3] },
          { id: 5, op: 'xor', bits, args: [0, 1] },
          { id: 6, op: 'sub', bits, args: [4, 5] },
        ],
        root: 6,
      },
      after: { nodes: [xVar, yVar, { id: 2, op: 'add', bits, args: [0, 1] }], root: 2 },
    },
  ];

  if (two) {
    rules.push(
      {
        name: 'mba-sum-minus-double-and',
        bits,
        variables: xyVars,
        before: {
          nodes: [
            xVar, yVar,
            { id: 2, op: 'add', bits, args: [0, 1] },
            { id: 3, op: 'and', bits, args: [0, 1] },
            { id: 4, op: 'const', bits, args: [], value: two },
            { id: 5, op: 'mul', bits, args: [4, 3] },
            { id: 6, op: 'sub', bits, args: [2, 5] },
          ],
          root: 6,
        },
        after: { nodes: [xVar, yVar, { id: 2, op: 'xor', bits, args: [0, 1] }], root: 2 },
      },
      {
        name: 'mba-double-or-minus-xor',
        bits,
        variables: xyVars,
        before: {
          nodes: [
            xVar, yVar,
            { id: 2, op: 'or', bits, args: [0, 1] },
            { id: 3, op: 'const', bits, args: [], value: two },
            { id: 4, op: 'mul', bits, args: [3, 2] },
            { id: 5, op: 'xor', bits, args: [0, 1] },
            { id: 6, op: 'sub', bits, args: [4, 5] },
          ],
          root: 6,
        },
        after: { nodes: [xVar, yVar, { id: 2, op: 'add', bits, args: [0, 1] }], root: 2 },
      },
    );
  }
  void mask;
  return rules;
}
