import { planningDigest } from './planning_identity.js';
import { requireObservedCodeVersion } from './code_epoch_map.js';

export const VM_IR_SCHEMA = 'ig5-vm-ir-v1';
export const VM_IR_VERSION = '20261121-vm-ir-1';
export const VM_IR_LIMITS = Object.freeze({
  maxRegisters: 256,
  maxRegions: 64,
  maxOverlays: 64,
  maxOverlayBytes: 4 * 1024 * 1024,
  maxFunctions: 64,
  maxBlocksPerFunction: 512,
  maxOpsPerFunction: 8192,
  maxStepBudget: 100000,
});

const ALLOWED_ARCH = new Set(['custom32', 'custom64']);
const ALLOWED_REG_CLASS = new Set(['general', 'stack', 'flags', 'pc']);
const ALLOWED_REGION_KIND = new Set(['ImmutableData', 'PrivateRegFile', 'PrivateStack', 'ExternalMemory']);
const ALLOWED_OPS = new Set([
  'const', 'read_reg', 'write_reg', 'load', 'store',
  'add', 'sub', 'mul', 'and', 'or', 'xor', 'shl', 'lshr', 'ashr',
  'not', 'neg', 'eq', 'ne', 'ult', 'slt', 'zext', 'sext', 'trunc', 'select',
  'branch', 'cond_branch', 'call', 'ret',
]);
const HEX_RE = /^0x[0-9a-fA-F]{1,16}$/;
const fail = (message, code = 'INVALID_VM_IR') => {
  throw Object.assign(new Error(message), { code });
};

function parseHexBigInt(text, label) {
  if (typeof text !== 'string' || !HEX_RE.test(text)) fail(`${label} must be a 0x hex string`);
  return BigInt(text);
}

function maskOf(bits) {
  return (1n << BigInt(bits)) - 1n;
}

function signedOf(val, bits) {
  return BigInt.asIntN(bits, val);
}

/**
 * Validates an architecture-agnostic `ig5-vm-ir-v1` document and computes its
 * canonical SHA-256 digest. Enforces observation-local `observedCodeVersion`
 * provenance on runtime overlays and forbids silent zero-filling of gaps.
 */
export function validateVmIrDocument(doc) {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) fail('VM IR document must be an object');
  if (doc.schema !== VM_IR_SCHEMA || doc.version !== VM_IR_VERSION) {
    fail(`Expected ${VM_IR_SCHEMA} version ${VM_IR_VERSION}`);
  }
  if (!ALLOWED_ARCH.has(doc.arch)) fail('arch must be custom32 or custom64');
  const ptrBits = doc.arch === 'custom64' ? 64 : 32;

  if (!Array.isArray(doc.registerFile) || !doc.registerFile.length || doc.registerFile.length > VM_IR_LIMITS.maxRegisters) {
    fail('registerFile must contain 1..256 registers');
  }
  const regMap = new Map();
  for (const r of doc.registerFile) {
    if (!r || typeof r.name !== 'string' || !/^[a-zA-Z_][a-zA-Z0-9_]{0,31}$/.test(r.name) || regMap.has(r.name)) {
      fail('Invalid or duplicate register name in registerFile');
    }
    if (!Number.isSafeInteger(r.bits) || ![8, 16, 32, 64].includes(r.bits)) {
      fail(`Unsupported register width for ${r.name}`);
    }
    if (!ALLOWED_REG_CLASS.has(r.regClass || 'general')) {
      fail(`Unsupported regClass for ${r.name}`);
    }
    regMap.set(r.name, { name: r.name, bits: r.bits, regClass: r.regClass || 'general' });
  }

  const abi = doc.abiSpec;
  if (!abi || typeof abi !== 'object' || !Array.isArray(abi.intArgRegs) || !Array.isArray(abi.intRetRegs) || !abi.intRetRegs.length) {
    fail('abiSpec requires intArgRegs and non-empty intRetRegs');
  }
  for (const r of [...abi.intArgRegs, ...abi.intRetRegs, ...(abi.stackPointer ? [abi.stackPointer] : [])]) {
    if (!regMap.has(r)) fail(`abiSpec references unknown register "${r}"`);
  }

  const regions = doc.memoryRegions ?? [];
  if (!Array.isArray(regions) || regions.length > VM_IR_LIMITS.maxRegions) fail('Invalid memoryRegions');
  for (const region of regions) {
    if (!region || typeof region.name !== 'string' || !ALLOWED_REGION_KIND.has(region.kind)) {
      fail('Invalid memoryRegion kind or name');
    }
    if (region.baseVa !== undefined && region.baseVa !== null) parseHexBigInt(region.baseVa, 'region.baseVa');
    if (region.baseReg !== undefined && region.baseReg !== null && !regMap.has(region.baseReg)) {
      fail(`memoryRegion references unknown baseReg "${region.baseReg}"`);
    }
    if (!Number.isSafeInteger(region.size) || region.size < 1 || region.size > 64 * 1024 * 1024) {
      fail('memoryRegion size must be 1..64 MiB');
    }
  }

  const overlays = doc.layeredOverlays ?? [];
  if (!Array.isArray(overlays) || overlays.length > VM_IR_LIMITS.maxOverlays) fail('Invalid layeredOverlays');
  let totalOverlayBytes = 0;
  for (const ov of overlays) {
    if (!ov || typeof ov !== 'object') fail('Invalid overlay entry');
    parseHexBigInt(ov.baseVa, 'overlay.baseVa');
    if (typeof ov.hex !== 'string' || ov.hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(ov.hex)) {
      fail('overlay.hex must be valid even-length hex');
    }
    const byteLen = ov.hex.length / 2;
    totalOverlayBytes += byteLen;
    if (totalOverlayBytes > VM_IR_LIMITS.maxOverlayBytes) fail('Total layeredOverlays exceed 4 MiB');
    if (typeof ov.immutable !== 'boolean') fail('overlay.immutable must be boolean');
    if (ov.sourceKind === 'runtime-observation') {
      if (!ov.observedCodeVersion) fail('Runtime overlay must bind observation-local observedCodeVersion');
      requireObservedCodeVersion(ov.observedCodeVersion, ov.observedCodeVersion);
    }
  }

  if (!Array.isArray(doc.functions) || !doc.functions.length || doc.functions.length > VM_IR_LIMITS.maxFunctions) {
    fail('functions must contain 1..64 VM IR functions');
  }
  const fnNames = new Set();
  for (const fn of doc.functions) {
    if (!fn || typeof fn.name !== 'string' || !/^[a-zA-Z_][a-zA-Z0-9_]{0,63}$/.test(fn.name) || fnNames.has(fn.name)) {
      fail('Invalid or duplicate function name');
    }
    fnNames.add(fn.name);
    parseHexBigInt(fn.entryVa, `${fn.name}.entryVa`);
    if (!Array.isArray(fn.blocks) || !fn.blocks.length || fn.blocks.length > VM_IR_LIMITS.maxBlocksPerFunction) {
      fail(`${fn.name} must contain 1..512 blocks`);
    }
    const blockIds = new Set();
    let opCount = 0;
    for (const blk of fn.blocks) {
      if (!blk || !Number.isSafeInteger(blk.id) || blk.id < 0 || blockIds.has(blk.id) || !Array.isArray(blk.ops)) {
        fail(`Invalid block in ${fn.name}`);
      }
      blockIds.add(blk.id);
      if (blk.va !== undefined) parseHexBigInt(blk.va, `${fn.name}.block.va`);
      for (const op of blk.ops) {
        if (++opCount > VM_IR_LIMITS.maxOpsPerFunction) fail(`${fn.name} exceeds 8192 ops`);
        if (!op || !ALLOWED_OPS.has(op.op)) fail(`Unsupported VM IR op "${op?.op}" in ${fn.name}`);
        if (op.bits !== undefined && (!Number.isSafeInteger(op.bits) || ![1, 8, 16, 32, 64].includes(op.bits))) {
          fail(`Unsupported op width ${op.bits} in ${fn.name}`);
        }
        if ((op.op === 'read_reg' || op.op === 'write_reg') && !regMap.has(op.reg)) {
          fail(`Op ${op.op} references unknown register "${op.reg}"`);
        }
      }
    }
    if (!blockIds.has(fn.entryBlock)) fail(`${fn.name} entryBlock ${fn.entryBlock} missing`);
  }
  if (typeof doc.entryFunction !== 'string' || !fnNames.has(doc.entryFunction)) {
    fail('entryFunction must name a function in functions[]');
  }

  return {
    doc,
    ptrBits,
    digest: planningDigest(doc),
    registerCount: regMap.size,
    functionCount: doc.functions.length,
    overlayBytes: totalOverlayBytes,
  };
}

export function buildVmIrDocument(spec) {
  const doc = {
    schema: VM_IR_SCHEMA,
    version: VM_IR_VERSION,
    arch: spec.arch || 'custom64',
    registerFile: spec.registerFile,
    abiSpec: spec.abiSpec,
    memoryRegions: spec.memoryRegions || [],
    layeredOverlays: spec.layeredOverlays || [],
    entryFunction: spec.entryFunction,
    functions: spec.functions,
    unmappedMemoryPolicy: 'fail-closed-no-zero-fill',
    nativeTargetExecuted: false,
    wholeBinaryVerified: false,
    businessAccepted: false,
  };
  const checked = validateVmIrDocument(doc);
  return { ...checked.doc, documentDigest: checked.digest };
}

/**
 * Cleanroom BigInt reference interpreter for `ig5-vm-ir-v1`.
 * Supports multi-function call graphs, byte-addressed memory with strict unmapped-read
 * rejection (never zero-fills unobserved holes), and full output memory slice inspection.
 */
export function interpretVmIr(doc, vector = {}, options = {}) {
  const { ptrBits } = validateVmIrDocument(doc);
  const maxSteps = Math.min(options.maxSteps ?? VM_IR_LIMITS.maxStepBudget, VM_IR_LIMITS.maxStepBudget);
  const fnByName = new Map(doc.functions.map((f) => [f.name, f]));
  const fnByVa = new Map(doc.functions.map((f) => [parseHexBigInt(f.entryVa, 'entryVa'), f]));
  const regBits = new Map(doc.registerFile.map((r) => [r.name, r.bits]));
  const mem = new Map(); // BigInt addr -> byte (0..255)
  const immutableRanges = [];

  for (const ov of doc.layeredOverlays || []) {
    const base = parseHexBigInt(ov.baseVa, 'overlay.baseVa');
    const bytes = Buffer.from(ov.hex, 'hex');
    for (let i = 0; i < bytes.length; i++) mem.set(base + BigInt(i), bytes[i]);
    if (ov.immutable && bytes.length > 0) immutableRanges.push([base, base + BigInt(bytes.length)]);
  }
  for (const initMem of vector.memory || []) {
    const base = parseHexBigInt(initMem.va, 'vector.memory.va');
    const bytes = Buffer.from(initMem.hex, 'hex');
    for (let i = 0; i < bytes.length; i++) mem.set(base + BigInt(i), bytes[i]);
  }

  // Initialize explicit stack space only when stackTop is supplied.
  const regs = new Map();
  for (const r of doc.registerFile) regs.set(r.name, 0n);
  if (vector.stackTop !== undefined && vector.stackTop !== null && doc.abiSpec.stackPointer) {
    const spTop = parseHexBigInt(vector.stackTop, 'vector.stackTop');
    const stackSize = vector.stackBytes ?? 0x4000;
    const spBase = spTop - BigInt(stackSize);
    for (let i = 0; i < stackSize; i++) {
      if (!mem.has(spBase + BigInt(i))) mem.set(spBase + BigInt(i), 0);
    }
    regs.set(doc.abiSpec.stackPointer, spTop & maskOf(regBits.get(doc.abiSpec.stackPointer)));
  }

  const args = vector.args || [];
  for (let i = 0; i < args.length && i < doc.abiSpec.intArgRegs.length; i++) {
    const rName = doc.abiSpec.intArgRegs[i];
    const v = typeof args[i] === 'bigint' ? args[i] : parseHexBigInt(String(args[i]), `vector.args[${i}]`);
    regs.set(rName, v & maskOf(regBits.get(rName)));
  }

  let steps = 0;
  let callsExecuted = 0;
  const writtenAddrs = new Set();

  function readMem(addr, widthBits) {
    const nBytes = widthBits / 8;
    if (!Number.isInteger(nBytes) || nBytes < 1 || nBytes > 8) fail(`Unsupported load width ${widthBits}`, 'VM_IR_EXEC_ERROR');
    let out = 0n;
    for (let i = 0; i < nBytes; i++) {
      const a = (addr + BigInt(i)) & maskOf(ptrBits);
      if (!mem.has(a)) fail(`Unmapped memory read at 0x${a.toString(16)}`, 'VM_IR_UNMAPPED_READ');
      out |= BigInt(mem.get(a)) << BigInt(i * 8);
    }
    return out;
  }

  function writeMem(addr, widthBits, value) {
    const nBytes = widthBits / 8;
    if (!Number.isInteger(nBytes) || nBytes < 1 || nBytes > 8) fail(`Unsupported store width ${widthBits}`, 'VM_IR_EXEC_ERROR');
    for (let i = 0; i < nBytes; i++) {
      const a = (addr + BigInt(i)) & maskOf(ptrBits);
      for (const [lo, hi] of immutableRanges) {
        if (a >= lo && a < hi) fail(`Write to immutable memory at 0x${a.toString(16)}`, 'VM_IR_IMMUTABLE_WRITE');
      }
      mem.set(a, Number((value >> BigInt(i * 8)) & 0xffn));
      writtenAddrs.add(a);
    }
  }

  function runFunction(fn, depth) {
    if (depth > 32) fail('VM IR call depth exceeded 32', 'VM_IR_EXEC_LIMIT');
    const blockById = new Map(fn.blocks.map((b) => [b.id, b]));
    let curBlockId = fn.entryBlock;
    const temps = new Map();

    const getVal = (ref) => {
      if (typeof ref === 'string' && HEX_RE.test(ref)) return BigInt(ref);
      if (!temps.has(ref)) fail(`Undefined SSA/temp value "${ref}" in ${fn.name}`, 'VM_IR_EXEC_ERROR');
      return temps.get(ref);
    };

    while (true) {
      const block = blockById.get(curBlockId);
      if (!block) fail(`Missing target block ${curBlockId} in ${fn.name}`, 'VM_IR_EXEC_ERROR');
      let jumped = false;
      for (const op of block.ops) {
        if (++steps > maxSteps) fail(`VM IR interpreter exceeded ${maxSteps} step budget`, 'VM_IR_EXEC_LIMIT');
        const bits = op.bits ?? ptrBits;
        const mask = maskOf(bits);
        switch (op.op) {
          case 'const':
            temps.set(op.dst, parseHexBigInt(op.value, 'const.value') & mask);
            break;
          case 'read_reg':
            temps.set(op.dst, (regs.get(op.reg) ?? 0n) & maskOf(regBits.get(op.reg)));
            break;
          case 'write_reg':
            regs.set(op.reg, getVal(op.src) & maskOf(regBits.get(op.reg)));
            break;
          case 'load':
            temps.set(op.dst, readMem(getVal(op.addr), bits) & mask);
            break;
          case 'store':
            writeMem(getVal(op.addr), bits, getVal(op.value) & mask);
            break;
          case 'add': temps.set(op.dst, (getVal(op.lhs) + getVal(op.rhs)) & mask); break;
          case 'sub': temps.set(op.dst, (getVal(op.lhs) - getVal(op.rhs)) & mask); break;
          case 'mul': temps.set(op.dst, (getVal(op.lhs) * getVal(op.rhs)) & mask); break;
          case 'and': temps.set(op.dst, (getVal(op.lhs) & getVal(op.rhs)) & mask); break;
          case 'or': temps.set(op.dst, (getVal(op.lhs) | getVal(op.rhs)) & mask); break;
          case 'xor': temps.set(op.dst, (getVal(op.lhs) ^ getVal(op.rhs)) & mask); break;
          case 'shl': {
            const s = getVal(op.rhs);
            temps.set(op.dst, s >= BigInt(bits) ? 0n : (getVal(op.lhs) << s) & mask);
            break;
          }
          case 'lshr': {
            const s = getVal(op.rhs);
            temps.set(op.dst, s >= BigInt(bits) ? 0n : (getVal(op.lhs) >> s) & mask);
            break;
          }
          case 'ashr': {
            const s = getVal(op.rhs);
            const lhsS = signedOf(getVal(op.lhs), bits);
            temps.set(op.dst, (s >= BigInt(bits) ? (lhsS < 0n ? mask : 0n) : (lhsS >> s)) & mask);
            break;
          }
          case 'not': temps.set(op.dst, (~getVal(op.src)) & mask); break;
          case 'neg': temps.set(op.dst, (-getVal(op.src)) & mask); break;
          case 'eq': temps.set(op.dst, getVal(op.lhs) === getVal(op.rhs) ? 1n : 0n); break;
          case 'ne': temps.set(op.dst, getVal(op.lhs) !== getVal(op.rhs) ? 1n : 0n); break;
          case 'ult': temps.set(op.dst, getVal(op.lhs) < getVal(op.rhs) ? 1n : 0n); break;
          case 'slt': {
            const inBits = op.inBits ?? bits;
            temps.set(op.dst, signedOf(getVal(op.lhs), inBits) < signedOf(getVal(op.rhs), inBits) ? 1n : 0n);
            break;
          }
          case 'zext': temps.set(op.dst, getVal(op.src) & mask); break;
          case 'sext': {
            const inBits = op.inBits ?? 32;
            temps.set(op.dst, signedOf(getVal(op.src) & maskOf(inBits), inBits) & mask);
            break;
          }
          case 'trunc': temps.set(op.dst, getVal(op.src) & mask); break;
          case 'select': temps.set(op.dst, (getVal(op.cond) !== 0n ? getVal(op.thenVal) : getVal(op.elseVal)) & mask); break;
          case 'branch':
            curBlockId = op.target;
            jumped = true;
            break;
          case 'cond_branch':
            curBlockId = getVal(op.cond) !== 0n ? op.trueTarget : op.falseTarget;
            jumped = true;
            break;
          case 'call': {
            const callee = typeof op.target === 'string' && fnByName.has(op.target)
              ? fnByName.get(op.target)
              : fnByVa.get(typeof op.target === 'string' && HEX_RE.test(op.target) ? BigInt(op.target) : getVal(op.target));
            if (!callee) fail(`Unresolved VM IR callee "${op.target}"`, 'VM_IR_EXEC_ERROR');
            if (Array.isArray(op.args)) {
              for (let i = 0; i < op.args.length && i < doc.abiSpec.intArgRegs.length; i++) {
                const rName = doc.abiSpec.intArgRegs[i];
                regs.set(rName, getVal(op.args[i]) & maskOf(regBits.get(rName)));
              }
            }
            callsExecuted++;
            const retVal = runFunction(callee, depth + 1);
            if (op.dst !== undefined) temps.set(op.dst, retVal & mask);
            break;
          }
          case 'ret': {
            const retReg = doc.abiSpec.intRetRegs[0];
            const val = op.src !== undefined ? (getVal(op.src) & maskOf(regBits.get(retReg))) : (regs.get(retReg) ?? 0n);
            regs.set(retReg, val);
            return val;
          }
          default:
            fail(`Unhandled op ${op.op}`, 'VM_IR_EXEC_ERROR');
        }
        if (jumped) break;
      }
      if (!jumped) fail(`Block ${curBlockId} in ${fn.name} fell off without terminator`, 'VM_IR_EXEC_ERROR');
    }
  }

  const returnVal = runFunction(fnByName.get(doc.entryFunction), 0);
  const memoryOutputs = [];
  for (const slice of vector.outputSlices || []) {
    const base = parseHexBigInt(slice.va, 'outputSlice.va');
    const size = slice.bytes;
    if (!Number.isSafeInteger(size) || size < 1 || size > 65536) fail('outputSlice.bytes must be 1..65536');
    const out = Buffer.alloc(size);
    for (let i = 0; i < size; i++) {
      const a = (base + BigInt(i)) & maskOf(ptrBits);
      if (!mem.has(a)) fail(`Unmapped output memory read at 0x${a.toString(16)}`, 'VM_IR_UNMAPPED_READ');
      out[i] = mem.get(a);
    }
    memoryOutputs.push({ va: slice.va, bytes: size, hex: out.toString('hex') });
  }

  return {
    returnRegister: doc.abiSpec.intRetRegs[0],
    returnValue: '0x' + returnVal.toString(16),
    memoryOutputs,
    steps,
    callsExecuted,
    writtenByteCount: writtenAddrs.size,
  };
}
