import assert from 'node:assert/strict';
import test from 'node:test';
import { interpretVmIr } from '../source/vm_ir_builder.js';
import {
  liftSlicedHandlersToVmIr,
  parseFastTraceBuffer,
  sliceVmHandlersFromFrames,
} from '../source/vm_trace_lifter.js';

function encodeFastTrace(frames, { bits = 64, mainBase = 0x140000000n, mainSize = 0x20000n } = {}) {
  const buf = Buffer.alloc(32 + frames.length * 48);
  buf.write('IG5TRC01', 0, 'ascii');
  buf.writeUInt32LE(1, 8);
  buf.writeUInt32LE(bits, 12);
  buf.writeBigUInt64LE(mainBase, 16);
  buf.writeBigUInt64LE(mainSize, 24);
  frames.forEach((f, i) => {
    const off = 32 + i * 48;
    buf.writeBigUInt64LE(f.rip, off);
    buf.writeBigUInt64LE(f.rsp, off + 8);
    buf.writeBigUInt64LE(f.rax, off + 16);
    buf.writeBigUInt64LE(f.rcx ?? 0n, off + 24);
    buf.writeBigUInt64LE(f.rdx ?? 0n, off + 32);
    buf.writeBigUInt64LE(f.rflags ?? 0x246n, off + 40);
  });
  return buf;
}

test('fast-trace binary -> VM dispatcher slicing -> automatic ig5-vm-ir-v1 lifting & execution', () => {
  const DISP = 0x140005000n;
  const H_ADD7 = 0x140005100n;
  const H_XOR55 = 0x140005200n;
  // Simulate a VM executing: acc = (((acc + 7) ^ 0x55) + 7) ^ 0x55
  // Two distinct executions of each handler allow exact disambiguation of add_imm vs xor_imm!
  const frames = [
    { rip: DISP, rsp: 0x700000n, rax: 0x10n },
    { rip: H_ADD7, rsp: 0x700000n, rax: 0x10n },
    { rip: H_ADD7 + 4n, rsp: 0x700000n, rax: 0x17n },
    { rip: DISP, rsp: 0x700000n, rax: 0x17n },
    { rip: H_XOR55, rsp: 0x700000n, rax: 0x17n },
    { rip: H_XOR55 + 4n, rsp: 0x700000n, rax: 0x42n },
    { rip: DISP, rsp: 0x700000n, rax: 0x42n },
    { rip: H_ADD7, rsp: 0x700000n, rax: 0x42n },
    { rip: H_ADD7 + 4n, rsp: 0x700000n, rax: 0x49n },
    { rip: DISP, rsp: 0x700000n, rax: 0x49n },
    { rip: H_XOR55, rsp: 0x700000n, rax: 0x49n },
    { rip: H_XOR55 + 4n, rsp: 0x700000n, rax: 0x1cn },
    { rip: DISP, rsp: 0x700000n, rax: 0x1cn },
  ];
  const parsed = parseFastTraceBuffer(encodeFastTrace(frames));
  assert.equal(parsed.totalFrames, frames.length);

  const sliced = sliceVmHandlersFromFrames(parsed.frames);
  assert.equal(sliced.dispatcherRip, '0x140005000');
  assert.equal(sliced.slices.length, 4);

  const lifted = liftSlicedHandlersToVmIr(sliced, { bits: 64 });
  assert.equal(lifted.ok, true);
  assert.equal(lifted.liftedHandlerOps, 4);
  assert.equal(lifted.opaqueHandlerSlices, 0);
  assert.equal(lifted.partial, false);

  // Execute the automatically lifted ig5-vm-ir-v1 function on a completely unseen input (0x20)!
  const exec = interpretVmIr(lifted.vmIrDocument, { args: ['0x20'] });
  const expected = ((((0x20n + 7n) ^ 0x55n) + 7n) ^ 0x55n);
  assert.equal(exec.returnValue, '0x' + expected.toString(16));
});
