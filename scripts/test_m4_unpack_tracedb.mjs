import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { defineAdvancedTools } from '../advanced_tools.js';
import { defineIntegrationTools } from '../integration_tools.js';
import { AnalysisArtifacts } from '../source/analysis_artifacts.js';
import { exportRecordedTraceToTracedbV6 } from '../source/recorded_tracedb_export.js';
import { XDEC_MANIFEST_SCHEMA, XdecJobs } from '../source/native_xdec_bridge.js';

const pluginRoot = path.resolve(import.meta.dirname, '..');
const sha = (buf) => createHash('sha256').update(buf).digest('hex');

function buildAArch64SelfDecryptingElf({ withBssZeroFill = false } = {}) {
  // Valid ELF64 AArch64 with:
  //   PT_LOAD 0 (RX) at 0x10000 (size 0x1000): ARM64 routine writing 0x1122334455667788 to [0x20000] and returning 0x42
  //   PT_LOAD 1 (RW) at 0x20000 (filesz 0x1000, memsz 0x1000 or 0x2000 if withBssZeroFill)
  const buf = Buffer.alloc(0x3000, 0);
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  buf.writeUInt16LE(2, 16); // ET_EXEC
  buf.writeUInt16LE(183, 18); // EM_AARCH64
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(0x10000n, 24); // e_entry
  buf.writeBigUInt64LE(64n, 32); // e_phoff
  buf.writeUInt16LE(64, 52);
  buf.writeUInt16LE(56, 54);
  buf.writeUInt16LE(2, 56); // 2 PT_LOAD segments

  // PT_LOAD 0: RX text at VA 0x10000, file offset 0x1000
  let ph = 64;
  buf.writeUInt32LE(1, ph);
  buf.writeUInt32LE(5, ph + 4); // PF_R | PF_X
  buf.writeBigUInt64LE(0x1000n, ph + 8);
  buf.writeBigUInt64LE(0x10000n, ph + 16);
  buf.writeBigUInt64LE(0x10000n, ph + 24);
  buf.writeBigUInt64LE(0x1000n, ph + 32);
  buf.writeBigUInt64LE(0x1000n, ph + 40);
  buf.writeBigUInt64LE(0x1000n, ph + 48);

  // PT_LOAD 1: RW data at VA 0x20000, file offset 0x2000
  ph += 56;
  buf.writeUInt32LE(1, ph);
  buf.writeUInt32LE(6, ph + 4); // PF_R | PF_W
  buf.writeBigUInt64LE(0x2000n, ph + 8);
  buf.writeBigUInt64LE(0x20000n, ph + 16);
  buf.writeBigUInt64LE(0x20000n, ph + 24);
  buf.writeBigUInt64LE(0x1000n, ph + 32);
  buf.writeBigUInt64LE(withBssZeroFill ? 0x2000n : 0x1000n, ph + 40);
  buf.writeBigUInt64LE(0x1000n, ph + 48);

  // ARM64 machine code at file offset 0x1000 (VA 0x10000):
  //   movz x1, #0x2, lsl #16      -> 0xd2a00041   (x1 = 0x20000)
  //   movz x2, #0x7788            -> 0xd28ef102
  //   movk x2, #0x5566, lsl #16   -> 0xf2aaacc2
  //   movk x2, #0x3344, lsl #32   -> 0xf2c66882
  //   movk x2, #0x1122, lsl #48   -> 0xf2e22442   (x2 = 0x1122334455667788)
  //   str  x2, [x1]               -> 0xf9000022
  //   movz x0, #0x42              -> 0xd2800840   (return 0x42)
  //   ret                         -> 0xd65f03c0
  const insns = [
    0xd2a00041,
    0xd28ef102,
    0xf2aaacc2,
    0xf2c66882,
    0xf2e22442,
    0xf9000022,
    0xd2800840,
    0xd65f03c0,
  ];
  insns.forEach((word, i) => buf.writeUInt32LE(word >>> 0, 0x1000 + i * 4));
  // Pre-fill initial encrypted placeholder bytes at 0x20000
  buf.fill(0xaa, 0x2000, 0x2008);
  return buf;
}

test('M4-4b (L3 real Unicorn ARM64): ig5_emulate mode=bootstrap_unpack extracts dirty overlay and enforces zeroFilledBytes gate', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-m4-unpack-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const cleanElf = path.join(dir, 'decrypt_arm64.elf');
  const bssElf = path.join(dir, 'decrypt_arm64_bss.elf');
  fs.writeFileSync(cleanElf, buildAArch64SelfDecryptingElf({ withBssZeroFill: false }));
  fs.writeFileSync(bssElf, buildAArch64SelfDecryptingElf({ withBssZeroFill: true }));

  const cfg = { artifactDir: path.join(dir, 'artifacts'), projectRoot: path.join(dir, 'projects') };
  const artifacts = new AnalysisArtifacts(path.join(dir, 'analysis'));
  t.after(async () => artifacts.dispose());
  const mgr = { analysis: { artifacts }, sessions: new Map(), alive: () => false };
  const emuTool = defineAdvancedTools(mgr, cfg, () => {}).find((item) => item.name === 'ig5_emulate');

  // 1. Clean self-decrypting AArch64 ELF -> real Unicorn ARM64 execution
  const res = await emuTool.execute({ mode: 'bootstrap_unpack', target: cleanElf, ea: '0x10000', abi: 'aapcs64' });
  assert.equal(res.ok, true);
  assert.equal(res.arch, 'arm64');
  assert.equal(res.abi, 'aapcs64');
  assert.equal(res.return_value, '0x42');
  assert.equal(res.zeroFilledBytes, 0);
  assert.equal(res.writesTruncated, false);
  assert.equal(res.completeStaticOverlayEligible, true);
  assert.equal(res.dirtyRangeCount, 1);
  assert.equal(res.overlays[0].baseVa, '0x20000');
  assert.equal(res.overlays[0].beforeHex, 'aaaaaaaaaaaaaaaa');
  assert.equal(res.overlays[0].hex, '8877665544332211');
  assert(res.overlay_ref?.id && /^[a-f0-9]{64}$/.test(res.overlay_ref.sha256));

  // 2. Binary with zeroFilledBytes > 0 -> completeStaticOverlayEligible MUST be false
  const bssRes = await emuTool.execute({ mode: 'bootstrap_unpack', target: bssElf, ea: '0x10000', abi: 'aapcs64' });
  assert.equal(bssRes.ok, true);
  assert(bssRes.zeroFilledBytes > 0);
  assert.equal(bssRes.completeStaticOverlayEligible, false);
});

test('M4-4a: Android Frida stalker script generation, tracedb v6 export, x86/callgraph rejection, and ig5_ir trace_xdec', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-m4-tracedb-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const pyExe = fs.existsSync(path.join(pluginRoot, 'runtimes', 'ghidra', 'python', 'python.exe'))
    ? path.join(pluginRoot, 'runtimes', 'ghidra', 'python', 'python.exe')
    : 'python';

  // 1. Verify android_frida_worker.py builds bounded arm64 Stalker script
  const gen = spawnSync(pyExe, ['-I', '-B', '-c', [
    'import sys',
    `sys.path.insert(0, ${JSON.stringify(path.join(pluginRoot, 'worker'))})`,
    'from android_frida_worker import build_declarative_frida_script',
    'print(build_declarative_frida_script("run-m4", [{"layer": "stalker", "library": "libcodec.so", "symbol": "native_fn", "maxEvents": 1000}]))',
  ].join('\n')], { encoding: 'utf8', windowsHide: true });
  assert.equal(gen.status, 0, gen.stderr);
  assert(gen.stdout.includes("Process.arch !== 'arm64'"));
  assert(gen.stdout.includes('Stalker.follow'));
  assert(gen.stdout.includes('Stalker.unfollow'));
  assert(gen.stdout.includes("emit('stalker-trace'"));

  // 2. Reject x86 / x86-64 traces and missing callgraphs fail-closed
  const validSha = 'a'.repeat(64);
  assert.throws(
    () => exportRecordedTraceToTracedbV6({ arch: 'x86_64', targetSha256: validSha, moduleBase: '0x10000', events: [{ pc: '0x10000' }], callgraph: [{ callee: '0x10000' }] }, dir),
    { code: 'TRACEDB_UNSUPPORTED_ARCH' },
  );
  assert.throws(
    () => exportRecordedTraceToTracedbV6({ arch: 'aarch64', targetSha256: validSha, moduleBase: '0x10000', events: [{ pc: '0x10000' }], callgraph: [] }, dir),
    { code: 'TRACEDB_MISSING_CALLGRAPH' },
  );

  // 3. Valid AArch64 trace -> tracedb v6 -> ig5_ir level=trace_xdec (--engine)
  const elfPath = path.join(dir, 'target_arm64.so');
  const elfBytes = buildAArch64SelfDecryptingElf();
  fs.writeFileSync(elfPath, elfBytes);
  const traceDoc = {
    arch: 'aarch64',
    targetSha256: sha(elfBytes),
    moduleName: 'target_arm64.so',
    moduleBase: '0x7000000000',
    threadId: 1001,
    callgraph: [{ callsite: '0x7000010000', callee: '0x7000010000', enterSeq: 0, leaveSeq: 2 }],
    events: [{ pc: '0x7000010000' }, { pc: '0x7000010004' }, { pc: '0x7000010008' }],
    flows: [{ from: '0x7000010000', to: '0x7000010004', kind: 'block' }],
  };
  const exported = exportRecordedTraceToTracedbV6(traceDoc, path.join(dir, 'tracedb-out'));
  assert.equal(exported.ok, true);
  assert.equal(exported.tracedbVersion, 6);
  assert.equal(exported.partial, true);
  assert.equal(exported.unseenPathsExcluded, true);
  assert(fs.existsSync(path.join(exported.tracedbDir, 'manifest.json')));
  assert(fs.existsSync(path.join(exported.tracedbDir, 'thr_00000001', 'seg_00000001', 'trace.row')));
  assert(fs.existsSync(path.join(exported.tracedbDir, 'thr_00000001', 'seg_00000001', 'callgraph.row')));
  assert(fs.existsSync(path.join(exported.tracedbDir, 'thr_00000001', 'seg_00000001', 'flow.row')));

  // Wire mock xdec to confirm `--engine <tracedb_dir>` flag and forced `status: 'partial'`
  const xdecRoot = path.join(dir, 'byo-xdec');
  fs.mkdirSync(path.join(xdecRoot, 'bin'), { recursive: true });
  fs.mkdirSync(path.join(xdecRoot, 'specs'), { recursive: true });
  fs.mkdirSync(path.join(xdecRoot, 'types'), { recursive: true });
  const shim = path.join(xdecRoot, 'bin', 'mock_trace_xdec.mjs');
  fs.writeFileSync(shim, 'console.log("/* trace-guided */ " + JSON.stringify(process.argv.slice(2)));\n');
  const exeRel = process.platform === 'win32' ? 'bin/xdec.cmd' : 'bin/xdec';
  fs.writeFileSync(path.join(xdecRoot, ...exeRel.split('/')), process.platform === 'win32'
    ? `@echo off\r\n"${process.execPath}" "${shim}" %*\r\n`
    : `#!/bin/sh\nexec "${process.execPath}" "${shim}" "$@"\n`);
  if (process.platform !== 'win32') fs.chmodSync(path.join(xdecRoot, ...exeRel.split('/')), 0o755);
  const manifestFiles = [exeRel, 'bin/mock_trace_xdec.mjs'].map((rel) => {
    const d = fs.readFileSync(path.join(xdecRoot, ...rel.split('/')));
    return { path: rel, bytes: d.length, sha256: sha(d) };
  });
  fs.writeFileSync(path.join(xdecRoot, 'manifest.json'), JSON.stringify({
    schema: XDEC_MANIFEST_SCHEMA, version: '1', executable: exeRel, specDir: 'specs', typesDir: 'types',
    typesDirRelocatable: true, files: manifestFiles,
  }));

  const cfg = { projectRoot: path.join(dir, 'projects'), artifactDir: path.join(dir, 'artifacts'), xdecRoot };
  const policyDir = path.join(dir, 'policy');
  fs.mkdirSync(policyDir);
  const xdecJobs = new XdecJobs(cfg, { policyRoot: policyDir });
  const irTool = defineIntegrationTools({ xdec: xdecJobs }, cfg).find((item) => item.name === 'ig5_ir');

  const traceDec = await irTool.execute({ level: 'trace_xdec', target: elfPath, ea: '0x10000', tracedb_trace: traceDoc });
  assert.equal(traceDec.ok, true);
  assert.equal(traceDec.status, 'partial');
  assert.equal(traceDec.unseenPathsExcluded, true);
  assert(traceDec.code.includes('--engine'), 'Must pass --engine (not obsolete --tracedb)');
  await xdecJobs.dispose();
});
