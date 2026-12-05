import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { XDEC_MANIFEST_SCHEMA, XdecJobs } from '../source/native_xdec_bridge.js';
import { defineIntegrationTools } from '../integration_tools.js';

const sha = (buf) => createHash('sha256').update(buf).digest('hex');

function buildMinimalMachO64Arm64({ withObjc = true } = {}) {
  // Thin 64-bit little-endian Mach-O (0xfeedfacf), CPU_TYPE_ARM64 (0x0100000c)
  // LC_SEGMENT_64 (__TEXT, 1 or 2 sections) + LC_MAIN
  const nsects = withObjc ? 2 : 1;
  const segCmdSize = 72 + nsects * 80;
  const mainCmdSize = 24;
  const sizeofcmds = segCmdSize + mainCmdSize;
  const buf = Buffer.alloc(0x4000, 0);

  // mach_header_64
  buf.writeUInt32LE(0xfeedfacf, 0);
  buf.writeUInt32LE(0x0100000c, 4); // CPU_TYPE_ARM64
  buf.writeUInt32LE(0, 8);
  buf.writeUInt32LE(2, 12); // MH_EXECUTE
  buf.writeUInt32LE(2, 16); // ncmds
  buf.writeUInt32LE(sizeofcmds, 20);
  buf.writeUInt32LE(0, 24);
  buf.writeUInt32LE(0, 28);

  // LC_SEGMENT_64
  let off = 32;
  buf.writeUInt32LE(0x19, off);
  buf.writeUInt32LE(segCmdSize, off + 4);
  buf.write('__TEXT', off + 8, 'ascii');
  buf.writeBigUInt64LE(0x100000000n, off + 24); // vmaddr
  buf.writeBigUInt64LE(0x4000n, off + 32); // vmsize
  buf.writeBigUInt64LE(0n, off + 40); // fileoff
  buf.writeBigUInt64LE(0x4000n, off + 48); // filesize
  buf.writeUInt32LE(7, off + 56); // maxprot
  buf.writeUInt32LE(5, off + 60); // initprot (RX)
  buf.writeUInt32LE(nsects, off + 64);
  buf.writeUInt32LE(0, off + 68);

  let sOff = off + 72;
  buf.write('__text', sOff, 'ascii');
  buf.write('__TEXT', sOff + 16, 'ascii');
  buf.writeBigUInt64LE(0x100001000n, sOff + 32);
  buf.writeBigUInt64LE(0x100n, sOff + 40);
  buf.writeUInt32LE(0x1000, sOff + 48);
  if (withObjc) {
    sOff += 80;
    buf.write('__objc_methname', sOff, 'ascii');
    buf.write('__TEXT', sOff + 16, 'ascii');
    buf.writeBigUInt64LE(0x100002000n, sOff + 32);
    buf.writeBigUInt64LE(0x40n, sOff + 40);
    buf.writeUInt32LE(0x2000, sOff + 48);
  }

  // LC_MAIN
  off += segCmdSize;
  buf.writeUInt32LE(0x80000028, off);
  buf.writeUInt32LE(mainCmdSize, off + 4);
  buf.writeBigUInt64LE(0x1000n, off + 8); // entryoff -> 0x100001000
  return buf;
}

function buildMinimalElf64AArch64() {
  const buf = Buffer.alloc(0x2000, 0);
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  buf.writeUInt16LE(3, 16); // ET_DYN
  buf.writeUInt16LE(183, 18); // EM_AARCH64
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(0x1000n, 24); // e_entry
  buf.writeBigUInt64LE(64n, 32); // e_phoff
  buf.writeUInt16LE(64, 52); // e_ehsize
  buf.writeUInt16LE(56, 54); // e_phentsize
  buf.writeUInt16LE(1, 56); // e_phnum

  // PT_LOAD (RX) at 0x1000
  const ph = 64;
  buf.writeUInt32LE(1, ph); // PT_LOAD
  buf.writeUInt32LE(5, ph + 4); // PF_R | PF_X
  buf.writeBigUInt64LE(0x1000n, ph + 8); // p_offset
  buf.writeBigUInt64LE(0x1000n, ph + 16); // p_vaddr
  buf.writeBigUInt64LE(0x1000n, ph + 24); // p_paddr
  buf.writeBigUInt64LE(0x1000n, ph + 32); // p_filesz
  buf.writeBigUInt64LE(0x1000n, ph + 40); // p_memsz
  buf.writeBigUInt64LE(0x1000n, ph + 48); // p_align
  // ARM64 `ret` (0xd65f03c0) at 0x1000
  buf.writeUInt32LE(0xd65f03c0, 0x1000);
  return buf;
}

function setupMockByoXdec(baseDir) {
  const root = path.join(baseDir, 'byo-xdec');
  fs.mkdirSync(path.join(root, 'bin'), { recursive: true });
  fs.mkdirSync(path.join(root, 'specs', 'arm64'), { recursive: true });
  fs.mkdirSync(path.join(root, 'types'), { recursive: true });

  // Cross-platform mock xdec launcher using process.execPath (pure ASCII path, safe on Windows GBK cmd.exe)
  const jsShim = path.join(root, 'bin', 'mock_xdec.mjs');
  fs.writeFileSync(jsShim, [
    'const args = process.argv.slice(2);',
    'const cmd = args[0] || "";',
    'if (cmd === "decompile") {',
    '  console.log(`/* mock xdec decompile args=${JSON.stringify(args)} XDEC_SPEC=${process.env.XDEC_SPEC || ""} */\\nint sub_target(void) { return 42; }`);',
    '} else if (cmd === "functions") {',
    '  console.log("0x1000 exported_jni_fn");',
    '} else if (cmd === "objc") {',
    '  console.log("@interface MockObjC : NSObject\\n- (void)ping;\\n@end");',
    '} else if (cmd === "info") {',
    '  console.log("format: mock");',
    '} else if (cmd === "xrefs") {',
    '  console.log("0x1000 -> 0x1020");',
    '} else {',
    '  console.log(`mock:${cmd}:ok`);',
    '}',
  ].join('\n'));

  const nodeExe = process.execPath;
  const exeRel = process.platform === 'win32' ? 'bin/xdec.cmd' : 'bin/xdec';
  const exeFull = path.join(root, ...exeRel.split('/'));
  const exeContent = process.platform === 'win32'
    ? `@echo off\r\n"${nodeExe}" "${jsShim}" %*\r\n`
    : `#!/bin/sh\nexec "${nodeExe}" "${jsShim}" "$@"\n`;
  fs.writeFileSync(exeFull, exeContent);
  if (process.platform !== 'win32') fs.chmodSync(exeFull, 0o755);

  const pluginRel = 'bin/ollvm_deobf.dll';
  const pluginFull = path.join(root, ...pluginRel.split('/'));
  fs.writeFileSync(pluginFull, Buffer.from('MOCK-OLLVM-PLUGIN'));

  const specRel = 'specs/arm64.xspec';
  fs.writeFileSync(path.join(root, ...specRel.split('/')), Buffer.from('spec arm64 {}'));

  const files = [exeRel, 'bin/mock_xdec.mjs', pluginRel, specRel].map((rel) => {
    const data = fs.readFileSync(path.join(root, ...rel.split('/')));
    return { path: rel, bytes: data.length, sha256: sha(data) };
  });

  const manifest = {
    schema: XDEC_MANIFEST_SCHEMA,
    version: '1',
    executable: exeRel,
    specDir: 'specs',
    typesDir: 'types',
    typesDirRelocatable: false,
    compiledTypesDir: path.join(root, 'types'),
    plugins: { ollvm_deobf: pluginRel },
    files,
  };
  fs.writeFileSync(path.join(root, 'manifest.json'), JSON.stringify(manifest, null, 2));
  return root;
}

test('M2: ig5_ir level=xdec handles ELF64 AArch64 and Mach-O64 ObjC with isolated staging and default allow_unresolved=false', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-m2-xdec-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const xdecRoot = setupMockByoXdec(dir);
  const policyDir = path.join(dir, 'policy');
  fs.mkdirSync(policyDir);

  const sampleDir = path.join(dir, 'samples');
  fs.mkdirSync(sampleDir);
  const elfPath = path.join(sampleDir, 'libtest.so');
  const machoPath = path.join(sampleDir, 'ios_app.bin');
  const pePath = path.join(sampleDir, 'win64.exe');
  fs.writeFileSync(elfPath, buildMinimalElf64AArch64());
  fs.writeFileSync(machoPath, buildMinimalMachO64Arm64({ withObjc: true }));
  fs.writeFileSync(path.join(sampleDir, 'dyld'), Buffer.from('sibling-dyld-must-not-side-read'));
  fs.writeFileSync(pePath, Buffer.from('MZ' + '\0'.repeat(126)));

  const cfg = { projectRoot: path.join(dir, 'projects'), artifactDir: path.join(dir, 'artifacts'), xdecRoot };
  const xdecJobs = new XdecJobs(cfg, { policyRoot: policyDir });
  const mgr = { xdec: xdecJobs };
  const irTool = defineIntegrationTools(mgr, cfg).find((item) => item.name === 'ig5_ir');

  // 1. ELF64 info + decompile with verified plugin and default allow_unresolved=false
  const elfInfo = await irTool.execute({ level: 'xdec', action: 'info', target: elfPath });
  assert.equal(elfInfo.ok, true);
  assert.equal(elfInfo.format, 'elf64');
  assert.equal(elfInfo.arch, 'arm64');
  assert.equal(elfInfo.imageBase, '0x1000');
  assert(elfInfo.segments.length >= 1);
  assert.equal(elfInfo.stagedIsolated, true);

  const elfDec = await irTool.execute({ level: 'xdec', action: 'decompile', target: elfPath, ea: '0x1000', plugins: ['ollvm_deobf'] });
  assert.equal(elfDec.ok, true);
  assert.equal(elfDec.allowUnresolved, false);
  assert(!elfDec.code.includes('--allow-unresolved'), 'allow_unresolved must default to false');
  assert(elfDec.code.includes('--plugin'), 'verified plugin must be passed to xdec');
  assert(elfDec.code.includes('XDEC_SPEC='), 'XDEC_SPEC must be injected');
  assert.equal(elfDec.databaseModified, false);

  const elfFuncs = await irTool.execute({ level: 'xdec', action: 'functions', target: elfPath });
  assert.equal(elfFuncs.coverage, 'defined-symbols-and-objc-only');
  assert.equal(elfFuncs.funcs[0].name, 'exported_jni_fn');

  // 2. Mach-O64 info + objc with disclosed entryRegAssumptions & anti-dyld isolation
  const machoInfo = await irTool.execute({ level: 'xdec', action: 'info', target: machoPath });
  assert.equal(machoInfo.format, 'macho64');
  assert.equal(machoInfo.imageBase, '0x100000000');
  assert.equal(machoInfo.entry, '0x100001000');
  assert.equal(machoInfo.hasObjcMetadata, true);
  assert.equal(machoInfo.companionDyldLoaded, false);
  assert.equal(machoInfo.entryRegAssumptions?.disclosed, true);

  const machoObjc = await irTool.execute({ level: 'xdec', action: 'objc', target: machoPath });
  assert(machoObjc.rawOutput.includes('@interface MockObjC'));

  // 3. Reject Windows PE explicitly
  await assert.rejects(irTool.execute({ level: 'xdec', action: 'info', target: pePath }), /XDEC_UNSUPPORTED_FORMAT/);

  // 4. Reject unverified plugin
  await assert.rejects(
    irTool.execute({ level: 'xdec', action: 'decompile', target: elfPath, ea: '0x1000', plugins: ['evil_unverified'] }),
    { code: 'XDEC_UNVERIFIED_PLUGIN' },
  );

  // 5. Cancellation fails closed and cleans up
  const abort = new AbortController();
  abort.abort();
  await assert.rejects(xdecJobs.run({ level: 'xdec', action: 'info', target: elfPath }, abort.signal), { code: 'ABORT_ERR' });
  assert.equal(xdecJobs.active.size, 0);
  await xdecJobs.dispose();
});
