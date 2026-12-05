import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import zlib from 'node:zlib';

import { DelegationControl } from '../source/delegation_control.js';
import { runtimeConfiguration } from '../engine_runtime.js';
import { WorkerManager } from '../source/worker_manager.js';
import { XdecJobs } from '../source/native_xdec_bridge.js';
import { runAutoUnpack } from '../source/native_bootstrap_unpack.js';
import { FirmwareJobs } from '../source/firmware_jobs.js';

const pluginRoot = path.resolve(import.meta.dirname, '..');

/**
 * Build a Mach-O64 ARM64 binary with real AArch64 instructions (`mov w0, #0x2a; ret`),
 * `__objc_classname` (`VaultGuard`), and `__objc_methname` (`unlockVault:`).
 */
function buildRealArm64MachO() {
  const nsects = 3;
  const segCmdSize = 72 + nsects * 80;
  const mainCmdSize = 24;
  const buf = Buffer.alloc(0x4000, 0);

  // mach_header_64
  buf.writeUInt32LE(0xfeedfacf, 0);
  buf.writeUInt32LE(0x0100000c, 4); // CPU_TYPE_ARM64
  buf.writeUInt32LE(2, 12);         // MH_EXECUTE
  buf.writeUInt32LE(2, 16);         // ncmds
  buf.writeUInt32LE(segCmdSize + mainCmdSize, 20);

  // LC_SEGMENT_64 (__TEXT)
  let off = 32;
  buf.writeUInt32LE(0x19, off);
  buf.writeUInt32LE(segCmdSize, off + 4);
  buf.write('__TEXT', off + 8, 'ascii');
  buf.writeBigUInt64LE(0x100000000n, off + 24);
  buf.writeBigUInt64LE(0x4000n, off + 32);
  buf.writeBigUInt64LE(0n, off + 40);
  buf.writeBigUInt64LE(0x4000n, off + 48);
  buf.writeUInt32LE(7, off + 56);
  buf.writeUInt32LE(5, off + 60);
  buf.writeUInt32LE(nsects, off + 64);

  // Section 1: __text @ 0x100001000 (fileoff 0x1000)
  let sOff = off + 72;
  buf.write('__text', sOff, 'ascii');
  buf.write('__TEXT', sOff + 16, 'ascii');
  buf.writeBigUInt64LE(0x100001000n, sOff + 32);
  buf.writeBigUInt64LE(0x40n, sOff + 40);
  buf.writeUInt32LE(0x1000, sOff + 48);

  // Section 2: __objc_classname @ 0x100002000 (fileoff 0x2000)
  sOff += 80;
  buf.write('__objc_classname', sOff, 'ascii');
  buf.write('__TEXT', sOff + 16, 'ascii');
  buf.writeBigUInt64LE(0x100002000n, sOff + 32);
  buf.writeBigUInt64LE(0x40n, sOff + 40);
  buf.writeUInt32LE(0x2000, sOff + 48);

  // Section 3: __objc_methname @ 0x100002100 (fileoff 0x2100)
  sOff += 80;
  buf.write('__objc_methname', sOff, 'ascii');
  buf.write('__TEXT', sOff + 16, 'ascii');
  buf.writeBigUInt64LE(0x100002100n, sOff + 32);
  buf.writeBigUInt64LE(0x40n, sOff + 40);
  buf.writeUInt32LE(0x2100, sOff + 48);

  // LC_MAIN -> entryoff 0x1000 (0x100001000)
  off += segCmdSize;
  buf.writeUInt32LE(0x80000028, off);
  buf.writeUInt32LE(mainCmdSize, off + 4);
  buf.writeBigUInt64LE(0x1000n, off + 8);

  // Real ARM64 machine code at 0x1000: mov w0, #0x2a (0x52800540); ret (0xd65f03c0)
  buf.writeUInt32LE(0x52800540, 0x1000);
  buf.writeUInt32LE(0xd65f03c0, 0x1004);

  // ObjC metadata strings
  buf.write('VaultGuard\0', 0x2000, 'ascii');
  buf.write('unlockVault:\0initWithKey:\0', 0x2100, 'ascii');
  return buf;
}

/**
 * Build a genuine packed x64 PE32+ executable:
 * - ImageBase: 0x140000000
 * - .text   (RVA 0x1000, Raw 0x400): XOR-0x5A encrypted OEP payload (`sub rsp,0x28; mov eax,0x1337; add rsp,0x28; ret`)
 * - .rdata  (RVA 0x2000, Raw 0x600): Import Directory (`kernel32.dll` -> `LoadLibraryA`, `GetProcAddress`, `IsDebuggerPresent`)
 *                                    + dynamic IAT slot @ RVA 0x2180 + strings `"user32.dll\0"`, `"MessageBoxA\0"`
 * - .packed (RVA 0x3000, Raw 0x800): EntryPoint @ RVA 0x3000:
 *     1. call [IAT_IsDebuggerPresent]
 *     2. rcx = &("user32.dll"); call [IAT_LoadLibraryA]
 *     3. rcx = rax; rdx = &("MessageBoxA"); call [IAT_GetProcAddress]
 *     4. mov [0x140002180], rax  (dynamic IAT write!)
 *     5. XOR-decrypt 64 bytes at 0x140001000 with 0x5A
 *     6. jmp 0x140001000         (cross-section W->X OEP transition!)
 */
function buildPackedPe64() {
  const buf = Buffer.alloc(0x1000, 0);
  // DOS header
  buf.write('MZ', 0, 'ascii');
  buf.writeUInt32LE(0x80, 0x3c);

  // NT headers @ 0x80
  const nt = 0x80;
  buf.write('PE\0\0', nt, 'ascii');
  buf.writeUInt16LE(0x8664, nt + 4);  // IMAGE_FILE_MACHINE_AMD64
  buf.writeUInt16LE(3, nt + 6);       // NumberOfSections = 3
  buf.writeUInt16LE(0xf0, nt + 20);   // SizeOfOptionalHeader
  buf.writeUInt16LE(0x0022, nt + 22); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

  // OptionalHeader64 @ nt + 24 (0x98)
  const opt = nt + 24;
  buf.writeUInt16LE(0x20b, opt + 0);          // PE32+
  buf.writeUInt32LE(0x3000, opt + 16);        // AddressOfEntryPoint = 0x3000 (.packed)
  buf.writeUInt32LE(0x1000, opt + 20);        // BaseOfCode
  buf.writeBigUInt64LE(0x140000000n, opt + 24); // ImageBase
  buf.writeUInt32LE(0x1000, opt + 32);        // SectionAlignment
  buf.writeUInt32LE(0x200, opt + 36);         // FileAlignment
  buf.writeUInt16LE(6, opt + 40);             // MajorOSVersion
  buf.writeUInt16LE(6, opt + 48);             // MajorSubsystemVersion
  buf.writeUInt32LE(0x4000, opt + 56);        // SizeOfImage
  buf.writeUInt32LE(0x400, opt + 60);         // SizeOfHeaders
  buf.writeUInt16LE(3, opt + 68);             // IMAGE_SUBSYSTEM_WINDOWS_CUI
  buf.writeUInt32LE(16, opt + 108);           // NumberOfRvaAndSizes
  // DataDirectory[1] = Import Directory @ RVA 0x2000, Size 40
  buf.writeUInt32LE(0x2000, opt + 112 + 8);
  buf.writeUInt32LE(40, opt + 112 + 12);

  // Section Headers @ opt + 0xf0 (0x188)
  const sh = opt + 0xf0;
  const writeSec = (idx, name, vsize, rva, rawSize, rawPtr, chars) => {
    const p = sh + idx * 40;
    buf.write(name, p, 'ascii');
    buf.writeUInt32LE(vsize, p + 8);
    buf.writeUInt32LE(rva, p + 12);
    buf.writeUInt32LE(rawSize, p + 16);
    buf.writeUInt32LE(rawPtr, p + 20);
    buf.writeUInt32LE(chars, p + 36);
  };
  writeSec(0, '.text',   0x1000, 0x1000, 0x200, 0x400, 0xe0000020); // RWX
  writeSec(1, '.rdata',  0x1000, 0x2000, 0x200, 0x600, 0xc0000040); // RW
  writeSec(2, '.packed', 0x1000, 0x3000, 0x200, 0x800, 0xe0000020); // RWX

  // 1. Plaintext OEP code encrypted with XOR 0x5A inside .text (raw offset 0x400, RVA 0x1000)
  const plainOep = Buffer.alloc(64, 0x90);
  // sub rsp, 0x28; mov eax, 0x1337; add rsp, 0x28; ret
  Buffer.from([0x48, 0x83, 0xec, 0x28, 0xb8, 0x37, 0x13, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x28, 0xc3]).copy(plainOep, 0);
  for (let i = 0; i < 64; i++) {
    buf[0x400 + i] = plainOep[i] ^ 0x5a;
  }

  // 2. Import Directory in .rdata (raw 0x600 -> RVA 0x2000)
  // Descriptor 0 @ RVA 0x2000: OriginalFirstThunk=0x2040, Name=0x2090 ("kernel32.dll"), FirstThunk=0x2060
  const rd = 0x600;
  buf.writeUInt32LE(0x2040, rd + 0);
  buf.writeUInt32LE(0x2090, rd + 12);
  buf.writeUInt32LE(0x2060, rd + 16);
  // Descriptor 1 @ RVA 0x2014: zero terminator (already 0)

  // Hint/Name entries:
  // 0x20a0: Hint=0, "LoadLibraryA\0"
  // 0x20b8: Hint=0, "GetProcAddress\0"
  // 0x20d0: Hint=0, "IsDebuggerPresent\0"
  buf.write('kernel32.dll\0', rd + 0x90, 'ascii');
  buf.write('LoadLibraryA\0', rd + 0xa2, 'ascii');
  buf.write('GetProcAddress\0', rd + 0xba, 'ascii');
  buf.write('IsDebuggerPresent\0', rd + 0xd2, 'ascii');

  // ILT @ 0x2040 & IAT @ 0x2060 (3 entries + null)
  for (const baseOff of [0x40, 0x60]) {
    buf.writeBigUInt64LE(0x20a0n, rd + baseOff + 0);  // [0x2060] LoadLibraryA
    buf.writeBigUInt64LE(0x20b8n, rd + baseOff + 8);  // [0x2068] GetProcAddress
    buf.writeBigUInt64LE(0x20d0n, rd + baseOff + 16); // [0x2070] IsDebuggerPresent
  }

  // Dynamic import strings in .rdata:
  // RVA 0x2100 -> "user32.dll\0"
  // RVA 0x2120 -> "MessageBoxA\0"
  // RVA 0x2180 -> dynamic IAT slot (written by unpacker stub!)
  buf.write('user32.dll\0', rd + 0x100, 'ascii');
  buf.write('MessageBoxA\0', rd + 0x120, 'ascii');

  // 3. Unpacker stub in .packed (raw 0x800 -> RVA 0x3000)
  // Assemble position-exact x64 machine code:
  const code = [];
  const emit = (...bytes) => code.push(...bytes);
  const emitDisp32 = (targetRva) => {
    const nextRva = 0x3000 + code.length + 4;
    const disp = targetRva - nextRva;
    const b = Buffer.alloc(4);
    b.writeInt32LE(disp, 0);
    emit(...b);
  };

  // sub rsp, 0x28
  emit(0x48, 0x83, 0xec, 0x28);
  // call [rip + disp_IsDebuggerPresent (0x2070)]
  emit(0xff, 0x15); emitDisp32(0x2070);
  // lea rcx, [rip + disp_user32 (0x2100)]
  emit(0x48, 0x8d, 0x0d); emitDisp32(0x2100);
  // call [rip + disp_LoadLibraryA (0x2060)]
  emit(0xff, 0x15); emitDisp32(0x2060);
  // mov rcx, rax
  emit(0x48, 0x89, 0xc1);
  // lea rdx, [rip + disp_MessageBoxA (0x2120)]
  emit(0x48, 0x8d, 0x15); emitDisp32(0x2120);
  // call [rip + disp_GetProcAddress (0x2068)]
  emit(0xff, 0x15); emitDisp32(0x2068);
  // mov [rip + disp_dyn_slot (0x2180)], rax
  emit(0x48, 0x89, 0x05); emitDisp32(0x2180);

  // lea rdi, [rip + disp_text (0x1000)]
  emit(0x48, 0x8d, 0x3d); emitDisp32(0x1000);
  // xor ecx, ecx
  emit(0x31, 0xc9);
  const loopStart = code.length;
  // xor byte ptr [rdi + rcx], 0x5a
  emit(0x80, 0x34, 0x0f, 0x5a);
  // inc ecx
  emit(0xff, 0xc1);
  // cmp ecx, 64
  emit(0x83, 0xf9, 0x40);
  // jl loopStart
  const jlRel = loopStart - (code.length + 2);
  emit(0x7c, jlRel & 0xff);

  // add rsp, 0x28
  emit(0x48, 0x83, 0xc4, 0x28);
  // jmp 0x1000 (E9 disp32)
  emit(0xe9); emitDisp32(0x1000);

  Buffer.from(code).copy(buf, 0x800);
  return { buf, plainOep };
}

/**
 * Build a valid PyInstaller CArchive binary (`MEI\x0c\x0b\x0a\x0b\x0e` cookie + zlib entry script `main`).
 */
function buildPyInstallerSample() {
  const stub = Buffer.from('MZ' + '\0'.repeat(254));
  const rawScript = Buffer.from(' marshal_code_payload_for_main_py ', 'utf8');
  const compScript = zlib.deflateSync(rawScript);

  // TOC entry: !iIIIBc + name\0 padded to 16 bytes
  const nameBytes = Buffer.from('main\0', 'utf8');
  const baseLen = 18 + nameBytes.length;
  const entryLen = (baseLen + 15) & ~15;
  const toc = Buffer.alloc(entryLen, 0);
  toc.writeInt32BE(entryLen, 0);
  toc.writeUInt32BE(0, 4);                // dpos (relative to overlay_start)
  toc.writeUInt32BE(compScript.length, 8);// dlen
  toc.writeUInt32BE(rawScript.length, 12);// ulen
  toc.writeUInt8(1, 16);                  // cflag = 1 (zlib)
  toc.write('s', 17, 'ascii');            // type = 's' (entry script!)
  nameBytes.copy(toc, 18);

  // PyInstaller 2.1+ 88-byte cookie: !8siiii64s
  const cookie = Buffer.alloc(88, 0);
  Buffer.from([0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]).copy(cookie, 0);
  const pkgLen = compScript.length + toc.length + cookie.length;
  cookie.writeInt32BE(pkgLen, 8);
  cookie.writeInt32BE(compScript.length, 12); // toc_pos relative to overlay_start
  cookie.writeInt32BE(toc.length, 16);
  cookie.writeInt32BE(311, 20);               // Python 3.11 -> PEP-552 magic a7 0d 0d 0a
  cookie.write('python311.dll\0', 24, 'ascii');

  return Buffer.concat([stub, compScript, toc, cookie]);
}

/**
 * Build a valid Electron Chromium Pickle `.asar` archive containing `app/index.js`.
 */
function buildElectronAsarSample(jsContent) {
  const payload = Buffer.from(jsContent, 'utf8');
  const treeJson = JSON.stringify({
    files: {
      app: {
        files: {
          'index.js': { offset: '0', size: payload.length },
        },
      },
    },
  });
  const jsonBytes = Buffer.from(treeJson, 'utf8');
  const alignedJsonLen = (jsonBytes.length + 3) & ~3;
  // Pickle header (16 bytes): [4, header_size, header_size - 4, jsonBytes.length]
  const headerSize = 8 + alignedJsonLen;
  const hdr = Buffer.alloc(16 + alignedJsonLen, 0);
  hdr.writeUInt32LE(4, 0);
  hdr.writeUInt32LE(headerSize, 4);
  hdr.writeUInt32LE(headerSize - 4, 8);
  hdr.writeUInt32LE(jsonBytes.length, 12);
  jsonBytes.copy(hdr, 16);
  return Buffer.concat([hdr, payload]);
}

test('v1.6.0 Pillar 1: Shared quota unlock (clear & extend) eliminates 20-call session lock', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-v16-quota-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const ctrl = new DelegationControl({ root: dir });
  const agent = { id: 'session-brakki-test', session: { header: { id: 'session-brakki-test', parentSession: null } } };

  // Default: unlimited calls
  assert.equal(ctrl.activeBudgetSummary().count, 0);
  ctrl.charge(agent, 'ig5_funcs', {});

  // Simulate legacy 2-call budget lock
  ctrl.budget(agent, { action: 'start', max_calls: 2 }, { directHuman: true });
  assert.equal(ctrl.activeBudgetSummary().count, 1);
  ctrl.charge(agent, 'ig5_funcs', {});
  ctrl.charge(agent, 'ig5_decompile', {});

  // 3rd call hits IG5_SHARED_BUDGET_EXHAUSTED with new v1.6.0 unlock hint
  assert.throws(
    () => ctrl.charge(agent, 'ig5_xrefs', {}),
    (err) => err.code === 'IG5_SHARED_BUDGET_EXHAUSTED' && /action:\s*"clear"/.test(err.message),
  );

  // Duplicate start is still rejected (preserves strict audit semantics)
  assert.throws(
    () => ctrl.budget(agent, { action: 'start', max_calls: 100 }, { directHuman: true }),
    { code: 'BUDGET_ALREADY_STARTED' },
  );
  // Non-human cannot clear or extend autonomously
  assert.throws(
    () => ctrl.budget(agent, { action: 'clear' }, { directHuman: false }),
    { code: 'BUDGET_HUMAN_AUTHORITY_REQUIRED' },
  );

  // Extend in-place works up to 100,000
  const extended = ctrl.budget(agent, { action: 'extend', max_calls: 5000 }, { directHuman: true });
  assert.equal(extended.limit, 5000);
  ctrl.charge(agent, 'ig5_xrefs', {});

  // Clear removes the budget completely -> back to unlimited!
  const cleared = ctrl.budget(agent, { action: 'clear' }, { directHuman: true });
  assert.equal(cleared.active, false);
  assert.equal(cleared.unlimited, true);
  assert.equal(ctrl.activeBudgetSummary().count, 0);
  for (let i = 0; i < 30; i++) {
    ctrl.charge(agent, 'ig5_strings', {});
  }
});

test('v1.6.0 Pillar 2: Built-in xdec AArch64/Mach-O engine is available out-of-the-box (zero unavailable badges)', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-v16-xdec-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const rt = runtimeConfiguration({
    home: path.join(dir, 'home'),
    projectRoot: path.join(dir, 'projects'),
  });
  assert.equal(rt.xdec.available, true, 'xdec must be available out of the box without BYO xdecRoot');
  assert.equal(rt.xdec.source, 'bundled');
  assert.equal(rt.xdec.portable, true);
  assert.equal(rt.xdec.readOnly, true);

  const mgr = new WorkerManager({
    ...rt,
    reverseAvailable: Boolean(rt.ghidra?.available),
    reverseProvider: 'bundled',
    artifactDir: path.join(dir, 'artifacts'),
    requestTimeoutMs: 30000,
    openTimeoutMs: 30000,
    maxSessions: 4,
    defaultEngine: 'reverse',
  });
  const engines = mgr.engines();
  const unavailable = engines.filter((e) => !e.available);
  assert.equal(unavailable.length, 0, `Expected 0 unavailable engines, got: ${JSON.stringify(unavailable)}`);

  // Test real Mach-O64 ARM64 ObjC + Sleigh C++ decompilation through XdecJobs with NO xdecRoot!
  const machoPath = path.join(dir, 'VaultApp_arm64.macho');
  fs.writeFileSync(machoPath, buildRealArm64MachO());

  const xdecJobs = new XdecJobs({
    ...rt,
    projectRoot: path.join(dir, 'projects'),
    artifactDir: path.join(dir, 'artifacts'),
  });
  t.after(() => xdecJobs.dispose());

  const info = await xdecJobs.run({ level: 'xdec', action: 'info', target: machoPath });
  assert.equal(info.ok, true);
  assert.equal(info.format, 'macho64');
  assert.equal(info.entry, '0x100001000');

  const objc = await xdecJobs.run({ level: 'xdec', action: 'objc', target: machoPath });
  assert.equal(objc.ok, true);
  assert(objc.rawOutput.includes('@interface VaultGuard'), `Expected VaultGuard in ObjC dump, got: ${objc.rawOutput}`);
  assert(objc.rawOutput.includes('unlockVault:'), `Expected unlockVault: selector, got: ${objc.rawOutput}`);

  const dec = await xdecJobs.run({ level: 'xdec', action: 'decompile', target: machoPath, ea: '0x100001000' });
  assert.equal(dec.ok, true);
  assert(/return\s+(0x2a|42)\b/i.test(dec.code), `Expected Sleigh C++ decompiler to recover return 42/0x2a, got:\n${dec.code}`);
});

test('v1.6.0 Pillar 3: Universal PE Auto-Unpacker (Unicorn W->X + OEP + Scylla .ig5iat rebuild)', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-v16-unpack-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const rt = runtimeConfiguration({
    home: path.join(dir, 'home'),
    projectRoot: path.join(dir, 'projects'),
  });
  const { buf, plainOep } = buildPackedPe64();
  const packedPath = path.join(dir, 'packed_sample.exe');
  fs.writeFileSync(packedPath, buf);

  const res = await runAutoUnpack(
    { ...rt, artifactDir: path.join(dir, 'artifacts') },
    null,
    { target: packedPath, max_instructions: 100000 },
  );

  assert.equal(res.ok, true, `auto_unpack failed: ${JSON.stringify(res)}`);
  assert.equal(res.oepDetected, true, `Expected OEP detection: ${JSON.stringify(res)}`);
  assert.equal(res.oepRva, '0x1000');
  assert(res.reconstructedImportsCount >= 1, `Expected >=1 reconstructed dynamic import (MessageBoxA), got: ${JSON.stringify(res)}`);
  assert(fs.existsSync(res.outputPath), 'Unpacked PE file must exist on disk');

  const unpackedBytes = fs.readFileSync(res.outputPath);
  const ntOff = unpackedBytes.readUInt32LE(0x3c);
  assert.equal(unpackedBytes.toString('ascii', ntOff, ntOff + 4), 'PE\0\0');
  const newEp = unpackedBytes.readUInt32LE(ntOff + 24 + 16);
  assert.equal(newEp, 0x1000, 'Rebuilt PE AddressOfEntryPoint must point to recovered OEP 0x1000');
  assert(unpackedBytes.includes(plainOep.subarray(0, 14)), 'Unpacked PE must contain decrypted OEP machine code');
  assert(unpackedBytes.includes(Buffer.from('MessageBoxA\0', 'ascii')), 'Rebuilt .ig5iat must contain dynamically resolved MessageBoxA');
});

test('v1.6.0 Pillar 4: Static Container Unpacker extracts PyInstaller (.pyc PEP-552) and Electron ASAR', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-v16-container-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const rt = runtimeConfiguration({
    home: path.join(dir, 'home'),
    projectRoot: path.join(dir, 'projects'),
  });
  const fw = new FirmwareJobs(rt);
  t.after(() => fw.dispose());

  // 1. PyInstaller CArchive
  const pyiPath = path.join(dir, 'bundled_app.exe');
  const pyiOut = path.join(dir, 'pyi_extracted');
  fs.writeFileSync(pyiPath, buildPyInstallerSample());

  const pyiReport = await fw.run({ action: 'extract', path: pyiPath, output_dir: pyiOut });
  const pyiComp = pyiReport.components.find((c) => c.format === 'pyinstaller-carchive');
  assert(pyiComp, `Expected pyinstaller-carchive component in ${JSON.stringify(pyiReport.components)}`);
  const mainPyc = path.join(pyiOut, 'app_bundle', 'main.pyc');
  assert(fs.existsSync(mainPyc), 'Extracted main.pyc must exist');
  const pycBytes = fs.readFileSync(mainPyc);
  assert.deepEqual(pycBytes.subarray(0, 4), Buffer.from([0xa7, 0x0d, 0x0d, 0x0a]), 'Python 3.11 PEP-552 .pyc magic must be restored');

  // 2. Electron .asar archive
  const asarPath = path.join(dir, 'app.asar');
  const asarOut = path.join(dir, 'asar_extracted');
  const jsSource = 'const secret = "IG5_ASAR_EXTRACTED_OK";\nmodule.exports = secret;\n';
  fs.writeFileSync(asarPath, buildElectronAsarSample(jsSource));

  const asarReport = await fw.run({ action: 'extract', path: asarPath, output_dir: asarOut });
  const asarComp = asarReport.components.find((c) => c.format === 'electron-asar');
  assert(asarComp, `Expected electron-asar component in ${JSON.stringify(asarReport.components)}`);
  const extractedJs = path.join(asarOut, 'app_bundle', 'app', 'index.js');
  assert.equal(fs.readFileSync(extractedJs, 'utf8'), jsSource);
});

test('v1.6.0 Pillar 5: Pro RE IDE Workbench UI exports Split ASM, ImHex Inspector, Entropy Ribbon & Unpack Studio', () => {
  const source = fs.readFileSync(path.join(pluginRoot, 'client.js'), 'utf8');
  const React = {
    createElement: (type, props, ...children) => ({ type, props: props || {}, children: children.flat(Infinity).filter(Boolean) }),
    useState: (init) => [typeof init === 'function' ? init() : init, () => {}],
    useRef: (init) => ({ current: init }),
    useMemo: (fn) => fn(),
    useEffect: () => {},
  };
  let api;
  const sandbox = {
    window: { __ModuleLoader__: { load: (v) => { api = v.factory(() => React); } } },
    console, URL, URLSearchParams, fetch: () => { throw new Error('no network on mount'); },
    setTimeout, clearTimeout, location: { href: 'http://localhost/test' }, navigator: {},
  };
  vm.runInNewContext(source, sandbox, { filename: 'client.js' });
  const ui = api.__test;

  assert.equal(typeof ui.UnpackView, 'function');
  assert.equal(typeof ui.renderColoredAsmRows, 'function');
  assert.equal(typeof ui.renderImHexInspector, 'function');
  assert.equal(typeof ui.renderEntropyRibbon, 'function');

  const asmTree = ui.renderColoredAsmRows([
    { ea: '0x140001000', bytes: '4883ec28', mnemonic: 'sub', operands: 'rsp, 0x28' },
    { ea: '0x140001004', bytes: 'e8f70f0000', mnemonic: 'call', operands: '0x140002000' },
    { ea: '0x140001009', bytes: 'c3', mnemonic: 'ret', operands: '' },
  ], () => {});
  assert(asmTree && asmTree.children.length === 3);

  const hexTree = ui.renderImHexInspector('4d5a90000300000004000000ffff000048656c6c6f2049473500', '0x140001000');
  assert(hexTree && hexTree.children.length === 2);

  const ribbon = ui.renderEntropyRibbon([
    { name: '.text', size: 4096, entropy: 6.1, executable: true },
    { name: '.upx1', size: 8192, entropy: 7.92, executable: true },
  ]);
  assert(ribbon && ribbon.children[0].props.className === 'ig5-entropy-ribbon');

  const unpackTree = ui.UnpackView({ snapshot: { target: 'C:\\sample.exe', activeBudgets: { count: 1, items: [{ rootId: 's1', used: 20, limit: 20 }] } }, onSwitchTab: () => {}, onRefresh: () => {} });
  assert(unpackTree);
});
