// Comprehensive unit & integration tests for IG5 v2.0 upgrades (Pillars 1-6).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { discoverToolchain } from '../source/host_toolchain_discovery.js';
import { parseResourcesArsc } from '../source/apk_arsc.js';
import { analyzeApk } from '../source/apk_analysis.js';
import { evaluateHexpat, HEXPAT_PRESETS } from '../source/analysis_hexpat.js';
import { buildTraceTimeline } from '../source/analysis_trace_timeline.js';
import { compareSemantics } from '../semantic_diff.js';
import { runOsEmulate } from '../source/native_os_emulate.js';
import { runDeobfPipeline } from '../source/native_deobf_pipeline.js';
import { runEquivVerify } from '../source/native_equiv_verify.js';
import { runPeSieveScan } from '../source/native_frida_desktop.js';
import { buildZip } from './fixtures/apk_builder.mjs';
import { minimalApk } from './fixtures/apk_sample.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BUNDLED_PY = fs.existsSync(path.join(ROOT, 'runtimes', 'ghidra', 'python', 'python.exe'))
  ? path.join(ROOT, 'runtimes', 'ghidra', 'python', 'python.exe')
  : (process.env.IG5_PYTHON || (process.platform === 'win32' ? 'python' : 'python3'));

function runPy(code) {
  const res = spawnSync(BUNDLED_PY, ['-I', '-B', '-X', 'utf8', '-c', code], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 20000,
    windowsHide: true,
  });
  assert.equal(res.status, 0, `Python failed:\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`);
  return JSON.parse(res.stdout.trim());
}

function buildMinimalArsc(strings) {
  // Build a genuine Android RES_TABLE_TYPE (0x0002) with a global UTF-8 RES_STRING_POOL_TYPE (0x0001)
  const strBufs = strings.map((s) => {
    const u8 = Buffer.from(s, 'utf8');
    return Buffer.concat([Buffer.from([s.length, u8.length]), u8, Buffer.from([0])]);
  });
  const offsets = [];
  let cur = 0;
  for (const b of strBufs) { offsets.push(cur); cur += b.length; }
  const dataBlob = Buffer.concat(strBufs);
  const padLen = (4 - (dataBlob.length % 4)) % 4;
  const paddedData = Buffer.concat([dataBlob, Buffer.alloc(padLen)]);
  const poolHdrSize = 28;
  const stringsStart = poolHdrSize + strings.length * 4;
  const poolSize = stringsStart + paddedData.length;
  const pool = Buffer.alloc(poolSize);
  pool.writeUInt16LE(0x0001, 0); // RES_STRING_POOL_TYPE
  pool.writeUInt16LE(poolHdrSize, 2);
  pool.writeUInt32LE(poolSize, 4);
  pool.writeUInt32LE(strings.length, 8);
  pool.writeUInt32LE(0, 12); // styleCount
  pool.writeUInt32LE(1 << 8, 16); // UTF8_FLAG
  pool.writeUInt32LE(stringsStart, 20);
  pool.writeUInt32LE(0, 24);
  for (let i = 0; i < offsets.length; i++) pool.writeUInt32LE(offsets[i], poolHdrSize + i * 4);
  paddedData.copy(pool, stringsStart);

  const tableHdr = Buffer.alloc(12);
  tableHdr.writeUInt16LE(0x0002, 0); // RES_TABLE_TYPE
  tableHdr.writeUInt16LE(12, 2);
  tableHdr.writeUInt32LE(12 + pool.length, 4);
  tableHdr.writeUInt32LE(0, 8); // packageCount
  return Buffer.concat([tableHdr, pool]);
}

function buildMinimalRomfs(files) {
  const align16 = (n) => (n + 15) & ~15;
  const volName = Buffer.from('ig5vol\0');
  const volPad = Buffer.concat([volName, Buffer.alloc(align16(volName.length) - volName.length)]);
  const bodyChunks = [];
  let offset = 16 + volPad.length;
  const entries = files.map((f) => {
    const nameB = Buffer.from(f.name + '\0');
    const namePad = Buffer.concat([nameB, Buffer.alloc(align16(nameB.length) - nameB.length)]);
    const dataPadLen = align16(f.data.length);
    const dataPad = Buffer.concat([f.data, Buffer.alloc(dataPadLen - f.data.length)]);
    const totalLen = 16 + namePad.length + dataPad.length;
    const rec = { ...f, namePad, dataPad, offset, totalLen };
    offset += totalLen;
    return rec;
  });
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const nextOff = i + 1 < entries.length ? entries[i + 1].offset : 0;
    const hdr = Buffer.alloc(16);
    hdr.writeUInt32BE((nextOff & ~0xf) | 2, 0); // regular file (type=2)
    hdr.writeUInt32BE(0, 4);
    hdr.writeUInt32BE(e.data.length, 8);
    hdr.writeUInt32BE(0, 12);
    bodyChunks.push(hdr, e.namePad, e.dataPad);
  }
  const totalSize = offset;
  const superHdr = Buffer.alloc(16);
  superHdr.write('-rom1fs-', 0, 'ascii');
  superHdr.writeUInt32BE(totalSize, 8);
  superHdr.writeUInt32BE(0, 12);
  const full = Buffer.concat([superHdr, volPad, ...bodyChunks]);
  // Compute big-endian 32-bit checksum over first min(512, totalSize) bytes so sum === 0 mod 2^32
  let sum = 0n;
  const chkLen = Math.min(512, full.length) & ~3;
  for (let i = 0; i < chkLen; i += 4) sum = (sum + BigInt(full.readUInt32BE(i))) & 0xffffffffn;
  const chk = Number((0x100000000n - sum) & 0xffffffffn);
  full.writeUInt32BE(chk, 12);
  return full;
}

test('Pillar 1: cross-platform toolchain discovery, install.sh, and POSIX GDB/LLDB MI2 parser', () => {
  const tc = discoverToolchain({ probePython: false });
  assert.equal(tc.schema, 'ig5.toolchain-discovery.v1');
  assert.ok(tc.platform);
  assert.ok(tc.bundled);
  assert.ok(fs.existsSync(path.join(ROOT, 'install.sh')));
  assert.ok(fs.existsSync(path.join(ROOT, 'scripts', 'install_multihost.sh')));

  const mi = runPy(`
import json, sys
sys.path.insert(0, 'adapters/posix_dbg')
import adapter
r1 = adapter.parse_mi_record('^done,regs=[{number="0",value="0x1234"}]')
r2 = adapter.parse_mi_record('*stopped,reason="breakpoint-hit",bkptno="1",frame={addr="0x401000",func="main"}')
maps = adapter.parse_proc_maps('00400000-00405000 r-xp 00000000 08:01 123 /usr/bin/target\\n7fff0000-7fff1000 rw-p 00000000 00:00 0 [stack]\\n')
print(json.dumps({'r1': r1, 'r2': r2, 'maps': maps}))
`);
  assert.equal(mi.r1.class, 'done');
  assert.equal(mi.r2.class, 'stopped');
  assert.equal(mi.r2.payload.reason, 'breakpoint-hit');
  assert.equal(mi.maps.length, 1);
  assert.equal(mi.maps[0].path, '/usr/bin/target');
});

test('Pillar 2: 4-in-1 ig5_scan engines (capa ATT&CK, FLOSS stack/XOR strings, extended YARA, DIE fingerprints)', () => {
  const res = runPy(`
import json, sys
sys.path.insert(0, 'worker')
import capa_engine, floss_strings, yara_extended, die_signatures

# 1. capa ATT&CK multi-feature evaluation
caps = capa_engine.evaluate_capabilities(
    imports=[{'api': n} for n in ('OpenProcess', 'VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread', 'IsDebuggerPresent', 'BCryptEncrypt')],
    strings=['http://c2.evil.test/gate', 'Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run'],
    crypto_markers=[{'name': 'AES S-box'}],
    entropies=[{'name': '.upx0', 'entropy': 7.8, 'size': 4096, 'flag': True}],
)

# 2. FLOSS stack-string (x64 mov byte [rsp+i], ch) + 1-byte XOR encoded string
stack_code = b''.join(bytes([0xC6, 0x44, 0x24, i, ord(ch)]) for i, ch in enumerate('IG5_STACK_KEY!'))
xor_blob = bytes(b ^ 0x5A for b in b'https://secret.c2.example/api')
floss = floss_strings.scan_floss_strings([('.text', 0x140001000, stack_code + b'\\x00'*16 + xor_blob)])

# 3. Extended YARA (fullword, xor(1-255), regex, hex jump, hex alt, #id, 2 of ($s*))
rule_src = r'''
rule ig5_ext_test {
  meta:
    author = "ig5"
  strings:
    $fw = "SecretToken" fullword
    $xr = "https://secret.c2.example" xor(1-255)
    $rx = /gate\/[0-9]{3,5}/i
    $hx = { DE AD [1-3] (BE | EF) CA FE }
  condition:
    2 of ($fw, $xr, $rx) and #hx >= 1 and filesize > 10
}
'''
hay = b'prefix SecretToken suffix ' + xor_blob + b' GATE/4242 ' + bytes.fromhex('dead1122efcafe')
yara_res = yara_extended.scan_extended_yara(rule_src, [('.rdata', 0x1000, hay)])

# 4. DIE compiler/runtime fingerprinting
die_res = die_signatures.fingerprint_buffers(
    [('.text', b'MZ' + b'\\x00'*60 + b'Go build ID: "abc123" runtime.main .gopclntab')],
    section_names=['.text', '.rdata', '.gopclntab'],
)
print(json.dumps({'caps': caps, 'floss': floss, 'yara': yara_res, 'die': die_res}))
`);
  assert.ok(res.caps.matches.some(c => c.attack && String(c.attack).includes('T1055')));
  assert.ok(res.caps.matches.length >= 2);
  assert.ok(res.floss.stackStrings.some(s => s.text.includes('IG5_STACK_KEY!')));
  assert.ok(res.floss.xorStrings.some(s => s.text.includes('https://secret.c2.example/api') && s.xorKey === '0x5a'));
  assert.equal(res.yara.matches.length, 1);
  assert.equal(res.yara.matches[0].rule, 'ig5_ext_test');
  assert.ok(res.die.detections.some(d => d.name.toLowerCase().includes('go')));
});

test('Pillar 3: APK resources.arsc decoder, Rust/Hermes/Flutter lang_re, and ROMFS/CramFS firmware extraction', () => {
  // 1. ARSC standalone + inside full analyzeApk
  const arscBuf = buildMinimalArsc(['app_name', 'https://api.arsc-test.example/v1', 'AIzaSyTestFakeKey1234567890123456789']);
  const arsc = parseResourcesArsc(arscBuf);
  assert.equal(arsc.ok, true);
  assert.equal(arsc.stringCount, 3);
  assert.ok(arsc.interestingStrings.some(s => s.value.includes('https://api.arsc-test.example/v1')));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-v2-p3-'));
  try {
    const baseApk = minimalApk();
    const apkPath = path.join(tmpDir, 'arsc_test.apk');
    // Inject resources.arsc alongside manifest/dex via buildZip
    const zipWithArsc = buildZip([
      { name: 'AndroidManifest.xml', data: Buffer.from('placeholder') },
      { name: 'resources.arsc', data: arscBuf },
    ]);
    fs.writeFileSync(apkPath, zipWithArsc);
    const rep = analyzeApk({ path: apkPath });
    assert.equal(rep.resources.ok, true);
    assert.equal(rep.resources.stringCount, 3);

    // 2. ROMFS + CramFS extraction + Rust/Hermes lang_re via Python
    const romfsPath = path.join(tmpDir, 'test.romfs');
    fs.writeFileSync(romfsPath, buildMinimalRomfs([
      { name: 'etc_passwd', data: Buffer.from('root:x:0:0::/:/bin/sh\n') },
      { name: 'banner.txt', data: Buffer.from('IG5_ROMFS_OK') },
    ]));
    const pyRes = runPy(`
import json, struct, sys, zlib
sys.path.insert(0, 'worker')
import firmware_scan, firmware_fs, modern_lang_re
from firmware_io import Source

# ROMFS scan
r_rom = firmware_scan.scan_firmware(${JSON.stringify(romfsPath)})

# Build valid minimal CramFS image in memory & test CramFS reader
file_data = b'IG5_CRAMFS_DECOMPRESSED_OK'
zdata = zlib.compress(file_data)
# Superblock (64) + root inode (12) + 1 dir entry inode (12) + padded name 'hi\\0\\0' (4) -> file data at offset 92
dir_off = 76
file_off = 92
blk_end = file_off + 4 + len(zdata)
total_sz = (blk_end + 3) & ~3
buf = bytearray(total_sz)
struct.pack_into('<IIII16s16s16s', buf, 0, 0x28cd3d45, total_sz, 0, 0, b'Compressed ROMFS', b'\\x00'*16, b'ig5cram\\x00'.ljust(16, b'\\x00'))
# Root inode at 64: dir mode=0o040755, size=16 (1 entry: 12+4), offset=dir_off//4
struct.pack_into('<HHII', buf, 64, 0o040755, 0, 16, (dir_off // 4) << 6)
# Child inode at 76: file mode=0o100644, size=len(file_data), namelen=1 (4 bytes), offset=file_off//4
struct.pack_into('<HHII', buf, 76, 0o100644, 0, len(file_data), 1 | ((file_off // 4) << 6))
buf[88:92] = b'hi\\x00\\x00'
struct.pack_into('<I', buf, file_off, blk_end)
buf[file_off + 4:file_off + 4 + len(zdata)] = zdata
cram = firmware_fs.CramFS(Source(data=bytes(buf)))
cram_files = {e.path: e.read(1024).decode() for e in cram.entries() if e.kind == 'file'}

# Rust legacy + v0 demangle & Hermes header
rust_dem = modern_lang_re.demangle_rust_symbol('_ZN4core3fmt5write17h1234567890abcdefE')
hbc = struct.pack('<QI20s8I', 0x1F1903C103BC1FC6, 96, b'\\x11'*20, 256, 0, 12, 0, 0, 5, 0, 0) + b'\\x00'*200
hbc_res = modern_lang_re.analyze_hermes_bytecode(hbc)
print(json.dumps({'romfs': r_rom['components'][0], 'cramfs': cram_files, 'rust': rust_dem, 'hermes': hbc_res}))
`);
    assert.equal(pyRes.romfs.format, 'romfs');
    assert.equal(pyRes.romfs.filesystem.files, 2);
    assert.equal(pyRes.cramfs.hi, 'IG5_CRAMFS_DECOMPRESSED_OK');
    assert.equal(pyRes.rust, 'core::fmt::write');
    assert.equal(pyRes.hermes.hermesVersion, 96);
    assert.equal(pyRes.hermes.functionCount, 12);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Pillar 4: Unicorn OS emulator (Linux ELF64 syscalls) and live Windows PE-sieve scanner', async () => {
  // Build a genuine minimal Linux ELF64 x86-64 binary calling write(1, "HELLO_IG5\n", 10) + exit(7)
  const msg = Buffer.from('HELLO_IG5\n');
  // Code at VA 0x401000:
  // b8 01 00 00 00        mov eax, 1 (sys_write)
  // bf 01 00 00 00        mov edi, 1 (stdout)
  // 48 be <addr 0x401040> mov rsi, 0x401040
  // ba 0a 00 00 00        mov edx, 10
  // 0f 05                 syscall
  // b8 3c 00 00 00        mov eax, 60 (sys_exit)
  // bf 07 00 00 00        mov edi, 7
  // 0f 05                 syscall
  const code = Buffer.concat([
    Buffer.from([0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00, 0x48, 0xbe]),
    Buffer.from([0x40, 0x10, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0xba, 0x0a, 0x00, 0x00, 0x00, 0x0f, 0x05]),
    Buffer.from([0xb8, 0x3c, 0x00, 0x00, 0x00, 0xbf, 0x07, 0x00, 0x00, 0x00, 0x0f, 0x05]),
  ]);
  const elf = Buffer.alloc(0x1100);
  // ELF64 header
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).copy(elf, 0);
  elf.writeUInt16LE(2, 16); // ET_EXEC
  elf.writeUInt16LE(0x3e, 18); // EM_X86_64
  elf.writeUInt32LE(1, 20);
  elf.writeBigUInt64LE(0x401000n, 24); // e_entry
  elf.writeBigUInt64LE(64n, 32); // e_phoff
  elf.writeUInt16LE(64, 52); // e_ehsize
  elf.writeUInt16LE(56, 54); // e_phentsize
  elf.writeUInt16LE(1, 56); // e_phnum
  // PT_LOAD at offset 64: file off 0x1000 -> vaddr 0x401000, size 0x100
  elf.writeUInt32LE(1, 64); // PT_LOAD
  elf.writeUInt32LE(5, 68); // PF_R | PF_X
  elf.writeBigUInt64LE(0x1000n, 72);
  elf.writeBigUInt64LE(0x401000n, 80);
  elf.writeBigUInt64LE(0x401000n, 88);
  elf.writeBigUInt64LE(0x100n, 96);
  elf.writeBigUInt64LE(0x100n, 104);
  elf.writeBigUInt64LE(0x1000n, 112);
  code.copy(elf, 0x1000);
  msg.copy(elf, 0x1040);

  const emuRes = await runOsEmulate({}, { raw_hex: elf.toString('hex') });
  assert.equal(emuRes.ok, true);
  assert.equal(emuRes.os, 'linux');
  assert.equal(emuRes.stdout, 'HELLO_IG5\n');
  assert.equal(emuRes.exitCode, 7);
  assert.ok(emuRes.syscalls.some(s => s.name === 'write'));

  if (process.platform === 'win32') {
    const sieve = await runPeSieveScan({}, { pid: process.pid });
    assert.equal(sieve.ok, true);
    assert.ok(sieve.modulesCount > 5);
    assert.ok(sieve.regionsScanned > 10);
  }
});

test('Pillar 5: SiMBA linear MBA simplifier, Triton+MBA pipeline, and 5000-function BSim/Ghidriff semantic diff', async () => {
  const mba = runPy(`
import json, sys
sys.path.insert(0, 'worker')
import mba_simplifier
cases = [
    mba_simplifier.simplify_mba_expr('2*(x & y) + (x ^ y)', 64),
    mba_simplifier.simplify_mba_expr('3*(x ^ y) + 6*(x & y) - 2*(x | y) - 2*(x & y)', 64),
    mba_simplifier.simplify_mba_expr('(x | y) + (x & y)', 32),
    mba_simplifier.simplify_mba_expr('(x & ~y) - (~x & y)', 64),
    mba_simplifier.simplify_mba_expr('(x * y) + 1', 32),  # non-linear must NOT be falsely simplified!
]
print(json.dumps(cases))
`);
  assert.equal(mba[0].simplified, 'x + y');
  assert.equal(mba[0].verified, true);
  assert.equal(mba[1].simplified, 'x + y');
  assert.equal(mba[1].verified, true);
  assert.equal(mba[2].simplified, 'x + y');
  assert.equal(mba[3].simplified, 'x - y');
  assert.equal(mba[4].changed, false);

  // Real bundled Triton + SiMBA MBA pipeline on x64 obfuscated `x + y`
  // win64: rcx=x, rdx=y
  // mov rax, rcx (48 89 c8); xor rax, rdx (48 31 d0); mov r8, rcx (49 89 c8); and r8, rdx (49 21 d0);
  // shl r8, 1 (49 d1 e0); add rax, r8 (4c 01 c0); ret (c3)
  const obfHex = '4889c84831d04989c84921d049d1e04c01c0c3';
  const deobf = await runDeobfPipeline({}, { op: 'triton_mba', code_hex: obfHex, abi: 'win64', bits: 64 });
  assert.equal(deobf.ok, true);
  assert.equal(deobf.simplifiedExpression, 'x + y');
  assert.equal(deobf.equivalenceVerified, true);

  // 5000-function BSim/Ghidriff large-binary diff + patchSummary
  const mk = (n, prefix) => ({
    functions: Array.from({ length: n }, (_, i) => ({
      ea: '0x' + (0x1000 + i * 16).toString(16),
      name: i === 5 ? 'check_buffer_bounds' : `sub_${i}`,
      semantic_hash: i < n - 10 ? `same-${i}` : `${prefix}-${i}`,
      bytes_hash: `${prefix}-b-${i}`,
      instructions: 8 + (i % 5),
      size: 32,
      mnemonics: { mov: 3, cmp: 2, jne: 1, add: 1, ret: 1 },
      topology: ['b0->b1', 'b1->ret'],
      constants: [i === 5 && prefix === 'R' ? '0x200' : '0x100'],
      strings: [],
      calls: [],
      call_degree: i % 4,
      blocks: [{ start: '0x1000', end: '0x1020', insns: 8, hash: `${prefix}-${i}` }],
    })),
  });
  const bigDiff = compareSemantics(mk(5000, 'L'), mk(5000, 'R'));
  assert.equal(bigDiff.summary.largeBinaryIndexed, true);
  assert.ok(bigDiff.summary.matched >= 4990);
  assert.ok(bigDiff.patchSummary.markdown.includes('IG5 Patch Diff Summary'));
});

test('Pillar 6: Equiv verifier (pass + counterexample), ImHex .hexpat evaluator, and Tenet TraceTimeline', async () => {
  // 1. Decompile-Compile-Verify on real x64 machine code: win64 `return (x ^ y) + 0x10`
  // 48 89 c8 (mov rax, rcx); 48 31 d0 (xor rax, rdx); 48 83 c0 10 (add rax, 0x10); c3 (ret)
  const fnHex = '4889c84831d04883c010c3';
  const passV = await runEquivVerify({}, {
    verify: { code_hex: fnHex, abi: 'win64', bits: 64, arg_count: 2, candidate: '(x ^ y) + 0x10', random_count: 20 },
  });
  assert.equal(passV.ok, true);
  assert.equal(passV.equivalenceVerified, true);
  assert.equal(passV.vectorsFailed, 0);

  const failV = await runEquivVerify({}, {
    verify: { code_hex: fnHex, abi: 'win64', bits: 64, arg_count: 2, candidate: '(x + y) + 0x10', random_count: 10 },
  });
  assert.equal(failV.ok, true);
  assert.equal(failV.equivalenceVerified, false);
  assert.ok(failV.counterexamples.length > 0);

  // 2. ImHex .hexpat preset parsing real PE DOS header bytes
  const dos = Buffer.alloc(64);
  dos.write('MZ', 0, 'ascii');
  dos.writeUInt32LE(0x100, 60);
  const parsed = evaluateHexpat('', dos, { preset: 'pe_dos_nt' });
  assert.equal(parsed.ok, true);
  assert.equal(parsed.fields.find(f => f.name === 'dos.e_magic').value, 'MZ');
  assert.equal(parsed.fields.find(f => f.name === 'dos.e_lfanew').value, 0x100);
  assert.ok(Object.keys(HEXPAT_PRESETS).length >= 5);

  // 3. Tenet Time-Travel TraceTimeline back-trace queries
  const tl = buildTraceTimeline([
    { ea: '0x1000', disasm: 'mov rax, 0x10', regs: { rax: '0x10', rbx: '0x0' }, memWrites: [] },
    { ea: '0x1007', disasm: 'mov [0x7000], rax', regs: { rax: '0x10', rbx: '0x0' }, memWrites: [{ addr: '0x7000', size: 8, hex: '1000000000000000' }] },
    { ea: '0x100b', disasm: 'mov rbx, 0x20', regs: { rax: '0x10', rbx: '0x20' }, memWrites: [] },
    { ea: '0x1012', disasm: 'add rax, rbx', regs: { rax: '0x30', rbx: '0x20' }, memReads: [{ addr: '0x7000', size: 8 }] },
  ]);
  assert.equal(tl.stateAt(2).regs.rbx, '0x20');
  assert.equal(tl.lastWriteToRegister('rax', 3).step, 0);
  assert.equal(tl.lastWriteToRegister('rax', 4).step, 3);
  assert.equal(tl.lastWriteToMemory('0x7004', 4).step, 1);
  assert.equal(tl.summary().totalMemoryWrites, 1);
});

test('MCP Stdio end-to-end: v2 tools work without pre-opened Ghidra session', async () => {
  const { spawn } = await import('node:child_process');
  const readline = await import('node:readline');
  const srv = spawn(process.execPath, [path.join(ROOT, 'mcp_server.js'), '--toolset', 'full', '--approval-policy', 'auto'], {
    cwd: ROOT,
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });
  let seq = 0;
  const pending = new Map();
  const rl = readline.createInterface({ input: srv.stdout });
  rl.on('line', (line) => {
    if (!line.trim().startsWith('{')) return;
    const msg = JSON.parse(line);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(JSON.stringify(msg.error)));
      else resolve(msg.result);
    }
  });
  const rpc = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++seq;
    pending.set(id, { resolve, reject });
    srv.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });
  try {
    await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'ig5-v2-test', version: '1.0' } });
    srv.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
    const eqRes = await rpc('tools/call', {
      name: 'ig5_emulate',
      arguments: {
        mode: 'verify_equiv',
        verify: { code_hex: '4889c84831d04883c010c3', abi: 'win64', bits: 64, arg_count: 2, candidate: '(x ^ y) + 0x10', random_count: 8 },
      },
    });
    assert.notEqual(eqRes.isError, true);
    assert.equal(JSON.parse(eqRes.content[0].text).equivalenceVerified, true);
  } finally {
    try { srv.kill(); } catch {}
  }
});
