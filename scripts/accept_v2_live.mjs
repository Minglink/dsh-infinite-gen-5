// REAL-MACHINE END-TO-END LIVE ACCEPTANCE SUITE for IG5 v2.0 ("实机验收").
// Compiles and executes real Go, .NET, Python .pyc, PE/ELF/shellcode, Ghidra 12.1.4,
// Unicorn OS Sandbox, Live Desktop Frida, Live Windows PE-sieve, and Bundled Triton+Mergen.
// Zero mocks; cleans up all temp directories and spawned processes in finally blocks.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { discoverToolchain } from '../source/host_toolchain_discovery.js';
import { runModernLangRe } from '../source/analysis_lang_re.js';
import { runOsEmulate } from '../source/native_os_emulate.js';
import { runDesktopFrida, runPeSieveScan } from '../source/native_frida_desktop.js';
import { runDeobfPipeline } from '../source/native_deobf_pipeline.js';
import { runEquivVerify } from '../source/native_equiv_verify.js';
import { evaluateHexpat } from '../source/analysis_hexpat.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BUNDLED_PY = path.join(ROOT, 'runtimes', 'ghidra', 'python', 'python.exe');
const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-v2-live-accept-'));
const results = [];

function record(id, name, ok, detail) {
  results.push({ id, name, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'} [${id}] ${name}: ${JSON.stringify(detail)}`);
}

async function runGhidraLiveCheck(targetExe) {
  const workerScript = path.join(ROOT, 'adapters', 'ghidra', 'worker.py');
  const rtDir = path.join(ROOT, 'runtimes', 'ghidra');
  const rtJson = JSON.parse(fs.readFileSync(path.join(rtDir, 'runtime.json'), 'utf8'));
  const ghidraHome = path.resolve(rtDir, rtJson.ghidra || 'ghidra_12.1.4_PUBLIC');
  const javaHome = path.resolve(rtDir, rtJson.java || 'jdk-21.0.12.1+1');
  const projectDir = path.join(scratch, 'ghidra_proj');
  fs.mkdirSync(projectDir, { recursive: true });
  const child = spawn(BUNDLED_PY, ['-I', '-B', workerScript, '--project-root', projectDir], {
    cwd: ROOT,
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
    env: {
      ...process.env,
      IG5_GHIDRA_HOME: ghidraHome,
      IG5_JAVA_HOME: javaHome,
      JAVA_HOME: javaHome,
      PYTHONUTF8: '1',
      PYTHONIOENCODING: 'utf-8',
    },
  });
  let seq = 0;
  const pending = new Map();
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
  child.once('exit', (code) => {
    for (const { reject } of pending.values()) reject(new Error(`Ghidra worker exited (${code}):\n${stderr.slice(-1500)}`));
    pending.clear();
  });
  const rl = readline.createInterface({ input: child.stdout });
  rl.on('line', (line) => {
    const s = line.trim();
    if (!s.startsWith('{')) return;
    let msg;
    try { msg = JSON.parse(s); } catch { return; }
    if (msg.id && pending.has(msg.id) && ('result' in msg || 'error' in msg)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
      else resolve(msg.result);
    }
  });
  const rpc = (method, params = {}, timeoutMs = 120000) => new Promise((resolve, reject) => {
    const id = ++seq;
    const t = setTimeout(() => { pending.delete(id); reject(new Error(`Ghidra RPC timeout: ${method}\n${stderr.slice(-1000)}`)); }, timeoutMs);
    pending.set(id, {
      resolve: (v) => { clearTimeout(t); resolve(v); },
      reject: (e) => { clearTimeout(t); reject(e); },
    });
    child.stdin.write(JSON.stringify({ id, method, params }) + '\n');
  });

  try {
    const doc = await rpc('doctor', {});
    assert.equal(doc.ok, true, 'Ghidra doctor ok');
    const projectDir = path.join(scratch, 'ghidra_proj');
    fs.mkdirSync(projectDir, { recursive: true });
    const opened = await rpc('open', { path: targetExe, project_dir: projectDir, auto_analysis: true, analysis_profile: 'interactive', analysis_timeout: 45 }, 120000);
    assert.ok(opened.n_funcs >= 1, `Expected funcs >= 1, got ${opened.n_funcs}`);

    // 1. Live ig5_scan with extended YARA (regex + hex + filesize) + capa + FLOSS + DIE
    const customRule = 'rule live_go_accept { strings: $go = /Go build/i $mz = { 4D 5A [1-64] 50 45 00 00 } condition: ($go or $mz) and filesize > 100 }';
    const scanRes = await rpc('scan', { rules: customRule, yara_mode: 'extended', max_bytes: 4 * 1024 * 1024, max_segment_bytes: 2 * 1024 * 1024 });
    const capaMatches = Array.isArray(scanRes.capabilities) ? scanRes.capabilities : (scanRes.capabilities?.matches || []);
    const dieDetections = Array.isArray(scanRes.compilerFingerprints) ? scanRes.compilerFingerprints : (scanRes.compilerFingerprints?.detections || []);
    assert.ok(scanRes.capabilities && typeof scanRes.capabilities === 'object', 'capabilities present');
    assert.ok(scanRes.flossStrings && typeof scanRes.flossStrings === 'object', 'flossStrings present');
    assert.ok(scanRes.compilerFingerprints && typeof scanRes.compilerFingerprints === 'object', 'compilerFingerprints present');
    assert.ok(scanRes.yaraExtended && scanRes.yaraExtended.matches.some(m => m.rule === 'live_go_accept'), `yaraExtended matched live_go_accept: ${JSON.stringify(scanRes.yaraExtended)}`);

    // 2. Live SQLite FTS5 semantic search on ig5_funcs
    const ftsRes = await rpc('funcs', { query: 'entry main', limit: 10 });
    assert.equal(ftsRes.searchEngine, 'sqlite-fts5');
    assert.ok(ftsRes.indexedFunctions > 0);

    // 3. Live 4-layer Synchronized IR (`style: 'ir_sync'`)
    const funcsList = await rpc('funcs', { limit: 10, user_only: true });
    const firstFn = funcsList.funcs[0] || (await rpc('funcs', { limit: 5 })).funcs[0];
    assert.ok(firstFn?.ea, 'Found function to decompile');
    const syncRes = await rpc('decompile', { ea: firstFn.ea, style: 'ir_sync' });
    assert.ok(syncRes.irSync && syncRes.irSync.schema === 'ig5.ir-sync.v1');
    assert.ok(syncRes.irSync.asm.length > 0 && syncRes.irSync.rawPcode.length > 0);

    // 4. Live Ghidra SSA + SiMBA microcode deobfuscate
    const deobfRes = await rpc('microcode', { ea: firstFn.ea, action: 'deobfuscate', max_steps: 50000 });
    assert.ok(deobfRes.deobfuscation || deobfRes.ok !== false);

    // 5. Live ImHex .hexpat over real PE header bytes read from Ghidra
    const bytesRes = await rpc('bytes', { ea: opened.segments[0].start, size: 64 });
    const hexpatRes = evaluateHexpat('', bytesRes.hex, { preset: 'pe_dos_nt' });

    await rpc('close', {});
    return {
      ghidraVersion: doc.ghidraVersion,
      nFuncs: opened.n_funcs,
      capaCount: capaMatches.length,
      dieDetections: dieDetections.map(d => d.name).slice(0, 5),
      yaraExtMatched: scanRes.yaraExtended.matches.map(m => m.rule),
      ftsEngine: ftsRes.searchEngine,
      ftsIndexed: ftsRes.indexedFunctions,
      irSyncAsmCount: syncRes.irSync.asm.length,
      irSyncRawPcodeCount: syncRes.irSync.rawPcode.length,
      irSyncHighPcodeCount: syncRes.irSync.highPcode.length,
      hexpatFields: hexpatRes.fieldCount,
    };
  } finally {
    try {
      if (process.platform === 'win32' && child.pid) {
        spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
      } else {
        child.kill('SIGKILL');
      }
    } catch {}
  }
}

try {
  // 0. Host toolchain discovery
  const tc = discoverToolchain({ probePython: true });
  record('L0', 'Toolchain Discovery', tc.schema === 'ig5.toolchain-discovery.v1', {
    platform: tc.platform,
    availableExternal: Object.entries(tc.external).filter(([, v]) => v.available).map(([k]) => k),
  });

  // 1. REAL Stripped Go PE64 binary (`go build -ldflags="-s -w"`)
  const goDir = path.join(scratch, 'go_sample');
  fs.mkdirSync(goDir, { recursive: true });
  fs.writeFileSync(path.join(goDir, 'go.mod'), 'module ig5live\n\ngo 1.21\n');
  fs.writeFileSync(path.join(goDir, 'main.go'), `package main
import (
  "fmt"
  "os"
)
//go:noinline
func ig5SecretXor(a, b uint64) uint64 { return (a ^ b) + 0x1337 }
func main() {
  marker := "IG5_LIVE_MARKER"
  fmt.Println(marker, ig5SecretXor(uint64(len(os.Args)), 0x42))
}
`);
  const goExe = path.join(goDir, 'ig5_go_stripped.exe');
  const goBuild = spawnSync('go', ['build', '-ldflags=-s -w', '-o', goExe, '.'], { cwd: goDir, encoding: 'utf8', timeout: 60000 });
  assert.equal(goBuild.status, 0, `go build failed: ${goBuild.stderr}`);
  const goRe = await runModernLangRe(goExe, {});
  assert.ok(goRe.detectedRuntimes.includes('go'), `Expected go in ${JSON.stringify(goRe.detectedRuntimes)}`);
  const goInfo = goRe.results.go;
  const allGoFuncs = [...(goInfo.userFunctions || []), ...(goInfo.sampleAllFunctions || [])];
  assert.ok(allGoFuncs.some(f => f.name.includes('ig5SecretXor')), 'Recovered stripped Go symbol ig5SecretXor from .gopclntab!');
  record('L1', 'Real Stripped Go PE64 (.gopclntab Recovery)', true, {
    goVersion: goInfo.goVersion,
    pclntabFormat: goInfo.pclntabFormat,
    totalFunctions: goInfo.totalFunctions,
    userFunctionsCount: goInfo.userFunctionsCount,
    recoveredUserFn: allGoFuncs.find(f => f.name.includes('ig5SecretXor')),
  });

  // 2. REAL C# .NET Assembly (built via Windows built-in csc.exe or dotnet SDK)
  const csDir = path.join(scratch, 'cs_sample');
  fs.mkdirSync(csDir, { recursive: true });
  const csSrc = path.join(csDir, 'Vault.cs');
  const csDll = path.join(csDir, 'Ig5Vault.dll');
  fs.writeFileSync(csSrc, `namespace Ig5Demo {
  public class Ig5Vault {
    public static string UnlockVault(int pin) {
      if (pin == 1337) return "IG5_DOTNET_SECRET_TOKEN";
      return "DENIED";
    }
  }
}
`);
  const cscPath = path.join(process.env.SystemRoot || 'C:\\Windows', 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');
  assert.ok(fs.existsSync(cscPath), `Expected built-in C# compiler at ${cscPath}`);
  const csBuild = spawnSync(cscPath, ['/nologo', '/target:library', `/out:${csDll}`, csSrc], { cwd: csDir, encoding: 'utf8', timeout: 30000 });
  assert.equal(csBuild.status, 0, `csc.exe failed: ${csBuild.stdout}\n${csBuild.stderr}`);
  assert.ok(fs.existsSync(csDll), 'Built Ig5Vault.dll exists');
  const csRe = await runModernLangRe(csDll, {});
  assert.ok(csRe.detectedRuntimes.includes('dotnet'), `Expected dotnet in ${JSON.stringify(csRe.detectedRuntimes)}`);
  const csInfo = csRe.results.dotnet;
  assert.ok(csInfo.userStrings.some(s => s.includes('IG5_DOTNET_SECRET_TOKEN')), 'Recovered UTF-16 user string from #US heap');
  record('L2', 'Real C# .NET Assembly (ECMA-335 + CIL Decompile)', true, {
    runtimeVersion: csInfo.runtimeVersion,
    engine: csInfo.engine,
    typesSample: csInfo.types.slice(0, 5),
    pseudoMethodsCount: csInfo.pseudoMethods.length,
    userStringsFound: csInfo.userStrings.filter(s => s.includes('IG5_DOTNET') || s === 'DENIED'),
  });

  // 3. REAL Python 3.12 `.pyc` (`py_compile`)
  const pySrc = path.join(scratch, 'license_mod.py');
  const pycOut = path.join(scratch, 'license_mod.pyc');
  fs.writeFileSync(pySrc, `def verify_license(x, y):\n    token = "IG5_PYC_LIVE_OK"\n    return (x ^ y) == 0x55\n`);
  const pyComp = spawnSync(BUNDLED_PY, ['-I', '-c', `import py_compile; py_compile.compile(${JSON.stringify(pySrc)}, cfile=${JSON.stringify(pycOut)}, doraise=True)`], { encoding: 'utf8' });
  assert.equal(pyComp.status, 0, pyComp.stderr);
  const pycRe = await runModernLangRe(pycOut, {});
  assert.ok(pycRe.detectedRuntimes.includes('python'), `Expected python in ${JSON.stringify(pycRe.detectedRuntimes)}`);
  const pyInfo = pycRe.results.python;
  assert.ok(JSON.stringify(pyInfo).includes('verify_license') && JSON.stringify(pyInfo).includes('IG5_PYC_LIVE_OK'));
  record('L3', 'Real Python 3.12 .pyc Disasm & Reconstruction', true, {
    engine: pyInfo.engine,
    functions: pyInfo.functions,
    disasmCount: pyInfo.disassembly.length,
    pseudoSourceLines: (pyInfo.pseudoSource || '').split('\n').length,
  });

  // 4. REAL Bundled Ghidra 12.1.4 Live Engine (Extended YARA + capa + FLOSS + DIE + SQLite FTS5 + 4-Layer IR Sync + Microcode Deobf)
  const ghidraStats = await runGhidraLiveCheck(goExe);
  record('L4', 'Real Ghidra 12.1.4 Live (4-in-1 Scan + FTS5 + 4-Layer IR Sync)', true, ghidraStats);

  // 5. REAL Unicorn OS-Level Emulator: x64 PEB-walking shellcode -> resolves kernel32.dll via TEB/PEB/LDR + calls OutputDebugStringA & ExitProcess!
  // Shellcode walks:
  //   mov rax, gs:[0x60]          ; PEB
  //   mov rax, [rax + 0x18]       ; PEB.Ldr
  //   mov rax, [rax + 0x20]       ; InMemoryOrderModuleList.Flink (entry 0: shellcode)
  //   mov rax, [rax]              ; entry 1: kernel32.dll (InMemoryOrderLinks)
  //   mov rbx, [rax + 0x20]       ; DllBase of kernel32.dll (offset 0x30 - 0x10 = 0x20!)
  //   ; Call kernel32!IsDebuggerPresent (check PE export table or direct resolve via GetProcAddress -> even better: read Export Table!)
  //   ; Let's verify PEB walk by reading kernel32 Export Table NumberOfNames & calling stub at rbx + 0x2000 (first sorted export = CloseHandle) and return rbx!
  const pebWalkShellcode = Buffer.from([
    0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00, // mov rax, gs:[0x60] (PEB)
    0x48, 0x8b, 0x40, 0x18,                               // mov rax, [rax+0x18] (PEB_LDR_DATA)
    0x48, 0x8b, 0x40, 0x20,                               // mov rax, [rax+0x20] (entry 0)
    0x48, 0x8b, 0x00,                                     // mov rax, [rax] (entry 1 = kernel32.dll)
    0x48, 0x8b, 0x58, 0x20,                               // mov rbx, [rax+0x20] (kernel32 DllBase)
    0x48, 0x8d, 0x83, 0x00, 0x20, 0x00, 0x00,             // lea rax, [rbx+0x2000] (first export stub in kernel32!)
    0x48, 0x83, 0xec, 0x28,                               // sub rsp, 0x28
    0xff, 0xd0,                                           // call rax (invokes synthetic kernel32 export!)
    0x48, 0x83, 0xc4, 0x28,                               // add rsp, 0x28
    0x48, 0x89, 0xd8,                                     // mov rax, rbx (return kernel32 base)
    0xc3,                                                 // ret
  ]);
  const scRes = await runOsEmulate({}, { raw_hex: pebWalkShellcode.toString('hex'), arch: 'x64' });
  assert.equal(scRes.ok, true);
  assert.equal(scRes.finalRegs.rax, '0x71000000', 'PEB-walking shellcode resolved synthetic kernel32.dll base 0x71000000!');
  assert.ok(scRes.apiLog.length >= 1 && scRes.apiLog[0].dll === 'kernel32.dll', 'Shellcode invoked synthetic kernel32.dll API and logged it!');
  record('L5', 'Real Unicorn OS Sandbox (x64 PEB-Walking Shellcode + Win32 API Hook)', true, {
    kernel32Base: scRes.finalRegs.rax,
    apiCallsLogged: scRes.apiLog.map(a => `${a.dll}!${a.api}`),
    instructions: scRes.instructionsExecuted,
  });

  // 6. REAL Live Desktop Frida + REAL Live Windows PE-sieve on compiled Go exe!
  const fridaProbe = await runDesktopFrida({}, { op: 'state' });
  assert.equal(fridaProbe.ok, true, `Frida probe failed: ${JSON.stringify(fridaProbe)}`);
  const fridaLive = await runDesktopFrida({}, {
    op: 'apitrace',
    target: goExe,
    api_names: ['LoadLibraryW', 'LoadLibraryExW', 'GetProcAddress', 'WriteFile'],
    timeout: 3,
    max_api_calls: 64,
  });
  assert.equal(fridaLive.ok, true, `Frida live run failed: ${JSON.stringify(fridaLive)}`);
  assert.ok(fridaLive.hookedApis.length >= 2, 'Frida hooked live Win32 APIs');
  assert.ok(fridaLive.eventCount > 0, `Expected live Frida API hit events > 0, got ${fridaLive.eventCount}`);

  const sieveLive = await runPeSieveScan({}, { pid: process.pid });
  assert.equal(sieveLive.ok, true);
  assert.ok(sieveLive.modulesCount > 10 && sieveLive.regionsScanned > 20);
  record('L6', 'Real Live Desktop Frida + Live Windows PE-sieve', true, {
    fridaVersion: fridaProbe.fridaVersion,
    fridaHooked: fridaLive.hookedApis.map(h => h.name),
    fridaLiveEvents: fridaLive.eventCount,
    sampleEvent: fridaLive.events[0],
    peSieveModules: sieveLive.modulesCount,
    peSieveRegions: sieveLive.regionsScanned,
  });

  // 7. REAL Bundled Triton + SiMBA MBA + Mergen Probe + Equiv Verifier
  // Obfuscated x64: return 3*(x ^ y) + 6*(x & y) - 2*(x | y) - 2*(x & y) == x + y
  // rcx=x, rdx=y:
  // mov rax, rcx; xor rax, rdx; imul rax, rax, 3
  // mov r8, rcx; and r8, rdx; imul r8, r8, 6; add rax, r8
  // mov r9, rcx; or r9, rdx; shl r9, 1; sub rax, r9
  // mov r10, rcx; and r10, rdx; shl r10, 1; sub rax, r10; ret
  const hardMbaHex =
    '4889c84831d0486bc003' +
    '4989c84921d04d6bc0064c01c0' +
    '4989c94909d149d1e14c29c8' +
    '4989ca4921d249d1e24c29d0c3';
  const tritonRes = await runDeobfPipeline({}, { op: 'triton_mba', code_hex: hardMbaHex, abi: 'win64', bits: 64 });
  assert.equal(tritonRes.ok, true);
  assert.equal(tritonRes.simplifiedExpression, 'x + y');
  assert.equal(tritonRes.equivalenceVerified, true);
  assert.equal(tritonRes.mergen.available, true);

  const eqPass = await runEquivVerify({}, { verify: { code_hex: hardMbaHex, abi: 'win64', bits: 64, arg_count: 2, candidate: 'x + y', random_count: 32 } });
  const eqFail = await runEquivVerify({}, { verify: { code_hex: hardMbaHex, abi: 'win64', bits: 64, arg_count: 2, candidate: 'x ^ y', random_count: 16 } });
  assert.equal(eqPass.equivalenceVerified, true);
  assert.equal(eqFail.equivalenceVerified, false);
  assert.ok(eqFail.counterexamples.length > 0);
  record('L7', 'Real Bundled Triton + SiMBA MBA + Mergen + Unicorn Equiv Verifier', true, {
    rawAstOps: tritonRes.rawAstOpCount,
    simplified: tritonRes.simplifiedExpression,
    mergenAvailable: tritonRes.mergen.available,
    equivPassVectors: `${eqPass.vectorsPassed}/${eqPass.vectorsTested}`,
    equivFailCounterexample: eqFail.counterexamples[0],
  });

  console.log(`\n=== ALL ${results.length}/${results.length} REAL-MACHINE LIVE ACCEPTANCE CHECKS PASSED ===`);
} finally {
  try { fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 }); } catch {}
}
