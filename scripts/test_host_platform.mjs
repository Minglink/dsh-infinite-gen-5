// Structural tests use non-executable ELF headers. They do not claim ARM64 native execution.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { hostPlatform } from '../source/host_platform.js';
import { runtimeConfiguration } from '../engine_runtime.js';

const source = fileURLToPath(new URL('..', import.meta.url));
const scratch = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'ig5-platform-'));
const relocated = path.join(scratch, '中文 离线插件');
const root = path.join(relocated, 'runtimes', 'linux-arm64');
const pack = path.join(root, 'ghidra');
const pass = label => console.log('PASS', label);
function write(file, body = 'fixture\n') {
  fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, body);
  if (Buffer.isBuffer(body) && body.readUInt32BE(0) === 0x7f454c46) fs.chmodSync(file, 0o755);
}
function elf(machine = 183) {
  const value = Buffer.alloc(512);
  value.writeUInt32BE(0x7f454c46, 0); value[4] = 2; value[5] = 1; value[6] = 1;
  value.writeUInt16LE(3, 16); value.writeUInt16LE(machine, 18); value.writeUInt32LE(1, 20);
  value.writeUInt16LE(64, 52); return value;
}
const raw = {
  schemaVersion: 1, engine: 'ghidra', platform: 'linux-arm64', libc: 'glibc', minGlibc: '2.17',
  version: '12.1.4', pythonVersion: '3.12', pythonExe: 'python/bin/python3',
  pythonLibrary: 'python/lib/libpython3.12.so.1.0', pythonStdlib: 'python/lib/python3.12',
  pythonModules: 'python/lib/python3.12/site-packages',
  jpypeLibrary: 'python/lib/python3.12/site-packages/_jpype.cpython-312-aarch64-linux-gnu.so',
  javaHome: 'jdk', ghidraHome: 'ghidra',
};
write(path.join(pack, 'runtime.json'), JSON.stringify(raw));
for (const name of [raw.pythonExe, raw.pythonLibrary, raw.jpypeLibrary, 'jdk/bin/java',
  'jdk/lib/server/libjvm.so', 'jdk/lib/jli/libjli.so',
  'ghidra/Ghidra/Features/Decompiler/os/linux_arm_64/decompile']) write(path.join(pack, name), elf());
for (const name of ['os.py', 'site.py', 'encodings/__init__.py']) write(path.join(pack, raw.pythonStdlib, name));
for (const name of ['pyghidra/__init__.py', 'pyghidra/launcher.py', 'jpype/__init__.py', 'packaging/__init__.py', 'org.jpype.jar']) write(path.join(pack, raw.pythonModules, name));
for (const name of ['jdk/lib/modules', 'jdk/jmods/java.base.jmod', 'jdk/legal/LICENSE', 'python/LICENSE.txt',
  'ghidra/LICENSE', 'ghidra/bom.json', 'ghidra/licenses/LICENSE',
  'ghidra/Ghidra/Framework/Utility/lib/Utility.jar', 'ghidra/Ghidra/Features/Base/lib/Base.jar',
  'ghidra/Ghidra/Features/PyGhidra/lib/PyGhidra.jar',
  'ghidra/Ghidra/Processors/x86/data/languages/x86-64.sla']) write(path.join(pack, name));
write(path.join(pack, 'jdk/release'), 'JAVA_VERSION="21.0.12.1"\nOS_ARCH="aarch64"\nOS_NAME="Linux"\n');
write(path.join(pack, 'ghidra/Ghidra/application.properties'), 'application.version=12.1.4\napplication.java.min=21\n');
function inventory() {
  const files = [];
  function visit(directory) {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const file = path.join(directory, entry.name);
      if (entry.isDirectory()) visit(file);
      else if (file !== path.join(root, 'manifest.json')) {
        const bytes = fs.readFileSync(file);
        files.push({ path: path.relative(root, file).replaceAll('\\', '/'), bytes: bytes.length,
          sha256: createHash('sha256').update(bytes).digest('hex') });
      }
    }
  }
  visit(root); write(path.join(root, 'manifest.json'), JSON.stringify({ schemaVersion: 1,
    platform: 'linux-arm64', pluginVersion: '1.0.0', engines: ['ghidra'], files }));
}
inventory();
write(path.join(relocated, 'package.json'), '{"type":"module"}');
write(path.join(relocated, 'engine_runtime.js'), fs.readFileSync(path.join(source, 'engine_runtime.js')));
write(path.join(relocated, 'source/host_platform.js'), fs.readFileSync(path.join(source, 'source/host_platform.js')));
const moved = await import(pathToFileURL(path.join(relocated, 'engine_runtime.js')).href);
const linux = hostPlatform({ platform: 'linux', arch: 'arm64', env: {}, glibcVersion: '2.35' });
const android = hostPlatform({ platform: 'linux', arch: 'arm64', env: { ANDROID_ROOT: '/system' }, glibcVersion: '2.35' });
assert.equal(linux.execution, 'local-node-host'); assert.equal(android.execution, 'android-linux-rootfs');
assert.equal(android.supported, true); assert.equal(android.id, 'linux-arm64');
pass('DSH tool host identity distinguishes Linux ARM64/rootfs from its browser device');

const envKeys = ['IG5_RUNTIME_ROOT', 'IG5_GHIDRA_RUNTIME', 'IG5_X64DBG_RUNTIME'];
const old = Object.fromEntries(envKeys.map(key => [key, process.env[key]]));
for (const key of envKeys) delete process.env[key];
try {
  const cfg = moved.runtimeConfiguration({ home: path.join(scratch, '空 HOME') }, { host: android });
  assert.equal(cfg.runtimeRoot, root); assert.equal(cfg.ghidra.available, true, cfg.ghidra.reason);
  assert.equal(cfg.ghidra.source, 'bundled'); assert.equal(cfg.ghidra.validation, 'structure-and-elf-headers');
  assert.equal(cfg.x64dbg.available, false); assert.match(cfg.x64dbg.reason, /requires a Windows/);
  assert.equal(cfg.ghidra.integrityVerified, false);
  pass('Chinese relocated Linux pack matches ELF/Python/JDK layout and never enables Windows x64dbg');

  fs.renameSync(root, root + '.saved');
  const missing = moved.runtimeConfiguration({}, { host: android });
  assert.equal(missing.ghidra.available, false); assert.equal(missing.ghidra.source, 'bundled');
  assert.match(missing.ghidra.reason, /Missing matching linux-arm64 runtime pack/);
  assert.equal(missing.runtimeRoot, root);
  fs.renameSync(root + '.saved', root);
  const windowsPack = path.join(scratch, 'win32-x64/ghidra');
  write(path.join(windowsPack, 'runtime.json'), JSON.stringify({ schemaVersion: 1,
    engine: 'ghidra', platform: 'win32-x64' }));
  const windowsOnLinux = runtimeConfiguration({ ghidraRuntime: windowsPack }, { host: android });
  assert.equal(windowsOnLinux.ghidra.available, false);
  assert.match(windowsOnLinux.ghidra.reason, /win32-x64.*linux-arm64/);
  pass('missing ARM64 pack is explicit; existing Windows binaries cannot be used as fallback');

  for (const [platform, arch] of [['ios', 'arm64'], ['android', 'arm64'], ['darwin', 'x64']]) {
    const host = hostPlatform({ platform, arch, env: {} });
    const value = moved.runtimeConfiguration({}, { host });
    assert.equal(host.supported, false); assert.equal(value.ghidra.available, false);
    assert.equal(value.x64dbg.available, false);
    assert.match(value.ghidra.reason, platform === 'ios' ? /No validated iOS/ : platform === 'android' ? /Bionic/ : /No matching/);
  }
  pass('iOS unknown-native-host, Android Bionic and unsupported ISA remain explicitly unavailable');

  const linuxX64 = hostPlatform({ platform: 'linux', arch: 'x64', env: {} });
  assert.equal(linuxX64.id, 'linux-x64'); assert.equal(linuxX64.supported, true);
  const packX64 = path.join(relocated, 'runtimes', 'linux-x64', 'ghidra');
  const x64Root = path.join(relocated, 'runtimes', 'linux-x64');
  const rawX64 = {
    schemaVersion: 1, engine: 'ghidra', platform: 'linux-x64',
    version: '12.1.4', pythonVersion: '3.12', pythonExe: 'python/bin/python3.12',
    pythonLibrary: 'python/lib/libpython3.12.so.1.0', pythonStdlib: 'python/lib/python3.12',
    pythonModules: 'python/lib/python3.12/site-packages',
    jpypeLibrary: 'python/lib/python3.12/site-packages/_jpype.cpython-312-x86_64-linux-gnu.so',
    javaHome: 'jdk', ghidraHome: 'ghidra',
  };
  write(path.join(packX64, 'runtime.json'), JSON.stringify(rawX64));
  for (const name of [rawX64.pythonExe, rawX64.pythonLibrary, rawX64.jpypeLibrary, 'jdk/bin/java',
    'jdk/lib/server/libjvm.so',
    'ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile',
    'ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/sleigh']) write(path.join(packX64, name), elf(62));
  for (const name of ['os.py', 'site.py', 'encodings/__init__.py']) write(path.join(packX64, rawX64.pythonStdlib, name));
  for (const name of ['pyghidra/__init__.py', 'pyghidra/launcher.py', 'jpype/__init__.py', 'packaging/__init__.py', 'org.jpype.jar']) write(path.join(packX64, rawX64.pythonModules, name));
  for (const name of ['jdk/lib/modules', 'jdk/jmods/java.base.jmod', 'jdk/legal/LICENSE', 'python/LICENSE.txt',
    'ghidra/LICENSE', 'ghidra/bom.json', 'ghidra/licenses/LICENSE',
    'ghidra/Ghidra/Framework/Utility/lib/Utility.jar', 'ghidra/Ghidra/Features/Base/lib/Base.jar',
    'ghidra/Ghidra/Features/PyGhidra/lib/PyGhidra.jar',
    'ghidra/Ghidra/Processors/x86/data/languages/x86-64.sla']) write(path.join(packX64, name));
  write(path.join(packX64, 'jdk/release'), 'JAVA_VERSION="25.0.5.1"\nOS_ARCH="x86_64"\nOS_NAME="Linux"\n');
  write(path.join(packX64, 'ghidra/Ghidra/application.properties'), 'application.version=12.1.4\napplication.java.min=21\n');
  function inventoryX64() {
    const files = [];
    function visit(directory) {
      for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
        const file = path.join(directory, entry.name);
        if (entry.isDirectory()) visit(file);
        else if (file !== path.join(x64Root, 'manifest.json')) {
          const bytes = fs.readFileSync(file);
          files.push({ path: path.relative(x64Root, file).replaceAll('\\', '/'), bytes: bytes.length,
            sha256: createHash('sha256').update(bytes).digest('hex') });
        }
      }
    }
    visit(x64Root); write(path.join(x64Root, 'manifest.json'), JSON.stringify({ schemaVersion: 1,
      platform: 'linux-x64', pluginVersion: '1.0.0', engines: ['ghidra'], files }));
  }
  inventoryX64();
  const x64Cfg = moved.runtimeConfiguration({ home: path.join(scratch, 'x64-home') }, { host: linuxX64 });
  assert.equal(x64Cfg.ghidra.available, true, x64Cfg.ghidra.reason);
  assert.equal(x64Cfg.ghidra.source, 'bundled');
  assert.equal(x64Cfg.x64dbg.available, false);
  assert.equal(x64Cfg.projectRoot, path.join(scratch, 'x64-home', 'projects'),
    'an explicit visible home keeps its projects directory');
  assert.equal(moved.runtimeConfiguration({ home: path.join(scratch, '.hidden-home') }, { host: linuxX64 }).projectRoot,
    path.join(os.homedir(), 'IG5Projects'),
    'Linux project databases must avoid leading-dot directories rejected by stock Ghidra');
  write(path.join(packX64, rawX64.pythonExe), elf(183)); inventoryX64();
  const wrongX64 = moved.runtimeConfiguration({ home: path.join(scratch, 'x64-home') }, { host: linuxX64 });
  assert.equal(wrongX64.ghidra.available, false);
  write(path.join(packX64, rawX64.pythonExe), elf(62)); inventoryX64();
  pass('Linux x86_64 pack is admitted with optional libjli, selects a visible project root and rejects foreign ELF ISA');

  const darwin = hostPlatform({ platform: 'darwin', arch: 'arm64', env: {} });
  assert.equal(darwin.id, 'darwin-arm64'); assert.equal(darwin.supported, true);
  assert.equal(darwin.execution, 'local-node-host');
  const missingMacPack = moved.runtimeConfiguration({}, { host: darwin });
  assert.equal(missingMacPack.runtimeRoot, path.join(relocated, 'runtimes/darwin-arm64'));
  const macProjectRoot = path.join(os.homedir(), 'Library', 'Application Support', 'DeepSeek Harness', 'IG5', 'projects');
  assert.equal(missingMacPack.projectRoot, macProjectRoot);
  assert.equal(moved.runtimeConfiguration({ home: path.join(scratch, '.hidden-home') }, { host: darwin }).projectRoot,
    macProjectRoot, 'custom hidden state homes must not force Ghidra projects under a leading-dot directory');
  assert.equal(moved.runtimeConfiguration({ projectRoot: path.join(scratch, 'explicit-projects') }, { host: darwin }).projectRoot,
    path.join(scratch, 'explicit-projects'), 'an explicit project root must remain authoritative');
  assert.equal(moved.runtimeConfiguration({}, { host: linux }).projectRoot,
    path.join(os.homedir(), 'IG5Projects'), 'Linux project roots avoid hidden directories rejected by stock Ghidra');
  assert.equal(missingMacPack.ghidra.available, false);
  assert.match(missingMacPack.ghidra.reason, /Missing matching darwin-arm64 runtime pack/);
  assert.equal(missingMacPack.x64dbg.available, false);
  assert.match(missingMacPack.x64dbg.reason, /requires a Windows/);
  pass('macOS ARM64 is a supported host, but absent native packs never fall back to Linux/Windows');

  for (const glibcVersion of [null, '2.16']) {
    const value = moved.runtimeConfiguration({}, { host: hostPlatform({ platform: 'linux', arch: 'arm64', env: {}, glibcVersion }) });
    assert.equal(value.ghidra.available, false); assert.match(value.ghidra.reason, /glibc/);
  }
  pass('glibc compatibility is checked rather than assuming every Linux ARM64 host matches');

  const python = path.join(pack, raw.pythonExe);
  write(python, elf(62));
  let value = moved.runtimeConfiguration({}, { host: linux });
  assert.equal(value.ghidra.available, false); assert.match(value.ghidra.reason, /expected Linux ELF64/);
  write(python, elf());
  const header = elf(); header[4] = 1; write(path.join(pack, raw.jpypeLibrary), header);
  value = moved.runtimeConfiguration({}, { host: linux });
  assert.equal(value.ghidra.available, false); assert.match(value.ghidra.reason, /JPype native extension/);
  write(path.join(pack, raw.jpypeLibrary), elf());
  const manifest = path.join(pack, 'runtime.json');
  write(manifest, JSON.stringify({ ...raw, pythonModules: '../escape' })); inventory();
  value = moved.runtimeConfiguration({}, { host: linux });
  assert.equal(value.ghidra.available, false); assert.match(value.ghidra.reason, /contained relative path/);
  write(manifest, JSON.stringify(raw)); inventory();
  pass('wrong ISA/ELF class and runtime path escape are rejected');

  fs.renameSync(path.join(pack, 'ghidra/Ghidra/Features/Decompiler/os/linux_arm_64/decompile'), python + '.decompile.saved');
  value = moved.runtimeConfiguration({}, { host: linux });
  assert.equal(value.ghidra.available, false); assert.match(value.ghidra.reason, /native decompiler/);
  fs.renameSync(python + '.decompile.saved', path.join(pack, 'ghidra/Ghidra/Features/Decompiler/os/linux_arm_64/decompile'));
  pass('a Java/Python-only pack is unavailable when native decompilation is missing');

  const read = fs.readFileSync;
  fs.readFileSync = function(file, ...args) {
    assert.doesNotMatch(String(file), /\.(?:so|jar|jmod|sla)$/i, 'startup must not read whole binaries');
    return read.call(this, file, ...args);
  };
  try { assert.equal(moved.runtimeConfiguration({}, { host: linux }).ghidra.available, true); }
  finally { fs.readFileSync = read; }
  pass('ELF startup validation reads small headers without full runtime hashing');
  console.log('Host platform structural tests passed; no ARM64 binary executed. Artifacts:', scratch);
} finally {
  for (const key of envKeys) old[key] === undefined ? delete process.env[key] : process.env[key] = old[key];
}
