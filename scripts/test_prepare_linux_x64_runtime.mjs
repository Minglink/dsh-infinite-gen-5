// Self-contained synthetic ELF fixtures: no Ghidra/JDK/Python download or execution.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { prepareLinuxX64Runtime } from './prepare_linux_x64_runtime.mjs';
import { readRuntime } from '../engine_runtime.js';
import { hostPlatform } from '../source/host_platform.js';

const scratch = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'ig5-prepare-linux-x64-'));
const owner = fs.statSync(scratch);
const script = fileURLToPath(new URL('./prepare_linux_x64_runtime.mjs', import.meta.url));
const packageVersion = JSON.parse(fs.readFileSync(fileURLToPath(new URL('../package.json', import.meta.url)), 'utf8')).version;
const host = hostPlatform({ platform: 'linux', arch: 'x64', env: {} });
const pass = title => console.log('PASS', title);
const keys = ['ghidra', 'python', 'jdk'];
function put(root, relative, body = 'fixture\n', executable = false) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, body);
  if (executable) fs.chmodSync(file, 0o755);
  return file;
}
function elf(machine = 62) {
  const value = Buffer.alloc(512);
  value.writeUInt32BE(0x7f454c46, 0); value[4] = 2; value[5] = 1; value[6] = 1;
  value.writeUInt16LE(3, 16); value.writeUInt16LE(machine, 18); value.writeUInt32LE(1, 20);
  value.writeUInt16LE(64, 52); return value;
}
function fixture(name, nativeLocation = 'os') {
  const root = path.join(scratch, name);
  const inputs = Object.fromEntries(keys.map(key => [key, path.join(root, key)]));
  const gh = inputs.ghidra, py = inputs.python, jdk = inputs.jdk;
  put(gh, 'Ghidra/application.properties', 'application.version=12.1.4\napplication.java.min=21\n');
  put(gh, 'LICENSE'); put(gh, 'bom.json'); put(gh, 'licenses/THIRD_PARTY.txt');
  for (const name of ['Ghidra/Framework/Utility/lib/Utility.jar', 'Ghidra/Features/Base/lib/Base.jar',
    'Ghidra/Features/PyGhidra/lib/PyGhidra.jar', 'Ghidra/Processors/x86/data/languages/x86-64.sla']) put(gh, name);
  for (const name of ['decompile', 'sleigh']) {
    put(gh, `Ghidra/Features/Decompiler/${nativeLocation}/linux_x86_64/${name}`, elf(), true);
  }
  put(py, 'bin/python3.12', elf(), true); put(py, 'lib/libpython3.12.so.1.0', elf());
  const standard = 'lib/python3.12';
  for (const name of ['os.py', 'site.py', 'encodings/__init__.py']) put(py, `${standard}/${name}`);
  const modules = standard + '/site-packages/';
  put(py, modules + '_jpype.cpython-312-x86_64-linux-gnu.so', elf());
  for (const name of ['pyghidra/__init__.py', 'pyghidra/launcher.py', 'jpype/__init__.py',
    'packaging/__init__.py', 'org.jpype.jar']) put(py, modules + name);
  put(py, 'LICENSE.txt');
  put(jdk, 'release', 'JAVA_VERSION="21.0.12.1"\nOS_ARCH="x86_64"\nOS_NAME="Linux"\n');
  put(jdk, 'bin/java', elf(), true);
  put(jdk, 'lib/server/libjvm.so', elf());
  put(jdk, 'lib/modules'); put(jdk, 'jmods/java.base.jmod'); put(jdk, 'legal/LICENSE');
  return inputs;
}
const outputOf = name => path.join(scratch, name);
const listStages = name => fs.readdirSync(scratch).filter(item => item.startsWith(`.${name}.staging-`));
const fake = { verifyDependencies({ stage, runtime }) {
  assert.equal(runtime.available, true); assert.equal(runtime.integrityVerified, false);
  assert.equal(path.dirname(stage), scratch);
} };
const expectFailure = (inputs, outputName, message, hooks = fake) => {
  const destination = outputOf(outputName);
  assert.throws(() => prepareLinuxX64Runtime({ ...inputs, output: destination }, hooks), message);
  assert.equal(fs.existsSync(destination), false, 'no partial output may be published');
  assert.deepEqual(listStages(outputName), [], 'owned staging directory must be removed on failure');
};
try {
  const inputs = fixture('provisioned', 'build/os');
  fs.symlinkSync('LICENSE', path.join(inputs.ghidra, 'LICENSE.alias'));
  const unchanged = ['ghidra/LICENSE', 'ghidra/Ghidra/Features/Decompiler/build/os/linux_x86_64/decompile',
    'python/bin/python3.12', 'python/lib/libpython3.12.so.1.0', 'jdk/bin/java'].map(name => {
    const full = path.join(path.dirname(inputs.ghidra), name), stat = fs.statSync(full);
    return [full, stat.size, stat.mode, stat.mtimeMs, createHash('sha256').update(fs.readFileSync(full)).digest('hex')];
  });
  const output = outputOf('linux-x64');
  const result = prepareLinuxX64Runtime({ ...inputs, output }, fake);
  assert.equal(result.output, output); assert.ok(result.filesVerified > 20); assert.equal(result.linksVerified, 1);
  assert.equal(fs.readlinkSync(path.join(output, 'ghidra/ghidra/LICENSE.alias')), 'LICENSE');
  if (process.platform !== 'win32') {
    for (const name of ['ghidra/python/bin/python3.12', 'ghidra/jdk/bin/java',
      'ghidra/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile',
      'ghidra/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/sleigh']) {
      assert.ok((fs.statSync(path.join(output, name)).mode & 0o111) !== 0, `executable bit: ${name}`);
    }
  }
  const inventory = JSON.parse(fs.readFileSync(result.inventory, 'utf8'));
  assert.deepEqual([inventory.schemaVersion, inventory.platform, inventory.pluginVersion, inventory.engines],
    [1, 'linux-x64', packageVersion, ['ghidra']]);
  assert.deepEqual(inventory.links, [{ path: 'ghidra/ghidra/LICENSE.alias', target: 'LICENSE' }]);
  for (const file of inventory.files) {
    const data = fs.readFileSync(path.join(output, file.path));
    assert.equal(file.bytes, data.length, file.path);
    assert.equal(file.sha256, createHash('sha256').update(data).digest('hex'), file.path);
  }
  assert.ok(!inventory.files.some(row => row.path === 'manifest.json'));
  const admitted = readRuntime(output, 'ghidra', undefined, { host, source: 'config' });
  assert.equal(admitted.available, true, admitted.reason);
  assert.equal(admitted.integrityVerified, false, 'loader cannot claim to hash entire runtime on startup');
  for (const [file, size, mode, mtime, sha] of unchanged) {
    const stat = fs.statSync(file);
    assert.equal(stat.size, size); assert.equal(stat.mode, mode); assert.equal(stat.mtimeMs, mtime);
    assert.equal(createHash('sha256').update(fs.readFileSync(file)).digest('hex'), sha);
  }
  pass('offline copied trees, licenses, contained symlinks, native promotion, SHA inventory and readRuntime admission');

  const direct = fixture('already-os-native');
  const directResult = prepareLinuxX64Runtime({ ...direct, output: outputOf('direct-native-pack') }, fake);
  assert.equal(readRuntime(directResult.output, 'ghidra', undefined, { host }).available, true);
  pass('already canonical os/linux_x86_64 layout assembles without build/os');

  const standalone = fixture('standalone-python-license');
  const originalLicense = path.join(standalone.python, 'LICENSE.txt');
  const sourceLicense = put(standalone.python, 'lib/python3.12/LICENSE.txt', 'Standalone Python license\n');
  fs.unlinkSync(originalLicense);
  const standaloneResult = prepareLinuxX64Runtime({ ...standalone, output: outputOf('standalone-license-pack') }, fake);
  assert.equal(fs.readFileSync(path.join(standaloneResult.output, 'ghidra/python/LICENSE.txt'), 'utf8'),
    fs.readFileSync(sourceLicense, 'utf8'));
  assert.equal(fs.existsSync(originalLicense), false, 'input Python prefix must remain untouched');
  pass('python-build-standalone stdlib LICENSE is copied to required prefix root without changing source');

  const newerJdk = fixture('jdk25-source');
  put(newerJdk.jdk, 'release', 'JAVA_VERSION="25.0.5.1"\nOS_ARCH="x86_64"\nOS_NAME="Linux"\n');
  const newerResult = prepareLinuxX64Runtime({ ...newerJdk, output: outputOf('jdk25-pack') }, fake);
  assert.equal(readRuntime(newerResult.output, 'ghidra', undefined, { host }).available, true);
  pass('JDK newer than Ghidra minimum assembles and passes readRuntime');

  assert.throws(() => prepareLinuxX64Runtime({ ...inputs, output }, fake), /NEW directory|overwrite/);
  expectFailure(inputs, 'probe-fails', /dependency probe rejected/, { verifyDependencies() { throw new Error('dependency probe rejected'); } });
  expectFailure(inputs, 'probe-mutates-pack', /probe altered staged runtime contents/, { verifyDependencies({ stage }) {
    fs.writeFileSync(path.join(stage, 'ghidra/python/LICENSE.txt'), 'unexpected change');
  } });
  const absent = fixture('missing-dependency');
  fs.unlinkSync(path.join(absent.python, 'lib/python3.12/site-packages/packaging/__init__.py'));
  expectFailure(absent, 'missing-dep-output', /Python dependency packaging\/__init__\.py/);
  pass('failed dependencies and existing destination never publish or destroy a pack');

  const wrongArch = fixture('arm64-source');
  put(wrongArch.python, 'bin/python3.12', elf(183), true);
  expectFailure(wrongArch, 'wrong-arch-pack', /pythonExe.*expected Linux ELF64/i);
  const wrongGhidra = fixture('wrong-version-source');
  put(wrongGhidra.ghidra, 'Ghidra/application.properties', 'application.version=12.3\napplication.java.min=21\n');
  expectFailure(wrongGhidra, 'wrong-ghidra-pack', /version does not match/);
  const wrongJdk = fixture('wrong-jdk-source');
  put(wrongJdk.jdk, 'release', 'JAVA_VERSION="17"\nOS_ARCH="x86_64"\nOS_NAME="Linux"\n');
  expectFailure(wrongJdk, 'wrong-jdk-pack', /JDK 21\+ HOME/);
  const armJdk = fixture('arm-jdk-source');
  put(armJdk.jdk, 'release', 'JAVA_VERSION="21.0.12.1"\nOS_ARCH="aarch64"\nOS_NAME="Linux"\n');
  expectFailure(armJdk, 'arm-jdk-pack', /Linux x86_64 JDK HOME/);
  pass('ARM64 ELF, incompatible Ghidra and wrong-architecture/old JDK are rejected');

  const external = put(scratch, 'outside.txt', 'not in tree');
  const escaping = fixture('escaping-source');
  fs.symlinkSync(external, path.join(escaping.python, 'bad-link'));
  expectFailure(escaping, 'absolute-link-output', /Absolute symlink/);
  fs.unlinkSync(path.join(escaping.python, 'bad-link'));
  fs.symlinkSync(path.relative(escaping.python, external), path.join(escaping.python, 'bad-link'));
  expectFailure(escaping, 'relative-link-output', /Symlink escapes/);
  fs.unlinkSync(path.join(escaping.python, 'bad-link'));
  fs.symlinkSync('not-created', path.join(escaping.python, 'bad-link'));
  expectFailure(escaping, 'broken-link-output', /Broken or cyclic symlink/);
  const parentLink = path.join(scratch, 'parent-alias');
  fs.symlinkSync(scratch, parentLink);
  const aliasInputs = Object.fromEntries(keys.map(key => [key, path.join(parentLink, 'provisioned', key)]));
  assert.equal(prepareLinuxX64Runtime({ ...aliasInputs, output: outputOf('alias-inputs-pack') }, fake).filesVerified,
    result.filesVerified, 'canonical input alias must behave like the physical source');
  assert.throws(() => prepareLinuxX64Runtime({ ...inputs, output: path.join(parentLink, 'new') }, fake),
    /symlink aliases/);
  assert.throws(() => prepareLinuxX64Runtime({ ...inputs, output: path.join(inputs.ghidra, 'new') }, fake),
    /overlaps --ghidra/);
  assert.throws(() => prepareLinuxX64Runtime({ ...inputs, python: inputs.ghidra, output: outputOf('overlap') }, fake),
    /overlaps/);
  pass('absolute, relative escaping, broken links, symlinked parents and overlapping trees fail closed');

  const cli = options => spawnSync(process.execPath, [script, ...options], { encoding: 'utf8', env: { ...process.env, PATH: '' } });
  const missing = cli(['--ghidra', inputs.ghidra, '--python', inputs.python, '--jdk', inputs.jdk]);
  assert.equal(missing.status, 1); assert.match(missing.stderr, /--output|Usage/);
  const badOption = cli(['--ghidra', inputs.ghidra, '--python', inputs.python,
    '--jdk', inputs.jdk, '--output', output]);
  assert.equal(badOption.status, 1); assert.match(badOption.stderr, /NEW directory|overwrite/);
  assert.ok(fs.existsSync(result.inventory));
  pass('CLI requires explicit new output and cannot overwrite successful bundle');
} finally {
  const current = fs.lstatSync(scratch);
  if (current.isDirectory() && current.dev === owner.dev && current.ino === owner.ino
      && fs.realpathSync(scratch).startsWith(fs.realpathSync(os.tmpdir()) + path.sep)) fs.rmSync(scratch, { recursive: true });
}
