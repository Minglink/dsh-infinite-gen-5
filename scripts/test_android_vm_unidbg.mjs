import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  AndroidVmManager,
  probeUnidbgRuntime,
  resolveBundledJavaBinary,
  runUnidbgJniEmulation,
} from '../source/native_android_vm.js';

test('bundled JDK 21 is discovered for zero-overhead Unidbg JNI emulation', () => {
  const javaExe = resolveBundledJavaBinary();
  assert.ok(javaExe && fs.existsSync(javaExe), 'expected bundled JDK java.exe in runtimes/ghidra');
  const probe = probeUnidbgRuntime();
  assert.equal(probe.schema, 'ig5-unidbg-readiness-v1');
  assert.equal(probe.bundledJavaAvailable, true);
  assert.equal(probe.layer, 'L1-jni-so-emulation');
});

test('runUnidbgJniEmulation verifies JAR SHA-256 and parses structured JNI result', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-unidbg-test-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const fakeJar = path.join(tmp, 'ig5-unidbg-worker.jar');
  const fakeSo = path.join(tmp, 'libsign.so');
  fs.writeFileSync(fakeJar, Buffer.from('PK\x03\x04fake-unidbg-jar'));
  fs.writeFileSync(fakeSo, Buffer.from('\x7fELFfake-so-binary'));
  const jarSha = createHash('sha256').update(fs.readFileSync(fakeJar)).digest('hex');

  assert.throws(
    () => runUnidbgJniEmulation({
      targetPath: fakeSo,
      symbol: 'Java_com_example_Sign_calc',
      expectedJarSha256: '0'.repeat(64),
      cfg: { unidbgJar: fakeJar },
    }),
    /UNIDBG_JAR_SHA_MISMATCH|SHA-256 mismatch/,
  );

  const res = runUnidbgJniEmulation({
    targetPath: fakeSo,
    abi: 'arm64-v8a',
    symbol: 'Java_com_example_Sign_calc',
    callArgs: ['hello'],
    expectedJarSha256: jarSha,
    cfg: { unidbgJar: fakeJar },
    _execFn: (_exe, _args, opts) => {
      const req = JSON.parse(opts.input.trim());
      assert.equal(req.symbol, 'Java_com_example_Sign_calc');
      assert.equal(req.abi, 'arm64-v8a');
      return JSON.stringify({ ok: true, returnValue: 'deadbeef', jniCalls: ['GetStringUTFChars', 'NewStringUTF'] }) + '\n';
    },
  });
  assert.equal(res.ok, true);
  assert.equal(res.returnValue, 'deadbeef');
  assert.deepEqual(res.jniCalls, ['GetStringUTFChars', 'NewStringUTF']);
  assert.equal(res.jarSha256, jarSha);
});

test('AndroidVmManager probes backends, manages ReDroid/ADB lifecycle, and enforces owner-only stop', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-andvm-test-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const fakeAdb = path.join(tmp, 'adb.exe');
  fs.writeFileSync(fakeAdb, 'fake');
  const calls = [];
  const vm = new AndroidVmManager(
    { adbBinary: fakeAdb },
    {
      execFn: (exe, args) => {
        calls.push([path.basename(exe), ...args]);
        if (args[0] === 'version') return { ok: true, stdout: '27.1.0', stderr: '' };
        if (args[0] === 'ps') return { ok: true, stdout: '', stderr: '' };
        if (args[0] === 'run') return { ok: true, stdout: 'cid-redroid-12345', stderr: '' };
        if (args[0] === 'connect') return { ok: true, stdout: 'connected to 127.0.0.1:5555', stderr: '' };
        if (args[0] === 'rm' || args[0] === 'disconnect') return { ok: true, stdout: 'ok', stderr: '' };
        return { ok: true, stdout: 'root 1234 hluda-server', stderr: '' };
      },
      portCheckFn: async (port) => port === 16384,
    },
  );

  const probe = await vm.probeVmBackends();
  assert.equal(probe.adbAvailable, true);
  assert.equal(probe.redroid.available, true);
  assert.equal(probe.localEmulators.listening.length, 1);
  assert.equal(probe.localEmulators.listening[0].port, 16384);

  const started = await vm.startVm({ backend: 'redroid', adbPort: 5555, ownerAgentId: 'agent-A' });
  assert.equal(started.ok, true);
  assert.equal(started.containerId, 'cid-redroid-12345');
  assert.equal(vm.status().length, 1);

  await assert.rejects(
    () => vm.stopVm({ vmId: started.vmId, ownerAgentId: 'agent-B' }),
    /only be stopped by its owner/,
  );

  const stopped = await vm.stopVm({ vmId: started.vmId, ownerAgentId: 'agent-A' });
  assert.equal(stopped.ok, true);
  assert.equal(stopped.cleanupVerified, true);
  assert.equal(vm.status().length, 0);
});
