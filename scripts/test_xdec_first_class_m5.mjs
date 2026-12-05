import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { engineId, runtimeConfiguration } from '../engine_runtime.js';
import { workerLaunch } from '../source/worker_transport.js';
import { WorkerManager } from '../source/worker_manager.js';
import { installReadOnlyDataRoute } from '../source/read_only_data_route.js';
import { XDEC_MANIFEST_SCHEMA } from '../source/native_xdec_bridge.js';

const pluginRoot = path.resolve(import.meta.dirname, '..');
const sha = (buf) => createHash('sha256').update(buf).digest('hex');

function buildMinimalMachO64() {
  const segCmdSize = 72 + 80;
  const mainCmdSize = 24;
  const buf = Buffer.alloc(0x4000, 0);
  buf.writeUInt32LE(0xfeedfacf, 0);
  buf.writeUInt32LE(0x0100000c, 4);
  buf.writeUInt32LE(2, 12);
  buf.writeUInt32LE(2, 16);
  buf.writeUInt32LE(segCmdSize + mainCmdSize, 20);
  buf.writeUInt32LE(0x19, 32);
  buf.writeUInt32LE(segCmdSize, 36);
  buf.write('__TEXT', 40, 'ascii');
  buf.writeBigUInt64LE(0x100000000n, 56);
  buf.writeBigUInt64LE(0x4000n, 64);
  buf.writeBigUInt64LE(0n, 72);
  buf.writeBigUInt64LE(0x4000n, 80);
  buf.writeUInt32LE(5, 92);
  buf.writeUInt32LE(1, 96);
  buf.write('__objc_methname', 104, 'ascii');
  buf.write('__TEXT', 120, 'ascii');
  buf.writeBigUInt64LE(0x100002000n, 136);
  buf.writeBigUInt64LE(0x40n, 144);
  buf.writeUInt32LE(0x2000, 152);
  buf.writeUInt32LE(0x80000028, 32 + segCmdSize);
  buf.writeUInt32LE(mainCmdSize, 36 + segCmdSize);
  buf.writeBigUInt64LE(0x1000n, 40 + segCmdSize);
  return buf;
}

function setupMockByoXdec(baseDir) {
  const root = path.join(baseDir, 'byo-xdec-m5');
  fs.mkdirSync(path.join(root, 'bin'), { recursive: true });
  fs.mkdirSync(path.join(root, 'specs'), { recursive: true });
  fs.mkdirSync(path.join(root, 'types'), { recursive: true });
  const pyExe = fs.existsSync(path.join(pluginRoot, 'runtimes', 'ghidra', 'python', 'python.exe'))
    ? path.join(pluginRoot, 'runtimes', 'ghidra', 'python', 'python.exe')
    : 'python';
  const shim = path.join(root, 'bin', 'mock_xdec_m5.mjs');
  fs.writeFileSync(shim, [
    'const cmd = process.argv[2] || "";',
    'if (cmd === "objc") console.log("@interface FirstClassObjC : NSObject\\n@end");',
    'else if (cmd === "decompile") console.log("int objc_entry(void) { return 7; }");',
    'else if (cmd === "functions") console.log("0x100001000 objc_entry");',
    'else console.log("ok");',
  ].join('\n'));
  const exeRel = process.platform === 'win32' ? 'bin/xdec.cmd' : 'bin/xdec';
  fs.writeFileSync(path.join(root, ...exeRel.split('/')), process.platform === 'win32'
    ? `@echo off\r\n"${process.execPath}" "${shim}" %*\r\n`
    : `#!/bin/sh\nexec "${process.execPath}" "${shim}" "$@"\n`);
  if (process.platform !== 'win32') fs.chmodSync(path.join(root, ...exeRel.split('/')), 0o755);
  const files = [exeRel, 'bin/mock_xdec_m5.mjs'].map((rel) => {
    const d = fs.readFileSync(path.join(root, ...rel.split('/')));
    return { path: rel, bytes: d.length, sha256: sha(d) };
  });
  fs.writeFileSync(path.join(root, 'manifest.json'), JSON.stringify({
    schema: XDEC_MANIFEST_SCHEMA,
    version: '1',
    executable: exeRel,
    specDir: 'specs',
    typesDir: 'types',
    typesDirRelocatable: true,
    files,
  }));
  return { root, pyExe };
}

test('M5: first-class read-only engine=xdec lifecycle, mutation rejection, and /ig5-data 8-field expected_snapshot', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-m5-xdec-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  assert.equal(engineId('xdec'), 'xdec');
  const { root: xdecRoot, pyExe } = setupMockByoXdec(dir);
  const runtime = runtimeConfiguration({
    home: path.join(dir, 'home'),
    projectRoot: path.join(dir, 'projects'),
    xdecRoot,
    xdecPythonExe: pyExe,
  });
  assert.equal(runtime.xdec.available, true);
  assert.equal(runtime.xdec.readOnly, true);
  assert.equal(runtime.xdec.portable, false);

  const launch = workerLaunch({ ...runtime, host: runtime.host }, 'xdec', pluginRoot);
  assert(launch.args.includes('--serve'));
  assert.equal(launch.options.env.XDEC_SPEC, runtime.xdec.specFile || runtime.xdec.specDir);
  assert.equal(launch.options.env.XDEC_TYPES_DIR, runtime.xdec.typesDir);

  const cfg = {
    ...runtime,
    artifactDir: path.join(dir, 'artifacts'),
    requestTimeoutMs: 30000,
    openTimeoutMs: 30000,
    maxSessions: 4,
    defaultEngine: 'reverse',
    reverseAvailable: false,
  };
  const mgr = new WorkerManager(cfg);
  assert(mgr.engines().some((e) => e.id === 'xdec' && e.available === true && e.readOnly === true));

  const machoPath = path.join(dir, 'app_arm64.macho');
  fs.writeFileSync(machoPath, buildMinimalMachO64());

  const opened = await mgr.open(machoPath, true, { engine: 'xdec' });
  t.after(async () => {
    await mgr.close(machoPath, true, 'xdec').catch(() => {});
  });

  assert.equal(opened.engine, 'xdec');
  assert.equal(opened.readOnly, true);
  assert.equal(opened.dbRevision, 0);
  assert.equal(opened.imageBase, '0x100000000');

  const session = mgr.get(machoPath, 'xdec');
  const ev = mgr.evidence(session);
  assert.equal(ev.engine, 'xdec');
  assert.equal(ev.provider, 'xdec');
  assert.equal(ev.dbRevision, 0);

  // Read-only RPC works
  const objc = await mgr.rpc(session, 'objc', {});
  assert(objc.rawOutput.includes('@interface FirstClassObjC'));
  assert.equal(session.dbRevision, 0);

  // Every mutation RPC MUST be rejected fail-closed with XDEC_READ_ONLY_ENGINE
  for (const [method, params] of [
    ['rename', { ea: '0x100001000', new_name: 'bad' }],
    ['patch', { ea: '0x100001000', hex: '90' }],
    ['comment', { ea: '0x100001000', text: 'bad' }],
    ['set_type', { ea: '0x100001000', decl: 'void f();' }],
    ['struct', { action: 'define', decl: 'struct A { int x; };' }],
    ['switch_repair', { ea: '0x100001000', apply: true }],
  ]) {
    await assert.rejects(mgr.rpc(session, method, params), { code: 'XDEC_READ_ONLY_ENGINE' });
  }
  assert.equal(session.dbRevision, 0, 'dbRevision must remain strictly 0');

  // /ig5-data read-only route accepts engine=xdec + type=objc + full 8-field expected_snapshot
  let routeHandler = null;
  const fakeCtx = {
    inject(_names, cb) {
      cb({ webServer: { register(spec) { routeHandler = spec.handler; return () => {}; } } });
    },
  };
  installReadOnlyDataRoute(fakeCtx, mgr, cfg, { diagAppend() {}, publicEngineError: (e) => String(e.message || e) });
  assert(routeHandler);

  const snapshot = {
    target: ev.target,
    engine: ev.engine,
    projectId: ev.projectId,
    artifactId: ev.artifactId,
    sha256: ev.sha256,
    provider: ev.provider,
    attachmentId: ev.attachmentId,
    dbRevision: ev.dbRevision,
  };
  const query = new URLSearchParams({
    type: 'objc',
    engine: 'xdec',
    target: machoPath,
    expected_snapshot: JSON.stringify(snapshot),
  });
  const httpRes = await new Promise((resolve) => {
    let status = 0;
    routeHandler(
      { method: 'GET', url: '/ig5-data?' + query.toString() },
      { writeHead(code) { status = code; }, end(body) { resolve({ status, body: JSON.parse(body) }); } },
    );
  });
  assert.equal(httpRes.status, 200);
  assert.equal(httpRes.body.error, undefined);
  assert.equal(httpRes.body.engine, 'xdec');
  assert.equal(httpRes.body.dbRevision, 0);
  assert(httpRes.body.data.rawOutput.includes('@interface FirstClassObjC'));

  // Stale expected_snapshot rejects cleanly
  const badQuery = new URLSearchParams({
    type: 'objc',
    engine: 'xdec',
    target: machoPath,
    expected_snapshot: JSON.stringify({ ...snapshot, dbRevision: 1 }),
  });
  const staleRes = await new Promise((resolve) => {
    let status = 0;
    routeHandler(
      { method: 'GET', url: '/ig5-data?' + badQuery.toString() },
      { writeHead(code) { status = code; }, end(body) { resolve({ status, body: JSON.parse(body) }); } },
    );
  });
  assert.equal(staleRes.body.code, 'STALE_DATA_CONTEXT');
});
