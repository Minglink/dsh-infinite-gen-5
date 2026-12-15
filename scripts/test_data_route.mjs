import { installReadOnlyDataRoute } from '../source/read_only_data_route.js';
import { memorySchema } from '../source/lcm_bridge.js';
import { runKnowledge, knowledgeSchema } from '../source/knowledge_catalog.js';
import { planningRequestKey } from '../source/planning_identity.js';
import { failureBinding } from '../source/failure_adapters.js';
// Exercise the actual route with a mocked Cordis context and worker manager.
// No engine process, database, or user artifact is opened or changed.
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { spawn as nativeSpawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { readAuditPage } from '../source/audit_history.js';
import vm from 'node:vm';
import { defineAdvancedTools } from '../advanced_tools.js';
import { defineIntegrationTools } from '../integration_tools.js';
import { defineCaptureTools } from '../capture_tools.js';
import { defineAnalysisTools } from '../analysis_tools.js';
import { collectFunctionDossier } from '../source/function_dossier.js';
import { workspaceSchema, runWorkspace, captureDossier } from '../source/investigation_workflow.js';
import { recoveryProfileSchema, runRecoveryProfile } from '../source/vm_recovery_profile.js';
import { autonomyStatus } from '../source/autonomy_status.js';
import { RootInvestigationStore } from '../source/investigation_root.js';
import { parseAndStripResearch, RESEARCH_BINDING_SCHEMA, runManagedToolExecution } from '../source/delegation_execution.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import { engineId } from '../engine_runtime.js';
import { spawnWorker, attachWorker, doctorWorker } from '../source/worker_transport.js';
import { fileURLToPath } from 'node:url';

const source = fs.readFileSync(new URL('../index.js', import.meta.url), 'utf8');
const cfg = {
  idaDir: 'C:\\engine\\IDA Professional 9.2',
  pythonExe: 'C:\\engine\\IDA Professional 9.2\\python311\\python.exe',
  artifactDir: 'C:\\unused-test-artifacts',
  maxSessions: 3,
  requestTimeoutMs: 240_000,
  openTimeoutMs: 1_800_000,
  reverseAvailable: true,
  defaultEngine: 'reverse',
  projectRoot: 'C:\\unused-test-projects',
};
// publicEngineError 现位于 source/engine_error.js;旧安装副本回退到从 index.js 文本切片。
const engineErrorModule = new URL('../source/engine_error.js', import.meta.url);
let publicEngineError;
if (fs.existsSync(engineErrorModule)) {
  ({ publicEngineError } = await import(engineErrorModule.href));
  assert.equal(typeof publicEngineError, 'function', 'error redaction must be exported');
} else {
  const errorStart = source.indexOf('function publicEngineError(');
  const errorEnd = source.indexOf('// ── Worker 池', errorStart);
  assert.ok(errorStart >= 0 && errorEnd > errorStart, 'error redaction must be present');
  publicEngineError = vm.runInNewContext(source.slice(errorStart, errorEnd) + '\npublicEngineError;');
}
const diagnostic = `license unavailable: ${cfg.pythonExe}; ${cfg.idaDir}; IDA Professional 9.2; idalib 9.2; Hex-Rays decompiler v9.2`;
function assertRedacted(message) {
  assert.match(message, /license unavailable/);
  assert.doesNotMatch(message, /\bIDA\b|idalib|Hex-Rays|9\.2|C:[\\/]+engine/i);
  return true;
}
assertRedacted(publicEngineError(diagnostic, cfg));
assertRedacted(publicEngineError(diagnostic.replace(/\\/g, '/').toUpperCase().replace('LICENSE UNAVAILABLE', 'license unavailable'), cfg));
assertRedacted(publicEngineError(JSON.stringify(diagnostic), cfg));
assert.equal(publicEngineError('Python exception: missing pythoncom', { pythonExe: 'python' }), 'Python exception: missing pythoncom');
const start = source.indexOf('function installDataRoute(');
const end = source.indexOf('function formatProgress(', start);
assert.ok(start >= 0 && end > start, 'data route implementation must be present');
const installDataRoute = vm.runInNewContext(
  source.slice(start, end) + '\ninstallDataRoute;',
  { installReadOnlyDataRoute, publicEngineError, diagAppend() {} },
);

function makeRoute(active = true) {
  const target = 'C:\\fixtures\\sample.exe';
  const session = { target, engine: 'reverse', projectId: 'p', artifactId: 'a', sha256: 'h',
    attachmentId: 'at', dbRevision: 0, alive: true };
  const calls = [];
  let spawns = 0;
  let handler;
  const mgr = {
    sessions: new Map(active ? [[target.toLowerCase(), session]] : []),
    sessionKey: (value) => value.toLowerCase(),
    alive: (value) => value?.alive === true,
    evidence(value) {
      return Object.fromEntries(['target', 'engine', 'projectId', 'artifactId', 'sha256', 'attachmentId', 'dbRevision'].map(key => [key, value[key]]).concat([['provider', 'commercial']]));
    },
    spawnWorker() { spawns++; throw new Error('data route must never spawn a worker'); },
    async rpc(value, method, params, timeout) {
      calls.push({ target: value.target, method, params, timeout });
      return { method, _ig5: mgr.evidence(value) };
    },
  };
  const ctx = {
    inject(_services, callback) {
      callback({ webServer: { register(spec) {
        assert.equal(spec.path, '/ig5-data');
        handler = spec.handler;
        return () => {};
      } } });
    },
  };
  installDataRoute(ctx, mgr, cfg);
  assert.equal(typeof handler, 'function');
  async function request(query = '', method = 'GET') {
    return new Promise((resolve, reject) => {
      let status;
      try {
        handler({ method, url: '/ig5-data' + query }, {
          writeHead(code) { status = code; },
          end(body) { resolve({ status, body: JSON.parse(body) }); },
        });
      } catch (error) { reject(error); }
    });
  }
  return { target, session, calls, request, mgr, spawnCount: () => spawns };
}

const route = makeRoute();
for (const action of ['case-status','case-index','case-search','case-read','method-registry','method-applicability','experiment-shadow','candidate-prepare','candidate-verify','candidate-read','candidate-simplify','cff-overlay','cff-read','cff-state']) {
  assert.equal((await route.request('?type=investigation&action='+action)).status,400,'HTTP cannot access private task index');
  assert.equal((await route.request('?type='+action)).status,400,'No new private HTTP type');
  assert((await route.request('?type=knowledge&action='+action)).body.error,'Public knowledge cannot access private records');
}
for (const type of [
  'undo', 'dbg', 'open', 'rename', 'patch', 'comment', 'analyze', 'set_type',
  'idapython', 'doctor', 'ping', 'fileoffset', 'unknown', '__proto__', 'constructor',
  'switch_repair', 'emulate', 'semantics', 'bindiff',
]) {
  const result = await route.request('?type=' + encodeURIComponent(type));
  assert.equal(result.status, 400, type + ' must be rejected');
  assert.match(result.body.error, /read-only/);
}
for (const action of ['define', 'apply', 'unknown']) {
  const result = await route.request('?type=struct&action=' + action + '&decl=struct+X%7Bint+x%3B%7D%3B&ea=0x1000');
  assert.equal(result.status, 400, 'struct ' + action + ' must be rejected');
}
assert.equal((await route.request('?type=funcs', 'POST')).status, 405);
assert.equal(route.calls.length, 0, 'rejected requests must not enter any worker');

for (const type of [
  'funcs', 'decompile', 'xrefs', 'strings', 'listing', 'calls', 'bytes',
  'search', 'scan', 'cfg', 'slice', 'fingerprint', 'disasm', 'stack', 'switches', 'vtables', 'microcode',
]) {
  const result = await route.request('?type=' + type + '&target=' + encodeURIComponent(route.target) + '&ea=0x1000');
  assert.equal(result.status, 200);
  assert.equal(result.body.target, route.target);
  assert.equal(result.body.data.method, type);
  assert.equal(route.calls.at(-1).method, type);
  assert.equal(route.calls.at(-1).timeout, 60_000);
}
await route.request('?type=funcs&offset=5&limit=12&filter=main');
assert.deepEqual(JSON.parse(JSON.stringify(route.calls.at(-1).params)), { offset: 5, limit: 12, filter: 'main', user_only: false });
for (const [query, expected] of [['&user_only=true', true], ['&user_only=false', false], ['', false]]) {
  await route.request('?type=funcs' + query);
  assert.equal(route.calls.at(-1).params.user_only, expected);
}
await route.request('?type=struct');
assert.equal(route.calls.at(-1).params.action, 'list');
await route.request('?type=microcode&action=optimize&rules=xor-self&maturity=generated');
assert.equal(route.calls.at(-1).params.action, 'inspect', 'HTTP view cannot install optimization filters');
assert.equal('rules' in route.calls.at(-1).params, false);
await route.request('?type=microcode&action=deobfuscate&max_steps=2000&max_evidence=12&rules=xor-self');
assert.equal(route.calls.at(-1).params.action, 'deobfuscate');
assert.equal(route.calls.at(-1).params.max_steps, 2000); assert.equal(route.calls.at(-1).params.max_evidence, 12);
assert.equal('rules' in route.calls.at(-1).params, false);
await route.request('?type=struct&action=get&name=Packet&decl=ignored&ea=0x1000');
assert.equal(route.calls.at(-1).params.action, 'get');
assert.equal(route.calls.at(-1).params.name, 'Packet');
assert.equal('decl' in route.calls.at(-1).params, false);
assert.equal('ea' in route.calls.at(-1).params, false);
await route.request();
assert.equal(route.calls.at(-1).method, 'funcs', 'default route remains funcs');
const beforeApprovals = route.calls.length;
assert.deepEqual((await route.request('?type=approvals')).body.data, { rows: [], total: 0, offset: 0, limit: 30 });
assert.equal(route.calls.length, beforeApprovals, 'approvals are read locally');

// The post hook keeps original AI arguments; omitted engine must be attributed
// using the executed result, independently of the current configured default.
const auditScratch = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-data-audit-'));
try {
  const auditCfg = { ...cfg, artifactDir: auditScratch, defaultEngine: 'ghidra' };
  let installApprovalGate;
  const gateModule = new URL('../source/approval_gate.js', import.meta.url);
  if (fs.existsSync(gateModule)) {
    ({ installApprovalGate } = await import(gateModule.href));
  } else {
    const gateStart = source.indexOf('const IG5_WRITE_TOOLS');
    const gateEnd = source.indexOf('// ── M1-C', gateStart);
    installApprovalGate = vm.runInNewContext(source.slice(gateStart, gateEnd) + '\ninstallApprovalGate;', { fs, path, diagAppend() {} });
  }
  const events = new Map();
  installApprovalGate({ on(name, callback) { events.set(name, callback); } }, auditCfg);
  const auditTarget = path.join(auditScratch, 'sample.exe');
  const records = [
    { name: 'ig5_comment', args: { target: auditTarget }, detail: { note: 'ghidra-omitted-engine', _ig5: { engine: 'ghidra' } } },
    { name: 'ig5_comment', args: { target: auditTarget, engine: 'reverse' }, detail: { note: 'reverse-explicit-engine', _ig5: { engine: 'reverse' } } },
    { name: 'ig5_sync', args: { target: auditTarget, engine: 'reverse' }, detail: { note: 'sync-ghidra-destination', destination: { target: auditTarget, engine: 'ghidra' }, _ig5: { target: path.join(auditScratch, 'other.exe'), engine: 'reverse' } } },
    { name: 'ig5_comment', args: { target: auditTarget }, detail: { note: 'legacy-reverse-engine' } },
    { name: 'ig5_struct', args: { action: 'define', decl: 'struct Inferred { int value; };' }, detail: { note: 'ghidra-omitted-target-and-engine', _ig5: { target: auditTarget, engine: 'ghidra' } } },
    { name: 'ig5_comment', args: { target: auditTarget }, detail: { note: 'foreign-executed-target', _ig5: { target: path.join(auditScratch, 'other.exe'), engine: 'ghidra' } } },
  ];
  for (const record of records) await events.get('tools/post-execute')(
    { name: record.name, arguments: record.args }, { isError: false, value: record.detail }, async () => ({ kind: 'accept' }));
  const stored = fs.readFileSync(path.join(auditScratch, 'approvals.jsonl'), 'utf8').trim().split('\n').map(line => JSON.parse(line));
  assert.equal(stored[0].args.engine, undefined, 'post hook must preserve omitted AI input');
  assert.equal(stored[0].detail._ig5.engine, 'ghidra', 'execution evidence binds the default-selected backend');
  assert.equal(stored[4].args.target, undefined, 'post hook must preserve omitted struct target');
  assert.equal(stored[4].args.engine, undefined, 'post hook must preserve omitted struct engine');
  assert.equal(stored[4].detail._ig5.target, auditTarget, 'execution evidence binds the inferred target');
  let auditHandler, auditWorkerCalls = 0;
  const sessionKey = (value, engine = 'ghidra') => path.resolve(value).toLowerCase() + '::' + engine;
  const auditSessions = ['ghidra', 'reverse'].map(engine => ({ target: auditTarget, engine, alive: true }));
  const auditManager = {
    sessionKey, alive: session => session?.alive === true,
    sessions: new Map(auditSessions.map(session => [sessionKey(session.target, session.engine), session])),
    rpc() { auditWorkerCalls++; throw new Error('audit view must not enter any worker'); },
  };
  const auditRoute = vm.runInNewContext(source.slice(start, end) + '\ninstallDataRoute;', { installReadOnlyDataRoute, publicEngineError, diagAppend() {} });
  auditRoute({ inject(_names, callback) { callback({ webServer: { register(spec) { auditHandler = spec.handler; } } }); } }, auditManager, auditCfg);
  async function auditRequest(engine) {
    return new Promise((resolve, reject) => {
      try {
        auditHandler({ method: 'GET', url: '/ig5-data?' + new URLSearchParams({ type: 'approvals', target: auditTarget, engine }) }, {
          writeHead(status) { assert.equal(status, 200); }, end(body) { resolve(JSON.parse(body)); },
        });
      } catch (error) { reject(error); }
    });
  }
  const ghidraHistory = (await auditRequest('ghidra')).data;
  const reverseHistory = (await auditRequest('reverse')).data;
  assert.deepEqual(ghidraHistory.rows.map(row => row.detail.note), ['ghidra-omitted-target-and-engine', 'sync-ghidra-destination', 'ghidra-omitted-engine']);
  assert.deepEqual(reverseHistory.rows.map(row => row.detail.note), ['legacy-reverse-engine', 'reverse-explicit-engine']);
  assert.equal(ghidraHistory.total, 3); assert.equal(reverseHistory.total, 2);
  assert.equal(auditWorkerCalls, 0, 'history filtering stays in the local read-only route');
} finally { fs.rmSync(auditScratch, { recursive: true, force: true }); }


const inactive = makeRoute(false);
assert.equal((await inactive.request('?type=funcs')).body.error, 'no open target');
assert.equal((await inactive.request('?type=struct&action=define')).status, 400);
assert.equal(inactive.calls.length, 0);
assert.equal(inactive.spawnCount(), 0);
const before = route.calls.length;
assert.equal((await route.request('?type=funcs&target=C%3A%5Cmissing.exe')).body.error, 'no open target');
route.session.alive = false;
assert.equal((await route.request('?type=funcs')).body.error, 'no open target');
assert.equal(route.calls.length, before, 'missing/dead sessions must not enter a worker');
assert.equal(route.spawnCount(), 0);
for (const synchronous of [false, true]) {
  const failing = makeRoute();
  failing.mgr.rpc = synchronous
    ? () => { throw new Error(diagnostic); }
    : async () => { throw new Error(diagnostic); };
  const result = await failing.request('?type=funcs');
  assert.equal(result.status, 200);
  assertRedacted(result.body.error);
}
for (const data of [undefined, null, { method: 'funcs' }, { _ig5: { attachmentId: 'at' } }]) {
  const malformed = makeRoute();
  malformed.mgr.rpc = async () => data;
  const result = await malformed.request('?type=funcs');
  assert.equal(result.body.code, 'STALE_DATA_CONTEXT', 'missing or incomplete worker evidence must not become a successful data response');
  assert.equal(result.body.data, undefined);
}

// The caller's feed snapshot must also match at request admission. Otherwise a
// close/reopen before HTTP arrival could serve a new owner to the old view.
const snapshotFields = ['target', 'engine', 'projectId', 'artifactId', 'sha256', 'provider', 'attachmentId', 'dbRevision'];
const expectedQuery = (snapshot, type = 'funcs') => '?'+ new URLSearchParams({ type, expected_snapshot: JSON.stringify(snapshot) });
const snapshotRoute = makeRoute(), expectedSnapshot = snapshotRoute.mgr.evidence(snapshotRoute.session);
for (const type of ['funcs', 'decompile', 'xrefs', 'strings', 'listing', 'calls', 'bytes', 'search', 'scan', 'struct',
  'cfg', 'slice', 'fingerprint', 'disasm', 'stack', 'switches', 'vtables', 'microcode', 'ir']) {
  const result = await snapshotRoute.request(expectedQuery(expectedSnapshot, type));
  assert.equal(result.body.error, undefined, type + ' accepts the matching full snapshot');
  assert.equal(result.body.data.method, type);
  assert.equal('expected_snapshot' in snapshotRoute.calls.at(-1).params, false, 'host context is not a worker parameter');
}
for (const field of snapshotFields) {
  const mismatch = { ...expectedSnapshot, [field]: field === 'dbRevision' ? 1 : expectedSnapshot[field] + '-other' };
  const before = snapshotRoute.calls.length, result = await snapshotRoute.request(expectedQuery(mismatch));
  assert.equal(result.body.code, 'STALE_DATA_CONTEXT', 'all identity fields bind the view: ' + field);
  assert.equal(result.body.data, undefined);
  assert.equal(snapshotRoute.calls.length, before, field + ' mismatch must not enter a worker');
}
const malformedSnapshots = [null, [], false, 0, 'not-an-object', {}, { ...expectedSnapshot, unexpected: 'field' }];
for (const field of snapshotFields) {
  const missing = { ...expectedSnapshot }; delete missing[field]; malformedSnapshots.push(missing);
  malformedSnapshots.push({ ...expectedSnapshot, [field]: field === 'dbRevision' ? '0' : 1 });
  if (field !== 'dbRevision') malformedSnapshots.push({ ...expectedSnapshot, [field]: '' });
}
malformedSnapshots.push(...[-1, 0.5, Number.MAX_SAFE_INTEGER + 1, null].map(dbRevision => ({ ...expectedSnapshot, dbRevision })));
const malformedQueries = malformedSnapshots.map(snapshot => expectedQuery(snapshot));
malformedQueries.push('?type=funcs&expected_snapshot=', '?type=funcs&expected_snapshot', '?type=funcs&expected_snapshot=%7B',
  expectedQuery(expectedSnapshot) + '&expected_snapshot=',
  '?type=funcs&expected_snapshot=' + encodeURIComponent(JSON.stringify(expectedSnapshot).replace('"dbRevision":0', '"dbRevision":-0')));
for (const query of malformedQueries) {
  const before = snapshotRoute.calls.length, result = await snapshotRoute.request(query);
  assert.equal(result.body.code, 'STALE_DATA_CONTEXT', 'empty, malformed, incomplete, duplicate and unknown snapshots fail closed: ' + query);
  assert.equal(result.body.data, undefined); assert.equal(snapshotRoute.calls.length, before);
}
for (const change of [{ attachmentId: 'reopened-owner' }, { dbRevision: 1 }]) {
  const changed = makeRoute(), planned = changed.mgr.evidence(changed.session);
  Object.assign(changed.session, change);
  const stale = await changed.request(expectedQuery(planned));
  assert.equal(stale.body.code, 'STALE_DATA_CONTEXT'); assert.equal(changed.calls.length, 0);
  assert.equal((await changed.request(expectedQuery(changed.mgr.evidence(changed.session)))).body.error, undefined, 'a refreshed snapshot still works');
}
const lateChange = makeRoute();
const admitted = lateChange.request(expectedQuery(lateChange.mgr.evidence(lateChange.session)));
lateChange.session.attachmentId = 'changed-before-rpc';
assert.equal((await admitted).body.code, 'STALE_DATA_CONTEXT');
assert.equal(lateChange.calls.length, 0, 'a change between handler admission and RPC also fails closed');
const independent = makeRoute();
independent.mgr.analysis = { list: () => ({ items: [] }), result: () => ({ result: 'stored-data' }) };
for (const type of ['analyses', 'analysis_result', 'approvals', 'debug_state']) {
  const result = await independent.request('?type=' + type + '&expected_snapshot=');
  assert.equal(result.body.error, undefined, type + ' keeps its independent scope contract');
}
assert.equal(independent.calls.length, 0);
console.log('Data admission snapshots: matching static reads, all eight identity mismatches, invalid context, prior reopen/revision, and pre-RPC change passed.');

// 写工具清单与实现标识已分别移到 source/approval_gate.js、source/implementation_info.js;旧副本回退到文本切片。
async function writeToolsSet() {
  const m = new URL('../source/approval_gate.js', import.meta.url);
  if (fs.existsSync(m)) return (await import(m.href)).IG5_WRITE_TOOLS;
  return vm.runInNewContext(source.slice(source.indexOf('const IG5_WRITE_TOOLS'), source.indexOf('function installApprovalGate')) + '\nIG5_WRITE_TOOLS;');
}
async function implementationRevision() {
  const m = new URL('../source/implementation_info.js', import.meta.url);
  if (fs.existsSync(m)) return (await import(m.href)).IMPLEMENTATION_REVISION;
  return /const IMPLEMENTATION_REVISION = '([^']+)'/.exec(source)[1];
}

const WRITE_TOOLS = await writeToolsSet();
const REVISION = await implementationRevision();

// Evaluate the actual tool definitions with a fake child process; doctor must
// filter the worker result before both execute() and output.render() expose it.
const toolsStart = source.indexOf('function formatProgress(');
const toolsEnd = source.indexOf('// ── ig5dash', toolsStart);
assert.ok(toolsStart >= 0 && toolsEnd > toolsStart, 'tool definitions must be present');
const defineIg5Tools = vm.runInNewContext(
  source.slice(toolsStart, toolsEnd) + '\ndefineIg5Tools;',
  { path, fs, AbortController, publicEngineError, defineAdvancedTools, defineIntegrationTools, defineAnalysisTools, defineCaptureTools: () => [], doctorWorker,
    collectFunctionDossier, workspaceSchema, runWorkspace, captureDossier, recoveryProfileSchema, runRecoveryProfile, autonomyStatus, runKnowledge,
    IG5_WRITE_TOOLS: WRITE_TOOLS,
    IMPLEMENTATION_REVISION: REVISION,
    // Deterministic diagnostic fixture: a real millisecond suffix such as 49.253
    // otherwise accidentally matches the commercial-version redaction assertion /9\.2/.
    IMPLEMENTATION_LOADED_AT: '2026-10-24T00:00:00.000Z',
    PLUGIN_ID: 'dsh-infinite-gen-5', PLUGIN_VERSION: '1.0.0', setTimeout, clearTimeout },
);
let killed = false;
let doctorMode = 'success';
const mockManager = {
  analysis: { execute() { throw new Error('Data route fixture must not run analysis'); } },
  status: () => [],
  remoteCleanupEvidence: () => ({ entries: [], totalStoredCleanedGenerations: 0, omitted: 0, partial: false }),
  spawnWorker() {
    if (doctorMode === 'spawnThrow') throw new Error(diagnostic);
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.stdin = { write(line) {
      assert.equal(JSON.parse(line).method, 'doctor');
      if (doctorMode === 'workerError') {
        queueMicrotask(() => child.stdout.emit('data', JSON.stringify({ id: 0, error: diagnostic }) + '\n'));
        return;
      }
      if (doctorMode === 'spawnError') {
        queueMicrotask(() => child.emit('error', new Error(diagnostic)));
        return;
      }
      queueMicrotask(() => child.stdout.emit('data', JSON.stringify({ id: 0, result: {
        python: '3.11.9',
        idaDir: cfg.idaDir,
        pythonExe: cfg.pythonExe,
        idaVersion: [9, 2, 0],
        idalib: 'loaded',
        extra: 'IDA Professional 9.2',
        caps: { 'ida_auto.plan_and_wait': true, 'ida_auto.auto_wait': true, 'ida_auto.auto_make_code': false },
      } }) + '\n'));
    } };
    child.kill = () => { killed = true; };
    return child;
  },
};
const definitions = defineIg5Tools({}, mockManager, cfg);
assert.equal(definitions.length, 41);
for (const definition of definitions) {
  assert.doesNotMatch(definition.description, /\bIDA\b|IDAPython|idalib|Hex-Rays|ida_[a-z]/i);
}
for (const name of ['ig5_profile', 'ig5_status', 'ig5_doctor']) {
  const definition = definitions.find((value) => value.name === name);
  const value = await definition.execute({});
  const serialized = JSON.stringify(value);
  assert.doesNotMatch(serialized, /\bIDA\b|idaVersion|idalib|9\.2|pythonExe|idaDir/);
  assert.doesNotMatch(JSON.stringify(definition.output.render({}, value)), /\bIDA\b|idaVersion|idalib|9\.2|pythonExe|idaDir/);
  if (name === 'ig5_profile') {
    assert.equal(value.engineConfigured, true);
    assert.equal(value.pythonConfigured, true);
  }
  if (name === 'ig5_doctor') {
    assert.equal(value.runtimeReady, true);
    assert.deepEqual(JSON.parse(JSON.stringify(value.caps)), { planAndWait: true, wait: true, makeCode: false });
  }
}
assert.equal(killed, true, 'doctor must recycle its temporary worker');
for (const mode of ['workerError', 'spawnThrow', 'spawnError']) {
  doctorMode = mode;
  await assert.rejects(definitions.find((value) => value.name === 'ig5_doctor').execute({}), (error) => assertRedacted(error.message));
}
// WorkerManager 现位于 source/worker_manager.js:去掉 import / HERE / export 后与旧方式一样在 VM 内注入伪造依赖;
// 旧安装副本(无该文件)回退到从 index.js 文本切片。
function workerManagerSource() {
  const file = new URL('../source/worker_manager.js', import.meta.url);
  if (fs.existsSync(file)) {
    return fs.readFileSync(file, 'utf8').split(/\r?\n/)
      .filter((line) => !line.startsWith('import ') && !line.startsWith('const HERE = '))
      .join('\n').replace('export class WorkerManager', 'class WorkerManager');
  }
  const workerStart = source.indexOf('class WorkerManager');
  const workerEnd = source.indexOf('// ── 诊断回路', workerStart);
  return source.slice(workerStart, workerEnd);
}
let workerMode = 'success';
let releaseOpening, openingArrived, writesDuringOpening = 0;
let exchangeChild;
const workerContext = {
  IMPLEMENTATION_REVISION: REVISION,
  IMPLEMENTATION_LOADED_AT: new Date().toISOString(),
  AsyncLocalStorage, engineId, attachWorker, doctorWorker,
  HERE: fileURLToPath(new URL('..', import.meta.url)),
  spawnWorker: (cfg, engine, root, options) => spawnWorker(cfg, engine, root, { ...options, spawnProcess: (...args) => workerContext.spawn(...args) }),
  terminateTree: (proc) => proc?.kill(),
  ProjectStore: class {
    recoverAttachments() { return { recovered: [], retained: [] }; }
    open() { return { projectId: 'p', artifactId: 'a', sha256: 'h' }; }
    attachEngine() { return { attachmentId: 'at', dbRevision: 0 }; }
    closeAttachment() {}
  },
  path, fs, process, publicEngineError, diagAppend: () => {}, WORKER: 'mock-worker.py', setTimeout, clearTimeout,
  spawn() {
    if (workerMode === 'spawnThrow') throw new Error(diagnostic);
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    child.exitCode = null;
    child.kill = () => { child.exitCode = 1; };
    child.sent = [];
    child.stdin = { write(line) {
      const request = JSON.parse(line);
      if (workerMode === 'dataBatch') {
        child.sent.push(request);
        if (request.method === 'open') queueMicrotask(() => child.stdout.emit('data', JSON.stringify({ id: request.id, result: { n_funcs: 1, bits: 64 } }) + '\n'));
        return;
      }
      if (workerMode === 'delayedOpen') {
        if (request.method === 'open') {
          releaseOpening = () => child.stdout.emit('data', JSON.stringify({ id: request.id, result: { n_funcs: 1, bits: 64 } }) + '\n');
          openingArrived?.();
        } else {
          writesDuringOpening++;
          queueMicrotask(() => child.stdout.emit('data', JSON.stringify({ id: request.id, result: { ok: true } }) + '\n'));
        }
        return;
      }
      if (workerMode === 'runtimeExit' && request.method !== 'open') {
        queueMicrotask(() => {
          child.stderr.emit('data', diagnostic);
          child.exitCode = 3;
          child.emit('exit', 3);
        });
        return;
      }
      queueMicrotask(() => child.stdout.emit('data', JSON.stringify(request.method === 'open'
        ? { id: request.id, result: { target: 'C:\\fixtures\\sample.exe', n_funcs: 1, bits: 64 } }
        : workerMode === 'partialCommit'
          ? { id: request.id, error: { message: 'Persistence failed after database save', code: 'partial_commit', committed: true, saved: true,
            recoveryRequired: true, journalId: 'journal-test', revision: 1, durableRevision: 1, stage: 'journal' } }
        : workerMode === 'metadataFailure'
          ? { id: request.id, result: { ok: true } }
          : { id: request.id, error: 'Traceback\n' + diagnostic }) + '\n'));
    } };
    setImmediate(() => {
      if (workerMode === 'startupError') child.emit('error', new Error(diagnostic));
      else if (workerMode === 'startupExit' || workerMode === 'startupTimeout') {
        child.stderr.emit('data', diagnostic);
        if (workerMode === 'startupExit') { child.exitCode = 1; child.emit('exit', 1); }
      } else child.stdout.emit('data', '{"ig5":"ready"}\n');
    });
    if (workerMode === 'dataBatch') exchangeChild = child;
    return child;
  },
};
const WorkerManager = vm.runInNewContext(workerManagerSource() + '\nWorkerManager;', workerContext);
const producerManager = new WorkerManager(cfg);
const producerEvidence = producerManager.evidence({ target: 'C:\\fixtures\\inferred.exe', engine: 'ghidra', artifactId: 'sample-identity' });
assert.equal(producerEvidence.target, 'C:\\fixtures\\inferred.exe', 'executed evidence must retain the inferred target independent of AI arguments');
assert.equal(producerEvidence.engine, 'ghidra');
const leaseManager = new WorkerManager(cfg), leaseChild = new EventEmitter();
leaseChild.exitCode = null; leaseChild.signalCode = null; let killRequests = 0, releasedAttachments = 0;
leaseChild.kill = () => { killRequests++; };
leaseManager.projects.closeAttachment = () => { releasedAttachments++; };
const leaseSession = { attachmentId: 'living-worker', proc: leaseChild, pending: new Map(), engine: 'reverse' };
leaseManager.sessions.set('lease-test', leaseSession); leaseManager.killSession('lease-test');
assert.equal(killRequests, 1); assert.equal(leaseManager.sessions.size, 0);
assert.equal(releasedAttachments, 0, 'a requested termination must retain the living database owner lease');
assert.equal(leaseSession.attachmentExitWait, true);
leaseChild.exitCode = 1; leaseChild.emit('exit', 1); leaseChild.emit('exit', 1);
assert.equal(releasedAttachments, 1, 'actual worker exit releases its lease exactly once');
leaseManager.releaseAttachmentAfterExit({ attachmentId: 'checkpoint-closed', databaseClosed: true, proc: new EventEmitter() });
assert.equal(releasedAttachments, 2, 'a confirmed database close may release before process exit');
const failedRelease = { attachmentId: 'store-failure', databaseClosed: true, proc: new EventEmitter() };
leaseManager.projects.closeAttachment = () => { throw new Error('STORE_BUSY'); };
leaseManager.releaseAttachmentAfterExit(failedRelease);
assert.notEqual(failedRelease.attachmentReleased, true, 'failed metadata release must not claim the lease closed');
assert.doesNotMatch(JSON.stringify(new WorkerManager(cfg).snapshot()), /\bIDA\b|\b9\.2\b|pythonExe|idaDir/);
const manager = new WorkerManager(cfg);
await manager.open('C:\\fixtures\\sample.exe');
await assert.rejects(manager.rpc(manager.get('C:\\fixtures\\sample.exe'), 'decompile', {}), (error) => assertRedacted(error.message));
workerMode = 'runtimeExit';
await assert.rejects(manager.rpc(manager.get('C:\\fixtures\\sample.exe'), 'microcode', {}), (error) => {
  assert.match(error.message, /exited code=3/);
  return assertRedacted(error.message);
});
assert.equal(manager.sessions.size, 0, 'native worker crash must reject pending requests and remove the dead session');
manager.killSession(manager.sessionKey('C:\\fixtures\\sample.exe'));
workerMode = 'success';
const metadataFailure = new WorkerManager(cfg);
await metadataFailure.open('C:\\fixtures\\sample.exe');
metadataFailure.projects.bumpRevision = () => { throw new Error('STORE_BUSY'); };
workerMode = 'metadataFailure';
await assert.rejects(metadataFailure.rpc(metadataFailure.get('C:\\fixtures\\sample.exe'), 'comment', {}), /completed but revision metadata could not be committed/);
assert.equal(metadataFailure.sessions.size, 0, 'committed mutation plus metadata failure must reject and recycle instead of crashing the host or reusing a stale revision');
for (const mode of ['spawnThrow', 'startupError', 'startupExit', 'startupTimeout']) {
  workerMode = mode;
  if (mode === 'startupTimeout') workerContext.setTimeout = (callback) => { setImmediate(callback); return 1; };
  const failing = new WorkerManager(cfg);
  await assert.rejects(failing.open('C:\\fixtures\\sample.exe'), (error) => assertRedacted(error.message));
  for (const key of failing.sessions.keys()) failing.killSession(key);
}
workerContext.setTimeout = setTimeout;
workerMode = 'success';
const partialCommit = new WorkerManager(cfg);
await partialCommit.open('C:\\fixtures\\sample.exe');
partialCommit.projects.bumpRevision = () => ({ dbRevision: 1 });
const partialSession = partialCommit.get('C:\\fixtures\\sample.exe');
partialSession.cache.set('previous', 'stale');
workerMode = 'partialCommit';
await assert.rejects(partialCommit.rpc(partialSession, 'rename', {}), (error) => {
  assert.equal(error.code, 'partial_commit'); assert.equal(error.committed, true); assert.equal(error.saved, true);
  assert.equal(error.recoveryRequired, true); assert.equal(error.journalId, 'journal-test');
  assert.equal(error.durableRevision, 1); assert.equal(error.stage, 'journal'); return true;
});
assert.equal(partialSession.dbRevision, 1); assert.equal(partialSession.cache.size, 0);
partialCommit.killSession(partialSession.key);
workerMode = 'delayedOpen';
const openingManager = new WorkerManager(cfg);
openingManager.projects.attachEngine = () => ({ attachmentId: 'historical', dbRevision: 7 });
openingManager.projects.bumpRevision = () => ({ dbRevision: 8 });
const openArrived = new Promise((resolve) => { openingArrived = resolve; });
const opening = openingManager.open('C:\\fixtures\\sample.exe');
await openArrived;
assert.equal(typeof releaseOpening, 'function');
const openingSession = openingManager.get('C:\\fixtures\\sample.exe');
const earlyWrite = openingManager.rpc(openingSession, 'comment', {});
await new Promise(setImmediate);
assert.equal(writesDuringOpening, 0, 'no operation may run between transport readiness and database attachment');
releaseOpening(); await opening; await earlyWrite;
assert.equal(openingSession.dbRevision, 8, 'the first write must increment the attached historical revision');
openingManager.killSession(openingSession.key);

// Use the actual WorkerManager message pump and route: Promise continuations
// must not relabel a read when the same stdout batch also settles a write.
function dataRequest(mgr, type = 'decompile') {
  let handler;
  installDataRoute({ inject(_names, callback) { callback({ webServer: { register(spec) { handler = spec.handler; } } }); } }, mgr, cfg);
  return new Promise((resolve, reject) => {
    try {
      handler({ method: 'GET', url: '/ig5-data?' + new URLSearchParams({ type, target: 'C:\\fixtures\\sample.exe', ea: '0x1000' }) }, {
        writeHead(status) { assert.equal(status, 200); }, end(body) { resolve(JSON.parse(body)); },
      });
    } catch (error) { reject(error); }
  });
}
function emitResponses(child, records) { child.stdout.emit('data', records.map(record => JSON.stringify(record) + '\n').join('')); }
for (const order of ['normal', 'read-write', 'write-read', 'replace', 'provider-mismatch']) {
  workerMode = 'dataBatch';
  const batchManager = new WorkerManager(cfg);
  let attachmentSequence = 0;
  batchManager.projects.attachEngine = () => ({ attachmentId: 'at-' + (++attachmentSequence), dbRevision: 0 });
  batchManager.projects.bumpRevision = () => ({ dbRevision: 1 });
  await batchManager.open('C:\\fixtures\\sample.exe');
  const batchSession = batchManager.get('C:\\fixtures\\sample.exe'), batchChild = exchangeChild;
  const response = dataRequest(batchManager);
  await new Promise(setImmediate);
  const read = batchChild.sent.find(record => record.method === 'decompile');
  assert(read, 'data read must reach the real message pump');
  const readResult = { id: read.id, result: { ea: '0x1000', code: 'snapshot-zero' } };
  if (order === 'normal') {
    emitResponses(batchChild, [readResult]);
    const normal = await response;
    assert.equal(normal.error, undefined);
    assert.equal(normal.data.code, 'snapshot-zero');
    for (const field of ['target', 'engine', 'projectId', 'artifactId', 'sha256', 'provider', 'attachmentId', 'dbRevision']) {
      assert.equal(normal[field], normal.data._ig5[field], 'outer identity must match the worker snapshot: ' + field);
    }
  } else if (order === 'provider-mismatch') {
    const originalRPC = batchManager.rpc;
    // The real worker supplies complete evidence; corrupt it at the boundary
    // to ensure the route also checks the returned evidence, not only session.
    batchManager.rpc = (...args) => originalRPC.apply(batchManager, args).then(data => ({ ...data, _ig5: { ...data._ig5, attachmentId: 'other-attachment' } }));
    // The first request is already pending, so exercise a new request using
    // this deliberately corrupted transport boundary and drain the first.
    const corruptResponse = dataRequest(batchManager);
    await new Promise(setImmediate);
    const corruptRead = batchChild.sent.filter(record => record.method === 'decompile').at(-1);
    emitResponses(batchChild, [readResult, { id: corruptRead.id, result: { ea: '0x1000', code: 'foreign' } }]);
    assert.equal((await response).error, undefined);
    assert.equal((await corruptResponse).code, 'STALE_DATA_CONTEXT');
  } else if (order === 'replace') {
    emitResponses(batchChild, [readResult]);
    batchManager.killSession(batchSession.key);
    const reopened = batchManager.open('C:\\fixtures\\sample.exe');
    const stale = await response;
    assert.equal(stale.code, 'STALE_DATA_CONTEXT'); assert.equal(stale.data, undefined);
    await reopened;
    assert.equal(batchManager.get('C:\\fixtures\\sample.exe').attachmentId, 'at-2');
  } else {
    const mutation = batchManager.withSessions([batchSession], () => batchManager.rpc(batchSession, 'comment', { ea: '0x1000', text: 'fixture' }));
    await new Promise(setImmediate);
    const write = batchChild.sent.find(record => record.method === 'comment');
    const writeResult = { id: write.id, result: { ok: true } };
    emitResponses(batchChild, order === 'read-write' ? [readResult, writeResult] : [writeResult, readResult]);
    const stale = await response;
    assert.equal(stale.code, 'STALE_DATA_CONTEXT'); assert.equal(stale.data, undefined);
    await mutation; assert.equal(batchSession.dbRevision, 1);
  }
  batchManager.killSession(batchSession.key);
}
console.log('Data exchange snapshots: ordinary complete evidence, both stdout batch orders, close/reopen, and mismatched provider evidence passed.');

// Evaluate the exact public apply() wrapper with the real tool definitions and
// WorkerManager. Cordis registration is controlled; no approval or engine is
// bypassed in a running host. JSON serialization only bridges these VM realms.
function wrappedTools(mgr, services = {}, cfgOverride = {}) {
  let wrapped;
  const apply = vm.runInNewContext(source.slice(source.indexOf('export function apply(')).replace('export function apply(', 'function apply(').replaceAll('import.meta.url', JSON.stringify(new URL('../index.js', import.meta.url).href)) + '\napply;', {
    IMPLEMENTATION_REVISION: REVISION,
    fileURLToPath, memorySchema, knowledgeSchema, planningRequestKey, failureBinding,
    diagAppend() {}, installLcmBridge: () => ({ async activate() {}, async dispose() {} }),
    installDelegationControl: () => ({ charge() {} }),
    installAutonomyHost: () => ({ beforePreExecute() {}, dispose() {} }),
    RootInvestigationStore, parseAndStripResearch, RESEARCH_BINDING_SCHEMA, runManagedToolExecution,
    resolveConfig: () => ({ ...cfg, ...cfgOverride }), WorkerManager: class { constructor() { return mgr; } },
    installDiagRoute() {}, installJobsRoute() {}, installDataRoute() {}, installActionRoute() {}, installApprovalGate() {},
    defineIg5Tools, IG5_WRITE_TOOLS: WRITE_TOOLS,
    PLUGIN_ID: 'dsh-infinite-gen-5', engineId, publicEngineError,
    jsonToolOutput: value => JSON.parse(JSON.stringify(value)),
    installWorkflow(_ctx, options) { wrapped = options.definitions; return { async dispose() {} }; },
  });
  apply({ effect(body) { body(); }, get(name) { return services[name]; } }, cfg);
  return wrapped;
}
for (const expectedRevision of [undefined, 0]) {
  workerMode = 'dataBatch';
  const queueManager = new WorkerManager(cfg);
  let attachments = 0;
  queueManager.projects.attachEngine = () => ({ attachmentId: 'queue-at-' + (++attachments), dbRevision: 0 });
  queueManager.projects.bumpRevision = () => ({ dbRevision: 1 });
  await queueManager.open('C:\\fixtures\\sample.exe');
  const oldSession = queueManager.get('C:\\fixtures\\sample.exe'), oldChild = exchangeChild;
  const tools = wrappedTools(queueManager), comment = tools.find(tool => tool.name === 'ig5_comment');
  const predecessor = queueManager.withSessions([oldSession], () => queueManager.rpc(oldSession, 'decompile', { ea: '0x1000' }));
  const predecessorRejected = assert.rejects(predecessor, /worker 已被关闭/);
  await new Promise(setImmediate);
  const queued = comment.execute({ target: 'C:\\fixtures\\sample.exe', ea: '0x1000', text: 'planned for old attachment',
    ...(expectedRevision === undefined ? {} : { expected_revision: expectedRevision }) }, { agent: { id: 'queue-fixture' } });
  const queuedRejected = assert.rejects(queued, { code: 'STALE_SESSION_CONTEXT' });
  // LCM activation now yields before selecting the attachment. Wait until this
  // call has entered the old session queue before replacing that session.
  await new Promise(setImmediate);
  queueManager.killSession(oldSession.key);
  const reopening = queueManager.open('C:\\fixtures\\sample.exe');
  await predecessorRejected; await queuedRejected; await reopening;
  const currentSession = queueManager.get('C:\\fixtures\\sample.exe'), currentChild = exchangeChild;
  assert.equal(oldSession.attachmentId, 'queue-at-1'); assert.equal(currentSession.attachmentId, 'queue-at-2');
  assert.equal(oldChild.sent.some(request => request.method === 'comment'), false);
  assert.equal(currentChild.sent.some(request => request.method === 'comment'), false, 'old queued tool must not write through the new attachment');
  assert.equal(currentSession.dbRevision, 0);
  const currentWrite = comment.execute({ target: 'C:\\fixtures\\sample.exe', ea: '0x1000', text: 'new attachment review', expected_revision: 0 }, { agent: { id: 'queue-fixture' } });
  await new Promise(setImmediate);
  const submitted = currentChild.sent.find(request => request.method === 'comment');
  assert(submitted, 'a fresh tool call bound to the new attachment must still execute');
  emitResponses(currentChild, [{ id: submitted.id, result: { ok: true } }]);
  const written = await currentWrite;
  assert.equal(written._ig5.attachmentId, 'queue-at-2'); assert.equal(currentSession.dbRevision, 1);
  queueManager.killSession(currentSession.key);
}
console.log('Public queued tools: failed old session cannot transfer a write to a reopened attachment, with or without expected_revision; fresh calls still work.');
workerContext.spawn = nativeSpawn;
const missingRuntime = new WorkerManager({ ...cfg, pythonExe: path.join(os.tmpdir(), 'ig5-deliberately-missing-runtime.exe') });
await assert.rejects(missingRuntime.open('C:\\fixtures\\sample.exe'), /ENOENT/);
assert.equal(missingRuntime.sessions.size, 0, 'early spawn failure must be caught rather than become an uncaught error');

// Verify revision-keyed LRU static read cache hits without extra worker RPC and invalidates on dbRevision bump
{
  const cacheRoute = makeRoute(true);
  const snap0 = encodeURIComponent(JSON.stringify(cacheRoute.mgr.evidence(cacheRoute.session)));
  const q0 = '?type=decompile&target=' + encodeURIComponent(cacheRoute.target) + '&ea=0x401000&expected_snapshot=' + snap0;
  const r1 = await cacheRoute.request(q0);
  assert.equal(r1.status, 200);
  assert.equal(cacheRoute.calls.length, 1);
  const r2 = await cacheRoute.request(q0);
  assert.equal(r2.status, 200);
  assert.equal(cacheRoute.calls.length, 1, 'identical static read at same dbRevision must hit in-memory LRU cache');
  cacheRoute.session.dbRevision = 1;
  const staleRes = await cacheRoute.request(q0);
  assert.equal(staleRes.body.code, 'STALE_DATA_CONTEXT', 'old snapshot must be rejected after dbRevision bump');
  const snap1 = encodeURIComponent(JSON.stringify(cacheRoute.mgr.evidence(cacheRoute.session)));
  const q1 = '?type=decompile&target=' + encodeURIComponent(cacheRoute.target) + '&ea=0x401000&expected_snapshot=' + snap1;
  const r3 = await cacheRoute.request(q1);
  assert.equal(r3.status, 200);
  assert.equal(cacheRoute.calls.length, 2, 'bumping dbRevision must fetch fresh worker data');
  assert.equal(r3.body.dbRevision, 1);
}

// Verify DSH 0.3 ig5_open background job ownership: workbench UI calls bypass jobs.start and track locally in mgr, while live agent calls keep native jobs.start with owner.
{
  const startedJobs = [];
  const tracked = [];
  const finished = [];
  const fakeJobs = {
    start(spec) {
      startedJobs.push(spec);
      const id = `native-job-${startedJobs.length}`;
      spec.run({ id, updateProgress() {}, append() {} });
      return id;
    },
  };
  let resolveUiOpen;
  let resolveAgentOpen;
  const openMgr = {
    scope: { run(_store, fn) { return fn(); } },
    checkCancelled() {},
    get() { return null; },
    selectedTarget() { return null; },
    trackJob(id, target, label) { tracked.push({ id, target, label }); },
    noteProgress() {},
    finishJob(id, state, detail) { finished.push({ id, state, detail }); },
    close() {},
    open(target) {
      return new Promise((resolve) => {
        if (target.endsWith('ui-sample.exe')) resolveUiOpen = resolve;
        else resolveAgentOpen = resolve;
      });
    },
  };
  const tools = wrappedTools(openMgr, { jobs: fakeJobs }, { backgroundOpen: true });
  const openTool = tools.find((tool) => tool.name === 'ig5_open');
  const uiTarget = path.join(os.tmpdir(), `ig5-ui-sample-${Date.now()}-ui-sample.exe`);
  const agentTarget = path.join(os.tmpdir(), `ig5-agent-sample-${Date.now()}-agent-sample.exe`);
  fs.writeFileSync(uiTarget, 'MZ');
  fs.writeFileSync(agentTarget, 'MZ');
  try {
    const uiRes = await openTool.execute({ path: uiTarget }, { agent: { id: 'ig5-workbench-ui', sessionId: 'ig5-workbench-ui', isWorkbenchUi: true } });
    assert.equal(uiRes.kind, 'background');
    assert.match(uiRes.jobId, /^ig5-open-ui-/);
    assert.equal(startedJobs.length, 0, 'workbench UI ig5_open must not call jobs.start with a non-live owner');
    assert.equal(tracked.length, 1);
    assert.equal(tracked[0].id, uiRes.jobId);
    resolveUiOpen({ target: uiTarget, n_funcs: 12, bits: 64, elapsedMs: 50, partial: false });
    await new Promise((r) => setImmediate(r));
    assert.equal(finished.length, 1);
    assert.equal(finished[0].id, uiRes.jobId);
    assert.equal(finished[0].state, 'completed');

    const agentRes = await openTool.execute({ path: agentTarget }, { agent: { id: 'live-agent-1' } });
    assert.equal(agentRes.kind, 'background');
    assert.equal(agentRes.jobId, 'native-job-1');
    assert.equal(startedJobs.length, 1);
    assert.equal(startedJobs[0].owner, 'live-agent-1');
    resolveAgentOpen({ target: agentTarget, n_funcs: 5, bits: 64, elapsedMs: 20, partial: false });
    await new Promise((r) => setImmediate(r));
    assert.equal(finished.length, 2);
    assert.equal(finished[1].id, 'native-job-1');
  } finally {
    try { fs.unlinkSync(uiTarget); } catch {}
    try { fs.unlinkSync(agentTarget); } catch {}
  }
}

console.log('IG5 data route and metadata: approval isolation, executed engine/target audit attribution, user_only, LRU cache invalidation, inactive sessions, and success/failure Reverse redaction passed.');
