// Offline bridge tests. The only real server traffic is initialization and
// discovery in fresh temporary homes. Sidecar requests use an inert HTTP mock.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { createIg5McpHost, listUiBridges, computeArgsDigest } from '../source/mcp_host_bridge.js';
import { installApprovalGate } from '../source/approval_gate.js';
import { installReadOnlyDataRoute } from '../source/read_only_data_route.js';

const root = path.resolve(import.meta.dirname, '..');
function fixture(t) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-bridge-test-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  return home;
}

test('IG5_HOME initializes the UI bridge, CLI wins and the handshake reflects actual policy', async t => {
  const home = fixture(t);
  const pointer = path.join(home, 'state', 'mcp-ui-bridge.json');
  const owner = () => JSON.parse(fs.readFileSync(pointer, 'utf8')).id;
  const a = await createIg5McpHost({ cfg: { home, toolset: 'core' }, approvalPolicy: 'two-step', applyPlugin() {} });
  await a.startLoopbackBridge();
  const first = owner();
  try {
    for (const [toolset, policy, flags] of [['core', 'two-step', []], ['full', 'auto', ['--home', home]]]) {
      const envHome = flags.length ? path.join(home, 'should-not-exist') : home;
      const result = spawnSync(process.execPath, [path.join(root, 'mcp_server.js'), '--toolset', toolset, '--approval-policy', policy, ...flags], {
        cwd: root, timeout: 30000, windowsHide: true, encoding: 'utf8',
        env: { ...process.env, HOME: home, USERPROFILE: home, IG5_HOME: envHome, IG5_NO_UI_BRIDGE: '0' },
        input: [
          { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'fixture', version: '1' } } },
          { jsonrpc: '2.0', method: 'notifications/initialized' },
          { jsonrpc: '2.0', id: 2, method: 'tools/list' },
        ].map(msg => JSON.stringify(msg) + '\n').join(''),
      });
      assert.equal(result.status, 0, result.stderr);
      const responses = result.stdout.trim().split(/\r?\n/).map(s => JSON.parse(s));
      const { instructions, serverInfo } = responses.find(msg => msg.id === 1).result;
      const { tools } = responses.find(msg => msg.id === 2).result;
      assert.equal(serverInfo.version, JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version);
      assert.ok(instructions.includes('toolset=' + toolset));
      assert.ok(instructions.includes('policy=' + policy));
      assert.ok(instructions.includes((tools.length - 2) + ' IG5 tools'));
      if (toolset === 'core') assert.doesNotMatch(instructions, /44|automatic approval|without manual approval/i);
      if (flags.length) assert.equal(fs.existsSync(envHome), false);
      assert.equal(owner(), first, 'the first server must stay discoverable after another process exits');
    }
    const b = await createIg5McpHost({ cfg: { home, bridgeClient: 'antigravity', toolset: 'full' }, approvalPolicy: 'auto', applyPlugin() {} });
    await b.startLoopbackBridge();
    try {
      assert.notEqual(owner(), first);
      assert.equal(listUiBridges(home).length, 2, 'two servers can share the same PID');
      assert.deepEqual(listUiBridges(home, { approvalPolicy: 'two-step' }).map(r => r.id), [first]);
      assert.equal(listUiBridges(home, { bridgeClient: 'antigravity', approvalPolicy: 'two-step' }).length, 0);
      assert.deepEqual(listUiBridges(home, { bridgeClient: 'antigravity', toolset: 'full', approvalPolicy: 'auto' }).map(r => r.id), [owner()]);
    } finally { await b.dispose(); }
    assert.equal(owner(), first);
  } finally { await a.dispose(); }
  assert.equal(fs.existsSync(pointer), false);
  assert.deepEqual(listUiBridges(home), []);
});

test('overlapping approval requests keep their own arguments and confirmation receipts', async t => {
  const home = fixture(t);
  const dispatched = [];
  const host = await createIg5McpHost({
    cfg: { home, artifactDir: home }, approvalPolicy: 'two-step',
    applyPlugin(ctx, cfg) {
      installApprovalGate(ctx, cfg, {
        beforePreExecute: () => new Promise(resolve => setImmediate(resolve)),
      });
      ctx.tools.register({ name: 'ig5_comment', execute(args) { dispatched.push(args.text); return { ok: true }; } });
    },
  });
  try {
    const args = [{ text: 'first' }, { text: 'second' }];
    const call = a => host.callTool('ig5_comment', a);
    const requests = await Promise.all(args.map(call));
    const receipts = requests.map(r => JSON.parse(r.content[0].text));
    assert.deepEqual(receipts.map(r => r.status), ['APPROVAL_REQUIRED', 'APPROVAL_REQUIRED']);
    assert.deepEqual(receipts.map(r => r.argsSha256), args.map(computeArgsDigest));
    assert.notEqual(receipts[0].confirm_token, receipts[1].confirm_token);
    assert.deepEqual(dispatched, []);
    const confirmed = args.map((a, i) => ({ ...a, confirm_token: receipts[i].confirm_token }));
    const attempts = await Promise.all([call(confirmed[0]), call(args[1])]);
    assert.equal(attempts[0].isError, undefined);
    assert.equal(JSON.parse(attempts[1].content[0].text).status, 'APPROVAL_REQUIRED');
    assert.equal((await call(confirmed[0])).isError, true, 'a receipt is single-use');
    assert.equal((await call(confirmed[1])).isError, undefined);
    assert.deepEqual(dispatched, ['first', 'second']);
  } finally { await host.dispose(); }
});

test('workbench snapshots return functions, CFG and audit data for the selected session', async t => {
  const home = fixture(t);
  const session = { target: 'fixture', engine: 'ghidra', provider: 'fake', artifactId: 'a', projectId: 'p',
    attachmentId: 'attachment', dbRevision: 2, sha256: '1'.repeat(64) };
  const calls = [];
  const manager = {
    sessions: new Map([[session.target, session]]),
    sessionKey: (target, engine) => engine === session.engine ? target : '',
    alive: s => s === session, evidence: s => s,
    rpc: async (s, method, params) => {
      calls.push([method, params.ea]);
      return { source: method, _ig5: s };
    },
  };
  const host = await createIg5McpHost({
    cfg: { home, artifactDir: home }, approvalPolicy: 'two-step',
    applyPlugin(ctx, cfg) {
      ctx.tools.register({ name: 'ig5_status', execute: () => ({ sessions: [{ target: 'other', engine: 'reverse' }, session] }) });
      installReadOnlyDataRoute(ctx, manager, cfg, { diagAppend() {}, publicEngineError: e => e.message });
    },
  });
  try {
    const { structuredContent: result } = await host.callTool('ig5_workbench', { target: session.target, ea: '0x1000' });
    assert.equal(result.selected.engine, 'ghidra');
    assert.equal(result.functions.source, 'funcs');
    assert.equal(result.cfg.source, 'cfg');
    assert.deepEqual(result.audit, { rows: [], total: 0, offset: 0, limit: 30 });
    assert.deepEqual(calls, [['funcs', undefined], ['cfg', '0x1000']]);
  } finally { await host.dispose(); }
});

// Load the actual Sidecar module with a minimal SDK and an isolated stand-in
// for the local plugin. No sidecar SDK, profile or target is required.
async function loadPanel(home) {
  const put = (relative, body) => {
    const p = path.join(home, relative);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, body);
    return pathToFileURL(p).href;
  };
  const sdk = put('node_modules/sidecar_sdk/index.js', `
    export const routes = new Map();
    export class SidecarApp { page() {} api(name, handler) { routes.set(name, handler); } run() {} }
    export class Response { constructor(text, opts) { this.text = text; this.status = opts.status; } }
  `);
  put('node_modules/sidecar_sdk/package.json', '{"type":"module","main":"index.js"}');
  put('package.json', '{"type":"module"}');
  put('index.js', 'export function apply() { throw new Error("No real plugin permitted"); }');
  put('source/mcp_workbench_html.js', 'export function buildFullWorkbenchHtml() {}');
  const config = { toolset: 'core', approvalPolicy: 'two-step', bridgeClient: 'antigravity', repoRoot: home };
  put('ig5_source.json', JSON.stringify(config));
  const realModule = pathToFileURL(path.join(root, 'source', 'mcp_host_bridge.js')).href;
  const stub = put('source/mcp_host_bridge.js', `
    export { listUiBridges } from ${JSON.stringify(realModule)};
    export const calls = [];
    export const resolveMultiHostConfig = cfg => ({ ...cfg, home: ${JSON.stringify(home)} });
    export async function createIg5McpHost({ cfg, approvalPolicy }) {
      calls.push([cfg.toolset, approvalPolicy]);
      return {
        async postInternalRoute() { calls.push('local POST'); return { statusCode: 403, body: { ok: false } }; },
        async queryInternalRoute() { return { statusCode: 200, body: { sessions: [] } }; },
      };
    }
  `);
  const panel = put('main.mjs', fs.readFileSync(path.join(root, 'hosts/antigravity/sidecars/ig5_panel/main.mjs'), 'utf8'));
  await import(panel);
  const { routes } = await import(sdk);
  const { calls } = await import(stub);
  return { config, calls, routes, put };
}

test('Sidecar preserves installed policy and never replays a POST on a lost response', async t => {
  const home = fixture(t);
  const { config, calls, routes, put } = await loadPanel(home);
  const action = () => routes.get('/ig5-action')({ fixture: true });
  const record = { ...config, home, pid: process.pid, port: 12345, id: 'mcp-session-0123456789ab',
    token: 'a'.repeat(48), updatedAt: new Date().toISOString() };
  const write = info => put('state/mcp-ui-bridges/' + info.id + '.json', JSON.stringify(info));
  let mode = 'reply';
  const sent = [];
  t.mock.method(http, 'request', (options, reply) => {
    sent.push([options.method, options.port]);
    const req = new EventEmitter();
    req.destroy = () => {};
    req.write = () => {};
    req.end = () => {
      if (mode === 'timeout') return req.emit('timeout');
      if (mode === 'lost') return req.emit('error', new Error('simulated lost response'));
      const response = new EventEmitter();
      reply(response);
      if (mode === 'aborted') return response.emit('aborted');
      response.emit('data', Buffer.from('{"ok":true}'));
      response.emit('end');
    };
    return req;
  });
  write({ ...record, id: 'mcp-session-111111111111', port: 12346, approvalPolicy: 'auto' });
  assert.equal((await action()).status, 403);
  assert.deepEqual(calls, [['core', 'two-step'], 'local POST']);
  assert.deepEqual(sent, [], 'a different approval policy must not be selected');
  write(record);
  assert.equal((await action()).status, 409, 'do not switch to another session on a write');
  await routes.get('/ig5-jobs')();
  assert.equal((await action()).status, 200);
  for (mode of ['timeout', 'lost', 'aborted']) {
    const result = await action();
    assert.equal(result.status, 502);
    assert.equal(JSON.parse(result.text).code, 'IG5_BRIDGE_OUTCOME_UNKNOWN');
  }
  assert.deepEqual(sent, [['GET', 12345], ...Array(4).fill(['POST', 12345])]);
  assert.deepEqual(calls, [['core', 'two-step'], 'local POST'], 'no fallback after dispatch');
});
