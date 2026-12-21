import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { apply } from '../index.js';
import { createIg5McpHost, MCP_WORKBENCH_URI } from '../source/mcp_host_bridge.js';
import { verifyManifestFast } from './fast_hash_verify.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');

function walkStrictModelSchema(toolName, node, loc, issues) {
  if (!node || typeof node !== 'object') return;
  if ('oneOf' in node) issues.push(`${toolName}:${loc} still contains oneOf`);
  if ('const' in node) issues.push(`${toolName}:${loc} still contains const`);
  if (Array.isArray(node.enum)) {
    if (node.enum.length === 0) issues.push(`${toolName}:${loc} has empty enum array`);
    for (const [i, v] of node.enum.entries()) {
      if (v === '' || v === null || v === undefined) issues.push(`${toolName}:${loc}.enum[${i}] is empty`);
    }
  }
  if (node.properties) {
    for (const [k, v] of Object.entries(node.properties)) walkStrictModelSchema(toolName, v, `${loc}.${k}`, issues);
  }
  if (node.items) walkStrictModelSchema(toolName, node.items, `${loc}[]`, issues);
  if (Array.isArray(node.anyOf)) {
    node.anyOf.forEach((branch, idx) => walkStrictModelSchema(toolName, branch, `${loc}.anyOf[${idx}]`, issues));
  }
}

test('MCP host bridge: Core 8 -> Full 44 list_changed, Gemini/Claude/Codex strict schemas, and MCP App workbench', async () => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-mcp-test-'));
  let listChangedCount = 0;
  const host = await createIg5McpHost({
    applyPlugin: apply,
    cfg: {
      home: path.join(scratch, 'home'),
      artifactDir: path.join(scratch, 'artifacts'),
      projectRoot: path.join(scratch, 'projects'),
      toolset: 'core',
      backgroundOpen: false,
    },
    approvalPolicy: 'two-step',
    onToolsChanged: () => { listChangedCount += 1; },
  });

  try {
    // 1) Core mode exposes Core 8 + ig5_workbench + app-only ig5_workbench_data = 10 tools
    const coreTools = host.listTools();
    assert.equal(coreTools.length, 10);
    const wbTool = coreTools.find(t => t.name === 'ig5_workbench');
    assert.ok(wbTool, 'ig5_workbench MCP App entrypoint must exist');
    assert.equal(wbTool._meta.ui.resourceUri, MCP_WORKBENCH_URI);
    assert.equal(wbTool._meta['com.google.antigravity/ui'].entrypoints.length, 2);
    const dataTool = coreTools.find(t => t.name === 'ig5_workbench_data');
    assert.deepEqual(dataTool._meta.ui.visibility, ['app']);

    // 2) Calling inactive tool in core mode gives actionable guidance
    const inactive = await host.callTool('ig5_crypto', { action: 'inspect' });
    assert.equal(inactive.isError, true);
    assert.match(inactive.content[0].text, /TOOL_NOT_ACTIVE/);

    // 3) Expand to Full 44 via ig5_profile -> triggers list_changed notification
    const profRes = await host.callTool('ig5_profile', { toolset: 'full' });
    assert.ok(!profRes.isError);
    await new Promise(r => setTimeout(r, 30));
    assert.ok(listChangedCount >= 1, 'toolset switch must trigger notifications/tools/list_changed');

    const fullTools = host.listTools();
    assert.equal(fullTools.length, 46); // 44 IG5 tools + ig5_workbench + ig5_workbench_data

    // 4) Every MCP tool schema passes strict Gemini / Antigravity / Claude / OpenAI intersection rules
    const schemaIssues = [];
    for (const tool of fullTools) {
      assert.equal(tool.inputSchema.type, 'object', `${tool.name} top-level schema must be object`);
      walkStrictModelSchema(tool.name, tool.inputSchema, 'inputSchema', schemaIssues);
    }
    assert.deepEqual(schemaIssues, []);

    // 5) Two-step approval gate: write tool requires confirmation, rejects forged token, accepts exact single-use token
    const targetPath = path.join(scratch, 'dummy.bin');
    const firstAttempt = await host.callTool('ig5_comment', { target: targetPath, ea: '0x401000', text: 'verified note' });
    assert.equal(firstAttempt.isError, true);
    const approvalPayload = JSON.parse(firstAttempt.content[0].text);
    assert.equal(approvalPayload.status, 'APPROVAL_REQUIRED');
    assert.match(approvalPayload.confirm_token, /^ig5-confirm-[0-9a-f]{32}$/);

    // Forged / mismatched arguments with valid token must still be rejected!
    const tamperedAttempt = await host.callTool('ig5_comment', {
      target: targetPath,
      ea: '0x401000',
      text: 'TAMPERED PAYLOAD',
      confirm_token: approvalPayload.confirm_token,
    });
    assert.equal(tamperedAttempt.isError, true);
    assert.equal(JSON.parse(tamperedAttempt.content[0].text).status, 'APPROVAL_REQUIRED');

    // Original token is still valid for the exact approved arguments (and reaches execution, which fails only because target session isn't open)
    const approvedAttempt = await host.callTool('ig5_comment', {
      target: targetPath,
      ea: '0x401000',
      text: 'verified note',
      confirm_token: approvalPayload.confirm_token,
    });
    assert.equal(approvedAttempt.isError, true);
    assert.doesNotMatch(approvedAttempt.content[0].text, /APPROVAL_REQUIRED/, 'Confirmed token must pass the approval gate');

    // Single-use token cannot be replayed a second time
    const replayAttempt = await host.callTool('ig5_comment', {
      target: targetPath,
      ea: '0x401000',
      text: 'verified note',
      confirm_token: approvalPayload.confirm_token,
    });
    assert.equal(JSON.parse(replayAttempt.content[0].text).status, 'APPROVAL_REQUIRED');

    // 6) MCP App workbench HTML resource & 8 skill prompts
    const resources = host.listResources();
    assert.equal(resources.length, 1);
    assert.equal(resources[0].uri, MCP_WORKBENCH_URI);
    assert.equal(resources[0].mimeType, 'text/html;profile=mcp-app');
    const htmlRes = host.readResource(MCP_WORKBENCH_URI);
    assert.match(htmlRes.contents[0].text, /ui\/initialize/);
    assert.match(htmlRes.contents[0].text, /ig5_workbench_data/);

    const wbSnap = await host.callTool('ig5_workbench', {});
    assert.equal(wbSnap.structuredContent.plugin, 'dsh-infinite-gen-5');
    assert.equal(wbSnap.structuredContent.toolset, 'full');

    // Verify /ig5-action fail-closed guard when approvalMode !== 'auto'
    const strictActionRes = await host.postInternalRoute('/ig5-action', { tool: 'ig5_close', args: { target: targetPath } });
    assert.equal(strictActionRes.statusCode, 403);

    const prompts = host.listPrompts();
    assert.equal(prompts.length, 8);
    const triagePrompt = host.getPrompt('ig5-triage', { target: 'C:\\sample.exe' });
    assert.match(triagePrompt.messages[0].content.text, /sample\.exe/);
  } finally {
    await host.dispose();
    fs.rmSync(scratch, { recursive: true, force: true });
  }
});

test('Issue #40 regression: untouched session is not locked on abort; cancelled Core 8 session can diagnose and resume', async () => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-cancel-resume-'));
  const tools = new Map();
  const listeners = new Map();
  const effects = [];
  const ctx = {
    tools: { register(d) { tools.set(d.name, d); return () => tools.delete(d.name); } },
    on(name, fn) {
      if (!listeners.has(name)) listeners.set(name, []);
      listeners.get(name).push(fn);
      return () => {};
    },
    get(name) { return name === 'approval' ? { request: async () => 'allowed-once' } : undefined; },
    inject() { return { dispose() {} }; },
    effect(fn) { const d = fn(); if (typeof d === 'function') effects.push(d); },
  };

  try {
    apply(ctx, {
      home: path.join(scratch, 'home'),
      artifactDir: path.join(scratch, 'artifacts'),
      projectRoot: path.join(scratch, 'projects'),
      toolset: 'core',
      backgroundOpen: false,
    });

    const emitSession = (session, event) => {
      for (const fn of (listeners.get('session/event') || [])) fn(session, event);
    };
    const emitAgent = (agent) => {
      for (const fn of (listeners.get('agent/created') || [])) fn({ agent });
    };

    const sessionA = { id: 'sess-untouched', header: { id: 'sess-untouched' } };
    const agentA = { id: 'sess-untouched', sessionId: 'sess-untouched', session: sessionA };
    emitAgent(agentA);

    // 1) Aborting a turn BEFORE any IG5 tool was ever called must NOT lock the session (ops: 0 fix)
    emitSession(sessionA, { type: 'turn/start', data: { turn: 1 } });
    emitSession(sessionA, { type: 'turn/end', data: { turn: 1, reason: { kind: 'aborted', reason: { kind: 'user' } } } });
    const statusOk = await tools.get('ig5_status').execute({}, { agent: agentA });
    assert.ok(Array.isArray(statusOk.sessions), 'Untouched session must not be locked by unrelated turn abort');

    // 2) Now sessionA has IG5 history (ops >= 1); aborting a subsequent turn latches cancellation
    emitSession(sessionA, { type: 'turn/start', data: { turn: 2 } });
    emitSession(sessionA, { type: 'turn/end', data: { turn: 2, reason: { kind: 'aborted', reason: { kind: 'user' } } } });
    await assert.rejects(
      () => tools.get('ig5_status').execute({}, { agent: agentA }),
      err => err.code === 'IG5_CANCELLED_BEFORE_DISPATCH',
    );

    // 3) ig5_doctor operation=session exposes cancellation state and recovery instructions
    const diag = await tools.get('ig5_doctor').execute({ operation: 'session' }, { agent: agentA });
    assert.equal(diag.control.cancelled, true);
    assert.ok(diag.recoveryActions.length > 0);

    // 4) Non-human turn cannot clear cancellation via Core 8 ig5_profile collaboration.resume
    await assert.rejects(
      () => tools.get('ig5_profile').execute({ collaboration: { action: 'resume' } }, { agent: agentA }),
      err => err.code === 'RESUME_REQUIRES_DIRECT_HUMAN',
    );

    // 5) Direct-human turn CAN clear cancellation directly inside Core 8 via ig5_profile collaboration.resume!
    emitSession(sessionA, {
      type: 'user/message',
      data: { content: [{ type: 'text', text: 'Resume IG5' }], source: { kind: 'user' } },
    });
    const resumed = await tools.get('ig5_profile').execute({ collaboration: { action: 'resume' } }, { agent: agentA });
    assert.equal(resumed.collaboration.cancelled, false);
    assert.equal(resumed.collaboration.resumed, true);

    const statusAfterResume = await tools.get('ig5_status').execute({}, { agent: agentA });
    assert.ok(Array.isArray(statusAfterResume.sessions));

    // 6) Subagent abort (parent or child turn/end) MUST NOT lock the root session (issue #40)
    const childSession = { id: 'sess-child-1', header: { id: 'sess-child-1', parentSession: sessionA.id } };
    const childAgent = { id: 'sess-child-1', sessionId: 'sess-child-1', session: childSession };
    emitAgent(childAgent);
    emitSession(childSession, { type: 'turn/start', data: { turn: 1 } });
    emitSession(childSession, { type: 'turn/end', data: { turn: 1, reason: { kind: 'aborted', reason: { kind: 'parent' } } } });
    emitSession(childSession, { type: 'turn/end', data: { turn: 2, reason: { kind: 'aborted', reason: { kind: 'user' } } } });
    const statusAfterChildAbort = await tools.get('ig5_status').execute({}, { agent: agentA });
    assert.ok(Array.isArray(statusAfterChildAbort.sessions), 'Child subagent abort must not lock root session');

    // 7) Clearing a host goal (/goal clear) MUST NOT lock the root session (issue #40)
    emitSession(sessionA, { type: 'goal/change', data: { operation: 'clear' } });
    const statusAfterGoalClear = await tools.get('ig5_status').execute({}, { agent: agentA });
    assert.ok(Array.isArray(statusAfterGoalClear.sessions), 'goal/change clear must not lock IG5 tools');
  } finally {
    for (const fn of effects.reverse()) await fn();
    fs.rmSync(scratch, { recursive: true, force: true });
  }
});

test('Stdio mcp_server.js process + multi-host manifests + fast_hash_verify', async () => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-stdio-e2e-'));
  try {
    // 1) Spawn real mcp_server.js over stdio in default full-auto mode (zero approval prompts even on ig5_dbg!)
    const child = spawn(process.execPath, [
      path.join(ROOT, 'mcp_server.js'),
      '--home', path.join(scratch, 'home'),
      '--toolset', 'full',
      '--no-ui-bridge',
    ], { cwd: ROOT, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });

    const responses = new Map();
    let buf = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', chunk => {
      buf += chunk;
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        if (msg.id !== undefined) responses.set(msg.id, msg);
      }
    });

    const waitForId = async (id) => {
      const deadline = Date.now() + 15000;
      while (!responses.has(id)) {
        if (Date.now() > deadline) throw new Error(`Timed out waiting for RPC id ${id}`);
        await new Promise(r => setTimeout(r, 15));
      }
      return responses.get(id);
    };

    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } } }) + '\n');
    const initResp = await waitForId(1);
    assert.equal(initResp.result.protocolVersion, '2025-03-26');
    assert.equal(initResp.result.capabilities.tools.listChanged, true);

    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n');
    const listResp = await waitForId(2);
    assert.equal(listResp.result.tools.length, 46);

    // In default full-auto mode, BOTH L1 (ig5_rename) AND L3 dynamic debugger (ig5_dbg) pass straight through without APPROVAL_REQUIRED!
    const dbgToolSchema = listResp.result.tools.find(t => t.name === 'ig5_dbg');
    assert.equal('confirm_token' in dbgToolSchema.inputSchema.properties, false, 'auto mode omits confirm_token schema overhead');

    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'ig5_rename', arguments: { target: path.join(scratch, 'none.exe'), ea: '0x401000', new_name: 'sub_init' } } }) + '\n');
    const l1Resp = await waitForId(3);
    assert.doesNotMatch(l1Resp.result.content[0].text, /APPROVAL_REQUIRED/);

    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'ig5_dbg', arguments: { target: path.join(scratch, 'none.exe'), op: 'state', backend: 'x64dbg' } } }) + '\n');
    const l3Resp = await waitForId(4);
    assert.doesNotMatch(l3Resp.result.content[0].text, /APPROVAL_REQUIRED/, 'Dynamic debugger ig5_dbg must run full-auto without approval prompt');

    // Workbench direct /ig5-action via MCP App ig5_workbench_data route="action" in default auto mode
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'ig5_workbench_data', arguments: { route: 'action', query: { tool: 'ig5_close', args: { target: path.join(scratch, 'none.exe') } } } } }) + '\n');
    const actionResp = await waitForId(5);
    assert.equal(typeof actionResp.result.structuredContent, 'object');
    assert.notEqual(actionResp.result.structuredContent.error, 'Workbench direct execution requires approvalMode=auto');

    child.stdin.end();
    await new Promise(resolve => child.once('close', resolve));

    // 2) Validate Antigravity & Claude Code plugin manifests
    const agyManifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'hosts', 'antigravity', 'plugin.json'), 'utf8'));
    const allowedAgyKeys = new Set(['name', 'description', 'logo', 'suggestedPrompts', 'displayName', 'version', 'author', 'homepage', 'repository', 'disabled']);
    for (const key of Object.keys(agyManifest)) {
      assert.ok(allowedAgyKeys.has(key), `Unexpected Antigravity plugin.json field: ${key}`);
    }
    const claudeManifest = JSON.parse(fs.readFileSync(path.join(ROOT, '.claude-plugin', 'plugin.json'), 'utf8'));
    assert.equal(claudeManifest.name, 'ig5-workbench');

    // 3) Validate fast_hash_verify.mjs multi-threaded checker
    const f1 = path.join(scratch, 'a.bin');
    const f2 = path.join(scratch, 'b.bin');
    fs.writeFileSync(f1, 'hello-ig5');
    fs.writeFileSync(f2, 'world-ig5');
    const sha = buf => createHash('sha256').update(buf).digest('hex');
    const manifestPath = path.join(scratch, 'manifest.json');
    fs.writeFileSync(manifestPath, JSON.stringify({
      files: [
        { path: 'a.bin', size: 9, sha256: sha('hello-ig5') },
        { path: 'b.bin', size: 9, sha256: sha('world-ig5') },
      ],
    }));
    const okVerify = await verifyManifestFast(manifestPath, scratch, 2);
    assert.equal(okVerify.ok, true);
    assert.equal(okVerify.checked, 2);

    fs.writeFileSync(f2, 'tampered!');
    const badVerify = await verifyManifestFast(manifestPath, scratch, 2);
    assert.equal(badVerify.ok, false);
    assert.equal(badVerify.mismatches.length, 1);

  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
});

test('Windows installer isolates host directories and preserves existing configs on upgrade', { skip: process.platform !== 'win32' }, t => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-multihost-install-'));
  t.after(() => fs.rmSync(scratch, { recursive: true, force: true }));
  const home = path.join(scratch, 'home');
  const agyDir = path.join(scratch, 'agy-plugins');
  const codexDir = path.join(scratch, 'codex-home');
  const claudeHome = path.join(scratch, 'claude-home');
  const claudeJson = path.join(scratch, 'claude.json');
  const dshRoot = path.join(scratch, 'dsh');
  const config = path.join(codexDir, 'config.toml');
  fs.mkdirSync(home);
  const read = filename => fs.readFileSync(filename, 'utf8');
  const install = (root, target, ...options) => {
    const ps = spawnSync(process.env.IG5_TEST_POWERSHELL || 'powershell', [
      '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
      '-File', path.join(root, 'scripts', 'install_multihost.ps1'),
      '-Targets', target, '-AntigravityPluginsDir', agyDir, '-CodexHome', codexDir,
      '-ClaudeConfigPath', claudeJson, '-ClaudeHome', claudeHome, '-DshRoot', dshRoot,
      ...options,
    ], { encoding: 'utf8', windowsHide: true, timeout: 30000,
      env: { ...process.env, USERPROFILE: home, HOME: home, DSH_HOME: dshRoot, CODEX_HOME: codexDir } });
    assert.equal(ps.status, 0, ps.error?.message || ps.stderr || ps.stdout);
    return ps.stdout;
  };
  const first = install(ROOT, 'all', '-Toolset', 'core', '-ApprovalPolicy', 'two-step');
  assert.match(first, /\[SKIP\].*DeepSeek Harness/);
  assert.equal(fs.existsSync(dshRoot), false);
  const agyRoot = path.join(agyDir, 'ig5-workbench');
  const agy = JSON.parse(read(path.join(agyRoot, 'mcp_config.json'))).mcpServers['ig5-workbench'];
  const binding = JSON.parse(read(path.join(agyRoot, 'sidecars', 'ig5_panel', 'ig5_source.json')));
  assert.equal(binding.toolset, 'core');
  assert.equal(binding.approvalPolicy, 'two-step');
  assert.equal(binding.bridgeClient, 'antigravity');
  assert.equal(agy.env.IG5_BRIDGE_CLIENT, binding.bridgeClient);
  assert.equal(agy.env.IG5_APPROVAL_POLICY, binding.approvalPolicy);
  assert.equal(agy.env.IG5_TOOLSET, binding.toolset);
  assert.ok(fs.existsSync(path.join(codexDir, 'skills', 'ig5-triage', 'SKILL.md')));
  assert.ok(JSON.parse(read(claudeJson)).mcpServers['ig5-workbench']);
  assert.ok(fs.existsSync(path.join(claudeHome, 'skills', 'ig5-triage', 'SKILL.md')));
  assert.ok(fs.existsSync(path.join(claudeHome, 'agents', 'ig5-reverser.md')));
  assert.equal(fs.existsSync(path.join(home, '.claude')), false);
  assert.match(read(config), /IG5_APPROVAL_POLICY = "two-step"/);

  // Reinstalling an existing host is not an implicit request to enable auto.
  const agyFile = path.join(agyRoot, 'mcp_config.json');
  const bindingFile = path.join(agyRoot, 'sidecars', 'ig5_panel', 'ig5_source.json');
  const server = file => JSON.parse(read(file)).mcpServers['ig5-workbench'];
  const checkPrefs = (file, toolset, policy) => {
    const { env, args } = server(file);
    assert.deepEqual([env.IG5_TOOLSET, env.IG5_APPROVAL_POLICY], [toolset, policy]);
    assert.deepEqual(args.slice(1, 3), ['--toolset', toolset]);
  };
  const existing = [config, claudeJson, agyFile, bindingFile];
  const before = existing.map(read);
  install(ROOT, 'all');
  assert.deepEqual(existing.map(read), before, 'identical reinstall must not churn settings or backups');
  for (const file of existing) assert.equal(fs.existsSync(file + '.bak-ig5'), false);

  // Loose JSON round trips would normalize dates, round numbers and truncate objects.
  const deep = '{"nested":'.repeat(120) + '{"id":900719925474099312345,"when":"2026-03-01T04:05:06.789Z"}' + '}'.repeat(120);
  const oldClaude = JSON.stringify({ mcpServers: {
    unrelated: { command: 'other', env: { IGNORE: 'keep' } },
    'ig5-workbench': { command: 'node', args: ['old.js', '--home', 'D:/测试 home', '--toolset', 'core'],
      enabled: false, env: { CUSTOM: 'keep', IG5_RUNTIME_ROOT: 'D:/custom-runtime', IG5_HOME: 'D:/自定义', IG5_APPROVAL_POLICY: 'tiered' } },
  }, other: 'replace', otherCase: 1, OtherCase: 2 }).replace('"replace"', deep);
  fs.writeFileSync(claudeJson, oldClaude);
  const oldAgy = JSON.parse(read(agyFile));
  oldAgy.mcpServers['ig5-workbench'].env.CUSTOM = 'user';
  oldAgy.mcpServers.unrelated = { command: 'keep' };
  fs.writeFileSync(agyFile, JSON.stringify(oldAgy));
  const oldCodex = read(config).replaceAll('"core"', '"full"').replace('two-step', 'hook-enforced');
  fs.writeFileSync(config, oldCodex);
  install(ROOT, 'all');
  checkPrefs(claudeJson, 'core', 'tiered');
  checkPrefs(agyFile, 'core', 'two-step');
  assert.equal(read(config), oldCodex);
  assert.match(read(config), /IG5_APPROVAL_POLICY = "hook-enforced"/);
  assert.doesNotMatch(read(config), /IG5_HOOK_VERIFIED/);
  assert.equal(read(claudeJson + '.bak-ig5'), oldClaude);
  assert.ok(read(claudeJson).includes(deep));
  assert.equal(server(claudeJson).env.IG5_HOME, 'D:/自定义');
  assert.equal(server(claudeJson).env.CUSTOM, 'keep');
  assert.equal(server(claudeJson).env.IG5_RUNTIME_ROOT, 'D:/custom-runtime');
  assert.deepEqual(server(claudeJson).args.slice(3), ['--home', 'D:/测试 home']);
  assert.equal(server(claudeJson).enabled, false);
  assert.equal(JSON.parse(read(claudeJson)).mcpServers.unrelated.command, 'other');
  assert.equal(server(agyFile).env.CUSTOM, 'user');
  assert.equal(JSON.parse(read(agyFile)).mcpServers.unrelated.command, 'keep');

  install(ROOT, 'all', '-Toolset', 'full');
  checkPrefs(claudeJson, 'full', 'tiered');
  checkPrefs(agyFile, 'full', 'two-step');
  assert.equal(JSON.parse(read(bindingFile)).toolset, 'full');
  assert.equal(JSON.parse(read(bindingFile)).approvalPolicy, 'two-step');
  assert.equal(read(config), oldCodex);
  install(ROOT, 'claude,antigravity', '-ApprovalPolicy', 'tiered');
  checkPrefs(agyFile, 'full', 'tiered');
  assert.equal(JSON.parse(read(bindingFile)).approvalPolicy, 'tiered');
  assert.equal(read(claudeJson + '.bak-ig5'), oldClaude);
  assert.ok(read(claudeJson).includes(deep));
  assert.equal(fs.readdirSync(scratch).filter(f => f.startsWith('claude.json.bak-ig5')).length, 2);

  install(ROOT, 'claude', '-RuntimeRoot', 'D:/explicit');
  assert.equal(server(claudeJson).env.IG5_RUNTIME_ROOT, 'D:/explicit');
  checkPrefs(claudeJson, 'full', 'tiered');

  const marker = path.join(claudeHome, 'skills', 'ig5-triage', 'keep.txt');
  fs.writeFileSync(marker, 'user content');
  const goodClaude = read(claudeJson);
  for (const bad of ['{"mcpServers":', '{"mcpServers":[]}', '{"mcpServers":{},"mcpServers":{}}',
    '{"mcpServers":{"ig5-workbench":{"env":{"IG5_TOOLSET":"legacy"}}}}']) {
    fs.writeFileSync(claudeJson, bad);
    const previous = existing.map(read);
    assert.throws(() => install(ROOT, 'all', '-ApprovalPolicy', 'auto'), /configuration|JSON|settings|merge/i);
    assert.deepEqual(existing.map(read), previous, 'preflight before updating any host');
    assert.equal(read(marker), 'user content');
  }
  fs.writeFileSync(claudeJson, goodClaude);
  const conflict = JSON.stringify({ ...JSON.parse(read(bindingFile)), approvalPolicy: 'auto' });
  fs.writeFileSync(bindingFile, conflict);
  assert.throws(() => install(ROOT, 'antigravity'), /configuration|settings|merge/i);
  assert.equal(read(bindingFile), conflict);
  install(ROOT, 'antigravity', '-ApprovalPolicy', 'two-step');
  checkPrefs(agyFile, 'full', 'two-step');
  assert.equal(JSON.parse(read(bindingFile)).approvalPolicy, 'two-step');

  // Keep the DSH fixture tiny. Only the installer and copy utility are executed.
  const fixture = path.join(scratch, 'fixture');
  fs.mkdirSync(path.join(fixture, 'scripts'), { recursive: true });
  fs.mkdirSync(path.join(fixture, 'skills'));
  for (const name of ['scripts/install_multihost.ps1', 'scripts/merge_mcp_config.mjs', 'scripts/runtime_pack.ps1', 'package.json', 'cordis.patch.yml']) {
    fs.copyFileSync(path.join(ROOT, name), path.join(fixture, name));
  }
  for (const name of ['index.js', 'mcp_server.js']) fs.writeFileSync(path.join(fixture, name), '// inert');
  for (const eol of ['\n', '\r\n']) {
    const prefix = ['notes = """', '[mcp_servers.ig5_workbench]', '"""', '[projects.example]', 'trust_level = "trusted"', ''].join(eol);
    const suffix = ['  [mcp_servers.other] # keep', 'command = "keep"', '[[example.array]]', 'name = "二"', '[features]', 'unrelated = true'].join(eol);
    const section = ['[mcp_servers.ig5_workbench]', 'command = "old"', 'args = [', '  "old.js",', ']',
      'env = { IG5_HOME = "D:/x,y", IG5_TOOLSET = "core" }', 'enabled = false', ''].join(eol);
    const original = prefix + section + suffix;
    fs.writeFileSync(config, original);
    install(fixture, 'codex');
    const updated = read(config);
    assert.ok(updated.startsWith(prefix) && updated.endsWith(suffix));
    assert.ok(updated.includes('command = "node"' + eol));
    assert.ok(updated.includes('enabled = false' + eol));
    assert.match(updated, /IG5_TOOLSET = "core"/);
    assert.ok(updated.includes('IG5_HOME = "D:/x,y"'));
    assert.equal((updated.match(/IG5_TOOLSET = /g) || []).length, 1);
    assert.equal(updated.includes('old.js'), false);
    assert.equal((updated.match(/command = "node"/g) || []).length, 1);
    install(fixture, 'codex');
    assert.equal(read(config), updated);
    if (eol === '\n') assert.equal(read(config + '.bak-ig5'), original);
  }
  assert.equal(fs.readdirSync(codexDir).filter(f => f.startsWith('config.toml.bak-ig5')).length, 2);

  const envSection = ['[mcp_servers."ig5_workbench"] # current', 'command = "old"', '[mcp_servers.ig5_workbench.env]',
    'IG5_HOME = "D:/workdir"', 'IG5_RUNTIME_ROOT = "D:/custom-runtime"', 'IG5_TOOLSET = "full"', 'IG5_APPROVAL_POLICY = "auto"'].join('\n');
  fs.writeFileSync(config, envSection);
  install(fixture, 'codex', '-Toolset', 'core', '-ApprovalPolicy', 'two-step');
  assert.match(read(config), /IG5_HOME = "D:\/workdir"/);
  assert.match(read(config), /IG5_TOOLSET = "core"/);
  assert.match(read(config), /IG5_APPROVAL_POLICY = "two-step"/);
  assert.doesNotMatch(read(config), /^env =/m);
  assert.equal((read(config).match(/IG5_TOOLSET = /g) || []).length, 1);

  install(fixture, 'codex', '-ApprovalPolicy', 'tiered');
  assert.ok(read(config).includes('IG5_RUNTIME_ROOT = "D:/custom-runtime"'));
  assert.match(read(config), /IG5_TOOLSET = "core"/);
  assert.match(read(config), /IG5_APPROVAL_POLICY = "tiered"/);
  assert.match(read(config), /IG5_HOME = "D:\/workdir"/);
  const fromArgs = "[mcp_servers.ig5_workbench]\nargs = [\n'old.js', # comment\n '--toolset','core', '--approval-policy', 'two-step', '--no-ui-bridge',\n]\n";
  fs.writeFileSync(config, fromArgs);
  install(fixture, 'codex');
  assert.match(read(config), /IG5_TOOLSET = "core"/);
  assert.match(read(config), /IG5_APPROVAL_POLICY = "two-step"/);
  assert.match(read(config), /"--no-ui-bridge"/);
  const contradictory = fromArgs + 'env = { IG5_APPROVAL_POLICY = "auto" }\n';
  fs.writeFileSync(config, contradictory);
  assert.throws(() => install(fixture, 'codex'), /configuration|settings|merge/i);
  assert.equal(read(config), contradictory);
  install(fixture, 'codex', '-ApprovalPolicy', 'tiered');
  assert.match(read(config), /IG5_TOOLSET = "core"/);
  assert.match(read(config), /IG5_APPROVAL_POLICY = "tiered"/);

  for (const envValue of ['env.IG5_HOME = "D:/demo"', 'env = {\n  CUSTOM = "keep",\n}']) {
    const unsupported = '[mcp_servers.ig5_workbench]\n' + envValue + '\n[features]\nenabled = true\n';
    fs.writeFileSync(config, unsupported);
    const keep = path.join(codexDir, 'skills', 'ig5-triage', 'keep.txt');
    fs.writeFileSync(keep, 'existing skill');
    assert.throws(() => install(ROOT, 'codex'), /Cannot safely merge/);
    assert.equal(read(config), unsupported);
    assert.equal(read(keep), 'existing skill');
  }

  const profile = path.join(dshRoot, 'profiles', 'test', 'cordis.patch.yml');
  const plugin = path.join(dshRoot, 'plugins', 'dsh-infinite-gen-5');
  fs.mkdirSync(plugin, { recursive: true });
  fs.mkdirSync(path.dirname(profile), { recursive: true });
  const original = ['- insert:', '    - id: dsh-infinite-gen-5', '      name: dsh-infinite-gen-5', '      config:',
    '        toolset: core # preserve', '        approvalMode: strict', '        projectRoot: D:/demo', '        reverseProvider: bundled',
    '        nested:', '          toolset: core', '    - id: unrelated', '      config:', '        toolset: core', ''].join('\r\n');
  const patch = path.join(plugin, 'cordis.patch.yml');
  const bundleConfig = '- insert:\n    - id: dsh-infinite-gen-5\n      config:\n        projectRoot: D:/custom\n';
  fs.writeFileSync(patch, bundleConfig);
  fs.writeFileSync(profile, original);
  install(fixture, 'dsh');
  assert.equal(read(patch), bundleConfig);
  assert.equal(read(profile), original);
  assert.equal(fs.existsSync(profile + '.bak-ig5'), false);
  install(fixture, 'dsh', '-Toolset', 'full');
  const next = original.replace('toolset: core #', 'toolset: full #');
  assert.equal(read(profile), next);
  assert.equal(read(profile + '.bak-ig5'), original);
  install(fixture, 'dsh', '-ApprovalPolicy', 'auto');
  assert.equal(read(profile), next.replace('approvalMode: strict', 'approvalMode: auto'));
  assert.ok(read(patch).includes('projectRoot: D:/custom'));
  assert.ok(read(patch).includes('toolset: full'));
  assert.ok(read(patch).includes('approvalMode: auto'));
  assert.equal(read(profile + '.bak-ig5'), original);
  assert.equal(fs.readdirSync(path.dirname(profile)).filter(f => f.startsWith('cordis.patch.yml.bak-ig5')).length, 2);
});
