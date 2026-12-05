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

    // 4) Validate install_multihost.ps1 isolated installation on Windows
    if (process.platform === 'win32') {
      const agyDir = path.join(scratch, 'agy-plugins');
      const codexDir = path.join(scratch, 'codex-home');
      const claudeJson = path.join(scratch, 'claude.json');
      const ps = spawnSync('powershell', [
        '-NoProfile', '-ExecutionPolicy', 'Bypass',
        '-File', path.join(ROOT, 'scripts', 'install_multihost.ps1'),
        '-Targets', 'all',
        '-AntigravityPluginsDir', agyDir,
        '-CodexHome', codexDir,
        '-ClaudeConfigPath', claudeJson,
      ], { encoding: 'utf8', windowsHide: true });
      assert.equal(ps.status, 0, ps.stderr || ps.stdout);
      assert.ok(fs.existsSync(path.join(agyDir, 'ig5-workbench', 'mcp_config.json')));
      assert.ok(fs.existsSync(path.join(codexDir, 'config.toml')));
      assert.ok(fs.existsSync(path.join(codexDir, 'skills', 'ig5-triage', 'SKILL.md')));
      const parsedClaude = JSON.parse(fs.readFileSync(claudeJson, 'utf8'));
      assert.ok(parsedClaude.mcpServers['ig5-workbench']);
    }
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
});
