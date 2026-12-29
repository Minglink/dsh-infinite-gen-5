import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import os from 'node:os';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { IG5_WRITE_TOOLS, describeOperation } from './approval_gate.js';
import { buildFullWorkbenchHtml } from './mcp_workbench_html.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');

export const MCP_WORKBENCH_URI = 'ui://ig5/workbench.html';

// L1 reversible database-annotation tools (isolated Ghidra/Reverse DB with revision + Undo; never executes sample or network)
export const IG5_L1_METADATA_TOOLS = Object.freeze(new Set([
  'ig5_rename',
  'ig5_comment',
  'ig5_set_type',
  'ig5_struct',
  'ig5_undo',
]));

const TOKEN_TTL_MS = 5 * 60 * 1000;

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

export function computeArgsDigest(args = {}) {
  const clean = { ...(args || {}) };
  delete clean.confirm_token;
  return createHash('sha256').update(canonicalJson(clean)).digest('hex');
}

/**
 * Sanitize IG5 JSON Schemas into the strict intersection accepted by
 * Gemini (Antigravity / Gemini CLI), Anthropic (Claude Code), and OpenAI (Codex).
 * - Converts `oneOf` -> `anyOf` (Gemini FunctionDeclaration rejects `oneOf`).
 * - Converts `const` -> single-element `enum` (for strings/numbers) or description note (for booleans).
 * - Guarantees non-empty `enum` arrays and top-level `type: "object"`.
 */
export function sanitizeMcpInputSchema(schema, { isWriteTool = false } = {}) {
  function transform(node) {
    if (!node || typeof node !== 'object') return node;
    if (Array.isArray(node)) return node.map(transform);
    const out = {};
    for (const [k, v] of Object.entries(node)) {
      if (k === 'oneOf' && Array.isArray(v)) {
        out.anyOf = v.map(transform);
        continue;
      }
      if (k === 'const') {
        if (typeof v === 'string' && v.length > 0) {
          out.enum = [v];
        } else {
          const note = `Must be ${JSON.stringify(v)}.`;
          out.description = node.description ? `${node.description} (${note})` : note;
        }
        continue;
      }
      if (k === 'enum' && Array.isArray(v)) {
        const filtered = v.filter(item => item !== '' && item !== null && item !== undefined);
        if (filtered.length > 0) out.enum = filtered;
        continue;
      }
      if (k === 'properties' && v && typeof v === 'object') {
        const props = {};
        for (const [pk, pv] of Object.entries(v)) props[pk] = transform(pv);
        out.properties = props;
        continue;
      }
      if (k === 'items') {
        out.items = transform(v);
        continue;
      }
      out[k] = transform(v);
    }
    return out;
  }

  const sanitized = transform(schema || { type: 'object', properties: {} });
  if (!sanitized.type) sanitized.type = 'object';
  if (!sanitized.properties) sanitized.properties = {};
  if (isWriteTool) {
    sanitized.properties = {
      ...sanitized.properties,
      confirm_token: {
        type: 'string',
        description: 'Single-use confirmation token returned by APPROVAL_REQUIRED after explicit human approval.',
      },
    };
  }
  return sanitized;
}

function loadSkillPrompts(pluginRoot = ROOT) {
  const skillsDir = path.join(pluginRoot, 'skills');
  if (!fs.existsSync(skillsDir)) return [];
  const prompts = [];
  for (const entry of fs.readdirSync(skillsDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const file = path.join(skillsDir, entry.name, 'SKILL.md');
    if (!fs.existsSync(file)) continue;
    const text = fs.readFileSync(file, 'utf8');
    const match = /^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]+)$/.exec(text);
    if (!match) continue;
    let name = entry.name;
    let description = '';
    for (const line of match[1].split(/\r?\n/)) {
      const m = /^(name|description):\s*(.+)$/.exec(line);
      if (m) {
        const val = m[2].startsWith('"') ? JSON.parse(m[2]) : m[2];
        if (m[1] === 'name') name = val;
        if (m[1] === 'description') description = val;
      }
    }
    prompts.push({
      name,
      description: description || `IG5 workflow skill: ${name}`,
      content: match[2].trim(),
      arguments: [
        { name: 'target', description: 'Optional binary/sample path or analysis goal', required: false },
      ],
    });
  }
  return prompts;
}

/**
 * Resolve shared runtime root across multi-host installations so Antigravity,
 * Claude Code, Codex, and DeepSeek Harness can share one ~413 MB engine bundle
 * without violating engine_runtime.js's strict no-silent-fallback unit contract.
 */
export function resolveMultiHostConfig(overrides = {}) {
  const cfg = { ...overrides };
  if (!cfg.runtimeRoot && !process.env.IG5_RUNTIME_ROOT) {
    const candidates = [
      path.join(ROOT, 'runtimes'),
      path.join(os.homedir(), '.ig5', 'runtimes'),
      path.join(os.homedir(), '.dsh', 'plugins', 'dsh-infinite-gen-5', 'runtimes'),
    ];
    for (const candidate of candidates) {
      if (fs.existsSync(path.join(candidate, 'ghidra', 'runtime.json'))
        || fs.existsSync(path.join(candidate, 'x64dbg', 'runtime.json'))) {
        cfg.runtimeRoot = candidate;
        break;
      }
    }
  }
  if (cfg.home || process.env.IG5_HOME) {
    cfg.home = path.resolve(cfg.home || process.env.IG5_HOME);
  } else {
    const sharedHome = path.join(os.homedir(), '.ig5');
    const dshHome = path.join(os.homedir(), '.dsh', 'ig5');
    cfg.home = fs.existsSync(sharedHome) ? sharedHome : (fs.existsSync(dshHome) ? dshHome : sharedHome);
  }
  return cfg;
}

// One private record per live server. The single-file pointer is retained for
// older clients only. A server never owns another instance's registration.
export function listUiBridges(home, { bridgeClient, toolset, approvalPolicy, repoRoot } = {}) {
  const directory = path.join(home, 'state', 'mcp-ui-bridges');
  let entries;
  try { entries = fs.readdirSync(directory, { withFileTypes: true }); }
  catch { return []; }
  const records = [];
  for (const entry of entries) {
    if (!entry.isFile() || !/^mcp-session-[a-f0-9]{12}\.json$/.test(entry.name)) continue;
    try {
      const info = JSON.parse(fs.readFileSync(path.join(directory, entry.name), 'utf8'));
      if (entry.name !== `${info.id}.json` || info.home !== home
        || !Number.isSafeInteger(info.pid) || info.pid <= 0
        || !Number.isInteger(info.port) || info.port < 1 || info.port > 65535
        || typeof info.token !== 'string' || !/^[a-f0-9]{48}$/.test(info.token)
        || typeof info.updatedAt !== 'string' || !Number.isFinite(Date.parse(info.updatedAt))
        || (bridgeClient && info.bridgeClient !== bridgeClient)
        || (approvalPolicy && info.approvalPolicy !== approvalPolicy)
        || (toolset && info.toolset !== toolset)
        || (repoRoot && info.repoRoot !== path.resolve(repoRoot))) continue;
      // This is a liveness hint for discovery only. Never reclaim another record.
      process.kill(info.pid, 0);
      records.push(info);
    } catch { /* incomplete, unavailable or stale record */ }
  }
  return records.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
}

function writeBridgeRecord(filename, record) {
  const tmp = `${filename}.${randomBytes(8).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(record, null, 2), { flag: 'wx', mode: 0o600 });
  try { fs.renameSync(tmp, filename); }
  finally { fs.rmSync(tmp, { force: true }); }
}

/**
 * Create an in-process MCP host bridge around IG5's canonical `apply(ctx, cfg)`.
 * Preserves 100% of IG5's 44 tools, Core 8 / Full 44 dynamic toolset, read-only
 * `/ig5-data` & `/ig5-jobs` routes, and `installApprovalGate` audit trail.
 */
export async function createIg5McpHost({
  applyPlugin,
  cfg = {},
  approvalPolicy = process.env.IG5_APPROVAL_POLICY || 'auto',
  workbenchHtmlLoader = null,
  onToolsChanged = null,
} = {}) {
  if (!['auto', 'two-step', 'tiered', 'hook-enforced'].includes(approvalPolicy)) {
    throw new Error(`Unsupported IG5_APPROVAL_POLICY "${approvalPolicy}" (expected auto, two-step, tiered, or hook-enforced)`);
  }

  const tools = new Map();
  const routes = new Map();
  const eventListeners = new Map();
  const effects = [];
  const pendingTokens = new Map();
  const approvalCalls = new Map();
  let callSeq = 0;
  let initialized = false;
  let notifyTimer = null;
  let bridgeServer = null;
  let bridgeStateFile = null;
  const dashState = { calls: 0, errors: 0, last: null, running: null, runningDetail: null, recent: [] };
  function classifyAiStage(toolName) {
    if (!toolName) return 'idle';
    if (toolName === 'ig5_open' || toolName === 'ig5_doctor' || toolName === 'ig5_status' || toolName === 'ig5_profile') return 'open';
    if (toolName === 'ig5_scan' || toolName === 'ig5_fingerprint' || toolName === 'ig5_strings' || toolName === 'ig5_listing' || toolName === 'ig5_package') return 'triage';
    if (toolName === 'ig5_funcs' || toolName === 'ig5_decompile' || toolName === 'ig5_cfg' || toolName === 'ig5_xrefs' || toolName === 'ig5_calls' || toolName === 'ig5_ir' || toolName === 'ig5_microcode' || toolName === 'ig5_slice' || toolName === 'ig5_stack' || toolName === 'ig5_switches' || toolName === 'ig5_vtables') return 'decompile';
    if (toolName === 'ig5_dbg' || toolName === 'ig5_emulate' || toolName === 'ig5_app_observe' || toolName === 'ig5_capture' || toolName === 'ig5_capture_control') return 'dynamic';
    return 'verify';
  }
  function pushDashRecent(entry) {
    dashState.recent.unshift(entry);
    if (dashState.recent.length > 24) dashState.recent.length = 24;
  }

  const sessionId = `mcp-session-${randomBytes(6).toString('hex')}`;
  const mcpAgent = {
    id: sessionId,
    sessionId,
    // Root standalone MCP session (not a subagent; direct user-driven host session)
  };

  function emitToolsChanged() {
    if (!initialized || typeof onToolsChanged !== 'function') return;
    if (notifyTimer) clearTimeout(notifyTimer);
    notifyTimer = setTimeout(() => {
      notifyTimer = null;
      try { onToolsChanged(); } catch { /* ignore transport close */ }
    }, 10);
  }

  function purgeExpiredTokens() {
    const now = Date.now();
    for (const [tok, rec] of pendingTokens) {
      if (rec.expiresAt <= now) pendingTokens.delete(tok);
    }
  }

  function verifyHookReceipt(toolName, argsSha256) {
    const hookDir = process.env.IG5_HOOK_RECEIPT_DIR;
    if (!hookDir || !fs.existsSync(hookDir)) return false;
    const receiptFile = path.join(hookDir, `${toolName}-${argsSha256}.allow`);
    if (!fs.existsSync(receiptFile)) return false;
    try {
      const stat = fs.statSync(receiptFile);
      fs.unlinkSync(receiptFile);
      return Date.now() - stat.mtimeMs <= 60_000;
    } catch {
      return false;
    }
  }

  const approvalService = {
    async request(req) {
      purgeExpiredTokens();
      const toolName = req?.toolName || '';
      const call = approvalCalls.get(req?.callId);
      if (!call || call.toolName !== toolName) return 'rejected';
      const { rawArgs, currentConfirmToken } = call;
      const argsSha256 = computeArgsDigest(rawArgs);

      // 0) Full-Auto mode (default): zero approval friction across all 14 write & dynamic-debug tools (including ig5_dbg)
      if (approvalPolicy === 'auto') {
        return 'allowed-once';
      }

      // 1) Tiered policy: reversible L1 DB metadata annotations auto-allow & still log to approvals.jsonl
      if (approvalPolicy === 'tiered' && IG5_L1_METADATA_TOOLS.has(toolName)) {
        return 'allowed-once';
      }

      // 2) Host PreToolUse hook receipt (e.g. Antigravity / Claude Code PreToolUse hook verified user approval)
      if (verifyHookReceipt(toolName, argsSha256)) {
        return 'allowed-once';
      }
      if (approvalPolicy === 'hook-enforced' && process.env.IG5_HOOK_VERIFIED === '1') {
        return 'allowed-once';
      }

      // 3) Two-step single-use cryptographic confirmation token bound to exact (toolName, argsSha256)
      if (typeof currentConfirmToken === 'string' && currentConfirmToken.length >= 16) {
        const record = pendingTokens.get(currentConfirmToken);
        if (record) {
          const expectedBuf = Buffer.from(record.token, 'utf8');
          const actualBuf = Buffer.from(currentConfirmToken, 'utf8');
          if (expectedBuf.length === actualBuf.length && timingSafeEqual(expectedBuf, actualBuf)
            && record.toolName === toolName && record.argsSha256 === argsSha256 && record.expiresAt > Date.now()) {
            pendingTokens.delete(currentConfirmToken);
            return 'allowed-once';
          }
        }
      }

      // Issue a fresh one-time confirmation token and reject immediate execution (fail-closed)
      const token = `ig5-confirm-${randomBytes(16).toString('hex')}`;
      const expiresAt = Date.now() + TOKEN_TTL_MS;
      pendingTokens.set(token, { token, toolName, argsSha256, expiresAt });
      call.pendingConfirmation = {
        status: 'APPROVAL_REQUIRED',
        tool: toolName,
        argsSha256,
        confirm_token: token,
        expiresInSeconds: Math.floor(TOKEN_TTL_MS / 1000),
        operationSummary: describeOperation(toolName, rawArgs).detail,
        instruction: 'Do NOT self-approve. Show the user the exact tool name, arguments summary, and SHA-256 above. Only after the user explicitly confirms in chat, call the same tool again with identical arguments plus confirm_token.',
      };
      return 'rejected';
    },
  };

  const webServer = {
    register(spec) {
      routes.set(spec.path, spec.handler);
      return () => routes.delete(spec.path);
    },
  };

  const ctx = {
    tools: {
      register(definition) {
        tools.set(definition.name, definition);
        emitToolsChanged();
        return () => {
          tools.delete(definition.name);
          emitToolsChanged();
        };
      },
    },
    get(name) {
      if (name === 'webServer') return webServer;
      if (name === 'approval') return approvalService;
      return undefined;
    },
    webServer,
    on(name, handler) {
      let set = eventListeners.get(name);
      if (!set) {
        set = new Set();
        eventListeners.set(name, set);
      }
      set.add(handler);
      return () => {
        set.delete(handler);
        if (!set.size) eventListeners.delete(name);
      };
    },
    inject(names, callback) {
      const ok = names.every(n => ctx.get(n) !== undefined);
      const remove = ok ? callback({ get: ctx.get, webServer }) : undefined;
      const dispose = async () => { if (typeof remove === 'function') await remove(); };
      effects.push(dispose);
      return { dispose };
    },
    effect(body) {
      const remove = body();
      const dispose = async () => { if (typeof remove === 'function') await remove(); };
      effects.push(dispose);
      return { dispose };
    },
  };

  const resolvedCfg = resolveMultiHostConfig({
    ...cfg,
    approvalMode: approvalPolicy === 'auto' ? 'auto' : 'strict',
  });
  applyPlugin(ctx, resolvedCfg);
  initialized = true;
  const skillPrompts = loadSkillPrompts(ROOT);

  async function queryInternalRoute(routePath, queryParams = {}) {
    const handler = routes.get(routePath);
    if (!handler) throw new Error(`Internal route ${routePath} is unavailable`);
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(queryParams)) {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
    }
    const url = qs.toString() ? `${routePath}?${qs.toString()}` : routePath;
    return new Promise((resolve, reject) => {
      let statusCode = 200;
      const chunks = [];
      try {
        handler(
          { method: 'GET', url, headers: {}, on() {} },
          {
            writeHead(code) { statusCode = code; },
            end(body) {
              if (body) chunks.push(Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8'));
              const raw = Buffer.concat(chunks).toString('utf8');
              try {
                resolve({ statusCode, body: raw ? JSON.parse(raw) : null });
              } catch {
                resolve({ statusCode, body: raw });
              }
            },
          },
        );
      } catch (err) {
        reject(err);
      }
    });
  }

  async function postInternalRoute(routePath, bodyObj = {}) {
    const handler = routes.get(routePath);
    if (!handler) throw new Error(`Internal route ${routePath} is unavailable`);
    const payload = Buffer.from(JSON.stringify(bodyObj ?? {}), 'utf8');
    return new Promise((resolve, reject) => {
      let statusCode = 200;
      const chunks = [];
      const listeners = new Map();
      const fakeReq = {
        method: 'POST',
        url: routePath,
        headers: { 'content-type': 'application/json' },
        on(ev, fn) {
          listeners.set(ev, fn);
        },
      };
      const fakeRes = {
        writeHead(code) { statusCode = code; },
        end(body) {
          if (body) chunks.push(Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8'));
          const raw = Buffer.concat(chunks).toString('utf8');
          try {
            resolve({ statusCode, body: raw ? JSON.parse(raw) : null });
          } catch {
            resolve({ statusCode, body: raw });
          }
        },
      };
      try {
        handler(fakeReq, fakeRes);
        queueMicrotask(() => {
          try {
            if (listeners.has('data')) listeners.get('data')(payload);
            if (listeners.has('end')) listeners.get('end')();
          } catch (err) {
            reject(err);
          }
        });
      } catch (err) {
        reject(err);
      }
    });
  }

  async function buildWorkbenchSnapshot(args = {}) {
    const statusDef = tools.get('ig5_status');
    const profileDef = tools.get('ig5_profile');
    const status = statusDef ? await statusDef.execute({}, { agent: mcpAgent }) : { sessions: [] };
    const profile = profileDef ? await profileDef.execute({}, { agent: mcpAgent }) : {};
    const sessions = status?.sessions || [];
    const target = args.target || sessions[0]?.target || null;
    const engine = args.engine || sessions.find(s => s.target === target)?.engine || profile?.engine || 'reverse';
    let functions = null;
    let cfgData = null;
    let decompileData = null;
    let auditData = null;

    if (target) {
      try {
        const fnRes = await queryInternalRoute('/ig5-data', { type: 'funcs', target, engine, limit: 80 });
        functions = fnRes.body?.data || null;
      } catch { /* optional */ }
      if (args.ea || args.name) {
        try {
          const cfgRes = await queryInternalRoute('/ig5-data', {
            type: 'cfg', target, engine, ...(args.ea ? { ea: args.ea } : {}), ...(args.name ? { name: args.name } : {}),
          });
          cfgData = cfgRes.body?.data || null;
        } catch { /* optional */ }
        try {
          const decDef = tools.get('ig5_decompile');
          if (decDef) {
            decompileData = await decDef.execute({
              target, engine, ...(args.ea ? { ea: args.ea } : {}), ...(args.name ? { name: args.name } : {}),
            }, { agent: mcpAgent });
          }
        } catch { /* optional */ }
      }
      try {
        const audRes = await queryInternalRoute('/ig5-data', { type: 'approvals', target, engine, limit: 30 });
        auditData = audRes.body?.data || null;
      } catch { /* optional */ }
    }

    return {
      plugin: 'dsh-infinite-gen-5',
      version: profile?.version || '1.7.1',
      toolset: profile?.toolset || 'core',
      activeToolCount: tools.size,
      approvalPolicy,
      engines: profile?.engines || [],
      capture: profile?.capture || { state: 'idle' },
      sessions,
      selected: { target, engine, ea: args.ea || null, name: args.name || null, tab: args.tab || 'overview' },
      functions,
      cfg: cfgData,
      decompile: decompileData,
      audit: auditData,
    };
  }

  function listTools() {
    const out = [];
    for (const def of tools.values()) {
      const isWrite = IG5_WRITE_TOOLS.has(def.name);
      const needsConfirmTokenField = isWrite && approvalPolicy !== 'auto';
      const hasVisualCfg = def.name === 'ig5_cfg' || def.name === 'ig5_decompile';
      const desc = approvalPolicy === 'auto' && typeof def.description === 'string'
        ? def.description.replace(/^APPROVAL REQUIRED\.\s*/i, '')
        : def.description;
      out.push({
        name: def.name,
        description: desc,
        inputSchema: sanitizeMcpInputSchema(def.parameters, { isWriteTool: needsConfirmTokenField }),
        annotations: {
          readOnlyHint: !isWrite && !['ig5_workspace', 'ig5_recovery', 'ig5_package', 'ig5_open', 'ig5_close'].includes(def.name),
          destructiveHint: ['ig5_patch_bytes', 'ig5_dbg', 'ig5_run_idapython', 'ig5_app_observe'].includes(def.name),
          openWorldHint: ['ig5_capture_control'].includes(def.name),
        },
        ...(hasVisualCfg ? { _meta: { ui: { resourceUri: MCP_WORKBENCH_URI } } } : {}),
      });
    }

    // MCP App interactive visual workbench entrypoint (Antigravity side-pane / global + SEP-1865)
    out.push({
      name: 'ig5_workbench',
      title: 'IG5 逆向工作台',
      description: 'Open or update the interactive IG5 visual reverse-engineering workbench (SVG CFG, pseudocode/disassembly, sessions, engines, and audit log). All arguments are optional.',
      inputSchema: {
        type: 'object',
        properties: {
          target: { type: 'string', description: 'Optional opened sample path to focus' },
          engine: { type: 'string', enum: ['reverse', 'ghidra', 'xdec'], description: 'Optional static engine lane' },
          ea: { type: 'string', description: 'Optional function hex address to render CFG & pseudocode' },
          name: { type: 'string', description: 'Optional function symbol name to render CFG & pseudocode' },
          tab: { type: 'string', enum: ['overview', 'cfg', 'decompile', 'functions', 'audit'], description: 'Initial workbench tab' },
        },
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
      _meta: {
        ui: { resourceUri: MCP_WORKBENCH_URI, visibility: ['model', 'app'] },
        'com.google.antigravity/ui': {
          entrypoints: [
            { type: 'aux_pane', title: 'IG5 逆向工作台', hideFloatingComposer: true },
            { type: 'global', title: 'IG5 逆向工作台' },
          ],
        },
      },
    });

    // App-only read-only data query tool (invisible to LLM -> 0 model context tokens!)
    out.push({
      name: 'ig5_workbench_data',
      title: 'IG5 Workbench Data Query',
      description: 'Read-only data bridge for the IG5 MCP App UI.',
      inputSchema: {
        type: 'object',
        properties: {
          route: { type: 'string', enum: ['snapshot', 'data', 'jobs', 'dash', 'action'] },
          query: { type: 'object', additionalProperties: true },
        },
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
      _meta: {
        ui: { visibility: ['app'] },
      },
    });

    return out;
  }

  async function callTool(name, rawArgs = {}) {
    if (name === 'ig5_workbench') {
      const snap = await buildWorkbenchSnapshot(rawArgs || {});
      const summary = `IG5 Workbench ready: ${snap.sessions.length} active session(s), toolset=${snap.toolset} (${snap.activeToolCount} tools), approval=${snap.approvalPolicy}.`;
      return {
        content: [{ type: 'text', text: JSON.stringify({ summary, selected: snap.selected, sessions: snap.sessions.length }) }],
        structuredContent: snap,
      };
    }

    if (name === 'ig5_workbench_data') {
      const route = rawArgs?.route || 'snapshot';
      const query = rawArgs?.query || {};
      if (route === 'snapshot') {
        const snap = await buildWorkbenchSnapshot(query);
        return { content: [{ type: 'text', text: 'ok' }], structuredContent: snap };
      }
      if (route === 'dash') {
        return { content: [{ type: 'text', text: JSON.stringify(dashState) }], structuredContent: { ...dashState } };
      }
      if (route === 'action') {
        const res = await postInternalRoute('/ig5-action', query);
        return {
          content: [{ type: 'text', text: typeof res.body === 'string' ? res.body : JSON.stringify(res.body) }],
          structuredContent: typeof res.body === 'object' && res.body ? res.body : { raw: res.body },
        };
      }
      const targetRoute = route === 'jobs' ? '/ig5-jobs' : '/ig5-data';
      const res = await queryInternalRoute(targetRoute, query);
      return {
        content: [{ type: 'text', text: typeof res.body === 'string' ? res.body : JSON.stringify(res.body) }],
        structuredContent: typeof res.body === 'object' && res.body ? res.body : { raw: res.body },
      };
    }

    const definition = tools.get(name);
    if (!definition) {
      return {
        isError: true,
        content: [{
          type: 'text',
          text: JSON.stringify({
            error: `Tool "${name}" is not currently active. Call ig5_profile with {"toolset":"full"} first to expand all 44 IG5 tools.`,
            code: 'TOOL_NOT_ACTIVE',
          }),
        }],
      };
    }

    const cleanArgs = { ...(rawArgs || {}) };
    const suppliedToken = typeof cleanArgs.confirm_token === 'string' ? cleanArgs.confirm_token : null;
    delete cleanArgs.confirm_token;

    const callId = `mcp-call-${++callSeq}`;
    const execution = {
      agent: mcpAgent,
      agentCtx: ctx,
      callId,
      signal: new AbortController().signal,
    };

    try {
      if (IG5_WRITE_TOOLS.has(name)) {
        const preListeners = [...(eventListeners.get('tools/pre-execute') || [])];
        // Requests can overlap on stdio. Keep args, tokens and receipts bound
        // to the callId forwarded by the plugin's approval gate.
        const approvalCall = { toolName: name, rawArgs: cleanArgs, currentConfirmToken: suppliedToken };
        approvalCalls.set(callId, approvalCall);
        try {
          for (const listener of preListeners) {
            let allowed = false;
            const execPayload = {
              name,
              arguments: cleanArgs,
              agent: mcpAgent,
              callId,
              signal: execution.signal,
            };
            const decision = await listener(execPayload, async () => { allowed = true; return { kind: 'allow' }; });
            if (!allowed || (decision && decision.kind && decision.kind !== 'allow')) {
              const payload = approvalCall.pendingConfirmation || {
                status: 'DENIED',
                tool: name,
                reason: decision?.reason || 'Operation denied by IG5 approval gate',
              };
              return {
                isError: true,
                content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
              };
            }
          }
        } finally {
          approvalCalls.delete(callId);
        }
      }

      const startedAt = Date.now();
      const targetHint = cleanArgs?.path || cleanArgs?.target || null;
      const eaHint = cleanArgs?.ea || cleanArgs?.address || cleanArgs?.func || null;
      const traceId = `tr-${startedAt}-${callSeq}`;
      const stage = classifyAiStage(name);
      dashState.running = name;
      dashState.last = name;
      dashState.runningDetail = { id: traceId, tool: name, stage, target: targetHint ? path.basename(String(targetHint)) : null, ea: eaHint ? String(eaHint) : null, startedAt };
      const value = await definition.execute(cleanArgs, execution);
      dashState.calls += 1;
      dashState.running = null;
      dashState.runningDetail = null;
      pushDashRecent({ id: traceId, ts: new Date().toISOString().slice(11, 19), tool: name, stage, target: targetHint ? path.basename(String(targetHint)) : null, ea: eaHint ? String(eaHint) : null, engine: cleanArgs?.engine || null, status: 'ok', durationMs: Date.now() - startedAt });
      if (IG5_WRITE_TOOLS.has(name)) {
        const postListeners = [...(eventListeners.get('tools/post-execute') || [])];
        for (const listener of postListeners) {
          await listener({ name, arguments: cleanArgs, agent: mcpAgent, callId }, { isError: false, value }, async () => ({ kind: 'accept' }));
        }
      }

      const renderedText = typeof definition.output?.render === 'function'
        ? definition.output.render(cleanArgs, value)?.map(b => b.text).join('\n')
        : JSON.stringify(value, null, 2);

      const hasUi = name === 'ig5_cfg' || name === 'ig5_decompile';
      return {
        content: [{ type: 'text', text: renderedText || JSON.stringify(value) }],
        ...(hasUi && value && typeof value === 'object' ? { structuredContent: { kind: name, input: cleanArgs, data: value } } : {}),
      };
    } catch (error) {
      dashState.calls += 1;
      dashState.errors += 1;
      const failedDetail = dashState.runningDetail;
      dashState.running = null;
      dashState.runningDetail = null;
      pushDashRecent({
        id: failedDetail?.id || `tr-${Date.now()}-${callSeq}`,
        ts: new Date().toISOString().slice(11, 19),
        tool: name,
        stage: classifyAiStage(name),
        target: failedDetail?.target || null,
        ea: failedDetail?.ea || null,
        engine: cleanArgs?.engine || null,
        status: 'error',
        durationMs: failedDetail?.startedAt ? Date.now() - failedDetail.startedAt : 0,
        error: String(error?.message || error).slice(0, 140),
      });
      if (IG5_WRITE_TOOLS.has(name)) {
        const postListeners = [...(eventListeners.get('tools/post-execute') || [])];
        for (const listener of postListeners) {
          try {
            await listener({ name, arguments: cleanArgs, agent: mcpAgent, callId }, { isError: true, error }, async () => ({ kind: 'accept' }));
          } catch { /* ignore audit error */ }
        }
      }
      return {
        isError: true,
        content: [{
          type: 'text',
          text: JSON.stringify({
            error: String(error?.message || error),
            ...(error?.code ? { code: error.code } : {}),
            ...(error?.recoveryActions ? { recoveryActions: error.recoveryActions } : {}),
          }, null, 2),
        }],
      };
    }
  }

  function listResources() {
    return [
      {
        uri: MCP_WORKBENCH_URI,
        name: 'IG5 Visual Reverse-Engineering Workbench',
        description: 'Interactive SVG Control-Flow Graph (CFG), pseudocode/disassembly viewer, engine status, and audit trail.',
        mimeType: 'text/html;profile=mcp-app',
        _meta: { ui: { prefersBorder: false } },
      },
    ];
  }

  function readResource(uri) {
    if (uri !== MCP_WORKBENCH_URI) {
      throw Object.assign(new Error(`Unknown resource URI: ${uri}`), { code: -32602 });
    }
    const html = typeof workbenchHtmlLoader === 'function'
      ? workbenchHtmlLoader()
      : buildFullWorkbenchHtml({ mode: 'mcp-app' });
    return {
      contents: [
        {
          uri: MCP_WORKBENCH_URI,
          mimeType: 'text/html;profile=mcp-app',
          text: html,
          _meta: { ui: { prefersBorder: false } },
        },
      ],
    };
  }

  async function startLoopbackBridge() {
    if (bridgeServer) return;
    const token = randomBytes(24).toString('hex');
    const stateDir = path.join(resolvedCfg.home, 'state');
    const directory = path.join(stateDir, 'mcp-ui-bridges');
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    bridgeStateFile = path.join(directory, `${sessionId}.json`);

    bridgeServer = http.createServer((req, res) => {
      if (req.headers['x-ig5-bridge-token'] !== token) {
        res.writeHead(403, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'forbidden' }));
        return;
      }
      const urlStr = String(req.url || '/');
      if (urlStr.startsWith('/ig5-dash')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(dashState));
        return;
      }
      for (const prefix of ['/ig5-jobs', '/ig5-data', '/ig5-action', '/ig5-diag']) {
        if (urlStr.startsWith(prefix) && routes.has(prefix)) {
          routes.get(prefix)(req, res);
          return;
        }
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'not found' }));
    });
    bridgeServer.unref();
    await new Promise((resolve) => {
      bridgeServer.listen(0, '127.0.0.1', () => {
        const addr = bridgeServer.address();
        if (addr && typeof addr === 'object') {
          try {
            const record = {
              id: sessionId,
              pid: process.pid,
              port: addr.port,
              token,
              home: resolvedCfg.home,
              repoRoot: ROOT,
              bridgeClient: resolvedCfg.bridgeClient || process.env.IG5_BRIDGE_CLIENT || 'standalone',
              toolset: resolvedCfg.toolset || 'core',
              approvalPolicy,
              updatedAt: new Date().toISOString(),
            };
            writeBridgeRecord(bridgeStateFile, record);
            writeBridgeRecord(path.join(stateDir, 'mcp-ui-bridge.json'), record);
          } catch { /* stdio remains usable without a writable UI registry */ }
        }
        resolve();
      });
      bridgeServer.once('error', () => resolve());
    });
  }

  function listPrompts() {
    return skillPrompts.map(p => ({
      name: p.name,
      description: p.description,
      arguments: p.arguments,
    }));
  }

  function getPrompt(name, promptArgs = {}) {
    const found = skillPrompts.find(p => p.name === name);
    if (!found) throw Object.assign(new Error(`Unknown IG5 skill prompt: ${name}`), { code: -32602 });
    const prefix = promptArgs?.target ? `Target / Goal: ${promptArgs.target}\n\n` : '';
    return {
      description: found.description,
      messages: [
        {
          role: 'user',
          content: {
            type: 'text',
            text: `${prefix}${found.content}`,
          },
        },
      ],
    };
  }

  async function dispose() {
    if (notifyTimer) clearTimeout(notifyTimer);
    if (bridgeServer) {
      try { bridgeServer.close(); } catch { /* ignore */ }
      bridgeServer = null;
    }
    if (bridgeStateFile) {
      try {
        fs.rmSync(bridgeStateFile, { force: true });
        const pointer = path.join(resolvedCfg.home, 'state', 'mcp-ui-bridge.json');
        const cur = JSON.parse(fs.readFileSync(pointer, 'utf8'));
        if (cur?.id === sessionId && cur.pid === process.pid) {
          const [remaining] = listUiBridges(resolvedCfg.home);
          if (remaining) writeBridgeRecord(pointer, remaining);
          else fs.unlinkSync(pointer);
        }
      } catch { /* ignore */ }
      bridgeStateFile = null;
    }
    for (const fn of [...effects].reverse()) {
      try { await fn(); } catch { /* ignore */ }
    }
  }

  return {
    ctx,
    cfg: resolvedCfg,
    dashState,
    listTools,
    callTool,
    listResources,
    readResource,
    listPrompts,
    getPrompt,
    queryInternalRoute,
    postInternalRoute,
    startLoopbackBridge,
    dispose,
  };
}
