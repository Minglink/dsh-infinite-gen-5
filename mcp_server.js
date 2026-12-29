#!/usr/bin/env node
// IG5 Universal MCP Server (Stdio JSON-RPC 2.0 + MCP Apps SEP-1865)
// Compatible with Antigravity (反重力), Claude Code, OpenAI Codex CLI, and any MCP client.

import process from 'node:process';
import { format } from 'node:util';

// Redirect accidental stdout logging to stderr so stdio JSON-RPC framing stays pure.
const rawStdoutWrite = process.stdout.write.bind(process.stdout);
const writeStderrLine = (...args) => {
  try { process.stderr.write(`${format(...args)}\n`); } catch { /* ignore */ }
};
console.log = writeStderrLine;
console.info = writeStderrLine;
console.warn = writeStderrLine;

import { apply } from './index.js';
import { createIg5McpHost } from './source/mcp_host_bridge.js';

const SUPPORTED_PROTOCOLS = [
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
];

function parseCliArgs(argv) {
  const cfg = {};
  let approvalPolicy = process.env.IG5_APPROVAL_POLICY || 'auto';
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--toolset' && argv[i + 1]) {
      cfg.toolset = argv[++i];
    } else if (arg === '--approval-policy' && argv[i + 1]) {
      approvalPolicy = argv[++i];
    } else if (arg === '--runtime-root' && argv[i + 1]) {
      cfg.runtimeRoot = argv[++i];
    } else if (arg === '--home' && argv[i + 1]) {
      cfg.home = argv[++i];
    } else if (arg === '--default-engine' && argv[i + 1]) {
      cfg.defaultEngine = argv[++i];
    }
  }
  if (!cfg.toolset && process.env.IG5_TOOLSET) cfg.toolset = process.env.IG5_TOOLSET;
  const noUiBridge = argv.includes('--no-ui-bridge') || process.env.IG5_NO_UI_BRIDGE === '1';
  return { cfg, approvalPolicy, noUiBridge };
}

const { cfg: cliCfg, approvalPolicy, noUiBridge } = parseCliArgs(process.argv.slice(2));
let framingMode = 'ndjson'; // 'ndjson' (MCP official stdio spec) or 'content-length'

function sendJsonRpc(message) {
  const json = JSON.stringify(message);
  if (framingMode === 'content-length') {
    const byteLen = Buffer.byteLength(json, 'utf8');
    rawStdoutWrite(`Content-Length: ${byteLen}\r\n\r\n${json}`);
  } else {
    rawStdoutWrite(`${json}\n`);
  }
}

const host = await createIg5McpHost({
  applyPlugin: apply,
  cfg: cliCfg,
  approvalPolicy,
  onToolsChanged: () => {
    sendJsonRpc({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' });
  },
});
if (!noUiBridge) {
  await host.startLoopbackBridge();
}

function initializationInstructions() {
  const tools = host.listTools().filter(t => !['ig5_workbench', 'ig5_workbench_data'].includes(t.name));
  const active = tools.some(t => t.name === 'ig5_dbg') ? 'full' : 'core';
  const guidance = approvalPolicy === 'auto'
    ? 'The server is configured for automatic approval.'
    : 'Respect approval prompts. Obtain explicit user confirmation before resubmitting an operation that requires approval.';
  return `IG5 Reverse-Engineering Workbench. Active toolset=${active} (${tools.length} IG5 tools). Approval policy=${approvalPolicy}. ${guidance} Use tools/list for the current tool set. Stop any debugger sessions you start when finished.`;
}

async function handleRequest(msg) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') return;
  const { id, method, params } = msg;
  const isNotification = id === undefined;

  try {
    if (method === 'initialize') {
      const requested = params?.protocolVersion;
      const negotiated = SUPPORTED_PROTOCOLS.includes(requested)
        ? requested
        : SUPPORTED_PROTOCOLS[0];
      if (!isNotification) {
        sendJsonRpc({
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: negotiated,
            capabilities: {
              tools: { listChanged: true },
              resources: { listChanged: false },
              prompts: { listChanged: false },
              extensions: {
                'io.modelcontextprotocol/ui': {
                  mimeTypes: ['text/html;profile=mcp-app'],
                },
              },
            },
            serverInfo: {
              name: 'ig5-workbench',
              title: '无限五代 IG5 Reverse-Engineering Workbench',
              version: '1.7.2',
            },
            instructions: initializationInstructions(),
          },
        });
      }
      return;
    }

    if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
      return;
    }

    if (method === 'ping') {
      if (!isNotification) sendJsonRpc({ jsonrpc: '2.0', id, result: {} });
      return;
    }

    if (method === 'tools/list') {
      if (!isNotification) {
        sendJsonRpc({ jsonrpc: '2.0', id, result: { tools: host.listTools() } });
      }
      return;
    }

    if (method === 'tools/call') {
      const toolName = params?.name;
      const toolArgs = params?.arguments || {};
      const result = await host.callTool(toolName, toolArgs);
      if (!isNotification) {
        sendJsonRpc({ jsonrpc: '2.0', id, result });
      }
      return;
    }

    if (method === 'resources/list') {
      if (!isNotification) {
        sendJsonRpc({ jsonrpc: '2.0', id, result: { resources: host.listResources() } });
      }
      return;
    }

    if (method === 'resources/templates/list') {
      if (!isNotification) {
        sendJsonRpc({ jsonrpc: '2.0', id, result: { resourceTemplates: [] } });
      }
      return;
    }

    if (method === 'resources/read') {
      const result = host.readResource(params?.uri);
      if (!isNotification) {
        sendJsonRpc({ jsonrpc: '2.0', id, result });
      }
      return;
    }

    if (method === 'prompts/list') {
      if (!isNotification) {
        sendJsonRpc({ jsonrpc: '2.0', id, result: { prompts: host.listPrompts() } });
      }
      return;
    }

    if (method === 'prompts/get') {
      const result = host.getPrompt(params?.name, params?.arguments || {});
      if (!isNotification) {
        sendJsonRpc({ jsonrpc: '2.0', id, result });
      }
      return;
    }

    if (!isNotification) {
      sendJsonRpc({
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      });
    }
  } catch (error) {
    if (!isNotification) {
      sendJsonRpc({
        jsonrpc: '2.0',
        id,
        error: {
          code: Number.isInteger(error?.code) ? error.code : -32603,
          message: String(error?.message || error),
        },
      });
    }
  }
}

let buffer = Buffer.alloc(0);

function drainBuffer() {
  while (buffer.length > 0) {
    // Detect Content-Length header framing if used by client
    const preview = buffer.subarray(0, Math.min(buffer.length, 64)).toString('latin1');
    if (/^Content-Length:\s*\d+/i.test(preview)) {
      framingMode = 'content-length';
      const sepIdx = buffer.indexOf('\r\n\r\n');
      if (sepIdx < 0) return;
      const header = buffer.subarray(0, sepIdx).toString('latin1');
      const m = /Content-Length:\s*(\d+)/i.exec(header);
      if (!m) { buffer = buffer.subarray(sepIdx + 4); continue; }
      const len = Number(m[1]);
      const total = sepIdx + 4 + len;
      if (buffer.length < total) return;
      const body = buffer.subarray(sepIdx + 4, total).toString('utf8');
      buffer = buffer.subarray(total);
      try {
        const parsed = JSON.parse(body);
        Promise.resolve(handleRequest(parsed)).catch(e => writeStderrLine('[ig5-mcp]', e));
      } catch (e) {
        writeStderrLine('[ig5-mcp] invalid JSON frame:', e.message);
      }
      continue;
    }

    const nlIdx = buffer.indexOf(0x0a);
    if (nlIdx < 0) return;
    const line = buffer.subarray(0, nlIdx).toString('utf8').trim();
    buffer = buffer.subarray(nlIdx + 1);
    if (!line) continue;
    try {
      const parsed = JSON.parse(line);
      Promise.resolve(handleRequest(parsed)).catch(e => writeStderrLine('[ig5-mcp]', e));
    } catch (e) {
      writeStderrLine('[ig5-mcp] invalid JSON line:', e.message);
    }
  }
}

process.stdin.on('data', (chunk) => {
  buffer = buffer.length === 0 ? chunk : Buffer.concat([buffer, chunk]);
  drainBuffer();
});

let shuttingDown = false;
async function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  try { await host.dispose(); } catch { /* ignore */ }
  process.exit(0);
}

process.stdin.on('end', shutdown);
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
