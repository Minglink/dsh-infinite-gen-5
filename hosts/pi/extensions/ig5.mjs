// Native Pi Coding Agent (@mariozechner/pi-coding-agent) extension for Infinite Gen 5 (IG5).
// Registers IG5's reverse-engineering tools directly in-process via pi.registerTool()
// with zero external MCP adapter dependency, while sharing the same runtimes/ directory.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function resolveBinding() {
  const bindingFile = path.join(__dirname, 'ig5_source.json');
  if (fs.existsSync(bindingFile)) {
    try {
      return JSON.parse(fs.readFileSync(bindingFile, 'utf8'));
    } catch { /* fallback below */ }
  }
  const repoRoot = path.resolve(__dirname, '..', '..', '..');
  return {
    repoRoot,
    runtimeRoot: path.join(repoRoot, 'runtimes'),
    toolset: process.env.IG5_TOOLSET || 'full',
    approvalPolicy: process.env.IG5_APPROVAL_POLICY || 'auto',
  };
}

export default async function ig5PiExtension(pi) {
  if (!pi || typeof pi.registerTool !== 'function') return;
  const binding = resolveBinding();
  const repoRoot = binding.repoRoot;
  const { apply } = await import(pathToFileURL(path.join(repoRoot, 'index.js')).href);
  const { createIg5McpHost, resolveMultiHostConfig } = await import(
    pathToFileURL(path.join(repoRoot, 'source', 'mcp_host_bridge.js')).href
  );

  const cfg = resolveMultiHostConfig({
    ...(binding.runtimeRoot ? { runtimeRoot: binding.runtimeRoot } : {}),
    toolset: binding.toolset || process.env.IG5_TOOLSET || 'full',
    bridgeClient: 'pi',
    backgroundOpen: false,
  });

  const host = await createIg5McpHost({
    applyPlugin: apply,
    cfg,
    approvalPolicy: binding.approvalPolicy || process.env.IG5_APPROVAL_POLICY || 'auto',
  });

  for (const tool of host.listTools()) {
    if (tool.name === 'ig5_workbench_data') continue;
    pi.registerTool({
      name: tool.name,
      label: tool.title || tool.name,
      description: tool.description || `IG5 tool: ${tool.name}`,
      parameters: tool.inputSchema,
      async execute(_toolCallId, params) {
        const args = (params && typeof params === 'object' && !Array.isArray(params))
          ? params
          : (typeof _toolCallId === 'object' && _toolCallId !== null ? _toolCallId : {});
        const res = await host.callTool(tool.name, args);
        return {
          content: Array.isArray(res?.content) ? res.content : [{ type: 'text', text: JSON.stringify(res) }],
          ...(res?.structuredContent ? { details: res.structuredContent } : {}),
          ...(res?.isError ? { isError: true } : {}),
        };
      },
    });
  }
}
