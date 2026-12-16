// Installer-only helper. PowerShell 5.1 and 7 differ on JSON dates, depth and
// numbers. Keep the original text of every unmanaged value, even large integers.
import fs from 'node:fs';

function requireObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Expected a JSON object in an IG5 configuration section.');
  }
  return value;
}

function readObject(text) {
  try { return requireObject(JSON.parse(text)); }
  catch { throw new Error('Invalid JSON configuration or non-object root.'); }
}

// The document has already passed JSON.parse. Locate immediate members only.
// Descend through the small, known patch tree, never arbitrary user subtrees.
function mergeObject(text, patch) {
  const tokens = /"(?:[^"\\]|\\.)*"|[{}\[\],:]|[^\s{}\[\],:"]+/g;
  const next = () => tokens.exec(text);
  if (next()?.[0] !== '{') throw new Error('Expected an object for a managed JSON key.');
  const seen = new Set();
  let out = '', cursor = 0, token = next();
  while (token[0] !== '}') {
    const key = JSON.parse(token[0]);
    if (seen.has(key)) throw new Error('Duplicate JSON keys in configuration. Resolve them before updating.');
    seen.add(key);
    next(); // colon
    let start, depth = 0;
    do {
      const part = next();
      start ??= part.index;
      const value = part[0];
      if (value === '{' || value === '[') depth++;
      if (value === '}' || value === ']') depth--;
    } while (depth);
    const end = tokens.lastIndex;
    if (Object.hasOwn(patch, key)) {
      const replacement = patch[key];
      const raw = text.slice(start, end);
      out += text.slice(cursor, start);
      if (typeof replacement === 'object' && !Array.isArray(replacement)) {
        out += mergeObject(raw, replacement);
      } else {
        const rendered = JSON.stringify(replacement);
        out += JSON.stringify(JSON.parse(raw)) === rendered ? raw : rendered;
      }
      cursor = end;
    }
    token = next();
    if (token[0] === ',') token = next();
  }
  const additions = Object.entries(patch).filter(([key]) => !seen.has(key));
  const tail = additions.map(([key, value]) => JSON.stringify(key) + ': ' + JSON.stringify(value)).join(', ');
  return out + text.slice(cursor, token.index) + (tail && seen.size ? ', ' : '') + tail + text.slice(token.index);
}

function amended(text, patch) {
  if (!text) return JSON.stringify(patch, null, 2) + '\n';
  const result = mergeObject(text, patch);
  readObject(result);
  return result;
}

function preference(label, explicit, values, allowed) {
  if (explicit) values = [explicit];
  const options = new Set(values.filter(v => v !== undefined));
  if (options.size > 1 || [...options].some(v => !allowed.includes(v))) {
    throw new Error('Conflicting or unsupported ' + label + ' settings. Specify -' + label + ' explicitly.');
  }
  return [...options][0] ?? allowed[0];
}

// The existing PowerShell TOML scanner passes just the IG5 args value. Support
// ordinary single/double quoted strings, comments, multiline arrays and trailing commas.
function tomlArgs(raw) {
  if (!raw) return [];
  const tokens = /(?:\s+|#[^\r\n]*|"(?:\\.|[^"\\])*"|'[^'\r\n]*'|[\[\],])/y;
  let i = 0;
  const take = () => {
    while (i < raw.length) {
      tokens.lastIndex = i;
      const match = tokens.exec(raw);
      if (!match) throw new Error('Cannot safely merge Codex args.');
      i = tokens.lastIndex;
      if (!/^[\s#]/.test(match[0])) return match[0];
    }
  };
  if (take() !== '[') throw new Error('Expected an array of Codex args.');
  const items = [];
  let arg = take();
  while (arg !== ']') {
    if (arg?.startsWith('"')) items.push(JSON.parse(arg));
    else if (arg?.startsWith("'")) items.push(arg.slice(1, -1));
    else throw new Error('Expected string Codex arguments.');
    arg = take();
    if (arg === ',') arg = take();
    else if (arg !== ']') throw new Error('Malformed Codex args.');
  }
  if (take() !== undefined) throw new Error('Unexpected tokens after Codex args.');
  return items;
}

function plan(input) {
  const agy = input.host === 'antigravity';
  const codex = input.host === 'codex';
  const config = input.config ? readObject(input.config) : {};
  const binding = input.binding ? readObject(input.binding) : {};
  const servers = config.mcpServers === undefined ? {} : requireObject(config.mcpServers);
  const old = servers['ig5-workbench'] === undefined ? {} : requireObject(servers['ig5-workbench']);
  const env = codex ? input.managedEnv : old.env === undefined ? {} : requireObject(old.env);
  const args = codex ? tomlArgs(input.args) : old.args === undefined ? [] : old.args;
  if (!Array.isArray(args) || args.some(v => typeof v !== 'string')) throw new Error('Expected an array of string MCP arguments.');
  const toolsets = [env.IG5_TOOLSET, binding.toolset], policies = [env.IG5_APPROVAL_POLICY, binding.approvalPolicy];
  const extras = [];
  // Replace the entry point, keeping unrelated flags such as --home. Reconcile
  // both copies of each preference so stale CLI flags cannot override the env.
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--toolset' || arg === '--approval-policy') {
      if (++i === args.length) throw new Error('Missing MCP option value.');
      (arg === '--toolset' ? toolsets : policies).push(args[i]);
    } else if (i !== 0 || arg.startsWith('--')) extras.push(arg);
  }
  const toolset = preference('Toolset', input.toolset, toolsets, ['full', 'core']);
  const approvalPolicy = preference('ApprovalPolicy', input.approvalPolicy, policies, ['auto', 'two-step', 'tiered', 'hook-enforced']);
  const updatedArgs = [input.server, '--toolset', toolset, ...extras];
  const result = { toolset, approvalPolicy, args: JSON.stringify(updatedArgs) };
  if (codex) return result;
  const managed = { IG5_TOOLSET: toolset, IG5_APPROVAL_POLICY: approvalPolicy };
  const runtime = input.runtimeExplicit ? input.runtime : env.IG5_RUNTIME_ROOT ?? binding.runtimeRoot ?? input.runtime;
  if (runtime !== undefined && typeof runtime !== 'string') throw new Error('Invalid IG5 runtime root.');
  if (runtime) managed.IG5_RUNTIME_ROOT = runtime;
  const entry = { command: 'node', args: updatedArgs, env: managed };
  if (agy) {
    managed.IG5_BRIDGE_CLIENT = 'antigravity';
    entry.cwd = input.root;
    result.binding = amended(input.binding, { bridgeClient: 'antigravity', toolset, approvalPolicy,
      repoRoot: input.root, runtimeRoot: runtime || '' });
  }
  result.config = amended(input.config, { mcpServers: { 'ig5-workbench': entry } });
  return result;
}

try {
  // ASCII only on the pipes for Windows PowerShell. No user values in argv or errors.
  const input = JSON.parse(Buffer.from(fs.readFileSync(0, 'utf8').trim(), 'base64').toString('utf8'));
  process.stdout.write(Buffer.from(JSON.stringify(plan(input))).toString('base64'));
} catch (error) {
  console.error(error instanceof SyntaxError ? 'Malformed configuration.' : error.message);
  process.exitCode = 1;
}
