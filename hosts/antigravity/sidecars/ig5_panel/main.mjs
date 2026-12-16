import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { SidecarApp, Response } from 'sidecar_sdk';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function resolveSourceBinding() {
  const bindingFile = path.join(__dirname, 'ig5_source.json');
  if (fs.existsSync(bindingFile)) {
    try {
      return JSON.parse(fs.readFileSync(bindingFile, 'utf8'));
    } catch { /* fallback below */ }
  }
  const repoCandidate = path.resolve(__dirname, '..', '..', '..', '..');
  return { repoRoot: repoCandidate, runtimeRoot: path.join(repoCandidate, 'runtimes') };
}

const binding = resolveSourceBinding();
const repoRoot = binding.repoRoot;
const { buildFullWorkbenchHtml } = await import(pathToFileURL(path.join(repoRoot, 'source', 'mcp_workbench_html.js')).href);
const { createIg5McpHost, resolveMultiHostConfig, listUiBridges } = await import(pathToFileURL(path.join(repoRoot, 'source', 'mcp_host_bridge.js')).href);
const { apply } = await import(pathToFileURL(path.join(repoRoot, 'index.js')).href);

// An old binding may have no policy. Do not implicitly grant automatic writes.
const approvalPolicy = binding.approvalPolicy || process.env.IG5_APPROVAL_POLICY || 'two-step';
const baseCfg = resolveMultiHostConfig({
  ...(binding.runtimeRoot ? { runtimeRoot: binding.runtimeRoot } : {}),
  bridgeClient: binding.bridgeClient || process.env.IG5_BRIDGE_CLIENT || 'standalone',
  toolset: binding.toolset || process.env.IG5_TOOLSET || 'core',
  backgroundOpen: false,
});

let fallbackHostPromise = null;
function getFallbackHost() {
  if (!fallbackHostPromise) {
    fallbackHostPromise = createIg5McpHost({
      applyPlugin: apply,
      cfg: baseCfg,
      approvalPolicy,
    });
  }
  return fallbackHostPromise;
}

let activeBridgeId;
async function tryProxyLiveBridge(pathname, queryObj = {}, options = {}) {
  const method = options.method || 'GET';
  const candidates = listUiBridges(baseCfg.home, {
    bridgeClient: baseCfg.bridgeClient, toolset: baseCfg.toolset, approvalPolicy, repoRoot,
  });
  const active = candidates.find(item => item.id === activeBridgeId);
  if (method === 'POST') {
    const selected = active || candidates[0];
    if (activeBridgeId !== undefined && (selected?.id ?? null) !== activeBridgeId) {
      return { status: 409, text: JSON.stringify({ ok: false, code: 'IG5_BRIDGE_CHANGED',
        error: 'The active IG5 host changed. Refresh the workbench and verify the selected session before submitting.' }) };
    }
    activeBridgeId = selected?.id ?? null;
    // No bridge at submission time is the only case allowing local dispatch.
    return selected ? proxyOnce(selected, pathname, queryObj, options) : null;
  }
  const ordered = active ? [active, ...candidates.filter(item => item !== active)] : candidates;
  for (const info of ordered) {
    const result = await proxyOnce(info, pathname, queryObj, options);
    if (result) {
      activeBridgeId = info.id;
      return result;
    }
  }
  activeBridgeId = null;
  return null;
}

function proxyOnce(info, pathname, queryObj, options) {
  const method = options.method || 'GET';
  const bodyBuf = options.body !== undefined ? Buffer.from(JSON.stringify(options.body), 'utf8') : null;
  const qs = new URLSearchParams();
  if (method === 'GET') {
    for (const [k, v] of Object.entries(queryObj || {})) {
      if (v !== undefined && v !== null) qs.set(k, String(v));
    }
  }
  const reqPath = qs.toString() ? `${pathname}?${qs.toString()}` : pathname;

  return new Promise((resolve) => {
    const unavailable = () => resolve(method === 'POST'
      ? { status: 502, text: JSON.stringify({ ok: false, code: 'IG5_BRIDGE_OUTCOME_UNKNOWN',
          error: 'IG5 lost the response. The operation may have completed. Check its status before retrying.' }) }
      : null);
    const headers = { 'x-ig5-bridge-token': info.token };
    if (bodyBuf) {
      headers['content-type'] = 'application/json';
      headers['content-length'] = String(bodyBuf.length);
    }
    const req = http.request({
      hostname: '127.0.0.1',
      port: Number(info.port),
      path: reqPath,
      method,
      headers,
      timeout: method === 'POST' ? 120000 : 8000,
    }, (res) => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('aborted', unavailable);
      res.on('error', unavailable);
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({ status: res.statusCode || 200, text });
      });
    });
    req.on('timeout', () => { unavailable(); req.destroy(); });
    req.on('error', unavailable);
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

let cachedHtml = null;
let cachedMtimeSig = '';
async function renderWorkbenchPage() {
  const clientJsPath = path.join(repoRoot, 'client.js');
  const htmlModPath = path.join(repoRoot, 'source', 'mcp_workbench_html.js');
  let cMtime = 0, hMtime = 0;
  try { cMtime = fs.statSync(clientJsPath).mtimeMs; } catch { cMtime = 0; }
  try { hMtime = fs.statSync(htmlModPath).mtimeMs; } catch { hMtime = 0; }
  const sig = `${cMtime}:${hMtime}`;
  if (!cachedHtml || sig !== cachedMtimeSig) {
    cachedMtimeSig = sig;
    const mod = await import(`${pathToFileURL(htmlModPath).href}?v=${Math.floor(hMtime)}`);
    cachedHtml = mod.buildFullWorkbenchHtml({
      mode: 'sidecar',
      clientJsPath,
    });
  }
  return cachedHtml;
}

const app = new SidecarApp();

app.page('/', async () => await renderWorkbenchPage());

app.api('/ig5-jobs', async () => {
  const live = await tryProxyLiveBridge('/ig5-jobs');
  if (live) {
    return new Response(live.text, { status: live.status, contentType: 'application/json' });
  }
  const host = await getFallbackHost();
  const res = await host.queryInternalRoute('/ig5-jobs', {});
  return new Response(JSON.stringify(res.body ?? {}), { status: res.statusCode || 200, contentType: 'application/json' });
}, 'GET');

app.api('/ig5-data', async (data) => {
  const query = {};
  if (data && typeof data === 'object') {
    for (const [k, v] of Object.entries(data)) {
      if (v !== undefined && v !== null) query[k] = v;
    }
  }
  const live = await tryProxyLiveBridge('/ig5-data', query);
  if (live) {
    return new Response(live.text, { status: live.status, contentType: 'application/json' });
  }
  const host = await getFallbackHost();
  const res = await host.queryInternalRoute('/ig5-data', query);
  return new Response(
    typeof res.body === 'string' ? res.body : JSON.stringify(res.body ?? {}),
    { status: res.statusCode || 200, contentType: 'application/json' },
  );
}, 'GET');

app.api('/ig5-dash', async () => {
  const live = await tryProxyLiveBridge('/ig5-dash');
  if (live) {
    return new Response(live.text, { status: live.status, contentType: 'application/json' });
  }
  return { calls: 0, errors: 0, last: null, running: null };
}, 'GET');

app.api('/ig5-action', async (data) => {
  const payload = data && typeof data === 'object' ? data : {};
  const live = await tryProxyLiveBridge('/ig5-action', {}, { method: 'POST', body: payload });
  if (live) {
    return new Response(live.text, { status: live.status, contentType: 'application/json' });
  }
  const host = await getFallbackHost();
  const res = await host.postInternalRoute('/ig5-action', payload);
  return new Response(
    typeof res.body === 'string' ? res.body : JSON.stringify(res.body ?? {}),
    { status: res.statusCode || 200, contentType: 'application/json' },
  );
}, 'POST');

app.api('/ig5-diag', () => ({ ok: true }));

app.run();
